use std::{
    cmp::Ordering,
    collections::{HashMap, HashSet},
    ffi::OsStr,
    fs::{self, File},
    io,
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicUsize, Ordering as AtomicOrdering},
    },
    time::SystemTime,
};

use crate::flags::{SortModeKind, cmp_ts_only, extract_sort_timestamp};

use super::{
    CachedRepoState, DiskDirRec, DiskFileRec, FILE_FLAG_SYMLINK, FxHashMap,
    HiArgs, IndexMode, IndexTarget, LoadedIndex, OwnedDirFd, QueryScope,
    RawRootDir, RootDirHandle, build_index_for_root_opts,
    dir_has_untracked_ignore_or_nested_git, dir_rel_cstr,
    for_each_dot_git_supplement, index_built_within_secs,
    promote_to_enclosing_git_root, read_exact_at_file, rel_within_sub,
    resolve_and_gate_root_scope, resolve_index_for_target_cached,
    root_dir_stat_is_rx, should_trigger_async_refresh,
    spawn_background_index_build, spawn_background_index_build_urgent,
    spawn_opportunistic_index_refresh, stat_root_dir,
    zidx_scope::{
        ScopedTargetIndex, WorktreeSeedMode, dir_allowed_by_globs,
        is_rel_or_descendant, truncate_path,
    },
    zidx_vfs::{ParentDirFd, open_indexed_dir_guard, run_scoped_workers},
};

#[inline]
fn os_raw_bytes(p: &Path) -> &[u8] {
    #[cfg(unix)]
    {
        std::os::unix::ffi::OsStrExt::as_bytes(p.as_os_str())
    }
    #[cfg(not(unix))]
    {
        p.as_os_str().as_encoded_bytes()
    }
}

struct BufferedPathEmitter {
    bufwtr: termcolor::BufferWriter,
    printer: grep::printer::PathPrinter<termcolor::Buffer>,
    /// Set when paths print verbatim (no color, hyperlinks, escaping or separator rewrite).
    raw_terminator: Option<u8>,
    can_batch: bool,
    quit_after_match: bool,
    matched: bool,
    done_early: bool,
}

impl BufferedPathEmitter {
    fn new(args: &HiArgs) -> Self {
        use termcolor::WriteColor as _;
        let bufwtr = args.buffer_writer();
        let mut printer = args.path_printer_builder().build(bufwtr.buffer());
        let raw_terminator = args
            .raw_path_terminator()
            .filter(|_| !printer.get_mut().supports_color());
        Self {
            bufwtr,
            printer,
            raw_terminator,
            can_batch: args.can_batch_buffer_writes(),
            quit_after_match: args.quit_after_match(),
            matched: false,
            done_early: false,
        }
    }

    #[inline]
    fn handle_err(&mut self, err: io::Error) -> anyhow::Result<bool> {
        self.printer.get_mut().clear();
        if err.kind() == io::ErrorKind::BrokenPipe {
            crate::note_broken_pipe();
            self.done_early = true;
            return Ok(false);
        }
        Err(err.into())
    }

    #[inline]
    fn flush_if_needed(&mut self) -> anyhow::Result<bool> {
        if !self.can_batch
            || self.printer.get_mut().as_slice().len() >= 64 * 1024
        {
            if let Err(err) = self.bufwtr.print(self.printer.get_mut()) {
                return self.handle_err(err);
            }
            self.printer.get_mut().clear();
        }
        Ok(true)
    }

    #[inline]
    fn emit(&mut self, path: &Path) -> anyhow::Result<bool> {
        self.matched = true;
        if self.quit_after_match {
            self.done_early = true;
            return Ok(false);
        }
        if let Some(term) = self.raw_terminator {
            return self.emit_raw(&[os_raw_bytes(path), &[term]]);
        }
        if let Err(err) = self.printer.write(path) {
            return self.handle_err(err);
        }
        self.flush_if_needed()
    }

    /// Writes `parts` verbatim as one more path, or as a run of finished lines.
    #[inline]
    fn emit_raw(&mut self, parts: &[&[u8]]) -> anyhow::Result<bool> {
        self.matched = true;
        if self.quit_after_match {
            self.done_early = true;
            return Ok(false);
        }
        let buf = self.printer.get_mut();
        for part in parts {
            let _ = io::Write::write_all(buf, part);
        }
        self.flush_if_needed()
    }

    fn finish(&mut self) -> anyhow::Result<()> {
        if !self.printer.get_mut().as_slice().is_empty() {
            let res = self.bufwtr.print(self.printer.get_mut());
            self.printer.get_mut().clear();
            if let Err(err) = res {
                let _ = self.handle_err(err)?;
            }
        }
        Ok(())
    }
}

#[inline]
fn compact_name_key(bytes: &[u8]) -> (u64, u32) {
    (ignore::gitignore::fnv64_bytes(bytes), bytes.len() as u32)
}

fn build_compact_readdir_map(abs_dir: &Path) -> FxHashMap<(u64, u32), u32> {
    let mut m: FxHashMap<(u64, u32), u32> = FxHashMap::default();
    let Ok(dfd) = OwnedDirFd::open_strict_dir(abs_dir, true) else {
        return m;
    };
    let mut idx = 0usize;
    let _ = dfd.for_each_entry_bytes(|bytes, _| {
        m.insert(
            compact_name_key(bytes),
            idx.min((u32::MAX - 4) as usize) as u32,
        );
        idx += 1;
        std::ops::ControlFlow::Continue::<()>(())
    });
    m
}

/// Per-component readdir ranks of `p` from the root down (lexicographic order = walk order).
fn compute_readdir_rank_key(
    p: &Path,
    cwd: &Path,
    cache: &mut HashMap<PathBuf, FxHashMap<(u64, u32), u32>>,
) -> Vec<u32> {
    let mut scratch = Vec::with_capacity(8);
    let mut cur = p;
    while let Some(parent) = cur.parent() {
        if let Some(name) = cur.file_name() {
            let nkey = compact_name_key(name.as_encoded_bytes());
            let rank = if let Some(m) = cache.get(parent) {
                m.get(&nkey).copied().unwrap_or(u32::MAX)
            } else {
                let abs_dir = if parent.as_os_str().is_empty() {
                    cwd.to_path_buf()
                } else if parent.is_absolute() {
                    parent.to_path_buf()
                } else {
                    cwd.join(parent)
                };
                let m = build_compact_readdir_map(&abs_dir);
                let r = m.get(&nkey).copied().unwrap_or(u32::MAX);
                cache.insert(parent.to_path_buf(), m);
                r
            };
            scratch.push(rank);
        } else {
            scratch.push(if cur.as_os_str() == OsStr::new(".") {
                u32::MAX - 2
            } else if cur.as_os_str() == OsStr::new("..") {
                u32::MAX - 1
            } else {
                u32::MAX - 3
            });
        }
        if parent.as_os_str().is_empty() {
            break;
        }
        cur = parent;
    }
    scratch.reverse();
    scratch
}

fn break_timestamp_ties_by_readdir<E, K: Eq>(
    entries: &mut [E],
    cwd: &Path,
    ts_of: impl Fn(&E) -> K,
    step_of: impl Fn(&E) -> u16,
    fill_path: impl Fn(&E, &mut PathBuf),
) {
    if !entries.windows(2).any(|w| ts_of(&w[0]) == ts_of(&w[1])) {
        return;
    }
    let mut cache: HashMap<PathBuf, FxHashMap<(u64, u32), u32>> =
        HashMap::new();
    let mut i = 0usize;
    while i < entries.len() {
        let mut j = i + 1;
        while j < entries.len() && ts_of(&entries[j]) == ts_of(&entries[i]) {
            j += 1;
        }
        if j - i > 1 {
            entries[i..j].sort_by_cached_key(|ent| {
                let mut p = PathBuf::new();
                fill_path(ent, &mut p);
                (
                    step_of(ent),
                    compute_readdir_rank_key(&p, cwd, &mut cache),
                    p,
                )
            });
        }
        i = j;
    }
}

fn read_path_timestamp(
    p: &Path,
    cwd: &Path,
    kind: SortModeKind,
) -> Option<SystemTime> {
    let res = if p.is_absolute() {
        fs::metadata(p)
    } else {
        fs::metadata(cwd.join(p))
    };
    res.and_then(|m| extract_sort_timestamp(&m, kind)).ok()
}

#[inline]
fn stat_path_sec_nsec(
    cache: &mut ParentDirFd,
    p: &Path,
    cwd: &Path,
    kind: SortModeKind,
) -> Option<(i64, i32)> {
    cache.stat_sort_ts(p, kind).or_else(|| {
        let d = read_path_timestamp(p, cwd, kind)?
            .duration_since(SystemTime::UNIX_EPOCH)
            .ok()?;
        Some((d.as_secs() as i64, d.subsec_nanos() as i32))
    })
}

fn sort_paths_with_stamper<T: Ord + Copy + Send>(
    out_paths: &mut Vec<PathBuf>,
    step_ids: &[u16],
    cwd: &Path,
    reverse: bool,
    n_workers: usize,
    stamp_chunk: impl Fn(&[PathBuf]) -> Vec<Option<T>> + Sync,
) {
    let times: Vec<Option<T>> = if out_paths.len() >= 128 && n_workers > 1 {
        let chunks: Vec<&[PathBuf]> =
            out_paths.chunks(out_paths.len().div_ceil(n_workers)).collect();
        let slots: Vec<Mutex<Vec<Option<T>>>> =
            (0..chunks.len()).map(|_| Mutex::new(Vec::new())).collect();
        let next_c = AtomicUsize::new(0);
        run_scoped_workers(chunks.len(), 256 * 1024, || {
            loop {
                let ci = next_c.fetch_add(1, AtomicOrdering::Relaxed);
                if ci >= chunks.len() {
                    break;
                }
                *slots[ci].lock().unwrap() = stamp_chunk(chunks[ci]);
            }
        });
        slots.into_iter().flat_map(|s| s.into_inner().unwrap()).collect()
    } else {
        stamp_chunk(out_paths)
    };
    let mut stamped: Vec<(PathBuf, Option<T>, u16)> =
        std::mem::take(out_paths)
            .into_iter()
            .zip(times)
            .enumerate()
            .map(|(i, (p, ts))| (p, ts, step_ids.get(i).copied().unwrap_or(0)))
            .collect();

    stamped.sort_by(|(_, t1, _), (_, t2, _)| cmp_ts_only(t1, t2, reverse));
    break_timestamp_ties_by_readdir(
        &mut stamped,
        cwd,
        |e| e.1,
        |e| e.2,
        |e, out| {
            out.clear();
            out.push(&e.0);
        },
    );
    *out_paths = stamped.into_iter().map(|(p, _, _)| p).collect();
}

fn sort_path_vec_by_mode(
    out_paths: &mut Vec<PathBuf>,
    step_ids: &[u16],
    cwd: &Path,
    kind: SortModeKind,
    reverse: bool,
    n_workers: usize,
) {
    if out_paths.len() <= 1 {
        return;
    }
    if matches!(kind, SortModeKind::Path) {
        if reverse {
            out_paths.sort_unstable_by(|a, b| b.cmp(a));
        } else {
            out_paths.sort_unstable();
        }
        return;
    }
    if matches!(kind, SortModeKind::LastModified | SortModeKind::LastAccessed)
    {
        let cwd_root = RootDirHandle::open(cwd).ok();
        let cwd_raw = cwd_root.as_ref().map(RootDirHandle::raw);
        sort_paths_with_stamper(
            out_paths,
            step_ids,
            cwd,
            reverse,
            n_workers,
            |chunk| {
                let mut cache = ParentDirFd::from_opt_root(cwd_raw);
                chunk
                    .iter()
                    .map(|p| stat_path_sec_nsec(&mut cache, p, cwd, kind))
                    .collect()
            },
        );
        return;
    }
    sort_paths_with_stamper(
        out_paths,
        step_ids,
        cwd,
        reverse,
        n_workers,
        |chunk| {
            chunk.iter().map(|p| read_path_timestamp(p, cwd, kind)).collect()
        },
    );
}

/// Checksum-verifies the file records and name-pool blocks needed by `qsc` up front, so later
/// per-directory lookups cannot fail halfway through streaming output without paging in the whole
/// repo catalog when `qsc.sub_prefix` narrows the query to a small subtree.
fn verify_scoped_files_meta(qsc: &QueryScope<'_>) -> bool {
    if qsc.sub_prefix.filter(|s| !s.is_empty()).is_none() {
        return qsc.idx.try_files().is_some() && qsc.idx.try_pool().is_some();
    }
    let Some(spans) = qsc.sub_scoped_dir_spans() else {
        return false;
    };
    let dirs = qsc.idx.dirs();
    for range in spans {
        for drec in &dirs[range] {
            if qsc.idx.str_at(drec.rel_off, drec.rel_len()).is_none() {
                return false;
            }
            let Some(drecs) = qsc.idx.dir_files(drec) else {
                return false;
            };
            for frec in drecs {
                if qsc.idx.rec_name(frec).is_none() {
                    return false;
                }
            }
        }
    }
    true
}

struct VerifiedFilesRoot {
    user_root: PathBuf,
    scoped: ScopedTargetIndex,
    root_dir: Arc<RootDirHandle>,
    changed_dir_indices: HashSet<u32>,
    saw_deleted_entry: bool,
    scoped_dir_count: usize,
    watcher_clean: bool,
}

impl VerifiedFilesRoot {
    #[inline]
    fn query_scope<'a>(&'a self, args: &'a HiArgs) -> QueryScope<'a> {
        self.scoped.query_scope(args, &self.user_root)
    }
}

enum VerifiedFilesStep {
    Dir(VerifiedFilesRoot),
    ExplicitFile(PathBuf),
}

fn stream_all_dir_steps(
    args: &HiArgs,
    steps: Vec<VerifiedFilesStep>,
    mut run_root: impl FnMut(VerifiedFilesRoot) -> anyhow::Result<Option<bool>>,
) -> anyhow::Result<Option<bool>> {
    let mut any_matched = false;
    for st in steps {
        let VerifiedFilesStep::Dir(vr) = st else { unreachable!() };
        let Some(m) = run_root(vr)? else { return Ok(None) };
        any_matched |= m;
        if any_matched && args.quit_after_match() {
            break;
        }
    }
    crate::telemetry::record_engine_path(crate::telemetry::PATH_FILES_INDEXED);
    Ok(Some(any_matched))
}

#[inline]
fn cmp_ext_ranks(p1: &[u32], r1: u32, p2: &[u32], r2: u32) -> Ordering {
    let (l1, l2) = (p1.len() + 1, p2.len() + 1);
    let min_l = l1.min(l2);
    for k in 0..min_l {
        let a = if k < p1.len() { p1[k] } else { r1 };
        let b = if k < p2.len() { p2[k] } else { r2 };
        match a.cmp(&b) {
            Ordering::Equal => {}
            ord => return ord,
        }
    }
    l1.cmp(&l2)
}

#[cfg_attr(target_os = "linux", unsafe(link_section = ".text.hot.zrg_search"))]
#[inline(never)]
pub(crate) fn try_files_indexed(
    args: &HiArgs,
) -> anyhow::Result<Option<bool>> {
    let Some(targets) = args.eligible_files_index_targets() else {
        return Ok(None);
    };
    if super::zidx_codec::global_excludes_follow_cwd(args.cwd(), targets) {
        crate::telemetry::record_index_miss(
            crate::telemetry::MISS_IGNORE_FILE,
        );
        return Ok(None);
    }
    let direct_sort_ok = match args.sort_mode() {
        None => true,
        Some((SortModeKind::Path, reverse)) => targets.len() == 1 || !reverse,
        Some((SortModeKind::LastModified, _)) => targets.len() == 1,
        Some(_) => false,
    };
    if !targets.is_empty()
        && targets.iter().all(|t| matches!(t, IndexTarget::Dir { .. }))
        && direct_sort_ok
        && args.max_filesize().is_none()
        && !args.quit_after_match()
    {
        let mut emitter = BufferedPathEmitter::new(args);
        if emitter.can_batch
            && let Some(term) = emitter.raw_terminator
        {
            // Every target's complete listing is in hand before the first byte is printed.
            let listings: Option<Vec<(File, u64)>> = targets
                .iter()
                .map(|t| {
                    let IndexTarget::Dir { user_root, canon_root } = t else {
                        unreachable!()
                    };
                    super::watch_daemon::try_direct_watcher_files(
                        args, user_root, canon_root, term,
                    )
                })
                .collect();
            if let Some(listings) = listings {
                let mut chunk = vec![0u8; 64 * 1024];
                'print: for (listing, len) in &listings {
                    let mut at = 0u64;
                    while at < *len {
                        let n = (len - at).min(chunk.len() as u64) as usize;
                        read_exact_at_file(listing, &mut chunk[..n], at)?;
                        if !emitter.emit_raw(&[&chunk[..n]])? {
                            break 'print;
                        }
                        at += n as u64;
                    }
                }
                if !emitter.done_early {
                    emitter.finish()?;
                }
                crate::telemetry::record_engine_path(
                    crate::telemetry::PATH_FILES_INDEXED,
                );
                return Ok(Some(emitter.matched));
            }
        }
    }
    let mut cached_idx: Option<(PathBuf, Arc<LoadedIndex>)> = None;
    let mut cached_repo: Option<CachedRepoState> = None;
    let mut verified_steps = Vec::with_capacity(targets.len());
    let mut has_explicit_files = false;

    for target in targets {
        match target {
            IndexTarget::ExplicitFile { user_path } => {
                has_explicit_files = true;
                verified_steps
                    .push(VerifiedFilesStep::ExplicitFile(user_path.clone()));
            }
            IndexTarget::Dir { user_root, canon_root } => {
                let Some(vroot) = verify_files_root_plan(
                    args,
                    user_root,
                    canon_root,
                    &mut cached_idx,
                    &mut cached_repo,
                )?
                else {
                    return Ok(None);
                };
                verified_steps.push(VerifiedFilesStep::Dir(vroot));
            }
        }
    }

    let has_whitelist_globs =
        !args.globs().is_empty() && args.globs().num_whitelists() > 0;
    let no_wl_skipped = !has_whitelist_globs
        || verified_steps.iter().all(|st| {
            matches!(st, VerifiedFilesStep::Dir(vr) if !vr.query_scope(args).has_any_whitelisted_skipped_file())
        });
    if !has_explicit_files
        && args.max_filesize().is_none()
        && verified_steps.len() == 1
    {
        if args.sort_mode().is_none() {
            return stream_all_dir_steps(args, verified_steps, |vr| {
                execute_verified_files_root(args, vr, true, &mut Vec::new())
            });
        }
        if no_wl_skipped && verified_steps.len() == 1 {
            if let Some((SortModeKind::Path, reverse)) = args.sort_mode() {
                if verified_steps.iter().all(|st| {
                    matches!(
                        st,
                        VerifiedFilesStep::Dir(vr)
                            if vr.changed_dir_indices.is_empty()
                                && !vr.scoped.supplement_dot_git
                                && verify_scoped_files_meta(&vr.query_scope(args))
                    )
                }) {
                    return stream_all_dir_steps(args, verified_steps, |vr| {
                        try_stream_sorted_path_root(args, &vr, reverse)
                    });
                }
            } else if verified_steps.len() == 1
                && matches!(
                    args.sort_mode(),
                    Some((
                        SortModeKind::LastModified
                            | SortModeKind::LastAccessed,
                        _
                    ))
                )
                && let VerifiedFilesStep::Dir(ref vr) = verified_steps[0]
                && vr.changed_dir_indices.is_empty()
                && !vr.scoped.supplement_dot_git
            {
                let (kind, reverse) = args.sort_mode().unwrap();
                if let Some(m) =
                    execute_compact_time_sort_root(args, vr, kind, reverse)?
                {
                    crate::telemetry::record_engine_path(
                        crate::telemetry::PATH_FILES_INDEXED,
                    );
                    return Ok(Some(m));
                }
            }
        }
    }

    let per_root_asc_sort = verified_steps.len() > 1
        && matches!(args.sort_mode(), Some((SortModeKind::Path, false)));
    let (mut all_out_paths, mut step_ids) = (Vec::new(), Vec::new());
    for (step_idx, st) in verified_steps.into_iter().enumerate() {
        let sid = step_idx as u16;
        match st {
            VerifiedFilesStep::ExplicitFile(user_path) => {
                all_out_paths.push(user_path);
                step_ids.push(sid);
            }
            VerifiedFilesStep::Dir(vr) => {
                let start_idx = all_out_paths.len();
                if execute_verified_files_root(
                    args,
                    vr,
                    false,
                    &mut all_out_paths,
                )?
                .is_none()
                {
                    return Ok(None);
                }
                step_ids.resize(all_out_paths.len(), sid);
                if per_root_asc_sort {
                    all_out_paths[start_idx..].sort_unstable();
                }
            }
        }
    }

    let mut emitter = BufferedPathEmitter::new(args);
    if !all_out_paths.is_empty() {
        if !per_root_asc_sort && let Some((kind, reverse)) = args.sort_mode() {
            let n_workers = 16.min(args.intra_file_threads().max(1)).max(1);
            sort_path_vec_by_mode(
                &mut all_out_paths,
                &step_ids,
                args.cwd(),
                kind,
                reverse,
                n_workers,
            );
        }
        for disp in &all_out_paths {
            if !emitter.emit(disp)? {
                break;
            }
        }
    }
    emitter.finish()?;
    crate::telemetry::record_engine_path(crate::telemetry::PATH_FILES_INDEXED);
    Ok(Some(emitter.matched))
}

#[inline]
fn bail_stale_files_zidx<T>(idx_root: &Path, urgent: bool) -> Option<T> {
    crate::telemetry::record_index_miss(crate::telemetry::MISS_STALE_ZIDX);
    if urgent {
        spawn_background_index_build_urgent(idx_root);
    } else {
        spawn_background_index_build(idx_root);
    }
    None
}

fn verify_files_root_plan(
    args: &HiArgs,
    user_root: &Path,
    canon_root: &Path,
    cached_idx: &mut Option<(PathBuf, Arc<LoadedIndex>)>,
    cached_repo: &mut Option<CachedRepoState>,
) -> anyhow::Result<Option<VerifiedFilesRoot>> {
    if args.index_mode() == IndexMode::Force
        && resolve_index_for_target_cached(
            canon_root,
            args.hidden(),
            WorktreeSeedMode::Forced,
            cached_idx,
        )
        .is_none()
    {
        let build_target = promote_to_enclosing_git_root(canon_root);
        let skip_rebuild = super::load_index(&build_target).is_some_and(|i| {
            (i.hdr.flags
                & (super::HDR_FLAG_HAS_NON_UTF8
                    | super::HDR_FLAG_HAD_WALK_ERRORS))
                != 0
                && !super::zidx_vfs::should_retry_walk_error_index_now(
                    &build_target,
                    &i.idx_file,
                )
        });
        if !skip_rebuild {
            build_index_for_root_opts(
                &build_target,
                args.intra_file_threads(),
                true,
            )?;
            *cached_idx = None;
            *cached_repo = None;
        }
    }

    let Some(scoped) =
        resolve_and_gate_root_scope(args, user_root, canon_root, cached_idx)
    else {
        return Ok(None);
    };
    let qsc = scoped.query_scope(args, user_root);

    let Some(repo_state) = CachedRepoState::get_or_verify(
        cached_repo,
        &scoped.idx,
        &scoped.idx_root,
        || Some((Vec::new(), false)),
    ) else {
        return Ok(None);
    };
    let root_raw = repo_state.root_dir.raw();
    let root_dir = Arc::clone(&repo_state.root_dir);
    let known_ig_rels = &repo_state.known_ig_rels;

    let skip_hidden_dirs = !args.hidden()
        && (args.globs().is_empty() || args.globs().num_whitelists() == 0);
    let max_watcher_dirty_dirs =
        (scoped.idx.dirs().len() / 8).clamp(128, 4_096);

    let mut changed_dir_indices = HashSet::new();
    let (mut saw_deleted_entry, mut scoped_dir_count) = (false, 0usize);
    let (mut watcher_clean, mut watcher_dirty, mut should_spawn_watcher) =
        (false, None, false);
    if args.watch_enabled() && !args.follow() {
        match super::watch_daemon::query_repo_status(
            &scoped.idx_root,
            &scoped.idx,
        ) {
            super::watch_daemon::WatchStatus::Clean
                if scoped.idx.verify_multi_hardlink_files() =>
            {
                watcher_clean = true;
            }
            super::watch_daemon::WatchStatus::DirtyDirs(dirty)
                if dirty.len() <= max_watcher_dirty_dirs
                    && scoped.idx.verify_multi_hardlink_files() =>
            {
                watcher_dirty = Some(dirty);
            }
            super::watch_daemon::WatchStatus::Clean
            | super::watch_daemon::WatchStatus::DirtyDirs(_) => {}
            super::watch_daemon::WatchStatus::Fallback { should_spawn } => {
                should_spawn_watcher = should_spawn;
            }
        }
    }
    if !watcher_clean
        && !qsc.verify_ancestors_and_symlinks(known_ig_rels, skip_hidden_dirs)
    {
        return Ok(None);
    }

    let dirs = scoped.idx.dirs();
    let Some(dir_spans) = qsc.sub_scoped_dir_spans() else {
        return Ok(None);
    };
    let span_cap = dir_spans[0].len() + dir_spans[1].len();
    let need_full_stat = !watcher_clean && watcher_dirty.is_none();
    let mut scoped_dis =
        Vec::with_capacity(if need_full_stat { span_cap } else { 0 });
    for range in dir_spans {
        for di in range {
            let drec = &dirs[di];
            let Ok(local_opt) =
                qsc.scoped_dir_local_rel(drec, skip_hidden_dirs)
            else {
                return Ok(None);
            };
            if local_opt.is_some() {
                scoped_dir_count += 1;
                if need_full_stat {
                    scoped_dis.push(di as u32);
                }
            }
        }
    }
    let max_live_delta_dirs = (scoped_dir_count / 8).clamp(128, 4_096);

    let stat_one_dir = |di: u32| -> Result<Option<(u32, bool)>, bool> {
        let drec = dirs.get(di as usize).ok_or(false)?;
        let dr =
            scoped.idx.str_at(drec.rel_off, drec.rel_len()).ok_or(false)?;
        let dir_cstr = dir_rel_cstr(&scoped.idx, drec).ok_or(false)?;
        let st =
            match stat_root_dir(root_raw, dir_cstr, dr, drec.is_follow_only())
            {
                Ok(st) => st,
                Err(err)
                    if err.kind() == io::ErrorKind::NotFound
                        && drec.rel_len() > 0
                        && !drec.is_follow_only()
                        && Some(dr) != scoped.sub_prefix.as_deref() =>
                {
                    return Ok(Some((di, true)));
                }
                Err(_) => return Err(false),
            };
        if !root_dir_stat_is_rx(root_raw, dir_cstr, &st) {
            return Err(false);
        }
        if !drec.matches_vfs_dir(&st) {
            let dfd = open_indexed_dir_guard(&scoped.idx, root_raw, drec)
                .ok_or(false)?;
            if dir_has_untracked_ignore_or_nested_git(
                &scoped.idx,
                &scoped.idx_root,
                dr,
                dfd.raw_opt(),
                known_ig_rels,
            ) {
                return Err(true);
            }
            return Ok(Some((di, false)));
        }
        Ok(None)
    };

    if let Some(dirty) = watcher_dirty {
        for di in dirty {
            let Some(drec) = dirs.get(di as usize) else { return Ok(None) };
            let Ok(local_opt) =
                qsc.scoped_dir_local_rel(drec, skip_hidden_dirs)
            else {
                return Ok(None);
            };
            if local_opt.is_some() {
                scoped_dis.push(di);
            }
        }
    }
    if scoped_dis.len() >= 256 {
        let max_t = args.intra_file_threads().max(args.threads()).max(1);
        let n_workers = (scoped_dis.len() / 256).clamp(2, 8).min(max_t);
        let (abort, urgent_abort, next_i, n_changed) = (
            AtomicBool::new(false),
            AtomicBool::new(false),
            AtomicUsize::new(0),
            AtomicUsize::new(0),
        );
        let found: Mutex<Vec<(u32, bool)>> = Mutex::new(Vec::new());
        run_scoped_workers(n_workers, 64 * 1024, || {
            let mut local = Vec::new();
            while !abort.load(AtomicOrdering::Relaxed) {
                let base = next_i.fetch_add(16, AtomicOrdering::Relaxed);
                if base >= scoped_dis.len() {
                    break;
                }
                for &di in &scoped_dis[base..(base + 16).min(scoped_dis.len())]
                {
                    match stat_one_dir(di) {
                        Ok(Some(hit)) => {
                            if n_changed.fetch_add(1, AtomicOrdering::Relaxed)
                                >= max_live_delta_dirs
                            {
                                abort.store(true, AtomicOrdering::Relaxed);
                                break;
                            }
                            local.push(hit);
                        }
                        Ok(None) => {}
                        Err(urgent) => {
                            if urgent {
                                urgent_abort
                                    .store(true, AtomicOrdering::Relaxed);
                            }
                            abort.store(true, AtomicOrdering::Relaxed);
                            break;
                        }
                    }
                }
            }
            if !local.is_empty() {
                found.lock().unwrap().extend(local);
            }
        });
        if abort.load(AtomicOrdering::Relaxed) {
            return Ok(bail_stale_files_zidx(
                &scoped.idx_root,
                urgent_abort.load(AtomicOrdering::Relaxed),
            ));
        }
        for (d, deleted) in found.into_inner().unwrap() {
            saw_deleted_entry |= deleted;
            changed_dir_indices.insert(d);
        }
    } else {
        for &di in &scoped_dis {
            match stat_one_dir(di) {
                Ok(Some((d, deleted))) => {
                    if changed_dir_indices.len() >= max_live_delta_dirs {
                        return Ok(bail_stale_files_zidx(
                            &scoped.idx_root,
                            false,
                        ));
                    }
                    saw_deleted_entry |= deleted;
                    changed_dir_indices.insert(d);
                }
                Ok(None) => {}
                Err(urgent) => {
                    return Ok(bail_stale_files_zidx(
                        &scoped.idx_root,
                        urgent,
                    ));
                }
            }
        }
    }

    if should_spawn_watcher
        && (args.index_mode() == IndexMode::Force
            || !super::should_skip_auto_scratch(&scoped.idx_root))
    {
        super::watch_daemon::spawn_background_watcher(&scoped.idx_root);
    }

    Ok(Some(VerifiedFilesRoot {
        user_root: user_root.to_path_buf(),
        scoped,
        root_dir,
        changed_dir_indices,
        saw_deleted_entry,
        scoped_dir_count,
        watcher_clean,
    }))
}

fn execute_verified_files_root(
    args: &HiArgs,
    vr: VerifiedFilesRoot,
    allow_stream_direct: bool,
    out_paths: &mut Vec<PathBuf>,
) -> anyhow::Result<Option<bool>> {
    let mut saw_deleted_entry = vr.saw_deleted_entry;
    let qsc = vr.query_scope(args);
    if !verify_scoped_files_meta(&qsc) {
        return Ok(None);
    }
    let Some(dir_spans) = qsc.sub_scoped_dir_spans() else {
        return Ok(None);
    };
    let idx = qsc.idx;
    let root_raw = vr.root_dir.raw();
    let dirs = idx.dirs();
    let num_files = idx.num_files();
    let max_fs = args.max_filesize();
    let globs_and_types_empty =
        args.effective_globs_empty() && args.types().is_empty();
    let exact_suffix_fast = args.exact_watcher_wildcard_suffixes().is_some();
    let has_whitelist_globs =
        !args.globs().is_empty() && args.globs().num_whitelists() > 0;
    let has_wl_skipped =
        has_whitelist_globs && qsc.has_any_whitelisted_skipped_file();
    let skip_hidden_dirs = !args.hidden() && !has_whitelist_globs;

    // Pre-resolve `changed_dir_indices` before streaming unchanged files to stdout so
    // any `-L` symlink fallback (`Ok(None)`) happens before emitting a single byte.
    let (mut pre_delta_paths, mut walked_emitted) =
        (Vec::new(), HashSet::new());
    if !vr.changed_dir_indices.is_empty() {
        let mut sorted_changed: Vec<u32> =
            vr.changed_dir_indices.iter().copied().collect();
        sorted_changed.sort_unstable();
        let Some(delta) = qsc.resolve_dirty_dirs_delta(
            root_raw,
            &sorted_changed,
            true,
            |local_rel, from_walk| {
                let disp = qsc.display_path(local_rel);
                if from_walk && has_wl_skipped {
                    walked_emitted.insert(disp.clone());
                }
                pre_delta_paths.push(disp);
                true
            },
        ) else {
            return Ok(None);
        };
        let struct_muts = usize::from(vr.saw_deleted_entry)
            + usize::from(delta.saw_new_subdir);
        if ((struct_muts > 0 && num_files <= 50_000)
            && !index_built_within_secs(&vr.scoped.idx_root, 30))
            || should_trigger_async_refresh(
                &vr.scoped.idx_root,
                num_files,
                delta.delta_files + struct_muts,
                vr.changed_dir_indices.len() + struct_muts,
            )
        {
            spawn_opportunistic_index_refresh(&vr.scoped.idx_root);
        }
    } else if vr.saw_deleted_entry
        && (num_files <= 50_000
            || should_trigger_async_refresh(
                &vr.scoped.idx_root,
                num_files,
                1,
                1,
            ))
        && !index_built_within_secs(&vr.scoped.idx_root, 30)
    {
        spawn_opportunistic_index_refresh(&vr.scoped.idx_root);
    }

    let use_parallel_slices = !globs_and_types_empty
        && max_fs.is_none()
        && !args.quit_after_match()
        && vr.scoped_dir_count >= 64
        && num_files >= 8_192;
    let collect_vec =
        !allow_stream_direct || args.sort_mode().is_some() || max_fs.is_some();
    if collect_vec && out_paths.capacity() == 0 {
        let cap = if qsc.sub_prefix.is_some() {
            (vr.scoped_dir_count * 16).clamp(64, 65_536)
        } else {
            num_files.min(65_536)
        };
        out_paths.reserve(cap);
    }

    let mut emitter = BufferedPathEmitter::new(args);
    let req_suffixes = args.required_basename_suffixes();

    if use_parallel_slices {
        let dir_ok = |di: usize, drec: &DiskDirRec| {
            (vr.changed_dir_indices.is_empty()
                || !vr.changed_dir_indices.contains(&(di as u32)))
                && matches!(
                    qsc.scoped_dir_local_rel(drec, skip_hidden_dirs),
                    Ok(Some(_))
                )
        };
        if !collect_vec && let Some(term) = emitter.raw_terminator {
            let byte_chunks = qsc.eval_parallel_glob_slice_chunks(
                8_192,
                true,
                true,
                false,
                dir_ok,
                |_fid, dir_base, name_str, disp, out: &mut Vec<u8>| {
                    let disp_bytes = os_raw_bytes(disp);
                    if !disp_bytes.is_empty() {
                        out.extend_from_slice(disp_bytes);
                    } else {
                        if !dir_base.is_empty() {
                            out.extend_from_slice(dir_base);
                            if !dir_base.ends_with(b"/") {
                                out.push(b'/');
                            }
                        }
                        out.extend_from_slice(name_str.as_bytes());
                    }
                    out.push(term);
                },
            );
            for ch in &byte_chunks {
                if !ch.is_empty() && !emitter.emit_raw(&[ch])? {
                    crate::telemetry::record_engine_path(
                        crate::telemetry::PATH_FILES_INDEXED,
                    );
                    return Ok(Some(true));
                }
            }
        } else {
            let path_chunks = qsc.eval_parallel_glob_slice_chunks(
                8_192,
                true,
                true,
                true,
                dir_ok,
                |_fid, _, _, disp, out: &mut Vec<PathBuf>| {
                    out.push(disp.to_path_buf())
                },
            );
            if collect_vec {
                for ch in path_chunks {
                    out_paths.extend(ch);
                }
            } else {
                for ch in &path_chunks {
                    for p in ch {
                        if !emitter.emit(p)? {
                            crate::telemetry::record_engine_path(
                                crate::telemetry::PATH_FILES_INDEXED,
                            );
                            return Ok(Some(true));
                        }
                    }
                }
            }
        }
    } else {
        let check_globs = !args.effective_globs_empty() && !exact_suffix_fast;
        let check_types = !args.types().is_empty() && !exact_suffix_fast;
        let mut dir_base = PathBuf::with_capacity(192);
        for range in dir_spans {
            for di in range {
                let drec = &dirs[di];
                if !vr.changed_dir_indices.is_empty()
                    && vr.changed_dir_indices.contains(&(di as u32))
                {
                    continue;
                }
                let Ok(Some(local_dir_rel)) =
                    qsc.scoped_dir_local_rel(drec, skip_hidden_dirs)
                else {
                    continue;
                };
                if check_globs
                    && !dir_allowed_by_globs(
                        args.globs(),
                        &vr.user_root,
                        qsc.has_implicit,
                        local_dir_rel,
                    )
                {
                    continue;
                }

                let dir_fd_guard = if max_fs.is_some() && drec.num_files > 0 {
                    let Some(g) = open_indexed_dir_guard(idx, root_raw, drec)
                    else {
                        return Ok(None);
                    };
                    g
                } else {
                    OwnedDirFd::empty()
                };

                qsc.push_dir_base(local_dir_rel, &mut dir_base);
                let base_len = dir_base.as_os_str().len();
                let start = drec.first_file as usize;
                let Some(dir_recs) = idx.dir_files(drec) else {
                    return Ok(None);
                };
                for (off_i, frec) in dir_recs.iter().enumerate() {
                    let Some(name_str) = qsc.rec_visible_name(
                        start + off_i,
                        frec,
                        req_suffixes,
                    ) else {
                        continue;
                    };
                    if let Some(limit) = max_fs {
                        let Some(name_cstr) = idx.rec_basename_cstr(frec)
                        else {
                            continue;
                        };
                        match dir_fd_guard.stat_entry_io(
                            name_cstr,
                            (frec.flags & FILE_FLAG_SYMLINK) != 0,
                        ) {
                            Ok(st) => {
                                if !st.is_reg() || st.size() > limit {
                                    continue;
                                }
                            }
                            Err(err)
                                if err.kind() == io::ErrorKind::NotFound =>
                            {
                                saw_deleted_entry = true;
                                continue;
                            }
                            Err(_) => {
                                return Ok(bail_stale_files_zidx(
                                    &vr.scoped.idx_root,
                                    false,
                                ));
                            }
                        }
                    }

                    if !check_globs {
                        if check_types
                            && args
                                .types()
                                .matched(Path::new(name_str), false)
                                .is_ignore()
                        {
                            continue;
                        }
                        if !collect_vec
                            && let Some(term) = emitter.raw_terminator
                        {
                            let dir = os_raw_bytes(&dir_base);
                            let sep: &[u8] =
                                if dir.is_empty() || dir.ends_with(b"/") {
                                    b""
                                } else {
                                    b"/"
                                };
                            if !emitter.emit_raw(&[
                                dir,
                                sep,
                                name_str.as_bytes(),
                                &[term],
                            ])? {
                                crate::telemetry::record_engine_path(
                                    crate::telemetry::PATH_FILES_INDEXED,
                                );
                                return Ok(Some(true));
                            }
                            continue;
                        }
                        dir_base.push(name_str);
                    } else {
                        dir_base.push(name_str);
                        if !super::zidx_scope::glob_or_type_allows_file(
                            &dir_base,
                            Path::new(name_str),
                            true,
                            args.globs(),
                            check_types,
                            args.types(),
                        ) {
                            truncate_path(&mut dir_base, base_len);
                            continue;
                        }
                    }
                    if collect_vec {
                        out_paths.push(dir_base.clone());
                    } else if !emitter.emit(&dir_base)? {
                        crate::telemetry::record_engine_path(
                            crate::telemetry::PATH_FILES_INDEXED,
                        );
                        return Ok(Some(true));
                    }
                    truncate_path(&mut dir_base, base_len);
                }
            }
        }
    }
    if saw_deleted_entry {
        spawn_opportunistic_index_refresh(&vr.scoped.idx_root);
    }

    let mut emit_late = |dp: &Path| -> anyhow::Result<bool> {
        if collect_vec {
            emitter.matched = true;
            out_paths.push(dp.to_path_buf());
            return Ok(true);
        }
        emitter.emit(dp)
    };
    let mut keep_going = true;
    if has_wl_skipped {
        let mut wl_err: Option<anyhow::Error> = None;
        qsc.collect_whitelisted_skipped_files(|_sf, disp| {
            if !keep_going
                || (!walked_emitted.is_empty()
                    && walked_emitted.contains(disp))
            {
                return;
            }
            match emit_late(disp) {
                Ok(cont) => keep_going = cont,
                Err(e) => {
                    keep_going = false;
                    wl_err = Some(e);
                }
            }
        });
        if let Some(e) = wl_err {
            return Err(e);
        }
    }
    for dp in &pre_delta_paths {
        if !keep_going {
            break;
        }
        keep_going = emit_late(dp)?;
    }
    if keep_going && vr.scoped.supplement_dot_git {
        keep_going = for_each_dot_git_supplement(
            args,
            &vr.scoped.idx_root,
            &vr.user_root,
            qsc.has_implicit,
            &mut emit_late,
        )?;
    }
    if !keep_going {
        crate::telemetry::record_engine_path(
            crate::telemetry::PATH_FILES_INDEXED,
        );
        return Ok(Some(true));
    }

    if !collect_vec {
        emitter.finish()?;
    }
    Ok(Some(emitter.matched))
}

/// Preorder path-segment comparator: orders segments ascending (or descending when `reverse`),
/// while always placing an ancestor directory immediately before its descendants.
#[inline]
pub(super) fn cmp_dir_preorder(a: &str, b: &str, reverse: bool) -> Ordering {
    let (ab, bb) = (a.as_bytes(), b.as_bytes());
    let i = ab
        .iter()
        .zip(bb)
        .position(|(x, y)| x != y)
        .unwrap_or(ab.len().min(bb.len()));
    // A segment boundary (`/` or end of string) sorts before any byte inside a segment.
    let seg_byte = |s: &[u8]| {
        s.get(i)
            .map_or(0u16, |&c| if c == b'/' { 0 } else { u16::from(c) + 1 })
    };
    match (ab.get(i), bb.get(i)) {
        (None, None) => Ordering::Equal,
        (None, Some(&c)) if c == b'/' || ab.is_empty() => Ordering::Less,
        (Some(&c), None) if c == b'/' || bb.is_empty() => Ordering::Greater,
        _ if reverse => seg_byte(bb).cmp(&seg_byte(ab)),
        _ => seg_byte(ab).cmp(&seg_byte(bb)),
    }
}

/// Visits files in `--sort path` order. `dirs` pairs every folder in scope with the caller's handle
/// for it, `names_in` adds a folder's visible file names in any order (`None` gives up), and `emit`
/// gets `(folder, name)` until it returns `false`.
pub(super) fn visit_files_by_path<'a, D: Copy>(
    dirs: &mut [(&'a str, D)],
    reverse: bool,
    mut names_in: impl FnMut(&'a str, D, &mut Vec<&'a str>) -> Option<()>,
    mut emit: impl FnMut(&'a str, &'a str) -> bool,
) -> Option<()> {
    /// A folder on the current path. Its unvisited names are stored last-first, so they pop in order.
    struct Open<'a> {
        dir: &'a str,
        names: Vec<&'a str>,
    }
    if reverse
        || !dirs.is_sorted_by(|a, b| {
            cmp_dir_preorder(a.0, b.0, false) != Ordering::Greater
        })
    {
        dirs.sort_unstable_by(|a, b| cmp_dir_preorder(a.0, b.0, reverse));
    }
    // With `until`, stops at the first name that belongs after the subfolder called that.
    let mut drain = |open: &mut Open<'a>, until: Option<&str>| {
        while let Some(&name) = open.names.last() {
            if until.is_some_and(|sub| {
                if reverse { name <= sub } else { name > sub }
            }) {
                break;
            }
            open.names.pop();
            if !emit(open.dir, name) {
                return false;
            }
        }
        true
    };
    let mut path: Vec<Open<'a>> = Vec::new();
    let mut spare: Vec<Vec<&'a str>> = Vec::new();
    for &(dir, handle) in dirs.iter() {
        while let Some(mut open) = path.pop_if(|open| {
            !open.dir.is_empty() && !is_rel_or_descendant(dir, open.dir)
        }) {
            if !drain(&mut open, None) {
                return Some(());
            }
            spare.push(open.names);
        }
        if let Some(parent) = path.last_mut() {
            let below = if parent.dir.is_empty() {
                dir
            } else {
                &dir[parent.dir.len() + 1..]
            };
            if !drain(parent, below.split('/').next()) {
                return Some(());
            }
        }
        let mut names = spare.pop().unwrap_or_default();
        names_in(dir, handle, &mut names)?;
        if !names.is_sorted() {
            names.sort_unstable();
        }
        if !reverse {
            names.reverse();
        }
        path.push(Open { dir, names });
    }
    while let Some(mut open) = path.pop() {
        if !drain(&mut open, None) {
            break;
        }
    }
    Some(())
}

fn try_stream_sorted_path_root(
    args: &HiArgs,
    vr: &VerifiedFilesRoot,
    reverse: bool,
) -> anyhow::Result<Option<bool>> {
    let qsc = vr.query_scope(args);
    if !verify_scoped_files_meta(&qsc) {
        return Ok(None);
    }
    let Some(dir_spans) = qsc.sub_scoped_dir_spans() else {
        return Ok(None);
    };
    let dirs = qsc.idx.dirs();
    let (check_globs, check_types) =
        (!args.effective_globs_empty(), !args.types().is_empty());
    let skip_hidden_dirs = !args.hidden() && !qsc.has_whitelist_globs();
    let req_suffixes = args.required_basename_suffixes();

    let mut scoped: Vec<(&str, &DiskDirRec)> =
        Vec::with_capacity(vr.scoped_dir_count);
    for range in dir_spans {
        for drec in &dirs[range] {
            if let Ok(Some(local_dir_rel)) =
                qsc.scoped_dir_local_rel(drec, skip_hidden_dirs)
                && (!check_globs
                    || dir_allowed_by_globs(
                        args.globs(),
                        &vr.user_root,
                        qsc.has_implicit,
                        local_dir_rel,
                    ))
            {
                scoped.push((local_dir_rel, drec));
            }
        }
    }

    let mut emitter = BufferedPathEmitter::new(args);
    let (mut check_buf, mut disp_buf) =
        (PathBuf::with_capacity(192), PathBuf::with_capacity(192));
    let (mut disp_dir, mut base_len) = (None, 0usize);
    let mut last_emit = Ok(true);
    let visited = visit_files_by_path(
        &mut scoped,
        reverse,
        |local_dir_rel, drec, names| {
            qsc.push_dir_base(local_dir_rel, &mut check_buf);
            let check_len = check_buf.as_os_str().len();
            let first = drec.first_file as usize;
            for (off_i, frec) in qsc.idx.dir_files(drec)?.iter().enumerate() {
                if let Some(name) =
                    qsc.rec_visible_name(first + off_i, frec, req_suffixes)
                    && qsc.file_passes_prechecked_dir(
                        name,
                        check_globs,
                        check_types,
                        check_len,
                        &mut check_buf,
                    )
                {
                    names.push(name);
                }
            }
            Some(())
        },
        |dir, name| {
            if disp_dir != Some(dir) {
                qsc.push_dir_base(dir, &mut disp_buf);
                (disp_dir, base_len) = (Some(dir), disp_buf.as_os_str().len());
            }
            disp_buf.push(name);
            last_emit = emitter.emit(&disp_buf);
            truncate_path(&mut disp_buf, base_len);
            matches!(last_emit, Ok(true))
        },
    );
    last_emit?;
    if visited.is_none() {
        return Ok(None);
    }
    emitter.finish()?;
    Ok(Some(emitter.matched))
}

#[derive(Clone, Copy)]
pub(super) struct CompactStampedFile {
    pub(super) sec: i64,
    pub(super) nsec: i32,
    pub(super) dir_idx: u32,
    pub(super) name_off: u32,
    pub(super) name_len: u32,
}

impl CompactStampedFile {
    /// `frec` of folder number `dir_idx`, dated `ts` or else by its indexed modification time.
    #[inline]
    pub(super) fn new(
        dir_idx: u32,
        frec: &DiskFileRec,
        ts: Option<(i64, i32)>,
    ) -> Self {
        let (sec, nsec) =
            ts.unwrap_or((frec.mtime_sec, frec.mtime_nsec as i32));
        Self {
            sec,
            nsec,
            dir_idx,
            name_off: frec.name_off,
            name_len: frec.name_len,
        }
    }

    #[inline]
    pub(super) fn ts_opt(&self) -> Option<(i64, i32)> {
        (self.nsec >= 0).then_some((self.sec, self.nsec))
    }
}

fn build_compact_readdir_map_at(
    idx: &LoadedIndex,
    root_raw: RawRootDir<'_>,
    drec: &DiskDirRec,
) -> FxHashMap<(u64, u32), u32> {
    let mut m: FxHashMap<(u64, u32), u32> =
        FxHashMap::with_capacity_and_hasher(
            (drec.num_files as usize) + 8,
            Default::default(),
        );
    let Some(dfd) = open_indexed_dir_guard(idx, root_raw, drec) else {
        return m;
    };
    let mut pos = 0usize;
    let _ = dfd.for_each_entry_bytes(|bytes, _| {
        m.insert(
            compact_name_key(bytes),
            pos.min((u32::MAX - 4) as usize) as u32,
        );
        pos += 1;
        std::ops::ControlFlow::Continue::<()>(())
    });
    m
}

pub(super) fn break_compact_ties_bounded(
    max_threads: usize,
    max_needed_dirs: usize,
    idx: &LoadedIndex,
    dirs: &[DiskDirRec],
    root_raw: RawRootDir<'_>,
    sub_prefix: Option<&str>,
    stamped: &mut [CompactStampedFile],
) -> bool {
    if !stamped.windows(2).any(|w| w[0].ts_opt() == w[1].ts_opt()) {
        return true;
    }
    let root_rel = sub_prefix.unwrap_or("");
    let Ok(root_di) = dirs.binary_search_by(|d| {
        idx.str_at(d.rel_off, d.rel_len()).unwrap_or("").cmp(root_rel)
    }) else {
        return false;
    };
    let mut need_dir = vec![false; dirs.len()];
    let mut parent_of = vec![u32::MAX; dirs.len()];
    let mut i = 0usize;
    while i < stamped.len() {
        let mut j = i + 1;
        while j < stamped.len() && stamped[j].ts_opt() == stamped[i].ts_opt() {
            j += 1;
        }
        if j - i > 1 {
            for ent in &stamped[i..j] {
                need_dir[ent.dir_idx as usize] = true;
            }
        }
        i = j;
    }
    for di in ((root_di + 1)..dirs.len()).rev() {
        if !need_dir[di] {
            continue;
        }
        let Some(dr) = idx.str_at(dirs[di].rel_off, dirs[di].rel_len()) else {
            return false;
        };
        let p_rel = dr.rsplit_once('/').map_or("", |(p, _)| p);
        let Ok(p_di) = dirs[..di].binary_search_by(|d| {
            idx.str_at(d.rel_off, d.rel_len()).unwrap_or("").cmp(p_rel)
        }) else {
            return false;
        };
        parent_of[di] = p_di as u32;
        need_dir[p_di] = true;
    }

    let mut di_to_slot = vec![u32::MAX; dirs.len()];
    let mut needed_dis = Vec::new();
    for (di, &need) in need_dir.iter().enumerate().skip(root_di) {
        if need {
            di_to_slot[di] = needed_dis.len() as u32;
            needed_dis.push(di as u32);
        }
    }
    if needed_dis.len() > max_needed_dirs {
        return false;
    }
    let mut maps: Vec<FxHashMap<(u64, u32), u32>> =
        (0..needed_dis.len()).map(|_| FxHashMap::default()).collect();
    let nthreads =
        max_threads.min(16).min(needed_dis.len().div_ceil(16).max(1));
    if nthreads <= 1 {
        for (slot, &di) in needed_dis.iter().enumerate() {
            maps[slot] = build_compact_readdir_map_at(
                idx,
                root_raw,
                &dirs[di as usize],
            );
        }
    } else {
        let chunk_sz = needed_dis.len().div_ceil(nthreads).max(1);
        std::thread::scope(|s| {
            for (dis_chunk, maps_chunk) in
                needed_dis.chunks(chunk_sz).zip(maps.chunks_mut(chunk_sz))
            {
                s.spawn(move || {
                    for (&di, out_m) in
                        dis_chunk.iter().zip(maps_chunk.iter_mut())
                    {
                        *out_m = build_compact_readdir_map_at(
                            idx,
                            root_raw,
                            &dirs[di as usize],
                        );
                    }
                });
            }
        });
    }

    let mut dir_prefixes: Vec<Vec<u32>> = Vec::with_capacity(needed_dis.len());
    for &di_u32 in &needed_dis {
        let di = di_u32 as usize;
        if di == root_di {
            dir_prefixes.push(Vec::new());
        } else {
            let p_slot = di_to_slot[parent_of[di] as usize] as usize;
            let Some(dr) = idx.str_at(dirs[di].rel_off, dirs[di].rel_len())
            else {
                return false;
            };
            let base = dr.rsplit_once('/').map_or(dr, |(_, b)| b);
            let r = maps[p_slot]
                .get(&compact_name_key(base.as_bytes()))
                .copied()
                .unwrap_or(u32::MAX);
            let mut v = Vec::with_capacity(dir_prefixes[p_slot].len() + 1);
            v.extend_from_slice(&dir_prefixes[p_slot]);
            v.push(r);
            dir_prefixes.push(v);
        }
    }

    let mut scratch: Vec<(u32, CompactStampedFile)> = Vec::new();
    let mut i = 0usize;
    while i < stamped.len() {
        let mut j = i + 1;
        while j < stamped.len() && stamped[j].ts_opt() == stamped[i].ts_opt() {
            j += 1;
        }
        if j - i > 1 {
            scratch.clear();
            scratch.reserve(j - i);
            for &ent in &stamped[i..j] {
                let slot = di_to_slot[ent.dir_idx as usize] as usize;
                let Some(nm) = idx.str_at(ent.name_off, ent.name_len) else {
                    return false;
                };
                let r = maps[slot]
                    .get(&compact_name_key(nm.as_bytes()))
                    .copied()
                    .unwrap_or(u32::MAX);
                scratch.push((r, ent));
            }
            scratch.sort_unstable_by(|&(ra, ea), &(rb, eb)| {
                let sa = di_to_slot[ea.dir_idx as usize] as usize;
                let sb = di_to_slot[eb.dir_idx as usize] as usize;
                cmp_ext_ranks(&dir_prefixes[sa], ra, &dir_prefixes[sb], rb)
                    .then_with(|| {
                        ea.dir_idx.cmp(&eb.dir_idx).then_with(|| {
                            let na = idx
                                .str_at(ea.name_off, ea.name_len)
                                .unwrap_or("");
                            let nb = idx
                                .str_at(eb.name_off, eb.name_len)
                                .unwrap_or("");
                            na.as_bytes().cmp(nb.as_bytes())
                        })
                    })
            });
            for (dst, &(_, ent)) in
                stamped[i..j].iter_mut().zip(scratch.iter())
            {
                *dst = ent;
            }
        }
        i = j;
    }
    true
}

/// Visits `stamped` in time order as `(folder below sub_prefix, name)` until `emit` returns `false`.
/// `None` when settling the order of equal times takes reading more than `max_tie_dirs` folders.
#[allow(clippy::too_many_arguments)]
pub(super) fn visit_files_by_time(
    idx: &LoadedIndex,
    root_raw: RawRootDir<'_>,
    sub_prefix: Option<&str>,
    max_threads: usize,
    max_tie_dirs: usize,
    reverse: bool,
    mut stamped: Vec<CompactStampedFile>,
    mut emit: impl FnMut(&str, &str) -> bool,
) -> Option<()> {
    let dirs = idx.dirs();
    stamped.sort_unstable_by(|a, b| {
        cmp_ts_only(&a.ts_opt(), &b.ts_opt(), reverse)
    });
    if !break_compact_ties_bounded(
        max_threads,
        max_tie_dirs,
        idx,
        dirs,
        root_raw,
        sub_prefix,
        &mut stamped,
    ) {
        return None;
    }
    for ent in &stamped {
        let drec = &dirs[ent.dir_idx as usize];
        let dir = rel_within_sub(
            idx.str_at(drec.rel_off, drec.rel_len())?,
            sub_prefix,
        )?;
        if !emit(dir, idx.str_at(ent.name_off, ent.name_len)?) {
            break;
        }
    }
    Some(())
}

fn execute_compact_time_sort_root(
    args: &HiArgs,
    vr: &VerifiedFilesRoot,
    kind: SortModeKind,
    reverse: bool,
) -> anyhow::Result<Option<bool>> {
    let qsc = vr.query_scope(args);
    if !verify_scoped_files_meta(&qsc) {
        return Ok(None);
    }
    let Some(dir_spans) = qsc.sub_scoped_dir_spans() else {
        return Ok(None);
    };
    let idx = qsc.idx;
    let dirs = idx.dirs();
    let root_raw = vr.root_dir.raw();
    let check_globs = !args.effective_globs_empty();
    let check_types = !args.types().is_empty();
    let skip_hidden_dirs = !args.hidden() && !qsc.has_whitelist_globs();
    let req_suffixes = args.required_basename_suffixes();
    let trust_indexed_mtime = vr.watcher_clean
        && matches!(kind, SortModeKind::LastModified)
        && !args.follow();

    let scoped_dis: Vec<usize> = dir_spans
        .into_iter()
        .flatten()
        .filter(|&di| dirs[di].num_files > 0)
        .collect();
    let init_cap = if check_globs || check_types || qsc.sub_prefix.is_some() {
        1_024
    } else {
        idx.num_files().min(65_536)
    };
    let stamp_dirs = |batch: &[usize],
                      stamped: &mut Vec<CompactStampedFile>|
     -> bool {
        let mut disp_buf =
            PathBuf::with_capacity(if check_globs { 192 } else { 0 });
        for &di in batch {
            let drec = &dirs[di];
            let Ok(Some(local_dir_rel)) =
                qsc.scoped_dir_local_rel(drec, skip_hidden_dirs)
            else {
                continue;
            };
            if check_globs
                && !dir_allowed_by_globs(
                    args.globs(),
                    &vr.user_root,
                    qsc.has_implicit,
                    local_dir_rel,
                )
            {
                continue;
            }
            if check_globs {
                qsc.push_dir_base(local_dir_rel, &mut disp_buf);
            }
            let base_len = disp_buf.as_os_str().len();

            let dir_fd_guard = if trust_indexed_mtime {
                OwnedDirFd::empty()
            } else {
                let Some(g) = open_indexed_dir_guard(idx, root_raw, drec)
                else {
                    return false;
                };
                g
            };

            let start = drec.first_file as usize;
            let Some(dir_recs) = idx.dir_files(drec) else {
                return false;
            };
            for (off_i, frec) in dir_recs.iter().enumerate() {
                let Some(name_str) =
                    qsc.rec_visible_name(start + off_i, frec, req_suffixes)
                else {
                    continue;
                };
                if !qsc.file_passes_prechecked_dir(
                    name_str,
                    check_globs,
                    check_types,
                    base_len,
                    &mut disp_buf,
                ) {
                    continue;
                }
                let ts = if trust_indexed_mtime {
                    None
                } else {
                    let Some(name_cstr) = idx.rec_basename_cstr(frec) else {
                        continue;
                    };
                    Some(
                        dir_fd_guard
                            .stat_entry(name_cstr, true)
                            .map_or((0, -1), |st| st.sort_ts(kind)),
                    )
                };
                stamped.push(CompactStampedFile::new(di as u32, frec, ts));
            }
        }
        true
    };

    const DIRS_PER_BATCH: usize = 32;
    let mut stamped = Vec::with_capacity(init_cap);
    let n_workers = args
        .intra_file_threads()
        .clamp(1, 8)
        .min(scoped_dis.len().div_ceil(DIRS_PER_BATCH).max(1));
    if trust_indexed_mtime || n_workers == 1 || scoped_dis.len() < 64 {
        if !stamp_dirs(&scoped_dis, &mut stamped) {
            return Ok(None);
        }
    } else {
        // One `fstatat` per file dominates here; the sort below makes the merge order irrelevant.
        let (next, failed) = (AtomicUsize::new(0), AtomicBool::new(false));
        let merged = Mutex::new(&mut stamped);
        run_scoped_workers(n_workers, 256 * 1024, || {
            let mut local = Vec::new();
            while !failed.load(AtomicOrdering::Relaxed) {
                let start =
                    next.fetch_add(DIRS_PER_BATCH, AtomicOrdering::Relaxed);
                if start >= scoped_dis.len() {
                    break;
                }
                if !stamp_dirs(
                    &scoped_dis[start
                        ..(start + DIRS_PER_BATCH).min(scoped_dis.len())],
                    &mut local,
                ) {
                    failed.store(true, AtomicOrdering::Relaxed);
                }
            }
            merged.lock().unwrap().append(&mut local);
        });
        if failed.into_inner() {
            return Ok(None);
        }
    }

    let mut emitter = BufferedPathEmitter::new(args);
    let raw_pref: Option<(u8, String)> =
        emitter.raw_terminator.and_then(|term| {
            if qsc.has_implicit || qsc.user_root.as_os_str().is_empty() {
                return Some((term, String::new()));
            }
            let s = qsc.user_root.to_str()?;
            Some((
                term,
                if s.ends_with('/') { s.to_owned() } else { format!("{s}/") },
            ))
        });
    let mut disp_buf = PathBuf::with_capacity(192);
    let mut last_emit = Ok(true);
    let max_threads = args.intra_file_threads().min(16);
    let visited = visit_files_by_time(
        idx,
        root_raw,
        qsc.sub_prefix,
        max_threads,
        usize::MAX,
        reverse,
        stamped,
        |dir, name| {
            last_emit = if let Some((term, pref)) = &raw_pref {
                let sep: &[u8] = if dir.is_empty() { b"" } else { b"/" };
                emitter.emit_raw(&[
                    pref.as_bytes(),
                    dir.as_bytes(),
                    sep,
                    name.as_bytes(),
                    &[*term],
                ])
            } else {
                qsc.push_dir_base(dir, &mut disp_buf);
                disp_buf.push(name);
                emitter.emit(&disp_buf)
            };
            matches!(last_emit, Ok(true))
        },
    );
    last_emit?;
    if visited.is_none() {
        return Ok(None);
    }
    emitter.finish()?;
    Ok(Some(emitter.matched))
}
