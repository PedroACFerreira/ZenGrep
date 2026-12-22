use std::{
    cmp::Ordering,
    collections::{HashMap, HashSet},
    ffi::OsStr,
    fs::{self, File},
    io,
    os::{fd::AsRawFd, unix::ffi::OsStrExt},
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicUsize, Ordering as AtomicOrdering},
    },
    time::SystemTime,
};

use crate::flags::{SortModeKind, cmp_ts_only, extract_sort_timestamp};

use super::{
    DiskDirRec, DiskFileRec, FILE_FLAG_SYMLINK, FxHashMap,
    HDR_FLAG_NO_MULTI_HARDLINK, HiArgs, IndexMode, IndexTarget, LoadedIndex, OwnedDirFd,
    CachedRepoState, QueryScope, build_index_for_root, for_each_dot_git_supplement,
    dir_has_untracked_ignore_or_nested_git, dir_rel_cptr, dir_stat_is_rx, fstatat_dir,
    promote_to_enclosing_git_root, rel_within_sub, resolve_and_gate_root_scope,
    resolve_index_for_target_cached, should_trigger_async_refresh,
    spawn_background_index_build,
    zidx_scope::{ScopedTargetIndex, dir_allowed_by_globs, is_rel_or_descendant, truncate_path},
    zidx_vfs::{ParentDirFd, open_indexed_dir_guard, run_scoped_workers},
};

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
        let raw_terminator = args.raw_path_terminator().filter(|_| !printer.get_mut().supports_color());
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
        if !self.can_batch || self.printer.get_mut().as_slice().len() >= 64 * 1024 {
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
            let buf = self.printer.get_mut();
            let _ = io::Write::write_all(buf, path.as_os_str().as_bytes());
            let _ = io::Write::write_all(buf, &[term]);
        } else if let Err(err) = self.printer.write(path) {
            return self.handle_err(err);
        }
        self.flush_if_needed()
    }

    #[inline]
    fn emit_raw_dir_and_name(&mut self, dir_base: &[u8], name: &[u8], term: u8) -> anyhow::Result<bool> {
        self.matched = true;
        if self.quit_after_match {
            self.done_early = true;
            return Ok(false);
        }
        let buf = self.printer.get_mut();
        if !dir_base.is_empty() {
            let _ = io::Write::write_all(buf, dir_base);
            if !dir_base.ends_with(b"/") {
                let _ = io::Write::write_all(buf, b"/");
            }
        }
        let _ = io::Write::write_all(buf, name);
        let _ = io::Write::write_all(buf, &[term]);
        self.flush_if_needed()
    }

    #[inline]
    fn emit_raw_chunk(&mut self, chunk: &[u8]) -> anyhow::Result<bool> {
        if chunk.is_empty() {
            return Ok(true);
        }
        self.matched = true;
        let _ = io::Write::write_all(self.printer.get_mut(), chunk);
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

    fn flush_best_effort(&mut self) {
        if !self.printer.get_mut().as_slice().is_empty() {
            let _ = self.bufwtr.print(self.printer.get_mut());
            self.printer.get_mut().clear();
        }
    }
}

#[inline]
fn compact_name_key(bytes: &[u8]) -> (u64, u32) {
    (ignore::gitignore::fnv64_bytes(bytes), bytes.len() as u32)
}

fn build_compact_readdir_map(abs_dir: &Path) -> FxHashMap<(u64, u32), u32> {
    let mut m: FxHashMap<(u64, u32), u32> = FxHashMap::default();
    let Ok(dir_file) = File::open(abs_dir) else { return m };
    let mut idx = 0usize;
    let _ = super::zidx_vfs::for_each_dir_entry_fd(dir_file.as_raw_fd(), |cname, _| {
        m.insert(compact_name_key(cname.to_bytes()), idx.min((u32::MAX - 4) as usize) as u32);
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
    let mut cache: HashMap<PathBuf, FxHashMap<(u64, u32), u32>> = HashMap::new();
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
                (step_of(ent), compute_readdir_rank_key(&p, cwd, &mut cache), p)
            });
        }
        i = j;
    }
}

fn read_path_timestamp(p: &Path, cwd: &Path, kind: SortModeKind) -> Option<SystemTime> {
    let res = if p.is_absolute() { fs::metadata(p) } else { fs::metadata(cwd.join(p)) };
    res.and_then(|m| extract_sort_timestamp(&m, kind)).ok()
}

#[inline]
fn libc_sort_ts(st: &libc::stat, kind: SortModeKind) -> (i64, i32) {
    match kind {
        SortModeKind::LastModified => (i64::from(st.st_mtime), st.st_mtime_nsec as i32),
        SortModeKind::LastAccessed => (i64::from(st.st_atime), st.st_atime_nsec as i32),
        SortModeKind::Created | SortModeKind::Path => unreachable!(),
    }
}

#[inline]
fn stat_path_sec_nsec(
    cache: &mut ParentDirFd,
    p: &Path,
    cwd: &Path,
    cwd_fd: libc::c_int,
    kind: SortModeKind,
) -> Option<(i64, i32)> {
    let bytes = p.as_os_str().as_bytes();
    if bytes == b"." || bytes == b".." || (cwd_fd < 0 && !bytes.starts_with(b"/")) {
        let d = read_path_timestamp(p, cwd, kind)?.duration_since(SystemTime::UNIX_EPOCH).ok()?;
        return Some((d.as_secs() as i64, d.subsec_nanos() as i32));
    }
    cache.fstatat(p).map(|st| libc_sort_ts(&st, kind))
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
        let chunks: Vec<&[PathBuf]> = out_paths.chunks(out_paths.len().div_ceil(n_workers)).collect();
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
    let mut stamped: Vec<(PathBuf, Option<T>, u16)> = std::mem::take(out_paths)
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
    if matches!(kind, SortModeKind::LastModified | SortModeKind::LastAccessed) {
        let cwd_file = File::open(cwd).ok();
        let cwd_fd = cwd_file.as_ref().map_or(-1, |f| f.as_raw_fd());
        sort_paths_with_stamper(out_paths, step_ids, cwd, reverse, n_workers, |chunk| {
            let mut cache = ParentDirFd::new(cwd_fd);
            chunk.iter().map(|p| stat_path_sec_nsec(&mut cache, p, cwd, cwd_fd, kind)).collect()
        });
        return;
    }
    sort_paths_with_stamper(out_paths, step_ids, cwd, reverse, n_workers, |chunk| {
        chunk.iter().map(|p| read_path_timestamp(p, cwd, kind)).collect()
    });
}

/// Bulk-loads the file table and name pool in one checksummed read each, so every later
/// per-directory lookup is served from memory.
fn verify_files_meta_spans(idx: &LoadedIndex) -> bool {
    idx.try_files().is_some() && idx.try_pool().is_some()
}

struct VerifiedFilesRoot {
    user_root: PathBuf,
    scoped: ScopedTargetIndex,
    root_dir_file: Arc<File>,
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
pub(crate) fn try_files_indexed(args: &HiArgs) -> anyhow::Result<Option<bool>> {
    let Some(targets) = args.eligible_files_index_targets() else { return Ok(None) };
    if super::zidx_codec::global_excludes_follow_cwd(args.cwd(), targets) {
        crate::telemetry::record_index_miss(crate::telemetry::MISS_IGNORE_FILE);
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
        if emitter.can_batch && let Some(term) = emitter.raw_terminator {
            let mut replies = Vec::with_capacity(targets.len());
            let mut all_ok = true;
            for t in targets {
                let IndexTarget::Dir { user_root, canon_root } = t else { unreachable!() };
                match super::watch_daemon::try_direct_watcher_files(args, user_root, canon_root, term) {
                    Some(r) => replies.push(r),
                    None => {
                        all_ok = false;
                        break;
                    }
                }
            }
            if all_ok {
                let mut any_nonempty = false;
                for reply in &replies {
                    let payload = &reply[9..];
                    if !payload.is_empty() {
                        any_nonempty = true;
                    }
                    for chunk in payload.chunks(64 * 1024) {
                        if !emitter.emit_raw_chunk(chunk)? {
                            break;
                        }
                    }
                    if emitter.done_early {
                        break;
                    }
                }
                if !emitter.done_early {
                    emitter.finish()?;
                }
                crate::telemetry::record_engine_path(crate::telemetry::PATH_FILES_INDEXED);
                return Ok(Some(any_nonempty));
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
                verified_steps.push(VerifiedFilesStep::ExplicitFile(user_path.clone()));
            }
            IndexTarget::Dir { user_root, canon_root } => {
                let Some(vroot) =
                    verify_files_root_plan(args, user_root, canon_root, &mut cached_idx, &mut cached_repo)?
                else {
                    return Ok(None);
                };
                verified_steps.push(VerifiedFilesStep::Dir(vroot));
            }
        }
    }

    let has_whitelist_globs = !args.globs().is_empty() && args.globs().num_whitelists() > 0;
    let no_wl_skipped = !has_whitelist_globs
        || verified_steps.iter().all(|st| {
            matches!(st, VerifiedFilesStep::Dir(vr) if !vr.query_scope(args).has_any_whitelisted_skipped_file())
        });
    if !has_explicit_files && args.max_filesize().is_none() {
        if args.sort_mode().is_none() {
            return stream_all_dir_steps(args, verified_steps, |vr| {
                execute_verified_files_root(args, vr, true, &mut Vec::new())
            });
        }
        if no_wl_skipped {
            if let Some((SortModeKind::Path, reverse)) = args.sort_mode() {
                if (verified_steps.len() == 1 || !reverse)
                    && verified_steps.iter().all(|st| {
                        matches!(
                            st,
                            VerifiedFilesStep::Dir(vr)
                                if vr.changed_dir_indices.is_empty()
                                    && !vr.scoped.supplement_dot_git
                                    && verify_files_root_merkle_and_depth(vr)
                        )
                    })
                {
                    return stream_all_dir_steps(args, verified_steps, |vr| {
                        try_stream_sorted_path_root(args, &vr, reverse)
                    });
                }
            } else if verified_steps.len() == 1
                && matches!(args.sort_mode(), Some((SortModeKind::LastModified | SortModeKind::LastAccessed, _)))
                && let VerifiedFilesStep::Dir(ref vr) = verified_steps[0]
                && vr.changed_dir_indices.is_empty()
                && !vr.scoped.supplement_dot_git
            {
                let (kind, reverse) = args.sort_mode().unwrap();
                if let Some(m) = execute_compact_time_sort_root(args, vr, kind, reverse)? {
                    crate::telemetry::record_engine_path(crate::telemetry::PATH_FILES_INDEXED);
                    return Ok(Some(m));
                }
            }
        }
    }

    let per_root_asc_sort =
        verified_steps.len() > 1 && matches!(args.sort_mode(), Some((SortModeKind::Path, false)));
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
                if execute_verified_files_root(args, vr, false, &mut all_out_paths)?.is_none() {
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
        if !per_root_asc_sort
            && let Some((kind, reverse)) = args.sort_mode()
        {
            let n_workers = 16.min(args.intra_file_threads().max(1)).max(1);
            sort_path_vec_by_mode(&mut all_out_paths, &step_ids, args.cwd(), kind, reverse, n_workers);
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
fn bail_stale_files_zidx<T>(idx_root: &Path) -> Option<T> {
    crate::telemetry::record_index_miss(crate::telemetry::MISS_STALE_ZIDX);
    spawn_background_index_build(idx_root);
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
        && resolve_index_for_target_cached(canon_root, args.hidden(), cached_idx).is_none()
    {
        let build_target = promote_to_enclosing_git_root(canon_root);
        build_index_for_root(&build_target, args.intra_file_threads())?;
        *cached_idx = None;
        *cached_repo = None;
    }

    let Some(scoped) = resolve_and_gate_root_scope(args, user_root, canon_root, cached_idx) else {
        return Ok(None);
    };
    let qsc = scoped.query_scope(args, user_root);

    let Some(repo_state) = CachedRepoState::get_or_verify(cached_repo, &scoped.idx, &scoped.idx_root, || Some((Vec::new(), false)))
    else {
        return Ok(None);
    };
    let root_fd = repo_state.root_dir_file.as_raw_fd();
    let root_dir_file = Arc::clone(&repo_state.root_dir_file);
    let known_ig_rels = &repo_state.known_ig_rels;

    const MAX_LIVE_DELTA_DIRS: usize = 128;
    let skip_hidden_dirs =
        !args.hidden() && (args.globs().is_empty() || args.globs().num_whitelists() == 0);

    let mut changed_dir_indices = HashSet::new();
    let (mut saw_deleted_entry, mut scoped_dir_count) = (false, 0usize);
    let (mut watcher_clean, mut watcher_dirty, mut should_spawn_watcher) = (false, None, false);
    if args.watch_enabled()
        && !args.follow()
        && (scoped.idx.hdr.flags & HDR_FLAG_NO_MULTI_HARDLINK) != 0
    {
        match super::watch_daemon::query_repo_status(&scoped.idx_root, &scoped.idx) {
            super::watch_daemon::WatchStatus::Clean => watcher_clean = true,
            super::watch_daemon::WatchStatus::DirtyDirs(dirty) if dirty.len() <= MAX_LIVE_DELTA_DIRS => {
                watcher_dirty = Some(dirty);
            }
            super::watch_daemon::WatchStatus::DirtyDirs(_) => {}
            super::watch_daemon::WatchStatus::Fallback { should_spawn } => {
                should_spawn_watcher = should_spawn;
            }
        }
    }
    if !watcher_clean && !qsc.verify_ancestors_and_symlinks(known_ig_rels, skip_hidden_dirs) {
        return Ok(None);
    }

    let dirs = scoped.idx.dirs();
    let need_full_stat = !watcher_clean && watcher_dirty.is_none();
    let mut scoped_dis = Vec::with_capacity(if need_full_stat { dirs.len() } else { 0 });
    for (di, drec) in dirs.iter().enumerate() {
        let Ok(local_opt) = qsc.scoped_dir_local_rel(drec, skip_hidden_dirs) else {
            return Ok(None);
        };
        if local_opt.is_some() {
            scoped_dir_count += 1;
            if need_full_stat {
                scoped_dis.push(di as u32);
            }
        }
    }

    let stat_one_dir = |di: u32| -> Result<Option<(u32, bool)>, ()> {
        let drec = dirs.get(di as usize).ok_or(())?;
        let dr = scoped.idx.str_at(drec.rel_off, drec.rel_len()).ok_or(())?;
        let dir_cptr = dir_rel_cptr(&scoped.idx, drec).ok_or(())?;
        let st = match fstatat_dir(root_fd, dir_cptr, drec.is_follow_only()) {
            Ok(st) => st,
            Err(err)
                if err.raw_os_error() == Some(libc::ENOENT)
                    && drec.rel_len() > 0
                    && !drec.is_follow_only()
                    && Some(dr) != scoped.sub_prefix.as_deref() =>
            {
                return Ok(Some((di, true)));
            }
            Err(_) => return Err(()),
        };
        if !dir_stat_is_rx(root_fd, dir_cptr, &st) {
            return Err(());
        }
        if !drec.matches_libc_dir(&st) {
            let dfd = open_indexed_dir_guard(&scoped.idx, root_fd, drec).ok_or(())?;
            if dir_has_untracked_ignore_or_nested_git(
                &scoped.idx,
                &scoped.idx_root,
                dr,
                Some(dfd.raw()),
                known_ig_rels,
            ) {
                return Err(());
            }
            return Ok(Some((di, false)));
        }
        Ok(None)
    };

    if let Some(dirty) = watcher_dirty {
        for di in dirty {
            let Some(drec) = dirs.get(di as usize) else { return Ok(None) };
            let Ok(local_opt) = qsc.scoped_dir_local_rel(drec, skip_hidden_dirs) else { return Ok(None) };
            if local_opt.is_some() {
                scoped_dis.push(di);
            }
        }
    }
    if scoped_dis.len() >= 256 {
        let max_t = args.intra_file_threads().max(args.threads()).max(1);
        let n_workers = (scoped_dis.len() / 256).clamp(2, 8).min(max_t);
        let (abort, next_i, n_changed) = (AtomicBool::new(false), AtomicUsize::new(0), AtomicUsize::new(0));
        let found: Mutex<Vec<(u32, bool)>> = Mutex::new(Vec::new());
        run_scoped_workers(n_workers, 64 * 1024, || {
            let mut local = Vec::new();
            while !abort.load(AtomicOrdering::Relaxed) {
                let base = next_i.fetch_add(16, AtomicOrdering::Relaxed);
                if base >= scoped_dis.len() {
                    break;
                }
                for &di in &scoped_dis[base..(base + 16).min(scoped_dis.len())] {
                    match stat_one_dir(di) {
                        Ok(Some(hit)) => {
                            if n_changed.fetch_add(1, AtomicOrdering::Relaxed) >= MAX_LIVE_DELTA_DIRS {
                                abort.store(true, AtomicOrdering::Relaxed);
                                break;
                            }
                            local.push(hit);
                        }
                        Ok(None) => {}
                        Err(()) => {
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
            return Ok(bail_stale_files_zidx(&scoped.idx_root));
        }
        for (d, deleted) in found.into_inner().unwrap() {
            saw_deleted_entry |= deleted;
            changed_dir_indices.insert(d);
        }
    } else {
        for &di in &scoped_dis {
            match stat_one_dir(di) {
                Ok(Some((d, deleted))) => {
                    if changed_dir_indices.len() >= MAX_LIVE_DELTA_DIRS {
                        return Ok(bail_stale_files_zidx(&scoped.idx_root));
                    }
                    saw_deleted_entry |= deleted;
                    changed_dir_indices.insert(d);
                }
                Ok(None) => {}
                Err(()) => return Ok(bail_stale_files_zidx(&scoped.idx_root)),
            }
        }
    }

    if args.max_depth().is_some() && (!changed_dir_indices.is_empty() || saw_deleted_entry) {
        return Ok(bail_stale_files_zidx(&scoped.idx_root));
    }

    if should_spawn_watcher {
        super::watch_daemon::spawn_background_watcher(&scoped.idx_root);
    }

    Ok(Some(VerifiedFilesRoot {
        user_root: user_root.to_path_buf(),
        scoped,
        root_dir_file,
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
    let Some(all_files) = vr.scoped.idx.try_files().filter(|_| vr.scoped.idx.try_pool().is_some()) else {
        return Ok(None);
    };
    let mut saw_deleted_entry = vr.saw_deleted_entry;
    let qsc = vr.query_scope(args);
    let idx = qsc.idx;
    let root_fd = vr.root_dir_file.as_raw_fd();
    let dirs = idx.dirs();
    let num_files = idx.num_files();
    let max_fs = args.max_filesize();
    let globs_and_types_empty = args.effective_globs_empty() && args.types().is_empty();
    let exact_suffix_fast = args.exact_watcher_wildcard_suffixes().is_some();
    let has_whitelist_globs = !args.globs().is_empty() && args.globs().num_whitelists() > 0;
    let has_wl_skipped = has_whitelist_globs && qsc.has_any_whitelisted_skipped_file();
    let skip_hidden_dirs = !args.hidden() && !has_whitelist_globs;

    // Pre-resolve `changed_dir_indices` before streaming unchanged files to stdout so
    // any `-L` symlink fallback (`Ok(None)`) happens before emitting a single byte.
    let (mut pre_delta_paths, mut walked_emitted) = (Vec::new(), HashSet::new());
    if !vr.changed_dir_indices.is_empty() {
        let mut sorted_changed: Vec<u32> = vr.changed_dir_indices.iter().copied().collect();
        sorted_changed.sort_unstable();
        let Some(delta) = qsc.resolve_dirty_dirs_delta(root_fd, &sorted_changed, true, |local_rel, from_walk| {
            let disp = qsc.display_path(local_rel);
            if from_walk && has_wl_skipped {
                walked_emitted.insert(disp.clone());
            }
            pre_delta_paths.push(disp);
            true
        }) else {
            return Ok(None);
        };
        if vr.saw_deleted_entry
            || delta.saw_new_subdir
            || should_trigger_async_refresh(&vr.scoped.idx_root, num_files, delta.delta_files, vr.changed_dir_indices.len())
        {
            spawn_background_index_build(&vr.scoped.idx_root);
        }
    } else if vr.saw_deleted_entry {
        spawn_background_index_build(&vr.scoped.idx_root);
    }

    let use_parallel_slices = !globs_and_types_empty
        && max_fs.is_none()
        && !args.quit_after_match()
        && vr.scoped_dir_count >= 64
        && num_files >= 8_192;
    let collect_vec = !allow_stream_direct
        || args.sort_mode().is_some()
        || max_fs.is_some();
    if collect_vec && out_paths.capacity() == 0 {
        out_paths.reserve(num_files.min(65_536));
    }

    let mut emitter = BufferedPathEmitter::new(args);
    let mut fst = std::mem::MaybeUninit::<libc::stat>::uninit();
    let req_suffixes = args.required_basename_suffixes();

    if use_parallel_slices {
        let dir_ok = |di: usize, drec: &DiskDirRec| {
            (vr.changed_dir_indices.is_empty() || !vr.changed_dir_indices.contains(&(di as u32)))
                && matches!(qsc.scoped_dir_local_rel(drec, skip_hidden_dirs), Ok(Some(_)))
        };
        if !collect_vec
            && let Some(term) = emitter.raw_terminator
        {
            let byte_chunks = qsc.eval_parallel_glob_slice_chunks(
                8_192,
                true,
                true,
                false,
                dir_ok,
                |_fid, dir_base, name_str, disp, out: &mut Vec<u8>| {
                    let disp_bytes = disp.as_os_str().as_bytes();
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
                if !emitter.emit_raw_chunk(ch)? {
                    crate::telemetry::record_engine_path(crate::telemetry::PATH_FILES_INDEXED);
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
                |_fid, _, _, disp, out: &mut Vec<PathBuf>| out.push(disp.to_path_buf()),
            );
            if collect_vec {
                for ch in path_chunks {
                    out_paths.extend(ch);
                }
            } else {
                for ch in &path_chunks {
                    for p in ch {
                        if !emitter.emit(p)? {
                            crate::telemetry::record_engine_path(crate::telemetry::PATH_FILES_INDEXED);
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
        for (di, drec) in dirs.iter().enumerate() {
            if !vr.changed_dir_indices.is_empty() && vr.changed_dir_indices.contains(&(di as u32)) {
                continue;
            }
            let Ok(Some(local_dir_rel)) = qsc.scoped_dir_local_rel(drec, skip_hidden_dirs) else {
                continue;
            };
            if check_globs
                && !dir_allowed_by_globs(args.globs(), &vr.user_root, qsc.has_implicit, local_dir_rel)
            {
                continue;
            }

            let dir_fd_guard = if max_fs.is_some() && drec.num_files > 0 {
                let Some(g) = open_indexed_dir_guard(idx, root_fd, drec) else {
                    return Ok(None);
                };
                g
            } else {
                OwnedDirFd::empty()
            };

            qsc.push_dir_base(local_dir_rel, &mut dir_base);
            let base_len = dir_base.as_os_str().len();
            let start = drec.first_file as usize;
            let Some(dir_recs) = all_files.get(start..start + drec.num_files as usize) else {
                return Ok(None);
            };
            for (off_i, frec) in dir_recs.iter().enumerate() {
                let Some(name_str) = qsc.rec_visible_name(start + off_i, frec, None, &[], req_suffixes) else {
                    continue;
                };
                if let Some(limit) = max_fs {
                    let Some(name_cptr) = idx.rec_safe_basename_cstr(frec, None, &[]) else {
                        continue;
                    };
                    let stat_flags =
                        if (frec.flags & FILE_FLAG_SYMLINK) != 0 { 0 } else { libc::AT_SYMLINK_NOFOLLOW };
                    if unsafe { libc::fstatat(dir_fd_guard.raw(), name_cptr, fst.as_mut_ptr(), stat_flags) } != 0 {
                        if io::Error::last_os_error().raw_os_error() == Some(libc::ENOENT) {
                            saw_deleted_entry = true;
                            continue;
                        }
                        if !collect_vec {
                            emitter.flush_best_effort();
                            return Ok(Some(emitter.matched));
                        }
                        return Ok(bail_stale_files_zidx(&vr.scoped.idx_root));
                    }
                    let st_ref = unsafe { fst.assume_init_ref() };
                    if (st_ref.st_mode & libc::S_IFMT) != libc::S_IFREG
                        || (st_ref.st_size.max(0) as u64) > limit
                    {
                        continue;
                    }
                }

                if !check_globs {
                    if check_types && args.types().matched(Path::new(name_str), false).is_ignore() {
                        continue;
                    }
                    if !collect_vec
                        && let Some(term) = emitter.raw_terminator
                    {
                        if !emitter.emit_raw_dir_and_name(
                            dir_base.as_os_str().as_bytes(),
                            name_str.as_bytes(),
                            term,
                        )? {
                            crate::telemetry::record_engine_path(crate::telemetry::PATH_FILES_INDEXED);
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
                    crate::telemetry::record_engine_path(crate::telemetry::PATH_FILES_INDEXED);
                    return Ok(Some(true));
                }
                truncate_path(&mut dir_base, base_len);
            }
        }
    }
    if saw_deleted_entry {
        spawn_background_index_build(&vr.scoped.idx_root);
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
            if !keep_going || (!walked_emitted.is_empty() && walked_emitted.contains(disp)) {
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
        keep_going = for_each_dot_git_supplement(args, &vr.scoped.idx_root, &vr.user_root, qsc.has_implicit, &mut emit_late)?;
    }
    if !keep_going {
        crate::telemetry::record_engine_path(crate::telemetry::PATH_FILES_INDEXED);
        return Ok(Some(true));
    }

    if !collect_vec {
        emitter.finish()?;
    }
    Ok(Some(emitter.matched))
}

fn verify_files_root_merkle_and_depth(vr: &VerifiedFilesRoot) -> bool {
    verify_files_meta_spans(&vr.scoped.idx)
        && vr.scoped.idx.dirs().iter().all(|drec| {
            vr.scoped.idx
                .str_at(drec.rel_off, drec.rel_len())
                .is_some_and(|dr| dr.bytes().filter(|&b| b == b'/').count() <= 96)
        })
}

/// Preorder path-segment comparator: orders segments ascending (or descending when `reverse`),
/// while always placing an ancestor directory immediately before its descendants.
#[inline]
pub(super) fn cmp_dir_preorder(a: &str, b: &str, reverse: bool) -> Ordering {
    let (ab, bb) = (a.as_bytes(), b.as_bytes());
    let i = ab.iter().zip(bb).position(|(x, y)| x != y).unwrap_or(ab.len().min(bb.len()));
    // A segment boundary (`/` or end of string) sorts before any byte inside a segment.
    let seg_byte = |s: &[u8]| s.get(i).map_or(0u16, |&c| if c == b'/' { 0 } else { u16::from(c) + 1 });
    match (ab.get(i), bb.get(i)) {
        (None, None) => Ordering::Equal,
        (None, Some(&c)) if c == b'/' || ab.is_empty() => Ordering::Less,
        (Some(&c), None) if c == b'/' || bb.is_empty() => Ordering::Greater,
        _ if reverse => seg_byte(bb).cmp(&seg_byte(ab)),
        _ => seg_byte(ab).cmp(&seg_byte(bb)),
    }
}

struct SortedPathCursorCtx<'a> {
    qsc: QueryScope<'a>,
    dirs: &'a [DiskDirRec],
    all_files: &'a [DiskFileRec],
    flat: &'a [(&'a str, u32)],
    check_globs: bool,
    check_types: bool,
    req_suffixes: Option<&'a [Vec<u8>]>,
    reverse: bool,
    emitter: BufferedPathEmitter,
    /// Per-depth basename slice buffers reused across sibling directories.
    depth_bufs: Vec<Vec<&'a str>>,
    disp_buf: PathBuf,
}

impl<'a> SortedPathCursorCtx<'a> {
    #[inline]
    fn emit_one(&mut self, base_len: usize, name_str: &str) -> anyhow::Result<()> {
        self.disp_buf.push(name_str);
        let _ = self.emitter.emit(&self.disp_buf)?;
        truncate_path(&mut self.disp_buf, base_len);
        Ok(())
    }

    fn emit_subtree(&mut self, prefix: &str, start: usize, end: usize, depth: usize) -> anyhow::Result<bool> {
        if self.depth_bufs.len() <= depth {
            self.depth_bufs.resize_with(depth + 1, Default::default);
        }
        let mut names = std::mem::take(&mut self.depth_bufs[depth]);
        names.clear();
        let res = self.emit_subtree_with(prefix, start, end, depth, &mut names);
        self.depth_bufs[depth] = names;
        res
    }

    fn emit_subtree_with(
        &mut self,
        prefix: &str,
        start: usize,
        end: usize,
        depth: usize,
        local_names: &mut Vec<&'a str>,
    ) -> anyhow::Result<bool> {
        let mut cursor = start;
        self.qsc.push_dir_base(prefix, &mut self.disp_buf);
        let base_len = self.disp_buf.as_os_str().len();

        if cursor < end && self.flat[cursor].0 == prefix {
            let drec = &self.dirs[self.flat[cursor].1 as usize];
            cursor += 1;
            if drec.num_files > 0 {
                let f_start = drec.first_file as usize;
                let Some(dir_files) = self.all_files.get(f_start..f_start + drec.num_files as usize) else {
                    return Ok(false);
                };
                local_names.reserve(dir_files.len());
                for (off_i, frec) in dir_files.iter().enumerate() {
                    let Some(name_str) =
                        self.qsc.rec_visible_name(f_start + off_i, frec, None, &[], self.req_suffixes)
                    else {
                        continue;
                    };
                    if self.qsc.file_passes_prechecked_dir(
                        name_str,
                        self.check_globs,
                        self.check_types,
                        base_len,
                        &mut self.disp_buf,
                    ) {
                        local_names.push(name_str);
                    }
                }
            }
        }

        if local_names.len() > 1 {
            let asc_sorted = local_names.windows(2).all(|w| OsStr::new(w[0]) <= OsStr::new(w[1]));
            if self.reverse && asc_sorted {
                local_names.reverse();
            } else if self.reverse || !asc_sorted {
                let rev = self.reverse;
                local_names.sort_unstable_by(|&a, &b| {
                    if rev { OsStr::new(b).cmp(OsStr::new(a)) } else { OsStr::new(a).cmp(OsStr::new(b)) }
                });
            }
        }

        let mut fi = 0usize;
        let base_off = if prefix.is_empty() { 0 } else { prefix.len() + 1 };
        while cursor < end && !self.emitter.done_early {
            let first_rel = self.flat[cursor].0;
            let rem = &first_rel[base_off..];
            let seg_len = rem.find('/').unwrap_or(rem.len());
            let cname = &rem[..seg_len];
            let child_prefix = &first_rel[..base_off + seg_len];
            let sub_end = cursor
                + 1
                + self.flat[cursor + 1..end].partition_point(|&(r, _)| is_rel_or_descendant(r, child_prefix));

            while fi < local_names.len() && !self.emitter.done_early {
                let fname = local_names[fi];
                let file_first = if self.reverse {
                    OsStr::new(fname) > OsStr::new(cname)
                } else {
                    OsStr::new(fname) <= OsStr::new(cname)
                };
                if !file_first {
                    break;
                }
                self.emit_one(base_len, fname)?;
                fi += 1;
            }
            if self.emitter.done_early {
                break;
            }
            if !self.emit_subtree(child_prefix, cursor, sub_end, depth + 1)? {
                return Ok(false);
            }
            self.qsc.push_dir_base(prefix, &mut self.disp_buf);
            cursor = sub_end;
        }
        while fi < local_names.len() && !self.emitter.done_early {
            self.emit_one(base_len, local_names[fi])?;
            fi += 1;
        }
        Ok(true)
    }
}

fn try_stream_sorted_path_root(
    args: &HiArgs,
    vr: &VerifiedFilesRoot,
    reverse: bool,
) -> anyhow::Result<Option<bool>> {
    let qsc = vr.query_scope(args);
    let Some(all_files) = qsc.idx.try_files().filter(|_| qsc.idx.try_pool().is_some()) else {
        return Ok(None);
    };
    let dirs = qsc.idx.dirs();
    let check_globs = !args.effective_globs_empty();
    let skip_hidden_dirs = !args.hidden() && !qsc.has_whitelist_globs();

    let mut flat: Vec<(&str, u32)> = Vec::with_capacity(vr.scoped_dir_count);
    for (di, drec) in dirs.iter().enumerate() {
        let Ok(Some(local_dir_rel)) = qsc.scoped_dir_local_rel(drec, skip_hidden_dirs) else {
            continue;
        };
        if check_globs
            && !dir_allowed_by_globs(args.globs(), &vr.user_root, qsc.has_implicit, local_dir_rel)
        {
            continue;
        }
        flat.push((local_dir_rel, di as u32));
    }
    if flat.len() > 1 {
        let already_ordered = !reverse
            && flat.windows(2).all(|w| cmp_dir_preorder(w[0].0, w[1].0, false) != Ordering::Greater);
        if !already_ordered {
            flat.sort_unstable_by(|a, b| cmp_dir_preorder(a.0, b.0, reverse));
        }
    }

    let mut ctx = SortedPathCursorCtx {
        qsc,
        dirs,
        all_files,
        flat: &flat,
        check_globs,
        check_types: !args.types().is_empty(),
        req_suffixes: args.required_basename_suffixes(),
        reverse,
        emitter: BufferedPathEmitter::new(args),
        depth_bufs: Vec::new(),
        disp_buf: PathBuf::with_capacity(192),
    };
    if !ctx.emit_subtree("", 0, flat.len(), 0)? {
        ctx.emitter.flush_best_effort();
        return Ok(None);
    }
    ctx.emitter.finish()?;
    Ok(Some(ctx.emitter.matched))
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
    #[inline]
    pub(super) fn ts_opt(&self) -> Option<(i64, i32)> {
        (self.nsec >= 0).then_some((self.sec, self.nsec))
    }
}

fn build_compact_readdir_map_at(
    idx: &LoadedIndex,
    root_fd: libc::c_int,
    drec: &DiskDirRec,
) -> FxHashMap<(u64, u32), u32> {
    let mut m: FxHashMap<(u64, u32), u32> =
        FxHashMap::with_capacity_and_hasher((drec.num_files as usize) + 8, Default::default());
    let Some(dfd) = open_indexed_dir_guard(idx, root_fd, drec) else { return m };
    let mut pos = 0usize;
    let _ = super::zidx_vfs::for_each_dir_entry_fd(dfd.raw(), |cname, _| {
        m.insert(compact_name_key(cname.to_bytes()), pos.min((u32::MAX - 4) as usize) as u32);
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
    root_fd: libc::c_int,
    sub_prefix: Option<&str>,
    stamped: &mut [CompactStampedFile],
) -> bool {
    if !stamped.windows(2).any(|w| w[0].ts_opt() == w[1].ts_opt()) {
        return true;
    }
    let root_rel = sub_prefix.unwrap_or("");
    let Ok(root_di) =
        dirs.binary_search_by(|d| idx.str_at(d.rel_off, d.rel_len()).unwrap_or("").cmp(root_rel))
    else {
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
        let Some(dr) = idx.str_at(dirs[di].rel_off, dirs[di].rel_len()) else { return false };
        let p_rel = dr.rsplit_once('/').map_or("", |(p, _)| p);
        let Ok(p_di) = dirs[..di]
            .binary_search_by(|d| idx.str_at(d.rel_off, d.rel_len()).unwrap_or("").cmp(p_rel))
        else {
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
    let mut maps: Vec<FxHashMap<(u64, u32), u32>> = (0..needed_dis.len())
        .map(|_| FxHashMap::default())
        .collect();
    let nthreads = max_threads.min(16).min(needed_dis.len().div_ceil(16).max(1));
    if nthreads <= 1 {
        for (slot, &di) in needed_dis.iter().enumerate() {
            maps[slot] = build_compact_readdir_map_at(idx, root_fd, &dirs[di as usize]);
        }
    } else {
        let chunk_sz = needed_dis.len().div_ceil(nthreads).max(1);
        std::thread::scope(|s| {
            for (dis_chunk, maps_chunk) in
                needed_dis.chunks(chunk_sz).zip(maps.chunks_mut(chunk_sz))
            {
                s.spawn(move || {
                    for (&di, out_m) in dis_chunk.iter().zip(maps_chunk.iter_mut()) {
                        *out_m = build_compact_readdir_map_at(idx, root_fd, &dirs[di as usize]);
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
            let Some(dr) = idx.str_at(dirs[di].rel_off, dirs[di].rel_len()) else { return false };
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
                let Some(nm) = idx.str_at(ent.name_off, ent.name_len) else { return false };
                let r = maps[slot]
                    .get(&compact_name_key(nm.as_bytes()))
                    .copied()
                    .unwrap_or(u32::MAX);
                scratch.push((r, ent));
            }
            scratch.sort_unstable_by(|&(ra, ea), &(rb, eb)| {
                let sa = di_to_slot[ea.dir_idx as usize] as usize;
                let sb = di_to_slot[eb.dir_idx as usize] as usize;
                cmp_ext_ranks(&dir_prefixes[sa], ra, &dir_prefixes[sb], rb).then_with(|| {
                    ea.dir_idx.cmp(&eb.dir_idx).then_with(|| {
                        let na = idx.str_at(ea.name_off, ea.name_len).unwrap_or("");
                        let nb = idx.str_at(eb.name_off, eb.name_len).unwrap_or("");
                        na.as_bytes().cmp(nb.as_bytes())
                    })
                })
            });
            for (dst, &(_, ent)) in stamped[i..j].iter_mut().zip(scratch.iter()) {
                *dst = ent;
            }
        }
        i = j;
    }
    true
}

fn execute_compact_time_sort_root(
    args: &HiArgs,
    vr: &VerifiedFilesRoot,
    kind: SortModeKind,
    reverse: bool,
) -> anyhow::Result<Option<bool>> {
    if !verify_files_root_merkle_and_depth(vr) {
        return Ok(None);
    }
    let qsc = vr.query_scope(args);
    let idx = qsc.idx;
    let Some(all_files) = idx.try_files() else {
        return Ok(None);
    };
    let dirs = idx.dirs();
    let root_fd = vr.root_dir_file.as_raw_fd();
    let check_globs = !args.effective_globs_empty();
    let check_types = !args.types().is_empty();
    let skip_hidden_dirs = !args.hidden() && !qsc.has_whitelist_globs();
    let req_suffixes = args.required_basename_suffixes();
    let trust_indexed_mtime =
        vr.watcher_clean && matches!(kind, SortModeKind::LastModified) && !args.follow();

    let init_cap = if check_globs || check_types { 1_024 } else { idx.num_files().min(65_536) };
    let stamp_dirs = |range: std::ops::Range<usize>, stamped: &mut Vec<CompactStampedFile>| -> bool {
        let mut disp_buf = PathBuf::with_capacity(if check_globs { 192 } else { 0 });
        let mut fst = std::mem::MaybeUninit::<libc::stat>::uninit();
        for (di, drec) in dirs.iter().enumerate().take(range.end).skip(range.start) {
            if drec.num_files == 0 {
                continue;
            }
            let Ok(Some(local_dir_rel)) = qsc.scoped_dir_local_rel(drec, skip_hidden_dirs) else {
                continue;
            };
            if check_globs
                && !dir_allowed_by_globs(args.globs(), &vr.user_root, qsc.has_implicit, local_dir_rel)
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
                let Some(g) = open_indexed_dir_guard(idx, root_fd, drec) else {
                    return false;
                };
                g
            };

            let start = drec.first_file as usize;
            let Some(dir_recs) = all_files.get(start..start + drec.num_files as usize) else {
                return false;
            };
            for (off_i, frec) in dir_recs.iter().enumerate() {
                let Some(name_str) =
                    qsc.rec_visible_name(start + off_i, frec, None, &[], req_suffixes)
                else {
                    continue;
                };
                if !qsc.file_passes_prechecked_dir(name_str, check_globs, check_types, base_len, &mut disp_buf) {
                    continue;
                }
                let (sec, nsec) = if trust_indexed_mtime {
                    (frec.mtime_sec, frec.mtime_nsec as i32)
                } else {
                    let Some(name_cptr) = idx.rec_safe_basename_cstr(frec, None, &[]) else {
                        continue;
                    };
                    if unsafe { libc::fstatat(dir_fd_guard.raw(), name_cptr, fst.as_mut_ptr(), 0) } != 0 {
                        (0, -1)
                    } else {
                        libc_sort_ts(unsafe { fst.assume_init_ref() }, kind)
                    }
                };
                stamped.push(CompactStampedFile {
                    sec,
                    nsec,
                    dir_idx: di as u32,
                    name_off: frec.name_off,
                    name_len: frec.name_len,
                });
            }
        }
        true
    };

    let mut stamped = Vec::with_capacity(init_cap);
    let n_workers = args.intra_file_threads().clamp(1, 8);
    if trust_indexed_mtime || n_workers == 1 || idx.num_files() < 4_096 {
        if !stamp_dirs(0..dirs.len(), &mut stamped) {
            return Ok(None);
        }
    } else {
        // One `fstatat` per file dominates here; the sort below makes the merge order irrelevant.
        const DIRS_PER_BATCH: usize = 32;
        let (next, failed) = (AtomicUsize::new(0), AtomicBool::new(false));
        let merged = Mutex::new(&mut stamped);
        run_scoped_workers(n_workers, 256 * 1024, || {
            let mut local = Vec::new();
            while !failed.load(AtomicOrdering::Relaxed) {
                let start = next.fetch_add(DIRS_PER_BATCH, AtomicOrdering::Relaxed);
                if start >= dirs.len() {
                    break;
                }
                if !stamp_dirs(start..(start + DIRS_PER_BATCH).min(dirs.len()), &mut local) {
                    failed.store(true, AtomicOrdering::Relaxed);
                }
            }
            merged.lock().unwrap().append(&mut local);
        });
        if failed.into_inner() {
            return Ok(None);
        }
    }

    stamped.sort_unstable_by(|a, b| cmp_ts_only(&a.ts_opt(), &b.ts_opt(), reverse));
    if !break_compact_ties_bounded(
        args.threads().min(16),
        usize::MAX,
        idx,
        dirs,
        root_fd,
        qsc.sub_prefix,
        &mut stamped,
    ) {
        return Ok(None);
    }

    let mut emitter = BufferedPathEmitter::new(args);
    let raw_pref: Option<String> = emitter.raw_terminator.and_then(|_| {
        if qsc.has_implicit || qsc.user_root.as_os_str().is_empty() {
            Some(String::new())
        } else {
            let s = qsc.user_root.to_str()?;
            Some(if s.ends_with('/') { s.to_owned() } else { format!("{s}/") })
        }
    });
    if let (Some(term), Some(pref)) = (emitter.raw_terminator, raw_pref.as_deref()) {
        let pref_b = pref.as_bytes();
        for &ent in &stamped {
            let drec = &dirs[ent.dir_idx as usize];
            let Some(ldr) = idx
                .str_at(drec.rel_off, drec.rel_len())
                .and_then(|dr| rel_within_sub(dr, qsc.sub_prefix))
            else {
                continue;
            };
            let Some(nm) = idx.str_at(ent.name_off, ent.name_len) else { continue };
            emitter.matched = true;
            if emitter.quit_after_match {
                emitter.done_early = true;
                break;
            }
            let buf = emitter.printer.get_mut();
            if !pref_b.is_empty() {
                let _ = io::Write::write_all(buf, pref_b);
            }
            if !ldr.is_empty() {
                let _ = io::Write::write_all(buf, ldr.as_bytes());
                let _ = io::Write::write_all(buf, b"/");
            }
            let _ = io::Write::write_all(buf, nm.as_bytes());
            let _ = io::Write::write_all(buf, &[term]);
            if !emitter.flush_if_needed()? {
                break;
            }
        }
    } else {
        let mut disp_buf = PathBuf::with_capacity(192);
        for &ent in &stamped {
            let drec = &dirs[ent.dir_idx as usize];
            let Some(ldr) = idx
                .str_at(drec.rel_off, drec.rel_len())
                .and_then(|dr| rel_within_sub(dr, qsc.sub_prefix))
            else {
                continue;
            };
            let Some(nm) = idx.str_at(ent.name_off, ent.name_len) else { continue };
            qsc.push_dir_base(ldr, &mut disp_buf);
            disp_buf.push(nm);
            if !emitter.emit(&disp_buf)? {
                break;
            }
        }
    }
    emitter.finish()?;
    Ok(Some(emitter.matched))
}

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
#[inline]
fn push_compact_line(
    resp: &mut Vec<u8>,
    disp_bytes: &[u8],
    dir_bytes: &[u8],
    nb: &[u8],
    term: u8,
    max_out_bytes: usize,
) -> bool {
    let add_len = disp_bytes.len() + dir_bytes.len() + usize::from(!dir_bytes.is_empty()) + nb.len() + 1;
    if resp.len() + add_len > max_out_bytes {
        return false;
    }
    resp.extend_from_slice(disp_bytes);
    if !dir_bytes.is_empty() {
        resp.extend_from_slice(dir_bytes);
        resp.push(b'/');
    }
    resp.extend_from_slice(nb);
    resp.push(term);
    true
}

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
#[allow(clippy::too_many_arguments)]
pub(super) fn stream_compact_modified_filtered(
    canon_root: &Path,
    idx: &LoadedIndex,
    files: &[DiskFileRec],
    excl_flags: u32,
    allow_hid_in_pref: bool,
    type_dotfiles: bool,
    sub_opt: Option<&str>,
    max_depth: Option<usize>,
    unfiltered: bool,
    dir_passes: impl Fn(&str) -> bool,
    file_passes: impl Fn(&[u8]) -> bool,
    sort_rev: bool,
    disp_bytes: &[u8],
    term: u8,
    max_out_bytes: usize,
    resp: &mut Vec<u8>,
) -> bool {
    let dirs = idx.dirs();
    let mut stamped = Vec::with_capacity(if unfiltered { files.len().min(16_384) } else { 512 });
    for (di, drec) in dirs.iter().enumerate() {
        if drec.num_files == 0 {
            continue;
        }
        let (d_rel, local_dir_rel) = match super::zidx_scope::indexed_dir_in_scope(
            idx, drec, !allow_hid_in_pref, false, sub_opt, max_depth,
        ) {
            Ok(Some(v)) => v,
            Ok(None) => continue,
            Err(()) => return false,
        };
        if !dir_passes(local_dir_rel) {
            continue;
        }
        let d_dot = !allow_hid_in_pref && type_dotfiles && super::zidx_scope::rel_has_dot_component(d_rel);
        let f0 = drec.first_file as usize;
        for frec in &files[f0..f0 + (drec.num_files as usize)] {
            if (frec.flags & excl_flags) != 0 {
                continue;
            }
            if d_dot && (frec.flags & super::FILE_FLAG_HIDDEN_DEFAULT) != 0 {
                return false;
            }
            let Some(name) = idx.str_at(frec.name_off, frec.name_len) else { return false };
            if !super::zidx_vfs::is_valid_basename(name) {
                return false;
            }
            if !file_passes(name.as_bytes()) {
                continue;
            }
            if stamped.len() >= 16_384 {
                return false;
            }
            stamped.push(CompactStampedFile {
                sec: frec.mtime_sec,
                nsec: frec.mtime_nsec as i32,
                dir_idx: di as u32,
                name_off: frec.name_off,
                name_len: frec.name_len,
            });
        }
    }
    stamped.sort_unstable_by(|a, b| cmp_ts_only(&a.ts_opt(), &b.ts_opt(), sort_rev));
    if stamped.windows(2).any(|w| w[0].ts_opt() == w[1].ts_opt()) {
        let Ok(root_file) = File::open(canon_root) else { return false };
        if !break_compact_ties_bounded(1, 256, idx, dirs, root_file.as_raw_fd(), sub_opt, &mut stamped) {
            return false;
        }
    }
    let mut cached_dir: Option<(u32, &[u8])> = None;
    for ent in &stamped {
        let dir_bytes = match cached_dir {
            Some((prev_di, prev_b)) if prev_di == ent.dir_idx => prev_b,
            _ => {
                let drec = &dirs[ent.dir_idx as usize];
                let Some(ldr) = idx
                    .str_at(drec.rel_off, drec.rel_len())
                    .and_then(|dr| rel_within_sub(dr, sub_opt))
                else {
                    return false;
                };
                cached_dir = Some((ent.dir_idx, ldr.as_bytes()));
                ldr.as_bytes()
            }
        };
        let Some(nm) = idx.str_at(ent.name_off, ent.name_len) else { return false };
        if !push_compact_line(resp, disp_bytes, dir_bytes, nm.as_bytes(), term, max_out_bytes) {
            return false;
        }
    }
    true
}

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub(super) fn merge_sorted_rel_streams(
    raw_nul_idx: &[u8],
    mut extras: Vec<String>,
    sort_rev: bool,
    disp_bytes: &[u8],
    term: u8,
    max_out_bytes: usize,
    resp: &mut Vec<u8>,
) -> bool {
    let cmp_rel = |a: &str, b: &str| {
        if sort_rev { Path::new(b).cmp(Path::new(a)) } else { Path::new(a).cmp(Path::new(b)) }
    };
    extras.sort_unstable_by(|a, b| cmp_rel(a, b));
    extras.dedup();
    let mut idx_it = raw_nul_idx.split(|&b| b == 0).filter(|s| !s.is_empty()).peekable();
    let mut ext_it = extras.iter().map(String::as_str).peekable();
    while idx_it.peek().is_some() || ext_it.peek().is_some() {
        let next_s = match (idx_it.peek(), ext_it.peek()) {
            (Some(&ib), Some(&es)) => {
                let Ok(is) = std::str::from_utf8(ib) else { return false };
                match cmp_rel(is, es) {
                    std::cmp::Ordering::Less => {
                        idx_it.next();
                        is
                    }
                    std::cmp::Ordering::Equal => {
                        idx_it.next();
                        ext_it.next();
                        is
                    }
                    std::cmp::Ordering::Greater => {
                        ext_it.next();
                        es
                    }
                }
            }
            (Some(&ib), None) => {
                idx_it.next();
                let Ok(is) = std::str::from_utf8(ib) else { return false };
                is
            }
            (None, Some(&es)) => {
                ext_it.next();
                es
            }
            (None, None) => break,
        };
        if !push_compact_line(resp, disp_bytes, b"", next_s.as_bytes(), term, max_out_bytes) {
            return false;
        }
    }
    true
}
