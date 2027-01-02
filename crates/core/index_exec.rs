use std::{
    borrow::Cow,
    collections::{HashMap, HashSet},
    ffi::{CStr, OsStr},
    fs, io,
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    time::{Instant, SystemTime},
};

use crate::{
    flags::{HiArgs, SearchMode},
    messages,
    search::PatternMatcher,
    telemetry::is_trusted_owner_dir,
};

use super::{
    DirWorkSlice, FILE_FLAG_SYMLINK, QueryScope, StatStamp,
    build_index_for_root_opts, cache_dir, dir_rel_cstr, index_file_path,
    inspect_zidx_header, load_index, promote_to_enclosing_git_root,
    rel_has_dot_component, should_trigger_async_refresh,
    spawn_opportunistic_index_refresh,
    zidx_scope::{is_rel_or_descendant, truncate_path},
    zidx_vfs::{
        CachedIndexedDirFd, RawRootDir, RootDirHandle, is_eloop_err,
        is_zrg_cache_artifact_name, open_root_regular_rel_nosym,
        run_cloned_workers, to_slash_rel, visit_ignore_err_paths,
    },
};

const MAX_SYMLINK_DIR_FILES: usize = 4_096;
const MAX_SYMLINK_DIR_BYTES: u64 = 64 * 1024 * 1024;

#[derive(Default)]
pub(super) struct SymlinkScanOutcome {
    pub sym_dirs: Vec<(String, StatStamp)>,
    pub sym_files: Vec<(String, StatStamp)>,
    pub unsafe_parent_dirs: HashSet<String>,
    pub unsafe_symlink_dirs: Vec<(String, StatStamp)>,
    pub saw_nested_git: bool,
}

fn insert_ancestors(
    ancestors: &mut HashSet<String>,
    rel: &str,
    include_self: bool,
) {
    ancestors.insert(String::new());
    let mut start = 0usize;
    while let Some(pos) = rel[start..].find('/') {
        let end = start + pos;
        ancestors.insert(rel[..end].to_owned());
        start = end + 1;
    }
    if include_self && !rel.is_empty() {
        ancestors.insert(rel.to_owned());
    }
}

#[inline]
fn rel_utf8<'p>(root: &Path, path: &'p Path) -> Option<Cow<'p, str>> {
    path.strip_prefix(root).ok().and_then(to_slash_rel)
}

pub(super) fn build_repo_ignore_walk(
    canon_root: &Path,
    hidden: bool,
    follow_links: bool,
) -> ignore::WalkBuilder {
    let mut wb = ignore::WalkBuilder::new(canon_root);
    wb.hidden(hidden)
        .parents(true)
        .ignore(true)
        .git_global(true)
        .git_ignore(true)
        .git_exclude(true)
        .require_git(true)
        .current_dir(canon_root)
        .follow_links(follow_links);
    wb.add_custom_ignore_filename(".rgignore");
    wb
}

pub(super) fn collect_whitelisted_dot_entries<'a>(
    canon_root: &Path,
    dirs: &[(String, StatStamp)],
    file_rels: impl Iterator<Item = &'a str>,
    follow_links: bool,
) -> (HashSet<String>, HashSet<String>) {
    let mut dot_ancestors = HashSet::new();
    for (drel, _) in dirs {
        if rel_has_dot_component(drel) {
            insert_ancestors(&mut dot_ancestors, drel, true);
        }
    }
    for frel in file_rels {
        if rel_has_dot_component(frel) {
            insert_ancestors(&mut dot_ancestors, frel, false);
        }
    }
    if dot_ancestors.is_empty() {
        return (HashSet::new(), HashSet::new());
    }

    let mut wb = build_repo_ignore_walk(canon_root, true, follow_links);
    let root_flt = canon_root.to_path_buf();
    wb.filter_entry(move |dent| {
        if dent.depth() == 0 {
            return true;
        }
        if dent.file_name() == OsStr::new(".git") {
            return false;
        }
        let Some(rel_s) = rel_utf8(&root_flt, dent.path()) else {
            return false;
        };
        if dent.file_type().is_some_and(|ft| ft.is_dir()) {
            dot_ancestors.contains(rel_s.as_ref())
        } else {
            rel_has_dot_component(&rel_s)
        }
    });

    let (mut wl_dirs, mut wl_files) = (HashSet::new(), HashSet::new());
    for dent in wb.build().flatten() {
        if dent.depth() == 0 {
            continue;
        }
        let Some(rel_s) = rel_utf8(canon_root, dent.path())
            .filter(|s| rel_has_dot_component(s))
        else {
            continue;
        };
        let Some(ft) = dent.file_type() else { continue };
        if ft.is_dir() {
            wl_dirs.insert(rel_s.into_owned());
        } else if ft.is_file() {
            wl_files.insert(rel_s.into_owned());
        }
    }
    (wl_dirs, wl_files)
}

pub(super) fn inspect_repo_symlinks(
    canon_root: &Path,
    symlink_parents: &[String],
) -> SymlinkScanOutcome {
    let mut outcome = SymlinkScanOutcome::default();
    if symlink_parents.is_empty() {
        return outcome;
    }

    let mut sym_parents_set = HashSet::with_capacity(symlink_parents.len());
    let mut ancestor_dirs = HashSet::new();
    ancestor_dirs.insert(String::new());
    for p in symlink_parents {
        sym_parents_set.insert(p.clone());
        insert_ancestors(&mut ancestor_dirs, p, true);
    }

    let root_buf = canon_root.to_path_buf();
    let sym_parents_arc = Arc::new(sym_parents_set);
    let sym_parents_flt = Arc::clone(&sym_parents_arc);
    let saw_git = Arc::new(AtomicBool::new(false));
    let saw_git_flt = Arc::clone(&saw_git);
    let saw_non_utf8 = Arc::new(AtomicBool::new(false));
    let saw_non_utf8_flt = Arc::clone(&saw_non_utf8);
    let has_aborted = Arc::new(AtomicBool::new(false));
    let has_aborted_flt = Arc::clone(&has_aborted);
    let aborted_syms: Arc<Mutex<HashSet<String>>> =
        Arc::new(Mutex::new(HashSet::new()));
    let aborted_syms_flt = Arc::clone(&aborted_syms);

    // Only real (non-symlink) ancestor dirs, top-level symlinks under a symlink parent, and
    // everything beneath those symlinks pass, so a parent outside `ancestor_dirs` means the
    // entry lies under a top-level symlink.
    let mut wb = build_repo_ignore_walk(canon_root, false, true);
    wb.filter_entry(move |dent| {
        if dent.depth() == 0 {
            return true;
        }
        let Some(rel_s) = rel_utf8(&root_buf, dent.path()) else {
            let par_utf8 =
                dent.path().parent().and_then(|p| rel_utf8(&root_buf, p));
            let under_sym = match par_utf8 {
                Some(ref p) => {
                    !ancestor_dirs.contains(p.as_ref())
                        || (dent.path_is_symlink()
                            && sym_parents_flt.contains(p.as_ref()))
                }
                None => true,
            };
            if under_sym {
                saw_non_utf8_flt.store(true, Ordering::Relaxed);
            }
            return false;
        };
        let par = rel_s.rsplit_once('/').map_or("", |(p, _)| p);
        let is_git = dent.file_name() == OsStr::new(".git");
        if !ancestor_dirs.contains(par) {
            if has_aborted_flt.load(Ordering::Relaxed)
                && aborted_syms_flt
                    .lock()
                    .unwrap()
                    .iter()
                    .any(|sr| is_rel_or_descendant(rel_s.as_ref(), sr))
            {
                return false;
            }
            saw_git_flt.fetch_or(is_git, Ordering::Relaxed);
            return !is_git;
        }
        !is_git
            && if dent.path_is_symlink() {
                sym_parents_flt.contains(par)
            } else {
                ancestor_dirs.contains(rel_s.as_ref())
            }
    });

    #[derive(Default)]
    struct ParentAcc {
        dirs: Vec<(String, StatStamp)>,
        files: Vec<(String, StatStamp)>,
        top_sym_dirs: Vec<(String, StatStamp)>,
        total_bytes: u64,
        had_err: bool,
        exceeded_cap: bool,
        skipped_sibling: bool,
    }
    let mut per_parent: HashMap<String, ParentAcc> = HashMap::new();
    let mut roots: Vec<String> = Vec::new();
    let find_parent = |rel_s: &str, roots: &[String]| -> Option<String> {
        if let Some(sr) =
            roots.iter().find(|sr| is_rel_or_descendant(rel_s, sr))
        {
            return Some(
                sr.rsplit_once('/').map_or("", |(p, _)| p).to_owned(),
            );
        }
        let mut cur = rel_s;
        while let Some((par, _)) = cur.rsplit_once('/') {
            if sym_parents_arc.contains(par) {
                return Some(par.to_owned());
            }
            cur = par;
        }
        sym_parents_arc.contains("").then(String::new)
    };

    let mut aborted_parents = 0usize;
    let mut walk = wb.build();
    while let Some(res) = walk.next() {
        let dent = match res {
            Ok(d) => d,
            Err(err) => {
                let mut err_path = None;
                visit_ignore_err_paths(&err, &mut |p| {
                    if err_path.is_none() {
                        err_path = Some(p.to_path_buf());
                    }
                });
                if let Some(ep) = err_path
                    .and_then(|p| {
                        to_slash_rel(p.strip_prefix(canon_root).ok()?)
                            .map(Cow::into_owned)
                    })
                    .and_then(|rs| find_parent(&rs, &roots))
                {
                    let acc = per_parent.entry(ep.clone()).or_default();
                    if !acc.had_err && !acc.exceeded_cap {
                        aborted_parents += 1;
                    }
                    acc.had_err = true;
                    for sr in &roots {
                        if sr.rsplit_once('/').map_or("", |(p, _)| p) == ep {
                            aborted_syms.lock().unwrap().insert(sr.clone());
                        }
                    }
                    has_aborted.store(true, Ordering::Relaxed);
                    if aborted_parents >= sym_parents_arc.len() {
                        break;
                    }
                } else {
                    outcome
                        .unsafe_parent_dirs
                        .extend(symlink_parents.iter().cloned());
                    break;
                }
                continue;
            }
        };
        if dent.depth() == 0 {
            continue;
        }
        let Ok(rel) = dent.path().strip_prefix(canon_root) else { continue };
        let Some(rel_cow) = to_slash_rel(rel) else {
            outcome.unsafe_parent_dirs.extend(symlink_parents.iter().cloned());
            break;
        };
        let rel_s = rel_cow.as_ref();
        if dent.path_is_symlink()
            && sym_parents_arc
                .contains(rel_s.rsplit_once('/').map_or("", |(p, _)| p))
            && !roots.iter().any(|r| r == rel_s)
        {
            roots.push(rel_s.to_owned());
        }
        let Some(top_sym) =
            roots.iter().find(|sr| is_rel_or_descendant(rel_s, sr)).cloned()
        else {
            continue;
        };
        let parent_rel =
            top_sym.rsplit_once('/').map_or("", |(p, _)| p).to_owned();
        let acc = per_parent.entry(parent_rel).or_default();
        let Some(ft) = dent.file_type() else { continue };
        let can_skip_dir = ft.is_dir() || rel_s != top_sym.as_str();
        if acc.had_err || acc.exceeded_cap {
            if rel_s == top_sym.as_str() {
                acc.skipped_sibling = true;
            }
            if can_skip_dir {
                walk.skip_current_dir();
            }
            continue;
        }
        let Ok(stamp) = StatStamp::from_path(dent.path(), true) else {
            acc.had_err = true;
            aborted_parents += 1;
            aborted_syms.lock().unwrap().insert(top_sym);
            has_aborted.store(true, Ordering::Relaxed);
            if can_skip_dir {
                walk.skip_current_dir();
            }
            if aborted_parents >= sym_parents_arc.len() {
                break;
            }
            continue;
        };
        if ft.is_dir() {
            if rel_s == top_sym.as_str() {
                acc.top_sym_dirs.push((rel_s.to_owned(), stamp));
            }
            acc.dirs.push((rel_s.to_owned(), stamp));
        } else if ft.is_file() {
            acc.total_bytes = acc.total_bytes.saturating_add(stamp.size);
            acc.files.push((rel_s.to_owned(), stamp));
            acc.exceeded_cap = acc.files.len() > MAX_SYMLINK_DIR_FILES
                || acc.total_bytes > MAX_SYMLINK_DIR_BYTES;
            if acc.exceeded_cap {
                aborted_parents += 1;
                aborted_syms.lock().unwrap().insert(top_sym);
                has_aborted.store(true, Ordering::Relaxed);
                if can_skip_dir {
                    walk.skip_current_dir();
                }
                if aborted_parents >= sym_parents_arc.len() {
                    break;
                }
            }
        }
    }

    outcome.saw_nested_git = saw_git.load(Ordering::Relaxed);
    if saw_non_utf8.load(Ordering::Relaxed) {
        outcome.unsafe_parent_dirs.extend(symlink_parents.iter().cloned());
        return outcome;
    }
    for (parent_rel, acc) in per_parent {
        if acc.had_err {
            outcome.unsafe_parent_dirs.insert(parent_rel);
        } else if acc.exceeded_cap {
            if acc.skipped_sibling
                || acc.top_sym_dirs.is_empty()
                || !acc.files.is_empty()
            {
                outcome.unsafe_parent_dirs.insert(parent_rel);
            } else {
                outcome.unsafe_symlink_dirs.extend(acc.top_sym_dirs);
            }
        } else {
            outcome.sym_dirs.extend(acc.dirs);
            outcome.sym_files.extend(acc.files);
        }
    }
    outcome
}

pub(super) fn verify_genuinely_ignored_candidates(
    canon_root: &Path,
    cand_dirs: Vec<String>,
    cand_files: Vec<String>,
    follow_only_dirs: &HashSet<String>,
) -> (Vec<String>, Vec<String>, HashSet<String>) {
    if cand_dirs.is_empty() && cand_files.is_empty() {
        return (cand_dirs, cand_files, HashSet::new());
    }
    let mut targets =
        HashSet::with_capacity(cand_dirs.len() + cand_files.len());
    let mut ancestors = HashSet::new();
    ancestors.insert(String::new());
    for rel in cand_dirs.iter().chain(cand_files.iter()) {
        targets.insert(rel.clone());
        insert_ancestors(&mut ancestors, rel, false);
    }

    let root_buf = canon_root.to_path_buf();
    let targets_arc = Arc::new(targets);
    let targets_flt = Arc::clone(&targets_arc);
    let follow_arc = Arc::new(follow_only_dirs.clone());
    let has_follow_dirs = !follow_only_dirs.is_empty();
    let mut wb = build_repo_ignore_walk(canon_root, false, has_follow_dirs);
    wb.filter_entry(move |dent| {
        if dent.depth() >= 1 && dent.file_name() == OsStr::new(".git") {
            return false;
        }
        let Some(rel_str) = rel_utf8(&root_buf, dent.path()) else {
            return false;
        };
        if has_follow_dirs
            && dent.path_is_symlink()
            && !follow_arc.contains(rel_str.as_ref())
        {
            return false;
        }
        ancestors.contains(rel_str.as_ref())
            || targets_flt.contains(rel_str.as_ref())
    });

    let mut non_ignored = HashSet::new();
    for dent in wb.build().flatten() {
        if let Some(rel_str) = rel_utf8(canon_root, dent.path())
            .filter(|s| targets_arc.contains(s.as_ref()))
        {
            non_ignored.insert(rel_str.into_owned());
        }
    }

    let late_parents = non_ignored
        .iter()
        .map(|rel| rel.rsplit_once('/').map_or("", |(p, _)| p).to_owned())
        .collect();
    let kept_dirs = cand_dirs
        .into_iter()
        .filter(|d| !non_ignored.contains(d.as_str()))
        .collect();
    let kept_files = cand_files
        .into_iter()
        .filter(|f| !non_ignored.contains(f.as_str()))
        .collect();
    (kept_dirs, kept_files, late_parents)
}

pub(super) fn build_glob_pass_bits(qsc: &QueryScope<'_>) -> Vec<u64> {
    let mut pass_bits = vec![0u64; qsc.idx.num_files().div_ceil(64)];
    let fid_chunks = qsc.eval_parallel_glob_slice_chunks(
        4_096,
        false,
        false,
        false,
        |_di, drec| matches!(qsc.scoped_dir_rels(drec, false), Ok(Some(_))),
        |fid, _, _, _, out: &mut Vec<u32>| out.push(fid as u32),
    );
    for chunk in fid_chunks {
        for fid in chunk {
            let f = fid as usize;
            pass_bits[f >> 6] |= 1u64 << (f & 63);
        }
    }
    pass_bits
}

#[inline]
pub(super) fn slice_has_unexcluded_file(
    file_start: u32,
    file_end: u32,
    excluded_bits: Option<&[u64]>,
) -> bool {
    let Some(hex) = excluded_bits else { return file_start < file_end };
    ((file_start as usize)..(file_end as usize))
        .any(|fid| (hex[fid >> 6] & (1u64 << (fid & 63))) == 0)
}

#[inline]
fn slice_has_candidate(
    file_start: u32,
    file_end: u32,
    candidate_bits: &[u64],
    excluded_bits: Option<&[u64]>,
) -> bool {
    ((file_start as usize)..(file_end as usize)).any(|fid| {
        let (w, bit) = (fid >> 6, 1u64 << (fid & 63));
        (candidate_bits[w] & bit) != 0
            && excluded_bits.is_none_or(|hex| (hex[w] & bit) == 0)
    })
}

#[inline]
fn is_transient_implicit_err(err: &io::Error) -> bool {
    matches!(
        err.kind(),
        io::ErrorKind::NotFound
            | io::ErrorKind::IsADirectory
            | io::ErrorKind::NotADirectory
    ) || is_eloop_err(err)
}

fn flush_worker_buffer(
    bufwtr: &termcolor::BufferWriter,
    worker: &mut crate::search::SearchWorker<termcolor::Buffer>,
    path: Option<&Path>,
    can_batch_writes: bool,
    force_drain: bool,
) -> bool {
    let cur_len = worker.printer().get_mut().as_slice().len();
    if cur_len == 0
        || (!force_drain
            && can_batch_writes
            && cur_len < crate::search::BATCH_FLUSH_BYTES)
    {
        return true;
    }
    let res =
        crate::search::flush_buffer_writer(bufwtr, worker.printer().get_mut());
    if let Err(err) = res {
        let is_pipe = err.kind() == io::ErrorKind::BrokenPipe;
        crate::handle_stdout_error(err, path);
        if is_pipe || messages::is_gnu_grep_compat() {
            return false;
        }
    }
    true
}

fn emit_direct_stats<W: termcolor::WriteColor + Send + 'static>(
    mode: SearchMode,
    mut stats: grep::printer::Stats,
    pruned_searches: u64,
    pruned_bytes: u64,
    started_at: Instant,
    worker: &mut crate::search::SearchWorker<W>,
) {
    stats.add_searches(pruned_searches);
    stats.add_bytes_searched(pruned_bytes);
    if let Err(err) = crate::print_stats(
        mode,
        &stats,
        started_at,
        worker.printer().get_mut(),
    ) && err.kind() == io::ErrorKind::BrokenPipe
    {
        crate::note_broken_pipe();
    }
}

fn emit_buffered_stats(
    mode: SearchMode,
    stats: grep::printer::Stats,
    pruned_searches: u64,
    pruned_bytes: u64,
    started_at: Instant,
    mut worker: crate::search::SearchWorker<termcolor::Buffer>,
    bufwtr: &termcolor::BufferWriter,
) {
    emit_direct_stats(
        mode,
        stats,
        pruned_searches,
        pruned_bytes,
        started_at,
        &mut worker,
    );
    let _ = flush_worker_buffer(bufwtr, &mut worker, None, true, true);
}

struct FusedWorkerState {
    matched: bool,
    muts: usize,
    eligible: u64,
    pruned_searches: u64,
    pruned_bytes: u64,
    stats: Option<grep::printer::Stats>,
    disp_buf: PathBuf,
    dir_cache: CachedIndexedDirFd,
}

/// Adds one worker's `--stats` to the total, once, as that worker exits.
fn merge_worker_stats(
    total: &Option<Mutex<grep::printer::Stats>>,
    local: &Option<grep::printer::Stats>,
) {
    if let (Some(total), Some(local)) = (total, local) {
        *total.lock().unwrap() += local;
    }
}

impl FusedWorkerState {
    fn new(stats: Option<grep::printer::Stats>) -> Self {
        Self {
            stats,
            matched: false,
            muts: 0,
            eligible: 0,
            pruned_searches: 0,
            pruned_bytes: 0,
            disp_buf: PathBuf::with_capacity(256),
            dir_cache: CachedIndexedDirFd::new(),
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn search_one_candidate(
        &mut self,
        name_cstr: &CStr,
        is_sym: bool,
        frec_size: u64,
        max_fs: Option<u64>,
        can_batch_writes: bool,
        bufwtr: &termcolor::BufferWriter,
        worker: &mut crate::search::SearchWorker<termcolor::Buffer>,
        stop: &AtomicBool,
    ) -> bool {
        let (file, fmeta) =
            match self.dir_cache.open_regular_file(name_cstr, is_sym) {
                Ok(Some(pair)) => pair,
                Ok(None) => {
                    self.muts += 1;
                    return true;
                }
                Err(open_err) => {
                    if !matches!(
                        open_err.kind(),
                        io::ErrorKind::NotFound | io::ErrorKind::IsADirectory
                    ) {
                        err_message!(
                            "{}: {}",
                            messages::stderr_path(&self.disp_buf).display(),
                            open_err
                        );
                    }
                    self.muts += 1;
                    return true;
                }
            };
        if let Some(limit) = max_fs
            && fmeta.len() > limit
        {
            if frec_size <= limit {
                self.muts += 1;
            }
            return true;
        }
        if !can_batch_writes
            && !worker.printer().get_mut().as_slice().is_empty()
        {
            worker.printer().get_mut().clear();
        }
        match worker.search_open_implicit_file(
            &self.disp_buf,
            &file,
            (fmeta.len() > 0).then_some(fmeta.len()),
        ) {
            Ok(res) => {
                self.eligible += 1;
                self.matched |= res.has_match();
                if let Some(ref mut stats) = self.stats {
                    *stats += res.stats().unwrap();
                }
            }
            Err(err) if err.kind() == io::ErrorKind::IsADirectory => {
                self.muts += 1;
                return true;
            }
            Err(err) => {
                self.eligible += 1;
                if err.kind() == io::ErrorKind::BrokenPipe {
                    crate::note_broken_pipe();
                    stop.store(true, Ordering::Relaxed);
                    return false;
                }
                err_message!(
                    "{}: {}",
                    messages::stderr_path(&self.disp_buf).display(),
                    err
                );
            }
        }
        drop(file);
        if !flush_worker_buffer(
            bufwtr,
            worker,
            Some(&self.disp_buf),
            can_batch_writes,
            false,
        ) {
            stop.store(true, Ordering::Relaxed);
            return false;
        }
        true
    }

    #[allow(clippy::too_many_arguments)]
    fn process_slice(
        &mut self,
        qsc: &QueryScope<'_>,
        root_raw: RawRootDir<'_>,
        watcher_clean: bool,
        sl: DirWorkSlice,
        candidate_bits: &[u64],
        hidden_excluded_bits: Option<&[u64]>,
        bufwtr: &termcolor::BufferWriter,
        worker: &mut crate::search::SearchWorker<termcolor::Buffer>,
        reported_bad_dirs: &Mutex<HashSet<u32>>,
        stop: &AtomicBool,
    ) {
        let (args, idx) = (qsc.args, qsc.idx);
        let drec = &idx.dirs()[sl.dir_idx as usize];
        let (dir_rel, local_dir_rel) = match qsc.scoped_dir_rels(
            drec,
            !args.hidden() && !qsc.has_whitelist_globs(),
        ) {
            Ok(Some(rels))
                if slice_has_unexcluded_file(
                    sl.file_start,
                    sl.file_end,
                    hidden_excluded_bits,
                ) =>
            {
                rels
            }
            Ok(_) => return,
            Err(()) => {
                self.dir_cache.reset();
                return;
            }
        };
        if watcher_clean
            && !slice_has_candidate(
                sl.file_start,
                sl.file_end,
                candidate_bits,
                hidden_excluded_bits,
            )
        {
            if self.stats.is_none() && self.eligible > 0 {
                return;
            }
            let Some(recs) = idx.files_range(sl.file_start, sl.file_end)
            else {
                self.muts += (sl.file_end - sl.file_start) as usize;
                return;
            };
            let (max_fs, max_b) = (args.max_filesize(), args.max_bytes());
            for (fid, frec) in (sl.file_start as usize..).zip(recs) {
                if hidden_excluded_bits.is_some_and(|hex| {
                    (hex[fid >> 6] & (1u64 << (fid & 63))) != 0
                }) || (frec.flags & FILE_FLAG_SYMLINK) != 0
                    || idx.rec_basename_cstr(frec).is_none()
                    || max_fs.is_some_and(|lim| frec.size > lim)
                {
                    continue;
                }
                self.eligible += 1;
                self.pruned_searches += 1;
                self.pruned_bytes +=
                    max_b.map_or(frec.size, |mb| frec.size.min(mb));
                if self.stats.is_none() {
                    break;
                }
            }
            return;
        }
        let Some(dir_cstr) = dir_rel_cstr(idx, drec) else {
            self.dir_cache.reset();
            return;
        };
        if let Err(first_err) = self.dir_cache.open_dir(
            root_raw,
            sl.dir_idx,
            dir_cstr,
            dir_rel,
            drec.is_follow_only(),
        ) {
            if let Some(open_err) = first_err
                && !matches!(
                    open_err.kind(),
                    io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
                )
                && !is_eloop_err(&open_err)
                && reported_bad_dirs.lock().unwrap().insert(sl.dir_idx)
            {
                let disp_dir = qsc.display_path(local_dir_rel);
                err_message!(
                    "{}: {}",
                    messages::stderr_path(&disp_dir).display(),
                    open_err
                );
            }
            self.muts += (sl.file_end - sl.file_start) as usize;
            return;
        }

        let mut dir_base_len: Option<usize> = None;

        let Some(recs) = idx.files_range(sl.file_start, sl.file_end) else {
            self.muts += (sl.file_end - sl.file_start) as usize;
            return;
        };
        let (max_fs, can_batch) =
            (args.max_filesize(), args.can_batch_buffer_writes());
        let batch_hint = drec.num_files as usize;

        for (fid, frec) in (sl.file_start as usize..).zip(recs) {
            if stop.load(Ordering::Relaxed) {
                break;
            }
            if hidden_excluded_bits
                .is_some_and(|hex| (hex[fid >> 6] & (1u64 << (fid & 63))) != 0)
            {
                continue;
            }
            let is_sym = (frec.flags & FILE_FLAG_SYMLINK) != 0;
            let Some(name_cstr) = idx.rec_basename_cstr(frec) else {
                continue;
            };
            if (candidate_bits[fid >> 6] & (1u64 << (fid & 63))) == 0 {
                if watcher_clean {
                    if !is_sym
                        && (self.stats.is_some() || self.eligible == 0)
                        && max_fs.is_none_or(|lim| frec.size <= lim)
                    {
                        self.eligible += 1;
                        self.pruned_searches += 1;
                        self.pruned_bytes += args
                            .max_bytes()
                            .map_or(frec.size, |mb| frec.size.min(mb));
                    }
                    continue;
                }
                let Ok(st) =
                    self.dir_cache.stat_file(name_cstr, is_sym, batch_hint)
                else {
                    self.muts += 1;
                    continue;
                };
                if !st.is_reg() {
                    self.muts += 1;
                    continue;
                }
                if frec.matches_vfs_file(&st) {
                    if (self.stats.is_some() || self.eligible == 0)
                        && max_fs.is_none_or(|lim| frec.size <= lim)
                    {
                        self.eligible += 1;
                        self.pruned_searches += 1;
                        self.pruned_bytes += args
                            .max_bytes()
                            .map_or(frec.size, |mb| frec.size.min(mb));
                    }
                    continue;
                }
                self.muts += 1;
                if max_fs.is_some_and(|lim| st.size() > lim) {
                    continue;
                }
            }

            let Some(name_str) = idx.rec_name(frec) else { continue };
            let base_len = *dir_base_len.get_or_insert_with(|| {
                qsc.push_dir_base(local_dir_rel, &mut self.disp_buf);
                self.disp_buf.as_os_str().len()
            });
            self.disp_buf.push(name_str);

            let keep_going = self.search_one_candidate(
                name_cstr, is_sym, frec.size, max_fs, can_batch, bufwtr,
                worker, stop,
            );
            truncate_path(&mut self.disp_buf, base_len);
            if !keep_going {
                break;
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) fn execute_fused_dirfd_search(
    qsc: &QueryScope<'_>,
    mode: SearchMode,
    matcher: PatternMatcher,
    root_raw: RawRootDir<'_>,
    watcher_clean: bool,
    slices: &[DirWorkSlice],
    candidate_bits: &[u64],
    hidden_excluded_bits: Option<&[u64]>,
) -> anyhow::Result<bool> {
    let (args, idx) = (qsc.args, qsc.idx);
    let started_at = Instant::now();
    let bufwtr = args.buffer_writer();
    let stats = args.stats().map(Mutex::new);
    let fused_counters = Mutex::new((0u64, 0u64, 0u64));
    let reported_bad_dirs: Mutex<HashSet<u32>> = Mutex::new(HashSet::new());
    let (matched, stop) = (AtomicBool::new(false), AtomicBool::new(false));
    let (total_muts, next_slice) = (AtomicUsize::new(0), AtomicUsize::new(0));
    let worker_template = args.search_worker(
        matcher,
        args.searcher()?,
        args.printer(mode, bufwtr.buffer()),
    )?;
    let cap_threads = if idx.num_files() > 40_000 { 8 } else { 6 };
    let nthreads =
        args.threads().min(cap_threads).min(slices.len().div_ceil(4).max(1));

    run_cloned_workers(
        nthreads,
        512 * 1024,
        &worker_template,
        |mut worker| {
            let mut st = FusedWorkerState::new(args.stats());
            loop {
                if stop.load(Ordering::Relaxed) {
                    break;
                }
                let base = next_slice.fetch_add(4, Ordering::Relaxed);
                if base >= slices.len() {
                    break;
                }
                for &sl in &slices[base..(base + 4).min(slices.len())] {
                    if stop.load(Ordering::Relaxed) {
                        break;
                    }
                    st.process_slice(
                        qsc,
                        root_raw,
                        watcher_clean,
                        sl,
                        candidate_bits,
                        hidden_excluded_bits,
                        &bufwtr,
                        &mut worker,
                        &reported_bad_dirs,
                        &stop,
                    );
                }
            }
            let _ =
                flush_worker_buffer(&bufwtr, &mut worker, None, true, true);
            merge_worker_stats(&stats, &st.stats);
            if st.matched {
                matched.store(true, Ordering::Relaxed);
            }
            if st.muts > 0 {
                total_muts.fetch_add(st.muts, Ordering::Relaxed);
            }
            if st.eligible > 0 || st.pruned_searches > 0 || st.pruned_bytes > 0
            {
                let mut c = fused_counters.lock().unwrap();
                c.0 += st.eligible;
                c.1 += st.pruned_searches;
                c.2 += st.pruned_bytes;
            }
        },
    );

    if should_trigger_async_refresh(
        qsc.idx_root,
        idx.num_files(),
        total_muts.load(Ordering::Relaxed),
        0,
    ) {
        spawn_opportunistic_index_refresh(qsc.idx_root);
    }

    let (total_eligible, total_pruned_searches, total_pruned_bytes) =
        *fused_counters.lock().unwrap();
    if args.has_implicit_path() && total_eligible == 0 {
        crate::eprint_nothing_searched();
    }
    if let Some(locked) = stats {
        emit_buffered_stats(
            mode,
            locked.into_inner().unwrap(),
            total_pruned_searches,
            total_pruned_bytes,
            started_at,
            worker_template,
            &bufwtr,
        );
    }
    Ok(matched.load(Ordering::Relaxed))
}

pub(super) type CandidatePathEntry =
    (PathBuf, Option<(Arc<RootDirHandle>, String)>, bool);

fn search_candidate_entry<W: termcolor::WriteColor + Send + 'static>(
    worker: &mut crate::search::SearchWorker<W>,
    path: &Path,
    nofollow_target: &Option<(Arc<RootDirHandle>, String)>,
    is_explicit: bool,
    take_write_err: impl FnOnce(&mut W) -> bool,
    on_stats: impl FnOnce(&grep::printer::Stats),
) -> Option<bool> {
    let res = if is_explicit {
        worker.search_explicit_path(path)
    } else if let Some((ref root_dir_f, ref rel)) = *nofollow_target {
        open_root_regular_rel_nosym(root_dir_f.raw(), rel).and_then(
            |(file, len)| {
                worker.search_open_implicit_file(
                    path,
                    &file,
                    (len > 0).then_some(len),
                )
            },
        )
    } else {
        worker.search_implicit_path(path)
    };
    match res {
        Ok(sr) => {
            if let Some(st) = sr.stats() {
                on_stats(st);
            }
            Some(sr.has_match())
        }
        Err(err) if err.kind() == io::ErrorKind::BrokenPipe => {
            crate::note_broken_pipe();
            None
        }
        Err(err) => {
            if take_write_err(worker.printer().get_mut()) {
                crate::handle_stdout_error(err, Some(path));
                if messages::is_gnu_grep_compat() {
                    return None;
                }
                return Some(false);
            }
            if !is_explicit && is_transient_implicit_err(&err) {
                return Some(false);
            }
            err_message!("{}: {}", messages::stderr_path(path).display(), err);
            Some(false)
        }
    }
}

fn candidates_exceed_byte_floor(
    display_paths: &[CandidatePathEntry],
    floor: u64,
) -> bool {
    let mut total = 0u64;
    for &(ref path, _, is_explicit) in display_paths {
        let len = if is_explicit {
            fs::metadata(path).map_or(0, |m| m.len())
        } else {
            fs::symlink_metadata(path).map_or(0, |m| m.len())
        };
        total = total.saturating_add(len);
        if total >= floor {
            return true;
        }
    }
    false
}

pub(super) fn execute_candidate_search(
    args: &HiArgs,
    mode: SearchMode,
    matcher: PatternMatcher,
    display_paths: &[CandidatePathEntry],
    pruned_searches: u64,
    pruned_bytes: u64,
) -> anyhow::Result<bool> {
    let started_at = Instant::now();
    let heavy_small_batch = display_paths.len() >= 2
        && display_paths.len() <= 24
        && args.threads() > 1
        && candidates_exceed_byte_floor(display_paths, 512 * 1024);
    let single_thread = display_paths.is_empty()
        || args.threads() == 1
        || (display_paths.len() <= 24 && !heavy_small_batch);
    if single_thread {
        let mut matched = false;
        let mut stats = args.stats();
        if display_paths.is_empty() && stats.is_none() {
            return Ok(false);
        }
        let mut worker = args.search_worker(
            matcher,
            args.searcher()?,
            args.printer_single_thread(mode, args.stdout()),
        )?;
        for &(ref path, ref nofollow_target, is_explicit) in display_paths {
            let Some(hit) = search_candidate_entry(
                &mut worker,
                path,
                nofollow_target,
                is_explicit,
                |w| w.take_write_error_flag(),
                |s| {
                    if let Some(ref mut st) = stats {
                        *st += s;
                    }
                },
            ) else {
                break;
            };
            matched |= hit;
            if matched && args.quit_after_match() {
                break;
            }
        }
        if let Some(st) = stats {
            emit_direct_stats(
                mode,
                st,
                pruned_searches,
                pruned_bytes,
                started_at,
                &mut worker,
            );
        }
        if let Err(err) = io::Write::flush(worker.printer().get_mut()) {
            let _ = worker.printer().get_mut().take_write_error_flag();
            crate::handle_stdout_error(err, None);
        }
        return Ok(matched);
    }

    let bufwtr = args.buffer_writer();
    let can_batch_writes = args.can_batch_buffer_writes();
    let stats = args.stats().map(Mutex::new);
    let (matched, stop, next) =
        (AtomicBool::new(false), AtomicBool::new(false), AtomicUsize::new(0));
    let worker_template = args.search_worker(
        matcher,
        args.searcher()?,
        args.printer(mode, bufwtr.buffer()),
    )?;
    let thread_cap = if display_paths.len() >= 512 { 8 } else { 4 };
    let scaled_threads = if args.has_file_separator() || heavy_small_batch {
        display_paths.len()
    } else {
        display_paths.len().div_ceil(8).max(2)
    };
    let nthreads = args
        .threads()
        .min(thread_cap)
        .min(scaled_threads)
        .min(display_paths.len());

    run_cloned_workers(
        nthreads,
        512 * 1024,
        &worker_template,
        |mut worker| {
            let mut local_matched = false;
            let mut local_stats = args.stats();
            loop {
                if stop.load(Ordering::Relaxed) {
                    break;
                }
                let rem = display_paths
                    .len()
                    .saturating_sub(next.load(Ordering::Relaxed));
                if rem == 0 {
                    break;
                }
                let step = if args.quit_after_match() {
                    (rem / nthreads.saturating_mul(2).max(1)).clamp(1, 4)
                } else {
                    (rem / nthreads.saturating_mul(4).max(1)).clamp(1, 8)
                };
                let base = next.fetch_add(step, Ordering::Relaxed);
                if base >= display_paths.len() {
                    break;
                }
                for &(ref path, ref nofollow_target, is_explicit) in
                    &display_paths
                        [base..(base + step).min(display_paths.len())]
                {
                    if stop.load(Ordering::Relaxed) {
                        break;
                    }
                    if !can_batch_writes
                        && !worker.printer().get_mut().as_slice().is_empty()
                    {
                        worker.printer().get_mut().clear();
                    }
                    let Some(hit) = search_candidate_entry(
                        &mut worker,
                        path,
                        nofollow_target,
                        is_explicit,
                        |_| false,
                        |s| {
                            if let Some(ref mut st) = local_stats {
                                *st += s;
                            }
                        },
                    ) else {
                        stop.store(true, Ordering::Relaxed);
                        break;
                    };
                    if hit {
                        local_matched = true;
                        if args.quit_after_match() {
                            matched.store(true, Ordering::Relaxed);
                            stop.store(true, Ordering::Relaxed);
                        }
                    }
                    if !flush_worker_buffer(
                        &bufwtr,
                        &mut worker,
                        Some(path),
                        can_batch_writes,
                        false,
                    ) {
                        stop.store(true, Ordering::Relaxed);
                        break;
                    }
                }
            }
            let _ =
                flush_worker_buffer(&bufwtr, &mut worker, None, true, true);
            merge_worker_stats(&stats, &local_stats);
            if local_matched {
                matched.store(true, Ordering::Relaxed);
            }
        },
    );

    if let Some(locked) = stats {
        emit_buffered_stats(
            mode,
            locked.into_inner().unwrap(),
            pruned_searches,
            pruned_bytes,
            started_at,
            worker_template,
            &bufwtr,
        );
    }
    Ok(matched.load(Ordering::Relaxed))
}

#[inline]
fn is_removable_cache_entry(ft: &fs::FileType) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::FileTypeExt;
        ft.is_file() || ft.is_socket()
    }
    #[cfg(not(unix))]
    {
        ft.is_file()
    }
}

#[cold]
#[inline(never)]
pub(crate) fn clear_cache() -> anyhow::Result<String> {
    let dir = cache_dir();
    if !is_trusted_owner_dir(&dir) {
        return Ok(format!(
            "ZenGrep cache is already empty ({})",
            dir.display()
        ));
    }
    super::watch_daemon::stop_all_watchers_in_dir(&dir);
    let (mut removed, mut bytes) = (0usize, 0u64);
    for entry in fs::read_dir(&dir)? {
        let entry = entry?;
        let fname = entry.file_name();
        let Some(name_str) = fname.to_str() else { continue };
        if !is_zrg_cache_artifact_name(name_str) {
            continue;
        }
        let Ok(ft) = entry.file_type() else { continue };
        if !is_removable_cache_entry(&ft) {
            continue;
        }
        let len = entry.metadata().map(|m| m.len()).unwrap_or(0);
        if fs::remove_file(entry.path()).is_ok() {
            bytes += len;
            removed += 1;
        }
    }
    Ok(format!(
        "Cleared {removed} cached index file(s) ({:.2} MiB) from {}",
        bytes as f64 / (1024.0 * 1024.0),
        dir.display()
    ))
}

fn format_relative_age(modified: Option<SystemTime>) -> String {
    let Some(ts) = modified else { return "unknown age".to_owned() };
    let Ok(dur) = SystemTime::now().duration_since(ts) else {
        return "just now".to_owned();
    };
    let secs = dur.as_secs();
    if secs < 60 {
        "just now".to_owned()
    } else if secs < 3600 {
        format!("{}m ago", secs / 60)
    } else if secs < 86_400 {
        format!("{}h ago", secs / 3600)
    } else {
        format!("{}d ago", secs / 86_400)
    }
}

#[cold]
#[inline(never)]
pub(crate) fn status_report(
    target_root: Option<&Path>,
) -> anyhow::Result<String> {
    status_report_inner(target_root, false)
}

pub(crate) fn doctor_status_report(
    target_root: Option<&Path>,
) -> anyhow::Result<String> {
    status_report_inner(target_root, true)
}

#[inline]
fn format_report_path(path: &Path, redact_home: bool) -> String {
    if redact_home {
        crate::doctor::redact_home_path(path)
    } else {
        crate::messages::sanitize_display_path(path)
    }
}

#[cold]
#[inline(never)]
fn status_report_inner(
    target_root: Option<&Path>,
    redact_for_doctor: bool,
) -> anyhow::Result<String> {
    use std::fmt::Write as _;
    let dir = cache_dir();
    let mut out = String::new();
    writeln!(
        out,
        "ZenGrep (zrg) cache directory: {}",
        format_report_path(&dir, redact_for_doctor)
    )?;
    if !is_trusted_owner_dir(&dir) {
        writeln!(out, "Cached indexes: 0 (0.00 MiB)")?;
    } else {
        struct EntryRow {
            name: String,
            root: String,
            num_files: u32,
            bytes: u64,
            age: String,
            missing_root: bool,
        }
        let mut rows = Vec::new();
        let (mut invalid_files, mut total_bytes) = (0usize, 0u64);
        for entry in fs::read_dir(&dir)? {
            let p = entry?.path();
            if p.extension() != Some(OsStr::new("zidx")) {
                continue;
            }
            match inspect_zidx_header(&p, false) {
                Some(sum) => {
                    let rp = Path::new(&sum.root);
                    let name = rp
                        .file_name()
                        .and_then(OsStr::to_str)
                        .unwrap_or(&sum.root)
                        .to_owned();
                    total_bytes += sum.file_len;
                    rows.push(EntryRow {
                        name,
                        missing_root: !rp.exists(),
                        root: sum.root,
                        num_files: sum.hdr.num_files,
                        bytes: sum.file_len,
                        age: format_relative_age(sum.modified),
                    });
                }
                None => invalid_files += 1,
            }
        }
        rows.sort_by(|a, b| {
            b.bytes.cmp(&a.bytes).then_with(|| a.name.cmp(&b.name))
        });
        let mib = total_bytes as f64 / (1024.0 * 1024.0);
        if invalid_files > 0 {
            writeln!(
                out,
                "Cached indexes: {} ({mib:.2} MiB; {invalid_files} outdated/unrecognized)",
                rows.len()
            )?;
        } else {
            writeln!(out, "Cached indexes: {} ({mib:.2} MiB)", rows.len())?;
        }
        let active_watchers =
            super::watch_daemon::count_active_watchers_in_dir(&dir);
        writeln!(
            out,
            "Active ephemeral OS watchers: {active_watchers} (15m idle auto-exit)"
        )?;
        if redact_for_doctor {
            if !rows.is_empty() {
                writeln!(
                    out,
                    "  (per-project paths omitted in --doctor for privacy; run `zrg --zrg-status` to list cached roots)"
                )?;
            }
        } else {
            for r in &rows {
                let suffix =
                    if r.missing_root { " [unmounted/missing]" } else { "" };
                writeln!(
                    out,
                    "  - {:<18} {:>8} files   {:>6.2} MiB   {:<10} ({}{})",
                    crate::messages::sanitize_display_str(&r.name),
                    r.num_files,
                    r.bytes as f64 / (1024.0 * 1024.0),
                    r.age,
                    crate::messages::sanitize_display_str(&r.root),
                    suffix
                )?;
            }
        }
    }

    if let Some(canon) =
        target_root.and_then(|r| super::canonicalize_clean(r).ok())
    {
        let build_root = promote_to_enclosing_git_root(&canon);
        let disp_root = format_report_path(&build_root, redact_for_doctor);
        let idx_path = index_file_path(&build_root);
        if idx_path.exists() {
            if let Some(idx) =
                load_index(&build_root).filter(|i| i.verify_all_meta_blocks())
            {
                let sz = fs::metadata(&idx_path).map(|m| m.len()).unwrap_or(0)
                    as f64
                    / (1024.0 * 1024.0);
                let state_tag =
                    if (idx.hdr.flags & super::HDR_FLAG_HAS_NON_UTF8) != 0 {
                        "BYPASSED (non_utf8_filename)"
                    } else {
                        "INDEXED"
                    };
                writeln!(
                    out,
                    "Target root: {disp_root} -> {state_tag} ({} files, {} chunks, {} trigrams, {sz:.2} MiB at {})",
                    idx.hdr.num_files,
                    idx.hdr.num_chunks,
                    idx.hdr.num_tris,
                    format_report_path(&idx_path, redact_for_doctor),
                )?;
            } else {
                writeln!(
                    out,
                    "Target root: {disp_root} -> index corrupt/outdated, will rebuild automatically"
                )?;
            }
        } else {
            writeln!(
                out,
                "Target root: {disp_root} -> not yet indexed (run `zrg --zrg-warm` to build immediately)"
            )?;
        }
    }
    Ok(out)
}

#[cold]
#[inline(never)]
pub(crate) fn warm_roots_report(
    roots: &[PathBuf],
    threads: usize,
) -> anyhow::Result<String> {
    use std::fmt::Write as _;
    let mut out = String::new();
    let mut seen = HashSet::new();
    for raw_root in roots {
        let canon = super::canonicalize_clean(raw_root)?;
        if crate::safety_guard::is_umbrella_dir(&canon) {
            crate::safety_guard::check_bounded_discovery(
                std::slice::from_ref(&canon),
                &canon,
                None,
            )?;
        }
        let target = promote_to_enclosing_git_root(&canon);
        if !seen.insert(target.clone()) {
            continue;
        }
        let t0 = Instant::now();
        build_index_for_root_opts(&target, threads.clamp(1, 16), true)?;
        let elapsed = t0.elapsed().as_secs_f64();
        let sz_mib = fs::metadata(index_file_path(&target))
            .map(|m| m.len())
            .unwrap_or(0) as f64
            / (1024.0 * 1024.0);
        let (n_files, n_chunks) = load_index(&target)
            .map(|idx| (idx.hdr.num_files, idx.hdr.num_chunks))
            .unwrap_or((0, 0));
        let disp_proj = target
            .file_name()
            .map(|s| crate::messages::sanitize_display_path(Path::new(s)))
            .unwrap_or_else(|| "root".to_owned());
        let disp_target = crate::messages::sanitize_display_path(&target);
        if crate::telemetry::env_bool_flag("ZRG_WATCH") != Some(false) {
            super::watch_daemon::spawn_background_watcher(&target);
        }
        writeln!(
            out,
            "Warmed {disp_proj} ({disp_target}) -> {n_files} files, {n_chunks} chunks, {sz_mib:.2} MiB in {elapsed:.2}s"
        )?;
    }
    if out.is_empty() {
        writeln!(out, "No eligible directories found to warm.")?;
    }
    Ok(out)
}
