/*!
The half of the watcher that runs inside a searching `zrg`: finding, starting, and stopping watchers,
asking them about an index, and turning their answers into files to search.
*/

#[cfg(any(target_os = "linux", target_os = "macos"))]
use std::{
    path::{Path, PathBuf},
    sync::Arc,
};

#[cfg(any(target_os = "linux", target_os = "macos"))]
use crate::trigram_index::{
    DiskDirRec, DiskFileRec, FILE_FLAG_BINARY_NUL, FILE_FLAG_HIDDEN_DEFAULT,
    FILE_FLAG_MULTI_HARDLINK, FILE_FLAG_SYMLINK, QueryScope, RawRootDir,
    RootDirHandle, RootSearchPrep, format_display_path, index_file_path,
    indexed_dir_in_scope, push_dot_git_supplement, rel_within_sub,
    should_trigger_async_refresh, spawn_background_index_build,
    spawn_opportunistic_index_refresh,
    zidx_scope::{
        ancestor_scope_has_stale_ignore_or_nested_git,
        dir_gained_ignore_or_git, ignore_stamps_match,
        local_file_within_max_depth, matches_any_basename_suffix,
    },
    zidx_vfs,
};

#[derive(Debug)]
#[cfg_attr(
    not(any(target_os = "linux", target_os = "macos")),
    allow(dead_code)
)]
pub(in crate::trigram_index) enum WatchStatus {
    Clean,
    DirtyDirs(Vec<u32>),
    Fallback { should_spawn: bool },
}

/// Rebuilds an index that no longer covers all folders, once it is older than a size-scaled cooldown.
#[cfg(any(target_os = "linux", target_os = "macos"))]
fn refresh_outgrown_index(idx_root: &Path, num_files: usize) {
    let cooldown =
        std::time::Duration::from_secs(30 + (num_files / 1_000) as u64);
    let old_enough = std::fs::metadata(index_file_path(idx_root))
        .and_then(|m| m.modified())
        .is_ok_and(|t| t.elapsed().is_ok_and(|age| age >= cooldown));
    if old_enough {
        spawn_background_index_build(idx_root);
    }
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
mod rpc {
    use std::{
        fs::{self, File},
        io::{Read, Write},
        os::unix::{fs::FileTypeExt, net::UnixStream},
        path::{Path, PathBuf},
        sync::Arc,
        time::Duration,
    };

    use grep::regex::TrigramPlan;

    use super::super::imp::{
        DIRECT_EMIT_CANDIDATE_CAP, FileIdStamp, MAX_DIRTY_DIRS,
        MAX_REQUEST_PART, REQ_BY_MTIME, REQ_BY_PATH, REQ_GLOBS, REQ_HIDDEN,
        REQ_REVERSE, REQ_TOTALS, REQ_TYPES, REQUEST_HEAD, STATUS_CLEAN,
        STATUS_CLEAN_VERIFIED, STATUS_DIRTY_DIRS, STATUS_FILES_STREAM,
        STATUS_SPARSE_CANDIDATES, STATUS_SPARSE_JSON, connect_sock_in_dir,
        current_ignore_env_fp, prepare_authenticated_stream,
        receive_with_file, watch_lock_path, watch_sock_name,
    };
    use super::WatchStatus;
    use crate::{
        flags::{
            HiArgs, PosDirSpec, SearchMode, SortModeKind, WatcherFilterSpec,
        },
        trigram_index::{
            LoadedIndex, RootDirHandle, RootSearchPrep, cache_dir,
            index_file_path, passes_globs_and_types,
            promote_to_enclosing_git_root, push_dot_git_supplement, zidx_vfs,
        },
    };

    /// `<watch_stem>.wfail` records the header checksum of an index the watcher already failed to
    /// set up on, so queries stop respawning it until a different index or engine is published.
    #[inline]
    fn watch_fail_path(cdir: &Path, canon_root: &Path) -> PathBuf {
        zidx_vfs::cache_artifact_path(
            cdir,
            &zidx_vfs::watch_stem(canon_root),
            "wfail",
        )
    }

    /// `stale` marks an index that no longer matches the directory tree, which a rebuild cures.
    pub(in crate::trigram_index) fn record_watch_fail(
        cdir: &Path,
        canon_root: &Path,
        header_csum: u64,
        stale: bool,
    ) {
        if let Ok(mut f) = zidx_vfs::open_private_rw_file(
            &watch_fail_path(cdir, canon_root),
            true,
        ) {
            let mut rec = [u8::from(stale); 9];
            rec[..8].copy_from_slice(&header_csum.to_le_bytes());
            let _ = f.write_all(&rec);
        }
    }

    fn read_watch_fail(cdir: &Path, canon_root: &Path) -> Option<(u64, bool)> {
        let (mut f, len) = zidx_vfs::open_verified_zidx_file(
            &watch_fail_path(cdir, canon_root),
        )?;
        let mut buf = [0u8; 9];
        (len == 9 && f.read_exact(&mut buf).is_ok()).then(|| {
            (u64::from_le_bytes(buf[..8].try_into().unwrap()), buf[8] != 0)
        })
    }

    const WATCH_BACKOFF_MS: u64 = 5_000;

    #[inline]
    fn now_epoch_ms() -> u64 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_millis() as u64)
    }

    #[inline]
    fn is_io_timeout(err: &std::io::Error) -> bool {
        matches!(
            err.kind(),
            std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
        )
    }

    #[inline]
    fn watch_backoff_path(cdir: &Path, canon_root: &Path) -> PathBuf {
        zidx_vfs::cache_artifact_path(
            cdir,
            &zidx_vfs::watch_stem(canon_root),
            "wbackoff",
        )
    }

    fn record_watch_backoff(cdir: &Path, canon_root: &Path) {
        let until_ms = now_epoch_ms().saturating_add(WATCH_BACKOFF_MS);
        if let Ok(mut f) = zidx_vfs::open_private_rw_file(
            &watch_backoff_path(cdir, canon_root),
            true,
        ) {
            let _ = f.write_all(&until_ms.to_le_bytes());
        }
    }

    fn has_active_watch_backoff(cdir: &Path, canon_root: &Path) -> bool {
        let p = watch_backoff_path(cdir, canon_root);
        let Some((mut f, len)) = zidx_vfs::open_verified_zidx_file(&p) else {
            return false;
        };
        let mut buf = [0u8; 8];
        if len == 8
            && f.read_exact(&mut buf).is_ok()
            && now_epoch_ms() < u64::from_le_bytes(buf)
        {
            return true;
        }
        let _ = fs::remove_file(&p);
        false
    }

    pub(in crate::trigram_index) fn clear_watch_fail(
        cdir: &Path,
        canon_root: &Path,
    ) {
        let _ = fs::remove_file(watch_fail_path(cdir, canon_root));
        let _ = fs::remove_file(watch_backoff_path(cdir, canon_root));
    }

    /// Asks the watcher whether `idx` is still current. A verified-clean reply (the daemon fully
    /// checksummed this exact inode) marks every meta block of `idx` as verified.
    pub(in crate::trigram_index) fn query_repo_status(
        canon_root: &Path,
        idx: &LoadedIndex,
    ) -> WatchStatus {
        let stamp = idx
            .idx_file
            .metadata()
            .ok()
            .and_then(|m| FileIdStamp::from_meta(&m));
        let (status, verified) = query_repo_status_in(
            &cache_dir(),
            canon_root,
            idx.hdr.header_checksum,
            stamp,
        );
        if matches!(status, WatchStatus::Fallback { should_spawn: false })
            && read_watch_fail(&cache_dir(), canon_root)
                == Some((idx.hdr.header_checksum, true))
        {
            super::refresh_outgrown_index(canon_root, idx.num_files());
        }
        if verified {
            idx.mark_all_meta_verified();
        }
        status
    }

    /// Returns the status plus whether the daemon vouched for `stamp`'s inode.
    fn query_repo_status_in(
        cdir: &Path,
        canon_root: &Path,
        expected_header_csum: u64,
        stamp: Option<FileIdStamp>,
    ) -> (WatchStatus, bool) {
        if has_active_watch_backoff(cdir, canon_root) {
            return (WatchStatus::Fallback { should_spawn: false }, false);
        }
        let respawn = || WatchStatus::Fallback {
            should_spawn: read_watch_fail(cdir, canon_root)
                .map(|(csum, _)| csum)
                != Some(expected_header_csum),
        };
        let Some(mut stream) =
            connect_sock_in_dir(cdir, &watch_sock_name(canon_root))
        else {
            return (respawn(), false);
        };
        if !prepare_authenticated_stream(&stream, 80) {
            return (WatchStatus::Fallback { should_spawn: false }, false);
        }
        let mut req = [0u8; 49];
        req[0] = b'Q';
        req[1..9].copy_from_slice(&expected_header_csum.to_le_bytes());
        if let Some(st) = stamp {
            req[9..].copy_from_slice(&st.to_le_bytes());
        }
        let mut tag = [0u8; 1];
        if let Err(err) =
            stream.write_all(&req).and_then(|()| stream.read_exact(&mut tag))
        {
            if is_io_timeout(&err) {
                record_watch_backoff(cdir, canon_root);
                return (WatchStatus::Fallback { should_spawn: false }, false);
            }
            return (respawn(), false);
        }
        let status = match tag[0] {
            STATUS_CLEAN_VERIFIED => {
                return (WatchStatus::Clean, stamp.is_some());
            }
            STATUS_CLEAN => WatchStatus::Clean,
            STATUS_DIRTY_DIRS => {
                let mut cnt_buf = [0u8; 2];
                let cnt = match stream.read_exact(&mut cnt_buf) {
                    Ok(()) => usize::from(u16::from_le_bytes(cnt_buf)),
                    Err(err) => {
                        if is_io_timeout(&err) {
                            record_watch_backoff(cdir, canon_root);
                        }
                        0
                    }
                };
                let mut raw = vec![0u8; cnt.min(MAX_DIRTY_DIRS) * 4];
                if cnt == 0 || cnt > MAX_DIRTY_DIRS {
                    WatchStatus::Fallback { should_spawn: false }
                } else if let Err(err) = stream.read_exact(&mut raw) {
                    if is_io_timeout(&err) {
                        record_watch_backoff(cdir, canon_root);
                    }
                    WatchStatus::Fallback { should_spawn: false }
                } else {
                    let (dis, _) = raw.as_chunks::<4>();
                    WatchStatus::DirtyDirs(
                        dis.iter().map(|di| u32::from_le_bytes(*di)).collect(),
                    )
                }
            }
            _ => WatchStatus::Fallback { should_spawn: false },
        };
        (status, false)
    }

    pub(in crate::trigram_index) fn spawn_background_watcher(
        canon_root: &Path,
    ) {
        let dir = cache_dir();
        let cur_stem = zidx_vfs::watch_stem(canon_root);
        let root_prefix = &cur_stem.as_str()[..24];
        for_each_watch_sock(&dir, |s, ent| {
            let Some(stem) = s.strip_suffix(".wsock") else {
                return;
            };
            if stem != cur_stem.as_str() && stem.starts_with(root_prefix) {
                let sock_idle = ent
                    .metadata()
                    .and_then(|m| m.modified())
                    .ok()
                    .and_then(|t| t.elapsed().ok())
                    .is_some_and(|age| age >= Duration::from_secs(60));
                if let Some(mut stream) = connect_sock_in_dir(&dir, s) {
                    if !sock_idle {
                        return;
                    }
                    let _ = stream
                        .set_write_timeout(Some(Duration::from_millis(25)));
                    let _ = stream
                        .set_read_timeout(Some(Duration::from_millis(25)));
                    let _ = stream.write_all(b"S");
                    let _ = stream.read(&mut [0u8; 1]);
                }
                let _ = fs::remove_file(ent.path());
                let _ = fs::remove_file(zidx_vfs::cache_artifact_path(
                    &dir, stem, "wbackoff",
                ));
            }
        });
        zidx_vfs::spawn_holding_flock(
            &watch_lock_path(canon_root),
            "--zrg-watch-internal",
            canon_root,
        );
    }

    /// Visits every `.wsock` socket entry in `dir` by name, whichever engine build bound it.
    fn for_each_watch_sock(
        dir: &Path,
        mut f: impl FnMut(&str, &fs::DirEntry),
    ) {
        let Ok(rd) = fs::read_dir(dir) else { return };
        for ent in rd.flatten() {
            let fname = ent.file_name();
            if let Some(s) =
                fname.to_str().filter(|s| zidx_vfs::has_hex32_ext(s, ".wsock"))
                && ent.file_type().is_ok_and(|ft| ft.is_socket())
            {
                f(s, &ent);
            }
        }
    }

    /// Counts watchers answering on their socket (a read-only probe that never contends for `.wlock`).
    pub(in crate::trigram_index) fn count_active_watchers_in_dir(
        dir: &Path,
    ) -> usize {
        let mut active = 0usize;
        for_each_watch_sock(dir, |s, _| {
            active += usize::from(connect_sock_in_dir(dir, s).is_some())
        });
        active
    }

    pub(in crate::trigram_index) fn stop_all_watchers_in_dir(dir: &Path) {
        for_each_watch_sock(dir, |s, ent| {
            if let Some(mut stream) = connect_sock_in_dir(dir, s) {
                let _ =
                    stream.set_write_timeout(Some(Duration::from_millis(25)));
                let _ =
                    stream.set_read_timeout(Some(Duration::from_millis(25)));
                let _ = stream.write_all(b"S");
                let _ = stream.read(&mut [0u8; 1]);
            }
            let _ = fs::remove_file(ent.path());
            if let Some(stem) = s.strip_suffix(".wsock") {
                let _ = fs::remove_file(zidx_vfs::cache_artifact_path(
                    dir, stem, "wbackoff",
                ));
            }
        });
    }

    fn encode_trigram_plan_from(
        plan: &TrigramPlan,
        out: &mut Vec<u8>,
        base_off: usize,
    ) -> bool {
        if out.len().saturating_sub(base_off) > MAX_REQUEST_PART {
            return false;
        }
        let (tag, children) = match plan {
            TrigramPlan::All => {
                out.push(0);
                return true;
            }
            TrigramPlan::Tri(t) => {
                out.push(1);
                out.extend_from_slice(t);
                return true;
            }
            TrigramPlan::And(ch) => (2, ch),
            TrigramPlan::FileAnd(ch) => (3, ch),
            TrigramPlan::Or(ch) => (4, ch),
        };
        let Ok(n) = u8::try_from(children.len()) else { return false };
        out.extend_from_slice(&[tag, n]);
        children.iter().all(|c| encode_trigram_plan_from(c, out, base_off))
    }

    fn push_chunk(tag: u8, body: &[u8], out: &mut Vec<u8>) {
        out.push(tag);
        out.extend_from_slice(&(body.len() as u16).to_le_bytes());
        out.extend_from_slice(body);
    }

    /// Appends a list of up to 48 names, the first bit of each length marking a whole name.
    fn push_list<'a>(
        tag: u8,
        items: impl ExactSizeIterator<Item = (bool, &'a [u8])>,
        out: &mut Vec<u8>,
    ) -> bool {
        let count = items.len();
        let mut body = Vec::new();
        for (whole, text) in items {
            if text.is_empty()
                || text.len() > 64
                || body.len() + 1 + text.len() > 512
            {
                return false;
            }
            body.push((text.len() as u8) | if whole { 0x80 } else { 0 });
            body.extend_from_slice(text);
        }
        let fits = (1..=48).contains(&count);
        if fits {
            push_chunk(tag, &body, out);
        }
        fits
    }

    /// Encodes `max_depth` + `WatcherFilterSpec` as self-delimiting TLV chunks; returns `true` iff exact.
    fn encode_watcher_filter(
        max_depth: Option<usize>,
        spec: &WatcherFilterSpec<'_>,
        out: &mut Vec<u8>,
    ) -> Option<bool> {
        fn named(
            list: &[(bool, Vec<u8>)],
        ) -> impl ExactSizeIterator<Item = (bool, &[u8])> {
            list.iter().map(|(whole, text)| (*whole, text.as_slice()))
        }
        if let Some(d) = max_depth {
            push_chunk(0xfe, &(d.min(65_534) as u16).to_le_bytes(), out);
        }
        let mut exact = spec.is_exact;
        let mut truncated = false;
        match spec.pos_dir {
            Some(PosDirSpec::Single(pref)) => {
                let fits = (1..=2048).contains(&pref.len());
                if fits {
                    push_chunk(
                        if spec.dir_pref_exact { 6 } else { 2 },
                        pref.as_bytes(),
                        out,
                    );
                } else {
                    truncated = true;
                }
                exact &= fits;
            }
            Some(PosDirSpec::Multi(ref list)) => {
                let tag = if spec.dir_pref_exact { 9 } else { 10 };
                let fits = push_list(
                    tag,
                    list.iter().map(|p| (false, p.as_slice())),
                    out,
                );
                truncated |= !fits;
                exact &= fits;
            }
            None => {}
        }
        if let Some(ref list) = spec.pos_names {
            let fits = push_list(
                if spec.pos_names_caseless { 8 } else { 1 },
                named(list),
                out,
            );
            truncated |= !fits;
            exact &= fits;
        } else if let Some(list) = spec.approx_sufs {
            truncated |= !push_list(
                0,
                list.iter().map(|suf| (false, suf.as_slice())),
                out,
            );
            exact = false;
        }
        if let Some((tag, ref list)) = spec.neg_filter {
            let fits = push_list(tag, named(list), out);
            truncated |= !fits;
            exact &= fits;
        }
        (!truncated).then_some(exact)
    }

    /// Encodes an `E` or `F` request (laid out at `REQUEST_HEAD`) and tells whether its filter is exact.
    fn encode_request(
        op: u8,
        flags: u8,
        args: &HiArgs,
        spec: &WatcherFilterSpec<'_>,
        (term, disp): (u8, &str),
        sub: &str,
        plan: Option<&TrigramPlan>,
    ) -> Option<(Vec<u8>, bool)> {
        let mut scope_flags = 0u8;
        if args.hidden() {
            scope_flags |= REQ_HIDDEN;
        }
        if !args.globs().is_empty() && args.globs().num_whitelists() > 0 {
            scope_flags |= REQ_GLOBS | REQ_TYPES;
        } else if args.types().has_selected() {
            scope_flags |= REQ_TYPES;
        }
        let mut req =
            Vec::with_capacity(1 + REQUEST_HEAD + disp.len() + sub.len() + 96);
        req.extend_from_slice(&[op, flags | scope_flags, term]);
        req.extend_from_slice(&current_ignore_env_fp().to_le_bytes());
        req.extend_from_slice(
            &args.max_filesize().unwrap_or(u64::MAX).to_le_bytes(),
        );
        let lens_at = req.len();
        req.resize(1 + REQUEST_HEAD, 0);
        let mut is_exact = false;
        for part in 0..4 {
            let start = req.len();
            match part {
                0 => req.extend_from_slice(disp.as_bytes()),
                1 => req.extend_from_slice(sub.as_bytes()),
                2 => {
                    if let Some(plan) = plan
                        && !encode_trigram_plan_from(plan, &mut req, start)
                    {
                        return None;
                    }
                }
                _ => {
                    is_exact = encode_watcher_filter(
                        args.max_depth(),
                        spec,
                        &mut req,
                    )?
                }
            }
            let len = req.len() - start;
            if len > MAX_REQUEST_PART {
                return None;
            }
            req[lens_at + part * 2..][..2]
                .copy_from_slice(&(len as u16).to_le_bytes());
        }
        Some((req, is_exact))
    }

    /// Connects to the watcher that covers `canon_root` and returns it with its root and the path from
    /// there: the folder's own, or that of the repository around a plain folder without an index.
    fn connect_covering_watcher(
        canon_root: &Path,
        timeout_ms: u64,
    ) -> Option<(UnixStream, PathBuf, String)> {
        let cdir = cache_dir();
        let connect = |root: &Path| {
            if has_active_watch_backoff(&cdir, root) {
                return None;
            }
            connect_sock_in_dir(&cdir, &watch_sock_name(root)).filter(
                |stream| prepare_authenticated_stream(stream, timeout_ms),
            )
        };
        if let Some(stream) = connect(canon_root) {
            return Some((stream, canon_root.to_path_buf(), String::new()));
        }
        let root = promote_to_enclosing_git_root(canon_root);
        if root == canon_root
            || canon_root.join(".git").exists()
            || index_file_path(canon_root).exists()
        {
            return None;
        }
        let sub = canon_root.strip_prefix(&root).ok()?.to_str()?.to_owned();
        Some((connect(&root)?, root, sub))
    }

    /// The watcher's listing for `--files`, as an open file and its verified length. Nothing is printed
    /// before the length has been checked, so an incomplete answer leaves the normal path untouched.
    pub(in crate::trigram_index) fn try_direct_watcher_files(
        args: &HiArgs,
        user_root: &Path,
        canon_root: &Path,
        term: u8,
    ) -> Option<(File, u64)> {
        if !args.watch_enabled()
            || args.follow()
            || args.hidden()
            || args.max_filesize().is_some()
            || args.quit_after_match()
        {
            return None;
        }
        let order = match args.sort_mode() {
            None => 0,
            Some((SortModeKind::Path, reverse)) => {
                REQ_BY_PATH | if reverse { REQ_REVERSE } else { 0 }
            }
            Some((SortModeKind::LastModified, reverse)) => {
                REQ_BY_MTIME | if reverse { REQ_REVERSE } else { 0 }
            }
            Some(_) => return None,
        };
        let spec = args.watcher_filter_spec();
        if !spec.is_exact {
            return None;
        }
        let mut disp = String::new();
        if !args.has_implicit_path() && !user_root.as_os_str().is_empty() {
            disp.push_str(user_root.to_str()?);
            if !disp.ends_with('/') {
                disp.push('/');
            }
        }
        let (mut stream, watch_root, sub) =
            connect_covering_watcher(canon_root, 200)?;
        let (req, is_exact) = encode_request(
            b'F',
            order,
            args,
            &spec,
            (term, &disp),
            &sub,
            None,
        )?;
        if !is_exact {
            return None;
        }
        if let Err(err) = stream.write_all(&req) {
            if is_io_timeout(&err) {
                record_watch_backoff(&cache_dir(), &watch_root);
            }
            return None;
        }
        let mut head = [0u8; 9];
        let listing = match receive_with_file(&stream, &mut head) {
            Ok(Some(f)) => f,
            Ok(None) => return None,
            Err(err) => {
                if is_io_timeout(&err) {
                    record_watch_backoff(&cache_dir(), &watch_root);
                }
                return None;
            }
        };
        let len = u64::from_le_bytes(head[1..].try_into().unwrap());
        (head[0] == STATUS_FILES_STREAM
            && listing.metadata().ok()?.len() == len)
            .then_some((listing, len))
    }

    pub(in crate::trigram_index) fn try_direct_watcher_eval(
        args: &HiArgs,
        _mode: SearchMode,
        plan: &TrigramPlan,
        has_narrowing_scope: bool,
        user_root: &Path,
        canon_root: &Path,
    ) -> Option<RootSearchPrep> {
        let has_wl =
            !args.globs().is_empty() && args.globs().num_whitelists() > 0;
        let want_stats = args.stats().is_some();
        let spec = args.watcher_filter_spec();
        if !args.watch_enabled()
            || args.follow()
            || (has_wl && !args.can_watcher_eval_whitelist_globs())
            || (want_stats
                && (args.hidden()
                    || args.quit_after_match()
                    || args.max_bytes().is_some()
                    || !spec.is_exact))
        {
            return None;
        }

        let (mut stream, idx_root, sub) =
            connect_covering_watcher(canon_root, 80)?;
        let flags = if want_stats { REQ_TOTALS } else { 0 };
        let (req, has_exact_filter) = encode_request(
            b'E',
            flags,
            args,
            &spec,
            (0, ""),
            &sub,
            Some(plan),
        )?;
        const MAX_WATCH_REPLY_BYTES: u64 = 64 << 20;
        let mut reply = Vec::with_capacity(256);
        if let Err(err) = stream.write_all(&req).and_then(|()| {
            (&mut stream)
                .take(MAX_WATCH_REPLY_BYTES + 1)
                .read_to_end(&mut reply)
        }) {
            if is_io_timeout(&err) {
                record_watch_backoff(&cache_dir(), &idx_root);
            }
            return None;
        }
        if (reply.len() as u64) > MAX_WATCH_REPLY_BYTES {
            return None;
        }

        let want_tag = if want_stats {
            STATUS_SPARSE_JSON
        } else {
            STATUS_SPARSE_CANDIDATES
        };
        let (head, mut rest) =
            reply.split_at_checked(if want_stats { 20 } else { 4 })?;
        let (any_eligible, cnt) = (
            head[1] != 0,
            usize::from(u16::from_le_bytes([head[2], head[3]])),
        );
        if head[0] != want_tag || cnt > DIRECT_EMIT_CANDIDATE_CAP {
            return None;
        }
        let u64_at = |at: usize| {
            head.get(at..at + 8)
                .map_or(0, |b| u64::from_le_bytes(b.try_into().unwrap()))
        };
        let (pruned_searches, pruned_bytes) = (u64_at(4), u64_at(12));

        let has_implicit = args.has_implicit_path();
        let skip_client_filter = (args.effective_globs_empty()
            && args.types().is_empty())
            || has_exact_filter;
        let mut filtered: Vec<&str> = Vec::with_capacity(cnt);
        for _ in 0..cnt {
            let (len, tail) = rest.split_first_chunk::<2>()?;
            let (rel, tail) =
                tail.split_at_checked(usize::from(u16::from_le_bytes(*len)))?;
            rest = tail;
            let rel = std::str::from_utf8(rel).ok()?;
            if skip_client_filter
                || passes_globs_and_types(args, user_root, has_implicit, rel)
            {
                filtered.push(rel);
            }
        }
        if !rest.is_empty() {
            return None;
        }

        let mut paths = Vec::new();
        if !filtered.is_empty() {
            let root = Arc::new(RootDirHandle::open(&idx_root).ok()?);
            paths = super::build_sparse_display_paths(
                filtered,
                user_root,
                has_implicit,
                Some(&sub),
                &root,
            );
        }
        if args.hidden() && sub.is_empty() {
            push_dot_git_supplement(
                &mut paths,
                args,
                &idx_root,
                user_root,
                has_implicit,
            );
        }
        if paths.is_empty()
            && has_implicit
            && has_narrowing_scope
            && !has_exact_filter
        {
            return None;
        }
        let eligible_files = if paths.is_empty() {
            u64::from(!has_implicit || any_eligible)
        } else {
            paths.len() as u64
        };
        Some(RootSearchPrep::Candidates {
            paths,
            pruned_searches,
            pruned_bytes,
            eligible_files,
        })
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use crate::trigram_index::{
            rel_within_sub, watch_daemon::imp::push_reply_rel,
        };

        #[test]
        fn watcher_backoff_and_scoped_wire_framing() {
            let cdir = std::env::current_exe()
                .unwrap()
                .with_file_name(format!("wfail-test-{}", std::process::id()));
            fs::create_dir_all(&cdir).unwrap();
            let root = Path::new("/nonexistent/zrg-wfail-root");
            let spawns = |csum| {
                matches!(
                    query_repo_status_in(&cdir, root, csum, None).0,
                    WatchStatus::Fallback { should_spawn: true }
                )
            };

            assert!(spawns(7));
            record_watch_fail(&cdir, root, 7, true);
            assert_eq!(read_watch_fail(&cdir, root), Some((7, true)));
            assert!(!spawns(7));
            assert!(spawns(8));
            clear_watch_fail(&cdir, root);
            assert!(spawns(7));
            fs::remove_dir_all(&cdir).unwrap();

            for (d_rel, name, sub_opt, expected) in [
                ("", "README.md", None, Some("README.md")),
                (
                    "crates/core",
                    "search.rs",
                    None,
                    Some("crates/core/search.rs"),
                ),
                (
                    "crates/core",
                    "search.rs",
                    Some("crates/core"),
                    Some("search.rs"),
                ),
                (
                    "crates/core/flags",
                    "defs.rs",
                    Some("crates"),
                    Some("core/flags/defs.rs"),
                ),
                ("crates/core_extra", "x.rs", Some("crates/core"), None),
            ] {
                let mut buf = Vec::new();
                let wrote = rel_within_sub(d_rel, sub_opt)
                    .map(|dir| push_reply_rel(&mut buf, dir, name).unwrap());
                assert_eq!(wrote.is_some(), expected.is_some());
                if let Some(exp) = expected {
                    assert_eq!(
                        (usize::from(buf[0]), &buf[2..]),
                        (exp.len(), exp.as_bytes())
                    );
                }
            }
        }
    }
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
mod rpc {
    use std::{fs::File, path::Path, sync::Arc};

    use super::WatchStatus;
    use crate::{
        flags::{HiArgs, SearchMode},
        trigram_index::{
            LoadedIndex, QueryScope, RootDirHandle, RootSearchPrep,
        },
    };

    pub(in crate::trigram_index) fn query_repo_status(
        _: &Path,
        _: &LoadedIndex,
    ) -> WatchStatus {
        WatchStatus::Fallback { should_spawn: false }
    }
    pub(in crate::trigram_index) fn spawn_background_watcher(_: &Path) {}
    pub(in crate::trigram_index) fn count_active_watchers_in_dir(
        _: &Path,
    ) -> usize {
        0
    }
    pub(in crate::trigram_index) fn stop_all_watchers_in_dir(_: &Path) {}
    pub(in crate::trigram_index) fn try_direct_watcher_eval(
        _: &HiArgs,
        _: SearchMode,
        _: &grep::regex::TrigramPlan,
        _: bool,
        _: &Path,
        _: &Path,
    ) -> Option<RootSearchPrep> {
        None
    }
    pub(in crate::trigram_index) fn try_direct_watcher_files(
        _: &HiArgs,
        _: &Path,
        _: &Path,
        _: u8,
    ) -> Option<(File, u64)> {
        None
    }
    pub(in crate::trigram_index) fn try_prepare_watcher_sparse(
        _: &QueryScope<'_>,
        _: bool,
        _: bool,
        _: &Arc<RootDirHandle>,
        _: &[u64],
        _: &[u32],
    ) -> anyhow::Result<Option<RootSearchPrep>> {
        Ok(None)
    }
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
pub(in crate::trigram_index) use self::rpc::try_prepare_watcher_sparse;
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub(super) use self::rpc::{clear_watch_fail, record_watch_fail};
pub(in crate::trigram_index) use self::rpc::{
    count_active_watchers_in_dir, query_repo_status, spawn_background_watcher,
    stop_all_watchers_in_dir, try_direct_watcher_eval,
    try_direct_watcher_files,
};

/// Watcher-path dir gate: never descends follow-only dirs; skips hidden dirs unless `--hidden`
/// or a `-g` whitelist could re-include them.
#[cfg(any(target_os = "linux", target_os = "macos"))]
#[inline]
fn watch_dir_in_scope<'a>(
    qsc: &QueryScope<'a>,
    drec: &DiskDirRec,
) -> Result<Option<&'a str>, ()> {
    let skip_hidden_dirs = !qsc.args.hidden() && !qsc.has_whitelist_globs();
    let scoped = indexed_dir_in_scope(
        qsc.idx,
        drec,
        skip_hidden_dirs,
        false,
        qsc.sub_prefix,
        qsc.args.max_depth(),
    )?;
    Ok(scoped.map(|(full, _)| full))
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
enum SparseFileVis {
    Visible(String),
    FilteredOut,
    Corrupt,
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn file_passes_sparse_visibility(
    qsc: &QueryScope<'_>,
    fid: usize,
    frec: &DiskFileRec,
) -> SparseFileVis {
    if !qsc.args.hidden()
        && (frec.flags & FILE_FLAG_HIDDEN_DEFAULT) != 0
        && !qsc.hidden_file_visible(fid)
    {
        return SparseFileVis::FilteredOut;
    }
    let Some(full_rel) = qsc.idx.reconstruct_file_rel(fid) else {
        return SparseFileVis::Corrupt;
    };
    let Some(local_rel) = rel_within_sub(&full_rel, qsc.sub_prefix) else {
        return SparseFileVis::FilteredOut;
    };
    if !local_file_within_max_depth(local_rel, qsc.args.max_depth())
        || (!qsc.args.hidden()
            && qsc.has_unwhitelisted_hidden(&full_rel, local_rel, false))
        || !qsc.passes_globs_and_types(local_rel)
    {
        return SparseFileVis::FilteredOut;
    }
    SparseFileVis::Visible(if local_rel.len() == full_rel.len() {
        full_rel
    } else {
        local_rel.to_owned()
    })
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
type SparseCandidate = (PathBuf, Option<(Arc<RootDirHandle>, String)>);

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn build_sparse_display_paths<S: AsRef<str> + Into<String>>(
    rels: Vec<S>,
    user_root: &Path,
    has_implicit: bool,
    sub_prefix: Option<&str>,
    root_dir_arc: &Arc<RootDirHandle>,
) -> Vec<SparseCandidate> {
    rels.into_iter()
        .map(|rel| {
            let rs = rel.as_ref();
            let disp = format_display_path(user_root, has_implicit, rs);
            let full_rel = match sub_prefix {
                Some(sp) if !sp.is_empty() => format!("{sp}/{rs}"),
                _ => rel.into(),
            };
            (disp, Some((Arc::clone(root_dir_arc), full_rel)))
        })
        .collect()
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
pub(in crate::trigram_index) fn try_prepare_watcher_sparse(
    qsc: &QueryScope<'_>,
    has_narrowing_scope: bool,
    supplement_dot_git: bool,
    root_dir_arc: &Arc<RootDirHandle>,
    base_candidate_bits: &[u64],
    dirty_dis: &[u32],
) -> anyhow::Result<Option<RootSearchPrep>> {
    use std::collections::HashSet;
    let raw_hits: usize =
        base_candidate_bits.iter().map(|w| w.count_ones() as usize).sum();
    if raw_hits > 2_048
        || dirty_dis.len() > 64
        || (!dirty_dis.is_empty() && qsc.args.max_depth().is_some())
        || (qsc.has_whitelist_globs()
            && (!qsc.idx.skipped_files().is_empty()
                || !qsc.idx.skipped_dirs().is_empty()))
    {
        return Ok(None);
    }
    let Some(always_fids) = qsc.idx.bounded_always_scan_fids(512) else {
        return Ok(None);
    };
    if raw_hits + always_fids.len() > 2_048 {
        return Ok(None);
    }

    let mut rels =
        Vec::with_capacity(raw_hits + always_fids.len() + dirty_dis.len() * 2);
    let mut outdated = HashSet::new();
    if !dirty_dis.is_empty() {
        let Some(changes) = collect_dirty_dir_changes(
            qsc,
            root_dir_arc.raw(),
            dirty_dis,
            &mut rels,
        ) else {
            return Ok(None);
        };
        outdated = changes;
    }
    if !collect_indexed_hits(
        qsc,
        base_candidate_bits,
        &always_fids,
        &outdated,
        &mut rels,
    ) {
        return Ok(None);
    }

    let Some(eligible_files) =
        watcher_sparse_eligible_count(qsc, has_narrowing_scope, &rels)
    else {
        return Ok(None);
    };
    let mut paths = build_sparse_display_paths(
        rels,
        qsc.user_root,
        qsc.has_implicit,
        qsc.sub_prefix,
        root_dir_arc,
    );
    let n_sparse = paths.len();
    if supplement_dot_git {
        push_dot_git_supplement(
            &mut paths,
            qsc.args,
            qsc.idx_root,
            qsc.user_root,
            qsc.has_implicit,
        );
    }
    let eligible_files = eligible_files + (paths.len() - n_sparse) as u64;
    Ok(Some(RootSearchPrep::Candidates {
        paths,
        pruned_searches: 0,
        pruned_bytes: 0,
        eligible_files,
    }))
}

/// Queues what changed in `dirty_dis` since the index was built, edited and new files alike, and returns
/// the ids of indexed files whose entry no longer holds. `None` when ignore rules changed as well.
#[cfg(any(target_os = "linux", target_os = "macos"))]
fn collect_dirty_dir_changes(
    qsc: &QueryScope<'_>,
    root_raw: RawRootDir<'_>,
    dirty_dis: &[u32],
    rels: &mut Vec<String>,
) -> Option<std::collections::HashSet<u32>> {
    use std::collections::HashSet;
    let (idx, dirs) = (qsc.idx, qsc.idx.dirs());
    let known_ig_rels = ignore_stamps_match(idx, root_raw)?;
    let (mut outdated, mut in_scope) =
        (HashSet::new(), Vec::with_capacity(dirty_dis.len()));
    let (mut above_changed, mut gained_hardlink) = (false, false);
    for &di in dirty_dis {
        let drec = dirs.get(di as usize)?;
        let Some(rel) = watch_dir_in_scope(qsc, drec).ok()? else {
            // Only the rules in folders above the searched one reach down into it.
            let rel = idx.str_at(drec.rel_off, drec.rel_len())?;
            above_changed |= rel.is_empty()
                || qsc.sub_prefix.is_some_and(|sub| {
                    rel_within_sub(sub, Some(rel)).is_some()
                });
            continue;
        };
        in_scope.push(di);
        let dir_recs = idx.dir_files(drec)?;
        let dfd = match zidx_vfs::open_indexed_dir_result(idx, root_raw, drec)
        {
            Ok(d) => d,
            Err(err) => {
                if err.kind() != std::io::ErrorKind::NotFound {
                    return None;
                }
                outdated
                    .extend(drec.first_file..drec.first_file + drec.num_files);
                continue;
            }
        };
        if dir_gained_ignore_or_git(
            qsc.idx_root,
            rel,
            dfd.raw(),
            &known_ig_rels,
        ) {
            return None;
        }
        for (fid, frec) in (drec.first_file..).zip(dir_recs) {
            if (frec.flags & FILE_FLAG_SYMLINK) != 0 {
                continue;
            }
            let name = idx.rec_basename_cstr(frec)?;
            let st =
                dfd.stat_entry(name, false).filter(zidx_vfs::VfsStat::is_reg);
            let gained_hl = st.as_ref().is_some_and(|st| {
                st.is_multi_hardlink()
                    && (frec.flags & FILE_FLAG_MULTI_HARDLINK) == 0
            });
            gained_hardlink |= gained_hl;
            if !gained_hl
                && st.as_ref().is_some_and(|st| frec.matches_vfs_file(st))
            {
                continue;
            }
            outdated.insert(fid);
            if st.as_ref().is_some_and(|st| {
                qsc.args.max_filesize().is_none_or(|lim| st.size() <= lim)
            }) && let SparseFileVis::Visible(rel) =
                file_passes_sparse_visibility(qsc, fid as usize, frec)
            {
                rels.push(rel);
            }
        }
    }
    if above_changed
        && ancestor_scope_has_stale_ignore_or_nested_git(
            idx,
            qsc.idx_root,
            qsc.sub_prefix,
            &known_ig_rels,
        )
    {
        return None;
    }
    let delta =
        qsc.resolve_dirty_dirs_delta(root_raw, &in_scope, false, |rel, _| {
            rels.push(rel.to_owned());
            true
        })?;
    let total_muts = outdated.len() + delta.delta_files;
    if should_trigger_async_refresh(
        qsc.idx_root,
        idx.num_files(),
        total_muts,
        dirty_dis.len(),
    ) {
        spawn_opportunistic_index_refresh(qsc.idx_root);
    } else if delta.saw_new_subdir || gained_hardlink {
        refresh_outgrown_index(qsc.idx_root, idx.num_files());
    }
    Some(outdated)
}

/// Queues the indexed files whose entry still holds and that the trigrams did not rule out.
#[cfg(any(target_os = "linux", target_os = "macos"))]
fn collect_indexed_hits(
    qsc: &QueryScope<'_>,
    base_candidate_bits: &[u64],
    always_fids: &[u32],
    outdated: &std::collections::HashSet<u32>,
    rels: &mut Vec<String>,
) -> bool {
    let (idx, max_fs) = (qsc.idx, qsc.args.max_filesize());
    let mut push_fid = |fid: usize| {
        if outdated.contains(&(fid as u32)) {
            return true;
        }
        let Some(frec) = idx.file_at(fid) else { return false };
        if (frec.flags & (FILE_FLAG_BINARY_NUL | FILE_FLAG_SYMLINK)) != 0
            || max_fs.is_some_and(|lim| frec.size > lim)
        {
            return true;
        }
        let Some(drec) = idx.dirs().get(frec.dir_idx as usize) else {
            return false;
        };
        match watch_dir_in_scope(qsc, drec) {
            Ok(Some(_)) => {}
            Ok(None) => return true,
            Err(()) => return false,
        }
        match file_passes_sparse_visibility(qsc, fid, frec) {
            SparseFileVis::Visible(rel) => rels.push(rel),
            SparseFileVis::FilteredOut => {}
            SparseFileVis::Corrupt => return false,
        }
        true
    };
    let num_files = idx.num_files();
    for (wi, &(mut word)) in base_candidate_bits.iter().enumerate() {
        while word != 0 {
            let fid = wi * 64 + (word.trailing_zeros() as usize);
            word &= word - 1;
            if fid < num_files && !push_fid(fid) {
                return false;
            }
        }
    }
    always_fids.iter().map(|&fid| fid as usize).all(|fid| {
        fid >= num_files
            || (base_candidate_bits.get(fid >> 6).copied().unwrap_or(0)
                & (1u64 << (fid & 63)))
                != 0
            || push_fid(fid)
    })
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn watcher_sparse_eligible_count(
    qsc: &QueryScope<'_>,
    has_narrowing_scope: bool,
    rel_paths_to_scan: &[String],
) -> Option<u64> {
    if !rel_paths_to_scan.is_empty() {
        return Some(rel_paths_to_scan.len() as u64);
    }
    if !qsc.has_implicit {
        return Some(1);
    }
    let (idx, max_fs) = (qsc.idx, qsc.args.max_filesize());
    let req_suffixes = qsc.args.required_basename_suffixes();
    let skip_hidden_dirs = !qsc.args.hidden() && !qsc.has_whitelist_globs();
    let fast_default = !has_narrowing_scope
        && qsc.sub_prefix.is_none()
        && qsc.args.max_depth().is_none()
        && max_fs.is_none();

    for drec in idx.dirs() {
        if drec.num_files == 0 {
            continue;
        }
        if fast_default {
            if (skip_hidden_dirs && drec.is_hidden_default())
                || drec.is_follow_only()
            {
                continue;
            }
        } else if !matches!(watch_dir_in_scope(qsc, drec), Ok(Some(_))) {
            continue;
        }
        let dir_recs = idx.dir_files(drec)?;
        let f_start = drec.first_file as usize;
        if fast_default {
            if dir_recs.iter().any(|f| {
                (f.flags & FILE_FLAG_SYMLINK) == 0
                    && (qsc.args.hidden()
                        || (f.flags & FILE_FLAG_HIDDEN_DEFAULT) == 0)
            }) {
                return Some(1);
            }
        } else {
            if dir_recs.iter().enumerate().any(|(off_i, frec)| {
                (frec.flags & FILE_FLAG_SYMLINK) == 0
                    && max_fs.is_none_or(|lim| frec.size <= lim)
                    && (req_suffixes.is_none()
                        || idx.rec_name(frec).is_some_and(|nm| {
                            matches_any_basename_suffix(nm, req_suffixes)
                        }))
                    && matches!(
                        file_passes_sparse_visibility(
                            qsc,
                            f_start + off_i,
                            frec
                        ),
                        SparseFileVis::Visible(_)
                    )
            }) {
                return Some(1);
            }
        }
    }
    Some(0)
}
