/*!
Ephemeral, self-terminating kernel `inotify` directory watcher for `ZenGrep` (`zrg`).

- Holds an exclusive `flock` on `<cache>/<stem>.wlock` (passed race-free across `exec` via
  `ZRG_LOCK_FD`), listens on owner-only (`0600`) `<stem>.wsock`, and exits after
  `ZRG_WATCH_IDLE_SECS` (default 900s), when `.zidx` is removed, or on `STOP`.
- `<stem>` is the root hash ending in the engine fingerprint (`zidx_vfs::watch_stem`), so
  clients and watchers built from different sources never talk to each other.
*/

use std::{
    collections::HashSet,
    fs::File,
    os::fd::AsRawFd,
    path::{Path, PathBuf},
    sync::Arc,
};

use super::QueryScope;

#[derive(Debug)]
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub(super) enum WatchStatus {
    Clean,
    DirtyDirs(Vec<u32>),
    Fallback { should_spawn: bool },
}

#[cfg(target_os = "linux")]
mod imp {
    use std::{
        collections::{BTreeSet, HashMap},
        ffi::CString,
        fs::{self, File},
        io::{Read, Write},
        os::{
            fd::{AsRawFd, FromRawFd, OwnedFd},
            unix::{
                ffi::OsStrExt,
                fs::{FileTypeExt, MetadataExt, PermissionsExt},
                net::{UnixListener, UnixStream},
            },
        },
        path::{Path, PathBuf},
        sync::Arc,
        time::{Duration, Instant},
    };

    use grep::regex::TrigramPlan;

    use super::WatchStatus;
    use crate::{
        flags::{HiArgs, SearchMode},
        trigram_index::{
            EvalSet, FILE_FLAG_BINARY_NUL, FILE_FLAG_HIDDEN_DEFAULT, FILE_FLAG_IN_HIDDEN_DIR,
            FILE_FLAG_SYMLINK, HDR_FLAG_HAD_WALK_ERRORS,
            HDR_FLAG_HAS_NESTED_GIT, HDR_FLAG_HAS_NON_UTF8, HDR_FLAG_IDENTITY_CHUNKS,
            HDR_FLAG_INCLUDES_HIDDEN_FILES, HDR_FLAG_NO_MULTI_HARDLINK,
            LoadedIndex, cache_dir, ensure_private_cache_dir, hash_root, index_file_path,
            load_index, zidx_vfs,
        },
    };

    const MAX_DIRTY_DIRS: usize = 64;
    const MAX_WATCHED_DIRS: usize = 65_536;
    const DIRECT_ALL_CANDIDATE_CAP: usize = 512;
    const DIRECT_EMIT_CANDIDATE_CAP: usize = 4_096;
    const MAX_DIRECT_CANDIDATE_BYTES: u64 = 64 * 1024 * 1024;
    const DEFAULT_IDLE_SECS: u64 = 900;
    const SUN_PATH_SAFE_MAX: usize = 102;
    const STATUS_CLEAN: u8 = 0;
    const STATUS_DIRTY_DIRS: u8 = 1;
    const STATUS_FALLBACK: u8 = 2;
    const STATUS_SPARSE_CANDIDATES: u8 = 3;
    /// Clean, and the client's `.zidx` inode stamp matches the index this daemon fully verified.
    const STATUS_CLEAN_VERIFIED: u8 = 4;
    const STATUS_SPARSE_JSON: u8 = 5;
    const STATUS_FILES_STREAM: u8 = 6;
    const MAX_DIRECT_FILES_BYTES: usize = 16 * 1024 * 1024;

    fn encode_trigram_plan_from(plan: &TrigramPlan, out: &mut Vec<u8>, base_off: usize) -> bool {
        if out.len().saturating_sub(base_off) > 8_192 {
            return false;
        }
        match plan {
            TrigramPlan::All => out.push(0),
            TrigramPlan::Tri(t) => {
                out.push(1);
                out.extend_from_slice(t);
            }
            TrigramPlan::And(ch) | TrigramPlan::FileAnd(ch) | TrigramPlan::Or(ch) => {
                if ch.len() > 255 {
                    return false;
                }
                let tag = match plan {
                    TrigramPlan::And(_) => 2,
                    TrigramPlan::FileAnd(_) => 3,
                    _ => 4,
                };
                out.extend_from_slice(&[tag, ch.len() as u8]);
                if !ch.iter().all(|c| encode_trigram_plan_from(c, out, base_off)) {
                    return false;
                }
            }
        }
        true
    }

    fn decode_trigram_plan(buf: &[u8], pos: &mut usize, depth: usize) -> Option<TrigramPlan> {
        if depth > 32 {
            return None;
        }
        let tag = *buf.get(*pos)?;
        *pos += 1;
        match tag {
            0 => Some(TrigramPlan::All),
            1 => {
                let s = buf.get(*pos..*pos + 3)?;
                *pos += 3;
                Some(TrigramPlan::Tri([s[0], s[1], s[2]]))
            }
            2..=4 => {
                let n = *buf.get(*pos)? as usize;
                *pos += 1;
                let ch = (0..n).map(|_| decode_trigram_plan(buf, pos, depth + 1)).collect::<Option<Vec<_>>>()?;
                Some(match tag {
                    2 => TrigramPlan::And(ch),
                    3 => TrigramPlan::FileAnd(ch),
                    _ => TrigramPlan::Or(ch),
                })
            }
            _ => None,
        }
    }

    #[derive(Clone, Copy)]
    enum WatchKind {
        IndexedDir(u32),
        AncestorDir,
        GitMetaDir,
        CacheDir,
    }

    #[derive(Clone, Copy, PartialEq, Eq)]
    struct FileIdStamp {
        dev: u64,
        ino: u64,
        size: u64,
        mtime_sec: i64,
        mtime_nsec: i64,
    }

    impl FileIdStamp {
        fn from_path(p: &Path) -> Option<Self> {
            Self::from_meta(&fs::symlink_metadata(p).ok()?)
        }

        fn from_meta(m: &fs::Metadata) -> Option<Self> {
            (m.is_file() && m.uid() == unsafe { libc::geteuid() }).then(|| Self {
                dev: m.dev(),
                ino: m.ino(),
                size: m.len(),
                mtime_sec: m.mtime(),
                mtime_nsec: m.mtime_nsec(),
            })
        }

        fn to_le_bytes(self) -> [u8; 40] {
            let mut out = [0u8; 40];
            let vals = [self.dev, self.ino, self.size, self.mtime_sec as u64, self.mtime_nsec as u64];
            for (i, v) in vals.into_iter().enumerate() {
                out[i * 8..i * 8 + 8].copy_from_slice(&v.to_le_bytes());
            }
            out
        }
    }

    fn idle_timeout() -> Duration {
        Duration::from_secs(
            std::env::var("ZRG_WATCH_IDLE_SECS")
                .ok()
                .and_then(|s| s.trim().parse::<u64>().ok())
                .filter(|&n| n >= 1)
                .unwrap_or(DEFAULT_IDLE_SECS),
        )
    }

    #[inline]
    fn watch_lock_path(canon_root: &Path) -> PathBuf {
        zidx_vfs::cache_artifact_path(&cache_dir(), &zidx_vfs::watch_stem(canon_root), "wlock")
    }

    struct SockNameBuf([u8; 38]);

    impl SockNameBuf {
        #[inline]
        fn as_str(&self) -> &str {
            unsafe { std::str::from_utf8_unchecked(&self.0) }
        }
    }

    impl std::ops::Deref for SockNameBuf {
        type Target = str;
        #[inline]
        fn deref(&self) -> &str {
            self.as_str()
        }
    }

    impl AsRef<Path> for SockNameBuf {
        #[inline]
        fn as_ref(&self) -> &Path {
            Path::new(self.as_str())
        }
    }

    #[inline]
    fn watch_sock_name(canon_root: &Path) -> SockNameBuf {
        let mut buf = [0u8; 38];
        buf[..32].copy_from_slice(zidx_vfs::watch_stem(canon_root).as_bytes());
        buf[32..].copy_from_slice(b".wsock");
        SockNameBuf(buf)
    }

    fn open_dir_fd_nofollow(dir: &Path) -> Option<OwnedFd> {
        let cdir = CString::new(dir.as_os_str().as_bytes()).ok()?;
        let fd = unsafe {
            libc::open(cdir.as_ptr(), libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
        };
        (fd >= 0).then(|| unsafe { OwnedFd::from_raw_fd(fd) }).filter(|owned| {
            let mut st: libc::stat = unsafe { std::mem::zeroed() };
            unsafe { libc::fstat(owned.as_raw_fd(), &mut st) == 0 && st.st_uid == libc::geteuid() }
        })
    }

    fn with_sock_path<T>(dir: &Path, sock_name: &str, f: impl FnOnce(&Path) -> std::io::Result<T>) -> Option<T> {
        let direct = dir.join(sock_name);
        if direct.as_os_str().as_bytes().len() <= SUN_PATH_SAFE_MAX {
            return f(&direct).ok();
        }
        let dfd = open_dir_fd_nofollow(dir)?;
        f(Path::new(&format!("/dev/fd/{}/{sock_name}", dfd.as_raw_fd()))).ok()
    }

    #[inline]
    fn connect_sock_in_dir(dir: &Path, sock_name: &str) -> Option<UnixStream> {
        with_sock_path(dir, sock_name, |p| UnixStream::connect(p))
    }

    #[inline]
    fn bind_sock_in_dir(dir: &Path, sock_name: &str) -> Option<UnixListener> {
        with_sock_path(dir, sock_name, |p| UnixListener::bind(p))
    }

    fn prepare_authenticated_stream(stream: &UnixStream, timeout_ms: u64) -> bool {
        let dur = Some(Duration::from_millis(timeout_ms));
        let _ = stream.set_read_timeout(dur);
        let _ = stream.set_write_timeout(dur);
        let mut cred: libc::ucred = unsafe { std::mem::zeroed() };
        let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
        let rc = unsafe {
            libc::getsockopt(
                stream.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_PEERCRED,
                (&mut cred as *mut libc::ucred).cast(),
                &mut len,
            )
        };
        rc == 0 && (len as usize) == std::mem::size_of::<libc::ucred>() && cred.uid == unsafe { libc::geteuid() }
    }

    /// `<watch_stem>.wfail` records the header checksum of an index the watcher already failed to
    /// set up on, so queries stop respawning it until a different index or engine is published.
    #[inline]
    fn watch_fail_path(cdir: &Path, canon_root: &Path) -> PathBuf {
        zidx_vfs::cache_artifact_path(cdir, &zidx_vfs::watch_stem(canon_root), "wfail")
    }

    /// `stale` marks an index that no longer matches the directory tree, which a rebuild cures.
    fn record_watch_fail(cdir: &Path, canon_root: &Path, header_csum: u64, stale: bool) {
        if let Ok(mut f) = zidx_vfs::open_private_rw_file(&watch_fail_path(cdir, canon_root), true) {
            let mut rec = [0u8; 9];
            rec[..8].copy_from_slice(&header_csum.to_le_bytes());
            rec[8] = u8::from(stale);
            let _ = f.write_all(&rec);
        }
    }

    fn read_watch_fail(cdir: &Path, canon_root: &Path) -> Option<(u64, bool)> {
        let (mut f, len) = zidx_vfs::open_verified_zidx_file(&watch_fail_path(cdir, canon_root))?;
        let mut buf = [0u8; 9];
        (len == 9 && f.read_exact(&mut buf).is_ok())
            .then(|| (u64::from_le_bytes(buf[..8].try_into().unwrap()), buf[8] != 0))
    }

    /// One new/renamed/deleted folder keeps the watcher down until the index is republished, so
    /// refresh it in the background once it is older than a size-scaled cooldown.
    fn refresh_unwatchable_index(canon_root: &Path, num_files: usize) {
        let cooldown = Duration::from_secs(30 + (num_files / 1_000) as u64);
        let old_enough = fs::metadata(index_file_path(canon_root))
            .and_then(|m| m.modified())
            .is_ok_and(|t| t.elapsed().is_ok_and(|age| age >= cooldown));
        if old_enough {
            super::super::spawn_background_index_build(canon_root);
        }
    }

    fn clear_watch_fail(cdir: &Path, canon_root: &Path) {
        let _ = fs::remove_file(watch_fail_path(cdir, canon_root));
    }

    /// Asks the watcher whether `idx` is still current. A verified-clean reply (the daemon fully
    /// checksummed this exact inode) marks every meta block of `idx` as verified.
    pub(in crate::trigram_index) fn query_repo_status(canon_root: &Path, idx: &LoadedIndex) -> WatchStatus {
        let stamp = idx.idx_file.metadata().ok().and_then(|m| FileIdStamp::from_meta(&m));
        let (status, verified) = query_repo_status_in(&cache_dir(), canon_root, idx.hdr.header_checksum, stamp);
        if matches!(status, WatchStatus::Fallback { should_spawn: false })
            && read_watch_fail(&cache_dir(), canon_root) == Some((idx.hdr.header_checksum, true))
        {
            refresh_unwatchable_index(canon_root, idx.num_files());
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
        let respawn = || WatchStatus::Fallback {
            should_spawn: read_watch_fail(cdir, canon_root).map(|(csum, _)| csum) != Some(expected_header_csum),
        };
        let Some(mut stream) = connect_sock_in_dir(cdir, &watch_sock_name(canon_root)) else {
            return (respawn(), false);
        };
        if !prepare_authenticated_stream(&stream, 25) {
            return (WatchStatus::Fallback { should_spawn: false }, false);
        }
        let mut req = [0u8; 49];
        req[0] = b'Q';
        req[1..9].copy_from_slice(&expected_header_csum.to_le_bytes());
        if let Some(st) = stamp {
            req[9..].copy_from_slice(&st.to_le_bytes());
        }
        let mut tag = [0u8; 1];
        if stream.write_all(&req).is_err() || stream.read_exact(&mut tag).is_err() {
            return (respawn(), false);
        }
        let status = match tag[0] {
            STATUS_CLEAN_VERIFIED => return (WatchStatus::Clean, stamp.is_some()),
            STATUS_CLEAN => WatchStatus::Clean,
            STATUS_DIRTY_DIRS => {
                let mut cnt_buf = [0u8; 2];
                let cnt = match stream.read_exact(&mut cnt_buf) {
                    Ok(()) => u16::from_le_bytes(cnt_buf) as usize,
                    Err(_) => 0,
                };
                let mut raw = vec![0u8; cnt.min(MAX_DIRTY_DIRS) * 4];
                if cnt == 0 || cnt > MAX_DIRTY_DIRS || stream.read_exact(&mut raw).is_err() {
                    WatchStatus::Fallback { should_spawn: false }
                } else {
                    WatchStatus::DirtyDirs(
                        raw.chunks_exact(4).map(|c| u32::from_le_bytes([c[0], c[1], c[2], c[3]])).collect(),
                    )
                }
            }
            _ => WatchStatus::Fallback { should_spawn: false },
        };
        (status, false)
    }

    pub(in crate::trigram_index) fn spawn_background_watcher(canon_root: &Path) {
        zidx_vfs::spawn_holding_flock(&watch_lock_path(canon_root), "--zrg-watch-internal", canon_root);
    }

    /// Visits every `.wsock` socket entry in `dir` by name, whichever engine build bound it.
    fn for_each_watch_sock(dir: &Path, mut f: impl FnMut(&str, &fs::DirEntry)) {
        let Ok(rd) = fs::read_dir(dir) else { return };
        for ent in rd.flatten() {
            let fname = ent.file_name();
            if let Some(s) = fname.to_str().filter(|s| zidx_vfs::has_hex32_ext(s, ".wsock"))
                && ent.file_type().is_ok_and(|ft| ft.is_socket())
            {
                f(s, &ent);
            }
        }
    }

    /// Counts watchers answering on their socket (a read-only probe that never contends for `.wlock`).
    pub(in crate::trigram_index) fn count_active_watchers_in_dir(dir: &Path) -> usize {
        let mut active = 0usize;
        for_each_watch_sock(dir, |s, _| active += usize::from(connect_sock_in_dir(dir, s).is_some()));
        active
    }

    pub(in crate::trigram_index) fn stop_all_watchers_in_dir(dir: &Path) {
        for_each_watch_sock(dir, |s, ent| {
            if let Some(mut stream) = connect_sock_in_dir(dir, s) {
                let _ = stream.set_write_timeout(Some(Duration::from_millis(25)));
                let _ = stream.set_read_timeout(Some(Duration::from_millis(25)));
                let _ = stream.write_all(b"S");
                let _ = stream.read(&mut [0u8; 1]);
            }
            let _ = fs::remove_file(ent.path());
        });
    }

    struct ActiveRepoWatch {
        idx: LoadedIndex,
        inotify_fd: OwnedFd,
        wd_map: HashMap<i32, WatchKind>,
        env_fp: u64,
        has_any_default_eligible: u8,
        default_json_stats: Option<(u64, u64, Box<[u32]>)>,
        always_scan_fids: Option<Box<[u32]>>,
        hidden_dir_dis: Box<[u32]>,
        header_checksum: u64,
        zidx_stamp: FileIdStamp,
        zidx_file_name: Vec<u8>,
        dirty_dirs: BTreeSet<u32>,
        eval_scratch: super::super::zidx_codec::EvalScratch,
        nested_git_accounted: bool,
        ascii_casefold_safe: bool,
        invalidated: bool,
        zidx_replaced: bool,
    }

    #[derive(Clone, Copy, Default)]
    struct SuffixFastFilter {
        enabled: bool,
        has_len1: bool,
        min_len: u8,
        last_mask: [u64; 4],
        pair_mask: [u64; 4],
    }

    impl SuffixFastFilter {
        fn from_tlv(mut sufs: &[u8], caseless: bool) -> Self {
            if sufs.is_empty() {
                return Self::default();
            }
            let mut out = Self {
                enabled: true,
                has_len1: false,
                min_len: u8::MAX,
                last_mask: [0; 4],
                pair_mask: [0; 4],
            };
            while let Some((&len_b, rest)) = sufs.split_first() {
                let n = (len_b & 0x7f) as usize;
                let Some((suf, tail)) = rest.split_at_checked(n) else {
                    return Self::default();
                };
                if suf.is_empty() {
                    return Self::default();
                }
                out.min_len = out.min_len.min(n.min(255) as u8);
                let b1 = if caseless { suf[n - 1].to_ascii_lowercase() } else { suf[n - 1] };
                out.last_mask[(b1 >> 6) as usize] |= 1u64 << (b1 & 63);
                if n == 1 {
                    out.has_len1 = true;
                } else {
                    let b0 = if caseless { suf[n - 2].to_ascii_lowercase() } else { suf[n - 2] };
                    let h = ((b0 as usize).wrapping_mul(37) ^ (b1 as usize)) & 255;
                    out.pair_mask[h >> 6] |= 1u64 << (h & 63);
                }
                sufs = tail;
            }
            out
        }

        #[inline]
        fn may_match(&self, name: &[u8], caseless: bool) -> bool {
            if !self.enabled {
                return true;
            }
            let len = name.len();
            if len < self.min_len as usize {
                return false;
            }
            let b1 = if caseless { name[len - 1].to_ascii_lowercase() } else { name[len - 1] };
            if (self.last_mask[(b1 >> 6) as usize] & (1u64 << (b1 & 63))) == 0 {
                return false;
            }
            if !self.has_len1 && len >= 2 {
                let b0 = if caseless { name[len - 2].to_ascii_lowercase() } else { name[len - 2] };
                let h = ((b0 as usize).wrapping_mul(37) ^ (b1 as usize)) & 255;
                if (self.pair_mask[h >> 6] & (1u64 << (h & 63))) == 0 {
                    return false;
                }
            }
            true
        }
    }

    #[derive(Clone, Copy)]
    enum PosDirFilter<'a> {
        Single(&'a str),
        Multi(&'a [u8]),
    }

    impl<'a> PosDirFilter<'a> {
        #[inline]
        fn matches_dir(self, rel: &str) -> bool {
            match self {
                Self::Single(p) => dir_matches_pref(rel, p),
                Self::Multi(b) => encoded_dir_prefixes_match(rel, b),
            }
        }

        #[inline]
        fn any_pref(self, mut f: impl FnMut(&'a str) -> bool) -> bool {
            match self {
                Self::Single(p) => f(p),
                Self::Multi(mut b) => {
                    while let Some((&len_b, rest)) = b.split_first() {
                        let Some((p, tail)) = rest.split_at_checked((len_b & 0x7f) as usize) else {
                            return false;
                        };
                        if let Ok(s) = std::str::from_utf8(p) && f(s) {
                            return true;
                        }
                        b = tail;
                    }
                    false
                }
            }
        }
    }

    fn validate_tlv_utf8_prefs(mut prefs: &[u8]) -> bool {
        if prefs.is_empty() {
            return false;
        }
        while let Some((&len_b, rest)) = prefs.split_first() {
            let n = (len_b & 0x7f) as usize;
            if n == 0 {
                return false;
            }
            let Some((p, tail)) = rest.split_at_checked(n) else {
                return false;
            };
            if std::str::from_utf8(p).is_err() {
                return false;
            }
            prefs = tail;
        }
        true
    }

    #[derive(Default)]
    struct DaemonFilter<'a> {
        max_depth: Option<usize>,
        pos_dir: Option<PosDirFilter<'a>>,
        dir_pref_exact: bool,
        pos_names: Option<(bool, &'a [u8])>,
        pos_names_caseless: bool,
        pos_fast: SuffixFastFilter,
        neg_kind_body: Option<(u8, &'a [u8])>,
        neg_fast: SuffixFastFilter,
    }

    impl<'a> DaemonFilter<'a> {
        #[inline]
        fn is_none(&self) -> bool {
            self.pos_dir.is_none() && self.pos_names.is_none() && self.neg_kind_body.is_none()
        }

        #[inline]
        fn is_exact(&self) -> bool {
            (self.pos_dir.is_none() || self.dir_pref_exact)
                && self.pos_names.is_none_or(|(ex, _)| ex)
        }

        #[inline]
        fn allow_hid_in_pref(&self) -> bool {
            self.pos_dir.is_some() && self.pos_names.is_none()
        }

        #[inline]
        fn excludes_dot_git(&self) -> bool {
            self.pos_names.is_some_and(|(_, body)| {
                !body.is_empty()
                    && !encoded_suffixes_match_opts(b".git", body, self.pos_names_caseless)
            })
        }

        #[inline]
        fn needs_name_check(&self) -> bool {
            self.pos_names.is_some_and(|(_, b)| !b.is_empty())
                || matches!(self.neg_kind_body, Some((3 | 4, b)) if !b.is_empty())
        }
    }

    fn decode_daemon_filter(mut s: &[u8]) -> Option<DaemonFilter<'_>> {
        let mut flt = DaemonFilter::default();
        while let Some((&tag, rest)) = s.split_first() {
            if rest.len() < 2 {
                return None;
            }
            let clen = u16::from_le_bytes([rest[0], rest[1]]) as usize;
            let (body, tail) = rest[2..].split_at_checked(clen)?;
            s = tail;
            match tag {
                0xfe if clen == 2 => {
                    flt.max_depth = Some(u16::from_le_bytes([body[0], body[1]]) as usize);
                }
                0 | 1 | 8 if !body.is_empty() && flt.pos_names.is_none() => {
                    flt.pos_names = Some((tag != 0, body));
                    flt.pos_names_caseless = tag == 8;
                    flt.pos_fast = SuffixFastFilter::from_tlv(body, tag == 8);
                }
                2 | 6 if !body.is_empty() && flt.pos_dir.is_none() => {
                    flt.pos_dir = Some(PosDirFilter::Single(std::str::from_utf8(body).ok()?));
                    flt.dir_pref_exact = tag == 6;
                }
                9 | 10 if flt.pos_dir.is_none() && validate_tlv_utf8_prefs(body) => {
                    flt.pos_dir = Some(PosDirFilter::Multi(body));
                    flt.dir_pref_exact = tag == 9;
                }
                3..=5 | 7 if !body.is_empty() && flt.neg_kind_body.is_none() => {
                    flt.neg_kind_body = Some((tag, body));
                    if matches!(tag, 3 | 4 | 7) {
                        flt.neg_fast = SuffixFastFilter::from_tlv(body, false);
                    }
                }
                _ => return None,
            }
        }
        Some(flt)
    }

    fn push_tlv_name_pats(tag: u8, list: &[(bool, Vec<u8>)], out: &mut Vec<u8>) -> bool {
        if list.is_empty() || list.len() > 48 {
            return false;
        }
        let start = out.len();
        out.extend_from_slice(&[tag, 0, 0]);
        for (exact_base, s) in list {
            if s.is_empty() || s.len() > 64 || (out.len() - start - 3) + 1 + s.len() > 512 {
                out.truncate(start);
                return false;
            }
            out.push((s.len() as u8) | if *exact_base { 0x80 } else { 0 });
            out.extend_from_slice(s);
        }
        let blen = (out.len() - start - 3) as u16;
        out[start + 1..start + 3].copy_from_slice(&blen.to_le_bytes());
        true
    }

    fn push_tlv_raw_sufs(tag: u8, list: &[Vec<u8>], out: &mut Vec<u8>) -> bool {
        if list.is_empty() || list.len() > 48 {
            return false;
        }
        let start = out.len();
        out.extend_from_slice(&[tag, 0, 0]);
        for s in list {
            if s.is_empty() || s.len() > 64 || (out.len() - start - 3) + 1 + s.len() > 512 {
                out.truncate(start);
                return false;
            }
            out.push(s.len() as u8);
            out.extend_from_slice(s);
        }
        let blen = (out.len() - start - 3) as u16;
        out[start + 1..start + 3].copy_from_slice(&blen.to_le_bytes());
        true
    }

    /// Encodes `max_depth` + `WatcherFilterSpec` as self-delimiting TLV chunks; returns `true` iff exact.
    fn encode_watcher_filter(
        max_depth: Option<usize>,
        spec: &crate::flags::WatcherFilterSpec<'_>,
        out: &mut Vec<u8>,
    ) -> bool {
        if let Some(d) = max_depth {
            out.push(0xfe);
            out.extend_from_slice(&2u16.to_le_bytes());
            out.extend_from_slice(&(d.min(65_534) as u16).to_le_bytes());
        }
        let mut exact = spec.is_exact;
        match spec.pos_dir {
            Some(crate::flags::PosDirSpec::Single(pref)) => {
                if pref.is_empty() || pref.len() > 2048 {
                    exact = false;
                } else {
                    out.push(if spec.dir_pref_exact { 6 } else { 2 });
                    out.extend_from_slice(&(pref.len() as u16).to_le_bytes());
                    out.extend_from_slice(pref.as_bytes());
                }
            }
            Some(crate::flags::PosDirSpec::Multi(ref list)) => {
                let tag = if spec.dir_pref_exact { 9 } else { 10 };
                if !push_tlv_raw_sufs(tag, list, out) {
                    exact = false;
                }
            }
            None => {}
        }
        if let Some(ref list) = spec.pos_names {
            let tag = if spec.pos_names_caseless { 8 } else { 1 };
            if !push_tlv_name_pats(tag, list, out) {
                exact = false;
            }
        } else if let Some(list) = spec.approx_sufs {
            let _ = push_tlv_raw_sufs(0, list, out);
            exact = false;
        }
        if let Some((tag, ref list)) = spec.neg_filter
            && !push_tlv_name_pats(tag, list, out)
        {
            exact = false;
        }
        exact
    }

    #[inline]
    fn dir_matches_pref(rel: &str, pref: &str) -> bool {
        rel == pref || rel.strip_prefix(pref).is_some_and(|r| r.starts_with('/'))
    }

    #[inline]
    fn encoded_dir_prefixes_match(rel: &str, mut prefs: &[u8]) -> bool {
        let rb = rel.as_bytes();
        while let Some((&len_b, rest)) = prefs.split_first() {
            let n = (len_b & 0x7f) as usize;
            let Some((pref, tail)) = rest.split_at_checked(n) else { return false };
            if rb == pref || (rb.len() > pref.len() && rb.starts_with(pref) && rb[pref.len()] == b'/') {
                return true;
            }
            prefs = tail;
        }
        false
    }

    #[inline]
    fn daemon_dir_passes_filter(local_dir_rel: &str, flt: &DaemonFilter<'_>) -> bool {
        if let Some(df) = flt.pos_dir
            && !df.matches_dir(local_dir_rel)
        {
            return false;
        }
        match flt.neg_kind_body {
            Some((4 | 7, body)) => {
                local_dir_rel.is_empty()
                    || !local_dir_rel.split('/').any(|seg| {
                        let sb = seg.as_bytes();
                        flt.neg_fast.may_match(sb, false) && encoded_suffixes_match(sb, body)
                    })
            }
            Some((5, body)) => !encoded_dir_prefixes_match(local_dir_rel, body),
            _ => true,
        }
    }

    #[inline]
    fn daemon_file_passes_filter(name: &[u8], flt: &DaemonFilter<'_>) -> bool {
        if let Some((_, body)) = flt.pos_names
            && !body.is_empty()
            && (!flt.pos_fast.may_match(name, flt.pos_names_caseless)
                || !encoded_suffixes_match_opts(name, body, flt.pos_names_caseless))
        {
            return false;
        }
        if let Some((3 | 4, body)) = flt.neg_kind_body
            && flt.neg_fast.may_match(name, false)
            && encoded_suffixes_match(name, body)
        {
            return false;
        }
        true
    }

    #[inline]
    fn dir_overlaps_pref(rel: &str, pref: &str) -> bool {
        dir_matches_pref(rel, pref) || pref.strip_prefix(rel).is_some_and(|r| r.starts_with('/'))
    }

    fn daemon_glob_touches_skipped_or_hidden_dir(
        active: &ActiveRepoWatch,
        sub_opt: Option<&str>,
        flt: &DaemonFilter<'_>,
        allow_sd_supplement: bool,
    ) -> bool {
        let (idx, dirs) = (&active.idx, active.idx.dirs());
        let caseless = flt.pos_names_caseless;
        match (flt.pos_dir, flt.pos_names) {
            (None, None) => true,
            (opt_df, Some((_, sufs_body))) => {
                if sufs_body.is_empty()
                    || encoded_suffixes_match_opts(b".git", sufs_body, caseless)
                    || opt_df.is_some_and(|df| df.any_pref(|p| p == ".git" || p.starts_with(".git/")))
                {
                    return true;
                }
                let base_matches = |rel: &str| {
                    let base = rel.rsplit_once('/').map_or(rel, |(_, b)| b).as_bytes();
                    flt.pos_fast.may_match(base, caseless)
                        && encoded_suffixes_match_opts(base, sufs_body, caseless)
                };
                for &di in &active.hidden_dir_dis {
                    let Some(drec) = dirs.get(di as usize) else { return true };
                    let Some(dr) = idx.str_at(drec.rel_off, drec.rel_len()) else { return true };
                    if super::super::rel_within_sub(dr, sub_opt).is_some_and(|s| {
                        !s.is_empty()
                            && opt_df.is_none_or(|df| df.matches_dir(s))
                            && base_matches(s)
                    }) {
                        return true;
                    }
                }
                for sp in idx.skipped_dirs() {
                    let Some(full) = idx.str_at(sp.off, sp.len) else { return true };
                    let Some(s) = super::super::rel_within_sub(full, sub_opt).filter(|s| !s.is_empty()) else {
                        continue;
                    };
                    if let Some(df) = opt_df {
                        if df.any_pref(|p| s == p || p.strip_prefix(s).is_some_and(|r| r.starts_with('/'))) {
                            return true;
                        }
                        if !df.matches_dir(s) {
                            continue;
                        }
                    }
                    if base_matches(s) {
                        return true;
                    }
                }
                false
            }
            (Some(df), None) => {
                if df.any_pref(|p| p == ".git" || p.starts_with(".git/"))
                    || ((idx.hdr.flags & HDR_FLAG_HAS_NESTED_GIT) != 0 && !active.nested_git_accounted)
                {
                    return true;
                }
                let can_supp = allow_sd_supplement && flt.dir_pref_exact && flt.is_exact();
                let mut supp_count = 0usize;
                for sp in idx.skipped_dirs() {
                    let Some(full) = idx.str_at(sp.off, sp.len) else { return true };
                    let Some(s) = super::super::rel_within_sub(full, sub_opt).filter(|s| !s.is_empty()) else {
                        continue;
                    };
                    if !df.any_pref(|p| dir_overlaps_pref(s, p)) {
                        continue;
                    }
                    if !can_supp
                        || supp_count >= 8
                        || s.split('/').any(|seg| seg == ".git")
                        || df.any_pref(|p| p == s || p.strip_prefix(s).is_some_and(|r| r.starts_with('/')))
                        || !df.any_pref(|p| s.strip_prefix(p).is_some_and(|r| r.starts_with('/')))
                    {
                        return true;
                    }
                    supp_count += 1;
                }
                false
            }
        }
    }

    #[inline]
    fn skipped_file_matches_pos_filter(sf_local: &str, sf_base: &str, flt: &DaemonFilter<'_>) -> Option<bool> {
        if flt.pos_dir.is_none() && flt.pos_names.is_none() {
            return None;
        }
        if let Some(df) = flt.pos_dir
            && !df.any_pref(|p| sf_local.strip_prefix(p).is_some_and(|r| r.starts_with('/')))
        {
            return Some(false);
        }
        let sb = sf_base.as_bytes();
        if let Some((_, body)) = flt.pos_names
            && (!flt.pos_fast.may_match(sb, flt.pos_names_caseless)
                || !encoded_suffixes_match_opts(sb, body, flt.pos_names_caseless))
        {
            return Some(false);
        }
        let sf_dir = sf_local.rsplit_once('/').map_or("", |(d, _)| d);
        Some(daemon_dir_passes_filter(sf_dir, flt) && daemon_file_passes_filter(sb, flt))
    }

    fn daemon_any_skipped_file_matches(
        idx: &LoadedIndex,
        sub_opt: Option<&str>,
        flt: &DaemonFilter<'_>,
    ) -> bool {
        for sp in idx.skipped_files() {
            let Some(sf_full) = idx.str_at(sp.off, sp.len) else { return true };
            let Some(sf_local) = super::super::rel_within_sub(sf_full, sub_opt)
                .filter(|s| !s.is_empty() && super::super::zidx_scope::local_file_within_max_depth(s, flt.max_depth))
            else {
                continue;
            };
            let sf_base = sf_local.rsplit_once('/').map_or(sf_local, |(_, b)| b);
            match skipped_file_matches_pos_filter(sf_local, sf_base, flt) {
                Some(true) | None => return true,
                Some(false) => {}
            }
        }
        false
    }

    fn collect_whitelisted_skipped_extras(
        canon_root: &Path,
        idx: &LoadedIndex,
        include_hidden: bool,
        sub_opt: Option<&str>,
        max_fs: Option<u64>,
        flt: &DaemonFilter<'_>,
    ) -> Option<(Vec<String>, u64)> {
        let dirs = idx.dirs();
        let allow_hid = include_hidden || flt.allow_hid_in_pref();
        let mut checks = 0usize;
        let mut extra_bytes = 0u64;
        let mut out = Vec::new();
        for sp in idx.skipped_files() {
            let sf_full = idx.str_at(sp.off, sp.len)?;
            let Some(sf_local) = super::super::rel_within_sub(sf_full, sub_opt)
                .filter(|s| !s.is_empty() && super::super::zidx_scope::local_file_within_max_depth(s, flt.max_depth))
            else {
                continue;
            };
            let sf_base = sf_local.rsplit_once('/').map_or(sf_local, |(_, b)| b);
            if !skipped_file_matches_pos_filter(sf_local, sf_base, flt)? {
                continue;
            }
            checks += 1;
            if checks > 64 || !zidx_vfs::is_valid_basename(sf_base) {
                return None;
            }
            let sf_dir_full = sf_full.rsplit_once('/').map_or("", |(d, _)| d);
            let di = dirs
                .binary_search_by(|d| idx.str_at(d.rel_off, d.rel_len()).unwrap_or("").cmp(sf_dir_full))
                .ok()?;
            let drec = &dirs[di];
            if drec.is_follow_only()
                || (!allow_hid
                    && (drec.is_hidden_default() || super::super::rel_has_dot_component(sf_dir_full)))
            {
                return None;
            }
            let len = match fs::symlink_metadata(zidx_vfs::join_rel(canon_root, sf_full)) {
                Ok(m) if m.file_type().is_file() => {
                    if max_fs.is_some_and(|lim| m.len() > lim) {
                        continue;
                    }
                    m.len()
                }
                Ok(_) => return None,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
                Err(_) => return None,
            };
            extra_bytes = extra_bytes.saturating_add(len);
            out.push(sf_local.to_owned());
        }
        if let (Some(df), None) = (flt.pos_dir, flt.pos_names)
            && flt.dir_pref_exact
            && flt.is_exact()
        {
            let mut file_budget = 64usize.saturating_sub(out.len());
            let mut byte_budget = 4 * 1024 * 1024u64;
            let mut sd_files = Vec::new();
            for sp in idx.skipped_dirs() {
                let sd_full = idx.str_at(sp.off, sp.len)?;
                let Some(sd_local) =
                    super::super::rel_within_sub(sd_full, sub_opt).filter(|s| !s.is_empty())
                else {
                    continue;
                };
                if !df.any_pref(|p| sd_local.strip_prefix(p).is_some_and(|r| r.starts_with('/'))) {
                    continue;
                }
                if !super::super::zidx_scope::walk_whitelisted_skipped_dir_files(
                    canon_root, idx, sd_full, sd_local, flt.max_depth,
                    &mut file_budget, &mut byte_budget,
                    |d_loc| daemon_dir_passes_filter(d_loc, flt),
                    &mut sd_files,
                ) {
                    return None;
                }
            }
            for (_full, child_local, len) in sd_files {
                let base = child_local.rsplit_once('/').map_or(child_local.as_str(), |(_, b)| b);
                if !daemon_file_passes_filter(base.as_bytes(), flt)
                    || max_fs.is_some_and(|lim| len > lim)
                {
                    continue;
                }
                extra_bytes = extra_bytes.saturating_add(len);
                out.push(child_local);
            }
        }
        Some((out, extra_bytes))
    }

    #[inline]
    fn encoded_suffixes_match_opts(name: &[u8], mut sufs: &[u8], caseless: bool) -> bool {
        while let Some((&len_b, rest)) = sufs.split_first() {
            let exact_name = (len_b & 0x80) != 0;
            let n = (len_b & 0x7f) as usize;
            let Some((suf, tail)) = rest.split_at_checked(n) else { return false };
            let matched = if !caseless {
                if exact_name { name == suf } else { name.ends_with(suf) }
            } else if exact_name {
                name.eq_ignore_ascii_case(suf)
            } else {
                name.len() >= suf.len() && name[name.len() - suf.len()..].eq_ignore_ascii_case(suf)
            };
            if matched {
                return true;
            }
            sufs = tail;
        }
        false
    }

    #[inline]
    fn encoded_suffixes_match(name: &[u8], sufs: &[u8]) -> bool {
        encoded_suffixes_match_opts(name, sufs, false)
    }

    fn pool_has_unicode_ascii_casefold(b: &[u8]) -> bool {
        for i in memchr::memchr3_iter(0xC4, 0xC5, 0xE2, b) {
            let rest = &b[i..];
            if rest.starts_with(b"\xC4\xB0")
                || rest.starts_with(b"\xC4\xB1")
                || rest.starts_with(b"\xC5\xBF")
                || rest.starts_with(b"\xE2\x84\xAA")
            {
                return true;
            }
        }
        false
    }

    fn current_ignore_env_fp() -> u64 {
        let mut buf = Vec::with_capacity(192);
        for key in ["HOME", "XDG_CONFIG_HOME", "GIT_CONFIG_GLOBAL", "GIT_CONFIG_SYSTEM", "GIT_CONFIG_NOSYSTEM"] {
            buf.push(0xff);
            if let Some(v) = std::env::var_os(key) {
                buf.extend_from_slice(v.as_bytes());
            }
        }
        ignore::gitignore::fnv64_bytes(&buf)
    }

    fn compute_daemon_json_totals(
        idx: &LoadedIndex,
        include_hidden: bool,
        type_dotfiles: bool,
        sub_opt: Option<&str>,
        max_fs: Option<u64>,
        flt: &DaemonFilter<'_>,
    ) -> Option<(u64, u64, Vec<u32>)> {
        let allow_hid = include_hidden || flt.allow_hid_in_pref();
        let excl_flags = if allow_hid {
            FILE_FLAG_SYMLINK
        } else if type_dotfiles {
            FILE_FLAG_SYMLINK | FILE_FLAG_IN_HIDDEN_DIR
        } else {
            FILE_FLAG_SYMLINK | FILE_FLAG_HIDDEN_DEFAULT | FILE_FLAG_IN_HIDDEN_DIR
        };
        let check_name = flt.needs_name_check();
        let files = idx.try_files().filter(|f| f.len() >= idx.hdr.num_files as usize)?;
        let (mut nonbin_files, mut nonbin_bytes) = (0u64, 0u64);
        let mut bin_fids = Vec::new();
        for drec in idx.dirs() {
            if drec.num_files == 0 {
                continue;
            }
            let (d_rel, local_dir_rel) = match super::super::indexed_dir_in_scope(
                idx,
                drec,
                !allow_hid,
                false,
                sub_opt,
                flt.max_depth,
            ) {
                Ok(Some(v)) => v,
                Ok(None) => continue,
                Err(()) => return None,
            };
            if !daemon_dir_passes_filter(local_dir_rel, flt) {
                continue;
            }
            let d_has_dot = !allow_hid && type_dotfiles && super::super::rel_has_dot_component(d_rel);
            let f_start = drec.first_file as usize;
            for (off, f) in files[f_start..f_start + (drec.num_files as usize)].iter().enumerate() {
                if (f.flags & excl_flags) != 0 || max_fs.is_some_and(|lim| f.size > lim) {
                    continue;
                }
                if d_has_dot && (f.flags & FILE_FLAG_HIDDEN_DEFAULT) != 0 {
                    return None;
                }
                if check_name {
                    let nm = idx.str_at(f.name_off, f.name_len)?;
                    if !daemon_file_passes_filter(nm.as_bytes(), flt) {
                        continue;
                    }
                }
                if (f.flags & FILE_FLAG_BINARY_NUL) != 0 {
                    if bin_fids.len() >= 512 {
                        return None;
                    }
                    bin_fids.push((f_start + off) as u32);
                } else {
                    nonbin_files += 1;
                    nonbin_bytes += f.size;
                }
            }
        }
        Some((nonbin_files, nonbin_bytes, bin_fids))
    }

    fn daemon_has_any_eligible_file(
        idx: &LoadedIndex,
        include_hidden: bool,
        type_dotfiles: bool,
        sub_opt: Option<&str>,
        max_fs: Option<u64>,
        flt: &DaemonFilter<'_>,
    ) -> u8 {
        let allow_hid = include_hidden || flt.allow_hid_in_pref();
        let excl_flags = if allow_hid {
            FILE_FLAG_SYMLINK
        } else if type_dotfiles {
            FILE_FLAG_SYMLINK | FILE_FLAG_IN_HIDDEN_DIR
        } else {
            FILE_FLAG_SYMLINK | FILE_FLAG_HIDDEN_DEFAULT | FILE_FLAG_IN_HIDDEN_DIR
        };
        let check_name = flt.needs_name_check();
        let Some(files) = idx.try_files().filter(|f| f.len() >= idx.hdr.num_files as usize) else {
            return 0;
        };
        for drec in idx.dirs() {
            if drec.num_files == 0 {
                continue;
            }
            let Ok(Some((d_rel, local_dir_rel))) =
                super::super::indexed_dir_in_scope(idx, drec, !allow_hid, false, sub_opt, flt.max_depth)
            else {
                continue;
            };
            if !daemon_dir_passes_filter(local_dir_rel, flt) {
                continue;
            }
            let d_has_dot = !allow_hid && type_dotfiles && super::super::rel_has_dot_component(d_rel);
            let f_start = drec.first_file as usize;
            if files[f_start..f_start + (drec.num_files as usize)].iter().any(|f| {
                (f.flags & excl_flags) == 0
                    && !(d_has_dot && (f.flags & FILE_FLAG_HIDDEN_DEFAULT) != 0)
                    && max_fs.is_none_or(|lim| f.size <= lim)
                    && (!check_name
                        || idx
                            .str_at(f.name_off, f.name_len)
                            .is_some_and(|nm| daemon_file_passes_filter(nm.as_bytes(), flt)))
            }) {
                return 1;
            }
        }
        0
    }

    fn add_watch_path(ifd: i32, path: &Path, mask: u32) -> Option<libc::c_int> {
        let cpath = CString::new(path.as_os_str().as_bytes()).ok()?;
        let wd = unsafe { libc::inotify_add_watch(ifd, cpath.as_ptr(), mask) };
        (wd >= 0).then_some(wd)
    }

    /// Sets up the watch for the current index, recording a `.wfail` for its checksum when setup
    /// fails on an index that was not replaced meanwhile (and clearing it on success).
    fn build_active_watch(canon_root: &Path) -> Option<ActiveRepoWatch> {
        let cdir = cache_dir();
        let idx_path = index_file_path(canon_root);
        let zidx_stamp = FileIdStamp::from_path(&idx_path)?;
        let idx = load_index(canon_root)?;
        let header_checksum = idx.hdr.header_checksum;
        let mut stale = false;
        let built = setup_active_watch(canon_root, &cdir, &idx_path, zidx_stamp, idx, &mut stale);
        if built.is_some() {
            clear_watch_fail(&cdir, canon_root);
        } else if FileIdStamp::from_path(&idx_path) == Some(zidx_stamp) {
            record_watch_fail(&cdir, canon_root, header_checksum, stale);
        }
        built
    }

    fn setup_active_watch(
        canon_root: &Path,
        cdir: &Path,
        idx_path: &Path,
        zidx_stamp: FileIdStamp,
        idx: LoadedIndex,
        stale: &mut bool,
    ) -> Option<ActiveRepoWatch> {
        if !idx.verify_all_meta_blocks() || idx.dirs().len() > MAX_WATCHED_DIRS {
            return None;
        }

        let raw_ifd = unsafe { libc::inotify_init1(libc::IN_NONBLOCK | libc::IN_CLOEXEC) };
        if raw_ifd < 0 {
            return None;
        }
        let inotify_fd = unsafe { OwnedFd::from_raw_fd(raw_ifd) };

        let dir_mask: u32 = libc::IN_MODIFY
            | libc::IN_ATTRIB
            | libc::IN_CLOSE_WRITE
            | libc::IN_CREATE
            | libc::IN_DELETE
            | libc::IN_MOVED_FROM
            | libc::IN_MOVED_TO
            | libc::IN_DELETE_SELF
            | libc::IN_MOVE_SELF
            | libc::IN_DONT_FOLLOW;
        let cache_mask: u32 = libc::IN_CREATE
            | libc::IN_DELETE
            | libc::IN_MOVED_TO
            | libc::IN_MOVED_FROM
            | libc::IN_CLOSE_WRITE
            | libc::IN_DELETE_SELF
            | libc::IN_MOVE_SELF;

        let dirs = idx.dirs();
        let mut wd_map: HashMap<i32, WatchKind> = HashMap::with_capacity(dirs.len() + 16);
        wd_map.insert(add_watch_path(inotify_fd.as_raw_fd(), cdir, cache_mask)?, WatchKind::CacheDir);

        for (di, drec) in dirs.iter().enumerate() {
            if drec.is_follow_only() {
                continue;
            }
            let d_rel = idx.str_at(drec.rel_off, drec.rel_len())?;
            let abs_dir = zidx_vfs::join_rel(canon_root, d_rel);
            wd_map.insert(add_watch_path(inotify_fd.as_raw_fd(), &abs_dir, dir_mask)?, WatchKind::IndexedDir(di as u32));
        }

        let git_path = canon_root.join(".git");
        if git_path.is_dir() {
            for p in [git_path.clone(), git_path.join("info")] {
                if p.is_dir() {
                    wd_map.insert(add_watch_path(inotify_fd.as_raw_fd(), &p, dir_mask)?, WatchKind::GitMetaDir);
                }
            }
        } else {
            let mut cur = canon_root.parent();
            for _ in 0..8 {
                let Some(anc) = cur.filter(|a| !a.as_os_str().is_empty()) else { break };
                wd_map.insert(add_watch_path(inotify_fd.as_raw_fd(), anc, dir_mask)?, WatchKind::AncestorDir);
                if anc.join(".git").exists() || crate::safety_guard::is_umbrella_dir(anc) {
                    break;
                }
                cur = anc.parent();
            }
        }

        let mut dirty_dirs = BTreeSet::new();
        *stale = !verify_post_watch_baseline(canon_root, &idx, &mut dirty_dirs);
        if *stale || FileIdStamp::from_path(idx_path) != Some(zidx_stamp) {
            return None;
        }

        let zidx_file_name = idx_path.file_name()?.as_bytes().to_vec();
        let header_checksum = idx.hdr.header_checksum;
        let has_any_default_eligible =
            daemon_has_any_eligible_file(&idx, false, false, None, None, &DaemonFilter::default());
        let default_json_stats =
            compute_daemon_json_totals(&idx, false, false, None, None, &DaemonFilter::default())
            .map(|(nf, nb, bf)| (nf, nb, bf.into_boxed_slice()));
        let always_scan_fids = idx.bounded_always_scan_fids(512).map(Vec::into_boxed_slice);
        let nested_git_accounted = (idx.hdr.flags & HDR_FLAG_HAS_NESTED_GIT) == 0
            || idx
                .skipped_dirs()
                .iter()
                .chain(idx.skipped_files().iter())
                .any(|sp| idx.str_at(sp.off, sp.len).is_some_and(|s| s.ends_with("/.git")));
        let ascii_casefold_safe = idx
            .try_pool()
            .is_some_and(|p| !pool_has_unicode_ascii_casefold(p));
        let hidden_dir_dis: Box<[u32]> = idx
            .dirs()
            .iter()
            .enumerate()
            .filter(|(_, d)| d.is_hidden_default())
            .map(|(i, _)| i as u32)
            .collect();
        let mut watch = ActiveRepoWatch {
            idx,
            inotify_fd,
            wd_map,
            env_fp: current_ignore_env_fp(),
            has_any_default_eligible,
            default_json_stats,
            always_scan_fids,
            hidden_dir_dis,
            header_checksum,
            zidx_stamp,
            zidx_file_name,
            dirty_dirs,
            eval_scratch: Default::default(),
            nested_git_accounted,
            ascii_casefold_safe,
            invalidated: false,
            zidx_replaced: false,
        };
        watch.drain_events();
        (!watch.invalidated).then_some(watch)
    }

    fn verify_post_watch_baseline(canon_root: &Path, idx: &LoadedIndex, dirty_dirs: &mut BTreeSet<u32>) -> bool {
        let Ok(root_file) = File::open(canon_root) else { return false };
        let root_fd = root_file.as_raw_fd();

        let Some(known_ig_rels) = super::super::ignore_stamps_match(idx, root_fd) else { return false };
        if super::super::ancestor_scope_has_stale_ignore_or_nested_git(idx, canon_root, None, &known_ig_rels)
            || !idx.matches_live_external_ignores(canon_root)
        {
            return false;
        }

        let Some(files) = idx.try_files().filter(|f| f.len() >= idx.hdr.num_files as usize) else {
            return false;
        };
        for (di, drec) in idx.dirs().iter().enumerate() {
            if drec.is_follow_only() {
                continue;
            }
            let Some(d_rel) = idx.str_at(drec.rel_off, drec.rel_len()) else { return false };
            let Some(dfd) = zidx_vfs::open_indexed_dir_guard(idx, root_fd, drec) else { return false };
            let mut dst = std::mem::MaybeUninit::<libc::stat>::uninit();
            if unsafe { libc::fstat(dfd.raw(), dst.as_mut_ptr()) } != 0 {
                return false;
            }
            let dst_ref = unsafe { dst.assume_init_ref() };
            if (dst_ref.st_ino as u64) != drec.ino {
                return false;
            }
            if !drec.matches_libc_dir(dst_ref) {
                if super::super::dir_has_untracked_ignore_or_nested_git(
                    idx,
                    canon_root,
                    d_rel,
                    Some(dfd.raw()),
                    &known_ig_rels,
                ) {
                    return false;
                }
                let dirs = idx.dirs();
                let no_unwatched_subdirs = zidx_vfs::for_each_dir_entry_fd(dfd.raw(), |cname, kind| {
                    let Ok(ns) = cname.to_str() else {
                        return std::ops::ControlFlow::Break(());
                    };
                    if kind == zidx_vfs::DirEntryKind::Dir && ns != ".git" {
                        let full_sub = if d_rel.is_empty() {
                            std::borrow::Cow::Borrowed(ns)
                        } else {
                            std::borrow::Cow::Owned(format!("{d_rel}/{ns}"))
                        };
                        let known_dir = dirs
                            .binary_search_by(|d| idx.str_at(d.rel_off, d.rel_len()).unwrap_or("").cmp(full_sub.as_ref()))
                            .is_ok_and(|i| !dirs[i].is_follow_only())
                            || idx
                                .skipped_dirs()
                                .binary_search_by(|sd| idx.str_at(sd.off, sd.len).unwrap_or("").cmp(full_sub.as_ref()))
                                .is_ok();
                        if !known_dir {
                            return std::ops::ControlFlow::Break(());
                        }
                    }
                    std::ops::ControlFlow::Continue(())
                })
                .is_ok_and(|b| b.is_none());
                if !no_unwatched_subdirs {
                    return false;
                }
                dirty_dirs.insert(di as u32);
            }
            let mut fst = std::mem::MaybeUninit::<libc::stat>::uninit();
            let f_start = drec.first_file as usize;
            for frec in &files[f_start..f_start + (drec.num_files as usize)] {
                let Some(c_name) = idx.safe_basename_cstr(frec.name_off, frec.name_len) else { return false };
                let stat_ok =
                    unsafe { libc::fstatat(dfd.raw(), c_name, fst.as_mut_ptr(), libc::AT_SYMLINK_NOFOLLOW) } == 0;
                let entry_ok = if stat_ok {
                    let fst_ref = unsafe { fst.assume_init_ref() };
                    if (frec.flags & FILE_FLAG_SYMLINK) != 0 {
                        (fst_ref.st_mode & libc::S_IFMT) == libc::S_IFLNK
                    } else {
                        (fst_ref.st_mode & libc::S_IFMT) == libc::S_IFREG && frec.matches_libc_file(fst_ref)
                    }
                } else {
                    false
                };
                if !entry_ok {
                    dirty_dirs.insert(di as u32);
                }
            }
            if dirty_dirs.len() > MAX_DIRTY_DIRS {
                return false;
            }
        }
        true
    }

    impl ActiveRepoWatch {
        fn drain_events(&mut self) {
            let mut buf = [0u64; 1024];
            let raw_buf = unsafe {
                std::slice::from_raw_parts_mut(buf.as_mut_ptr().cast::<u8>(), std::mem::size_of_val(&buf))
            };
            let hdr_sz = std::mem::size_of::<libc::inotify_event>();
            loop {
                let n = unsafe { libc::read(self.inotify_fd.as_raw_fd(), raw_buf.as_mut_ptr().cast(), raw_buf.len()) };
                if n <= 0 {
                    break;
                }
                let (n, mut off) = (n as usize, 0usize);
                while off + hdr_sz <= n {
                    let ev = unsafe { std::ptr::read_unaligned(raw_buf.as_ptr().add(off).cast::<libc::inotify_event>()) };
                    let next_off = off + hdr_sz + (ev.len as usize);
                    let name_bytes = if ev.len > 0 && next_off <= n {
                        let raw_name = &raw_buf[(off + hdr_sz)..next_off];
                        &raw_name[..memchr::memchr(0, raw_name).unwrap_or(raw_name.len())]
                    } else {
                        &[][..]
                    };
                    self.handle_one_event(ev.wd, ev.mask, name_bytes);
                    if next_off > n {
                        break;
                    }
                    off = next_off;
                }
            }
        }

        fn handle_one_event(&mut self, wd: i32, mask: u32, name: &[u8]) {
            if (mask & (libc::IN_Q_OVERFLOW | libc::IN_UNMOUNT)) != 0 {
                self.invalidated = true;
                return;
            }
            if (mask & libc::IN_IGNORED) != 0 {
                match self.wd_map.remove(&wd) {
                    Some(WatchKind::CacheDir) => self.zidx_replaced = true,
                    Some(_) => self.invalidated = true,
                    None => {}
                }
                return;
            }
            let Some(&kind) = self.wd_map.get(&wd) else { return };
            let self_gone = (mask & (libc::IN_DELETE_SELF | libc::IN_MOVE_SELF)) != 0;
            let is_ignore_or_git = matches!(name, b".ignore" | b".rgignore" | b".gitignore" | b".git");
            match kind {
                WatchKind::CacheDir if self_gone || name == self.zidx_file_name.as_slice() => self.zidx_replaced = true,
                WatchKind::AncestorDir if self_gone || is_ignore_or_git => self.invalidated = true,
                WatchKind::GitMetaDir if self_gone || matches!(name, b"exclude" | b"info" | b"config") => {
                    self.invalidated = true;
                }
                WatchKind::IndexedDir(di) => {
                    let dir_topo_changed = (mask & libc::IN_ISDIR) != 0
                        && (mask & (libc::IN_CREATE | libc::IN_DELETE | libc::IN_MOVED_FROM | libc::IN_MOVED_TO)) != 0;
                    if self_gone
                        || is_ignore_or_git
                        || dir_topo_changed
                        || (self.dirty_dirs.insert(di) && self.dirty_dirs.len() > MAX_DIRTY_DIRS)
                    {
                        self.invalidated = true;
                    }
                }
                _ => {}
            }
        }
    }

    fn read_exact_deadline(stream: &mut UnixStream, mut buf: &mut [u8], deadline: Instant) -> bool {
        while !buf.is_empty() {
            let Some(rem) = deadline.checked_duration_since(Instant::now()) else {
                return false;
            };
            let _ = stream.set_read_timeout(Some(rem.clamp(Duration::from_millis(1), Duration::from_millis(20))));
            match stream.read(buf) {
                Ok(0) => return false,
                Ok(n) => buf = &mut buf[n..],
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(_) => return false,
            }
        }
        true
    }

    fn refresh_or_reload_active(
        canon_root: &Path,
        idx_path: &Path,
        active_slot: &mut Option<ActiveRepoWatch>,
        want_csum: Option<u64>,
        only_when_replaced: bool,
    ) -> bool {
        let Some(active) = active_slot.as_mut() else { return false };
        active.drain_events();
        if only_when_replaced && !active.zidx_replaced {
            return true;
        }
        let Some(cur_stamp) = FileIdStamp::from_path(idx_path) else { return false };
        if cur_stamp != active.zidx_stamp || want_csum.is_some_and(|w| w != active.header_checksum) {
            // Drop old watch (and its inotify fd + index buffers) before building the replacement
            // so reloads never hold two full index snapshots or double watch counts simultaneously.
            *active_slot = None;
            let Some(reloaded) = build_active_watch(canon_root) else { return false };
            *active_slot = Some(reloaded);
            #[cfg(target_env = "gnu")]
            unsafe {
                libc::malloc_trim(0);
            }
        } else {
            active.zidx_replaced = false;
        }
        true
    }

    fn handle_client_conn(
        canon_root: &Path,
        idx_path: &Path,
        active_slot: &mut Option<ActiveRepoWatch>,
        stream: &mut UnixStream,
        req_buf: &mut Vec<u8>,
        resp_buf: &mut Vec<u8>,
        deadline: &mut Instant,
        idle_dur: Duration,
    ) -> bool {
        if !prepare_authenticated_stream(stream, 20) {
            return false;
        }
        let req_deadline = Instant::now() + Duration::from_millis(200);
        let mut op = [0u8; 1];
        if !read_exact_deadline(stream, &mut op, req_deadline) {
            return false;
        }
        match op[0] {
            b'S' => {
                let _ = stream.write_all(&[0u8]);
                true
            }
            b'Q' => {
                let mut req = [0u8; 48];
                if !read_exact_deadline(stream, &mut req, req_deadline) {
                    return false;
                }
                let want_csum = u64::from_le_bytes(req[..8].try_into().unwrap());
                *deadline = Instant::now() + idle_dur;
                if !refresh_or_reload_active(canon_root, idx_path, active_slot, Some(want_csum), false) {
                    let _ = stream.write_all(&[STATUS_FALLBACK]);
                    return true;
                }
                let Some(active) = active_slot.as_mut() else {
                    let _ = stream.write_all(&[STATUS_FALLBACK]);
                    return true;
                };
                if want_csum != active.header_checksum || active.invalidated {
                    let _ = stream.write_all(&[STATUS_FALLBACK]);
                    return active.invalidated;
                }
                if active.dirty_dirs.is_empty() {
                    let verified = req[8..] == active.zidx_stamp.to_le_bytes();
                    let _ = stream.write_all(&[if verified { STATUS_CLEAN_VERIFIED } else { STATUS_CLEAN }]);
                } else {
                    let cnt = active.dirty_dirs.len() as u16;
                    resp_buf.clear();
                    resp_buf.reserve(3 + (cnt as usize) * 4);
                    resp_buf.push(STATUS_DIRTY_DIRS);
                    resp_buf.extend_from_slice(&cnt.to_le_bytes());
                    for &di in &active.dirty_dirs {
                        resp_buf.extend_from_slice(&di.to_le_bytes());
                    }
                    let _ = stream.write_all(resp_buf);
                }
                false
            }
            b'F' => {
                *deadline = Instant::now() + idle_dur;
                let mut hdr_buf = [0u8; 16];
                if !read_exact_deadline(stream, &mut hdr_buf, req_deadline) {
                    return false;
                }
                let (raw_sub_op, term) = (hdr_buf[0], hdr_buf[1]);
                let rev = (raw_sub_op & 0x20) != 0;
                let sort_mode = match ((raw_sub_op & 0x80) != 0, (raw_sub_op & 0x08) != 0) {
                    (true, false) => Some(DaemonFilesSort::Path(rev)),
                    (false, true) => Some(DaemonFilesSort::Modified(rev)),
                    (false, false) if !rev => None,
                    _ => {
                        let _ = stream.write_all(&[STATUS_FALLBACK]);
                        return false;
                    }
                };
                let sub_op = raw_sub_op & !0xa8;
                let req_env_fp = u64::from_le_bytes(hdr_buf[2..10].try_into().unwrap());
                let disp_len = u16::from_le_bytes([hdr_buf[10], hdr_buf[11]]) as usize;
                let sub_len = u16::from_le_bytes([hdr_buf[12], hdr_buf[13]]) as usize;
                let suf_len = u16::from_le_bytes([hdr_buf[14], hdr_buf[15]]) as usize;
                if !matches!(sub_op, b'E' | b'T' | b'G')
                    || disp_len > 4096
                    || sub_len > 4096
                    || suf_len > 4096
                {
                    let _ = stream.write_all(&[STATUS_FALLBACK]);
                    return false;
                }
                req_buf.resize(disp_len + sub_len + suf_len, 0);
                if !read_exact_deadline(stream, req_buf, req_deadline) {
                    return false;
                }
                let sub_end = disp_len + sub_len;
                let (Ok(disp_pref), Ok(sub_str)) = (
                    std::str::from_utf8(&req_buf[..disp_len]),
                    std::str::from_utf8(&req_buf[disp_len..sub_end]),
                ) else {
                    let _ = stream.write_all(&[STATUS_FALLBACK]);
                    return false;
                };
                let suf_slice = &req_buf[sub_end..];
                if !refresh_or_reload_active(canon_root, idx_path, active_slot, None, false) {
                    let _ = stream.write_all(&[STATUS_FALLBACK]);
                    return true;
                }
                let Some(active) = active_slot.as_mut() else {
                    let _ = stream.write_all(&[STATUS_FALLBACK]);
                    return true;
                };
                if req_env_fp != active.env_fp {
                    let _ = stream.write_all(&[STATUS_FALLBACK]);
                    return false;
                }
                if stream_files_in_daemon(
                    canon_root,
                    active,
                    sub_op,
                    sort_mode,
                    term,
                    disp_pref,
                    sub_str,
                    suf_slice,
                    resp_buf,
                ) {
                    let payload_len = (resp_buf.len() - 9) as u64;
                    resp_buf[1..9].copy_from_slice(&payload_len.to_le_bytes());
                    let _ = stream.set_write_timeout(Some(Duration::from_millis(500)));
                    let _ = stream.write_all(resp_buf);
                    if resp_buf.capacity() > 1024 * 1024 {
                        *resp_buf = Vec::with_capacity(512);
                    }
                    false
                } else {
                    if resp_buf.capacity() > 1024 * 1024 {
                        *resp_buf = Vec::with_capacity(512);
                    }
                    let _ = stream.write_all(&[STATUS_FALLBACK]);
                    active.invalidated
                }
            }
            op if matches!(op & 0x7f, b'E' | b'H' | b'T' | b'G') => {
                *deadline = Instant::now() + idle_dur;
                let mut hdr_buf = [0u8; 22];
                if !read_exact_deadline(stream, &mut hdr_buf, req_deadline) {
                    return false;
                }
                let req_env_fp = u64::from_le_bytes(hdr_buf[0..8].try_into().unwrap());
                let max_fs_val = u64::from_le_bytes(hdr_buf[8..16].try_into().unwrap());
                let sub_len = u16::from_le_bytes([hdr_buf[16], hdr_buf[17]]) as usize;
                let plan_len = u16::from_le_bytes([hdr_buf[18], hdr_buf[19]]) as usize;
                let suf_len = u16::from_le_bytes([hdr_buf[20], hdr_buf[21]]) as usize;
                if sub_len > 4096 || plan_len == 0 || plan_len > 8192 || suf_len > 4096 {
                    let _ = stream.write_all(&[STATUS_FALLBACK]);
                    return false;
                }
                req_buf.resize(sub_len + plan_len + suf_len, 0);
                if !read_exact_deadline(stream, req_buf, req_deadline) {
                    return false;
                }
                let plan_end = sub_len + plan_len;
                let (mut ppos, plan_slice, suf_slice) =
                    (0usize, &req_buf[sub_len..plan_end], &req_buf[plan_end..]);
                let (Ok(sub_str), Some(plan)) = (
                    std::str::from_utf8(&req_buf[..sub_len]),
                    decode_trigram_plan(plan_slice, &mut ppos, 0).filter(|_| ppos == plan_slice.len()),
                ) else {
                    let _ = stream.write_all(&[STATUS_FALLBACK]);
                    return false;
                };
                if !refresh_or_reload_active(canon_root, idx_path, active_slot, None, false) {
                    let _ = stream.write_all(&[STATUS_FALLBACK]);
                    return true;
                }
                let Some(active) = active_slot.as_mut() else {
                    let _ = stream.write_all(&[STATUS_FALLBACK]);
                    return true;
                };
                if req_env_fp != active.env_fp {
                    let _ = stream.write_all(&[STATUS_FALLBACK]);
                    return false;
                }
                let max_fs = (max_fs_val != u64::MAX).then_some(max_fs_val);
                if eval_direct_plan_in_daemon(
                    canon_root,
                    active,
                    sub_str,
                    op,
                    max_fs,
                    &plan,
                    suf_slice,
                    resp_buf,
                ) {
                    let _ = stream.write_all(resp_buf);
                    false
                } else {
                    let _ = stream.write_all(&[STATUS_FALLBACK]);
                    active.invalidated
                }
            }
            _ => {
                let _ = stream.write_all(&[STATUS_FALLBACK]);
                false
            }
        }
    }

    #[cold]
    #[inline(never)]
    pub(crate) fn run_watch_daemon_for_root(canon_root: &Path) {
        if canon_root == Path::new("--stop-all") {
            let cdir = cache_dir();
            if crate::telemetry::is_trusted_owner_dir(&cdir) {
                stop_all_watchers_in_dir(&cdir);
            }
            return;
        }
        unsafe {
            let _ = libc::setsid();
            libc::signal(libc::SIGPIPE, libc::SIG_IGN);
            #[cfg(target_env = "gnu")]
            {
                const M_ARENA_MAX: libc::c_int = -8;
                libc::mallopt(M_ARENA_MAX, 2);
            }
        }
        let cdir = cache_dir();
        if ensure_private_cache_dir(&cdir).is_err() {
            return;
        }
        let Ok(Some(wlock_file)) = zidx_vfs::acquire_or_adopt_flock(&watch_lock_path(canon_root), false) else {
            return;
        };
        let Some(first_active) = build_active_watch(canon_root) else { return };
        let mut active_slot = Some(first_active);
        #[cfg(target_env = "gnu")]
        unsafe {
            libc::malloc_trim(0);
        }

        let sock_path = cdir.join(watch_sock_name(canon_root));
        let tmp_name = format!("{}.wsock.t{}", hash_root(canon_root), std::process::id());
        let tmp_sock = cdir.join(&tmp_name);
        let _ = fs::remove_file(&tmp_sock);
        let prev_umask = unsafe { libc::umask(0o177) };
        let bind_res = bind_sock_in_dir(&cdir, &tmp_name);
        unsafe { libc::umask(prev_umask); }
        let Some(listener) = bind_res else {
            let _ = fs::remove_file(&tmp_sock);
            return;
        };
        let _ = fs::set_permissions(&tmp_sock, fs::Permissions::from_mode(0o600));
        let _ = listener.set_nonblocking(true);
        if fs::rename(&tmp_sock, &sock_path).is_err() {
            let _ = fs::remove_file(&tmp_sock);
            return;
        }

        let (idx_path, idle_dur) = (index_file_path(canon_root), idle_timeout());
        let mut deadline = Instant::now() + idle_dur;
        let mut req_buf = Vec::with_capacity(512);
        let mut resp_buf = Vec::with_capacity(512);
        let mut coalesce_until: Option<Instant> = None;
        let mut needs_trim = false;

        loop {
            let now = Instant::now();
            if now >= deadline {
                break;
            }
            let Some(active_ref) = active_slot.as_ref().filter(|a| !a.invalidated) else {
                break;
            };
            let rem_ms = deadline.saturating_duration_since(now).as_millis();
            let coalescing = coalesce_until.is_some_and(|t| now < t);
            let poll_inotify = !coalescing;
            let timeout_ms = if let Some(ct) = coalesce_until.filter(|&t| now < t) {
                ct.saturating_duration_since(now).as_millis().min(rem_ms).max(1)
            } else if needs_trim {
                rem_ms.min(60_000)
            } else {
                rem_ms.min(libc::c_int::MAX as u128)
            } as libc::c_int;
            let mut pfds = [
                libc::pollfd { fd: listener.as_raw_fd(), events: libc::POLLIN, revents: 0 },
                libc::pollfd { fd: active_ref.inotify_fd.as_raw_fd(), events: libc::POLLIN, revents: 0 },
            ];
            let nfds: libc::nfds_t = if poll_inotify { 2 } else { 1 };
            let prc = unsafe { libc::poll(pfds.as_mut_ptr(), nfds, timeout_ms) };
            if prc < 0 {
                if std::io::Error::last_os_error().raw_os_error() == Some(libc::EINTR) {
                    continue;
                }
                break;
            }
            if prc == 0 {
                if coalescing {
                    coalesce_until = None;
                    if !refresh_or_reload_active(canon_root, &idx_path, &mut active_slot, None, true) {
                        break;
                    }
                    continue;
                }
                if needs_trim {
                    let mut trimmed = false;
                    if req_buf.capacity() > 65_536 {
                        req_buf = Vec::with_capacity(512);
                        trimmed = true;
                    }
                    if resp_buf.capacity() > 65_536 {
                        resp_buf = Vec::with_capacity(512);
                        trimmed = true;
                    }
                    if let Some(active) = active_slot.as_mut()
                        && active.eval_scratch.trim_if_over(65_536)
                    {
                        trimmed = true;
                    }
                    if trimmed {
                        #[cfg(target_env = "gnu")]
                        unsafe {
                            libc::malloc_trim(0);
                        }
                    }
                    needs_trim = false;
                }
                continue;
            }
            if poll_inotify && (pfds[1].revents & libc::POLLIN) != 0 {
                if !refresh_or_reload_active(canon_root, &idx_path, &mut active_slot, None, true) {
                    break;
                }
                // Coalesce bursty IN_MODIFY storms for 80 ms without delaying incoming queries.
                coalesce_until = Some(Instant::now() + Duration::from_millis(80));
            }
            if (pfds[0].revents & libc::POLLIN) != 0 {
                let mut stop = false;
                if let Some(active) = active_slot.as_ref() {
                    zidx_vfs::record_index_use(&active.idx.idx_file);
                }
                while let Ok((mut stream, _)) = listener.accept() {
                    if handle_client_conn(
                        canon_root,
                        &idx_path,
                        &mut active_slot,
                        &mut stream,
                        &mut req_buf,
                        &mut resp_buf,
                        &mut deadline,
                        idle_dur,
                    ) {
                        stop = true;
                        break;
                    }
                }
                if stop {
                    break;
                }
                needs_trim = true;
            }
        }
        let _ = fs::remove_file(&sock_path);
        drop(wlock_file);
    }

    #[inline]
    fn for_each_set_bit_in_range(
        bits: &[u64],
        start: usize,
        end: usize,
        mut f: impl FnMut(usize) -> bool,
    ) -> bool {
        if start >= end {
            return true;
        }
        let (w_start, w_end) = (start >> 6, (end - 1) >> 6);
        for wi in w_start..=w_end {
            let mut w = bits.get(wi).copied().unwrap_or(0);
            if wi == w_start {
                w &= !0u64 << (start & 63);
            }
            if wi == w_end {
                let rem = end & 63;
                if rem != 0 {
                    w &= (1u64 << rem) - 1;
                }
            }
            while w != 0 {
                let bit = w.trailing_zeros() as usize;
                if !f((wi << 6) + bit) {
                    return false;
                }
                w &= w - 1;
            }
        }
        true
    }

    #[inline]
    fn append_scoped_rel(resp: &mut Vec<u8>, d_rel: &str, name: &str, sub_opt: Option<&str>) -> Option<bool> {
        let Some(prefix) = super::super::rel_within_sub(d_rel, sub_opt) else {
            return Some(false);
        };
        let total_len = if prefix.is_empty() { name.len() } else { prefix.len() + 1 + name.len() };
        let rlen = u16::try_from(total_len).ok()?;
        resp.extend_from_slice(&rlen.to_le_bytes());
        if !prefix.is_empty() {
            resp.extend_from_slice(prefix.as_bytes());
            resp.push(b'/');
        }
        resp.extend_from_slice(name.as_bytes());
        Some(true)
    }

    #[inline]
    fn push_daemon_file_line(
        resp: &mut Vec<u8>,
        disp_bytes: &[u8],
        dir_bytes: &[u8],
        nb: &[u8],
        term: u8,
    ) -> bool {
        let add_len = disp_bytes.len() + dir_bytes.len() + usize::from(!dir_bytes.is_empty()) + nb.len() + 1;
        if resp.len() + add_len > MAX_DIRECT_FILES_BYTES {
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

    #[allow(clippy::too_many_arguments)]
    fn emit_sorted_daemon_subtree<'a>(
        idx: &'a LoadedIndex,
        files: &[super::super::DiskFileRec],
        flat: &[(&'a str, &'a str, u32)],
        excl_flags: u32,
        allow_hid_in_pref: bool,
        type_dotfiles: bool,
        flt: &DaemonFilter<'_>,
        disp_bytes: &[u8],
        term: u8,
        sort_rev: bool,
        prefix: &'a str,
        mut cursor: usize,
        end: usize,
        depth: usize,
        depth_bufs: &mut Vec<Vec<&'a str>>,
        resp: &mut Vec<u8>,
    ) -> bool {
        if depth > 128 {
            return false;
        }
        while depth_bufs.len() <= depth {
            depth_bufs.push(Vec::new());
        }
        let mut local_names = std::mem::take(&mut depth_bufs[depth]);
        local_names.clear();

        if cursor < end && flat[cursor].0 == prefix {
            let (d_rel, _, di) = flat[cursor];
            cursor += 1;
            let drec = &idx.dirs()[di as usize];
            if drec.num_files > 0 {
                let d_has_dot = !allow_hid_in_pref && type_dotfiles && super::super::rel_has_dot_component(d_rel);
                let f_start = drec.first_file as usize;
                local_names.reserve(drec.num_files as usize);
                for frec in &files[f_start..f_start + (drec.num_files as usize)] {
                    if (frec.flags & excl_flags) != 0 {
                        continue;
                    }
                    if d_has_dot && (frec.flags & FILE_FLAG_HIDDEN_DEFAULT) != 0 {
                        depth_bufs[depth] = local_names;
                        return false;
                    }
                    let Some(name) = idx.str_at(frec.name_off, frec.name_len) else {
                        depth_bufs[depth] = local_names;
                        return false;
                    };
                    if !zidx_vfs::is_valid_basename(name) {
                        depth_bufs[depth] = local_names;
                        return false;
                    }
                    if daemon_file_passes_filter(name.as_bytes(), flt) {
                        local_names.push(name);
                    }
                }
            }
        }

        if local_names.len() > 1 {
            let asc = local_names.windows(2).all(|w| w[0].as_bytes() <= w[1].as_bytes());
            if sort_rev && asc {
                local_names.reverse();
            } else if sort_rev || !asc {
                local_names.sort_unstable_by(|a, b| {
                    if sort_rev { b.as_bytes().cmp(a.as_bytes()) } else { a.as_bytes().cmp(b.as_bytes()) }
                });
            }
        }

        let dir_bytes = prefix.as_bytes();
        let mut fi = 0usize;
        let base_off = if prefix.is_empty() { 0 } else { prefix.len() + 1 };
        while cursor < end {
            let first_rel = flat[cursor].0;
            let rem = &first_rel[base_off..];
            let seg_len = rem.find('/').unwrap_or(rem.len());
            let cname = &rem[..seg_len];
            let child_prefix = &first_rel[..base_off + seg_len];
            let sub_end = cursor
                + 1
                + flat[cursor + 1..end]
                    .partition_point(|&(r, _, _)| super::super::zidx_scope::is_rel_or_descendant(r, child_prefix));

            while fi < local_names.len() {
                let fname = local_names[fi];
                let file_first = if sort_rev {
                    fname.as_bytes() > cname.as_bytes()
                } else {
                    fname.as_bytes() <= cname.as_bytes()
                };
                if !file_first {
                    break;
                }
                if !push_daemon_file_line(resp, disp_bytes, dir_bytes, fname.as_bytes(), term) {
                    depth_bufs[depth] = local_names;
                    return false;
                }
                fi += 1;
            }
            if !emit_sorted_daemon_subtree(
                idx,
                files,
                flat,
                excl_flags,
                allow_hid_in_pref,
                type_dotfiles,
                flt,
                disp_bytes,
                term,
                sort_rev,
                child_prefix,
                cursor,
                sub_end,
                depth + 1,
                depth_bufs,
                resp,
            ) {
                depth_bufs[depth] = local_names;
                return false;
            }
            cursor = sub_end;
        }
        while fi < local_names.len() {
            if !push_daemon_file_line(resp, disp_bytes, dir_bytes, local_names[fi].as_bytes(), term) {
                depth_bufs[depth] = local_names;
                return false;
            }
            fi += 1;
        }
        depth_bufs[depth] = local_names;
        true
    }

    #[derive(Clone, Copy)]
    enum DaemonFilesSort {
        Path(bool),
        Modified(bool),
    }

    #[allow(clippy::too_many_arguments)]
    fn stream_files_in_daemon(
        canon_root: &Path,
        active: &mut ActiveRepoWatch,
        sub_op: u8,
        sort_mode: Option<DaemonFilesSort>,
        term: u8,
        disp_pref: &str,
        sub_str: &str,
        suf_slice: &[u8],
        resp: &mut Vec<u8>,
    ) -> bool {
        let (type_dotfiles, is_glob_wl) = (matches!(sub_op, b'T' | b'G'), sub_op == b'G');
        let Some(flt) = decode_daemon_filter(suf_slice) else { return false };
        let exact_scope = (!type_dotfiles && !is_glob_wl && flt.is_none()) || (!flt.is_none() && flt.is_exact());
        if !exact_scope
            || active.invalidated
            || !active.dirty_dirs.is_empty()
            || (flt.pos_names_caseless && !active.ascii_casefold_safe)
        {
            return false;
        }
        let hflags = active.idx.hdr.flags;
        if (hflags & (HDR_FLAG_HAD_WALK_ERRORS | HDR_FLAG_HAS_NON_UTF8)) != 0
            || (hflags & HDR_FLAG_NO_MULTI_HARDLINK) == 0
            || (type_dotfiles
                && ((hflags & HDR_FLAG_INCLUDES_HIDDEN_FILES) == 0
                    || ((hflags & HDR_FLAG_HAS_NESTED_GIT) != 0
                        && !flt.excludes_dot_git()
                        && !(is_glob_wl && active.nested_git_accounted))))
        {
            return false;
        }
        if !active.idx.matches_live_external_ignores(canon_root) {
            active.invalidated = true;
            return false;
        }
        let sub_opt = (!sub_str.is_empty()).then_some(sub_str);
        if is_glob_wl && daemon_glob_touches_skipped_or_hidden_dir(active, sub_opt, &flt, true) {
            return false;
        }
        if let Some(sp) = sub_opt {
            if sp == ".git" || sp.starts_with(".git/") || sp.split('/').any(|seg| seg.starts_with('.')) {
                return false;
            }
            let dirs = active.idx.dirs();
            let Ok(di) = dirs.binary_search_by(|d| active.idx.str_at(d.rel_off, d.rel_len()).unwrap_or("").cmp(sp)) else {
                return false;
            };
            if dirs[di].is_hidden_default() || dirs[di].is_follow_only() {
                return false;
            }
        }
        let idx = &active.idx;
        let Some(files) = idx.try_files().filter(|f| f.len() >= idx.hdr.num_files as usize) else {
            return false;
        };
        let extra_rels = if is_glob_wl {
            let Some((v, _)) =
                collect_whitelisted_skipped_extras(canon_root, idx, false, sub_opt, None, &flt)
            else {
                return false;
            };
            v
        } else {
            Vec::new()
        };
        let allow_hid_in_pref = flt.allow_hid_in_pref();
        let excl_flags = if allow_hid_in_pref {
            FILE_FLAG_SYMLINK
        } else if type_dotfiles {
            FILE_FLAG_SYMLINK | FILE_FLAG_IN_HIDDEN_DIR
        } else {
            FILE_FLAG_SYMLINK | FILE_FLAG_HIDDEN_DEFAULT | FILE_FLAG_IN_HIDDEN_DIR
        };
        let disp_bytes = disp_pref.as_bytes();
        resp.clear();
        resp.reserve((files.len().min(32_768)) * 32 + 24);
        resp.push(STATUS_FILES_STREAM);
        resp.extend_from_slice(&0u64.to_le_bytes());
        if let Some(DaemonFilesSort::Modified(sort_rev)) = sort_mode {
            return extra_rels.is_empty()
                && super::super::files_index::stream_compact_modified_filtered(
                    canon_root, idx, files, excl_flags, allow_hid_in_pref, type_dotfiles, sub_opt,
                    flt.max_depth, flt.is_none(), |d| daemon_dir_passes_filter(d, &flt),
                    |n| daemon_file_passes_filter(n, &flt), sort_rev, disp_bytes, term,
                    MAX_DIRECT_FILES_BYTES, resp,
                );
        }
        if let Some(DaemonFilesSort::Path(sort_rev)) = sort_mode {
            let dirs = idx.dirs();
            let mut flat: Vec<(&str, &str, u32)> = Vec::with_capacity(dirs.len());
            for (di, drec) in dirs.iter().enumerate() {
                if drec.num_files == 0 {
                    continue;
                }
                let (d_rel, local_dir_rel) = match super::super::indexed_dir_in_scope(
                    idx,
                    drec,
                    !allow_hid_in_pref,
                    false,
                    sub_opt,
                    flt.max_depth,
                ) {
                    Ok(Some(v)) => v,
                    Ok(None) => continue,
                    Err(()) => return false,
                };
                if daemon_dir_passes_filter(local_dir_rel, &flt) {
                    flat.push((local_dir_rel, d_rel, di as u32));
                }
            }
            if flat.len() > 1 {
                let already = !sort_rev
                    && flat.windows(2).all(|w| {
                        super::super::files_index::cmp_dir_preorder(w[0].0, w[1].0, false)
                            != std::cmp::Ordering::Greater
                    });
                if !already {
                    flat.sort_unstable_by(|a, b| {
                        super::super::files_index::cmp_dir_preorder(a.0, b.0, sort_rev)
                    });
                }
            }
            let mut depth_bufs = Vec::with_capacity(16);
            if extra_rels.is_empty() {
                return emit_sorted_daemon_subtree(
                    idx, files, &flat, excl_flags, allow_hid_in_pref, type_dotfiles, &flt,
                    disp_bytes, term, sort_rev, "", 0, flat.len(), 0, &mut depth_bufs, resp,
                );
            }
            let mut raw_idx = Vec::with_capacity(4096);
            return emit_sorted_daemon_subtree(
                idx, files, &flat, excl_flags, allow_hid_in_pref, type_dotfiles, &flt,
                b"", 0, sort_rev, "", 0, flat.len(), 0, &mut depth_bufs, &mut raw_idx,
            ) && super::super::files_index::merge_sorted_rel_streams(
                &raw_idx, extra_rels, sort_rev, disp_bytes, term, MAX_DIRECT_FILES_BYTES, resp,
            );
        }
        for drec in idx.dirs() {
            if drec.num_files == 0 {
                continue;
            }
            let (d_rel, local_dir_rel) = match super::super::indexed_dir_in_scope(
                idx,
                drec,
                !allow_hid_in_pref,
                false,
                sub_opt,
                flt.max_depth,
            ) {
                Ok(Some(v)) => v,
                Ok(None) => continue,
                Err(()) => return false,
            };
            if !daemon_dir_passes_filter(local_dir_rel, &flt) {
                continue;
            }
            let d_has_dot = !allow_hid_in_pref && type_dotfiles && super::super::rel_has_dot_component(d_rel);
            let dir_bytes = local_dir_rel.as_bytes();
            let f_start = drec.first_file as usize;
            for frec in &files[f_start..f_start + (drec.num_files as usize)] {
                if (frec.flags & excl_flags) != 0 {
                    continue;
                }
                if d_has_dot && (frec.flags & FILE_FLAG_HIDDEN_DEFAULT) != 0 {
                    return false;
                }
                let Some(name) = idx.str_at(frec.name_off, frec.name_len) else { return false };
                if !zidx_vfs::is_valid_basename(name) {
                    return false;
                }
                let nb = name.as_bytes();
                if !daemon_file_passes_filter(nb, &flt) {
                    continue;
                }
                if !push_daemon_file_line(resp, disp_bytes, dir_bytes, nb, term) {
                    return false;
                }
            }
        }
        for sf_local in &extra_rels {
            if !push_daemon_file_line(resp, disp_bytes, b"", sf_local.as_bytes(), term) {
                return false;
            }
        }
        true
    }

    #[allow(clippy::too_many_arguments)]
    fn eval_direct_plan_in_daemon(
        canon_root: &Path,
        active: &mut ActiveRepoWatch,
        sub_str: &str,
        op: u8,
        max_fs: Option<u64>,
        plan: &TrigramPlan,
        suf_slice: &[u8],
        resp: &mut Vec<u8>,
    ) -> bool {
        let want_json = (op & 0x80) != 0;
        let base_op = op & 0x7f;
        let (include_hidden, type_dotfiles, is_glob_wl) =
            (base_op == b'H', matches!(base_op, b'T' | b'G'), base_op == b'G');
        let Some(flt) = decode_daemon_filter(suf_slice) else { return false };
        let exact_scope = (!type_dotfiles && !is_glob_wl && flt.is_none()) || (!flt.is_none() && flt.is_exact());
        if want_json && (include_hidden || !exact_scope) {
            return false;
        }
        if active.invalidated
            || !active.dirty_dirs.is_empty()
            || active.always_scan_fids.is_none()
            || (flt.pos_names_caseless && !active.ascii_casefold_safe)
        {
            return false;
        }
        let hflags = active.idx.hdr.flags;
        if (hflags & (HDR_FLAG_HAD_WALK_ERRORS | HDR_FLAG_HAS_NON_UTF8)) != 0
            || (hflags & HDR_FLAG_NO_MULTI_HARDLINK) == 0
            || ((include_hidden || type_dotfiles)
                && ((hflags & HDR_FLAG_INCLUDES_HIDDEN_FILES) == 0
                    || ((hflags & HDR_FLAG_HAS_NESTED_GIT) != 0
                        && (include_hidden
                            || (!flt.excludes_dot_git()
                                && !(is_glob_wl && active.nested_git_accounted))))))
        {
            return false;
        }
        let identity_chunks =
            active.idx.hdr.num_chunks == active.idx.hdr.num_files && (hflags & HDR_FLAG_IDENTITY_CHUNKS) != 0;
        if !active.idx.matches_live_external_ignores(canon_root) {
            active.invalidated = true;
            return false;
        }

        let sub_opt = (!sub_str.is_empty()).then_some(sub_str);
        if is_glob_wl
            && daemon_glob_touches_skipped_or_hidden_dir(active, sub_opt, &flt, !want_json)
        {
            return false;
        }
        if want_json && is_glob_wl && daemon_any_skipped_file_matches(&active.idx, sub_opt, &flt) {
            return false;
        }
        if let Some(sp) = sub_opt {
            if sp == ".git" || sp.starts_with(".git/") {
                return false;
            }
            let dirs = active.idx.dirs();
            let Ok(di) = dirs.binary_search_by(|d| active.idx.str_at(d.rel_off, d.rel_len()).unwrap_or("").cmp(sp)) else {
                return false;
            };
            let drec = &dirs[di];
            if (!include_hidden && drec.is_hidden_default())
                || drec.is_follow_only()
                || (!include_hidden && sp.split('/').any(|seg| seg.starts_with('.')))
            {
                return false;
            }
        }

        let json_totals: Option<(u64, u64, std::borrow::Cow<'_, [u32]>)> = if !want_json {
            None
        } else if !include_hidden
            && !type_dotfiles
            && sub_opt.is_none()
            && flt.max_depth.is_none()
            && max_fs.is_none()
            && flt.is_none()
        {
            let Some(&(nf, nb, ref bf)) = active.default_json_stats.as_ref() else {
                return false;
            };
            Some((nf, nb, std::borrow::Cow::Borrowed(&bf[..])))
        } else {
            let Some((nf, nb, bf)) = compute_daemon_json_totals(
                &active.idx,
                include_hidden,
                type_dotfiles,
                sub_opt,
                max_fs,
                &flt,
            ) else {
                return false;
            };
            Some((nf, nb, std::borrow::Cow::Owned(bf)))
        };

        let Some(files) = active.idx.try_files().filter(|f| f.len() >= active.idx.hdr.num_files as usize) else {
            return false;
        };
        let has_scope_narrow =
            sub_opt.is_some() || flt.max_depth.is_some() || !flt.is_none() || max_fs.is_some();
        let (num_files, num_words) = (files.len(), files.len().div_ceil(64));
        active.eval_scratch.trim_if_over(131_072);
        let Some(eval_res) = active.idx.eval_plan_files_in(
            plan,
            num_files,
            num_words,
            identity_chunks,
            &mut active.eval_scratch,
        ) else {
            return false;
        };
        let is_all_plan = matches!(eval_res, EvalSet::All);
        if is_all_plan && !has_scope_narrow {
            return false;
        }
        let emit_cap = if is_all_plan {
            (num_files / 4).clamp(DIRECT_ALL_CANDIDATE_CAP, DIRECT_EMIT_CANDIDATE_CAP)
        } else {
            DIRECT_EMIT_CANDIDATE_CAP
        };
        let extra_always = active.always_scan_fids.as_deref().unwrap_or(&[]);
        let extra_bins = json_totals.as_ref().map_or(&[][..], |(_, _, b)| &b[..]);

        let idx = &active.idx;
        let (dirs, Some(files)) = (idx.dirs(), idx.try_files()) else { return false };
        let allow_hid_in_pref = include_hidden || flt.allow_hid_in_pref();
        let bin_mask = if want_json { 0 } else { FILE_FLAG_BINARY_NUL };
        let excl_cand_flags = bin_mask
            | if allow_hid_in_pref {
                FILE_FLAG_SYMLINK
            } else if type_dotfiles {
                FILE_FLAG_SYMLINK | FILE_FLAG_IN_HIDDEN_DIR
            } else {
                FILE_FLAG_SYMLINK | FILE_FLAG_HIDDEN_DEFAULT | FILE_FLAG_IN_HIDDEN_DIR
            };
        let hdr_len = if want_json { 20usize } else { 4usize };
        if resp.capacity() > 256 * 1024 {
            *resp = Vec::with_capacity(512);
        }
        resp.clear();
        resp.reserve(hdr_len + 256);
        resp.resize(hdr_len, 0);
        resp[0] = if want_json { STATUS_SPARSE_JSON } else { STATUS_SPARSE_CANDIDATES };
        let mut matched_count = 0u16;
        let (mut emitted_nonbin_files, mut emitted_nonbin_bytes, mut total_cand_bytes) = (0u64, 0u64, 0u64);

        let mut emit_fid_in_dir = |fid: usize, d_rel: &str| -> bool {
            let frec = &files[fid];
            if (frec.flags & excl_cand_flags) != 0 || max_fs.is_some_and(|lim| frec.size > lim) {
                return true;
            }
            if !allow_hid_in_pref
                && type_dotfiles
                && (frec.flags & FILE_FLAG_HIDDEN_DEFAULT) != 0
                && super::super::rel_has_dot_component(d_rel)
            {
                return false;
            }
            let Some(name) = idx.str_at(frec.name_off, frec.name_len) else { return false };
            if !zidx_vfs::is_valid_basename(name) {
                return false;
            }
            if !daemon_file_passes_filter(name.as_bytes(), &flt) {
                return true;
            }
            if (matched_count as usize) >= emit_cap {
                return false;
            }
            total_cand_bytes = total_cand_bytes.saturating_add(frec.size);
            if is_all_plan && total_cand_bytes > MAX_DIRECT_CANDIDATE_BYTES {
                return false;
            }
            let Some(wrote) = append_scoped_rel(resp, d_rel, name, sub_opt) else { return false };
            if wrote {
                matched_count += 1;
                if want_json && (frec.flags & FILE_FLAG_BINARY_NUL) == 0 {
                    emitted_nonbin_files += 1;
                    emitted_nonbin_bytes += frec.size;
                }
            }
            true
        };

        match eval_res {
            EvalSet::All => {
                for drec in dirs {
                    if drec.num_files == 0 {
                        continue;
                    }
                    let (f0, f1) = (drec.first_file as usize, (drec.first_file + drec.num_files) as usize);
                    if f1 > num_files {
                        return false;
                    }
                    let Ok(scope_res) = super::super::indexed_dir_in_scope(
                        idx,
                        drec,
                        !allow_hid_in_pref,
                        false,
                        sub_opt,
                        flt.max_depth,
                    ) else {
                        return false;
                    };
                    let Some((d_rel, local_dir_rel)) = scope_res else { continue };
                    if !daemon_dir_passes_filter(local_dir_rel, &flt) {
                        continue;
                    }
                    for fid in f0..f1 {
                        if !emit_fid_in_dir(fid, d_rel) {
                            return false;
                        }
                    }
                }
            }
            EvalSet::Bits(mut bits) => {
                for &fid in extra_always.iter().chain(extra_bins.iter()) {
                    let f = fid as usize;
                    if f < num_files && let Some(w) = bits.get_mut(f >> 6) {
                        *w |= 1u64 << (f & 63);
                    }
                }
                for drec in dirs {
                    if drec.num_files == 0 {
                        continue;
                    }
                    let (f0, f1) = (drec.first_file as usize, (drec.first_file + drec.num_files) as usize);
                    if f1 > num_files {
                        return false;
                    }
                    if for_each_set_bit_in_range(&bits, f0, f1, |_| false) {
                        continue;
                    }
                    let Ok(scope_res) = super::super::indexed_dir_in_scope(
                        idx,
                        drec,
                        !allow_hid_in_pref,
                        false,
                        sub_opt,
                        flt.max_depth,
                    ) else {
                        return false;
                    };
                    let Some((d_rel, local_dir_rel)) = scope_res else { continue };
                    if !daemon_dir_passes_filter(local_dir_rel, &flt) {
                        continue;
                    }
                    if !for_each_set_bit_in_range(&bits, f0, f1, |fid| emit_fid_in_dir(fid, d_rel)) {
                        return false;
                    }
                }
            }
            EvalSet::Sparse(mut fids) => {
                fids.retain(|&f| (f as usize) < num_files);
                if !extra_always.is_empty() || !extra_bins.is_empty() {
                    fids.extend_from_slice(extra_always);
                    fids.extend_from_slice(extra_bins);
                    fids.sort_unstable();
                    fids.dedup();
                }
                let mut cached_dir: Option<(u32, Option<&str>)> = None;
                for fid_u32 in fids {
                    let fid = fid_u32 as usize;
                    let dir_idx = files[fid].dir_idx;
                    let d_rel_opt = match cached_dir {
                        Some((prev_di, prev_rel)) if prev_di == dir_idx => prev_rel,
                        _ => {
                            let Some(drec) = dirs.get(dir_idx as usize) else { return false };
                            let Ok(scope_res) = super::super::indexed_dir_in_scope(
                                idx,
                                drec,
                                !allow_hid_in_pref,
                                false,
                                sub_opt,
                                flt.max_depth,
                            ) else {
                                return false;
                            };
                            let rel = scope_res
                                .filter(|&(_, local_dir_rel)| daemon_dir_passes_filter(local_dir_rel, &flt))
                                .map(|(d_rel, _)| d_rel);
                            cached_dir = Some((dir_idx, rel));
                            rel
                        }
                    };
                    if let Some(d_rel) = d_rel_opt && !emit_fid_in_dir(fid, d_rel) {
                        return false;
                    }
                }
            }
        }
        if is_glob_wl {
            let Some((extras, extra_bytes)) = collect_whitelisted_skipped_extras(
                canon_root, idx, include_hidden, sub_opt, max_fs, &flt,
            ) else {
                return false;
            };
            if is_all_plan
                && total_cand_bytes.saturating_add(extra_bytes) > MAX_DIRECT_CANDIDATE_BYTES
            {
                return false;
            }
            for sf_local in extras {
                if (matched_count as usize) >= emit_cap {
                    return false;
                }
                let Ok(rlen) = u16::try_from(sf_local.len()) else { return false };
                resp.extend_from_slice(&rlen.to_le_bytes());
                resp.extend_from_slice(sf_local.as_bytes());
                matched_count += 1;
            }
        }

        let any_eligible: u8 = if let Some((tot_nf, tot_nb, _)) = json_totals {
            let pruned_s = tot_nf.saturating_sub(emitted_nonbin_files);
            let pruned_b = tot_nb.saturating_sub(emitted_nonbin_bytes);
            resp[4..12].copy_from_slice(&pruned_s.to_le_bytes());
            resp[12..20].copy_from_slice(&pruned_b.to_le_bytes());
            u8::from(tot_nf > 0 || matched_count > 0)
        } else if matched_count > 0 {
            1
        } else if !include_hidden
            && !type_dotfiles
            && sub_opt.is_none()
            && flt.max_depth.is_none()
            && max_fs.is_none()
            && flt.is_none()
        {
            active.has_any_default_eligible
        } else if exact_scope {
            daemon_has_any_eligible_file(
                idx,
                include_hidden,
                type_dotfiles,
                sub_opt,
                max_fs,
                &flt,
            )
        } else {
            1
        };
        resp[1] = any_eligible;
        resp[2..4].copy_from_slice(&matched_count.to_le_bytes());
        true
    }

    pub(in crate::trigram_index) fn try_direct_watcher_eval(
        args: &HiArgs,
        _mode: SearchMode,
        plan: &TrigramPlan,
        has_narrowing_scope: bool,
        user_root: &Path,
        canon_root: &Path,
    ) -> Option<super::super::RootSearchPrep> {
        let has_wl = !args.globs().is_empty() && args.globs().num_whitelists() > 0;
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

        let cdir = cache_dir();
        if let Some(mut st) = connect_sock_in_dir(&cdir, &watch_sock_name(canon_root)) {
            return run_direct_eval_stream(&mut st, args, &spec, want_stats, plan, has_narrowing_scope, user_root, canon_root, "");
        }
        let promoted = super::super::promote_to_enclosing_git_root(canon_root);
        if promoted != canon_root && !index_file_path(canon_root).exists() {
            let sub_s = canon_root.strip_prefix(&promoted).ok()?.to_str()?;
            let mut st = connect_sock_in_dir(&cdir, &watch_sock_name(&promoted))?;
            return run_direct_eval_stream(&mut st, args, &spec, want_stats, plan, has_narrowing_scope, user_root, &promoted, sub_s);
        }
        None
    }

    pub(in crate::trigram_index) fn try_direct_watcher_files(
        args: &HiArgs,
        user_root: &Path,
        canon_root: &Path,
        term: u8,
    ) -> Option<Vec<u8>> {
        if !args.watch_enabled()
            || args.follow()
            || args.hidden()
            || args.max_filesize().is_some()
            || args.quit_after_match()
        {
            return None;
        }
        let sort_mode = match args.sort_mode() {
            None => None,
            Some((crate::flags::SortModeKind::Path, reverse)) => {
                Some(DaemonFilesSort::Path(reverse))
            }
            Some((crate::flags::SortModeKind::LastModified, reverse)) => {
                Some(DaemonFilesSort::Modified(reverse))
            }
            Some(_) => return None,
        };
        let spec = args.watcher_filter_spec();
        if !spec.is_exact {
            return None;
        }
        let disp_pref: std::borrow::Cow<'_, str> =
            if args.has_implicit_path() || user_root.as_os_str().is_empty() {
                std::borrow::Cow::Borrowed("")
            } else {
                let s = user_root.to_str()?;
                if s.ends_with('/') {
                    std::borrow::Cow::Borrowed(s)
                } else {
                    std::borrow::Cow::Owned(format!("{s}/"))
                }
            };
        let cdir = cache_dir();
        if let Some(mut st) = connect_sock_in_dir(&cdir, &watch_sock_name(canon_root)) {
            return run_direct_files_stream(&mut st, args, &spec, sort_mode, term, &disp_pref, "");
        }
        let promoted = super::super::promote_to_enclosing_git_root(canon_root);
        if promoted != canon_root && !index_file_path(canon_root).exists() {
            let sub_s = canon_root.strip_prefix(&promoted).ok()?.to_str()?;
            let mut st = connect_sock_in_dir(&cdir, &watch_sock_name(&promoted))?;
            return run_direct_files_stream(&mut st, args, &spec, sort_mode, term, &disp_pref, sub_s);
        }
        None
    }

    #[allow(clippy::too_many_arguments)]
    fn run_direct_files_stream(
        stream: &mut UnixStream,
        args: &HiArgs,
        spec: &crate::flags::WatcherFilterSpec<'_>,
        sort_mode: Option<DaemonFilesSort>,
        term: u8,
        disp_pref: &str,
        sub_str: &str,
    ) -> Option<Vec<u8>> {
        if !prepare_authenticated_stream(stream, 200)
            || disp_pref.len() > 4096
            || sub_str.len() > 4096
        {
            return None;
        }
        let has_wl = !args.globs().is_empty() && args.globs().num_whitelists() > 0;
        let mut sub_op = if has_wl {
            b'G'
        } else if args.types().has_selected() {
            b'T'
        } else {
            b'E'
        };
        match sort_mode {
            Some(DaemonFilesSort::Path(rev)) => sub_op |= 0x80 | if rev { 0x20 } else { 0 },
            Some(DaemonFilesSort::Modified(rev)) => sub_op |= 0x08 | if rev { 0x20 } else { 0 },
            None => {}
        }
        let (disp_b, sub_b) = (disp_pref.as_bytes(), sub_str.as_bytes());
        let mut req = Vec::with_capacity(17 + disp_b.len() + sub_b.len() + 32);
        req.push(b'F');
        req.push(sub_op);
        req.push(term);
        req.extend_from_slice(&current_ignore_env_fp().to_le_bytes());
        req.extend_from_slice(&(disp_b.len() as u16).to_le_bytes());
        req.extend_from_slice(&(sub_b.len() as u16).to_le_bytes());
        req.extend_from_slice(&0u16.to_le_bytes());
        req.extend_from_slice(disp_b);
        req.extend_from_slice(sub_b);
        let suf_off = req.len();
        if !encode_watcher_filter(args.max_depth(), spec, &mut req) {
            return None;
        }
        let suf_len = req.len() - suf_off;
        req[15..17].copy_from_slice(&(suf_len as u16).to_le_bytes());
        stream.write_all(&req).ok()?;

        let mut reply = Vec::with_capacity(65_536);
        stream.read_to_end(&mut reply).ok()?;
        if reply.len() < 9 || reply[0] != STATUS_FILES_STREAM {
            return None;
        }
        let expected = u64::from_le_bytes(reply[1..9].try_into().ok()?) as usize;
        (reply.len() - 9 == expected).then_some(reply)
    }

    #[allow(clippy::too_many_arguments)]
    fn run_direct_eval_stream(
        stream: &mut UnixStream,
        args: &HiArgs,
        spec: &crate::flags::WatcherFilterSpec<'_>,
        want_stats: bool,
        plan: &TrigramPlan,
        has_narrowing_scope: bool,
        user_root: &Path,
        idx_root: &Path,
        sub_str: &str,
    ) -> Option<super::super::RootSearchPrep> {
        if !prepare_authenticated_stream(stream, 25) || sub_str.len() > 4096 {
            return None;
        }
        let has_wl = !args.globs().is_empty() && args.globs().num_whitelists() > 0;
        let base_op = if args.hidden() {
            b'H'
        } else if has_wl {
            b'G'
        } else if args.types().has_selected() {
            b'T'
        } else {
            b'E'
        };
        let op = if want_stats { base_op | 0x80 } else { base_op };
        let sub_bytes = sub_str.as_bytes();
        let mut req = Vec::with_capacity(23 + sub_bytes.len() + 64);
        req.push(op);
        req.extend_from_slice(&current_ignore_env_fp().to_le_bytes());
        req.extend_from_slice(&args.max_filesize().unwrap_or(u64::MAX).to_le_bytes());
        req.extend_from_slice(&(sub_bytes.len() as u16).to_le_bytes());
        req.extend_from_slice(&0u16.to_le_bytes());
        req.extend_from_slice(&0u16.to_le_bytes());
        req.extend_from_slice(sub_bytes);
        let plan_off = req.len();
        if !encode_trigram_plan_from(plan, &mut req, plan_off) {
            return None;
        }
        let plan_len = req.len() - plan_off;
        if plan_len == 0 || plan_len > 8192 {
            return None;
        }
        let suf_off = req.len();
        let has_exact_filter = encode_watcher_filter(args.max_depth(), spec, &mut req);
        let suf_len = req.len() - suf_off;
        req[19..21].copy_from_slice(&(plan_len as u16).to_le_bytes());
        req[21..23].copy_from_slice(&(suf_len as u16).to_le_bytes());
        stream.write_all(&req).ok()?;

        let mut reply = Vec::with_capacity(256);
        stream.read_to_end(&mut reply).ok()?;
        let (hdr_len, want_tag) = if want_stats {
            (20usize, STATUS_SPARSE_JSON)
        } else {
            (4usize, STATUS_SPARSE_CANDIDATES)
        };
        if reply.len() < hdr_len || reply[0] != want_tag {
            return None;
        }
        let (any_eligible, cnt) = (reply[1] != 0, u16::from_le_bytes([reply[2], reply[3]]) as usize);
        if cnt > DIRECT_EMIT_CANDIDATE_CAP {
            return None;
        }
        let (pruned_searches, pruned_bytes) = if want_stats {
            (
                u64::from_le_bytes(reply[4..12].try_into().unwrap()),
                u64::from_le_bytes(reply[12..20].try_into().unwrap()),
            )
        } else {
            (0, 0)
        };

        let has_implicit = args.has_implicit_path();
        let skip_client_filter = (args.effective_globs_empty() && args.types().is_empty()) || has_exact_filter;
        let mut filtered: Vec<&str> = Vec::with_capacity(cnt);
        let mut pos = hdr_len;
        for _ in 0..cnt {
            if pos + 2 > reply.len() {
                return None;
            }
            let rlen = u16::from_le_bytes([reply[pos], reply[pos + 1]]) as usize;
            pos += 2;
            if pos + rlen > reply.len() {
                return None;
            }
            let local_rel = std::str::from_utf8(&reply[pos..pos + rlen]).ok()?;
            pos += rlen;
            if skip_client_filter
                || super::super::passes_globs_and_types(args, user_root, has_implicit, local_rel)
            {
                filtered.push(local_rel);
            }
        }
        if pos != reply.len() {
            return None;
        }

        let root_arc = (!filtered.is_empty()).then(|| File::open(idx_root).ok().map(Arc::new)).flatten();
        if !filtered.is_empty() && root_arc.is_none() {
            return None;
        }
        let sub_opt = (!sub_str.is_empty()).then_some(sub_str);
        let mut paths = super::build_sparse_display_paths(filtered, user_root, has_implicit, sub_opt, root_arc.as_ref());
        if args.hidden() && sub_str.is_empty() {
            super::super::push_dot_git_supplement(&mut paths, args, idx_root, user_root, has_implicit);
        }
        if paths.is_empty() && has_implicit && has_narrowing_scope && !has_exact_filter {
            return None;
        }
        let eligible_files = if paths.is_empty() { u64::from(!has_implicit || any_eligible) } else { paths.len() as u64 };
        Some(super::super::RootSearchPrep::Candidates {
            paths,
            pruned_searches,
            pruned_bytes,
            eligible_files,
        })
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn watcher_backoff_and_scoped_wire_framing() {
            let cdir = std::env::current_exe().unwrap().with_file_name(format!("wfail-test-{}", std::process::id()));
            fs::create_dir_all(&cdir).unwrap();
            let root = Path::new("/nonexistent/zrg-wfail-root");
            let spawns =
                |csum| matches!(query_repo_status_in(&cdir, root, csum, None).0, WatchStatus::Fallback { should_spawn: true });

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
                ("crates/core", "search.rs", None, Some("crates/core/search.rs")),
                ("crates/core", "search.rs", Some("crates/core"), Some("search.rs")),
                ("crates/core/flags", "defs.rs", Some("crates"), Some("core/flags/defs.rs")),
                ("crates/core_extra", "x.rs", Some("crates/core"), None),
            ] {
                let mut buf = Vec::new();
                let wrote = append_scoped_rel(&mut buf, d_rel, name, sub_opt).unwrap();
                match expected {
                    Some(exp) => assert!(wrote && u16::from_le_bytes([buf[0], buf[1]]) as usize == exp.len() && &buf[2..] == exp.as_bytes()),
                    None => assert!(!wrote && buf.is_empty()),
                }
            }
        }
    }
}

#[cfg(not(target_os = "linux"))]
mod imp {
    use std::path::Path;
    use super::WatchStatus;

    pub(in crate::trigram_index) fn query_repo_status(_: &Path, _: &crate::trigram_index::LoadedIndex) -> WatchStatus {
        WatchStatus::Fallback { should_spawn: false }
    }
    pub(in crate::trigram_index) fn spawn_background_watcher(_: &Path) {}
    pub(in crate::trigram_index) fn count_active_watchers_in_dir(_: &Path) -> usize { 0 }
    pub(in crate::trigram_index) fn stop_all_watchers_in_dir(_: &Path) {}
    pub(in crate::trigram_index) fn try_direct_watcher_eval(
        _: &crate::flags::HiArgs,
        _: crate::flags::SearchMode,
        _: &grep::regex::TrigramPlan,
        _: bool,
        _: &Path,
        _: &Path,
    ) -> Option<super::super::RootSearchPrep> {
        None
    }
    pub(in crate::trigram_index) fn try_direct_watcher_files(
        _: &crate::flags::HiArgs,
        _: &Path,
        _: &Path,
        _: u8,
    ) -> Option<Vec<u8>> {
        None
    }
    pub(crate) fn run_watch_daemon_for_root(_: &Path) {}
}

pub(super) use self::imp::{
    count_active_watchers_in_dir, query_repo_status, spawn_background_watcher,
    stop_all_watchers_in_dir, try_direct_watcher_eval, try_direct_watcher_files,
};
pub(crate) use self::imp::run_watch_daemon_for_root;

/// Watcher-path dir gate: never descends follow-only dirs; skips hidden dirs unless `--hidden`
/// or a `-g` whitelist could re-include them.
#[inline]
fn watch_dir_in_scope<'a>(qsc: &QueryScope<'a>, drec: &super::DiskDirRec) -> Result<Option<&'a str>, ()> {
    let skip_hidden_dirs = !qsc.args.hidden() && !qsc.has_whitelist_globs();
    Ok(super::indexed_dir_in_scope(
        qsc.idx,
        drec,
        skip_hidden_dirs,
        false,
        qsc.sub_prefix,
        qsc.args.max_depth(),
    )?
    .map(|(full, _)| full))
}

enum SparseFileVis {
    Visible(String),
    FilteredOut,
    Corrupt,
}

fn file_passes_sparse_visibility(qsc: &QueryScope<'_>, fid: usize, frec: &super::DiskFileRec) -> SparseFileVis {
    if !qsc.args.hidden() && (frec.flags & super::FILE_FLAG_HIDDEN_DEFAULT) != 0 && !qsc.hidden_file_visible(fid) {
        return SparseFileVis::FilteredOut;
    }
    let Some(full_rel) = qsc.idx.reconstruct_file_rel(fid) else { return SparseFileVis::Corrupt };
    let Some(local_rel) = super::rel_within_sub(&full_rel, qsc.sub_prefix) else { return SparseFileVis::FilteredOut };
    if !super::zidx_scope::local_file_within_max_depth(local_rel, qsc.args.max_depth())
        || (!qsc.args.hidden() && qsc.has_unwhitelisted_hidden(&full_rel, local_rel, false))
        || !qsc.passes_globs_and_types(local_rel)
    {
        return SparseFileVis::FilteredOut;
    }
    SparseFileVis::Visible(if local_rel.len() == full_rel.len() { full_rel } else { local_rel.to_owned() })
}

type SparseCandidate = (PathBuf, Option<(Arc<File>, String)>);

fn build_sparse_display_paths<S: AsRef<str> + Into<String>>(
    rels: Vec<S>,
    user_root: &Path,
    has_implicit: bool,
    sub_pref_str: Option<&str>,
    root_dir_arc: Option<&Arc<File>>,
) -> Vec<SparseCandidate> {
    let Some(arc) = root_dir_arc else { return Vec::new() };
    rels.into_iter()
        .map(|rel| {
            let rs = rel.as_ref();
            let disp = super::format_display_path(user_root, has_implicit, rs);
            let full_rel = match sub_pref_str {
                Some(sp) if !sp.is_empty() => format!("{sp}/{rs}"),
                _ => rel.into(),
            };
            (disp, Some((Arc::clone(arc), full_rel)))
        })
        .collect()
}

pub(super) fn try_prepare_watcher_sparse(
    qsc: &QueryScope<'_>,
    has_narrowing_scope: bool,
    supplement_dot_git: bool,
    root_dir_arc: &Arc<File>,
    base_candidate_bits: &[u64],
    dirty_dis: &[u32],
) -> anyhow::Result<Option<super::RootSearchPrep>> {
    let raw_hits: usize = base_candidate_bits.iter().map(|w| w.count_ones() as usize).sum();
    if raw_hits > 2_048
        || dirty_dis.len() > 64
        || (!dirty_dis.is_empty() && qsc.args.max_depth().is_some())
        || (qsc.has_whitelist_globs()
            && (!qsc.idx.skipped_files().is_empty() || !qsc.idx.skipped_dirs().is_empty()))
    {
        return Ok(None);
    }
    let Some(always_fids) = qsc.idx.bounded_always_scan_fids(512) else {
        return Ok(None);
    };
    if raw_hits + always_fids.len() > 2_048 {
        return Ok(None);
    }

    let mut rel_paths_to_scan: Vec<String> =
        Vec::with_capacity(raw_hits + always_fids.len() + dirty_dis.len() * 2);
    let mut total_muts = 0usize;
    if !dirty_dis.is_empty() {
        if let Some(sub) = qsc.sub_prefix {
            let dirs = qsc.idx.dirs();
            let has_dirty_ancestor = dirty_dis.iter().any(|&di| {
                dirs.get(di as usize)
                    .and_then(|d| qsc.idx.str_at(d.rel_off, d.rel_len()))
                    .is_some_and(|dr| dr.is_empty() || sub.strip_prefix(dr).is_some_and(|r| r.starts_with('/')))
            });
            if has_dirty_ancestor {
                let Some(known_ig_rels) =
                    super::zidx_scope::ignore_stamps_match(qsc.idx, root_dir_arc.as_raw_fd())
                else {
                    return Ok(None);
                };
                if super::zidx_scope::ancestor_scope_has_stale_ignore_or_nested_git(
                    qsc.idx,
                    qsc.idx_root,
                    Some(sub),
                    &known_ig_rels,
                ) {
                    return Ok(None);
                }
            }
        }
        let Some(m) = collect_watcher_dirty_dirs(
            qsc,
            root_dir_arc,
            base_candidate_bits,
            &always_fids,
            dirty_dis,
            &mut rel_paths_to_scan,
        ) else {
            return Ok(None);
        };
        total_muts = m;
    }
    if !collect_watcher_clean_sparse_hits(
        qsc,
        raw_hits,
        base_candidate_bits,
        &always_fids,
        dirty_dis,
        &mut rel_paths_to_scan,
    ) {
        return Ok(None);
    }
    if !dirty_dis.is_empty()
        && super::should_trigger_async_refresh(qsc.idx_root, qsc.idx.num_files(), total_muts, dirty_dis.len())
    {
        super::spawn_background_index_build(qsc.idx_root);
    }

    let Some(eligible_files) = watcher_sparse_eligible_count(qsc, has_narrowing_scope, &rel_paths_to_scan) else {
        return Ok(None);
    };
    let mut paths =
        build_sparse_display_paths(rel_paths_to_scan, qsc.user_root, qsc.has_implicit, qsc.sub_prefix, Some(root_dir_arc));
    let n_sparse = paths.len();
    if supplement_dot_git {
        super::push_dot_git_supplement(&mut paths, qsc.args, qsc.idx_root, qsc.user_root, qsc.has_implicit);
    }
    let eligible_files = eligible_files + (paths.len() - n_sparse) as u64;
    Ok(Some(super::RootSearchPrep::Candidates { paths, pruned_searches: 0, pruned_bytes: 0, eligible_files }))
}

fn collect_watcher_dirty_dirs(
    qsc: &QueryScope<'_>,
    root_dir_arc: &Arc<File>,
    base_candidate_bits: &[u64],
    always_fids: &[u32],
    dirty_dis: &[u32],
    rel_paths_to_scan: &mut Vec<String>,
) -> Option<usize> {
    let (idx, dirs, root_fd, max_fs) = (qsc.idx, qsc.idx.dirs(), root_dir_arc.as_raw_fd(), qsc.args.max_filesize());
    let mut total_muts = 0usize;
    let (mut dir_recs, mut pool_win) = (Vec::new(), Vec::new());

    for &di in dirty_dis {
        let drec = dirs.get(di as usize)?;
        let Some(d_rel) = watch_dir_in_scope(qsc, drec).ok()? else { continue };
        if !idx.read_dir_files(drec, &mut dir_recs) {
            return None;
        }
        let win_base = idx.load_recs_pool_window(&dir_recs, &mut pool_win);
        let Some(dfd) = super::zidx_vfs::open_indexed_dir_guard(idx, root_fd, drec) else {
            if std::io::Error::last_os_error().raw_os_error() == Some(libc::ENOENT) {
                total_muts += 1;
                continue;
            }
            return None;
        };

        let (mut known_names, mut known_symlinks) =
            (HashSet::with_capacity(dir_recs.len()), HashSet::new());
        for frec in &dir_recs {
            let nm = idx.rec_name_str(frec, win_base, &pool_win)?;
            if (frec.flags & super::FILE_FLAG_SYMLINK) == 0 {
                known_names.insert(nm);
            } else {
                known_symlinks.insert(nm);
            }
        }

        use super::zidx_vfs::{DirEntryKind, for_each_dir_entry_fd};
        use std::ops::ControlFlow::{Break, Continue};
        let scan_ok = for_each_dir_entry_fd(dfd.raw(), |cname, kind| {
            let Ok(ns) = cname.to_str() else { return Break(()) };
            if ns == ".git" {
                return if d_rel.is_empty() { Continue(()) } else { Break(()) };
            }
            if super::is_ignore_name(ns)
                || (kind == DirEntryKind::Symlink && !known_symlinks.contains(ns))
                || (kind == DirEntryKind::Regular && !known_names.contains(ns))
            {
                return Break(());
            }
            if kind == DirEntryKind::Dir {
                let full_sub = if d_rel.is_empty() {
                    std::borrow::Cow::Borrowed(ns)
                } else {
                    std::borrow::Cow::Owned(format!("{d_rel}/{ns}"))
                };
                let known_dir = dirs
                    .binary_search_by(|d| idx.str_at(d.rel_off, d.rel_len()).unwrap_or("").cmp(full_sub.as_ref()))
                    .is_ok_and(|i| !dirs[i].is_follow_only())
                    || idx
                        .skipped_dirs()
                        .binary_search_by(|sd| idx.str_at(sd.off, sd.len).unwrap_or("").cmp(full_sub.as_ref()))
                        .is_ok();
                if !known_dir {
                    return Break(());
                }
            }
            Continue(())
        })
        .ok()?
        .is_none();
        if !scan_ok {
            return None;
        }

        let (f_start, mut fst) = (drec.first_file as usize, std::mem::MaybeUninit::<libc::stat>::uninit());
        for (off_i, frec) in dir_recs.iter().enumerate() {
            let fid = f_start + off_i;
            if (frec.flags & super::FILE_FLAG_SYMLINK) != 0 {
                continue;
            }
            let c_name = idx.rec_safe_basename_cstr(frec, win_base, &pool_win)?;
            if unsafe { libc::fstatat(dfd.raw(), c_name, fst.as_mut_ptr(), libc::AT_SYMLINK_NOFOLLOW) } != 0 {
                total_muts += 1;
                continue;
            }
            let st_ref = unsafe { fst.assume_init_ref() };
            if (st_ref.st_mode & libc::S_IFMT) != libc::S_IFREG {
                total_muts += 1;
                continue;
            }
            let unchanged = frec.matches_libc_file(st_ref);
            if !unchanged {
                total_muts += 1;
            }
            let bit_set = (base_candidate_bits[fid >> 6] & (1u64 << (fid & 63))) != 0
                || always_fids.binary_search(&(fid as u32)).is_ok();
            if unchanged {
                if !bit_set
                    || (frec.flags & super::FILE_FLAG_BINARY_NUL) != 0
                    || max_fs.is_some_and(|lim| frec.size > lim)
                {
                    continue;
                }
            } else if max_fs.is_some_and(|lim| (st_ref.st_size.max(0) as u64) > lim) {
                continue;
            }
            if let SparseFileVis::Visible(local_rel) = file_passes_sparse_visibility(qsc, fid, frec) {
                rel_paths_to_scan.push(local_rel);
            }
        }
    }
    Some(total_muts)
}

fn push_clean_sparse_fid(
    qsc: &QueryScope<'_>,
    fid: usize,
    dirty_dis: &[u32],
    rel_paths_to_scan: &mut Vec<String>,
) -> bool {
    let (idx, dirs, max_fs) = (qsc.idx, qsc.idx.dirs(), qsc.args.max_filesize());
    let Some(frec) = idx.file_at(fid) else { return false };
    if (!dirty_dis.is_empty() && dirty_dis.binary_search(&frec.dir_idx).is_ok())
        || (frec.flags & (super::FILE_FLAG_BINARY_NUL | super::FILE_FLAG_SYMLINK)) != 0
        || max_fs.is_some_and(|lim| frec.size > lim)
    {
        return true;
    }
    let Some(drec) = dirs.get(frec.dir_idx as usize) else { return false };
    match watch_dir_in_scope(qsc, drec) {
        Ok(Some(_)) => {}
        Ok(None) => return true,
        Err(()) => return false,
    }
    match file_passes_sparse_visibility(qsc, fid, &frec) {
        SparseFileVis::Visible(local_rel) => rel_paths_to_scan.push(local_rel),
        SparseFileVis::FilteredOut => {}
        SparseFileVis::Corrupt => return false,
    }
    true
}

fn collect_watcher_clean_sparse_hits(
    qsc: &QueryScope<'_>,
    raw_hits: usize,
    base_candidate_bits: &[u64],
    always_fids: &[u32],
    dirty_dis: &[u32],
    rel_paths_to_scan: &mut Vec<String>,
) -> bool {
    let num_files = qsc.idx.num_files();
    if raw_hits > 0 {
        for (wi, &(mut word)) in base_candidate_bits.iter().enumerate() {
            let base_fid = wi * 64;
            while word != 0 {
                let fid = base_fid + (word.trailing_zeros() as usize);
                word &= word - 1;
                if fid >= num_files {
                    break;
                }
                if !push_clean_sparse_fid(qsc, fid, dirty_dis, rel_paths_to_scan) {
                    return false;
                }
            }
        }
    }
    for &fid_u32 in always_fids {
        let fid = fid_u32 as usize;
        if fid < num_files
            && (base_candidate_bits.get(fid >> 6).copied().unwrap_or(0) & (1u64 << (fid & 63))) == 0
            && !push_clean_sparse_fid(qsc, fid, dirty_dis, rel_paths_to_scan)
        {
            return false;
        }
    }
    true
}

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
    let fast_default =
        !has_narrowing_scope && qsc.sub_prefix.is_none() && qsc.args.max_depth().is_none() && max_fs.is_none();
    let mut dir_recs: Vec<super::DiskFileRec> = Vec::new();
    let mut pool_win: Vec<u8> = Vec::new();

    for drec in idx.dirs() {
        if drec.num_files == 0 {
            continue;
        }
        if fast_default {
            if (skip_hidden_dirs && drec.is_hidden_default()) || drec.is_follow_only() {
                continue;
            }
        } else if !matches!(watch_dir_in_scope(qsc, drec), Ok(Some(_))) {
            continue;
        }
        if !idx.read_dir_files(drec, &mut dir_recs) {
            return None;
        }
        let f_start = drec.first_file as usize;
        if fast_default {
            if dir_recs.iter().any(|f| {
                (f.flags & super::FILE_FLAG_SYMLINK) == 0
                    && (qsc.args.hidden() || (f.flags & super::FILE_FLAG_HIDDEN_DEFAULT) == 0)
            }) {
                return Some(1);
            }
        } else {
            let win_base = req_suffixes.and_then(|_| idx.load_recs_pool_window(&dir_recs, &mut pool_win));
            if dir_recs.iter().enumerate().any(|(off_i, frec)| {
                (frec.flags & super::FILE_FLAG_SYMLINK) == 0
                    && max_fs.is_none_or(|lim| frec.size <= lim)
                    && (req_suffixes.is_none()
                        || idx
                            .rec_name_str(frec, win_base, &pool_win)
                            .is_some_and(|nm| super::zidx_scope::matches_any_basename_suffix(nm, req_suffixes)))
                    && matches!(file_passes_sparse_visibility(qsc, f_start + off_i, frec), SparseFileVis::Visible(_))
            }) {
                return Some(1);
            }
        }
    }
    Some(0)
}
