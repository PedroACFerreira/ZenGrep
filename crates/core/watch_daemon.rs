/*!
Ephemeral, self-terminating kernel `inotify` directory watcher for `ZenGrep` (`zrg`).

- Holds an exclusive `flock` on `<cache>/<stem>.wlock` (passed race-free across `exec` via
  `ZRG_LOCK_FD`), listens on owner-only (`0600`) `<stem>.wsock`, and exits after
  `ZRG_WATCH_IDLE_SECS` (default 900s), when `.zidx` is removed, or on `STOP`.
- `<stem>` is the root hash ending in the engine fingerprint (`zidx_vfs::watch_stem`), so
  clients and watchers built from different sources never talk to each other.
- `watch_client.rs` holds the half that runs inside a searching `zrg`.
*/

#[path = "watch_client.rs"]
mod watch_client;
#[cfg(target_os = "linux")]
pub(crate) use self::imp::run_watch_daemon_for_root;
pub(super) use self::watch_client::{
    WatchStatus, count_active_watchers_in_dir, query_repo_status,
    spawn_background_watcher, stop_all_watchers_in_dir,
    try_direct_watcher_eval, try_direct_watcher_files,
    try_prepare_watcher_sparse,
};
#[cfg(not(target_os = "linux"))]
pub(crate) fn run_watch_daemon_for_root(_: &std::path::Path) {}

#[cfg(target_os = "linux")]
mod imp {
    use std::{
        cell::OnceCell,
        collections::{BTreeSet, HashMap, HashSet},
        ffi::{CStr, CString, OsStr},
        fs::{self, File},
        io::{self, Read, Write},
        ops::ControlFlow,
        os::{
            fd::{AsRawFd, FromRawFd, OwnedFd},
            unix::{
                ffi::OsStrExt,
                fs::{MetadataExt, PermissionsExt},
                net::{UnixListener, UnixStream},
            },
        },
        path::{Component, Path, PathBuf},
        sync::{
            Mutex, OnceLock,
            atomic::{AtomicUsize, Ordering},
        },
        time::{Duration, Instant},
    };

    use grep::regex::TrigramPlan;

    use super::watch_client::{clear_watch_fail, record_watch_fail};
    use crate::safety_guard::hides_remote_changes;
    use crate::trigram_index::{
        DiskDirRec, DiskFileRec, EvalSet, FILE_FLAG_BINARY_NUL,
        FILE_FLAG_HIDDEN_DEFAULT, FILE_FLAG_IN_HIDDEN_DIR,
        FILE_FLAG_MULTI_HARDLINK, FILE_FLAG_SYMLINK,
        HDR_FLAG_BOUNDED_HARDLINKS, HDR_FLAG_HAD_WALK_ERRORS,
        HDR_FLAG_HAS_NESTED_GIT, HDR_FLAG_HAS_NON_UTF8,
        HDR_FLAG_IDENTITY_CHUNKS, HDR_FLAG_INCLUDES_HIDDEN_FILES,
        HDR_FLAG_NO_MULTI_HARDLINK, LoadedIndex, cache_dir,
        ensure_private_cache_dir,
        files_index::{
            CompactStampedFile, visit_files_by_path, visit_files_by_time,
        },
        hash_root, ignore_stamps_match, index_file_path, indexed_dir_in_scope,
        load_index, rel_has_dot_component, rel_within_sub, zidx_codec,
        zidx_scope::{
            child_rel, dir_gained_ignore_or_git, find_dir,
            is_indexed_or_skipped_dir, local_file_within_max_depth,
            walk_whitelisted_skipped_dir_files,
        },
        zidx_vfs::{self, DirEntryKind},
    };

    pub(super) const MAX_DIRTY_DIRS: usize = 64;
    const MAX_WATCHED_DIRS: usize = 65_536;
    /// Folders created since the index was built that are watched until a new index covers them.
    const MAX_NEW_DIRS: usize = 1_024;
    const DIRECT_ALL_CANDIDATE_CAP: usize = 512;
    pub(super) const DIRECT_EMIT_CANDIDATE_CAP: usize = 4_096;
    const MAX_DIRECT_CANDIDATE_BYTES: u64 = 64 * 1024 * 1024;
    const DEFAULT_IDLE_SECS: u64 = 900;
    const SUN_PATH_SAFE_MAX: usize = 102;
    pub(super) const STATUS_CLEAN: u8 = 0;
    pub(super) const STATUS_DIRTY_DIRS: u8 = 1;
    const STATUS_FALLBACK: u8 = 2;
    pub(super) const STATUS_SPARSE_CANDIDATES: u8 = 3;
    /// Clean, and the client's `.zidx` inode stamp matches the index this daemon fully verified.
    pub(super) const STATUS_CLEAN_VERIFIED: u8 = 4;
    pub(super) const STATUS_SPARSE_JSON: u8 = 5;
    /// Followed by the listing's exact length; the listing itself travels as an open file.
    pub(super) const STATUS_FILES_STREAM: u8 = 6;
    const MAX_DIRECT_FILES_BYTES: u64 = 16 * 1024 * 1024;
    const MAX_DIRECT_MTIME_FILES: usize = 16_384;
    const LISTING_CHUNK_BYTES: usize = 64 * 1024;

    // `E` (evaluate a trigram plan) and `F` (list files) share one request: the operation byte, then
    // flags, line terminator, environment fingerprint, size limit, and the lengths of the display
    // prefix, subfolder, plan, and filter that follow in this order.
    pub(super) const REQUEST_HEAD: usize = 2 + 8 + 8 + 4 * 2;
    pub(super) const MAX_REQUEST_PART: usize = 8_192;
    pub(super) const REQ_HIDDEN: u8 = 1;
    /// Hidden files of an explicitly selected type or glob are found too.
    pub(super) const REQ_TYPES: u8 = 2;
    pub(super) const REQ_GLOBS: u8 = 4;
    pub(super) const REQ_TOTALS: u8 = 8;
    pub(super) const REQ_BY_PATH: u8 = 16;
    pub(super) const REQ_BY_MTIME: u8 = 32;
    pub(super) const REQ_REVERSE: u8 = 64;

    const DIR_MASK: u32 = libc::IN_MODIFY
        | libc::IN_ATTRIB
        | libc::IN_CLOSE_WRITE
        | libc::IN_CREATE
        | libc::IN_DELETE
        | libc::IN_MOVED_FROM
        | libc::IN_MOVED_TO
        | libc::IN_DELETE_SELF
        | libc::IN_MOVE_SELF;
    const CACHE_MASK: u32 = DIR_MASK & !(libc::IN_MODIFY | libc::IN_ATTRIB);

    fn decode_trigram_plan(
        buf: &[u8],
        pos: &mut usize,
        depth: usize,
    ) -> Option<TrigramPlan> {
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
                let ch = (0..n)
                    .map(|_| decode_trigram_plan(buf, pos, depth + 1))
                    .collect::<Option<Vec<_>>>()?;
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
        /// An indexed folder, or a new one somewhere below it.
        IndexedDir(u32),
        GitMetaDir,
        CacheDir,
    }

    #[derive(Clone, Copy, PartialEq, Eq)]
    pub(super) struct FileIdStamp {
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

        pub(super) fn from_meta(m: &fs::Metadata) -> Option<Self> {
            (m.is_file() && m.uid() == unsafe { libc::geteuid() }).then(|| {
                Self {
                    dev: m.dev(),
                    ino: m.ino(),
                    size: m.len(),
                    mtime_sec: m.mtime(),
                    mtime_nsec: m.mtime_nsec(),
                }
            })
        }

        pub(super) fn to_le_bytes(self) -> [u8; 40] {
            let mut out = [0u8; 40];
            let vals = [
                self.dev,
                self.ino,
                self.size,
                self.mtime_sec as u64,
                self.mtime_nsec as u64,
            ];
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
    pub(super) fn watch_lock_path(canon_root: &Path) -> PathBuf {
        zidx_vfs::cache_artifact_path(
            &cache_dir(),
            &zidx_vfs::watch_stem(canon_root),
            "wlock",
        )
    }

    pub(super) struct SockNameBuf([u8; 38]);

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
    pub(super) fn watch_sock_name(canon_root: &Path) -> SockNameBuf {
        let mut buf = [0u8; 38];
        buf[..32].copy_from_slice(zidx_vfs::watch_stem(canon_root).as_bytes());
        buf[32..].copy_from_slice(b".wsock");
        SockNameBuf(buf)
    }

    fn open_dir_fd_nofollow(dir: &Path) -> Option<OwnedFd> {
        let cdir = CString::new(dir.as_os_str().as_bytes()).ok()?;
        let fd = unsafe {
            libc::open(
                cdir.as_ptr(),
                libc::O_RDONLY
                    | libc::O_DIRECTORY
                    | libc::O_NOFOLLOW
                    | libc::O_CLOEXEC,
            )
        };
        (fd >= 0).then(|| unsafe { OwnedFd::from_raw_fd(fd) }).filter(
            |owned| {
                let mut st: libc::stat = unsafe { std::mem::zeroed() };
                unsafe {
                    libc::fstat(owned.as_raw_fd(), &mut st) == 0
                        && st.st_uid == libc::geteuid()
                }
            },
        )
    }

    fn with_sock_path<T>(
        dir: &Path,
        sock_name: &str,
        f: impl FnOnce(&Path) -> std::io::Result<T>,
    ) -> Option<T> {
        let direct = dir.join(sock_name);
        if direct.as_os_str().as_bytes().len() <= SUN_PATH_SAFE_MAX {
            return f(&direct).ok();
        }
        let dfd = open_dir_fd_nofollow(dir)?;
        f(Path::new(&format!("/dev/fd/{}/{sock_name}", dfd.as_raw_fd()))).ok()
    }

    #[inline]
    pub(super) fn connect_sock_in_dir(
        dir: &Path,
        sock_name: &str,
    ) -> Option<UnixStream> {
        with_sock_path(dir, sock_name, |p| UnixStream::connect(p))
    }

    #[inline]
    fn bind_sock_in_dir(dir: &Path, sock_name: &str) -> Option<UnixListener> {
        with_sock_path(dir, sock_name, |p| UnixListener::bind(p))
    }

    pub(super) fn prepare_authenticated_stream(
        stream: &UnixStream,
        timeout_ms: u64,
    ) -> bool {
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
        rc == 0
            && (len as usize) == std::mem::size_of::<libc::ucred>()
            && cred.uid == unsafe { libc::geteuid() }
    }

    /// A message of `iov` with room for one open file in `control`.
    fn one_file_message(
        iov: &mut libc::iovec,
        control: &mut [u64; 4],
    ) -> libc::msghdr {
        let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
        msg.msg_iov = iov;
        msg.msg_iovlen = 1;
        msg.msg_control = control.as_mut_ptr().cast();
        msg.msg_controllen = unsafe { libc::CMSG_SPACE(FD_BYTES) } as _;
        msg
    }
    const FD_BYTES: u32 = size_of::<libc::c_int>() as u32;

    /// Sends `head` in one piece, together with the open `file`.
    fn send_with_file(
        stream: &UnixStream,
        head: &mut [u8],
        file: &File,
    ) -> bool {
        let mut iov = libc::iovec {
            iov_base: head.as_mut_ptr().cast(),
            iov_len: head.len(),
        };
        let mut control = [0u64; 4];
        let msg = one_file_message(&mut iov, &mut control);
        unsafe {
            let cmsg = libc::CMSG_FIRSTHDR(&msg);
            (*cmsg).cmsg_level = libc::SOL_SOCKET;
            (*cmsg).cmsg_type = libc::SCM_RIGHTS;
            (*cmsg).cmsg_len = libc::CMSG_LEN(FD_BYTES) as _;
            libc::CMSG_DATA(cmsg)
                .cast::<libc::c_int>()
                .write_unaligned(file.as_raw_fd());
            libc::sendmsg(stream.as_raw_fd(), &msg, libc::MSG_NOSIGNAL)
                == head.len() as isize
        }
    }

    /// Counterpart of [`send_with_file`]; `None` unless `head` was filled and a file came with it.
    pub(super) fn receive_with_file(
        stream: &UnixStream,
        head: &mut [u8],
    ) -> Option<File> {
        let mut iov = libc::iovec {
            iov_base: head.as_mut_ptr().cast(),
            iov_len: head.len(),
        };
        let mut control = [0u64; 4];
        let mut msg = one_file_message(&mut iov, &mut control);
        unsafe {
            let n = libc::recvmsg(
                stream.as_raw_fd(),
                &mut msg,
                libc::MSG_CMSG_CLOEXEC,
            );
            let cmsg = libc::CMSG_FIRSTHDR(&msg);
            if n < 0
                || cmsg.is_null()
                || ((*cmsg).cmsg_level, (*cmsg).cmsg_type)
                    != (libc::SOL_SOCKET, libc::SCM_RIGHTS)
                || (*cmsg).cmsg_len as usize
                    != libc::CMSG_LEN(FD_BYTES) as usize
            {
                return None;
            }
            let file = File::from_raw_fd(
                libc::CMSG_DATA(cmsg).cast::<libc::c_int>().read_unaligned(),
            );
            (n as usize == head.len()).then_some(file)
        }
    }

    /// Entries of a length-prefixed list as `(is a whole name, text)`.
    fn list_items(mut list: &[u8]) -> impl Iterator<Item = (bool, &[u8])> {
        std::iter::from_fn(move || {
            let (&head, rest) = list.split_first()?;
            let (text, tail) =
                rest.split_at_checked((head & 0x7f) as usize)?;
            list = tail;
            Some(((head & 0x80) != 0, text))
        })
    }

    fn is_well_formed_list(list: &[u8]) -> bool {
        !list.is_empty()
            && list_items(list).all(|(_, text)| !text.is_empty())
            && list_items(list).map(|(_, text)| text.len() + 1).sum::<usize>()
                == list.len()
    }

    /// Rejects most names by their last one or two bytes before a list is searched.
    #[derive(Clone, Copy)]
    struct SuffixFastFilter {
        has_len1: bool,
        min_len: usize,
        last_mask: [u64; 4],
        pair_mask: [u64; 4],
    }

    impl SuffixFastFilter {
        #[inline]
        fn hashes(tail: &[u8], caseless: bool) -> (usize, Option<usize>) {
            let at = |back: usize| {
                let b = tail[tail.len() - back];
                usize::from(if caseless { b.to_ascii_lowercase() } else { b })
            };
            (
                at(1),
                (tail.len() > 1)
                    .then(|| (at(2).wrapping_mul(37) ^ at(1)) & 255),
            )
        }

        fn new(list: &[u8], caseless: bool) -> Self {
            let mut out = Self {
                has_len1: false,
                min_len: usize::MAX,
                last_mask: [0; 4],
                pair_mask: [0; 4],
            };
            for (_, text) in list_items(list) {
                let (last, pair) = Self::hashes(text, caseless);
                out.min_len = out.min_len.min(text.len());
                out.last_mask[last >> 6] |= 1u64 << (last & 63);
                match pair {
                    Some(h) => out.pair_mask[h >> 6] |= 1u64 << (h & 63),
                    None => out.has_len1 = true,
                }
            }
            out
        }

        #[inline]
        fn may_match(&self, name: &[u8], caseless: bool) -> bool {
            if name.len() < self.min_len.max(1) {
                return false;
            }
            let has = |mask: &[u64; 4], h: usize| {
                (mask[h >> 6] & (1u64 << (h & 63))) != 0
            };
            let (last, pair) = Self::hashes(name, caseless);
            has(&self.last_mask, last)
                && (self.has_len1
                    || pair.is_none_or(|h| has(&self.pair_mask, h)))
        }
    }

    /// Names a filter selects or rejects, each by suffix or in full.
    #[derive(Clone, Copy)]
    struct NameList<'a> {
        list: &'a [u8],
        caseless: bool,
        fast: SuffixFastFilter,
    }

    impl<'a> NameList<'a> {
        fn new(list: &'a [u8], caseless: bool) -> Self {
            Self {
                list,
                caseless,
                fast: SuffixFastFilter::new(list, caseless),
            }
        }

        #[inline]
        fn matches(&self, name: &[u8]) -> bool {
            self.fast.may_match(name, self.caseless)
                && list_items(self.list).any(|(whole, text)| {
                    let Some(cut) = name.len().checked_sub(text.len()) else {
                        return false;
                    };
                    (cut == 0 || !whole)
                        && if self.caseless {
                            name[cut..].eq_ignore_ascii_case(text)
                        } else {
                            &name[cut..] == text
                        }
                })
        }
    }

    #[derive(Clone, Copy)]
    enum PosDirFilter<'a> {
        Single(&'a str),
        Multi(&'a [u8]),
    }

    impl<'a> PosDirFilter<'a> {
        #[inline]
        fn any_pref(self, mut f: impl FnMut(&'a str) -> bool) -> bool {
            match self {
                Self::Single(p) => f(p),
                Self::Multi(list) => list_items(list)
                    .any(|(_, p)| std::str::from_utf8(p).is_ok_and(&mut f)),
            }
        }

        #[inline]
        fn matches_dir(self, rel: &str) -> bool {
            self.any_pref(|p| rel == p || is_below(rel, p))
        }
    }

    /// Whether `rel` lies strictly below folder `dir`.
    #[inline]
    fn is_below(rel: &str, dir: &str) -> bool {
        rel.strip_prefix(dir).is_some_and(|r| r.starts_with('/'))
    }

    #[inline]
    fn split_rel(rel: &str) -> (&str, &str) {
        rel.rsplit_once('/').unwrap_or(("", rel))
    }

    #[derive(Default)]
    struct DaemonFilter<'a> {
        max_depth: Option<usize>,
        pos_dir: Option<PosDirFilter<'a>>,
        dir_pref_exact: bool,
        pos_names: Option<NameList<'a>>,
        pos_names_exact: bool,
        neg_files: Option<NameList<'a>>,
        /// Folders with a component on this list are out, with everything in them.
        neg_dirs: Option<NameList<'a>>,
        neg_dir_prefs: Option<PosDirFilter<'a>>,
    }

    impl<'a> DaemonFilter<'a> {
        fn decode(mut s: &'a [u8]) -> Option<Self> {
            let mut flt = Self::default();
            let mut has_neg = false;
            while let Some((&tag, rest)) = s.split_first() {
                let (len, rest) = rest.split_first_chunk::<2>()?;
                let (body, tail) = rest
                    .split_at_checked(usize::from(u16::from_le_bytes(*len)))?;
                s = tail;
                if !matches!(tag, 2 | 6 | 0xfe) && !is_well_formed_list(body) {
                    return None;
                }
                match tag {
                    0xfe => {
                        flt.max_depth = Some(usize::from(u16::from_le_bytes(
                            body.try_into().ok()?,
                        )))
                    }
                    0 | 1 | 8 if flt.pos_names.is_none() => {
                        flt.pos_names = Some(NameList::new(body, tag == 8));
                        flt.pos_names_exact = tag != 0;
                    }
                    2 | 6 if !body.is_empty() && flt.pos_dir.is_none() => {
                        flt.pos_dir = Some(PosDirFilter::Single(
                            std::str::from_utf8(body).ok()?,
                        ));
                        flt.dir_pref_exact = tag == 6;
                    }
                    9 | 10
                        if flt.pos_dir.is_none()
                            && std::str::from_utf8(body).is_ok() =>
                    {
                        flt.pos_dir = Some(PosDirFilter::Multi(body));
                        flt.dir_pref_exact = tag == 9;
                    }
                    3 | 4 | 5 | 7 if !has_neg => {
                        has_neg = true;
                        let names = NameList::new(body, false);
                        flt.neg_files = matches!(tag, 3 | 4).then_some(names);
                        flt.neg_dirs = matches!(tag, 4 | 7).then_some(names);
                        flt.neg_dir_prefs =
                            (tag == 5).then_some(PosDirFilter::Multi(body));
                    }
                    _ => return None,
                }
            }
            Some(flt)
        }

        #[inline]
        fn is_none(&self) -> bool {
            self.pos_dir.is_none()
                && self.pos_names.is_none()
                && self.neg_files.is_none()
                && self.neg_dirs.is_none()
                && self.neg_dir_prefs.is_none()
        }

        #[inline]
        fn is_exact(&self) -> bool {
            (self.pos_dir.is_none() || self.dir_pref_exact)
                && (self.pos_names.is_none() || self.pos_names_exact)
        }

        #[inline]
        fn excludes_dot_git(&self) -> bool {
            self.pos_names.is_some_and(|names| !names.matches(b".git"))
        }

        #[inline]
        fn passes_dir(&self, local_dir_rel: &str) -> bool {
            self.pos_dir.is_none_or(|df| df.matches_dir(local_dir_rel))
                && self.neg_dirs.is_none_or(|names| {
                    local_dir_rel.is_empty()
                        || !local_dir_rel
                            .split('/')
                            .any(|seg| names.matches(seg.as_bytes()))
                })
                && self
                    .neg_dir_prefs
                    .is_none_or(|df| !df.matches_dir(local_dir_rel))
        }

        #[inline]
        fn passes_file(&self, name: &[u8]) -> bool {
            self.pos_names.is_none_or(|names| names.matches(name))
                && self.neg_files.is_none_or(|names| !names.matches(name))
        }

        /// Whether the skipped file `local` is one that a positive glob brings back.
        fn brings_back(&self, local: &str) -> bool {
            let (dir, base) = split_rel(local);
            self.pos_dir.is_none_or(|df| df.any_pref(|p| is_below(local, p)))
                && self.passes_dir(dir)
                && self.passes_file(base.as_bytes())
        }
    }

    /// Which files one request may see.
    struct RequestScope<'q> {
        include_hidden: bool,
        type_dotfiles: bool,
        glob_whitelist: bool,
        allow_hidden: bool,
        excluded_flags: u32,
        sub: Option<&'q str>,
        max_fs: Option<u64>,
        flt: DaemonFilter<'q>,
    }

    /// An indexed folder inside a [`RequestScope`].
    #[derive(Clone, Copy)]
    struct ScopedDir<'i> {
        di: u32,
        /// Path below the requested subfolder.
        local: &'i str,
        /// Only the client can tell whether hidden files in here were selected.
        unsure_if_hidden: bool,
    }

    struct Totals {
        files: u64,
        bytes: u64,
        binary_fids: Vec<u32>,
    }

    impl<'q> RequestScope<'q> {
        fn new(
            flags: u8,
            sub: &'q str,
            max_fs: Option<u64>,
            flt: DaemonFilter<'q>,
        ) -> Self {
            let (include_hidden, type_dotfiles) =
                ((flags & REQ_HIDDEN) != 0, (flags & REQ_TYPES) != 0);
            let allow_hidden = include_hidden
                || (flt.pos_dir.is_some() && flt.pos_names.is_none());
            Self {
                include_hidden,
                type_dotfiles,
                glob_whitelist: (flags & REQ_GLOBS) != 0,
                allow_hidden,
                excluded_flags: FILE_FLAG_SYMLINK
                    | if allow_hidden { 0 } else { FILE_FLAG_IN_HIDDEN_DIR }
                    | if allow_hidden || type_dotfiles {
                        0
                    } else {
                        FILE_FLAG_HIDDEN_DEFAULT
                    },
                sub: (!sub.is_empty()).then_some(sub),
                max_fs,
                flt,
            }
        }

        /// Whether the filter alone decides, so that the client has nothing left to check.
        fn is_exact(&self) -> bool {
            if self.flt.is_none() {
                !self.type_dotfiles
            } else {
                self.flt.is_exact()
            }
        }

        fn is_narrowed(&self) -> bool {
            self.sub.is_some()
                || self.flt.max_depth.is_some()
                || self.max_fs.is_some()
                || !self.flt.is_none()
        }

        // In the three functions below, `None` means that this index cannot decide.

        #[inline]
        fn dir<'i>(
            &self,
            idx: &'i LoadedIndex,
            di: u32,
            drec: &DiskDirRec,
        ) -> Option<Option<ScopedDir<'i>>> {
            let scoped = indexed_dir_in_scope(
                idx,
                drec,
                !self.allow_hidden,
                false,
                self.sub,
                self.flt.max_depth,
            )
            .ok()?;
            Some(scoped.filter(|(_, local)| self.flt.passes_dir(local)).map(
                |(rel, local)| ScopedDir {
                    di,
                    local,
                    unsure_if_hidden: !self.allow_hidden
                        && self.type_dotfiles
                        && rel_has_dot_component(rel),
                },
            ))
        }

        #[inline]
        fn has_file(
            &self,
            idx: &LoadedIndex,
            dir: &ScopedDir<'_>,
            frec: &DiskFileRec,
        ) -> Option<bool> {
            if (frec.flags & self.excluded_flags) != 0
                || self.max_fs.is_some_and(|lim| frec.size > lim)
            {
                return Some(false);
            }
            if dir.unsure_if_hidden
                && (frec.flags & FILE_FLAG_HIDDEN_DEFAULT) != 0
            {
                return None;
            }
            if self.flt.pos_names.is_none() && self.flt.neg_files.is_none() {
                return Some(true);
            }
            Some(self.flt.passes_file(
                idx.str_at(frec.name_off, frec.name_len)?.as_bytes(),
            ))
        }

        /// Hands every file in scope to `f`, in index order, until it returns `Some(false)`.
        fn visit<'i>(
            &self,
            idx: &'i LoadedIndex,
            mut f: impl FnMut(&ScopedDir<'i>, u32, &DiskFileRec) -> Option<bool>,
        ) -> Option<()> {
            let files = all_files(idx)?;
            for (di, drec) in idx
                .dirs()
                .iter()
                .enumerate()
                .filter(|(_, drec)| drec.num_files > 0)
            {
                let Some(dir) = self.dir(idx, di as u32, drec)? else {
                    continue;
                };
                for (fid, frec) in
                    (drec.first_file..).zip(files_in(files, drec)?)
                {
                    if self.has_file(idx, &dir, frec)? && !f(&dir, fid, frec)?
                    {
                        return Some(());
                    }
                }
            }
            Some(())
        }

        fn totals(&self, idx: &LoadedIndex) -> Option<Totals> {
            let mut out =
                Totals { files: 0, bytes: 0, binary_fids: Vec::new() };
            self.visit(idx, |_, fid, frec| {
                if (frec.flags & FILE_FLAG_BINARY_NUL) != 0 {
                    out.binary_fids.push(fid);
                } else {
                    out.files += 1;
                    out.bytes = out.bytes.saturating_add(frec.size);
                }
                (out.binary_fids.len() <= 512).then_some(true)
            })?;
            Some(out)
        }

        fn has_any_file(&self, idx: &LoadedIndex) -> Option<bool> {
            let mut any = false;
            self.visit(idx, |_, _, _| {
                any = true;
                Some(false)
            })?;
            Some(any)
        }
    }

    fn all_files(idx: &LoadedIndex) -> Option<&[DiskFileRec]> {
        idx.try_files().filter(|f| f.len() >= idx.hdr.num_files as usize)
    }

    #[inline]
    fn files_in<'f>(
        files: &'f [DiskFileRec],
        drec: &DiskDirRec,
    ) -> Option<&'f [DiskFileRec]> {
        files.get(
            drec.first_file as usize
                ..(drec.first_file + drec.num_files) as usize,
        )
    }

    #[inline]
    fn checked_name<'i>(
        idx: &'i LoadedIndex,
        frec: &DiskFileRec,
    ) -> Option<&'i str> {
        idx.str_at(frec.name_off, frec.name_len)
            .filter(|name| zidx_vfs::is_valid_basename(name))
    }

    /// Whether a positive glob may reach into folders that the index left out or cannot vouch for.
    fn glob_touches_skipped_or_hidden_dir(
        active: &ActiveRepoWatch,
        scope: &RequestScope<'_>,
        allow_sd_supplement: bool,
    ) -> bool {
        let (idx, flt) = (&active.idx, &scope.flt);
        let touches_git = |df: PosDirFilter<'_>| {
            df.any_pref(|p| p == ".git" || p.starts_with(".git/"))
        };
        let skipped = || {
            idx.skipped_dirs().iter().filter_map(|sp| {
                match idx.str_at(sp.off, sp.len) {
                    Some(full) => rel_within_sub(full, scope.sub)
                        .filter(|s| !s.is_empty())
                        .map(Some),
                    None => Some(None),
                }
            })
        };
        match (flt.pos_dir, flt.pos_names) {
            (None, None) => true,
            (dirs, Some(names)) => {
                let base_matches =
                    |rel: &str| names.matches(split_rel(rel).1.as_bytes());
                names.matches(b".git")
                    || dirs.is_some_and(touches_git)
                    || active.hidden_dir_dis.iter().any(|&di| {
                        let drec = &idx.dirs()[di as usize];
                        idx.str_at(drec.rel_off, drec.rel_len()).is_none_or(
                            |rel| {
                                rel_within_sub(rel, scope.sub).is_some_and(
                                    |s| {
                                        !s.is_empty()
                                            && dirs.is_none_or(|df| {
                                                df.matches_dir(s)
                                            })
                                            && base_matches(s)
                                    },
                                )
                            },
                        )
                    })
                    || skipped().any(|dir| {
                        dir.is_none_or(|s| match dirs {
                            Some(df) => {
                                df.any_pref(|p| s == p || is_below(p, s))
                                    || (df.matches_dir(s) && base_matches(s))
                            }
                            None => base_matches(s),
                        })
                    })
            }
            (Some(df), None) => {
                if touches_git(df)
                    || ((idx.hdr.flags & HDR_FLAG_HAS_NESTED_GIT) != 0
                        && !active.nested_git_accounted)
                {
                    return true;
                }
                let can_supp = allow_sd_supplement
                    && flt.dir_pref_exact
                    && flt.is_exact();
                let mut supp_count = 0usize;
                skipped().any(|dir| {
                    let Some(s) = dir else { return true };
                    let holds_pref = df.any_pref(|p| p == s || is_below(p, s));
                    if !holds_pref && !df.matches_dir(s) {
                        return false;
                    }
                    supp_count += 1;
                    !can_supp
                        || supp_count > 8
                        || holds_pref
                        || s.split('/').any(|seg| seg == ".git")
                })
            }
        }
    }

    /// Skipped files that a positive glob brings back, by path below the requested subfolder.
    fn skipped_files_brought_back<'a>(
        idx: &'a LoadedIndex,
        scope: &'a RequestScope<'_>,
    ) -> impl Iterator<Item = Option<(&'a str, &'a str)>> {
        idx.skipped_files().iter().filter_map(move |sp| {
            let Some(full) = idx.str_at(sp.off, sp.len) else {
                return Some(None);
            };
            let local = rel_within_sub(full, scope.sub).filter(|s| {
                !s.is_empty()
                    && local_file_within_max_depth(s, scope.flt.max_depth)
            })?;
            if scope.flt.pos_dir.is_none() && scope.flt.pos_names.is_none() {
                return Some(None);
            }
            scope.flt.brings_back(local).then_some(Some((full, local)))
        })
    }

    fn collect_whitelisted_skipped_extras(
        canon_root: &Path,
        idx: &LoadedIndex,
        scope: &RequestScope<'_>,
    ) -> Option<(Vec<String>, u64)> {
        let flt = &scope.flt;
        let mut extra_bytes = 0u64;
        let mut out = Vec::new();
        for (checks, item) in
            skipped_files_brought_back(idx, scope).enumerate()
        {
            let (full, local) = item?;
            let (dir, base) = split_rel(full);
            let drec = find_dir(idx, dir)?;
            if checks >= 64
                || !zidx_vfs::is_valid_basename(base)
                || drec.is_follow_only()
                || (!scope.allow_hidden
                    && (drec.is_hidden_default()
                        || rel_has_dot_component(dir)))
            {
                return None;
            }
            match fs::symlink_metadata(zidx_vfs::join_rel(canon_root, full)) {
                Ok(m) if m.is_file() => {
                    if scope.max_fs.is_none_or(|lim| m.len() <= lim) {
                        extra_bytes = extra_bytes.saturating_add(m.len());
                        out.push(local.to_owned());
                    }
                }
                Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                _ => return None,
            }
        }
        if let (Some(df), None) = (flt.pos_dir, flt.pos_names)
            && flt.dir_pref_exact
            && flt.is_exact()
        {
            let mut file_budget = 64usize.saturating_sub(out.len());
            let mut byte_budget = 4 * 1024 * 1024u64;
            let mut found = Vec::new();
            for sp in idx.skipped_dirs() {
                let full = idx.str_at(sp.off, sp.len)?;
                let Some(local) = rel_within_sub(full, scope.sub)
                    .filter(|s| df.any_pref(|p| is_below(s, p)))
                else {
                    continue;
                };
                if !walk_whitelisted_skipped_dir_files(
                    canon_root,
                    idx,
                    full,
                    local,
                    flt.max_depth,
                    &mut file_budget,
                    &mut byte_budget,
                    |dir| flt.passes_dir(dir),
                    &mut found,
                ) {
                    return None;
                }
            }
            for (_, local, len) in found {
                if flt.passes_file(split_rel(&local).1.as_bytes())
                    && scope.max_fs.is_none_or(|lim| len <= lim)
                {
                    extra_bytes = extra_bytes.saturating_add(len);
                    out.push(local);
                }
            }
        }
        Some((out, extra_bytes))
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

    /// Fingerprint of the environment that decides where git's ignore configuration is read from.
    pub(super) fn current_ignore_env_fp() -> u64 {
        let mut buf = Vec::with_capacity(192);
        for key in [
            "HOME",
            "XDG_CONFIG_HOME",
            "GIT_CONFIG_GLOBAL",
            "GIT_CONFIG_SYSTEM",
            "GIT_CONFIG_NOSYSTEM",
        ] {
            buf.push(0xff);
            if let Some(v) = std::env::var_os(key) {
                buf.extend_from_slice(v.as_bytes());
            }
        }
        ignore::gitignore::fnv64_bytes(&buf)
    }

    fn add_watch(ifd: i32, path: &Path, mask: u32) -> io::Result<i32> {
        let cpath = CString::new(path.as_os_str().as_bytes())?;
        let wd = unsafe { libc::inotify_add_watch(ifd, cpath.as_ptr(), mask) };
        if wd < 0 { Err(io::Error::last_os_error()) } else { Ok(wd) }
    }

    /// How many indexed folders one watcher may watch. Older distributions allow 8,192 watches per
    /// user, editors included, so it takes at most half of the quota.
    fn watch_budget() -> usize {
        static BUDGET: OnceLock<usize> = OnceLock::new();
        *BUDGET.get_or_init(|| {
            let quota =
                fs::read_to_string("/proc/sys/fs/inotify/max_user_watches");
            budget_for_quota(quota.ok().and_then(|s| s.trim().parse().ok()))
        })
    }

    fn budget_for_quota(quota: Option<usize>) -> usize {
        quota.map_or(MAX_WATCHED_DIRS, |max| {
            (max / 2).clamp(1_024, MAX_WATCHED_DIRS)
        })
    }

    fn is_missing(err: &io::Error) -> bool {
        matches!(
            err.kind(),
            io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
        )
    }

    fn is_ignore_or_git(name: &[u8]) -> bool {
        matches!(name, b".ignore" | b".rgignore" | b".gitignore" | b".git")
    }

    #[derive(Default, PartialEq, Eq)]
    enum ExternalState {
        /// Something the fingerprint depends on may have changed.
        #[default]
        Unknown,
        /// The fingerprint matched, and nothing it depends on has been touched since.
        Matching,
        /// Some folder cannot be watched, so every request takes the fingerprint again.
        Unwatchable,
    }

    /// Watches on whatever decides the ignore rules from outside the index: ignore files of the folders
    /// above it, git's configuration, and git directories that live elsewhere (linked worktrees).
    #[derive(Default)]
    struct ExternalIgnores {
        state: ExternalState,
        wds: HashSet<i32>,
        names: HashSet<Vec<u8>>,
        armed: HashSet<PathBuf>,
    }

    impl ExternalIgnores {
        /// Watches every folder on the way to `path`, including the ways symlinks take.
        fn arm(
            &mut self,
            ifd: i32,
            path: &Path,
            links_left: u8,
        ) -> Option<()> {
            if !path.is_absolute() {
                return None;
            }
            let mut at = PathBuf::new();
            for part in path.components() {
                let parent = at.clone();
                at.push(part);
                let Component::Normal(name) = part else { continue };
                if !self.armed.insert(at.clone()) {
                    continue;
                }
                self.names.insert(name.as_bytes().to_vec());
                match add_watch(ifd, &parent, DIR_MASK | libc::IN_ONLYDIR) {
                    Ok(wd) => self.wds.insert(wd),
                    // Whatever would create the folder is seen by the watch above it.
                    Err(e) if is_missing(&e) => return Some(()),
                    Err(_) => return None,
                };
                if let Ok(target) = fs::read_link(&at) {
                    self.arm(
                        ifd,
                        &parent.join(target),
                        links_left.checked_sub(1)?,
                    )?;
                }
            }
            Some(())
        }
    }

    /// Every path that decides [`LoadedIndex::matches_live_external_ignores`], as far as it can be told
    /// without reading the files. `None` when a `.git` leads nowhere, as what would mend it is unknown.
    fn external_ignore_paths(
        canon_root: &Path,
        idx: &LoadedIndex,
    ) -> Option<Vec<PathBuf>> {
        let nested = zidx_codec::extract_nested_git_drels(
            idx.ignore_files()
                .iter()
                .filter_map(|ig| idx.str_at(ig.rel_off, ig.rel_len)),
        );
        let above = canon_root.ancestors().map(Path::to_path_buf);
        let mut out = Vec::new();
        for dir in above.chain(nested.iter().map(|rel| canon_root.join(rel))) {
            let repo = ignore::resolve_verified_git_dirs(&dir);
            if repo.is_none() && dir.join(".git").symlink_metadata().is_ok() {
                return None;
            }
            if repo.is_some() || dir == canon_root {
                let git_dir =
                    repo.as_ref().map(|(_, git_dir)| git_dir.as_path());
                let (excludes, includes) =
                    ignore::gitignore::gitconfig_excludes_and_includes_for_repo(git_dir, Some(&dir));
                out.extend(excludes);
                out.extend(includes);
            }
            for git_dir in
                repo.into_iter().flat_map(|(common, own)| [common, own])
            {
                out.extend(
                    [
                        "HEAD",
                        "config",
                        "config.worktree",
                        "commondir",
                        "gitdir",
                        "info/exclude",
                    ]
                    .map(|name| git_dir.join(name)),
                );
            }
            out.extend(
                [".ignore", ".rgignore", ".gitignore", ".git", ".jj"]
                    .map(|name| dir.join(name)),
            );
        }
        let env_path = |key: &str| {
            std::env::var_os(key).filter(|v| !v.is_empty()).map(PathBuf::from)
        };
        let home = env_path("HOME");
        if let Some(config) = env_path("XDG_CONFIG_HOME")
            .or_else(|| home.as_ref().map(|h| h.join(".config")))
        {
            out.extend(
                ["git/ignore", "git/config"].map(|name| config.join(name)),
            );
        }
        if let Some(home) = home {
            out.extend(
                [".gitconfig", ".gitignore", ".gitignore_global"]
                    .map(|name| home.join(name)),
            );
        }
        out.extend(env_path("GIT_CONFIG_GLOBAL"));
        Some(out)
    }

    fn dir_dev_ino(path: &Path) -> Option<(u64, u64)> {
        let m = fs::symlink_metadata(path).ok()?;
        m.is_dir().then_some((m.dev(), m.ino()))
    }

    struct ActiveRepoWatch {
        canon_root: PathBuf,
        root_dev_ino: (u64, u64),
        idx: LoadedIndex,
        inotify_fd: OwnedFd,
        wd_map: HashMap<i32, WatchKind>,
        /// Paths of watched folders that the index does not know.
        new_dirs: HashMap<i32, PathBuf>,
        external: ExternalIgnores,
        env_fp: u64,
        /// Totals of an unfiltered search, taken when the first one asks for them.
        default_totals: OnceCell<Option<Totals>>,
        always_scan_fids: Option<Vec<u32>>,
        hidden_dir_dis: Vec<u32>,
        zidx_stamp: FileIdStamp,
        zidx_file_name: Vec<u8>,
        dirty_dirs: BTreeSet<u32>,
        eval_scratch: zidx_codec::EvalScratch,
        nested_git_accounted: bool,
        ascii_casefold_safe: bool,
        invalidated: bool,
        zidx_replaced: bool,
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
        let built = setup_active_watch(
            canon_root, &cdir, &idx_path, zidx_stamp, idx, &mut stale,
        );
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
        let hardlink_flags =
            HDR_FLAG_NO_MULTI_HARDLINK | HDR_FLAG_BOUNDED_HARDLINKS;
        if (idx.hdr.flags & hardlink_flags) == 0
            || !idx.verify_all_meta_blocks()
            || idx.dirs().len() > watch_budget()
        {
            return None;
        }
        let raw_ifd = unsafe {
            libc::inotify_init1(libc::IN_NONBLOCK | libc::IN_CLOEXEC)
        };
        if raw_ifd < 0 {
            return None;
        }
        let inotify_fd = unsafe { OwnedFd::from_raw_fd(raw_ifd) };
        let cache_wd =
            add_watch(raw_ifd, cdir, CACHE_MASK | libc::IN_DONT_FOLLOW)
                .ok()?;
        let nested_git_accounted = (idx.hdr.flags & HDR_FLAG_HAS_NESTED_GIT)
            == 0
            || idx
                .skipped_dirs()
                .iter()
                .chain(idx.skipped_files().iter())
                .any(|sp| {
                    idx.str_at(sp.off, sp.len)
                        .is_some_and(|s| s.ends_with("/.git"))
                });
        let hidden = idx
            .dirs()
            .iter()
            .enumerate()
            .filter(|(_, d)| d.is_hidden_default());
        let mut watch = ActiveRepoWatch {
            canon_root: canon_root.to_path_buf(),
            root_dev_ino: (0, 0),
            inotify_fd,
            wd_map: HashMap::from([(cache_wd, WatchKind::CacheDir)]),
            new_dirs: HashMap::new(),
            external: ExternalIgnores::default(),
            env_fp: current_ignore_env_fp(),
            default_totals: OnceCell::new(),
            always_scan_fids: idx.bounded_always_scan_fids(512),
            hidden_dir_dis: hidden.map(|(i, _)| i as u32).collect(),
            zidx_stamp,
            zidx_file_name: idx_path.file_name()?.as_bytes().to_vec(),
            dirty_dirs: BTreeSet::new(),
            eval_scratch: Default::default(),
            nested_git_accounted,
            ascii_casefold_safe: idx
                .try_pool()
                .is_some_and(|p| !pool_has_unicode_ascii_casefold(p)),
            invalidated: false,
            zidx_replaced: false,
            idx,
        };
        if let Err(is_stale) = watch.arm_and_compare() {
            *stale = is_stale;
            return None;
        }
        watch.drain_events();
        (!watch.invalidated
            && dir_dev_ino(canon_root) == Some(watch.root_dev_ino)
            && FileIdStamp::from_path(idx_path) == Some(zidx_stamp))
        .then_some(watch)
    }

    impl ActiveRepoWatch {
        /// Watches every indexed folder and compares it with the index; folders with changed or new
        /// entries start out dirty. `Err(true)` means the tree needs a new index first, `Err(false)`
        /// that the system refused a watch (`ENOSPC` once the user's quota is used up). There is no
        /// partial watch: clients then check every folder themselves.
        fn arm_and_compare(&mut self) -> Result<(), bool> {
            #[derive(Default)]
            struct Found {
                watches: Vec<(i32, WatchKind)>,
                dirty: Vec<u32>,
                new_dirs: Vec<(u32, PathBuf)>,
            }
            let (idx, ifd) = (&self.idx, self.inotify_fd.as_raw_fd());
            let root_file = File::open(&self.canon_root).map_err(|_| true)?;
            let root_fd = root_file.as_raw_fd();
            if hides_remote_changes(root_fd) {
                return Err(false);
            }
            let root_meta = root_file.metadata().map_err(|_| true)?;
            let root_dev = root_meta.dev();
            self.root_dev_ino = (root_dev, root_meta.ino());
            let known_ig_rels =
                ignore_stamps_match(idx, root_fd).ok_or(true)?;
            let (dirs, files) = (idx.dirs(), all_files(idx).ok_or(true)?);
            let n_dirty = AtomicUsize::new(0);

            let compare_dir = |di: usize,
                               found: &mut Found|
             -> Result<(), bool> {
                let drec = &dirs[di];
                if drec.is_follow_only() {
                    return Ok(());
                }
                let rel =
                    idx.str_at(drec.rel_off, drec.rel_len()).ok_or(true)?;
                let abs = zidx_vfs::join_rel(&self.canon_root, rel);
                // Watch first, then look: a change in between shows up in at least one of the two.
                let wd = add_watch(ifd, &abs, DIR_MASK | libc::IN_DONT_FOLLOW)
                    .map_err(|e| is_missing(&e))?;
                found.watches.push((wd, WatchKind::IndexedDir(di as u32)));
                let dfd = zidx_vfs::open_indexed_dir_guard(idx, root_fd, drec)
                    .ok_or(true)?;
                let mut st = std::mem::MaybeUninit::<libc::stat>::uninit();
                if unsafe { libc::fstat(dfd.raw(), st.as_mut_ptr()) } != 0 {
                    return Err(true);
                }
                let st = unsafe { st.assume_init_ref() };
                if (st.st_ino as u64) != drec.ino {
                    return Err(true);
                }
                if st.st_dev != root_dev && hides_remote_changes(dfd.raw()) {
                    return Err(false);
                }
                let mut is_dirty = !drec.matches_libc_dir(st);
                if is_dirty {
                    if dir_gained_ignore_or_git(
                        &self.canon_root,
                        rel,
                        dfd.raw(),
                        &known_ig_rels,
                    ) {
                        return Err(true);
                    }
                    let unreadable_name = zidx_vfs::for_each_dir_entry_fd(
                        dfd.raw(),
                        |cname, kind| {
                            let Ok(name) = cname.to_str() else {
                                return ControlFlow::Break(());
                            };
                            if kind == DirEntryKind::Dir
                                && name != ".git"
                                && !is_indexed_or_skipped_dir(
                                    idx,
                                    false,
                                    &child_rel(rel, name),
                                )
                            {
                                found
                                    .new_dirs
                                    .push((di as u32, abs.join(name)));
                            }
                            ControlFlow::Continue(())
                        },
                    );
                    if !matches!(unreadable_name, Ok(None)) {
                        return Err(true);
                    }
                }
                for frec in files_in(files, drec).ok_or(true)? {
                    let name = idx.rec_basename_cstr(frec).ok_or(true)?;
                    // SAFETY: names in the pool are NUL-terminated and `idx` outlives this borrow.
                    let st = zidx_vfs::fstatat_entry(
                        dfd.raw(),
                        unsafe { CStr::from_ptr(name) },
                        false,
                    );
                    is_dirty |= !st.is_some_and(|st| {
                        match st.st_mode & libc::S_IFMT {
                            libc::S_IFLNK => {
                                (frec.flags & FILE_FLAG_SYMLINK) != 0
                            }
                            libc::S_IFREG => {
                                (frec.flags & FILE_FLAG_SYMLINK) == 0
                                    && (st.st_nlink <= 1
                                        || (frec.flags
                                            & FILE_FLAG_MULTI_HARDLINK)
                                            != 0)
                                    && frec.matches_libc_file(&st)
                            }
                            _ => false,
                        }
                    });
                }
                if is_dirty {
                    found.dirty.push(di as u32);
                    if n_dirty.fetch_add(1, Ordering::Relaxed)
                        >= MAX_DIRTY_DIRS
                    {
                        return Err(true);
                    }
                }
                Ok(())
            };

            const DIRS_PER_BATCH: usize = 16;
            let next = AtomicUsize::new(0);
            let (merged, failure) =
                (Mutex::new(Found::default()), Mutex::new(None));
            let n_workers =
                std::thread::available_parallelism().map_or(1, |n| n.get());
            let n_workers = n_workers
                .min(8)
                .min(dirs.len().div_ceil(DIRS_PER_BATCH * 4))
                .max(1);
            zidx_vfs::run_scoped_workers(n_workers, 128 * 1024, || {
                let mut found = Found::default();
                loop {
                    let start =
                        next.fetch_add(DIRS_PER_BATCH, Ordering::Relaxed);
                    if start >= dirs.len() {
                        break;
                    }
                    for di in start..(start + DIRS_PER_BATCH).min(dirs.len()) {
                        if let Err(is_stale) = compare_dir(di, &mut found) {
                            next.store(dirs.len(), Ordering::Relaxed);
                            *failure.lock().unwrap() = Some(is_stale);
                            return;
                        }
                    }
                }
                let mut all = merged.lock().unwrap();
                all.watches.append(&mut found.watches);
                all.dirty.append(&mut found.dirty);
                all.new_dirs.append(&mut found.new_dirs);
            });
            if let Some(is_stale) = failure.into_inner().unwrap() {
                return Err(is_stale);
            }
            let found = merged.into_inner().unwrap();
            self.wd_map.extend(found.watches);
            self.dirty_dirs.extend(found.dirty);

            let git_dir = self.canon_root.join(".git");
            for dir in [git_dir.join("info"), git_dir] {
                if dir.is_dir() {
                    let wd =
                        add_watch(ifd, &dir, DIR_MASK | libc::IN_DONT_FOLLOW)
                            .map_err(|e| is_missing(&e))?;
                    self.wd_map.insert(wd, WatchKind::GitMetaDir);
                }
            }
            // Once more now that every ignore file is watched, for edits made since the first look.
            if ignore_stamps_match(&self.idx, root_fd).is_none()
                || !found
                    .new_dirs
                    .into_iter()
                    .all(|(di, dir)| self.watch_new_tree(di, dir))
                || !self.external_ignores_match()
            {
                return Err(true);
            }
            Ok(())
        }

        /// Watches the folder `top`, which the index does not know, and all folders in it. Whatever
        /// changes in there makes `di`, the indexed folder above, dirty, and clients read the new part
        /// themselves. `false` when it brings ignore rules or a repository along, or gets too big.
        fn watch_new_tree(&mut self, di: u32, top: PathBuf) -> bool {
            let mut pending = vec![top];
            while let Some(dir) = pending.pop() {
                let mask = DIR_MASK | libc::IN_ONLYDIR | libc::IN_DONT_FOLLOW;
                // Watch first, then look, as above. A folder that is gone again was reported as deleted.
                let wd =
                    match add_watch(self.inotify_fd.as_raw_fd(), &dir, mask) {
                        Ok(wd) => wd,
                        Err(e) if is_missing(&e) => continue,
                        Err(_) => return false,
                    };
                self.wd_map.insert(wd, WatchKind::IndexedDir(di));
                let entries = match fs::read_dir(&dir) {
                    Ok(entries) => entries,
                    Err(e) if is_missing(&e) => continue,
                    Err(_) => return false,
                };
                for entry in entries {
                    let Ok(entry) = entry else { return false };
                    if is_ignore_or_git(entry.file_name().as_bytes()) {
                        return false;
                    }
                    if let Ok(ft) = entry.file_type() {
                        if ft.is_dir() {
                            pending.push(entry.path());
                        } else if ft.is_file()
                            && fs::symlink_metadata(entry.path())
                                .is_ok_and(|m| m.is_file() && m.nlink() > 1)
                        {
                            return false;
                        }
                    }
                }
                self.new_dirs.insert(wd, dir);
                if self.new_dirs.len() > MAX_NEW_DIRS {
                    return false;
                }
            }
            true
        }

        /// Classifies `name` created or moved into `wd`/`di`:
        /// - `Some(true)`: regular file with `st_nlink > 1` (hard link).
        /// - `Some(false)`: still exists with a single link (or non-regular).
        /// - `None`: already vanished (`ENOENT`) before `drain_events` inspected it.
        fn classify_new_entry(
            &self,
            wd: i32,
            di: u32,
            name: &[u8],
        ) -> Option<bool> {
            if name.is_empty() || name.contains(&0) {
                return Some(false);
            }
            let dir_path = if let Some(parent) = self.new_dirs.get(&wd) {
                parent.clone()
            } else {
                let Some(drec) = self.idx.dirs().get(di as usize) else {
                    return Some(true);
                };
                let Some(rel) = self.idx.str_at(drec.rel_off, drec.rel_len())
                else {
                    return Some(true);
                };
                zidx_vfs::join_rel(&self.canon_root, rel)
            };
            let full = dir_path.join(OsStr::from_bytes(name));
            let Ok(cpath) = CString::new(full.as_os_str().as_bytes()) else {
                return Some(false);
            };
            zidx_vfs::fstatat_entry(libc::AT_FDCWD, &cpath, false).map(|st| {
                (st.st_mode & libc::S_IFMT) == libc::S_IFREG && st.st_nlink > 1
            })
        }

        /// Handles folder `name` having been created in the folder behind `wd`.
        fn watch_created_dir(
            &mut self,
            wd: i32,
            di: u32,
            name: &[u8],
        ) -> bool {
            let name = OsStr::from_bytes(name);
            if let Some(parent) = self.new_dirs.get(&wd) {
                return self.watch_new_tree(di, parent.join(name));
            }
            let drec = &self.idx.dirs()[di as usize];
            let (Some(rel), Some(name)) =
                (self.idx.str_at(drec.rel_off, drec.rel_len()), name.to_str())
            else {
                return false;
            };
            let created = child_rel(rel, name);
            is_indexed_or_skipped_dir(&self.idx, false, &created)
                || self.watch_new_tree(
                    di,
                    zidx_vfs::join_rel(&self.canon_root, &created),
                )
        }

        /// Whether the ignore rules from outside the index are still those it was built with. Costs
        /// nothing while no file they depend on is touched.
        fn external_ignores_match(&mut self) -> bool {
            if self.external.state == ExternalState::Matching {
                return true;
            }
            self.external.armed.clear();
            // The first round finds what to watch, the second looks again with the watches in place.
            for _ in 0..4 {
                let may_watch =
                    self.external.state != ExternalState::Unwatchable;
                let reads = may_watch
                    .then(ignore::gitignore::WalkIgnoreObserverGuard::start);
                let paths = may_watch
                    .then(|| {
                        external_ignore_paths(&self.canon_root, &self.idx)
                    })
                    .flatten();
                if !self.idx.matches_live_external_ignores(&self.canon_root) {
                    self.invalidated = true;
                    return false;
                }
                let (ifd, armed_before) =
                    (self.inotify_fd.as_raw_fd(), self.external.armed.len());
                let is_watched = paths.is_some_and(|paths| {
                    let read = reads.map(|r| r.snapshot()).unwrap_or_default();
                    paths
                        .into_iter()
                        .chain(read.into_keys())
                        .all(|p| self.external.arm(ifd, &p, 8).is_some())
                });
                if !is_watched {
                    self.external.state = ExternalState::Unwatchable;
                    break;
                }
                if self.external.armed.len() == armed_before {
                    self.external.state = ExternalState::Matching;
                    break;
                }
            }
            true
        }

        fn drain_events(&mut self) {
            let mut buf = [0u64; 1024];
            let raw_buf = unsafe {
                std::slice::from_raw_parts_mut(
                    buf.as_mut_ptr().cast::<u8>(),
                    std::mem::size_of_val(&buf),
                )
            };
            let hdr_sz = std::mem::size_of::<libc::inotify_event>();
            // Tracks files created/moved-in that already vanished (`ENOENT`) by drain time:
            // atomic saves (`rename`) clear the entry on `IN_MOVED_FROM`, whereas transient
            // `link` + `write` + `unlink` leaves it unrenamed (`IN_DELETE`) and invalidates.
            let mut vanished_creations: HashSet<(i32, Box<[u8]>)> =
                HashSet::new();
            loop {
                let n = unsafe {
                    libc::read(
                        self.inotify_fd.as_raw_fd(),
                        raw_buf.as_mut_ptr().cast(),
                        raw_buf.len(),
                    )
                };
                if n <= 0 {
                    break;
                }
                let (n, mut off) = (n as usize, 0usize);
                while off + hdr_sz <= n {
                    let ev = unsafe {
                        std::ptr::read_unaligned(
                            raw_buf
                                .as_ptr()
                                .add(off)
                                .cast::<libc::inotify_event>(),
                        )
                    };
                    let next_off = off + hdr_sz + (ev.len as usize);
                    let name_bytes = if ev.len > 0 && next_off <= n {
                        let raw_name = &raw_buf[(off + hdr_sz)..next_off];
                        &raw_name[..memchr::memchr(0, raw_name)
                            .unwrap_or(raw_name.len())]
                    } else {
                        &[][..]
                    };
                    self.handle_one_event(
                        ev.wd,
                        ev.mask,
                        name_bytes,
                        &mut vanished_creations,
                    );
                    if next_off > n {
                        break;
                    }
                    off = next_off;
                }
            }
            if !vanished_creations.is_empty() {
                self.invalidated = true;
            }
        }

        fn handle_one_event(
            &mut self,
            wd: i32,
            mask: u32,
            name: &[u8],
            vanished_creations: &mut HashSet<(i32, Box<[u8]>)>,
        ) {
            if (mask & (libc::IN_Q_OVERFLOW | libc::IN_UNMOUNT)) != 0 {
                self.invalidated = true;
                return;
            }
            // One folder can be indexed and also lead to an ignore file outside the index.
            if self.external.state == ExternalState::Matching
                && self.external.wds.contains(&wd)
                && (name.is_empty() || self.external.names.contains(name))
            {
                self.external.state = ExternalState::Unknown;
            }
            if (mask & libc::IN_IGNORED) != 0 {
                self.external.wds.remove(&wd);
                match self.wd_map.remove(&wd) {
                    Some(WatchKind::CacheDir) => self.zidx_replaced = true,
                    Some(_) => self.invalidated = true,
                    None => {}
                }
                return;
            }
            let Some(&kind) = self.wd_map.get(&wd) else { return };
            let self_gone =
                (mask & (libc::IN_DELETE_SELF | libc::IN_MOVE_SELF)) != 0;
            match kind {
                WatchKind::CacheDir => {
                    self.zidx_replaced |=
                        self_gone || name == self.zidx_file_name.as_slice();
                }
                WatchKind::GitMetaDir => {
                    self.invalidated |=
                        self_gone || matches!(name, b"exclude" | b"info")
                }
                WatchKind::IndexedDir(di) => {
                    let is_dir_event = |bits: u32| {
                        (mask & libc::IN_ISDIR) != 0 && (mask & bits) != 0
                    };
                    let mut new_hardlink = false;
                    if (mask & libc::IN_ISDIR) == 0 {
                        if (mask & (libc::IN_CREATE | libc::IN_MOVED_TO)) != 0
                        {
                            match self.classify_new_entry(wd, di, name) {
                                Some(true) => new_hardlink = true,
                                Some(false) => {}
                                None => {
                                    vanished_creations
                                        .insert((wd, Box::from(name)));
                                }
                            }
                        }
                        if (mask & libc::IN_MOVED_FROM) != 0
                            && !vanished_creations.is_empty()
                        {
                            vanished_creations.remove(&(wd, Box::from(name)));
                        }
                    }
                    let lost = self_gone
                        || is_ignore_or_git(name)
                        || new_hardlink
                        || is_dir_event(
                            libc::IN_DELETE
                                | libc::IN_MOVED_FROM
                                | libc::IN_MOVED_TO,
                        )
                        || (is_dir_event(libc::IN_CREATE)
                            && !self.watch_created_dir(wd, di, name));
                    self.dirty_dirs.insert(di);
                    self.invalidated |=
                        lost || self.dirty_dirs.len() > MAX_DIRTY_DIRS;
                }
            }
        }

        /// Whether the index alone answers a request over `scope`. `exact` rules out scopes the client
        /// would have to narrow down further.
        fn can_answer(
            &mut self,
            scope: &RequestScope<'_>,
            exact: bool,
            with_totals: bool,
        ) -> bool {
            let (flt, flags) = (&scope.flt, self.idx.hdr.flags);
            if self.invalidated
                || !self.dirty_dirs.is_empty()
                || (exact && (scope.include_hidden || !scope.is_exact()))
                || (flt.pos_names.is_some_and(|names| names.caseless)
                    && !self.ascii_casefold_safe)
                || (flags & (HDR_FLAG_HAD_WALK_ERRORS | HDR_FLAG_HAS_NON_UTF8))
                    != 0
                || !self.idx.verify_multi_hardlink_files()
            {
                return false;
            }
            let knows_nested_git = (flags & HDR_FLAG_HAS_NESTED_GIT) == 0
                || (!scope.include_hidden
                    && (flt.excludes_dot_git()
                        || (scope.glob_whitelist
                            && self.nested_git_accounted)));
            if (scope.include_hidden || scope.type_dotfiles)
                && ((flags & HDR_FLAG_INCLUDES_HIDDEN_FILES) == 0
                    || !knows_nested_git)
            {
                return false;
            }
            if !self.external_ignores_match()
                || (scope.glob_whitelist
                    && glob_touches_skipped_or_hidden_dir(
                        self,
                        scope,
                        !with_totals,
                    ))
            {
                return false;
            }
            scope.sub.is_none_or(|sub| {
                let is_hidden = |d: &DiskDirRec| {
                    d.is_hidden_default() || rel_has_dot_component(sub)
                };
                sub != ".git"
                    && !sub.starts_with(".git/")
                    && find_dir(&self.idx, sub).is_some_and(|d| {
                        !d.is_follow_only()
                            && (scope.include_hidden || !is_hidden(d))
                    })
            })
        }
    }

    fn read_exact_deadline(
        stream: &mut UnixStream,
        mut buf: &mut [u8],
        deadline: Instant,
    ) -> bool {
        while !buf.is_empty() {
            let Some(rem) = deadline.checked_duration_since(Instant::now())
            else {
                return false;
            };
            let _ = stream.set_read_timeout(Some(
                rem.clamp(Duration::from_millis(1), Duration::from_millis(20)),
            ));
            match stream.read(buf) {
                Ok(0) => return false,
                Ok(n) => buf = &mut buf[n..],
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {
                    continue;
                }
                Err(_) => return false,
            }
        }
        true
    }

    /// Brings the watch up to date, or replaces it when its index was. `None` stops the watcher.
    fn refresh_or_reload<'a>(
        canon_root: &Path,
        idx_path: &Path,
        active_slot: &'a mut Option<ActiveRepoWatch>,
        want_csum: Option<u64>,
        only_when_replaced: bool,
    ) -> Option<&'a mut ActiveRepoWatch> {
        let active = active_slot.as_mut()?;
        active.drain_events();
        let root_swapped =
            dir_dev_ino(canon_root) != Some(active.root_dev_ino);
        if root_swapped || !only_when_replaced || active.zidx_replaced {
            let cur_stamp = FileIdStamp::from_path(idx_path)?;
            if !root_swapped
                && cur_stamp == active.zidx_stamp
                && want_csum
                    .is_none_or(|w| w == active.idx.hdr.header_checksum)
            {
                active.zidx_replaced = false;
            } else if root_swapped && cur_stamp == active.zidx_stamp {
                active.invalidated = true;
            } else {
                // Drop old watch (and its inotify fd + index buffers) before building the replacement
                // so reloads never hold two full index snapshots or double watch counts simultaneously.
                *active_slot = None;
                *active_slot = Some(build_active_watch(canon_root)?);
                trim_heap();
            }
        }
        active_slot.as_mut()
    }

    fn trim_heap() {
        #[cfg(target_env = "gnu")]
        unsafe {
            libc::malloc_trim(0);
        }
    }

    struct Request<'q> {
        flags: u8,
        term: u8,
        env_fp: u64,
        /// Goes in front of every listed path.
        disp: &'q str,
        plan: Option<TrigramPlan>,
        scope: RequestScope<'q>,
    }

    impl<'q> Request<'q> {
        fn read(
            stream: &mut UnixStream,
            buf: &'q mut Vec<u8>,
            deadline: Instant,
        ) -> Option<Self> {
            let mut head = [0u8; REQUEST_HEAD];
            if !read_exact_deadline(stream, &mut head, deadline) {
                return None;
            }
            let u64_at = |at: usize| {
                u64::from_le_bytes(head[at..at + 8].try_into().unwrap())
            };
            let part_len = |i: usize| {
                usize::from(u16::from_le_bytes([
                    head[18 + i * 2],
                    head[19 + i * 2],
                ]))
            };
            let lens: [usize; 4] = std::array::from_fn(part_len);
            if lens.iter().any(|&n| n > MAX_REQUEST_PART) {
                return None;
            }
            buf.resize(lens.iter().sum(), 0);
            if !read_exact_deadline(stream, buf, deadline) {
                return None;
            }
            let buf: &'q [u8] = buf;
            let (disp, rest) = buf.split_at(lens[0]);
            let (sub, rest) = rest.split_at(lens[1]);
            let (plan, filter) = rest.split_at(lens[2]);
            let mut at = 0usize;
            let plan = match plan {
                [] => None,
                _ => Some(
                    decode_trigram_plan(plan, &mut at, 0)
                        .filter(|_| at == plan.len())?,
                ),
            };
            let max_fs = Some(u64_at(10)).filter(|&lim| lim != u64::MAX);
            let sub = std::str::from_utf8(sub).ok()?;
            Some(Self {
                flags: head[0],
                term: head[1],
                env_fp: u64_at(2),
                disp: std::str::from_utf8(disp).ok()?,
                plan,
                scope: RequestScope::new(
                    head[0],
                    sub,
                    max_fs,
                    DaemonFilter::decode(filter)?,
                ),
            })
        }

        #[inline]
        fn has(&self, flag: u8) -> bool {
            (self.flags & flag) != 0
        }
    }

    /// Answers one client and returns whether the watcher has to stop.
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
        let stop = match op[0] {
            b'S' => {
                let _ = stream.write_all(&[0u8]);
                return true;
            }
            b'Q' => {
                let mut req = [0u8; 48];
                if !read_exact_deadline(stream, &mut req, req_deadline) {
                    return false;
                }
                *deadline = Instant::now() + idle_dur;
                let want_csum =
                    u64::from_le_bytes(req[..8].try_into().unwrap());
                match refresh_or_reload(
                    canon_root,
                    idx_path,
                    active_slot,
                    Some(want_csum),
                    false,
                ) {
                    Some(active)
                        if want_csum == active.idx.hdr.header_checksum
                            && !active.invalidated =>
                    {
                        resp_buf.clear();
                        if active.dirty_dirs.is_empty() {
                            let verified =
                                req[8..] == active.zidx_stamp.to_le_bytes();
                            resp_buf.push(if verified {
                                STATUS_CLEAN_VERIFIED
                            } else {
                                STATUS_CLEAN
                            });
                        } else {
                            resp_buf.push(STATUS_DIRTY_DIRS);
                            resp_buf.extend_from_slice(
                                &(active.dirty_dirs.len() as u16)
                                    .to_le_bytes(),
                            );
                            resp_buf.extend(
                                active
                                    .dirty_dirs
                                    .iter()
                                    .flat_map(|di| di.to_le_bytes()),
                            );
                        }
                        let _ = stream.write_all(resp_buf);
                        return false;
                    }
                    active => active.is_none_or(|active| active.invalidated),
                }
            }
            op @ (b'E' | b'F') => {
                *deadline = Instant::now() + idle_dur;
                match Request::read(stream, req_buf, req_deadline) {
                    None => false,
                    Some(req) => match refresh_or_reload(
                        canon_root,
                        idx_path,
                        active_slot,
                        None,
                        false,
                    ) {
                        None => true,
                        Some(active) => {
                            if req.env_fp == active.env_fp {
                                if op == b'E'
                                    && eval_direct_plan(active, &req, resp_buf)
                                        .is_some()
                                {
                                    let _ = stream.write_all(resp_buf);
                                    return false;
                                }
                                if op == b'F'
                                    && let Some((listing, len)) =
                                        list_files(active, &req, resp_buf)
                                {
                                    let mut head = [STATUS_FILES_STREAM; 9];
                                    head[1..]
                                        .copy_from_slice(&len.to_le_bytes());
                                    let _ = send_with_file(
                                        stream, &mut head, &listing,
                                    );
                                    return false;
                                }
                            }
                            active.invalidated
                        }
                    },
                }
            }
            _ => false,
        };
        let _ = stream.write_all(&[STATUS_FALLBACK]);
        stop
    }

    #[cold]
    #[inline(never)]
    pub(crate) fn run_watch_daemon_for_root(canon_root: &Path) {
        if canon_root == Path::new("--stop-all") {
            let cdir = cache_dir();
            if crate::telemetry::is_trusted_owner_dir(&cdir) {
                super::stop_all_watchers_in_dir(&cdir);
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
        let Ok(Some(wlock_file)) = zidx_vfs::acquire_or_adopt_flock(
            &watch_lock_path(canon_root),
            false,
        ) else {
            return;
        };
        let Some(first_active) = build_active_watch(canon_root) else {
            return;
        };
        let mut active_slot = Some(first_active);
        trim_heap();

        let sock_path = cdir.join(watch_sock_name(canon_root));
        let tmp_name =
            format!("{}.wsock.t{}", hash_root(canon_root), std::process::id());
        let tmp_sock = cdir.join(&tmp_name);
        let _ = fs::remove_file(&tmp_sock);
        let prev_umask = unsafe { libc::umask(0o177) };
        let bind_res = bind_sock_in_dir(&cdir, &tmp_name);
        unsafe {
            libc::umask(prev_umask);
        }
        let Some(listener) = bind_res else {
            let _ = fs::remove_file(&tmp_sock);
            return;
        };
        let _ =
            fs::set_permissions(&tmp_sock, fs::Permissions::from_mode(0o600));
        let _ = listener.set_nonblocking(true);
        if fs::rename(&tmp_sock, &sock_path).is_err() {
            let _ = fs::remove_file(&tmp_sock);
            return;
        }

        let (idx_path, idle_dur) =
            (index_file_path(canon_root), idle_timeout());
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
            let Some(active_ref) =
                active_slot.as_ref().filter(|a| !a.invalidated)
            else {
                break;
            };
            let rem_ms = deadline.saturating_duration_since(now).as_millis();
            let coalescing = coalesce_until.is_some_and(|t| now < t);
            let poll_inotify = !coalescing;
            let timeout_ms =
                if let Some(ct) = coalesce_until.filter(|&t| now < t) {
                    ct.saturating_duration_since(now)
                        .as_millis()
                        .min(rem_ms)
                        .max(1)
                } else if needs_trim {
                    rem_ms.min(60_000)
                } else {
                    rem_ms.min(libc::c_int::MAX as u128)
                } as libc::c_int;
            let mut pfds = [
                libc::pollfd {
                    fd: listener.as_raw_fd(),
                    events: libc::POLLIN,
                    revents: 0,
                },
                libc::pollfd {
                    fd: active_ref.inotify_fd.as_raw_fd(),
                    events: libc::POLLIN,
                    revents: 0,
                },
            ];
            let nfds: libc::nfds_t = if poll_inotify { 2 } else { 1 };
            let prc =
                unsafe { libc::poll(pfds.as_mut_ptr(), nfds, timeout_ms) };
            if prc < 0 {
                if std::io::Error::last_os_error().raw_os_error()
                    == Some(libc::EINTR)
                {
                    continue;
                }
                break;
            }
            if prc == 0 {
                if coalescing {
                    coalesce_until = None;
                    if refresh_or_reload(
                        canon_root,
                        &idx_path,
                        &mut active_slot,
                        None,
                        true,
                    )
                    .is_none()
                    {
                        break;
                    }
                    continue;
                }
                if needs_trim {
                    let mut trimmed = active_slot
                        .as_mut()
                        .is_some_and(|active| active.eval_scratch.trim());
                    for buf in [&mut req_buf, &mut resp_buf] {
                        if buf.capacity() > 32_768 {
                            *buf = Vec::with_capacity(512);
                            trimmed = true;
                        }
                    }
                    if trimmed {
                        trim_heap();
                    }
                    needs_trim = false;
                }
                continue;
            }
            if poll_inotify && (pfds[1].revents & libc::POLLIN) != 0 {
                if refresh_or_reload(
                    canon_root,
                    &idx_path,
                    &mut active_slot,
                    None,
                    true,
                )
                .is_none()
                {
                    break;
                }
                // Coalesce bursty IN_MODIFY storms for 80 ms without delaying incoming queries.
                coalesce_until =
                    Some(Instant::now() + Duration::from_millis(80));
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

    /// Appends one length-prefixed path to a reply.
    #[inline]
    pub(super) fn push_reply_rel(
        resp: &mut Vec<u8>,
        dir: &str,
        name: &str,
    ) -> Option<()> {
        let sep = if dir.is_empty() { "" } else { "/" };
        resp.extend_from_slice(
            &u16::try_from(dir.len() + sep.len() + name.len())
                .ok()?
                .to_le_bytes(),
        );
        for part in [dir, sep, name] {
            resp.extend_from_slice(part.as_bytes());
        }
        Some(())
    }

    /// Collects `--files` lines in an unnamed in-memory file, 64 KiB at a time. The client gets the open
    /// file and its exact length, so neither side ever holds a listing in its own memory, and a client
    /// that prints slowly does not hold up the watcher.
    struct ListingWriter<'a> {
        prefix: &'a str,
        term: u8,
        stage: &'a mut Vec<u8>,
        out: File,
        written: u64,
        failed: bool,
    }

    impl<'a> ListingWriter<'a> {
        fn new(
            prefix: &'a str,
            term: u8,
            stage: &'a mut Vec<u8>,
        ) -> Option<Self> {
            // Some systems insist on a non-executable file, which kernels before 6.3 do not know.
            let fd =
                [libc::MFD_NOEXEC_SEAL, 0].into_iter().find_map(|noexec| {
                    // glibc before 2.27 has no `memfd_create` to link against.
                    let fd = unsafe {
                        libc::syscall(
                            libc::SYS_memfd_create,
                            c"zrg-files".as_ptr(),
                            libc::MFD_CLOEXEC | noexec,
                        )
                    };
                    (fd >= 0).then_some(fd as libc::c_int)
                })?;
            stage.clear();
            Some(Self {
                prefix,
                term,
                stage,
                out: unsafe { File::from_raw_fd(fd) },
                written: 0,
                failed: false,
            })
        }

        #[inline]
        fn push(&mut self, dir: &str, name: &str) -> bool {
            let sep = if dir.is_empty() { "" } else { "/" };
            for part in [self.prefix, dir, sep, name] {
                self.stage.extend_from_slice(part.as_bytes());
            }
            self.stage.push(self.term);
            self.stage.len() < LISTING_CHUNK_BYTES || self.flush()
        }

        fn flush(&mut self) -> bool {
            self.written += self.stage.len() as u64;
            self.failed |= self.written > MAX_DIRECT_FILES_BYTES
                || self.out.write_all(self.stage).is_err();
            self.stage.clear();
            !self.failed
        }

        fn finish(mut self) -> Option<(File, u64)> {
            self.flush().then_some((self.out, self.written))
        }
    }

    fn list_files(
        active: &mut ActiveRepoWatch,
        req: &Request<'_>,
        stage: &mut Vec<u8>,
    ) -> Option<(File, u64)> {
        let scope = &req.scope;
        if !active.can_answer(scope, true, false) {
            return None;
        }
        let (idx, canon_root) = (&active.idx, active.canon_root.as_path());
        let mut extras = Vec::new();
        if scope.glob_whitelist {
            extras =
                collect_whitelisted_skipped_extras(canon_root, idx, scope)?.0;
        }
        let reverse = req.has(REQ_REVERSE);
        let mut out = ListingWriter::new(req.disp, req.term, stage)?;
        if req.has(REQ_BY_MTIME) {
            let mut stamped = Vec::new();
            scope.visit(idx, |dir, _, frec| {
                checked_name(idx, frec)?;
                stamped.push(CompactStampedFile::new(dir.di, frec, None));
                (stamped.len() <= MAX_DIRECT_MTIME_FILES).then_some(true)
            })?;
            if !extras.is_empty() {
                return None;
            }
            let root = File::open(canon_root).ok()?;
            visit_files_by_time(
                idx,
                root.as_raw_fd(),
                scope.sub,
                1,
                256,
                reverse,
                stamped,
                |dir, name| out.push(dir, name),
            )?;
        } else if req.has(REQ_BY_PATH) {
            let files = all_files(idx)?;
            let mut dirs = Vec::with_capacity(idx.dirs().len());
            for (di, drec) in idx
                .dirs()
                .iter()
                .enumerate()
                .filter(|(_, drec)| drec.num_files > 0)
            {
                if let Some(dir) = scope.dir(idx, di as u32, drec)? {
                    dirs.push((dir.local, dir));
                }
            }
            let by_path = |a: &str, b: &str| {
                let ord = Path::new(a).cmp(Path::new(b));
                if reverse { ord.reverse() } else { ord }
            };
            extras.sort_unstable_by(|a, b| by_path(a, b));
            extras.dedup();
            let mut extras = extras.iter().map(String::as_str).peekable();
            let mut rel = String::new();
            let names_in = |_, dir: ScopedDir<'_>, names: &mut Vec<_>| {
                for frec in files_in(files, &idx.dirs()[dir.di as usize])? {
                    if scope.has_file(idx, &dir, frec)? {
                        names.push(checked_name(idx, frec)?);
                    }
                }
                Some(())
            };
            visit_files_by_path(&mut dirs, reverse, names_in, |dir, name| {
                if extras.peek().is_some() {
                    rel.clear();
                    for part in
                        [dir, if dir.is_empty() { "" } else { "/" }, name]
                    {
                        rel.push_str(part);
                    }
                    while let Some(extra) =
                        extras.next_if(|extra| by_path(extra, &rel).is_lt())
                    {
                        if !out.push("", extra) {
                            return false;
                        }
                    }
                    extras.next_if(|extra| *extra == rel);
                }
                out.push(dir, name)
            })?;
            extras.all(|extra| out.push("", extra));
        } else {
            scope.visit(idx, |dir, _, frec| {
                Some(out.push(dir.local, checked_name(idx, frec)?))
            })?;
            extras.iter().all(|extra| out.push("", extra));
        }
        out.finish()
    }

    fn eval_direct_plan(
        active: &mut ActiveRepoWatch,
        req: &Request<'_>,
        resp: &mut Vec<u8>,
    ) -> Option<()> {
        let (scope, plan) = (&req.scope, req.plan.as_ref()?);
        let want_totals = req.has(REQ_TOTALS);
        if !active.can_answer(scope, want_totals, want_totals) {
            return None;
        }
        let ActiveRepoWatch {
            canon_root,
            idx,
            eval_scratch,
            default_totals,
            always_scan_fids,
            ..
        } = active;
        let (idx, extra_always) = (&*idx, always_scan_fids.as_deref()?);
        if want_totals
            && scope.glob_whitelist
            && skipped_files_brought_back(idx, scope).next().is_some()
        {
            return None;
        }
        let own_totals;
        let totals = if !want_totals {
            None
        } else if scope.is_narrowed() || scope.type_dotfiles {
            own_totals = scope.totals(idx)?;
            Some(&own_totals)
        } else {
            Some(default_totals.get_or_init(|| scope.totals(idx)).as_ref()?)
        };

        let files = all_files(idx)?;
        let (num_files, num_words) = (files.len(), files.len().div_ceil(64));
        let identity_chunks = idx.hdr.num_chunks == idx.hdr.num_files
            && (idx.hdr.flags & HDR_FLAG_IDENTITY_CHUNKS) != 0;
        eval_scratch.trim();
        let eval_res = idx.eval_plan_files_in(
            plan,
            num_files,
            num_words,
            identity_chunks,
            eval_scratch,
        )?;
        let is_all_plan = matches!(eval_res, EvalSet::All);
        if is_all_plan && !scope.is_narrowed() {
            return None;
        }
        let emit_cap = if is_all_plan {
            (num_files / 4)
                .clamp(DIRECT_ALL_CANDIDATE_CAP, DIRECT_EMIT_CANDIDATE_CAP)
        } else {
            DIRECT_EMIT_CANDIDATE_CAP
        };
        if resp.capacity() > 256 * 1024 {
            *resp = Vec::with_capacity(512);
        }
        resp.clear();
        resp.resize(if want_totals { 20 } else { 4 }, 0);
        resp[0] = if want_totals {
            STATUS_SPARSE_JSON
        } else {
            STATUS_SPARSE_CANDIDATES
        };
        let mut matched_count = 0usize;
        let (
            mut emitted_nonbin_files,
            mut emitted_nonbin_bytes,
            mut total_cand_bytes,
        ) = (0u64, 0u64, 0u64);

        // `None` leaves the whole request to the client.
        let mut emit = |dir: &ScopedDir<'_>, fid: usize| -> Option<()> {
            let frec = &files[fid];
            let is_binary = (frec.flags & FILE_FLAG_BINARY_NUL) != 0;
            if (is_binary && !want_totals)
                || !scope.has_file(idx, dir, frec)?
            {
                return Some(());
            }
            total_cand_bytes = total_cand_bytes.saturating_add(frec.size);
            if matched_count >= emit_cap
                || (is_all_plan
                    && total_cand_bytes > MAX_DIRECT_CANDIDATE_BYTES)
            {
                return None;
            }
            push_reply_rel(resp, dir.local, checked_name(idx, frec)?)?;
            matched_count += 1;
            if !is_binary {
                emitted_nonbin_files += 1;
                emitted_nonbin_bytes =
                    emitted_nonbin_bytes.saturating_add(frec.size);
            }
            Some(())
        };

        let extra_fids = extra_always
            .iter()
            .chain(totals.map_or(&[][..], |t| &t.binary_fids[..]))
            .copied();
        let extra_fids = extra_fids.filter(|&fid| (fid as usize) < num_files);
        if let EvalSet::Sparse(mut fids) = eval_res {
            fids.retain(|&fid| (fid as usize) < num_files);
            fids.extend(extra_fids);
            fids.sort_unstable();
            fids.dedup();
            let mut cur_dir: Option<(u32, Option<ScopedDir<'_>>)> = None;
            for fid in fids {
                let di = files[fid as usize].dir_idx;
                if cur_dir.is_none_or(|(cur, _)| cur != di) {
                    cur_dir = Some((
                        di,
                        scope.dir(idx, di, idx.dirs().get(di as usize)?)?,
                    ));
                }
                if let Some((_, Some(dir))) = &cur_dir {
                    emit(dir, fid as usize)?;
                }
            }
        } else {
            let mut bits = if let EvalSet::Bits(bits) = eval_res {
                Some(bits)
            } else {
                None
            };
            if let Some(bits) = &mut bits {
                extra_fids.for_each(|fid| {
                    bits[fid as usize >> 6] |= 1u64 << (fid & 63)
                });
            }
            for (di, drec) in idx.dirs().iter().enumerate() {
                let (f0, f1) = (
                    drec.first_file as usize,
                    (drec.first_file + drec.num_files) as usize,
                );
                if f1 > num_files {
                    return None;
                }
                if f0 == f1
                    || bits.as_ref().is_some_and(|bits| {
                        for_each_set_bit_in_range(bits, f0, f1, |_| false)
                    })
                {
                    continue;
                }
                let Some(dir) = scope.dir(idx, di as u32, drec)? else {
                    continue;
                };
                let all_sent = match &bits {
                    Some(bits) => {
                        for_each_set_bit_in_range(bits, f0, f1, |fid| {
                            emit(&dir, fid).is_some()
                        })
                    }
                    None => (f0..f1).all(|fid| emit(&dir, fid).is_some()),
                };
                if !all_sent {
                    return None;
                }
            }
        }
        if scope.glob_whitelist {
            let (extras, extra_bytes) =
                collect_whitelisted_skipped_extras(canon_root, idx, scope)?;
            matched_count += extras.len();
            if (is_all_plan
                && total_cand_bytes.saturating_add(extra_bytes)
                    > MAX_DIRECT_CANDIDATE_BYTES)
                || matched_count > emit_cap
            {
                return None;
            }
            for local in &extras {
                push_reply_rel(resp, "", local)?;
            }
        }

        let any_eligible = matched_count > 0
            || match totals {
                Some(totals) => totals.files > 0,
                None => !scope.is_exact() || scope.has_any_file(idx)?,
            };
        if let Some(totals) = totals {
            resp[4..12].copy_from_slice(
                &totals
                    .files
                    .saturating_sub(emitted_nonbin_files)
                    .to_le_bytes(),
            );
            resp[12..20].copy_from_slice(
                &totals
                    .bytes
                    .saturating_sub(emitted_nonbin_bytes)
                    .to_le_bytes(),
            );
        }
        resp[1] = u8::from(any_eligible);
        resp[2..4].copy_from_slice(&(matched_count as u16).to_le_bytes());
        Some(())
    }

    #[cfg(test)]
    mod tests {
        #[test]
        fn watch_budget_leaves_half_the_quota() {
            for (quota, budget) in [
                (None, 65_536),
                (Some(0), 1_024),
                (Some(8_192), 4_096),
                (Some(4_194_304), 65_536),
            ] {
                assert_eq!(super::budget_for_quota(quota), budget);
            }
        }
    }
}
