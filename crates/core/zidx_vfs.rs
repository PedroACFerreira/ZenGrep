use std::{
    borrow::Cow,
    collections::HashSet,
    ffi::CStr,
    fs::{self, File},
    io::{self, BufWriter, Read, Seek, SeekFrom, Write},
    path::{Path, PathBuf},
    sync::{Mutex, OnceLock},
    time::Duration,
};
#[cfg(unix)]
use std::{
    ffi::OsStr,
    os::{
        fd::{AsRawFd, FromRawFd, OwnedFd},
        unix::{
            ffi::OsStrExt,
            fs::{
                DirBuilderExt, FileExt, MetadataExt, OpenOptionsExt,
                PermissionsExt,
            },
            process::CommandExt,
        },
    },
    process::{Command, Stdio},
    sync::atomic::{AtomicBool, Ordering},
};

#[cfg(unix)]
use crate::flags::SortModeKind;

#[cfg(windows)]
#[path = "zidx_vfs_win.rs"]
mod zidx_vfs_win;
#[cfg(windows)]
pub(super) use self::zidx_vfs_win::*;

pub(super) fn strip_windows_verbatim_bytes(
    bytes: &[u8],
) -> Option<Cow<'_, [u8]>> {
    let rest = bytes.strip_prefix(br"\\?\")?;
    if rest.len() >= 6 && rest[..4].eq_ignore_ascii_case(b"UNC\\") {
        let tail = &rest[4..];
        let slash = tail.iter().position(|&b| b == b'\\')?;
        let after_srv = &tail[slash + 1..];
        let share_end = after_srv
            .iter()
            .position(|&b| b == b'\\')
            .unwrap_or(after_srv.len());
        let share = &after_srv[..share_end];
        if slash > 0
            && !tail.starts_with(b"\\")
            && !share.is_empty()
            && share != b"."
            && share != b".."
            && 2 + tail.len() < 240
            && !matches!(tail.last(), Some(b' ' | b'.'))
        {
            let mut unc = Vec::with_capacity(2 + tail.len());
            unc.extend_from_slice(br"\\");
            unc.extend_from_slice(tail);
            return Some(Cow::Owned(unc));
        }
        return None;
    }
    if rest.len() < 240
        && rest.get(1) == Some(&b':')
        && rest[0].is_ascii_alphabetic()
        && rest.get(2) == Some(&b'\\')
        && !matches!(rest.last(), Some(b' ' | b'.'))
    {
        return Some(Cow::Borrowed(rest));
    }
    None
}

#[inline]
pub(crate) fn clean_verbatim_path(p: &Path) -> Cow<'_, Path> {
    #[cfg(not(windows))]
    let _ = strip_windows_verbatim_bytes as fn(&[u8]) -> Option<Cow<'_, [u8]>>;
    #[cfg(windows)]
    if let Some(raw) =
        strip_windows_verbatim_bytes(p.as_os_str().as_encoded_bytes())
    {
        let cand: Cow<'_, Path> = match raw {
            Cow::Borrowed(s) => Cow::Borrowed(Path::new(unsafe {
                std::ffi::OsStr::from_encoded_bytes_unchecked(s)
            })),
            Cow::Owned(v) => Cow::Owned(PathBuf::from(unsafe {
                std::ffi::OsString::from_encoded_bytes_unchecked(v)
            })),
        };
        if !ignore::gitignore::is_windows_device_or_pipe_path(&cand) {
            return cand;
        }
    }
    Cow::Borrowed(p)
}

#[inline]
pub(crate) fn canonicalize_clean(p: &Path) -> io::Result<PathBuf> {
    let pb = fs::canonicalize(p)?;
    #[cfg(windows)]
    {
        let cleaned = clean_verbatim_path(&pb);
        if cleaned.as_os_str() != pb.as_os_str() {
            return Ok(cleaned.into_owned());
        }
    }
    Ok(pb)
}

#[inline]
pub(super) fn is_eloop_err(err: &io::Error) -> bool {
    #[cfg(unix)]
    {
        matches!(err.raw_os_error(), Some(libc::ELOOP | libc::ENOTDIR))
    }
    #[cfg(not(unix))]
    {
        let _ = err;
        false
    }
}

use super::{
    DiskDirRec, DiskFileRec, DiskHeader, DiskIgnoreRec, DiskStrSpan,
    DiskTriEntry, FILE_FLAG_ALWAYS_SCAN, FILE_FLAG_MULTI_HARDLINK,
    HDR_FLAG_BOUNDED_HARDLINKS, HDR_FLAG_FOLLOW_READY,
    HDR_FLAG_HAD_WALK_ERRORS, HDR_FLAG_HAS_NESTED_GIT, HDR_FLAG_HAS_NON_UTF8,
    HDR_FLAG_IDENTITY_CHUNKS, HDR_FLAG_NO_ALWAYS_SCAN,
    HDR_FLAG_NO_MULTI_HARDLINK, HDR_SIZE, HEADER_HASHED_PREFIX_BYTES,
    LoadedIndex, MAGIC, MAX_BOUNDED_HARDLINKS, META_CSUM_BLOCK_BYTES,
    POST_LEN_ELIDED, REQUIRED_V8_FLAGS, StatStamp, align8_len,
    compute_header_and_core_checksum, compute_meta_block_csum32,
    compute_posting_csum32, inspect_zidx_header, push_cstr, zidx_codec,
};

fn env_scratch_prefixes() -> &'static [PathBuf] {
    static SCRATCH: std::sync::OnceLock<Box<[PathBuf]>> =
        std::sync::OnceLock::new();
    SCRATCH.get_or_init(|| {
        let mut out = Vec::new();
        for var in ["TMPDIR", "TEMP", "TMP"] {
            let Some(raw) = crate::telemetry::env_non_empty_path(var)
                .filter(|t| t.is_absolute())
            else {
                continue;
            };
            if crate::safety_guard::is_umbrella_dir(&raw) {
                continue;
            }
            let lex =
                clean_verbatim_path(&crate::proc_shared::lexical_clean(&raw))
                    .into_owned();
            if !out.contains(&lex) {
                out.push(lex);
            }
            if let Ok(canon) = fs::canonicalize(&raw)
                && !crate::safety_guard::is_umbrella_dir(&canon)
            {
                let cl = clean_verbatim_path(&canon).into_owned();
                if !out.contains(&cl) {
                    out.push(cl);
                }
            }
        }
        out.into_boxed_slice()
    })
}

/// True for scratch/ephemeral roots (`$TMPDIR`, `%TEMP%`, `%TMP%`, `/tmp`, `/var/tmp`, `~/.cache/...`).
pub(super) fn is_scratch_path(p: &Path) -> bool {
    let clean = clean_verbatim_path(p);
    let p = clean.as_ref();
    crate::proc_shared::is_ram_tmpfs_path(p)
        || p.starts_with("/var/tmp")
        || p.starts_with("/private/var/tmp")
        || p.components().any(|c| c.as_os_str().eq_ignore_ascii_case(".cache"))
        || env_scratch_prefixes().iter().any(|scr| {
            #[cfg(windows)]
            {
                p.starts_with(scr) || {
                    let ps = p.to_string_lossy().to_ascii_lowercase();
                    let ss = scr
                        .to_string_lossy()
                        .trim_end_matches(['/', '\\'])
                        .to_ascii_lowercase();
                    !ss.is_empty()
                        && (ps == ss
                            || ps
                                .strip_prefix(&ss)
                                .is_some_and(|r| r.starts_with(['/', '\\'])))
                }
            }
            #[cfg(not(windows))]
            {
                p.starts_with(scr)
            }
        })
}

#[cfg(target_os = "linux")]
#[inline]
fn is_pseudo_fs_magic(magic: u32) -> bool {
    matches!(
        magic,
        0x0000_9FA0 // PROC_SUPER_MAGIC
            | 0x6265_6572 // SYSFS_MAGIC
            | 0x6462_6720 // DEBUGFS_MAGIC
            | 0x7472_6163 // TRACEFS_MAGIC
            | 0x7363_6673 // SECURITYFS_MAGIC
            | 0x0027_E0EB // CGROUP_SUPER_MAGIC
            | 0x6367_7270 // CGROUP2_SUPER_MAGIC
            | 0x0000_1CD1 // DEVPTS_SUPER_MAGIC
            | 0x6165_676C // PSTOREFS_MAGIC
            | 0xDE5E_81E4 // EFIVARFS_MAGIC
            | 0x6E73_6673 // NSFS_MAGIC
            | 0x4249_4E4D // BINFMTFS_MAGIC
            | 0x6265_6570 // CONFIGFS_MAGIC
            | 0x6573_5543 // FUSE_CTL_SUPER_MAGIC
    )
}

#[cfg(target_os = "linux")]
fn path_has_pseudo_fs_magic(p: &Path) -> bool {
    use std::os::unix::ffi::OsStrExt;
    let Ok(cpath) = std::ffi::CString::new(p.as_os_str().as_bytes()) else {
        return false;
    };
    let mut st = std::mem::MaybeUninit::<libc::statfs>::uninit();
    // SAFETY: `cpath` is NUL-terminated and `st` is only read if `statfs` returns 0.
    unsafe {
        libc::statfs(cpath.as_ptr(), st.as_mut_ptr()) == 0
            && is_pseudo_fs_magic(st.assume_init_ref().f_type as u32)
    }
}

/// True when `p` lies on a kernel pseudo-filesystem (`procfs`, `sysfs`, `devfs`, `tracefs`, `cgroup`, etc.).
pub(crate) fn is_pseudo_fs_root(p: &Path) -> bool {
    #[cfg(unix)]
    {
        if p.starts_with("/proc")
            || p.starts_with("/sys")
            || p.starts_with("/dev")
        {
            return true;
        }
        #[cfg(target_os = "linux")]
        if path_has_pseudo_fs_magic(p) {
            return true;
        }
    }
    #[cfg(not(unix))]
    let _ = p;
    false
}

/// True when a `size == 0` `-L` symlink entry cannot be assumed genuinely 0-byte empty
/// (points to a pseudo-FS file with `st_blocks == 0`, or points outside `canon_root`).
pub(super) fn zero_size_symlink_needs_always_scan(
    full_path: &Path,
    canon_root: &Path,
) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let Ok(md) = fs::metadata(full_path) else {
            return true;
        };
        if md.blocks() == 0 && is_pseudo_fs_root(full_path) {
            return true;
        }
    }
    let Ok(canon_target) = canonicalize_clean(full_path) else {
        return true;
    };
    is_pseudo_fs_root(&canon_target) || !canon_target.starts_with(canon_root)
}

#[inline]
pub(super) fn is_valid_basename(name: &str) -> bool {
    !name.is_empty() && name != "." && name != ".." && !name.contains('/')
}

#[inline]
pub(super) fn push_rel_segments(out: &mut PathBuf, rel: &str) {
    if rel.is_empty() {
        return;
    }
    #[cfg(windows)]
    if rel.as_bytes().contains(&b'/') {
        for seg in rel.split('/') {
            if !seg.is_empty() {
                out.push(seg);
            }
        }
        return;
    }
    out.push(rel);
}

#[inline]
pub(super) fn join_rel(base: &Path, rel: &str) -> PathBuf {
    let mut out = base.to_path_buf();
    push_rel_segments(&mut out, rel);
    out
}

#[inline]
pub(super) fn to_slash_rel(rel: &Path) -> Option<Cow<'_, str>> {
    let s = rel.to_str()?;
    #[cfg(windows)]
    if s.as_bytes().contains(&b'\\') {
        return Some(Cow::Owned(s.replace('\\', "/")));
    }
    Some(Cow::Borrowed(s))
}

#[inline]
pub(super) fn dir_rel_cstr<'a>(
    idx: &'a LoadedIndex,
    drec: &DiskDirRec,
) -> Option<&'a CStr> {
    if drec.rel_len() == 0 {
        Some(c".")
    } else {
        idx.pool_cstr(drec.rel_off, drec.rel_len()).map(|(_, c)| c)
    }
}

#[inline]
pub(super) fn run_scoped_workers<F: Fn() + Sync>(
    n_workers: usize,
    stack_size: usize,
    worker_fn: F,
) {
    run_cloned_workers(n_workers, stack_size, &(), |()| worker_fn());
}

pub(super) fn run_cloned_workers<S: Clone + Send, F: Fn(S) + Sync>(
    n_workers: usize,
    stack_size: usize,
    seed: &S,
    worker_fn: F,
) {
    if n_workers <= 1 {
        worker_fn(seed.clone());
        return;
    }
    std::thread::scope(|s| {
        for _ in 1..n_workers {
            let local_seed = seed.clone();
            let wf = &worker_fn;
            let _ = std::thread::Builder::new()
                .stack_size(stack_size)
                .spawn_scoped(s, move || wf(local_seed));
        }
        worker_fn(seed.clone());
    });
}

/// Unix 64-bit `stat` type (`stat64` on 32-bit glibc Linux so `i686` handles 64-bit inodes and >=2 GiB files).
#[cfg(all(
    target_os = "linux",
    target_env = "gnu",
    target_pointer_width = "32"
))]
pub(super) type UnixStat = libc::stat64;
#[cfg(all(
    unix,
    not(all(
        target_os = "linux",
        target_env = "gnu",
        target_pointer_width = "32"
    ))
))]
pub(super) type UnixStat = libc::stat;

#[cfg(unix)]
#[inline]
pub(super) fn unix_fstat(fd: libc::c_int) -> Option<UnixStat> {
    let mut st = std::mem::MaybeUninit::<UnixStat>::uninit();
    #[cfg(all(
        target_os = "linux",
        target_env = "gnu",
        target_pointer_width = "32"
    ))]
    let rc = unsafe { libc::fstat64(fd, st.as_mut_ptr()) };
    #[cfg(not(all(
        target_os = "linux",
        target_env = "gnu",
        target_pointer_width = "32"
    )))]
    let rc = unsafe { libc::fstat(fd, st.as_mut_ptr()) };
    (rc == 0).then(|| unsafe { st.assume_init() })
}

/// Unix `stat` wrapper matching the cross-OS `VfsStat` interface.
#[cfg(unix)]
#[derive(Clone, Copy)]
pub(super) struct VfsStat(pub(super) UnixStat);

#[cfg(unix)]
impl VfsStat {
    #[inline]
    pub(super) fn is_reg(&self) -> bool {
        (self.0.st_mode & libc::S_IFMT) == libc::S_IFREG
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[inline]
    pub(super) fn is_symlink(&self) -> bool {
        (self.0.st_mode & libc::S_IFMT) == libc::S_IFLNK
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[inline]
    pub(super) fn is_multi_hardlink(&self) -> bool {
        self.is_reg() && self.0.st_nlink > 1
    }

    #[inline]
    pub(super) fn size(&self) -> u64 {
        self.0.st_size.max(0) as u64
    }

    #[inline]
    pub(super) fn sort_ts(&self, kind: SortModeKind) -> (i64, i32) {
        match kind {
            SortModeKind::LastModified => (
                self.0.st_mtime as i64,
                super::stat_mtime_nsec(&self.0) as i32,
            ),
            SortModeKind::LastAccessed => (
                self.0.st_atime as i64,
                super::stat_atime_nsec(&self.0) as i32,
            ),
            SortModeKind::Created | SortModeKind::Path => unreachable!(),
        }
    }

    #[inline]
    pub(super) fn matches_times_ino(
        &self,
        mtime_sec: i64,
        mtime_nsec: i64,
        ctime_sec: i64,
        ctime_nsec: i64,
        ino: u64,
    ) -> bool {
        super::libc_times_ino_match(
            &self.0, mtime_sec, mtime_nsec, ctime_sec, ctime_nsec, ino,
        )
    }
}

#[cfg(unix)]
#[derive(Debug)]
pub(super) struct RootDirHandle(File);

#[cfg(unix)]
pub(super) type RawRootDir<'a> = libc::c_int;

#[cfg(unix)]
impl RootDirHandle {
    #[inline]
    pub(super) fn open(p: &Path) -> io::Result<Self> {
        File::open(p).map(Self)
    }

    #[inline]
    pub(super) fn raw(&self) -> RawRootDir<'_> {
        self.0.as_raw_fd()
    }
}

#[cfg(unix)]
pub(super) type RawDirRef<'a> = libc::c_int;

/// Optional owned directory descriptor exposing `-1` when empty for `*at` syscalls.
#[cfg(unix)]
#[derive(Debug)]
pub(super) struct OwnedDirFd(Option<OwnedFd>);

#[cfg(unix)]
impl OwnedDirFd {
    #[inline]
    pub(super) const fn empty() -> Self {
        Self(None)
    }

    /// Takes ownership of `fd` (negative means empty).
    #[inline]
    pub(super) fn from_raw(fd: libc::c_int) -> Self {
        Self((fd >= 0).then(|| unsafe { OwnedFd::from_raw_fd(fd) }))
    }

    #[inline]
    pub(super) fn raw(&self) -> libc::c_int {
        self.0.as_ref().map_or(-1, AsRawFd::as_raw_fd)
    }

    #[inline]
    pub(super) fn raw_opt(&self) -> Option<RawDirRef<'_>> {
        self.0.as_ref().map(AsRawFd::as_raw_fd)
    }

    #[inline]
    pub(super) fn replace(&mut self, new_fd: libc::c_int) {
        *self = Self::from_raw(new_fd);
    }

    pub(super) fn open_strict_dir(
        abs_dir: &Path,
        allow_symlink: bool,
    ) -> io::Result<Self> {
        let mut oo = fs::OpenOptions::new();
        oo.read(true).custom_flags(
            libc::O_DIRECTORY
                | if allow_symlink { 0 } else { libc::O_NOFOLLOW },
        );
        oo.open(abs_dir).map(|f| Self(Some(OwnedFd::from(f))))
    }

    #[inline]
    pub(super) fn stat_entry_io(
        &self,
        name: &CStr,
        follow_symlink: bool,
    ) -> io::Result<VfsStat> {
        fstatat_dir(self.raw(), name.as_ptr(), follow_symlink).map(VfsStat)
    }

    #[inline]
    pub(super) fn stat_entry(
        &self,
        name: &CStr,
        follow_symlink: bool,
    ) -> Option<VfsStat> {
        self.stat_entry_io(name, follow_symlink).ok()
    }

    pub(super) fn stat_entry_str(
        &self,
        name: &str,
        follow_symlink: bool,
    ) -> Option<VfsStat> {
        if name.contains('\0') {
            return None;
        }
        if name.len() < 256 {
            let mut buf = [0u8; 256];
            buf[..name.len()].copy_from_slice(name.as_bytes());
            let cstr = unsafe {
                CStr::from_bytes_with_nul_unchecked(&buf[..=name.len()])
            };
            self.stat_entry(cstr, follow_symlink)
        } else {
            let cstr = std::ffi::CString::new(name).ok()?;
            self.stat_entry(&cstr, follow_symlink)
        }
    }

    #[inline]
    pub(super) fn matches_dir_stamp(
        &self,
        stamp: &StatStamp,
        _follow_symlink: bool,
    ) -> bool {
        let Some(ref owned) = self.0 else { return false };
        unix_fstat(owned.as_raw_fd()).is_some_and(|st| {
            super::libc_times_ino_match(
                &st,
                stamp.mtime_sec,
                stamp.mtime_nsec,
                stamp.ctime_sec,
                stamp.ctime_nsec,
                stamp.ino,
            )
        })
    }

    #[inline]
    pub(super) fn for_each_entry<R>(
        &self,
        mut on_entry: impl FnMut(
            Result<&str, ()>,
            DirEntryKind,
        ) -> std::ops::ControlFlow<R>,
    ) -> io::Result<Option<R>> {
        for_each_dir_entry_fd(self.raw(), |cname, kind| {
            on_entry(cname.to_str().map_err(|_| ()), kind)
        })
    }

    #[inline]
    pub(super) fn for_each_entry_bytes<R>(
        &self,
        mut on_entry: impl FnMut(&[u8], DirEntryKind) -> std::ops::ControlFlow<R>,
    ) -> io::Result<Option<R>> {
        for_each_dir_entry_fd(self.raw(), |cname, kind| {
            on_entry(cname.to_bytes(), kind)
        })
    }
}

/// Per-worker single-slot `openat(O_DIRECTORY)` cache across contiguous directory slices.
#[cfg(unix)]
pub(super) struct CachedIndexedDirFd {
    dir_idx: u32,
    fd: OwnedDirFd,
    last_errno: libc::c_int,
}

#[cfg(unix)]
impl CachedIndexedDirFd {
    #[inline]
    pub(super) const fn new() -> Self {
        Self { dir_idx: u32::MAX, fd: OwnedDirFd::empty(), last_errno: 0 }
    }

    #[inline]
    pub(super) fn reset(&mut self) {
        self.dir_idx = u32::MAX;
        self.fd.replace(-1);
        self.last_errno = 0;
    }

    #[inline]
    pub(super) fn last_err_is_not_found(&self) -> bool {
        self.last_errno == libc::ENOENT
    }

    pub(super) fn open_dir(
        &mut self,
        root_fd: libc::c_int,
        dir_idx: u32,
        dir_cstr: &CStr,
        drel: &str,
        follow_only: bool,
    ) -> Result<(), Option<io::Error>> {
        if self.dir_idx != dir_idx {
            self.dir_idx = dir_idx;
            let fd = openat_indexed_dir(
                root_fd,
                dir_cstr.as_ptr(),
                drel,
                follow_only,
            );
            self.fd.replace(fd);
            if fd < 0 {
                let err = io::Error::last_os_error();
                self.last_errno = err.raw_os_error().unwrap_or(libc::EIO);
                return Err(Some(err));
            }
            self.last_errno = 0;
        }
        if self.fd.raw() >= 0 { Ok(()) } else { Err(None) }
    }

    #[inline]
    pub(super) fn raw_dir(&self) -> Option<RawDirRef<'_>> {
        self.fd.raw_opt()
    }

    #[inline]
    pub(super) fn check_cached_dir_meta(
        &self,
        root_fd: libc::c_int,
        dir_cstr: &CStr,
        drec: &DiskDirRec,
    ) -> Result<bool, ()> {
        let dir_fd = self.fd.raw();
        let dst = unix_fstat(dir_fd);
        if let Some(ref st) = dst
            && !dir_stat_is_rx(root_fd, dir_cstr.as_ptr(), st)
        {
            return Err(());
        }
        if let Some(ref st) = dst
            && drec.matches_libc_dir(st)
        {
            return Ok(true);
        }
        if unsafe {
            libc::faccessat(root_fd, dir_cstr.as_ptr(), libc::X_OK, 0)
        } != 0
        {
            return Err(());
        }
        Ok(false)
    }

    #[inline]
    pub(super) fn stat_file(
        &mut self,
        name: &CStr,
        follow_symlink: bool,
        _batch_hint: usize,
    ) -> io::Result<VfsStat> {
        fstatat_dir(self.fd.raw(), name.as_ptr(), follow_symlink).map(VfsStat)
    }

    #[inline]
    pub(super) fn open_regular_file(
        &self,
        name: &CStr,
        follow_symlink: bool,
    ) -> io::Result<Option<(File, fs::Metadata)>> {
        openat_regular_file(self.fd.raw(), name.as_ptr(), follow_symlink)
    }
}

/// Single-slot parent directory `openat(O_DIRECTORY)` cache for relative/absolute paths.
#[cfg(unix)]
#[derive(Debug)]
pub(crate) struct ParentDirFd {
    base_fd: libc::c_int,
    parent_bytes: Vec<u8>,
    dir_fd: OwnedDirFd,
    cstr_buf: Vec<u8>,
}

#[cfg(unix)]
impl Default for ParentDirFd {
    fn default() -> Self {
        Self::new(libc::AT_FDCWD)
    }
}

#[cfg(unix)]
impl Clone for ParentDirFd {
    fn clone(&self) -> Self {
        Self::new(self.base_fd)
    }
}

#[cfg(unix)]
impl ParentDirFd {
    pub(crate) fn new(base_fd: libc::c_int) -> Self {
        Self {
            base_fd,
            parent_bytes: Vec::new(),
            dir_fd: OwnedDirFd::empty(),
            cstr_buf: Vec::new(),
        }
    }

    #[inline]
    pub(super) fn from_opt_root(root: Option<RawRootDir<'_>>) -> Self {
        Self::new(root.unwrap_or(-1))
    }

    #[inline]
    fn resolve_base(
        &mut self,
        path: &Path,
        require_slash: bool,
    ) -> Option<(libc::c_int, *const libc::c_char)> {
        let bytes = path.as_os_str().as_bytes();
        if bytes.is_empty() || memchr::memchr(0, bytes).is_some() {
            return None;
        }
        let (dfd, base) = match memchr::memrchr(b'/', bytes) {
            None => {
                if require_slash
                    || bytes == b"."
                    || bytes == b".."
                    || self.base_fd == -1
                {
                    return None;
                }
                (self.base_fd, bytes)
            }
            Some(slash) => {
                let parent =
                    if slash == 0 { &b"/"[..] } else { &bytes[..slash] };
                let base = &bytes[slash + 1..];
                if base.is_empty() || base == b"." || base == b".." {
                    return None;
                }
                if self.dir_fd.raw() < 0
                    || self.parent_bytes.as_slice() != parent
                {
                    self.dir_fd.replace(-1);
                    self.parent_bytes.clear();
                    let root = if parent[0] == b'/' {
                        libc::AT_FDCWD
                    } else {
                        self.base_fd
                    };
                    if root == -1 {
                        return None;
                    }
                    self.cstr_buf.clear();
                    self.cstr_buf.extend_from_slice(parent);
                    self.cstr_buf.push(0);
                    let fd = unsafe {
                        libc::openat(
                            root,
                            self.cstr_buf.as_ptr().cast(),
                            libc::O_RDONLY
                                | libc::O_DIRECTORY
                                | libc::O_CLOEXEC,
                        )
                    };
                    if fd < 0 {
                        return None;
                    }
                    self.dir_fd.replace(fd);
                    self.parent_bytes.extend_from_slice(parent);
                }
                (self.dir_fd.raw(), base)
            }
        };
        self.cstr_buf.clear();
        self.cstr_buf.extend_from_slice(base);
        self.cstr_buf.push(0);
        Some((dfd, self.cstr_buf.as_ptr().cast()))
    }

    #[inline]
    pub(crate) fn fstatat(&mut self, path: &Path) -> Option<UnixStat> {
        let (dfd, base_cptr) = self.resolve_base(path, false)?;
        fstatat_dir(dfd, base_cptr, true).ok()
    }

    #[inline]
    pub(crate) fn stat_sort_ts(
        &mut self,
        path: &Path,
        kind: SortModeKind,
    ) -> Option<(i64, i32)> {
        let bytes = path.as_os_str().as_bytes();
        if bytes == b"."
            || bytes == b".."
            || (self.base_fd < 0 && !bytes.starts_with(b"/"))
        {
            return None;
        }
        self.fstatat(path).map(|st| VfsStat(st).sort_ts(kind))
    }

    #[inline]
    pub(crate) fn open_child(&mut self, path: &Path) -> Option<File> {
        let (dfd, base_cptr) = self.resolve_base(path, true)?;
        openat_regular_file(dfd, base_cptr, true)
            .ok()
            .flatten()
            .map(|(f, _)| f)
    }
}

#[cfg(unix)]
fn compute_cache_dir_os() -> PathBuf {
    for (var, suffix) in [
        ("ZRG_CACHE_DIR", ""),
        ("XDG_CACHE_HOME", "zrg/v2"),
        ("HOME", ".cache/zrg/v2"),
    ] {
        if let Some(pb) = std::env::var_os(var).and_then(|v| {
            crate::proc_shared::normalize_safe_non_tmp_abs_path(Path::new(&v))
        }) {
            return join_rel(&pb, suffix);
        }
    }
    crate::proc_shared::trusted_var_tmp_base().join("v2")
}

/// Resolve the `.zidx` cache directory (`~/.cache/zrg/v2` on Unix, `%LOCALAPPDATA%\zrg\v2` on Windows).
pub(crate) fn cache_dir() -> PathBuf {
    static CACHED: OnceLock<(Option<std::ffi::OsString>, PathBuf)> =
        OnceLock::new();
    let cur_zrg = std::env::var_os("ZRG_CACHE_DIR");
    let (init_zrg, init_dir) =
        CACHED.get_or_init(|| (cur_zrg.clone(), compute_cache_dir_os()));
    if *init_zrg == cur_zrg {
        init_dir.clone()
    } else {
        compute_cache_dir_os()
    }
}

/// Create `dir` (and any `zrg` parent folder) with private owner-only permissions.
pub(super) fn ensure_private_cache_dir(dir: &Path) -> io::Result<()> {
    #[cfg(unix)]
    {
        if let Some(parent) =
            dir.parent().filter(|p| p.file_name() == Some(OsStr::new("zrg")))
        {
            let _ = fs::DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(parent);
            crate::telemetry::lock_down_owned_dir(parent);
        }
        fs::DirBuilder::new().recursive(true).mode(0o700).create(dir)?;
        if !crate::telemetry::lock_down_owned_dir(dir) {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "unsafe or non-owner .zidx cache directory",
            ));
        }
        Ok(())
    }
    #[cfg(windows)]
    {
        ensure_private_cache_dir_os(dir)
    }
}

/// Open/create a private regular cache/lock file without following symlinks.
pub(super) fn open_private_rw_file(
    path: &Path,
    truncate: bool,
) -> io::Result<File> {
    #[cfg(unix)]
    {
        let f = fs::OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(truncate)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(path)?;
        let md = f.metadata()?;
        if !md.is_file() || md.uid() != unsafe { libc::geteuid() } {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "refusing non-regular or non-owner cache file",
            ));
        }
        let _ = f.set_permissions(fs::Permissions::from_mode(0o600));
        Ok(f)
    }
    #[cfg(windows)]
    {
        open_private_rw_file_os(path, truncate)
    }
}

#[inline]
pub(super) fn lock_fd_matches_path(file: &File, lock_path: &Path) -> bool {
    #[cfg(unix)]
    {
        let (Ok(fm), Ok(pm)) =
            (file.metadata(), fs::symlink_metadata(lock_path))
        else {
            return false;
        };
        (fm.dev(), fm.ino()) == (pm.dev(), pm.ino())
    }
    #[cfg(windows)]
    {
        let (Ok(fm), Ok(pm)) = (
            stat_open_file(file),
            zidx_vfs_win::stat_path_os(lock_path, false),
        ) else {
            return false;
        };
        (fm.dev_serial(), fm.to_stamp().ino)
            == (pm.dev_serial(), pm.to_stamp().ino)
    }
}

#[cfg(unix)]
fn open_and_flock_verified(
    lock_path: &Path,
    wait_lock: bool,
) -> io::Result<Option<File>> {
    let op =
        if wait_lock { libc::LOCK_EX } else { libc::LOCK_EX | libc::LOCK_NB };
    for _ in 0..8 {
        let lf = open_private_rw_file(lock_path, false)?;
        if unsafe { libc::flock(lf.as_raw_fd(), op) } != 0 {
            return Ok(None);
        }
        if lock_fd_matches_path(&lf, lock_path) {
            return Ok(Some(lf));
        }
    }
    Ok(None)
}

pub(super) fn try_lock_verified_path(lock_path: &Path) -> Option<File> {
    #[cfg(unix)]
    {
        open_and_flock_verified(lock_path, false).ok().flatten()
    }
    #[cfg(windows)]
    {
        let lf = open_private_rw_file(lock_path, false).ok()?;
        (try_lock_exclusive_file(&lf, false)
            && lock_fd_matches_path(&lf, lock_path))
        .then_some(lf)
    }
}

/// Acquires `flock(LOCK_EX | LOCK_NB)` on `lock_path` and passes an open dup'd descriptor
/// across `exec` (`ZRG_LOCK_FD`) so there is zero unlock gap or duplicate-spawn race.
#[cfg(unix)]
pub(super) fn spawn_holding_flock(
    lock_path: &Path,
    internal_flag: &str,
    canon_root: &Path,
) {
    let Ok(exe) = std::env::current_exe() else { return };
    let _ = ensure_private_cache_dir(&cache_dir());
    let Ok(Some(lf)) = open_and_flock_verified(lock_path, false) else {
        return;
    };
    let dup_raw =
        unsafe { libc::fcntl(lf.as_raw_fd(), libc::F_DUPFD_CLOEXEC, 3) };
    if dup_raw < 0 {
        return;
    }
    let _dup_guard = unsafe { OwnedFd::from_raw_fd(dup_raw) };
    let mut cmd = Command::new(exe);
    cmd.arg(internal_flag)
        .arg(canon_root)
        .env("ZRG_LOCK_FD", dup_raw.to_string())
        .env_remove("RUNNER_TRACKING_ID")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .process_group(0);
    let is_bg_daemon = internal_flag == "--zrg-build-index-internal"
        || internal_flag == "--zrg-watch-internal";
    unsafe {
        cmd.pre_exec(move || {
            let _ = libc::setsid();
            let fl = libc::fcntl(dup_raw, libc::F_GETFD);
            if fl < 0
                || libc::fcntl(dup_raw, libc::F_SETFD, fl & !libc::FD_CLOEXEC)
                    < 0
            {
                return Err(io::Error::last_os_error());
            }
            if is_bg_daemon {
                // Keep background indexers and watchers at true idle CPU/IO priority so
                // foreground searches, builds, and desktop responsiveness take 100% precedence.
                #[cfg(target_os = "macos")]
                {
                    let _ = libc::setpriority(
                        libc::PRIO_DARWIN_PROCESS,
                        0,
                        libc::PRIO_DARWIN_BG,
                    );
                }
                #[cfg(not(target_os = "macos"))]
                {
                    let _ = libc::setpriority(libc::PRIO_PROCESS, 0, 19);
                }
                #[cfg(target_os = "linux")]
                {
                    let mut param: libc::sched_param = std::mem::zeroed();
                    param.sched_priority = 0;
                    if libc::sched_setscheduler(0, libc::SCHED_IDLE, &param)
                        != 0
                    {
                        let _ = libc::sched_setscheduler(
                            0,
                            libc::SCHED_BATCH,
                            &param,
                        );
                    }
                    const IOPRIO_WHO_PROCESS: libc::c_int = 1;
                    const IOPRIO_CLASS_IDLE: libc::c_int = 3 << 13;
                    let _ = libc::syscall(
                        libc::SYS_ioprio_set,
                        IOPRIO_WHO_PROCESS,
                        0,
                        IOPRIO_CLASS_IDLE,
                    );
                }
            }
            Ok(())
        });
    }
    let _ = cmd.spawn();
}

/// Adopts an inherited `ZRG_LOCK_FD` on Unix or acquires an advisory file lock (`flock` / `LockFileEx`).
pub(super) fn acquire_or_adopt_flock(
    lock_path: &Path,
    wait_lock: bool,
) -> io::Result<Option<File>> {
    #[cfg(unix)]
    {
        static ADOPTED_LOCK_FD: AtomicBool = AtomicBool::new(false);
        let flock_op = if wait_lock {
            libc::LOCK_EX
        } else {
            libc::LOCK_EX | libc::LOCK_NB
        };
        if !ADOPTED_LOCK_FD.swap(true, Ordering::AcqRel)
            && let Some(raw_fd) = std::env::var("ZRG_LOCK_FD")
                .ok()
                .and_then(|s| s.trim().parse::<libc::c_int>().ok())
                .filter(|&fd| fd >= 3)
        {
            let fl = unsafe { libc::fcntl(raw_fd, libc::F_GETFD) };
            if fl >= 0 {
                let probe = std::mem::ManuallyDrop::new(unsafe {
                    File::from_raw_fd(raw_fd)
                });
                if lock_fd_matches_path(&probe, lock_path)
                    && probe.metadata().is_ok_and(|m| {
                        m.is_file() && m.uid() == unsafe { libc::geteuid() }
                    })
                {
                    let _ = unsafe {
                        libc::fcntl(
                            raw_fd,
                            libc::F_SETFD,
                            fl | libc::FD_CLOEXEC,
                        )
                    };
                    let adopted = std::mem::ManuallyDrop::into_inner(probe);
                    if unsafe { libc::flock(adopted.as_raw_fd(), flock_op) }
                        != 0
                    {
                        return Ok(None);
                    }
                    if lock_fd_matches_path(&adopted, lock_path) {
                        return Ok(Some(adopted));
                    }
                    drop(adopted);
                }
            }
        }
        open_and_flock_verified(lock_path, wait_lock)
    }
    #[cfg(windows)]
    {
        acquire_or_adopt_flock_os(lock_path, wait_lock)
    }
}

#[derive(Clone, Copy)]
pub(super) struct HashStem([u8; 32]);

impl HashStem {
    #[inline]
    pub(super) fn as_str(&self) -> &str {
        // SAFETY: `hash_root` fills all 32 bytes from `b"0123456789abcdef"`.
        unsafe { std::str::from_utf8_unchecked(&self.0) }
    }
}

impl std::ops::Deref for HashStem {
    type Target = str;
    #[inline]
    fn deref(&self) -> &str {
        self.as_str()
    }
}

impl std::fmt::Display for HashStem {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

pub(super) fn hash_root(canon_root: &Path) -> HashStem {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let canon_root_cow = clean_verbatim_path(canon_root);
    let canon_root = canon_root_cow.as_ref();
    let bytes = canon_root.as_os_str().as_encoded_bytes();
    let mut h2 = 0x84222325cbf29ce4u64;
    for (i, &b) in bytes.iter().enumerate() {
        h2 ^= (b as u64)
            .wrapping_add((i as u64).wrapping_mul(0x9e3779b97f4a7c15));
        h2 = h2.rotate_left(13).wrapping_mul(0xff51afd7ed558ccd);
    }
    let h1 = if let Some(sym_salt) =
        ignore::gitignore::symlink_pwd_cache_salt(canon_root)
    {
        let salt_bytes = sym_salt.as_os_str().as_encoded_bytes();
        let mut full = Vec::with_capacity(bytes.len() + 9 + salt_bytes.len());
        full.extend_from_slice(bytes);
        full.extend_from_slice(b"\0sym_pwd\0");
        full.extend_from_slice(salt_bytes);
        for &b in &full[bytes.len()..] {
            h2 = h2.rotate_left(13).wrapping_mul(0xff51afd7ed558ccd)
                ^ (b as u64);
        }
        ignore::gitignore::fnv64_bytes(&full)
    } else {
        ignore::gitignore::fnv64_bytes(bytes)
    };
    let mut out = [0u8; 32];
    for (i, val) in [(0usize, h1), (16usize, h2)] {
        for j in 0..16 {
            out[i + j] = HEX[((val >> ((15 - j) * 4)) & 0xf) as usize];
        }
    }
    HashStem(out)
}

/// How many digits of `hash_root` a watcher file name keeps; the engine fingerprint follows them.
const WATCH_ROOT_DIGITS: usize = 24;
const ENGINE_FP: &str = env!("ZRG_ENGINE_FP");
/// Everything a watcher leaves in the cache.
const WATCH_EXTS: [&str; 4] = ["wsock", "wfail", "wlock", "wbackoff"];

/// `hash_root` with its last 8 digits replaced by this build's engine fingerprint. It names the
/// watcher's `.wsock` and `.wlock`, so a new `zrg` neither queries a watcher left running by an
/// older engine nor waits for its lock; the old one idles out by itself.
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub(super) fn watch_stem(canon_root: &Path) -> HashStem {
    let mut stem = hash_root(canon_root);
    stem.0[WATCH_ROOT_DIGITS..].copy_from_slice(ENGINE_FP.as_bytes());
    stem
}

#[inline]
pub(super) fn cache_artifact_path(
    dir: &Path,
    stem: &str,
    ext: &str,
) -> PathBuf {
    let mut os = dir.as_os_str().to_os_string();
    let has_sep = os
        .as_encoded_bytes()
        .last()
        .is_some_and(|b| *b == b'/' || (cfg!(windows) && *b == b'\\'));
    os.reserve(usize::from(!has_sep) + stem.len() + 1 + ext.len());
    if !has_sep {
        os.push(std::path::MAIN_SEPARATOR_STR);
    }
    os.push(stem);
    os.push(".");
    os.push(ext);
    PathBuf::from(os)
}

#[inline]
pub(super) fn tmp_artifact_path(dir: &Path, stem: &str, ext: &str) -> PathBuf {
    dir.join(format!("{stem}.{ext}.tmp.{}", std::process::id()))
}

pub(super) fn index_file_path(canon_root: &Path) -> PathBuf {
    cache_artifact_path(&cache_dir(), &hash_root(canon_root), "zidx")
}

pub(super) fn lock_file_path(canon_root: &Path) -> PathBuf {
    cache_artifact_path(&cache_dir(), &hash_root(canon_root), "lock")
}

#[inline]
pub(super) fn is_hex32_stem(s: &str) -> bool {
    s.len() == 32 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

#[inline]
pub(super) fn has_hex32_ext(name: &str, suffix: &str) -> bool {
    name.strip_suffix(suffix).is_some_and(is_hex32_stem)
}

pub(super) fn is_zrg_cache_artifact_name(name: &str) -> bool {
    if [
        ".zidx",
        ".lock",
        ".wlock",
        ".wsock",
        ".wfail",
        ".wbackoff",
        ".err_dirs",
    ]
    .into_iter()
    .any(|ext| has_hex32_ext(name, ext))
    {
        return true;
    }
    [
        ".zidx.tmp.",
        ".zidx.old.",
        ".err_dirs.tmp.",
        ".err_dirs.old.",
        ".wsock.t",
        ".wt",
    ]
    .into_iter()
    .find_map(|sep| name.split_once(sep))
    .is_some_and(|(stem, pid)| {
        is_hex32_stem(stem)
            && !pid.is_empty()
            && pid.bytes().all(|b| b.is_ascii_digit() || b == b'.')
    })
}

/// Open a regular file owned by `geteuid()` without following symlinks or blocking on FIFOs.
pub(crate) fn open_verified_owner_regular(
    path: &Path,
) -> Option<(File, fs::Metadata)> {
    #[cfg(unix)]
    {
        // Only `record_index_use` may move an index's access time, not `prune_cache` reading its header.
        // `O_NOATIME` needs file ownership, which is checked below anyway.
        #[cfg(target_os = "linux")]
        const FLAGS: libc::c_int =
            libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_NOATIME;
        #[cfg(not(target_os = "linux"))]
        const FLAGS: libc::c_int = libc::O_NOFOLLOW | libc::O_NONBLOCK;
        let f = fs::OpenOptions::new()
            .read(true)
            .custom_flags(FLAGS)
            .open(path)
            .ok()?;
        let m = f.metadata().ok()?;
        (m.is_file() && m.uid() == unsafe { libc::geteuid() })
            .then_some((f, m))
    }
    #[cfg(windows)]
    {
        open_verified_owner_regular_os(path)
    }
}

pub(super) fn open_verified_zidx_file(idx_path: &Path) -> Option<(File, u64)> {
    let (f, m) = open_verified_owner_regular(idx_path)?;
    Some((f, m.len()))
}

fn read_bounded_owner_regular_raw(
    path: &Path,
    max_bytes: u64,
    require_exact_len: bool,
) -> Option<(Vec<u8>, fs::Metadata, StatStamp)> {
    let (mut f, m) = open_verified_owner_regular(path)?;
    if m.len() == 0 || m.len() > max_bytes {
        return None;
    }
    let stamp =
        StatStamp::from_file(&f).unwrap_or_else(|| StatStamp::from_meta(&m));
    let expected = usize::try_from(m.len()).ok()?;
    let limit =
        if require_exact_len { (expected as u64) + 1 } else { max_bytes + 1 };
    let mut buf = Vec::with_capacity(expected);
    (&mut f).take(limit).read_to_end(&mut buf).ok()?;
    let len_ok = if require_exact_len {
        buf.len() == expected
    } else {
        !buf.is_empty() && (buf.len() as u64) <= max_bytes
    };
    len_ok.then_some((buf, m, stamp))
}

pub(super) fn read_bounded_owner_regular_bytes(
    path: &Path,
    max_bytes: u64,
) -> Option<(Vec<u8>, StatStamp)> {
    let (buf, _, stamp) =
        read_bounded_owner_regular_raw(path, max_bytes, true)?;
    Some((buf, stamp))
}

pub(super) fn read_bounded_owner_regular_string(
    path: &Path,
    max_bytes: u64,
) -> Option<(String, u64, u64)> {
    let (buf, m, stamp) =
        read_bounded_owner_regular_raw(path, max_bytes, false)?;
    #[cfg(unix)]
    let (dev, ino) = (m.dev(), stamp.ino);
    #[cfg(not(unix))]
    let (dev, ino) = {
        let _ = m;
        (0, stamp.ino)
    };
    Some((String::from_utf8(buf).ok()?, dev, ino))
}

#[inline]
pub(super) fn read_exact_at_file(
    file: &File,
    dst: &mut [u8],
    abs_off: u64,
) -> io::Result<()> {
    let filled = read_at_full(file, dst, abs_off)?;
    if filled == dst.len() {
        Ok(())
    } else {
        Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "failed to fill whole buffer",
        ))
    }
}

pub(super) fn pread_u32_vec(
    file: &File,
    file_len: u64,
    abs_off: u64,
    count: usize,
) -> Option<Vec<u32>> {
    if count == 0 {
        return Some(Vec::new());
    }
    let byte_len = count.checked_mul(std::mem::size_of::<u32>())?;
    if abs_off.checked_add(byte_len as u64)? > file_len {
        return None;
    }
    let mut out = vec![0u32; count];
    // SAFETY: `out` has `count` initialized `u32` elements (`byte_len` bytes), and all bit
    // patterns are valid for `u32`.
    let raw = unsafe {
        std::slice::from_raw_parts_mut(out.as_mut_ptr().cast::<u8>(), byte_len)
    };
    read_exact_at_file(file, raw, abs_off).ok()?;
    Some(out)
}

pub(crate) fn read_at_full(
    file: &File,
    dst: &mut [u8],
    abs_off: u64,
) -> io::Result<usize> {
    #[cfg(unix)]
    {
        let mut filled = 0usize;
        while filled < dst.len() {
            match file.read_at(&mut dst[filled..], abs_off + filled as u64) {
                Ok(0) => break,
                Ok(n) => filled += n,
                Err(ref e) if e.kind() == io::ErrorKind::Interrupted => {
                    continue;
                }
                Err(e) => return Err(e),
            }
        }
        Ok(filled)
    }
    #[cfg(windows)]
    {
        read_at_full_os(file, dst, abs_off)
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum DirEntryKind {
    Regular,
    Dir,
    Symlink,
    #[cfg_attr(windows, allow(dead_code))]
    Other,
}

#[cfg(unix)]
#[inline]
unsafe fn errno_ptr() -> *mut libc::c_int {
    #[cfg(any(target_os = "linux", target_os = "hurd"))]
    unsafe {
        libc::__errno_location()
    }
    #[cfg(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "dragonfly",
    ))]
    unsafe {
        libc::__error()
    }
    #[cfg(any(target_os = "solaris", target_os = "illumos"))]
    unsafe {
        libc::___errno()
    }
    #[cfg(target_os = "aix")]
    unsafe {
        libc::_Errno()
    }
    #[cfg(not(any(
        target_os = "linux",
        target_os = "hurd",
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "dragonfly",
        target_os = "solaris",
        target_os = "illumos",
        target_os = "aix",
    )))]
    unsafe {
        libc::__errno()
    }
}

/// WHY: Rejects symlinks in EVERY path component (`openat2(RESOLVE_NO_SYMLINKS)` on Linux;
/// component-by-component `O_NOFOLLOW` fallback elsewhere) to prevent mid-query symlink swaps.
#[cfg(unix)]
pub(super) fn openat_no_symlinks(
    dfd: libc::c_int,
    rel_cptr: *const libc::c_char,
    rel_str: &str,
    flags: libc::c_int,
) -> libc::c_int {
    let flags_nf = flags | libc::O_NOFOLLOW | libc::O_CLOEXEC;
    if rel_str.is_empty() || rel_str == "." {
        return unsafe { libc::openat(dfd, c".".as_ptr(), flags_nf) };
    }
    #[cfg(target_os = "linux")]
    {
        #[repr(C)]
        struct OpenHow {
            flags: u64,
            mode: u64,
            resolve: u64,
        }
        let how = OpenHow {
            flags: u64::from(flags_nf as libc::c_uint),
            mode: 0,
            resolve: 0x04 | 0x08, // RESOLVE_NO_SYMLINKS | RESOLVE_BENEATH
        };
        let rc = unsafe {
            libc::syscall(
                libc::SYS_openat2,
                dfd,
                rel_cptr,
                &how as *const OpenHow,
                std::mem::size_of::<OpenHow>(),
            )
        };
        if rc >= 0 {
            return rc as libc::c_int;
        }
        if !matches!(
            io::Error::last_os_error().raw_os_error(),
            Some(libc::ENOSYS | libc::EPERM)
        ) {
            return -1;
        }
    }
    if !rel_str.contains('/') {
        return unsafe { libc::openat(dfd, rel_cptr, flags_nf) };
    }
    let dir_flags = libc::O_RDONLY
        | libc::O_DIRECTORY
        | libc::O_NOFOLLOW
        | libc::O_CLOEXEC;
    let (mut cur_fd, mut owns_cur) = (dfd, false);
    let mut seg_buf = Vec::with_capacity(128);
    let mut parts = rel_str.split('/').peekable();
    while let Some(seg) = parts.next() {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." || seg.as_bytes().contains(&0) {
            if owns_cur {
                unsafe { libc::close(cur_fd) };
            }
            unsafe { *errno_ptr() = libc::EACCES };
            return -1;
        }
        seg_buf.clear();
        seg_buf.extend_from_slice(seg.as_bytes());
        seg_buf.push(0);
        let is_last = parts.peek().is_none();
        let next_fd = unsafe {
            libc::openat(
                cur_fd,
                seg_buf.as_ptr().cast(),
                if is_last { flags_nf } else { dir_flags },
            )
        };
        let saved_errno =
            io::Error::last_os_error().raw_os_error().unwrap_or(libc::ENOENT);
        if owns_cur {
            unsafe { libc::close(cur_fd) };
        }
        if next_fd < 0 {
            unsafe { *errno_ptr() = saved_errno };
            return -1;
        }
        if is_last {
            return next_fd;
        }
        cur_fd = next_fd;
        owns_cur = true;
    }
    if owns_cur {
        cur_fd
    } else {
        unsafe { libc::openat(dfd, c".".as_ptr(), flags_nf) }
    }
}

#[cfg(unix)]
fn openat_no_symlinks_str(
    dfd: libc::c_int,
    rel_str: &str,
    flags: libc::c_int,
) -> libc::c_int {
    let bytes = rel_str.as_bytes();
    if memchr::memchr(0, bytes).is_some() {
        unsafe { *errno_ptr() = libc::EINVAL };
        return -1;
    }
    if bytes.len() < 512 {
        let mut sbuf = [0u8; 512];
        sbuf[..bytes.len()].copy_from_slice(bytes);
        openat_no_symlinks(dfd, sbuf.as_ptr().cast(), rel_str, flags)
    } else {
        let mut cbuf = Vec::with_capacity(bytes.len() + 1);
        cbuf.extend_from_slice(bytes);
        cbuf.push(0);
        openat_no_symlinks(dfd, cbuf.as_ptr().cast(), rel_str, flags)
    }
}

#[cfg(unix)]
#[inline]
pub(super) fn openat_indexed_dir(
    root_fd: libc::c_int,
    dir_cptr: *const libc::c_char,
    drel: &str,
    follow_only: bool,
) -> libc::c_int {
    if follow_only {
        unsafe {
            libc::openat(
                root_fd,
                dir_cptr,
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
            )
        }
    } else {
        openat_no_symlinks(
            root_fd,
            dir_cptr,
            drel,
            libc::O_RDONLY
                | libc::O_DIRECTORY
                | libc::O_NOFOLLOW
                | libc::O_CLOEXEC,
        )
    }
}

#[cfg(unix)]
#[inline]
pub(super) fn open_indexed_dir_owned(
    root_fd: libc::c_int,
    dir_cstr: &CStr,
    drel: &str,
    follow_only: bool,
) -> io::Result<OwnedDirFd> {
    let raw =
        openat_indexed_dir(root_fd, dir_cstr.as_ptr(), drel, follow_only);
    if raw >= 0 {
        Ok(OwnedDirFd::from_raw(raw))
    } else {
        Err(io::Error::last_os_error())
    }
}

#[cfg(unix)]
#[inline]
pub(super) fn open_indexed_dir_result(
    idx: &LoadedIndex,
    root_fd: libc::c_int,
    drec: &DiskDirRec,
) -> io::Result<OwnedDirFd> {
    let drel = idx
        .str_at(drec.rel_off, drec.rel_len())
        .ok_or_else(|| io::Error::from(io::ErrorKind::InvalidData))?;
    let dir_cstr = dir_rel_cstr(idx, drec)
        .ok_or_else(|| io::Error::from(io::ErrorKind::InvalidData))?;
    open_indexed_dir_owned(root_fd, dir_cstr, drel, drec.is_follow_only())
}

#[cfg(unix)]
#[inline]
pub(super) fn open_indexed_dir_guard(
    idx: &LoadedIndex,
    root_fd: libc::c_int,
    drec: &DiskDirRec,
) -> Option<OwnedDirFd> {
    open_indexed_dir_result(idx, root_fd, drec).ok()
}

#[cfg(unix)]
#[inline]
pub(super) fn fstatat_dir(
    root_fd: libc::c_int,
    dir_cptr: *const libc::c_char,
    follow_only: bool,
) -> io::Result<UnixStat> {
    let mut st = std::mem::MaybeUninit::<UnixStat>::uninit();
    let flags = if follow_only { 0 } else { libc::AT_SYMLINK_NOFOLLOW };
    #[cfg(all(
        target_os = "linux",
        target_env = "gnu",
        target_pointer_width = "32"
    ))]
    let rc =
        unsafe { libc::fstatat64(root_fd, dir_cptr, st.as_mut_ptr(), flags) };
    #[cfg(not(all(
        target_os = "linux",
        target_env = "gnu",
        target_pointer_width = "32"
    )))]
    let rc =
        unsafe { libc::fstatat(root_fd, dir_cptr, st.as_mut_ptr(), flags) };
    if rc == 0 {
        Ok(unsafe { st.assume_init() })
    } else {
        Err(io::Error::last_os_error())
    }
}

#[cfg(unix)]
#[inline]
pub(super) fn stat_root_dir(
    root_fd: libc::c_int,
    dir_cstr: &CStr,
    _drel: &str,
    follow_only: bool,
) -> io::Result<VfsStat> {
    fstatat_dir(root_fd, dir_cstr.as_ptr(), follow_only).map(VfsStat)
}

#[cfg(unix)]
#[inline]
pub(super) fn root_dir_stat_is_rx(
    root_fd: libc::c_int,
    dir_cstr: &CStr,
    st: &VfsStat,
) -> bool {
    dir_stat_is_rx(root_fd, dir_cstr.as_ptr(), &st.0)
}

#[cfg(unix)]
#[inline]
pub(super) fn stat_root_rel(
    root_fd: libc::c_int,
    rel_cstr: &CStr,
    _rel_s: &str,
    follow_symlink: bool,
) -> io::Result<VfsStat> {
    fstatat_dir(root_fd, rel_cstr.as_ptr(), follow_symlink).map(VfsStat)
}

#[cfg(unix)]
#[inline]
pub(super) fn raw_dir_has_entry(
    dir_fd: libc::c_int,
    name: &CStr,
    follow_symlink: bool,
) -> bool {
    fstatat_entry(dir_fd, name, follow_symlink).is_some()
}

#[cfg(unix)]
#[inline]
pub(super) fn raw_dir_has_regular_file(
    dir_fd: libc::c_int,
    name: &CStr,
) -> bool {
    fstatat_entry(dir_fd, name, true)
        .is_some_and(|st| (st.st_mode & libc::S_IFMT) == libc::S_IFREG)
}

#[cfg(unix)]
#[inline]
pub(super) fn fstatat_entry(
    dir_fd: libc::c_int,
    cname: &std::ffi::CStr,
    follow_symlink: bool,
) -> Option<UnixStat> {
    fstatat_dir(dir_fd, cname.as_ptr(), follow_symlink).ok()
}

#[cfg(unix)]
#[inline]
fn dir_entry_kind(
    dir_fd: libc::c_int,
    cname: &std::ffi::CStr,
    d_type: u8,
) -> io::Result<DirEntryKind> {
    Ok(match d_type {
        libc::DT_REG => DirEntryKind::Regular,
        libc::DT_DIR => DirEntryKind::Dir,
        libc::DT_LNK => DirEntryKind::Symlink,
        libc::DT_UNKNOWN => {
            let st = fstatat_entry(dir_fd, cname, false)
                .ok_or_else(io::Error::last_os_error)?;
            match st.st_mode & libc::S_IFMT {
                libc::S_IFREG => DirEntryKind::Regular,
                libc::S_IFDIR => DirEntryKind::Dir,
                libc::S_IFLNK => DirEntryKind::Symlink,
                _ => DirEntryKind::Other,
            }
        }
        _ => DirEntryKind::Other,
    })
}

/// Iterates an already-verified directory descriptor without re-resolving its path, which closes
/// TOCTOU symlink windows. Rewinds `dir_fd` first, so no other thread may be reading it.
///
/// Calls `getdents64` directly: `fdopendir` would add a `dup`, a 32 KiB allocation, and a `close`
/// for every directory.
#[cfg(target_os = "linux")]
pub(super) fn for_each_dir_entry_fd<R>(
    dir_fd: libc::c_int,
    mut on_entry: impl FnMut(
        &std::ffi::CStr,
        DirEntryKind,
    ) -> std::ops::ControlFlow<R>,
) -> io::Result<Option<R>> {
    use std::{cell::Cell, mem::offset_of};
    const BUF_WORDS: usize = (32 << 10) / 8;
    const NAME_AT: usize = offset_of!(libc::dirent64, d_name);
    thread_local! {
        // On the heap because some workers run on 64 KiB stacks, which also hold their TLS block.
        // Taken while in use, so a nested call gets its own.
        static SPARE: Cell<Vec<u64>> = const { Cell::new(Vec::new()) };
    }
    if unsafe { libc::lseek(dir_fd, 0, libc::SEEK_SET) } < 0 {
        return Err(io::Error::last_os_error());
    }
    let mut buf = SPARE.take();
    buf.resize(BUF_WORDS, 0);
    let result = 'read: loop {
        // SAFETY: the kernel writes at most `BUF_WORDS * 8` bytes into `buf`.
        let n = unsafe {
            libc::syscall(
                libc::SYS_getdents64,
                dir_fd,
                buf.as_mut_ptr(),
                BUF_WORDS * 8,
            )
        };
        if n < 0 {
            let err = io::Error::last_os_error();
            match err.raw_os_error() {
                Some(libc::EINTR) => continue,
                // The directory was removed while open. `readdir` calls that the end, too.
                Some(libc::ENOENT) => break Ok(None),
                _ => break Err(err),
            }
        }
        if n == 0 {
            break Ok(None);
        }
        // SAFETY: `buf` is initialized and `n` bytes of it were just filled.
        let mut rest = unsafe {
            std::slice::from_raw_parts(buf.as_ptr().cast::<u8>(), n as usize)
        };
        while !rest.is_empty() {
            let entry = rest
                .get(offset_of!(libc::dirent64, d_reclen)..)
                .and_then(|r| r.first_chunk::<2>())
                .and_then(|len| {
                    rest.split_at_checked(u16::from_ne_bytes(*len).into())
                })
                .and_then(|(rec, tail)| {
                    let name = rec.get(NAME_AT..)?;
                    let name =
                        std::ffi::CStr::from_bytes_until_nul(name).ok()?;
                    let d_type = rec[offset_of!(libc::dirent64, d_type)];
                    Some((name, d_type, tail))
                });
            let Some((cname, d_type, tail)) = entry else {
                break 'read Err(io::ErrorKind::InvalidData.into());
            };
            rest = tail;
            if matches!(cname.to_bytes(), b"." | b"..") {
                continue;
            }
            let kind = match dir_entry_kind(dir_fd, cname, d_type) {
                Ok(kind) => kind,
                Err(err) => break 'read Err(err),
            };
            if let std::ops::ControlFlow::Break(val) = on_entry(cname, kind) {
                break 'read Ok(Some(val));
            }
        }
    };
    SPARE.set(buf);
    result
}

/// Iterates an already-verified directory descriptor via `fdopendir` + `readdir` without
/// re-resolving path strings (closing TOCTOU symlink windows and per-entry `ReadDir` allocs).
#[cfg(all(unix, not(target_os = "linux")))]
pub(super) fn for_each_dir_entry_fd<R>(
    dir_fd: libc::c_int,
    mut on_entry: impl FnMut(
        &std::ffi::CStr,
        DirEntryKind,
    ) -> std::ops::ControlFlow<R>,
) -> io::Result<Option<R>> {
    struct DirGuard(*mut libc::DIR);
    impl Drop for DirGuard {
        fn drop(&mut self) {
            unsafe { libc::closedir(self.0) };
        }
    }
    let dup_fd = unsafe { libc::fcntl(dir_fd, libc::F_DUPFD_CLOEXEC, 0) };
    if dup_fd < 0 {
        return Err(io::Error::last_os_error());
    }
    let dirp = unsafe { libc::fdopendir(dup_fd) };
    if dirp.is_null() {
        let err = io::Error::last_os_error();
        unsafe { libc::close(dup_fd) };
        return Err(err);
    }
    let _guard = DirGuard(dirp);
    unsafe { libc::rewinddir(dirp) };
    loop {
        unsafe { *errno_ptr() = 0 };
        let ent = unsafe { libc::readdir(dirp) };
        if ent.is_null() {
            let err = unsafe { *errno_ptr() };
            return if err == 0 {
                Ok(None)
            } else {
                Err(io::Error::from_raw_os_error(err))
            };
        }
        let cname =
            unsafe { std::ffi::CStr::from_ptr((*ent).d_name.as_ptr()) };
        if matches!(cname.to_bytes(), b"." | b"..") {
            continue;
        }
        #[cfg(any(
            target_os = "solaris",
            target_os = "illumos",
            target_os = "aix",
            target_os = "haiku",
        ))]
        let raw_dtype = libc::DT_UNKNOWN;
        #[cfg(not(any(
            target_os = "solaris",
            target_os = "illumos",
            target_os = "aix",
            target_os = "haiku",
        )))]
        let raw_dtype = unsafe { (*ent).d_type };
        let kind = dir_entry_kind(dir_fd, cname, raw_dtype)?;
        if let std::ops::ControlFlow::Break(val) = on_entry(cname, kind) {
            return Ok(Some(val));
        }
    }
}

/// WHY: Fast-paths owner `0o500` bits when owned by our effective UID and falls back to
/// `faccessat(AT_EACCESS)` for foreign-owned, group/other, or ACL-governed directories.
#[cfg(unix)]
#[inline]
pub(super) fn dir_stat_is_rx(
    root_fd: libc::c_int,
    dir_cptr: *const libc::c_char,
    st: &UnixStat,
) -> bool {
    #[cfg(target_os = "android")]
    const ACCESS_FLAGS: libc::c_int = 0;
    #[cfg(not(target_os = "android"))]
    const ACCESS_FLAGS: libc::c_int = libc::AT_EACCESS;
    (st.st_mode & libc::S_IFMT) == libc::S_IFDIR
        && ((st.st_uid == unsafe { libc::geteuid() }
            && (st.st_mode & 0o500) == 0o500)
            || unsafe {
                libc::faccessat(
                    root_fd,
                    dir_cptr,
                    libc::R_OK | libc::X_OK,
                    ACCESS_FLAGS,
                )
            } == 0)
}

/// Linux ignores `O_NONBLOCK` on regular files, so only other systems pay for clearing it.
#[cfg(all(unix, not(target_os = "linux")))]
#[inline]
fn clear_fresh_rdonly_nonblock(fd: libc::c_int) {
    // `fd` was just opened read-only with `O_NONBLOCK | O_CLOEXEC`; `F_SETFL`
    // never alters `FD_CLOEXEC` or access mode, so a single syscall clears `O_NONBLOCK`.
    unsafe {
        let _ = libc::fcntl(fd, libc::F_SETFL, 0);
    }
}

#[cfg(all(
    target_os = "linux",
    target_env = "gnu",
    target_pointer_width = "32"
))]
const OPEN_LARGEFILE: libc::c_int = libc::O_LARGEFILE;

#[cfg(all(
    unix,
    not(all(
        target_os = "linux",
        target_env = "gnu",
        target_pointer_width = "32"
    ))
))]
const OPEN_LARGEFILE: libc::c_int = 0;

/// WHY: Opens with `O_NONBLOCK` so replaced FIFOs/devices never hang workers, verifies `is_file()`
/// via `fstat` on the open descriptor, then clears `O_NONBLOCK` where regular reads honor it.
#[cfg(unix)]
#[inline]
pub(super) fn openat_regular_file(
    dir_fd: libc::c_int,
    name_cptr: *const libc::c_char,
    follow_symlink: bool,
) -> Result<Option<(File, fs::Metadata)>, io::Error> {
    let base =
        libc::O_RDONLY | libc::O_NONBLOCK | libc::O_CLOEXEC | OPEN_LARGEFILE;
    let flags = if follow_symlink { base } else { base | libc::O_NOFOLLOW };
    let fd = unsafe { libc::openat(dir_fd, name_cptr, flags) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    let file = unsafe { File::from_raw_fd(fd) };
    let Ok(meta) = file.metadata() else { return Ok(None) };
    if !meta.is_file() {
        return Ok(None);
    }
    #[cfg(not(target_os = "linux"))]
    clear_fresh_rdonly_nonblock(file.as_raw_fd());
    Ok(Some((file, meta)))
}

#[cfg(unix)]
#[inline]
pub(super) fn open_root_regular_rel_nosym(
    root_fd: libc::c_int,
    rel: &str,
) -> io::Result<(File, u64)> {
    let fd = openat_no_symlinks_str(
        root_fd,
        rel,
        libc::O_RDONLY
            | libc::O_NOFOLLOW
            | libc::O_NONBLOCK
            | libc::O_CLOEXEC
            | OPEN_LARGEFILE,
    );
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    let file = unsafe { File::from_raw_fd(fd) };
    let meta = file.metadata()?;
    if !meta.is_file() {
        return Err(io::Error::from_raw_os_error(libc::EISDIR));
    }
    #[cfg(not(target_os = "linux"))]
    clear_fresh_rdonly_nonblock(file.as_raw_fd());
    Ok((file, meta.len()))
}

#[cfg(unix)]
#[inline]
pub(super) fn atomic_replace_file(
    tmp_path: &Path,
    final_path: &Path,
) -> io::Result<()> {
    fs::rename(tmp_path, final_path)
}

fn stat_err_probe_tuple(p: &Path) -> [i64; 6] {
    match fs::symlink_metadata(p) {
        Ok(m) => {
            let st = StatStamp::from_path(p, false)
                .unwrap_or_else(|_| StatStamp::from_meta(&m));
            #[cfg(unix)]
            let mode = i64::from(m.mode());
            #[cfg(not(unix))]
            let mode = i64::from(m.permissions().readonly());
            [1, mode, st.ctime_sec, st.ctime_nsec, st.mtime_sec, st.mtime_nsec]
        }
        Err(_) => [0; 6],
    }
}

fn sync_walk_error_stamp_file(
    dir: &Path,
    canon_root: &Path,
    had_errors: bool,
    err_paths: &[PathBuf],
) {
    let stem = hash_root(canon_root);
    let err_file = cache_artifact_path(dir, &stem, "err_dirs");
    if !had_errors {
        let _ = fs::remove_file(&err_file);
        return;
    }
    use std::fmt::Write as _;
    let mut body = String::new();
    let mut seen = HashSet::new();
    let fallback = [canon_root.to_path_buf()];
    for p in if err_paths.is_empty() { &fallback[..] } else { err_paths } {
        let Some(ps) = p.to_str() else { continue };
        if ps.contains(['\n', '\r', '\t']) || !seen.insert(ps) {
            continue;
        }
        let [ex, mode, cs, cns, ms, mns] = stat_err_probe_tuple(p);
        let _ = writeln!(body, "{ex}:{mode}:{cs}:{cns}:{ms}:{mns}\t{ps}");
        if seen.len() >= 64 {
            break;
        }
    }
    let tmp_err = tmp_artifact_path(dir, &stem, "err_dirs");
    if let Ok(mut f) = open_private_rw_file(&tmp_err, true)
        && f.write_all(body.as_bytes()).is_ok()
        && f.flush().is_ok()
    {
        let _ = atomic_replace_file(&tmp_err, &err_file);
        return;
    }
    let _ = fs::remove_file(&tmp_err);
}

fn should_retry_walk_error_index_inner(
    canon_root: &Path,
    idx_file: &File,
    debounce: bool,
) -> bool {
    let age = idx_file
        .metadata()
        .and_then(|m| m.modified())
        .ok()
        .and_then(|t| t.elapsed().ok());
    if debounce && age.is_some_and(|a| a < Duration::from_millis(250)) {
        return false;
    }
    let err_file =
        cache_artifact_path(&cache_dir(), &hash_root(canon_root), "err_dirs");
    if let Some((mut f, len)) = open_verified_zidx_file(&err_file)
        .filter(|&(_, l)| l > 0 && l <= 65_536)
    {
        let mut txt = String::with_capacity(len as usize);
        if (&mut f).take(65_537).read_to_string(&mut txt).is_ok() {
            let mut checked_any = false;
            for (stamp_s, path_s) in
                txt.lines().filter_map(|l| l.split_once('\t'))
            {
                let mut saved = [0i64; 6];
                let mut parts = stamp_s.split(':');
                if saved.iter_mut().all(|slot| {
                    parts
                        .next()
                        .and_then(|x| x.parse().ok())
                        .map(|v| *slot = v)
                        .is_some()
                }) && parts.next().is_none()
                {
                    checked_any = true;
                    if stat_err_probe_tuple(Path::new(path_s)) != saved {
                        return true;
                    }
                }
            }
            if checked_any {
                return false;
            }
        }
    }
    age.is_none_or(|a| a >= Duration::from_secs(60))
}

#[inline]
pub(crate) fn should_retry_walk_error_index(
    canon_root: &Path,
    idx_file: &File,
) -> bool {
    should_retry_walk_error_index_inner(canon_root, idx_file, true)
}

#[inline]
pub(crate) fn should_retry_walk_error_index_now(
    canon_root: &Path,
    idx_file: &File,
) -> bool {
    should_retry_walk_error_index_inner(canon_root, idx_file, false)
}

/// Sequential 128 KiB `read_at` buffered reader over `.zidx` postings.
pub(super) struct SeqPostingsReader<'a> {
    file: &'a File,
    base: u64,
    file_len: u64,
    buf_off: u64,
    buf_len: usize,
    buf: Vec<u8>,
}

impl<'a> SeqPostingsReader<'a> {
    pub(super) fn new(file: &'a File, base: u64) -> Self {
        let file_len = file.metadata().map_or(0, |m| m.len());
        let buf = vec![0u8; 128 << 10];
        Self { file, base, file_len, buf_off: 0, buf_len: 0, buf }
    }

    pub(super) fn read_slice(
        &mut self,
        rel_off: u64,
        len: usize,
    ) -> io::Result<&[u8]> {
        if len == 0 {
            return Ok(&[]);
        }
        if rel_off >= self.buf_off {
            let start = (rel_off - self.buf_off) as usize;
            if start.checked_add(len).is_some_and(|end| end <= self.buf_len) {
                return Ok(&self.buf[start..start + len]);
            }
        }
        let truncated = || {
            io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "truncated zidx postings",
            )
        };
        // Checked before the buffer grows: a damaged length may claim up to 4 GiB.
        self.base
            .checked_add(rel_off)
            .and_then(|start| start.checked_add(len as u64))
            .filter(|&end| end <= self.file_len)
            .ok_or_else(truncated)?;
        let cap = len.max(128 << 10);
        if self.buf.len() < cap {
            self.buf.resize(cap, 0);
        }
        let filled = read_at_full(
            self.file,
            &mut self.buf[..cap],
            self.base + rel_off,
        )?;
        if filled < len {
            return Err(truncated());
        }
        self.buf_off = rel_off;
        self.buf_len = filled;
        Ok(&self.buf[..len])
    }
}

#[inline]
pub(super) fn current_vfs_coarse_time() -> Option<(i64, i64)> {
    #[cfg(target_os = "linux")]
    {
        let mut ts = std::mem::MaybeUninit::<libc::timespec>::uninit();
        if unsafe {
            libc::clock_gettime(libc::CLOCK_REALTIME_COARSE, ts.as_mut_ptr())
        } == 0
        {
            let ts = unsafe { ts.assume_init() };
            return Some((i64::from(ts.tv_sec), i64::from(ts.tv_nsec)));
        }
    }
    let dur = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .ok()?;
    Some((dur.as_secs() as i64, dur.subsec_nanos() as i64))
}

pub(super) fn push_bounded_err_path(mu: &Mutex<Vec<PathBuf>>, p: &Path) {
    let mut g = mu.lock().unwrap();
    if g.len() < 64 && !g.iter().any(|x| x == p) {
        g.push(p.to_path_buf());
    }
}

pub(super) fn visit_ignore_err_paths(
    err: &ignore::Error,
    on_path: &mut impl FnMut(&Path),
) {
    match err {
        ignore::Error::WithPath { path, .. } => on_path(path),
        ignore::Error::Loop { child, .. } => on_path(child),
        ignore::Error::WithLineNumber { err: inner, .. }
        | ignore::Error::WithDepth { err: inner, .. } => {
            visit_ignore_err_paths(inner, on_path)
        }
        ignore::Error::Partial(errs) => {
            errs.iter().for_each(|e| visit_ignore_err_paths(e, on_path))
        }
        _ => {}
    }
}

pub(super) fn record_ignore_err_path(
    mu: &Mutex<Vec<PathBuf>>,
    err: &ignore::Error,
) {
    visit_ignore_err_paths(err, &mut |path| {
        push_bounded_err_path(mu, path);
        if let Some(par) = path.parent() {
            push_bounded_err_path(mu, par);
        }
    });
}

const DAY_SECS: u64 = 86_400;
/// Indexes nobody searched for this long are dropped; the next search rebuilds them.
const MAX_IDLE_SECS: u64 = 14 * DAY_SECS;
/// Same, for roots in scratch space (`$TMPDIR`, `/tmp`, `/var/tmp`, any `.cache`).
const MAX_SCRATCH_IDLE_SECS: u64 = DAY_SECS;
/// Above this total, the longest-idle indexes go first (never one used within a day).
const MAX_CACHE_BYTES: u64 = 4 << 30;

/// Seconds since a cache file was last written or, for an index, last searched.
fn idle_secs(md: &fs::Metadata) -> u64 {
    [md.modified(), md.accessed()]
        .into_iter()
        .flatten()
        .map(|t| t.elapsed().map_or(0, |d| d.as_secs()))
        .min()
        .unwrap_or(0)
}

/// Records a search in the index's access time, at most hourly. It is set explicitly because
/// `noatime`/`relatime` mounts do not, and leaves the mtime that watchers identify it by.
pub(super) fn record_index_use(idx_file: &File) {
    if idx_file.metadata().is_ok_and(|md| idle_secs(&md) >= 3_600) {
        let _ = idx_file.set_times(
            fs::FileTimes::new().set_accessed(std::time::SystemTime::now()),
        );
    }
}

fn is_scratch_root(root: &Path) -> bool {
    is_scratch_path(root) || super::is_hard_daemon_or_tmp_path(root)
}

fn is_superseded_zidx_magic(path: &Path) -> bool {
    let Some((mut f, len)) = open_verified_zidx_file(path) else {
        return false;
    };
    if len < 8 {
        return false;
    }
    let mut magic = [0u8; 8];
    f.read_exact(&mut magic).is_ok()
        && (magic.starts_with(b"ZRGIDX") || magic.starts_with(b"ZRGIDB"))
        && &magic != super::MAGIC
}

/// Drops superseded, orphaned, and long-unused indexes plus the leftovers of dead builders and
/// watchers. Runs after each index publication and never touches `canon_root`'s own index.
fn prune_cache(dir: &Path, canon_root: &Path) {
    let Ok(rd) = fs::read_dir(dir) else { return };
    let self_hash = hash_root(canon_root);
    let remove_index = |stem: &str| {
        // Hold verified `.lock` non-blocking before removing so we never unlink an active builder's lock.
        let lock_path = cache_artifact_path(dir, stem, "lock");
        let Some(_lock_guard) = try_lock_verified_path(&lock_path) else {
            return false;
        };
        for ext in ["zidx", "err_dirs", "lock"] {
            let _ = fs::remove_file(cache_artifact_path(dir, stem, ext));
        }
        true
    };
    let (mut kept, mut total_bytes) = (Vec::new(), 0u64);
    let mut orphan_index_stems = HashSet::new();
    let mut watch_stems = HashSet::new();
    for ent in rd.flatten() {
        let fname = ent.file_name();
        let Some(name) =
            fname.to_str().filter(|n| is_zrg_cache_artifact_name(n))
        else {
            continue;
        };
        let Ok(md) = ent.metadata() else { continue };
        let idle = idle_secs(&md);
        if let Some(stem) = name.strip_suffix(".zidx") {
            total_bytes += md.len();
            if stem == self_hash.as_str() {
                continue;
            }
            let is_dead = idle > MAX_IDLE_SECS
                || is_superseded_zidx_magic(&ent.path())
                || inspect_zidx_header(&ent.path(), false).is_some_and(
                    |sum| {
                        let root = Path::new(&sum.root);
                        let is_sub = root != canon_root
                            && root.starts_with(canon_root)
                            && !root.join(".git").exists();
                        is_sub
                            || (is_scratch_root(root)
                                && (idle > MAX_SCRATCH_IDLE_SECS
                                    || !root.exists()))
                    },
                );
            if is_dead && remove_index(stem) {
                total_bytes -= md.len();
            } else if !is_dead {
                kept.push((idle, md.len(), stem.to_owned()));
            }
        } else if name.contains(".zidx.old.")
            || name.contains(".err_dirs.old.")
        {
            let _ = fs::remove_file(ent.path());
        } else if name.contains(".tmp.")
            || name.contains(".wsock.t")
            || name.split_once(".wt").is_some_and(|(s, p)| {
                is_hex32_stem(s)
                    && !p.is_empty()
                    && p.bytes().all(|b| b.is_ascii_digit())
            })
        {
            let dead_tmp_pid = idle > 60 && {
                #[cfg(unix)]
                {
                    name.rsplit_once('.')
                        .map(|(_, tail)| {
                            tail.strip_prefix("wt").unwrap_or(tail)
                        })
                        .and_then(|s| s.parse::<i32>().ok())
                        .filter(|&pid| pid > 1)
                        .is_some_and(|pid| {
                            // SAFETY: signal 0 only probes process existence without sending a signal.
                            let rc = unsafe { libc::kill(pid, 0) };
                            rc != 0
                                && std::io::Error::last_os_error()
                                    .raw_os_error()
                                    == Some(libc::ESRCH)
                        })
                }
                #[cfg(not(unix))]
                {
                    false
                }
            };
            if idle > DAY_SECS || dead_tmp_pid {
                let _ = fs::remove_file(ent.path());
            }
        } else if let Some((stem, ext)) = name.rsplit_once('.') {
            if matches!(ext, "lock" | "err_dirs") {
                orphan_index_stems.insert(stem.to_owned());
            } else if WATCH_EXTS.contains(&ext) {
                watch_stems.insert(stem.to_owned());
            }
        }
    }
    kept.sort_unstable_by(|a, b| b.cmp(a));
    kept.retain(|(idle, bytes, stem)| {
        let evict = total_bytes > MAX_CACHE_BYTES
            && *idle > DAY_SECS
            && remove_index(stem);
        total_bytes -= if evict { *bytes } else { 0 };
        !evict
    });
    let live_stems: HashSet<&str> = kept
        .iter()
        .map(|(_, _, stem)| stem.as_str())
        .chain([self_hash.as_str()])
        .collect();
    for stem in orphan_index_stems {
        if live_stems.contains(stem.as_str()) {
            continue;
        }
        let lock_path = cache_artifact_path(dir, &stem, "lock");
        if let Some(_guard) = try_lock_verified_path(&lock_path)
            && !cache_artifact_path(dir, &stem, "zidx").exists()
        {
            for ext in ["err_dirs", "lock"] {
                let _ = fs::remove_file(cache_artifact_path(dir, &stem, ext));
            }
        }
    }
    // Watcher files of other engine builds, or of roots that no longer have an index.
    let live_roots: HashSet<&str> =
        live_stems.iter().map(|&stem| &stem[..WATCH_ROOT_DIGITS]).collect();
    for stem in watch_stems {
        let (root_digits, engine) = stem.split_at(WATCH_ROOT_DIGITS);
        if engine == ENGINE_FP && live_roots.contains(root_digits) {
            continue;
        }
        // Holding the verified lock proves that no watcher is alive behind these files.
        let wlock_path = cache_artifact_path(dir, &stem, "wlock");
        if let Some(_guard) = try_lock_verified_path(&wlock_path) {
            for ext in WATCH_EXTS {
                let _ = fs::remove_file(cache_artifact_path(dir, &stem, ext));
            }
        }
    }
}

pub(super) fn finalize_published_index(
    tmp_path: &Path,
    final_path: &Path,
    dir: &Path,
    canon_root: &Path,
    saw_walk_errors: bool,
    err_paths: &[PathBuf],
) -> io::Result<()> {
    atomic_replace_file(tmp_path, final_path)?;
    if let Ok(df) = File::open(dir) {
        let _ = df.sync_all();
    }
    sync_walk_error_stamp_file(dir, canon_root, saw_walk_errors, err_paths);
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    {
        let wstem = watch_stem(canon_root);
        let _ = fs::remove_file(cache_artifact_path(dir, &wstem, "wfail"));
        let _ = fs::remove_file(cache_artifact_path(dir, &wstem, "wbackoff"));
    }
    prune_cache(dir, canon_root);
    Ok(())
}

pub(super) fn append_aux_pools(
    str_pool: &mut Vec<u8>,
    ignore_files: &[(String, bool, StatStamp)],
    skipped_dirs: &[String],
    skipped_files: &[String],
) -> (Vec<DiskIgnoreRec>, Vec<DiskStrSpan>, Vec<DiskStrSpan>) {
    let push_spans =
        |pool: &mut Vec<u8>, items: &[String]| -> Vec<DiskStrSpan> {
            items
                .iter()
                .map(|s| {
                    let (off, len) = push_cstr(pool, s);
                    DiskStrSpan { off, len }
                })
                .collect()
        };
    let disk_ig = ignore_files
        .iter()
        .map(|(rel, existed, st)| {
            let (rel_off, rel_len) = push_cstr(str_pool, rel);
            DiskIgnoreRec {
                rel_off,
                rel_len,
                existed: u32::from(*existed),
                _pad: 0,
                mtime_sec: st.mtime_sec,
                mtime_nsec: st.mtime_nsec,
                ctime_sec: st.ctime_sec,
                ctime_nsec: st.ctime_nsec,
                size: st.size,
                ino: st.ino,
            }
        })
        .collect();
    let disk_sd = push_spans(str_pool, skipped_dirs);
    let disk_sf = push_spans(str_pool, skipped_files);
    if str_pool.last() != Some(&0) {
        str_pool.push(0);
    }
    (disk_ig, disk_sd, disk_sf)
}

struct MetaBlockWriter<'a> {
    f: &'a mut File,
    buf: Vec<u8>,
    cur_off: usize,
    block_idx: usize,
    block_csums: Vec<u32>,
}

impl<'a> MetaBlockWriter<'a> {
    fn new(f: &'a mut File, est_blocks: usize) -> Self {
        Self {
            f,
            buf: Vec::with_capacity(META_CSUM_BLOCK_BYTES),
            cur_off: 0,
            block_idx: 0,
            block_csums: Vec::with_capacity(est_blocks),
        }
    }

    fn write_bytes(&mut self, mut src: &[u8]) -> io::Result<()> {
        while !src.is_empty() {
            let take = src.len().min(META_CSUM_BLOCK_BYTES - self.buf.len());
            self.buf.extend_from_slice(&src[..take]);
            self.cur_off += take;
            src = &src[take..];
            if self.buf.len() == META_CSUM_BLOCK_BYTES {
                self.block_csums.push(compute_meta_block_csum32(
                    self.block_idx,
                    &self.buf,
                ));
                self.f.write_all(&self.buf)?;
                self.buf.clear();
                self.block_idx += 1;
            }
        }
        Ok(())
    }

    #[inline]
    fn pad8(&mut self) -> io::Result<()> {
        let rem = self.cur_off & 7;
        if rem != 0 {
            self.write_bytes(&[0u8; 8][..8 - rem])?;
        }
        Ok(())
    }

    fn push_pod_slice<T: Copy>(&mut self, slice: &[T]) -> io::Result<u32> {
        self.pad8()?;
        let off = u32::try_from(self.cur_off).map_err(|_| {
            io::Error::new(io::ErrorKind::InvalidInput, "zidx meta > 4 GiB")
        })?;
        let byte_len = std::mem::size_of_val(slice);
        if byte_len > 0 {
            let raw = unsafe {
                std::slice::from_raw_parts(
                    slice.as_ptr().cast::<u8>(),
                    byte_len,
                )
            };
            self.write_bytes(raw)?;
        }
        Ok(off)
    }

    fn finish_body(&mut self) -> io::Result<usize> {
        self.pad8()?;
        if !self.buf.is_empty() {
            self.block_csums
                .push(compute_meta_block_csum32(self.block_idx, &self.buf));
            self.f.write_all(&self.buf)?;
            self.buf.clear();
            self.block_idx += 1;
        }
        Ok(self.cur_off)
    }
}

#[derive(Clone, Copy)]
pub(super) struct BuildFlags {
    pub follow_ready: bool,
    pub saw_nested_git: bool,
    pub saw_non_utf8: bool,
    pub saw_walk_errors: bool,
    pub ext_ignore_hash: u64,
}

#[derive(Clone, Copy)]
pub(super) struct PostingsTable<'a> {
    pub fbi: &'a [u32; 257],
    pub entries: &'a [DiskTriEntry],
    pub csums: &'a [u32],
    pub bytes: u64,
}

pub(super) struct BuildMetaCtx<'a> {
    pub canon_root: &'a Path,
    pub tmp_path: &'a Path,
    pub dirs: &'a [(String, StatStamp)],
    pub disk_dirs: &'a mut [DiskDirRec],
    pub disk_ig: &'a [DiskIgnoreRec],
    pub disk_sd: &'a [DiskStrSpan],
    pub disk_sf: &'a [DiskStrSpan],
    pub str_pool: &'a mut Vec<u8>,
    pub root_off: u32,
    pub root_len: u32,
    pub flags: BuildFlags,
}

impl BuildMetaCtx<'_> {
    pub(super) fn open_postings_file(
        &mut self,
        disk_files: &[DiskFileRec],
        chunk_to_file: &[u32],
        max_tris: usize,
    ) -> anyhow::Result<(File, usize)> {
        anyhow::ensure!(
            disk_files.len() <= (zidx_codec::CHUNK_FILE_MASK as usize) + 1,
            "zidx file count {} exceeds 27-bit chunk_to_file limit",
            disk_files.len(),
        );
        if self.str_pool.last() != Some(&0) {
            self.str_pool.push(0);
        }
        let mut body_len = 0usize;
        for slice_bytes in [
            std::mem::size_of_val(self.disk_dirs),
            std::mem::size_of_val(disk_files),
            std::mem::size_of_val(self.disk_ig),
            std::mem::size_of_val(self.disk_sd),
            std::mem::size_of_val(self.disk_sf),
            std::mem::size_of_val(chunk_to_file),
            257 * 4,
            max_tris * std::mem::size_of::<DiskTriEntry>(),
            max_tris * 4,
            self.str_pool.len(),
        ] {
            body_len = align8_len(body_len) + slice_bytes;
        }
        body_len = align8_len(body_len);
        let reserved = align8_len(
            body_len + body_len.div_ceil(META_CSUM_BLOCK_BYTES) * 4,
        );
        let mut f = open_private_rw_file(self.tmp_path, true)?;
        f.seek(SeekFrom::Start((HDR_SIZE + reserved) as u64))?;
        Ok((f, reserved))
    }

    pub(super) fn write_index_with_postings(
        &mut self,
        disk_files: &[DiskFileRec],
        chunk_to_file: &[u32],
        max_tris: usize,
        emit_fn: impl FnOnce(&mut PostingsWriter<'_>) -> anyhow::Result<()>,
    ) -> anyhow::Result<()> {
        let (mut f, reserved_meta_len) =
            self.open_postings_file(disk_files, chunk_to_file, max_tris)?;
        let (fbi, entries, csums, bytes) = {
            let mut pw =
                PostingsWriter::new(&mut f, chunk_to_file.len(), max_tris);
            emit_fn(&mut pw)?;
            pw.finish()?
        };
        self.commit_index(
            f,
            reserved_meta_len,
            disk_files,
            chunk_to_file,
            PostingsTable {
                fbi: &fbi,
                entries: &entries,
                csums: &csums,
                bytes,
            },
        )
    }

    pub(super) fn commit_index(
        &mut self,
        mut f: File,
        reserved_meta_len: usize,
        disk_files: &[DiskFileRec],
        chunk_to_file: &[u32],
        post: PostingsTable<'_>,
    ) -> anyhow::Result<()> {
        for (di, (drel, walk_stamp)) in self.dirs.iter().enumerate() {
            let Some(slot) = self.disk_dirs.get_mut(di) else { continue };
            let abs_dir = join_rel(self.canon_root, drel);
            let cur_stamp =
                StatStamp::from_path(&abs_dir, slot.is_follow_only());
            if walk_stamp.ino == 0
                || slot.ino == 0
                || !cur_stamp.is_ok_and(|st| st == *walk_stamp)
            {
                slot.mtime_sec = 0;
                slot.mtime_nsec = 0;
                slot.ctime_sec = 0;
                slot.ctime_nsec = 0;
                slot.ino = 0;
            }
        }

        anyhow::ensure!(
            post.entries.len() == post.csums.len(),
            "tri_entries / tri_csums mismatch"
        );
        f.seek(SeekFrom::Start(HDR_SIZE as u64))?;
        let mut mw = MetaBlockWriter::new(
            &mut f,
            reserved_meta_len.div_ceil(META_CSUM_BLOCK_BYTES) + 1,
        );
        let dirs_off = mw.push_pod_slice(self.disk_dirs)?;
        let files_off = mw.push_pod_slice(disk_files)?;
        let ig_off = mw.push_pod_slice(self.disk_ig)?;
        let sd_off = mw.push_pod_slice(self.disk_sd)?;
        let sf_off = mw.push_pod_slice(self.disk_sf)?;
        let chunks_off = mw.push_pod_slice(chunk_to_file)?;
        let fbi_off = mw.push_pod_slice(post.fbi)?;
        let tris_off = mw.push_pod_slice(post.entries)?;
        let tri_csums_off = mw.push_pod_slice(post.csums)?;
        let str_pool_off = mw.push_pod_slice(self.str_pool)?;
        let body_len = mw.finish_body()?;
        let block_csums = mw.block_csums;

        let block_csums_bytes = unsafe {
            std::slice::from_raw_parts(
                block_csums.as_ptr().cast::<u8>(),
                std::mem::size_of_val(block_csums.as_slice()),
            )
        };
        if !block_csums_bytes.is_empty() {
            f.write_all(block_csums_bytes)?;
        }
        let written_meta = body_len + block_csums_bytes.len();
        anyhow::ensure!(
            align8_len(written_meta) <= reserved_meta_len,
            "zidx meta overflow"
        );
        let mut pad_rem = reserved_meta_len - written_meta;
        let zeros = [0u8; 4096];
        while pad_rem > 0 {
            let step = pad_rem.min(zeros.len());
            f.write_all(&zeros[..step])?;
            pad_rem -= step;
        }

        let (mut no_always_scan, mut hardlinked) = (true, 0usize);
        for f in disk_files {
            no_always_scan &= (f.flags & FILE_FLAG_ALWAYS_SCAN) == 0;
            hardlinked +=
                usize::from((f.flags & FILE_FLAG_MULTI_HARDLINK) != 0);
        }
        let identity_chunks = no_always_scan
            && chunk_to_file.len() == disk_files.len()
            && chunk_to_file
                .iter()
                .enumerate()
                .all(|(i, &v)| v == zidx_codec::pack_chunk_span(i as u32, 1));
        let fl = self.flags;
        let mut hdr = DiskHeader {
            magic: *MAGIC,
            meta_len: reserved_meta_len as u64,
            postings_len: post.bytes,
            root_off: self.root_off,
            root_len: self.root_len,
            dirs_off,
            num_dirs: self.disk_dirs.len() as u32,
            files_off,
            num_files: disk_files.len() as u32,
            ig_off,
            num_ig: self.disk_ig.len() as u32,
            sd_off,
            num_sd: self.disk_sd.len() as u32,
            sf_off,
            num_sf: self.disk_sf.len() as u32,
            chunks_off,
            num_chunks: chunk_to_file.len() as u32,
            fbi_off,
            tris_off,
            tri_csums_off,
            num_tris: post.entries.len() as u32,
            str_pool_off,
            str_pool_len: self.str_pool.len() as u32,
            meta_block_csums_off: body_len as u32,
            num_meta_blocks: block_csums.len() as u32,
            flags: REQUIRED_V8_FLAGS
                | if fl.follow_ready { HDR_FLAG_FOLLOW_READY } else { 0 }
                | if fl.saw_nested_git { HDR_FLAG_HAS_NESTED_GIT } else { 0 }
                | if fl.saw_non_utf8 { HDR_FLAG_HAS_NON_UTF8 } else { 0 }
                | if fl.saw_walk_errors {
                    HDR_FLAG_HAD_WALK_ERRORS
                } else {
                    0
                }
                | if no_always_scan { HDR_FLAG_NO_ALWAYS_SCAN } else { 0 }
                | if hardlinked == 0 { HDR_FLAG_NO_MULTI_HARDLINK } else { 0 }
                | if hardlinked <= MAX_BOUNDED_HARDLINKS {
                    HDR_FLAG_BOUNDED_HARDLINKS
                } else {
                    0
                }
                | if identity_chunks { HDR_FLAG_IDENTITY_CHUNKS } else { 0 },
            _pad: 0,
            ext_ignore_hash: fl.ext_ignore_hash,
            header_checksum: 0,
        };
        let hdr_prefix = unsafe {
            std::slice::from_raw_parts(
                (&hdr as *const DiskHeader).cast::<u8>(),
                HEADER_HASHED_PREFIX_BYTES,
            )
        };
        hdr.header_checksum =
            compute_header_and_core_checksum(hdr_prefix, block_csums_bytes);
        let hdr_bytes = unsafe {
            std::slice::from_raw_parts(
                (&hdr as *const DiskHeader).cast::<u8>(),
                HDR_SIZE,
            )
        };
        f.seek(SeekFrom::Start(0))?;
        f.write_all(hdr_bytes)?;
        f.flush()?;
        f.sync_data()?;
        Ok(())
    }
}

/// Copies raw postings in 128 KiB buffers when `chunk_remap` is identity and `delta_inverted`
/// is empty, verifying per-posting checksums without decoding or re-encoding trigrams.
pub(super) fn write_identity_incremental(
    ctx: &mut BuildMetaCtx<'_>,
    old_idx: &LoadedIndex,
    disk_files: &[DiskFileRec],
    chunk_to_file: &[u32],
) -> anyhow::Result<()> {
    let old_tris = old_idx
        .try_tri_entries()
        .ok_or_else(|| anyhow::anyhow!("corrupt old tri_entries"))?;
    let old_tri_csums = old_idx
        .try_tri_csums()
        .ok_or_else(|| anyhow::anyhow!("corrupt old tri_csums"))?;
    anyhow::ensure!(
        old_tris.len() == old_tri_csums.len(),
        "old tri_entries / tri_csums mismatch"
    );
    let (mut f, reserved_meta_len) =
        ctx.open_postings_file(disk_files, chunk_to_file, old_tris.len())?;

    {
        let mut reader =
            SeqPostingsReader::new(&old_idx.idx_file, old_idx.postings_base);
        let mut post_wtr = BufWriter::with_capacity(128 << 10, &mut f);
        let mut written = 0u64;
        for (e, &csum) in old_tris.iter().zip(old_tri_csums) {
            if e.is_elided() {
                anyhow::ensure!(
                    e.is_valid(old_idx.hdr.num_chunks) && csum == 0,
                    "corrupt elided old tri entry"
                );
                continue;
            }
            anyhow::ensure!(
                e.is_valid(old_idx.hdr.num_chunks)
                    && e.post_offset as u64 == written,
                "non-contiguous or corrupt old posting entry"
            );
            let raw = reader
                .read_slice(e.post_offset as u64, e.post_len as usize)?;
            anyhow::ensure!(
                csum == compute_posting_csum32(e.tri, raw),
                "old posting checksum mismatch"
            );
            post_wtr.write_all(raw)?;
            written += raw.len() as u64;
        }
        anyhow::ensure!(
            written == old_idx.hdr.postings_len,
            "old postings length mismatch"
        );
        post_wtr.flush()?;
    }

    let fbi: &[u32; 257] = old_idx
        .meta_slice::<u32>(old_idx.hdr.fbi_off, 0, 257)
        .and_then(|s| s.try_into().ok())
        .ok_or_else(|| anyhow::anyhow!("corrupt old first_byte_index"))?;
    ctx.commit_index(
        f,
        reserved_meta_len,
        disk_files,
        chunk_to_file,
        PostingsTable {
            fbi,
            entries: old_tris,
            csums: old_tri_csums,
            bytes: old_idx.hdr.postings_len,
        },
    )
}

pub(super) struct PostingsWriter<'a> {
    wtr: BufWriter<&'a mut File>,
    pub total_chunks: usize,
    first_byte_index: [u32; 257],
    tri_entries: Vec<DiskTriEntry>,
    tri_csums: Vec<u32>,
    post_bytes_written: u64,
    cur_b0: usize,
}

impl<'a> PostingsWriter<'a> {
    pub(super) fn new(
        f: &'a mut File,
        total_chunks: usize,
        cap: usize,
    ) -> Self {
        Self {
            wtr: BufWriter::with_capacity(128 << 10, f),
            total_chunks,
            first_byte_index: [0u32; 257],
            tri_entries: Vec::with_capacity(cap),
            tri_csums: Vec::with_capacity(cap),
            post_bytes_written: 0,
            cur_b0: 0,
        }
    }

    fn push_entry(&mut self, entry: DiskTriEntry, csum: u32) {
        let entry_idx = self.tri_entries.len() as u32;
        let b0 = ((entry.tri >> 16) & 0xff) as usize;
        while self.cur_b0 <= b0 {
            self.first_byte_index[self.cur_b0] = entry_idx;
            self.cur_b0 += 1;
        }
        self.tri_entries.push(entry);
        self.tri_csums.push(csum);
    }

    /// Records that `tri` is in too many chunks to filter by. The entry itself must stay: a missing
    /// one would mean that no chunk contains `tri`.
    pub(super) fn emit_elided(&mut self, tri: u32, doc_freq: u32) {
        self.push_entry(
            DiskTriEntry {
                tri,
                post_offset: 0,
                post_len: POST_LEN_ELIDED,
                doc_freq,
            },
            0,
        );
    }

    /// Writes the encoded posting list `bytes`, or elides it when `tri` is a stop trigram.
    pub(super) fn emit_stream(
        &mut self,
        tri: u32,
        doc_freq: u32,
        bytes: &[u8],
    ) -> anyhow::Result<()> {
        if zidx_codec::is_stop_trigram(doc_freq as usize, self.total_chunks) {
            self.emit_elided(tri, doc_freq);
            return Ok(());
        }
        let post_offset = u32::try_from(self.post_bytes_written)
            .map_err(|_| anyhow::anyhow!("postings exceed 4 GiB"))?;
        let post_len = u32::try_from(bytes.len())
            .ok()
            .filter(|&n| n > 0 && n != POST_LEN_ELIDED)
            .ok_or_else(|| anyhow::anyhow!("invalid posting length"))?;
        self.wtr.write_all(bytes)?;
        self.post_bytes_written += bytes.len() as u64;
        self.push_entry(
            DiskTriEntry { tri, post_offset, post_len, doc_freq },
            compute_posting_csum32(tri, bytes),
        );
        Ok(())
    }

    fn finish(
        mut self,
    ) -> io::Result<([u32; 257], Vec<DiskTriEntry>, Vec<u32>, u64)> {
        while self.cur_b0 <= 256 {
            self.first_byte_index[self.cur_b0] = self.tri_entries.len() as u32;
            self.cur_b0 += 1;
        }
        self.wtr.flush()?;
        Ok((
            self.first_byte_index,
            self.tri_entries,
            self.tri_csums,
            self.post_bytes_written,
        ))
    }
}

#[cfg(all(test, unix))]
mod tests {
    use std::{collections::BTreeMap, fs, ops::ControlFlow, os::fd::AsRawFd};

    use super::{DirEntryKind, for_each_dir_entry_fd};

    #[test]
    fn dir_entries_match_read_dir_and_rewind() {
        let base = crate::proc_shared::safe_scratch_parent()
            .join(format!("zrg_dir_entries_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(base.join("sub")).unwrap();
        // Long names so that the listing takes several 32 KiB reads.
        for i in 0..600 {
            fs::write(base.join(format!("{i:0>200}")), b"").unwrap();
        }
        std::os::unix::fs::symlink("sub", base.join("link")).unwrap();
        let want: BTreeMap<_, _> = fs::read_dir(&base)
            .unwrap()
            .map(|e| {
                let e = e.unwrap();
                let ft = e.file_type().unwrap();
                (
                    e.file_name().into_string().unwrap(),
                    (ft.is_file(), ft.is_dir(), ft.is_symlink()),
                )
            })
            .collect();
        assert_eq!(want.len(), 602);

        let dir = fs::File::open(&base).unwrap();
        // The second round starts over although the first one left the descriptor at the end.
        for _ in 0..2 {
            let mut got = BTreeMap::new();
            let end = for_each_dir_entry_fd(dir.as_raw_fd(), |name, kind| {
                if got.is_empty() {
                    let nested = fs::File::open(base.join("sub")).unwrap();
                    let none =
                        for_each_dir_entry_fd(nested.as_raw_fd(), |_, _| {
                            ControlFlow::Break(())
                        });
                    assert_eq!(none.unwrap(), None);
                }
                got.insert(
                    name.to_str().unwrap().to_owned(),
                    (
                        kind == DirEntryKind::Regular,
                        kind == DirEntryKind::Dir,
                        kind == DirEntryKind::Symlink,
                    ),
                );
                ControlFlow::Continue::<()>(())
            });
            assert_eq!(end.unwrap(), None);
            assert_eq!(got, want);
        }
        let stop = for_each_dir_entry_fd(dir.as_raw_fd(), |_, _| {
            ControlFlow::Break(7)
        });
        assert_eq!(stop.unwrap(), Some(7));

        let sub = fs::File::open(base.join("sub")).unwrap();
        fs::remove_dir_all(&base).unwrap();
        let gone = for_each_dir_entry_fd(sub.as_raw_fd(), |_, _| {
            ControlFlow::Break(())
        });
        assert_eq!(gone.unwrap(), None);
    }

    #[test]
    fn windows_verbatim_unc_and_old_err_dirs_artifact_helpers() {
        use super::{
            is_zrg_cache_artifact_name, strip_windows_verbatim_bytes,
        };
        assert_eq!(
            strip_windows_verbatim_bytes(b"\\\\?\\UNC\\srv\\share\\repo")
                .as_deref(),
            Some(&b"\\\\srv\\share\\repo"[..])
        );
        assert_eq!(
            strip_windows_verbatim_bytes(b"\\\\?\\C:\\repo\\sub").as_deref(),
            Some(&b"C:\\repo\\sub"[..])
        );
        assert!(strip_windows_verbatim_bytes(b"/home/user/repo").is_none());
        assert!(is_zrg_cache_artifact_name(
            "0123456789abcdef0123456789abcdef.err_dirs.old.123"
        ));
        assert!(is_zrg_cache_artifact_name(
            "0123456789abcdef0123456789abcdef.zidx.old.123"
        ));
        assert!(!is_zrg_cache_artifact_name("src.rs"));
    }
}
