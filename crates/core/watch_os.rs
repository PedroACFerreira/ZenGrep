/*!
OS-native filesystem watch backends (`inotify` on Linux, `FSEvents` on macOS).
*/

use std::{
    collections::{BTreeSet, HashSet},
    ffi::{CString, OsStr},
    fs, io,
    os::{
        fd::{AsRawFd, FromRawFd, OwnedFd},
        unix::ffi::OsStrExt,
    },
    path::{Path, PathBuf},
};

#[cfg(target_os = "linux")]
use super::imp::is_missing;
use super::imp::{
    MAX_DIRTY_DIRS, MAX_NEW_DIRS, external_ignore_paths, is_ignore_or_git,
    verify_and_compare_dirs, walk_unindexed_tree,
};
use crate::trigram_index::{LoadedIndex, ignore_stamps_match};

#[inline]
fn mark_dirty(dirty: &mut BTreeSet<u32>, di: u32, inv: &mut bool) {
    dirty.insert(di);
    *inv |= dirty.len() > MAX_DIRTY_DIRS;
}

#[derive(Default, PartialEq, Eq)]
enum ExternalState {
    #[default]
    Unknown,
    Matching,
    Unwatchable,
}

#[cfg(target_os = "linux")]
use std::collections::HashMap;

#[cfg(target_os = "linux")]
const DIR_MASK: u32 = libc::IN_MODIFY
    | libc::IN_CLOSE_WRITE
    | libc::IN_ATTRIB
    | libc::IN_MOVED_FROM
    | libc::IN_MOVED_TO
    | libc::IN_CREATE
    | libc::IN_DELETE
    | libc::IN_DELETE_SELF
    | libc::IN_MOVE_SELF;
#[cfg(target_os = "linux")]
const CACHE_MASK: u32 =
    DIR_MASK & !(libc::IN_MODIFY | libc::IN_CLOSE_WRITE | libc::IN_ATTRIB);

#[cfg(target_os = "linux")]
#[derive(Clone, Copy)]
enum WatchKind {
    Indexed(u32),
    GitMeta,
    Cache,
}

#[cfg(target_os = "linux")]
#[derive(Default)]
struct ExternalIgnores {
    state: ExternalState,
    wds: HashSet<i32>,
    names: HashSet<Vec<u8>>,
    armed: HashSet<PathBuf>,
}

#[cfg(target_os = "linux")]
fn add_watch(ifd: i32, path: &Path, mask: u32) -> io::Result<i32> {
    let cp = CString::new(path.as_os_str().as_bytes())?;
    let wd = unsafe { libc::inotify_add_watch(ifd, cp.as_ptr(), mask) };
    if wd < 0 { Err(io::Error::last_os_error()) } else { Ok(wd) }
}

#[cfg(target_os = "linux")]
impl ExternalIgnores {
    fn arm(&mut self, ifd: i32, path: &Path, links: u8) -> Option<()> {
        path.is_absolute().then_some(())?;
        let mut at = PathBuf::new();
        for part in path.components() {
            let parent = at.clone();
            at.push(part);
            let std::path::Component::Normal(nm) = part else { continue };
            if self.armed.insert(at.clone()) {
                self.names.insert(nm.as_bytes().to_vec());
                match add_watch(ifd, &parent, DIR_MASK | libc::IN_ONLYDIR) {
                    Ok(wd) => _ = self.wds.insert(wd),
                    Err(e) if is_missing(&e) => return Some(()),
                    Err(_) => return None,
                }
                if let Ok(t) = fs::read_link(&at) {
                    self.arm(ifd, &parent.join(t), links.checked_sub(1)?)?;
                }
            }
        }
        Some(())
    }
}

#[cfg(target_os = "linux")]
pub(super) struct OsRepoWatch {
    inotify_fd: OwnedFd,
    wd_map: HashMap<i32, WatchKind>,
    new_dirs: HashMap<i32, PathBuf>,
    external: ExternalIgnores,
    zidx_name: Vec<u8>,
}

#[cfg(target_os = "linux")]
impl OsRepoWatch {
    pub(super) fn open_and_arm(
        root: &Path,
        cdir: &Path,
        zidx_name: Vec<u8>,
        idx: &LoadedIndex,
        dirty: &mut BTreeSet<u32>,
        r_id: &mut (u64, u64),
    ) -> Result<Self, bool> {
        let fl = libc::IN_NONBLOCK | libc::IN_CLOEXEC;
        let ifd = unsafe { libc::inotify_init1(fl) };
        if ifd < 0 {
            return Err(false);
        }
        let inotify_fd = unsafe { OwnedFd::from_raw_fd(ifd) };
        let cwd = add_watch(ifd, cdir, CACHE_MASK | libc::IN_DONT_FOLLOW)
            .map_err(|_| false)?;
        let v = verify_and_compare_dirs(root, idx, |di, abs| {
            let wd = add_watch(ifd, abs, DIR_MASK | libc::IN_DONT_FOLLOW)
                .map_err(|e| is_missing(&e))?;
            Ok(Some((wd, WatchKind::Indexed(di as u32))))
        })?;
        *r_id = v.root_dev_ino;
        dirty.extend(v.dirty);

        let mut w = Self {
            inotify_fd,
            wd_map: HashMap::from([(cwd, WatchKind::Cache)]),
            new_dirs: HashMap::new(),
            external: ExternalIgnores::default(),
            zidx_name,
        };
        w.wd_map.extend(v.watches);
        let gd = root.join(".git");
        for dir in [gd.join("info"), gd] {
            if dir.is_dir() {
                let wd = add_watch(ifd, &dir, DIR_MASK | libc::IN_DONT_FOLLOW)
                    .map_err(|e| is_missing(&e))?;
                w.wd_map.insert(wd, WatchKind::GitMeta);
            }
        }
        let mut inv = false;
        if ignore_stamps_match(idx, v.root_fd.raw()).is_none()
            || !v.new_dirs.into_iter().all(|(d, p)| w.watch_new_tree(d, p))
            || !w.external_ignores_match(root, idx, &mut inv)
            || inv
        {
            return Err(true);
        }
        Ok(w)
    }

    #[inline]
    pub(super) fn poll_fd(&self) -> libc::c_int {
        self.inotify_fd.as_raw_fd()
    }

    fn watch_new_tree(&mut self, di: u32, top: PathBuf) -> bool {
        let (ifd, mask) = (
            self.poll_fd(),
            DIR_MASK | libc::IN_ONLYDIR | libc::IN_DONT_FOLLOW,
        );
        walk_unindexed_tree(top, |dir| match add_watch(ifd, dir, mask) {
            Ok(wd) => {
                self.wd_map.insert(wd, WatchKind::Indexed(di));
                self.new_dirs.insert(wd, dir.to_path_buf());
                Some(self.new_dirs.len() <= MAX_NEW_DIRS)
            }
            Err(e) if is_missing(&e) => None,
            Err(_) => Some(false),
        })
    }

    fn classify_new(
        &self,
        root: &Path,
        idx: &LoadedIndex,
        (wd, di, nm): (i32, u32, &[u8]),
    ) -> Option<bool> {
        use crate::trigram_index::zidx_vfs;
        if nm.is_empty() || nm.contains(&0) {
            return Some(false);
        }
        let base = match self.new_dirs.get(&wd) {
            Some(p) => p.clone(),
            None => {
                let d = idx.dirs().get(di as usize)?;
                zidx_vfs::join_rel(root, idx.str_at(d.rel_off, d.rel_len())?)
            }
        };
        let cp = CString::new(
            base.join(OsStr::from_bytes(nm)).as_os_str().as_bytes(),
        )
        .ok()?;
        zidx_vfs::fstatat_entry(libc::AT_FDCWD, &cp, false).map(|st| {
            (st.st_mode & libc::S_IFMT) == libc::S_IFREG && st.st_nlink > 1
        })
    }

    fn watch_created_dir(
        &mut self,
        root: &Path,
        idx: &LoadedIndex,
        (wd, di, nm): (i32, u32, &[u8]),
    ) -> bool {
        use crate::trigram_index::{
            zidx_scope::{child_rel, is_indexed_or_skipped_dir},
            zidx_vfs,
        };
        let os = OsStr::from_bytes(nm);
        if let Some(p) = self.new_dirs.get(&wd) {
            return self.watch_new_tree(di, p.join(os));
        }
        let d = &idx.dirs()[di as usize];
        let (Some(rel), Some(s)) =
            (idx.str_at(d.rel_off, d.rel_len()), os.to_str())
        else {
            return false;
        };
        let cr = child_rel(rel, s);
        is_indexed_or_skipped_dir(idx, false, &cr)
            || self.watch_new_tree(di, zidx_vfs::join_rel(root, &cr))
    }

    pub(super) fn external_ignores_match(
        &mut self,
        root: &Path,
        idx: &LoadedIndex,
        inv: &mut bool,
    ) -> bool {
        if self.external.state == ExternalState::Matching {
            return true;
        }
        self.external.armed.clear();
        for _ in 0..4 {
            let may = self.external.state != ExternalState::Unwatchable;
            let reads =
                may.then(ignore::gitignore::WalkIgnoreObserverGuard::start);
            let ps = may.then(|| external_ignore_paths(root, idx)).flatten();
            if !idx.matches_live_external_ignores(root) {
                *inv = true;
                return false;
            }
            let (ifd, prev) = (self.poll_fd(), self.external.armed.len());
            let ok = ps.is_some_and(|ps| {
                let rd = reads.map(|r| r.snapshot()).unwrap_or_default();
                ps.into_iter()
                    .chain(rd.into_keys())
                    .all(|p| self.external.arm(ifd, &p, 8).is_some())
            });
            if !ok {
                self.external.state = ExternalState::Unwatchable;
                break;
            }
            if self.external.armed.len() == prev {
                self.external.state = ExternalState::Matching;
                break;
            }
        }
        true
    }

    pub(super) fn drain_events(
        &mut self,
        root: &Path,
        idx: &LoadedIndex,
        _flush: bool,
        dirty: &mut BTreeSet<u32>,
        inv: &mut bool,
        replaced: &mut bool,
    ) {
        let (mut buf, hsz) = ([0u64; 1024], size_of::<libc::inotify_event>());
        let raw = unsafe {
            std::slice::from_raw_parts_mut(buf.as_mut_ptr().cast::<u8>(), 8192)
        };
        let mut vanished = HashSet::new();
        loop {
            let n = unsafe {
                libc::read(self.poll_fd(), raw.as_mut_ptr().cast(), raw.len())
            };
            if n < 0
                && io::Error::last_os_error().raw_os_error()
                    == Some(libc::EINTR)
            {
                continue;
            }
            if n <= 0 {
                break;
            }
            let (n, mut off) = (n as usize, 0);
            while off + hsz <= n {
                let ev = unsafe {
                    raw.as_ptr()
                        .add(off)
                        .cast::<libc::inotify_event>()
                        .read_unaligned()
                };
                let next = off + hsz + ev.len as usize;
                let nm = if ev.len > 0 && next <= n {
                    let s = &raw[(off + hsz)..next];
                    &s[..memchr::memchr(0, s).unwrap_or(s.len())]
                } else {
                    &[]
                };
                let raw_ev = (ev.wd, ev.mask, nm);
                self.on_ev(
                    root,
                    idx,
                    raw_ev,
                    &mut vanished,
                    dirty,
                    inv,
                    replaced,
                );
                off = next;
            }
        }
        *inv |= !vanished.is_empty();
    }

    #[allow(clippy::too_many_arguments)]
    fn on_ev(
        &mut self,
        root: &Path,
        idx: &LoadedIndex,
        (wd, mask, nm): (i32, u32, &[u8]),
        vanished: &mut HashSet<(i32, Box<[u8]>)>,
        dirty: &mut BTreeSet<u32>,
        inv: &mut bool,
        replaced: &mut bool,
    ) {
        if (mask & (libc::IN_Q_OVERFLOW | libc::IN_UNMOUNT)) != 0 {
            *inv = true;
            return;
        }
        if self.external.state == ExternalState::Matching
            && self.external.wds.contains(&wd)
            && (nm.is_empty() || self.external.names.contains(nm))
        {
            self.external.state = ExternalState::Unknown;
        }
        if (mask & libc::IN_IGNORED) != 0 {
            self.external.wds.remove(&wd);
            match self.wd_map.remove(&wd) {
                Some(WatchKind::Cache) => *replaced = true,
                Some(_) => *inv = true,
                None => {}
            }
            return;
        }
        let Some(&kind) = self.wd_map.get(&wd) else { return };
        let gone = (mask & (libc::IN_DELETE_SELF | libc::IN_MOVE_SELF)) != 0;
        let WatchKind::Indexed(di) = kind else {
            if matches!(kind, WatchKind::Cache) {
                *replaced |= gone || nm == self.zidx_name.as_slice();
            } else {
                *inv |= gone || matches!(nm, b"exclude" | b"info");
            }
            return;
        };
        if *inv {
            return;
        }
        let dir_ev = |b: u32| (mask & libc::IN_ISDIR) != 0 && (mask & b) != 0;
        let mut hl = false;
        if (mask & libc::IN_ISDIR) == 0 {
            if (mask & (libc::IN_CREATE | libc::IN_MOVED_TO)) != 0 {
                match self.classify_new(root, idx, (wd, di, nm)) {
                    Some(true) => hl = true,
                    Some(false) => {}
                    None => _ = vanished.insert((wd, Box::from(nm))),
                }
            }
            if (mask & libc::IN_MOVED_FROM) != 0 && !vanished.is_empty() {
                vanished.remove(&(wd, Box::from(nm)));
            }
        }
        let lost = gone
            || is_ignore_or_git(nm)
            || hl
            || dir_ev(libc::IN_DELETE | libc::IN_MOVE)
            || (dir_ev(libc::IN_CREATE)
                && !self.watch_created_dir(root, idx, (wd, di, nm)));
        mark_dirty(dirty, di, inv);
        *inv |= lost;
    }
}

#[cfg(target_os = "macos")]
use std::{
    ffi::{CStr, c_char, c_void},
    os::unix::fs::MetadataExt,
    sync::Mutex,
};

#[cfg(target_os = "macos")]
type CfRef = *mut c_void;
#[cfg(target_os = "macos")]
type FsCb = extern "C" fn(CfRef, CfRef, usize, CfRef, *const u32, *const u64);

#[cfg(target_os = "macos")]
#[repr(C)]
struct FsCtx {
    version: isize,
    info: CfRef,
    cb: [*const c_void; 3],
}

#[cfg(target_os = "macos")]
#[link(name = "CoreFoundation", kind = "framework")]
unsafe extern "C" {
    static kCFTypeArrayCallBacks: [usize; 5];
    fn CFStringCreateWithFileSystemRepresentation(
        a: CfRef,
        p: *const c_char,
    ) -> CfRef;
    fn CFArrayCreate(
        a: CfRef,
        v: *const CfRef,
        n: isize,
        cb: *const c_void,
    ) -> CfRef;
    fn CFRelease(o: CfRef);
}
#[cfg(target_os = "macos")]
#[link(name = "CoreServices", kind = "framework")]
unsafe extern "C" {
    fn FSEventStreamCreate(
        a: CfRef,
        cb: FsCb,
        ctx: *const FsCtx,
        ps: CfRef,
        since: u64,
        lat: f64,
        fl: u32,
    ) -> CfRef;
    fn FSEventStreamSetDispatchQueue(s: CfRef, q: CfRef);
    fn FSEventStreamStart(s: CfRef) -> u8;
    fn FSEventStreamFlushSync(s: CfRef);
    fn FSEventStreamStop(s: CfRef);
    fn FSEventStreamInvalidate(s: CfRef);
    fn FSEventStreamRelease(s: CfRef);
    fn dispatch_queue_create(lbl: *const c_char, attr: CfRef) -> CfRef;
    fn dispatch_sync_f(q: CfRef, ctx: CfRef, f: extern "C" fn(CfRef));
    fn dispatch_release(q: CfRef);
}

#[cfg(target_os = "macos")]
const MAC_MAX_QUEUED_FSEVENTS: usize = 65_536;

#[cfg(target_os = "macos")]
#[derive(Default)]
struct MacQueue {
    evs: Vec<(Box<[u8]>, u32)>,
    overflow: bool,
}

#[cfg(target_os = "macos")]
struct MacSink {
    tx: OwnedFd,
    q: Mutex<MacQueue>,
}

#[cfg(target_os = "macos")]
extern "C" fn on_fsevents(
    _: CfRef,
    info: CfRef,
    n: usize,
    ps: CfRef,
    fls: *const u32,
    _: *const u64,
) {
    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        if info.is_null() || (n > 0 && (ps.is_null() || fls.is_null())) {
            return;
        }
        let sink = unsafe { &*info.cast::<MacSink>() };
        let ps = unsafe {
            std::slice::from_raw_parts(ps.cast::<*const c_char>(), n)
        };
        let fls = unsafe { std::slice::from_raw_parts(fls, n) };
        let mut q = sink.q.lock().unwrap_or_else(|e| e.into_inner());
        let wake = q.evs.is_empty() && !q.overflow && n > 0;
        for (&p, &fl) in ps.iter().zip(fls) {
            if q.evs.len() >= MAC_MAX_QUEUED_FSEVENTS {
                q.overflow = true;
                break;
            }
            if !p.is_null() {
                let b = unsafe { CStr::from_ptr(p) }.to_bytes();
                let b = b
                    .strip_suffix(b"/")
                    .filter(|h| !h.is_empty())
                    .unwrap_or(b);
                q.evs.push((Box::from(b), fl));
            }
        }
        drop(q);
        if wake {
            loop {
                let r = unsafe {
                    libc::write(sink.tx.as_raw_fd(), [1u8].as_ptr().cast(), 1)
                };
                if r >= 0
                    || io::Error::last_os_error().raw_os_error()
                        != Some(libc::EINTR)
                {
                    break;
                }
            }
        }
    }));
}

#[cfg(target_os = "macos")]
fn canon_anc_dir(mut p: &Path) -> Option<PathBuf> {
    loop {
        if let Ok(c) = fs::canonicalize(p) {
            return if c.is_dir() {
                Some(c)
            } else {
                Some(c.parent()?.to_path_buf())
            };
        }
        p = p.parent()?;
    }
}

#[cfg(target_os = "macos")]
const FSEVENT_CREATE_FLAG_NO_DEFER: u32 = 0x0000_0002;
#[cfg(target_os = "macos")]
const FSEVENT_CREATE_FLAG_WATCH_ROOT: u32 = 0x0000_0004;
#[cfg(target_os = "macos")]
const FSEVENT_CREATE_FLAG_FILE_EVENTS: u32 = 0x0000_0010;
#[cfg(target_os = "macos")]
const FSEVENT_STREAM_CREATE_FLAGS: u32 = FSEVENT_CREATE_FLAG_NO_DEFER
    | FSEVENT_CREATE_FLAG_WATCH_ROOT
    | FSEVENT_CREATE_FLAG_FILE_EVENTS;

#[cfg(target_os = "macos")]
const FSEVENT_FLAG_MUST_SCAN_SUBDIRS: u32 = 0x0000_0001;
#[cfg(target_os = "macos")]
const FSEVENT_FLAG_USER_DROPPED: u32 = 0x0000_0002;
#[cfg(target_os = "macos")]
const FSEVENT_FLAG_KERNEL_DROPPED: u32 = 0x0000_0004;
#[cfg(target_os = "macos")]
const FSEVENT_FLAG_ROOT_CHANGED: u32 = 0x0000_0020;
#[cfg(target_os = "macos")]
const FSEVENT_FLAG_MOUNT: u32 = 0x0000_0040;
#[cfg(target_os = "macos")]
const FSEVENT_FLAG_UNMOUNT: u32 = 0x0000_0080;
#[cfg(target_os = "macos")]
const FSEVENT_FLAG_RESCAN_OR_ROOT_MASK: u32 = FSEVENT_FLAG_MUST_SCAN_SUBDIRS
    | FSEVENT_FLAG_USER_DROPPED
    | FSEVENT_FLAG_KERNEL_DROPPED
    | FSEVENT_FLAG_ROOT_CHANGED
    | FSEVENT_FLAG_MOUNT
    | FSEVENT_FLAG_UNMOUNT;
#[cfg(target_os = "macos")]
const FSEVENT_FLAG_ITEM_CREATED: u32 = 0x0000_0100;
#[cfg(target_os = "macos")]
const FSEVENT_FLAG_ITEM_REMOVED: u32 = 0x0000_0200;
#[cfg(target_os = "macos")]
const FSEVENT_FLAG_ITEM_RENAMED: u32 = 0x0000_0800;
#[cfg(target_os = "macos")]
const FSEVENT_FLAG_ITEM_IS_DIR: u32 = 0x0002_0000;
#[cfg(target_os = "macos")]
const FSEVENT_FLAG_ITEM_REMOVED_OR_RENAMED: u32 =
    FSEVENT_FLAG_ITEM_REMOVED | FSEVENT_FLAG_ITEM_RENAMED;
#[cfg(target_os = "macos")]
const FSEVENT_FLAG_ITEM_NAMESPACE_MUTATION: u32 =
    FSEVENT_FLAG_ITEM_CREATED | FSEVENT_FLAG_ITEM_REMOVED_OR_RENAMED;

#[cfg(target_os = "macos")]
fn start_fsevents(
    wps: &[PathBuf],
) -> Option<(CfRef, CfRef, *mut MacSink, OwnedFd)> {
    let cs: Vec<CString> = wps
        .iter()
        .map(|p| CString::new(p.as_os_str().as_bytes()).ok())
        .collect::<Option<_>>()?;
    let mut fds = [-1; 2];
    if unsafe { libc::pipe(fds.as_mut_ptr()) } != 0 {
        return None;
    }
    let (rx, tx) = unsafe {
        (OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1]))
    };
    for fd in [rx.as_raw_fd(), tx.as_raw_fd()] {
        let fd_fl = unsafe { libc::fcntl(fd, libc::F_GETFD) };
        let st_fl = unsafe { libc::fcntl(fd, libc::F_GETFL) };
        if fd_fl < 0
            || st_fl < 0
            || unsafe {
                libc::fcntl(fd, libc::F_SETFD, fd_fl | libc::FD_CLOEXEC)
            } < 0
            || unsafe {
                libc::fcntl(fd, libc::F_SETFL, st_fl | libc::O_NONBLOCK)
            } < 0
        {
            return None;
        }
    }
    let sink = Box::into_raw(Box::new(MacSink {
        tx,
        q: Mutex::new(MacQueue::default()),
    }));
    let null = std::ptr::null_mut();
    let ctx =
        FsCtx { version: 0, info: sink.cast(), cb: [std::ptr::null(); 3] };
    unsafe {
        let cfs: Vec<_> = cs
            .iter()
            .map(|c| {
                CFStringCreateWithFileSystemRepresentation(null, c.as_ptr())
            })
            .filter(|r| !r.is_null())
            .collect();
        let cb = (&raw const kCFTypeArrayCallBacks).cast();
        let arr = CFArrayCreate(null, cfs.as_ptr(), cfs.len() as isize, cb);
        let s = (cfs.len() == cs.len() && !arr.is_null())
            .then(|| {
                FSEventStreamCreate(
                    null,
                    on_fsevents,
                    &ctx,
                    arr,
                    u64::MAX,
                    0.02,
                    FSEVENT_STREAM_CREATE_FLAGS,
                )
            })
            .unwrap_or(null);
        for r in cfs.into_iter().chain([arr]).filter(|r| !r.is_null()) {
            CFRelease(r);
        }
        if !s.is_null() {
            let q = dispatch_queue_create(c"io.zrg.fs".as_ptr(), null);
            FSEventStreamSetDispatchQueue(s, q);
            if FSEventStreamStart(s) != 0 {
                return Some((s, q, sink, rx));
            }
            FSEventStreamInvalidate(s);
            FSEventStreamRelease(s);
            dispatch_release(q);
        }
        drop(Box::from_raw(sink));
        None
    }
}

#[cfg(target_os = "macos")]
pub(super) struct OsRepoWatch {
    stream: CfRef,
    queue: CfRef,
    sink: *mut MacSink,
    rx: OwnedFd,
    cdir_canon: PathBuf,
    zidx_name: Vec<u8>,
    ext_roots: Vec<PathBuf>,
    ext_state: ExternalState,
    new_dirs: HashSet<PathBuf>,
}

#[cfg(target_os = "macos")]
unsafe impl Send for OsRepoWatch {}

#[cfg(target_os = "macos")]
impl Drop for OsRepoWatch {
    fn drop(&mut self) {
        extern "C" fn noop(_: CfRef) {}
        unsafe {
            FSEventStreamStop(self.stream);
            FSEventStreamInvalidate(self.stream);
            FSEventStreamRelease(self.stream);
            dispatch_sync_f(self.queue, std::ptr::null_mut(), noop);
            dispatch_release(self.queue);
            drop(Box::from_raw(self.sink));
        }
    }
}

#[cfg(target_os = "macos")]
impl OsRepoWatch {
    pub(super) fn open_and_arm(
        root: &Path,
        cdir: &Path,
        zidx_name: Vec<u8>,
        idx: &LoadedIndex,
        dirty: &mut BTreeSet<u32>,
        r_id: &mut (u64, u64),
    ) -> Result<Self, bool> {
        let cdir_canon = fs::canonicalize(cdir).map_err(|_| false)?;
        let reads = ignore::gitignore::WalkIgnoreObserverGuard::start();
        let ext_ps = external_ignore_paths(root, idx);
        if !idx.matches_live_external_ignores(root) {
            return Err(true);
        }
        let (mut ext_roots, mut ext_ok) = (Vec::new(), ext_ps.is_some());
        for p in ext_ps
            .unwrap_or_default()
            .into_iter()
            .chain(reads.snapshot().into_keys())
        {
            match canon_anc_dir(&p) {
                Some(d) if d != root && !d.starts_with(root) => {
                    ext_roots.push(d)
                }
                Some(_) => {}
                None => ext_ok = false,
            }
        }
        ext_roots.sort();
        ext_roots.dedup();
        let mut wps = ext_roots.clone();
        wps.extend([root.to_path_buf(), cdir_canon.clone()]);
        wps.sort();
        wps.dedup();
        let (stream, queue, sink, rx) = start_fsevents(&wps).ok_or(false)?;
        let ext_state = if ext_ok {
            ExternalState::Matching
        } else {
            ExternalState::Unwatchable
        };
        let mut w = Self {
            stream,
            queue,
            sink,
            rx,
            cdir_canon,
            zidx_name,
            ext_roots,
            ext_state,
            new_dirs: HashSet::new(),
        };
        let v = verify_and_compare_dirs(root, idx, |_, _| Ok(Some(())))?;
        *r_id = v.root_dev_ino;
        dirty.extend(v.dirty);
        if ignore_stamps_match(idx, v.root_fd.raw()).is_none()
            || !v.new_dirs.into_iter().all(|(_, d)| w.watch_new_tree(d))
            || !idx.matches_live_external_ignores(root)
        {
            return Err(true);
        }
        Ok(w)
    }

    #[inline]
    pub(super) fn poll_fd(&self) -> libc::c_int {
        self.rx.as_raw_fd()
    }

    fn watch_new_tree(&mut self, top: PathBuf) -> bool {
        walk_unindexed_tree(top, |dir| {
            self.new_dirs.insert(dir.to_path_buf());
            Some(self.new_dirs.len() <= MAX_NEW_DIRS)
        })
    }

    pub(super) fn external_ignores_match(
        &mut self,
        root: &Path,
        idx: &LoadedIndex,
        inv: &mut bool,
    ) -> bool {
        if self.ext_state == ExternalState::Matching {
            return true;
        }
        if !idx.matches_live_external_ignores(root) {
            *inv = true;
            return false;
        }
        if self.ext_state == ExternalState::Unknown {
            self.ext_state = ExternalState::Matching;
        }
        true
    }

    pub(super) fn drain_events(
        &mut self,
        root: &Path,
        idx: &LoadedIndex,
        flush: bool,
        dirty: &mut BTreeSet<u32>,
        inv: &mut bool,
        replaced: &mut bool,
    ) {
        if flush {
            unsafe { FSEventStreamFlushSync(self.stream) };
        }
        let mut tmp = [0u8; 64];
        loop {
            let n = unsafe {
                libc::read(self.poll_fd(), tmp.as_mut_ptr().cast(), 64)
            };
            if n > 0 {
                continue;
            }
            if n < 0
                && io::Error::last_os_error().raw_os_error()
                    == Some(libc::EINTR)
            {
                continue;
            }
            break;
        }
        let (batch, overflow) = {
            let mut q = unsafe { &*self.sink }
                .q
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            let ov = std::mem::replace(&mut q.overflow, false);
            (std::mem::take(&mut q.evs), ov)
        };
        if overflow {
            *inv = true;
            return;
        }
        for (raw, fl) in batch {
            if (fl & FSEVENT_FLAG_RESCAN_OR_ROOT_MASK) != 0 {
                return *inv = true;
            }
            let rep = Path::new(OsStr::from_bytes(&raw));
            let alt = rep
                .strip_prefix("/System/Volumes/Data")
                .ok()
                .map(|r| Path::new("/").join(r));
            let under = |b: &Path| {
                rep.strip_prefix(b)
                    .or_else(|_| alt.as_deref().unwrap_or(rep).strip_prefix(b))
                    .ok()
            };
            if let Some(rc) = under(&self.cdir_canon) {
                let b = rc.as_os_str().as_bytes();
                *replaced |= b.is_empty() || b == self.zidx_name.as_slice();
            }
            if self.ext_state == ExternalState::Matching
                && self.ext_roots.iter().any(|r| under(r).is_some())
            {
                self.ext_state = ExternalState::Unknown;
            }
            if let Some(rp) = under(root) {
                self.on_repo_event(root, idx, rp, fl, dirty, inv);
                if *inv {
                    return;
                }
            }
        }
    }

    fn on_repo_event(
        &mut self,
        root: &Path,
        idx: &LoadedIndex,
        rp: &Path,
        fl: u32,
        dirty: &mut BTreeSet<u32>,
        inv: &mut bool,
    ) {
        use crate::trigram_index::zidx_scope::find_dir;
        let Some(rel) = rp.to_str() else { return *inv = true };
        if rel.is_empty() {
            return mark_dirty(dirty, 0, inv);
        }
        if rel == ".git" || rel.starts_with(".git/") {
            if self.ext_state == ExternalState::Matching {
                self.ext_state = ExternalState::Unknown;
            }
            *inv |= matches!(rel, ".git" | ".git/info")
                || rel.starts_with(".git/info/");
            return;
        }
        if rel.split('/').any(|s| is_ignore_or_git(s.as_bytes())) {
            return *inv = true;
        }
        if idx.skipped_dirs().iter().any(|sp| {
            idx.str_at(sp.off, sp.len).is_some_and(|sd| {
                rel.strip_prefix(sd).is_some_and(|r| r.starts_with('/'))
            })
        }) {
            return;
        }
        let base = idx.dirs().as_ptr() as usize;
        let di_of = |r: &_| {
            ((std::ptr::from_ref(r) as usize - base) / size_of_val(r)) as u32
        };
        if let Some(r) = find_dir(idx, rel) {
            return if (fl & FSEVENT_FLAG_ITEM_REMOVED_OR_RENAMED) != 0 {
                *inv = true
            } else {
                mark_dirty(dirty, di_of(r), inv)
            };
        }
        let mut anc = rel;
        let di = loop {
            anc = anc.rsplit_once('/').map_or("", |(p, _)| p);
            if let Some(drec) = find_dir(idx, anc) {
                break di_of(drec);
            }
            if anc.is_empty() {
                break 0;
            }
        };
        let bad = if (fl & FSEVENT_FLAG_ITEM_IS_DIR) != 0 {
            (fl & FSEVENT_FLAG_ITEM_REMOVED_OR_RENAMED) != 0
                || ((fl & FSEVENT_FLAG_ITEM_CREATED) != 0
                    && !self.watch_new_tree(root.join(rel)))
        } else if (fl & FSEVENT_FLAG_ITEM_NAMESPACE_MUTATION) == 0 {
            false
        } else {
            let p_path = root.join(rel);
            fs::symlink_metadata(&p_path)
                .is_ok_and(|m| m.is_file() && m.nlink() > 1)
                || rel.rsplit_once('/').is_some_and(|(p, _)| {
                    let dp = root.join(p);
                    p != anc
                        && !self.new_dirs.contains(&dp)
                        && !self.watch_new_tree(dp)
                })
        };
        if bad { *inv = true } else { mark_dirty(dirty, di, inv) }
    }
}
