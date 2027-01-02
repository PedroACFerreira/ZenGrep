use std::{
    ffi::{CStr, c_void},
    fs::{self, File},
    io,
    ops::ControlFlow,
    os::windows::{
        ffi::OsStrExt,
        fs::{FileExt, OpenOptionsExt},
        io::AsRawHandle,
        process::CommandExt,
    },
    path::{Path, PathBuf},
    process::{Command, Stdio},
    time::{SystemTime, UNIX_EPOCH},
};

use crate::flags::SortModeKind;

use super::{
    super::{DiskDirRec, FxHashMap, LoadedIndex},
    DirEntryKind, ensure_private_cache_dir, join_rel,
};

type Handle = *mut c_void;
const INVALID_HANDLE_VALUE: Handle = (-1isize) as Handle;

const LOCKFILE_FAIL_IMMEDIATELY: u32 = 0x0000_0001;
const LOCKFILE_EXCLUSIVE_LOCK: u32 = 0x0000_0002;
const MOVEFILE_REPLACE_EXISTING: u32 = 0x0000_0001;
const FILE_ATTRIBUTE_DIRECTORY: u32 = 0x0000_0010;
const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0000_0400;
const IO_REPARSE_TAG_MOUNT_POINT: u32 = 0xA000_0003;
const IO_REPARSE_TAG_SYMLINK: u32 = 0xA000_000C;
const FILE_READ_ATTRIBUTES: u32 = 0x0000_0080;
const OPEN_EXISTING: u32 = 3;
const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;
const FILE_BASIC_INFO_CLASS: i32 = 0;
const FILE_ATTRIBUTE_TAG_INFO_CLASS: i32 = 9;
const FILE_ID_INFO_CLASS: i32 = 18;
const FIND_EX_INFO_BASIC: i32 = 1;
const FIND_EX_SEARCH_NAME_MATCH: i32 = 0;
const FIND_FIRST_EX_LARGE_FETCH: u32 = 0x0000_0002;
const GET_FILE_EX_INFO_STANDARD: i32 = 0;
const SHARE_ALL: u32 = 0x07; // FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE
const SHARE_READ_DELETE: u32 = 0x05; // FILE_SHARE_READ | FILE_SHARE_DELETE (blocks concurrent writers during mmap)
const DETACHED_CREATION_FLAGS: u32 = 0x0800_4200; // CREATE_NO_WINDOW | BELOW_NORMAL_PRIORITY_CLASS | CREATE_NEW_PROCESS_GROUP
const WIN_EPOCH_DIFF_100NS: u64 = 116_444_736_000_000_000;

#[inline]
const fn is_reparse_symlink_or_junction(reparse_tag: u32) -> bool {
    matches!(reparse_tag, IO_REPARSE_TAG_SYMLINK | IO_REPARSE_TAG_MOUNT_POINT)
}

#[repr(C)]
#[derive(Clone, Copy)]
struct FileTime {
    low: u32,
    high: u32,
}

#[repr(C)]
struct Win32FileAttributeData {
    attrs: u32,
    creation_time: FileTime,
    last_access_time: FileTime,
    last_write_time: FileTime,
    size_high: u32,
    size_low: u32,
}
const _: () = assert!(std::mem::size_of::<Win32FileAttributeData>() == 36);

#[repr(C)]
struct Win32FindDataW {
    attrs: u32,
    creation_time: FileTime,
    last_access_time: FileTime,
    last_write_time: FileTime,
    size_high: u32,
    size_low: u32,
    reserved0: u32,
    reserved1: u32,
    file_name: [u16; 260],
    alt_file_name: [u16; 14],
}
const _: () = assert!(std::mem::size_of::<Win32FindDataW>() == 592);

#[repr(C)]
struct ByHandleFileInformation {
    attrs: u32,
    creation_time: FileTime,
    last_access_time: FileTime,
    last_write_time: FileTime,
    volume_serial: u32,
    size_high: u32,
    size_low: u32,
    number_of_links: u32,
    file_index_high: u32,
    file_index_low: u32,
}
const _: () = assert!(std::mem::size_of::<ByHandleFileInformation>() == 52);

#[repr(C)]
#[derive(Default)]
struct FileBasicInfo {
    creation_time: i64,
    last_access_time: i64,
    last_write_time: i64,
    change_time: i64,
    file_attributes: u32,
}
const _: () = assert!(std::mem::size_of::<FileBasicInfo>() == 40);

#[repr(C)]
#[derive(Default)]
struct FileAttributeTagInfo {
    attrs: u32,
    reparse_tag: u32,
}
const _: () = assert!(std::mem::size_of::<FileAttributeTagInfo>() == 8);

#[repr(C)]
#[derive(Default)]
struct FileIdInfo {
    volume_serial: u64,
    file_id: [u8; 16],
}
const _: () = assert!(std::mem::size_of::<FileIdInfo>() == 24);

#[repr(C)]
struct Overlapped {
    internal: usize,
    internal_high: usize,
    offset: u32,
    offset_high: u32,
    event: Handle,
}

#[link(name = "kernel32")]
unsafe extern "system" {
    fn CreateFileW(
        file_name: *const u16,
        desired_access: u32,
        share_mode: u32,
        security_attributes: *mut c_void,
        creation_disposition: u32,
        flags_and_attributes: u32,
        template_file: Handle,
    ) -> Handle;
    fn CloseHandle(object: Handle) -> i32;
    fn GetFileInformationByHandle(
        file: Handle,
        file_information: *mut ByHandleFileInformation,
    ) -> i32;
    fn GetFileInformationByHandleEx(
        file: Handle,
        info_class: i32,
        file_information: *mut c_void,
        buffer_size: u32,
    ) -> i32;
    fn LockFileEx(
        file: Handle,
        flags: u32,
        reserved: u32,
        bytes_low: u32,
        bytes_high: u32,
        overlapped: *mut Overlapped,
    ) -> i32;
    fn UnlockFileEx(
        file: Handle,
        reserved: u32,
        bytes_low: u32,
        bytes_high: u32,
        overlapped: *mut Overlapped,
    ) -> i32;
    fn MoveFileExW(
        existing: *const u16,
        new_name: *const u16,
        flags: u32,
    ) -> i32;
    fn GetFileAttributesExW(
        name: *const u16,
        info_level: i32,
        info: *mut c_void,
    ) -> i32;
    fn FindFirstFileExW(
        name: *const u16,
        info_level: i32,
        find_data: *mut c_void,
        search_op: i32,
        filter: *mut c_void,
        additional_flags: u32,
    ) -> Handle;
    fn FindNextFileW(find_file: Handle, find_data: *mut Win32FindDataW)
    -> i32;
    fn FindClose(find_file: Handle) -> i32;
}

#[inline]
const fn ft_u64(ft: FileTime) -> u64 {
    (ft.low as u64) | ((ft.high as u64) << 32)
}

#[inline]
pub(in crate::trigram_index) const fn win_filetime_to_unix_ns(
    ft: u64,
) -> (i64, i64) {
    let unix_100ns = ft.saturating_sub(WIN_EPOCH_DIFF_100NS);
    (
        (unix_100ns / 10_000_000) as i64,
        ((unix_100ns % 10_000_000) * 100) as i64,
    )
}

fn to_wide_with_suffix(p: &Path, suffix: &[u16]) -> Vec<u16> {
    let raw: Vec<u16> = p.as_os_str().encode_wide().collect();
    let long = raw.len() + suffix.len() >= 246;
    let need_drive_verbatim = long
        && raw.get(1) == Some(&u16::from(b':'))
        && raw
            .first()
            .is_some_and(|&c| c <= 0x7f && (c as u8).is_ascii_alphabetic())
        && matches!(raw.get(2), Some(0x5c | 0x2f));
    let need_unc_verbatim = long
        && raw.starts_with(&[0x5c, 0x5c])
        && !matches!(raw.get(2), Some(0x3f | 0x2e | 0x5c) | None);
    let mut out = Vec::with_capacity(raw.len() + suffix.len() + 9);
    if need_drive_verbatim {
        out.extend_from_slice(&[0x5c, 0x5c, 0x3f, 0x5c]); // `\\?\`
        out.extend(raw.into_iter().map(|c| if c == 0x2f { 0x5c } else { c }));
    } else if need_unc_verbatim {
        out.extend_from_slice(&[
            0x5c, 0x5c, 0x3f, 0x5c, 0x55, 0x4e, 0x43, 0x5c,
        ]); // `\\?\UNC\`
        out.extend(raw[2..].iter().map(|&c| if c == 0x2f { 0x5c } else { c }));
    } else if raw.starts_with(&[0x5c, 0x5c, 0x3f, 0x5c]) {
        out.extend(raw.into_iter().map(|c| if c == 0x2f { 0x5c } else { c }));
    } else {
        out.extend_from_slice(&raw);
    }
    if out.starts_with(&[0x5c, 0x5c, 0x3f, 0x5c]) {
        out.extend(suffix.iter().map(|&c| if c == 0x2f { 0x5c } else { c }));
    } else {
        out.extend_from_slice(suffix);
    }
    out.push(0);
    out
}

#[inline]
fn to_wide_nul(p: &Path) -> Vec<u16> {
    to_wide_with_suffix(p, &[])
}

#[derive(Clone, Copy)]
pub(in crate::trigram_index) struct VfsStat {
    mtime_sec: i64,
    mtime_nsec: i64,
    ctime_sec: i64,
    ctime_nsec: i64,
    atime_sec: i64,
    atime_nsec: i64,
    size: u64,
    ino: u64,
    dev_serial: u64,
    attrs: u32,
    multi_hardlink: bool,
    is_link_reparse: bool,
}

impl VfsStat {
    #[inline]
    #[allow(clippy::too_many_arguments)]
    fn from_parts(
        attrs: u32,
        ctime: FileTime,
        atime: FileTime,
        mtime: FileTime,
        size_hi: u32,
        size_lo: u32,
        ino: u64,
        multi_hardlink: bool,
        is_link_reparse: bool,
    ) -> Self {
        let (mtime_sec, mtime_nsec) = win_filetime_to_unix_ns(ft_u64(mtime));
        let (ctime_sec, ctime_nsec) = win_filetime_to_unix_ns(ft_u64(ctime));
        let (atime_sec, atime_nsec) = win_filetime_to_unix_ns(ft_u64(atime));
        Self {
            mtime_sec,
            mtime_nsec,
            ctime_sec,
            ctime_nsec,
            atime_sec,
            atime_nsec,
            size: (size_lo as u64) | ((size_hi as u64) << 32),
            ino: if ino == 0 { 1 } else { ino },
            dev_serial: 0,
            attrs,
            multi_hardlink,
            is_link_reparse,
        }
    }

    fn from_meta(m: &fs::Metadata) -> Self {
        use std::os::windows::fs::MetadataExt;
        let (mtime_sec, mtime_nsec) =
            win_filetime_to_unix_ns(m.last_write_time());
        let (ctime_sec, ctime_nsec) =
            win_filetime_to_unix_ns(m.creation_time());
        let (atime_sec, atime_nsec) =
            win_filetime_to_unix_ns(m.last_access_time());
        let attrs = if m.is_dir() { FILE_ATTRIBUTE_DIRECTORY } else { 0 };
        Self {
            mtime_sec,
            mtime_nsec,
            ctime_sec,
            ctime_nsec,
            atime_sec,
            atime_nsec,
            size: m.len(),
            ino: 1,
            dev_serial: 0,
            attrs,
            multi_hardlink: false,
            is_link_reparse: m.file_type().is_symlink(),
        }
    }

    #[inline]
    pub(in crate::trigram_index) fn dev_serial(self) -> u64 {
        self.dev_serial
    }

    #[inline]
    pub(in crate::trigram_index) fn to_stamp(
        self,
    ) -> crate::trigram_index::StatStamp {
        crate::trigram_index::StatStamp {
            mtime_sec: self.mtime_sec,
            mtime_nsec: self.mtime_nsec,
            ctime_sec: self.ctime_sec,
            ctime_nsec: self.ctime_nsec,
            size: self.size,
            ino: self.ino,
            multi_hardlink: self.multi_hardlink,
        }
    }

    #[inline]
    pub(in crate::trigram_index) fn is_reg(&self) -> bool {
        (self.attrs & FILE_ATTRIBUTE_DIRECTORY) == 0 && !self.is_link_reparse
    }

    #[inline]
    pub(in crate::trigram_index) fn is_dir(&self) -> bool {
        (self.attrs & FILE_ATTRIBUTE_DIRECTORY) != 0
    }

    #[inline]
    pub(in crate::trigram_index) fn is_reparse(&self) -> bool {
        self.is_link_reparse
    }

    #[inline]
    pub(in crate::trigram_index) fn size(&self) -> u64 {
        self.size
    }

    #[inline]
    pub(in crate::trigram_index) fn sort_ts(
        &self,
        kind: SortModeKind,
    ) -> (i64, i32) {
        match kind {
            SortModeKind::LastModified => {
                (self.mtime_sec, self.mtime_nsec as i32)
            }
            SortModeKind::LastAccessed => {
                (self.atime_sec, self.atime_nsec as i32)
            }
            SortModeKind::Created | SortModeKind::Path => unreachable!(),
        }
    }

    #[inline]
    pub(in crate::trigram_index) fn matches_times_ino(
        &self,
        mtime_sec: i64,
        mtime_nsec: i64,
        ctime_sec: i64,
        ctime_nsec: i64,
        ino: u64,
    ) -> bool {
        self.mtime_sec == mtime_sec
            && self.mtime_nsec == mtime_nsec
            && self.ctime_sec == ctime_sec
            && self.ctime_nsec == ctime_nsec
            && self.ino == ino
    }
}

fn reparse_tag_via_find(wide_path: *const u16) -> u32 {
    let mut fd = std::mem::MaybeUninit::<Win32FindDataW>::uninit();
    let h = unsafe {
        FindFirstFileExW(
            wide_path,
            FIND_EX_INFO_BASIC,
            fd.as_mut_ptr().cast(),
            FIND_EX_SEARCH_NAME_MATCH,
            std::ptr::null_mut(),
            0,
        )
    };
    if h == INVALID_HANDLE_VALUE {
        return 0;
    }
    let tag = unsafe { fd.assume_init_ref().reserved0 };
    unsafe {
        let _ = FindClose(h);
    }
    tag
}

fn stat_from_raw_handle(
    h: Handle,
    wide_fallback: Option<*const u16>,
) -> io::Result<VfsStat> {
    let mut bh = std::mem::MaybeUninit::<ByHandleFileInformation>::uninit();
    if unsafe { GetFileInformationByHandle(h, bh.as_mut_ptr()) } == 0 {
        return Err(io::Error::last_os_error());
    }
    let b = unsafe { bh.assume_init() };
    let is_link_reparse = if (b.attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
        let mut ti = FileAttributeTagInfo::default();
        let tag = if unsafe {
            GetFileInformationByHandleEx(
                h,
                FILE_ATTRIBUTE_TAG_INFO_CLASS,
                (&raw mut ti).cast(),
                std::mem::size_of::<FileAttributeTagInfo>() as u32,
            )
        } != 0
        {
            ti.reparse_tag
        } else {
            wide_fallback.map_or(0, reparse_tag_via_find)
        };
        is_reparse_symlink_or_junction(tag)
    } else {
        false
    };
    let mut raw_ino =
        (u64::from(b.file_index_high) << 32) | u64::from(b.file_index_low);
    let mut dev_serial = u64::from(b.volume_serial);
    if raw_ino == 0 {
        let mut id_info = FileIdInfo::default();
        if unsafe {
            GetFileInformationByHandleEx(
                h,
                FILE_ID_INFO_CLASS,
                (&raw mut id_info).cast(),
                std::mem::size_of::<FileIdInfo>() as u32,
            )
        } != 0
        {
            let lo =
                u64::from_le_bytes(id_info.file_id[..8].try_into().unwrap());
            let hi =
                u64::from_le_bytes(id_info.file_id[8..].try_into().unwrap());
            let folded =
                lo ^ hi.rotate_left(31).wrapping_mul(0x9e37_79b9_7f4a_7c15);
            if folded != 0 {
                raw_ino = folded;
            }
            if id_info.volume_serial != 0 {
                dev_serial = id_info.volume_serial;
            }
        }
    }
    let multi_hardlink =
        (b.attrs & FILE_ATTRIBUTE_DIRECTORY) == 0 && b.number_of_links > 1;
    let mut basic = FileBasicInfo::default();
    let ctime_ft = if unsafe {
        GetFileInformationByHandleEx(
            h,
            FILE_BASIC_INFO_CLASS,
            (&raw mut basic).cast(),
            std::mem::size_of::<FileBasicInfo>() as u32,
        )
    } != 0
        && basic.change_time > 0
    {
        let raw = basic.change_time as u64;
        FileTime { low: raw as u32, high: (raw >> 32) as u32 }
    } else {
        b.creation_time
    };
    let mut st = VfsStat::from_parts(
        b.attrs,
        ctime_ft,
        b.last_access_time,
        b.last_write_time,
        b.size_high,
        b.size_low,
        raw_ino,
        multi_hardlink,
        is_link_reparse,
    );
    st.dev_serial = dev_serial;
    Ok(st)
}

#[inline]
pub(in crate::trigram_index) fn stat_open_file(
    file: &File,
) -> io::Result<VfsStat> {
    stat_from_raw_handle(file.as_raw_handle(), None)
}

pub(in crate::trigram_index) fn stat_path_os(
    path: &Path,
    follow_symlink: bool,
) -> io::Result<VfsStat> {
    let wide = to_wide_nul(path);
    let flags = FILE_FLAG_BACKUP_SEMANTICS
        | if follow_symlink { 0 } else { FILE_FLAG_OPEN_REPARSE_POINT };
    let h = unsafe {
        CreateFileW(
            wide.as_ptr(),
            FILE_READ_ATTRIBUTES,
            SHARE_ALL,
            std::ptr::null_mut(),
            OPEN_EXISTING,
            flags,
            std::ptr::null_mut(),
        )
    };
    let open_err = if h != INVALID_HANDLE_VALUE {
        struct CloseGuard(Handle);
        impl Drop for CloseGuard {
            fn drop(&mut self) {
                unsafe {
                    let _ = CloseHandle(self.0);
                }
            }
        }
        let _guard = CloseGuard(h);
        match stat_from_raw_handle(h, Some(wide.as_ptr())) {
            Ok(st) => return Ok(st),
            Err(err) => err,
        }
    } else {
        io::Error::last_os_error()
    };
    if follow_symlink {
        return fs::metadata(path)
            .map(|m| VfsStat::from_meta(&m))
            .map_err(|_| open_err);
    }
    let mut data = std::mem::MaybeUninit::<Win32FileAttributeData>::uninit();
    if unsafe {
        GetFileAttributesExW(
            wide.as_ptr(),
            GET_FILE_EX_INFO_STANDARD,
            data.as_mut_ptr().cast(),
        )
    } == 0
    {
        return Err(open_err);
    }
    let d = unsafe { data.assume_init() };
    let is_link = (d.attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0
        && is_reparse_symlink_or_junction(reparse_tag_via_find(wide.as_ptr()));
    Ok(VfsStat::from_parts(
        d.attrs,
        d.creation_time,
        d.last_access_time,
        d.last_write_time,
        d.size_high,
        d.size_low,
        1,
        false,
        is_link,
    ))
}

#[inline]
fn stat_nofollow(path: &Path) -> io::Result<VfsStat> {
    stat_path_os(path, false)
}

#[inline]
fn stat_path(path: &Path, follow_symlink: bool) -> io::Result<VfsStat> {
    stat_path_os(path, follow_symlink)
}

fn verify_rel_no_reparse_dirs(base: &Path, rel: &str) -> io::Result<PathBuf> {
    let mut cur = base.to_path_buf();
    if rel.is_empty() || rel == "." {
        return Ok(cur);
    }
    let mut parts = rel.split('/').peekable();
    while let Some(seg) = parts.next() {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." || seg.contains(['\\', '\0']) {
            return Err(io::Error::from(io::ErrorKind::PermissionDenied));
        }
        cur.push(seg);
        if parts.peek().is_some() {
            let st = stat_nofollow(&cur)?;
            if !st.is_dir() || st.is_reparse() {
                return Err(io::Error::from(io::ErrorKind::NotADirectory));
            }
        }
    }
    Ok(cur)
}

#[inline]
fn entry_kind_from_attrs(attrs: u32, reserved0: u32) -> DirEntryKind {
    if (attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0
        && is_reparse_symlink_or_junction(reserved0)
    {
        DirEntryKind::Symlink
    } else if (attrs & FILE_ATTRIBUTE_DIRECTORY) != 0 {
        DirEntryKind::Dir
    } else {
        DirEntryKind::Regular
    }
}

fn find_first_sweep<R>(
    dir: &Path,
    mut on_entry: impl FnMut(&[u16], VfsStat, DirEntryKind) -> ControlFlow<R>,
) -> io::Result<Option<R>> {
    let last_is_sep = dir
        .as_os_str()
        .as_encoded_bytes()
        .last()
        .is_some_and(|b| matches!(b, b'\\' | b'/'));
    let pat_suffix: &[u16] = if last_is_sep { &[0x2a] } else { &[0x5c, 0x2a] }; // `*` or `\*`
    let wide_pat = to_wide_with_suffix(dir, pat_suffix);
    let mut fd = std::mem::MaybeUninit::<Win32FindDataW>::uninit();
    let handle = unsafe {
        FindFirstFileExW(
            wide_pat.as_ptr(),
            FIND_EX_INFO_BASIC,
            fd.as_mut_ptr().cast(),
            FIND_EX_SEARCH_NAME_MATCH,
            std::ptr::null_mut(),
            FIND_FIRST_EX_LARGE_FETCH,
        )
    };
    if handle == INVALID_HANDLE_VALUE {
        let err = io::Error::last_os_error();
        return if err.raw_os_error() == Some(2) {
            Ok(None)
        } else {
            Err(err)
        };
    }
    struct FindGuard(Handle);
    impl Drop for FindGuard {
        fn drop(&mut self) {
            unsafe {
                let _ = FindClose(self.0);
            }
        }
    }
    let _guard = FindGuard(handle);
    loop {
        let d = unsafe { fd.assume_init_ref() };
        let nul_pos = d
            .file_name
            .iter()
            .position(|&c| c == 0)
            .unwrap_or(d.file_name.len());
        let wname = &d.file_name[..nul_pos];
        let is_dot = wname == [0x2e] || wname == [0x2e, 0x2e];
        if !is_dot {
            let is_link = (d.attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0
                && is_reparse_symlink_or_junction(d.reserved0);
            let st = VfsStat::from_parts(
                d.attrs,
                d.creation_time,
                d.last_access_time,
                d.last_write_time,
                d.size_high,
                d.size_low,
                1,
                false,
                is_link,
            );
            let kind = entry_kind_from_attrs(d.attrs, d.reserved0);
            if let ControlFlow::Break(val) = on_entry(wname, st, kind) {
                return Ok(Some(val));
            }
        }
        if unsafe { FindNextFileW(handle, fd.as_mut_ptr()) } == 0 {
            let err = io::Error::last_os_error();
            return if err.raw_os_error() == Some(18) {
                Ok(None)
            } else {
                Err(err)
            };
        }
    }
}

fn populate_dir_map(
    dir: &Path,
    out: &mut FxHashMap<Box<str>, VfsStat>,
) -> io::Result<()> {
    out.clear();
    let _ = find_first_sweep(dir, |wname, st, _| {
        if let Ok(s) = String::from_utf16(wname) {
            out.insert(s.into_boxed_str(), st);
        }
        ControlFlow::Continue::<()>(())
    })?;
    Ok(())
}

#[derive(Debug)]
pub(in crate::trigram_index) struct RootDirHandle(PathBuf);

pub(in crate::trigram_index) type RawRootDir<'a> = &'a Path;

impl RootDirHandle {
    pub(in crate::trigram_index) fn open(p: &Path) -> io::Result<Self> {
        let cleaned = super::clean_verbatim_path(p);
        let st = stat_path(&cleaned, true)?;
        if !st.is_dir() {
            return Err(io::Error::from(io::ErrorKind::NotADirectory));
        }
        Ok(Self(cleaned.into_owned()))
    }

    #[inline]
    pub(in crate::trigram_index) fn raw(&self) -> RawRootDir<'_> {
        &self.0
    }
}

#[derive(Debug)]
pub(in crate::trigram_index) struct OwnedDirFd(Option<PathBuf>);

pub(in crate::trigram_index) type RawDirRef<'a> = &'a Path;

impl OwnedDirFd {
    #[inline]
    pub(in crate::trigram_index) const fn empty() -> Self {
        Self(None)
    }

    pub(in crate::trigram_index) fn open_strict_dir(
        abs_dir: &Path,
        allow_symlink: bool,
    ) -> io::Result<Self> {
        let st = stat_nofollow(abs_dir)?;
        if (!allow_symlink && st.is_reparse()) || !st.is_dir() {
            if st.is_reparse() && allow_symlink {
                let target = stat_path(abs_dir, true)?;
                if !target.is_dir() {
                    return Err(io::Error::from(io::ErrorKind::NotADirectory));
                }
            } else {
                return Err(io::Error::from(io::ErrorKind::NotADirectory));
            }
        }
        Ok(Self(Some(abs_dir.to_path_buf())))
    }

    #[inline]
    pub(in crate::trigram_index) fn raw_opt(&self) -> Option<RawDirRef<'_>> {
        self.0.as_deref()
    }

    #[inline]
    pub(in crate::trigram_index) fn stat_entry_io(
        &self,
        name: &CStr,
        follow_symlink: bool,
    ) -> io::Result<VfsStat> {
        let base = self
            .0
            .as_deref()
            .ok_or_else(|| io::Error::from(io::ErrorKind::InvalidInput))?;
        let name_s = name
            .to_str()
            .map_err(|_| io::Error::from(io::ErrorKind::InvalidInput))?;
        stat_path(&base.join(name_s), follow_symlink)
    }

    #[inline]
    pub(in crate::trigram_index) fn stat_entry(
        &self,
        name: &CStr,
        follow_symlink: bool,
    ) -> Option<VfsStat> {
        self.stat_entry_io(name, follow_symlink).ok()
    }

    #[inline]
    pub(in crate::trigram_index) fn stat_entry_str(
        &self,
        name: &str,
        follow_symlink: bool,
    ) -> Option<VfsStat> {
        stat_path(&self.0.as_deref()?.join(name), follow_symlink).ok()
    }

    #[inline]
    pub(in crate::trigram_index) fn matches_dir_stamp(
        &self,
        stamp: &crate::trigram_index::StatStamp,
        follow_symlink: bool,
    ) -> bool {
        let Some(base) = self.0.as_deref() else { return false };
        stat_path(base, follow_symlink).is_ok_and(|st| {
            st.matches_times_ino(
                stamp.mtime_sec,
                stamp.mtime_nsec,
                stamp.ctime_sec,
                stamp.ctime_nsec,
                stamp.ino,
            )
        })
    }

    pub(in crate::trigram_index) fn for_each_entry<R>(
        &self,
        mut on_entry: impl FnMut(Result<&str, ()>, DirEntryKind) -> ControlFlow<R>,
    ) -> io::Result<Option<R>> {
        let Some(base) = self.0.as_deref() else {
            return Err(io::Error::from(io::ErrorKind::InvalidInput));
        };
        let mut utf8_buf = String::with_capacity(256);
        find_first_sweep(base, |wname, _st, kind| {
            utf8_buf.clear();
            let mut ok = true;
            for ch_res in char::decode_utf16(wname.iter().copied()) {
                match ch_res {
                    Ok(ch) => utf8_buf.push(ch),
                    Err(_) => {
                        ok = false;
                        break;
                    }
                }
            }
            on_entry(if ok { Ok(utf8_buf.as_str()) } else { Err(()) }, kind)
        })
    }

    #[inline]
    pub(in crate::trigram_index) fn for_each_entry_bytes<R>(
        &self,
        mut on_entry: impl FnMut(&[u8], DirEntryKind) -> ControlFlow<R>,
    ) -> io::Result<Option<R>> {
        self.for_each_entry(|res, kind| match res {
            Ok(s) => on_entry(s.as_bytes(), kind),
            Err(()) => ControlFlow::Continue(()),
        })
    }
}

pub(in crate::trigram_index) fn open_indexed_dir_owned(
    root: RawRootDir<'_>,
    _dir_cstr: &CStr,
    drel: &str,
    follow_only: bool,
) -> io::Result<OwnedDirFd> {
    if follow_only {
        let abs = join_rel(root, drel);
        OwnedDirFd::open_strict_dir(&abs, true)
    } else {
        let abs = verify_rel_no_reparse_dirs(root, drel)?;
        OwnedDirFd::open_strict_dir(&abs, drel.is_empty())
    }
}

#[inline]
pub(in crate::trigram_index) fn open_indexed_dir_result(
    idx: &LoadedIndex,
    root: RawRootDir<'_>,
    drec: &DiskDirRec,
) -> io::Result<OwnedDirFd> {
    let drel = idx
        .str_at(drec.rel_off, drec.rel_len())
        .ok_or_else(|| io::Error::from(io::ErrorKind::InvalidData))?;
    let dir_cstr = super::dir_rel_cstr(idx, drec)
        .ok_or_else(|| io::Error::from(io::ErrorKind::InvalidData))?;
    open_indexed_dir_owned(root, dir_cstr, drel, drec.is_follow_only())
}

#[inline]
pub(in crate::trigram_index) fn open_indexed_dir_guard(
    idx: &LoadedIndex,
    root: RawRootDir<'_>,
    drec: &DiskDirRec,
) -> Option<OwnedDirFd> {
    open_indexed_dir_result(idx, root, drec).ok()
}

/// Per-worker directory handle cache querying live MFT metadata per file (`GetFileInformationByHandle`).
pub(in crate::trigram_index) struct CachedIndexedDirFd {
    dir_idx: u32,
    abs_dir: PathBuf,
    dir_stat: Option<VfsStat>,
    last_err_not_found: bool,
}

impl CachedIndexedDirFd {
    #[inline]
    pub(in crate::trigram_index) fn new() -> Self {
        Self {
            dir_idx: u32::MAX,
            abs_dir: PathBuf::new(),
            dir_stat: None,
            last_err_not_found: false,
        }
    }

    #[inline]
    pub(in crate::trigram_index) fn reset(&mut self) {
        self.dir_idx = u32::MAX;
        self.dir_stat = None;
        self.last_err_not_found = false;
    }

    #[inline]
    pub(in crate::trigram_index) fn last_err_is_not_found(&self) -> bool {
        self.last_err_not_found
    }

    pub(in crate::trigram_index) fn open_dir(
        &mut self,
        root: RawRootDir<'_>,
        dir_idx: u32,
        _dir_cstr: &CStr,
        drel: &str,
        follow_only: bool,
    ) -> Result<(), Option<io::Error>> {
        if self.dir_idx != dir_idx {
            self.dir_idx = dir_idx;
            self.dir_stat = None;
            let resolved = if follow_only {
                let p = join_rel(root, drel);
                stat_path(&p, true).and_then(|st| {
                    if st.is_dir() {
                        Ok((p, st))
                    } else {
                        Err(io::Error::from(io::ErrorKind::NotADirectory))
                    }
                })
            } else {
                verify_rel_no_reparse_dirs(root, drel).and_then(|p| {
                    let st = stat_path(&p, drel.is_empty())?;
                    if st.is_dir() && (drel.is_empty() || !st.is_reparse()) {
                        Ok((p, st))
                    } else {
                        Err(io::Error::from(io::ErrorKind::NotADirectory))
                    }
                })
            };
            match resolved {
                Ok((abs, st)) => {
                    self.abs_dir = abs;
                    self.dir_stat = Some(st);
                    self.last_err_not_found = false;
                }
                Err(err) => {
                    self.last_err_not_found =
                        err.kind() == io::ErrorKind::NotFound;
                    return Err(Some(err));
                }
            }
        }
        if self.dir_stat.is_some() { Ok(()) } else { Err(None) }
    }

    #[inline]
    pub(in crate::trigram_index) fn raw_dir(&self) -> Option<RawDirRef<'_>> {
        self.dir_stat.is_some().then_some(self.abs_dir.as_path())
    }

    #[inline]
    pub(in crate::trigram_index) fn check_cached_dir_meta(
        &self,
        _root: RawRootDir<'_>,
        _dir_cstr: &CStr,
        drec: &DiskDirRec,
    ) -> Result<bool, ()> {
        let st = self.dir_stat.ok_or(())?;
        if !st.is_dir() {
            return Err(());
        }
        Ok(drec.matches_vfs_dir(&st))
    }

    pub(in crate::trigram_index) fn stat_file(
        &mut self,
        name: &CStr,
        follow_symlink: bool,
        _batch_hint: usize,
    ) -> io::Result<VfsStat> {
        let name_s = name
            .to_str()
            .map_err(|_| io::Error::from(io::ErrorKind::InvalidInput))?;
        stat_path(&self.abs_dir.join(name_s), follow_symlink)
    }

    #[inline]
    pub(in crate::trigram_index) fn open_regular_file(
        &self,
        name: &CStr,
        follow_symlink: bool,
    ) -> io::Result<Option<(File, fs::Metadata)>> {
        let name_s = name
            .to_str()
            .map_err(|_| io::Error::from(io::ErrorKind::InvalidInput))?;
        open_regular_at_path(&self.abs_dir.join(name_s), follow_symlink)
    }
}

pub(in crate::trigram_index) fn open_regular_at_path(
    path: &Path,
    follow_symlink: bool,
) -> io::Result<Option<(File, fs::Metadata)>> {
    let mut non_link_reparse = false;
    if !follow_symlink {
        let st = stat_nofollow(path)?;
        if !st.is_reg() {
            return Ok(None);
        }
        non_link_reparse = (st.attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0;
    }
    let f = match fs::OpenOptions::new()
        .read(true)
        .share_mode(SHARE_ALL)
        .custom_flags(if follow_symlink || non_link_reparse {
            0
        } else {
            FILE_FLAG_OPEN_REPARSE_POINT
        })
        .open(path)
    {
        Ok(f) => f,
        Err(err)
            if err.kind() == io::ErrorKind::PermissionDenied
                && stat_nofollow(path).is_ok_and(|s| s.is_dir()) =>
        {
            return Ok(None);
        }
        Err(err) => return Err(err),
    };
    if !follow_symlink {
        let ok = stat_open_file(&f).is_ok_and(|fst| {
            fst.is_reg()
                && (non_link_reparse
                    || (fst.attrs & FILE_ATTRIBUTE_REPARSE_POINT) == 0)
        }) && (!non_link_reparse
            || stat_nofollow(path).is_ok_and(|s2| s2.is_reg()));
        if !ok {
            return Ok(None);
        }
    }
    let Ok(meta) = f.metadata() else { return Ok(None) };
    if !meta.is_file() {
        return Ok(None);
    }
    Ok(Some((f, meta)))
}

pub(in crate::trigram_index) fn open_root_regular_rel_nosym(
    root: RawRootDir<'_>,
    rel: &str,
) -> io::Result<(File, u64)> {
    let full = verify_rel_no_reparse_dirs(root, rel)?;
    match open_regular_at_path(&full, false)? {
        Some((f, m)) => Ok((f, m.len())),
        None => Err(io::Error::from(io::ErrorKind::IsADirectory)),
    }
}

#[inline]
pub(in crate::trigram_index) fn stat_root_dir(
    root: RawRootDir<'_>,
    _dir_cstr: &CStr,
    drel: &str,
    follow_only: bool,
) -> io::Result<VfsStat> {
    if follow_only {
        stat_path(&join_rel(root, drel), true)
    } else {
        let abs = verify_rel_no_reparse_dirs(root, drel)?;
        let st = stat_path(&abs, drel.is_empty())?;
        if !drel.is_empty() && st.is_reparse() {
            return Err(io::Error::from(io::ErrorKind::NotADirectory));
        }
        Ok(st)
    }
}

#[inline]
pub(in crate::trigram_index) fn root_dir_stat_is_rx(
    _root: RawRootDir<'_>,
    _dir_cstr: &CStr,
    st: &VfsStat,
) -> bool {
    st.is_dir()
}

#[inline]
pub(in crate::trigram_index) fn stat_root_rel(
    root: RawRootDir<'_>,
    _rel_cstr: &CStr,
    rel_s: &str,
    follow_symlink: bool,
) -> io::Result<VfsStat> {
    stat_path(&join_rel(root, rel_s), follow_symlink)
}

#[inline]
pub(in crate::trigram_index) fn raw_dir_has_entry(
    dir: RawDirRef<'_>,
    name: &CStr,
    follow_symlink: bool,
) -> bool {
    name.to_str()
        .ok()
        .is_some_and(|s| stat_path(&dir.join(s), follow_symlink).is_ok())
}

#[inline]
pub(in crate::trigram_index) fn raw_dir_has_regular_file(
    dir: RawDirRef<'_>,
    name: &CStr,
) -> bool {
    name.to_str().ok().is_some_and(|s| {
        stat_path(&dir.join(s), true).is_ok_and(|st| !st.is_dir())
    })
}

/// Single-slot parent directory `FindFirstFileExW` batch cache for timestamp sorting.
#[derive(Clone, Default)]
pub(crate) struct ParentDirFd {
    base_dir: Option<PathBuf>,
    cached_parent: PathBuf,
    loaded: bool,
    entries: FxHashMap<Box<str>, VfsStat>,
}

impl ParentDirFd {
    #[inline]
    pub(in crate::trigram_index) fn from_opt_root(
        root: Option<RawRootDir<'_>>,
    ) -> Self {
        Self {
            base_dir: root.map(Path::to_path_buf),
            cached_parent: PathBuf::new(),
            loaded: false,
            entries: FxHashMap::default(),
        }
    }

    pub(crate) fn stat_sort_ts(
        &mut self,
        path: &Path,
        kind: SortModeKind,
    ) -> Option<(i64, i32)> {
        let name = path.file_name()?.to_str()?;
        let parent = path.parent().unwrap_or_else(|| Path::new(""));
        let abs_parent = if parent.as_os_str().is_empty() {
            self.base_dir.as_deref()?.to_path_buf()
        } else if parent.is_absolute() {
            parent.to_path_buf()
        } else {
            self.base_dir.as_deref()?.join(parent)
        };
        if !self.loaded || self.cached_parent != abs_parent {
            populate_dir_map(&abs_parent, &mut self.entries).ok()?;
            self.cached_parent = abs_parent;
            self.loaded = true;
        }
        let st = self.entries.get(name).copied()?;
        let resolved = if st.is_reparse() {
            let full = self.cached_parent.join(name);
            VfsStat::from_meta(&fs::metadata(full).ok()?)
        } else {
            st
        };
        Some(resolved.sort_ts(kind))
    }
}

pub(in crate::trigram_index) fn compute_cache_dir_os() -> PathBuf {
    for (var, suffix) in [
        ("ZRG_CACHE_DIR", ""),
        ("XDG_CACHE_HOME", "zrg/v2"),
        ("LOCALAPPDATA", "zrg/v2"),
        ("USERPROFILE", ".cache/zrg/v2"),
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

pub(in crate::trigram_index) fn ensure_private_cache_dir_os(
    dir: &Path,
) -> io::Result<()> {
    fs::create_dir_all(dir)?;
    let st = stat_nofollow(dir)?;
    if !st.is_dir() || st.is_reparse() {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "unsafe or reparse-point .zidx cache directory",
        ));
    }
    Ok(())
}

pub(in crate::trigram_index) fn open_private_rw_file_os(
    path: &Path,
    truncate: bool,
) -> io::Result<File> {
    if let Ok(st) = stat_nofollow(path)
        && !st.is_reg()
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "refusing non-regular or reparse cache file",
        ));
    }
    let f = fs::OpenOptions::new()
        .create(true)
        .read(true)
        .write(true)
        .truncate(truncate)
        .share_mode(SHARE_ALL)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)?;
    let fst = stat_open_file(&f)?;
    if !fst.is_reg() || (fst.attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "refusing non-regular or reparse cache file",
        ));
    }
    Ok(f)
}

pub(in crate::trigram_index) fn open_verified_owner_regular_os(
    path: &Path,
) -> Option<(File, fs::Metadata)> {
    let st = stat_nofollow(path).ok()?;
    if !st.is_reg() {
        return None;
    }
    let non_link_reparse = (st.attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0;
    let flags =
        if non_link_reparse { 0 } else { FILE_FLAG_OPEN_REPARSE_POINT };
    const FILE_GENERIC_READ_WITH_WRITE_ATTRS: u32 = 0x0012_0089 | 0x0000_0100;
    let f = fs::OpenOptions::new()
        .access_mode(FILE_GENERIC_READ_WITH_WRITE_ATTRS)
        .share_mode(SHARE_READ_DELETE)
        .custom_flags(flags)
        .open(path)
        .or_else(|_| {
            fs::OpenOptions::new()
                .read(true)
                .share_mode(SHARE_READ_DELETE)
                .custom_flags(flags)
                .open(path)
        })
        .ok()?;
    let fst = stat_open_file(&f).ok()?;
    if !fst.is_reg()
        || (!non_link_reparse
            && (fst.attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0)
        || (non_link_reparse
            && !stat_nofollow(path).is_ok_and(|s2| s2.is_reg()))
    {
        return None;
    }
    let m = f.metadata().ok()?;
    m.is_file().then_some((f, m))
}

#[inline]
pub(in crate::trigram_index) fn try_lock_exclusive_file(
    file: &File,
    wait_lock: bool,
) -> bool {
    let mut ov: Overlapped = unsafe { std::mem::zeroed() };
    let flags = LOCKFILE_EXCLUSIVE_LOCK
        | if wait_lock { 0 } else { LOCKFILE_FAIL_IMMEDIATELY };
    unsafe { LockFileEx(file.as_raw_handle(), flags, 0, 1, 0, &mut ov) != 0 }
}

#[inline]
fn unlock_file_range(file: &File) {
    let mut ov: Overlapped = unsafe { std::mem::zeroed() };
    unsafe {
        let _ = UnlockFileEx(file.as_raw_handle(), 0, 1, 0, &mut ov);
    }
}

pub(in crate::trigram_index) fn acquire_or_adopt_flock_os(
    lock_path: &Path,
    wait_lock: bool,
) -> io::Result<Option<File>> {
    let lock_file = open_private_rw_file_os(lock_path, false)?;
    Ok(try_lock_exclusive_file(&lock_file, wait_lock).then_some(lock_file))
}

pub(in crate::trigram_index) fn spawn_background_index_build_os(
    lock_path: &Path,
    canon_root: &Path,
) {
    let Ok(exe) = std::env::current_exe() else { return };
    let _ = ensure_private_cache_dir(&super::cache_dir());
    let Ok(lf) = open_private_rw_file_os(lock_path, false) else { return };
    if !try_lock_exclusive_file(&lf, false) {
        return;
    }
    // Release right before detached spawn; child immediately re-acquires non-blocking LockFileEx.
    unlock_file_range(&lf);
    drop(lf);
    let _ = Command::new(exe)
        .arg("--zrg-build-index-internal")
        .arg(canon_root)
        .env_remove("RUNNER_TRACKING_ID")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .creation_flags(DETACHED_CREATION_FLAGS)
        .spawn();
}

pub(in crate::trigram_index) fn atomic_replace_file(
    tmp_path: &Path,
    final_path: &Path,
) -> io::Result<()> {
    let tmp_w = to_wide_nul(tmp_path);
    let final_w = to_wide_nul(final_path);
    if unsafe {
        MoveFileExW(
            tmp_w.as_ptr(),
            final_w.as_ptr(),
            MOVEFILE_REPLACE_EXISTING,
        )
    } != 0
    {
        return Ok(());
    }
    let first_err = io::Error::last_os_error();
    if !final_path.exists() {
        return Err(first_err);
    }
    // Active `CreateFileMappingW` readers with `FILE_SHARE_DELETE` allow renaming `final_path`
    // aside even when NTFS/Wine rejects overwriting the mapped destination in place.
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.subsec_nanos());
    let mut displaced = final_path.as_os_str().to_os_string();
    displaced.push(format!(".old.{}.{nanos}", std::process::id()));
    let displaced_path = PathBuf::from(displaced);
    let displaced_w = to_wide_nul(&displaced_path);
    if unsafe {
        MoveFileExW(
            final_w.as_ptr(),
            displaced_w.as_ptr(),
            MOVEFILE_REPLACE_EXISTING,
        )
    } == 0
    {
        return Err(first_err);
    }
    if unsafe {
        MoveFileExW(
            tmp_w.as_ptr(),
            final_w.as_ptr(),
            MOVEFILE_REPLACE_EXISTING,
        )
    } == 0
    {
        let err = io::Error::last_os_error();
        let _ =
            unsafe { MoveFileExW(displaced_w.as_ptr(), final_w.as_ptr(), 0) };
        return Err(err);
    }
    let _ = fs::remove_file(&displaced_path);
    Ok(())
}

pub(crate) fn read_at_full_os(
    file: &File,
    dst: &mut [u8],
    abs_off: u64,
) -> io::Result<usize> {
    let mut filled = 0usize;
    while filled < dst.len() {
        match file.seek_read(&mut dst[filled..], abs_off + filled as u64) {
            Ok(0) => break,
            Ok(n) => filled += n,
            Err(ref e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    Ok(filled)
}
