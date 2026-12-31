/*!
Automatic, never-stale 64 KiB superchunked trigram catalog (`ZRGIDX10`) for `ZenGrep` (`zrg`).

Architecture:
- **Zero repo pollution & zero `/tmp` usage:** Catalogs live under `$XDG_CACHE_HOME/zrg/v2/<hash>.zidx`,
  published atomically via `.tmp.<pid>` + `sync_data` + `rename` under `flock`.
- **Zero-copy 8-byte-aligned tables:** The header and metadata are mapped read-only and every table
  is borrowed from that mapping. `root`, `dirs`, `ignore_files`, `skipped_dirs`, and
  `skipped_files` are packed ahead of file basenames, so warm queries fault few pages. Each 64 KiB
  metadata block and each posting list is checksum-verified on first use.
- **Single-hop `openat(O_DIRECTORY)` + NUL-terminated basename `fstatat`:** Files are grouped
  contiguously by parent directory for single-descriptor freshness checks and fused searches.
*/

use std::{
    collections::{HashMap, HashSet},
    ffi::CStr,
    fs::{self, File},
    io,
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex, OnceLock,
        atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
    },
    time::SystemTime,
};

use crate::{
    flags::{HiArgs, IndexMode, IndexTarget, SearchMode},
    search::PatternMatcher,
};

#[cfg(target_endian = "little")]
const MAGIC: &[u8; 8] = b"ZRGIDX10";
#[cfg(target_endian = "big")]
const MAGIC: &[u8; 8] = b"ZRGIDB10";
/// `DiskTriEntry::post_len` of a trigram whose posting list was left out because too many chunks
/// contain it. Readers must treat it as "any chunk may match", never as "no chunk matches".
const POST_LEN_ELIDED: u32 = u32::MAX;
const META_CSUM_BLOCK_BYTES: usize = 65_536;
const EAGER_META_VERIFY_MAX_BYTES: usize = 128 * 1024;
const DIR_LEN_FLAG_HIDDEN_DEFAULT: u32 = 1 << 31;
const DIR_LEN_FLAG_FOLLOW_ONLY: u32 = 1 << 30;
const DIR_LEN_FLAG_FOLLOW_UNSAFE: u32 = 1 << 29;
const DIR_LEN_MASK: u32 = !(DIR_LEN_FLAG_HIDDEN_DEFAULT
    | DIR_LEN_FLAG_FOLLOW_ONLY
    | DIR_LEN_FLAG_FOLLOW_UNSAFE);
const HDR_FLAG_IDENTITY_CHUNKS: u32 = 1 << 0;
const HDR_FLAG_INCLUDES_BINARY_FILES: u32 = 1 << 1;
const HDR_FLAG_INCLUDES_HIDDEN_FILES: u32 = 1 << 2;
const HDR_FLAG_HAS_NESTED_GIT: u32 = 1 << 3;
const HDR_FLAG_FOLLOW_READY: u32 = 1 << 4;
const HDR_FLAG_FOLLOW_CHECKED: u32 = 1 << 5;
const HDR_FLAG_PER_DIR_FOLLOW: u32 = 1 << 6;
const HDR_FLAG_HAS_NON_UTF8: u32 = 1 << 7;
const HDR_FLAG_HAD_WALK_ERRORS: u32 = 1 << 8;
const HDR_FLAG_NO_ALWAYS_SCAN: u32 = 1 << 9;
const HDR_FLAG_NO_MULTI_HARDLINK: u32 = 1 << 10;
/// At most [`MAX_BOUNDED_HARDLINKS`] files are hard-linked, few enough to re-stat on every query.
const HDR_FLAG_BOUNDED_HARDLINKS: u32 = 1 << 11;
const MAX_BOUNDED_HARDLINKS: usize = 256;
const REQUIRED_V8_FLAGS: u32 = HDR_FLAG_INCLUDES_BINARY_FILES
    | HDR_FLAG_INCLUDES_HIDDEN_FILES
    | HDR_FLAG_FOLLOW_CHECKED
    | HDR_FLAG_PER_DIR_FOLLOW;
const BUILD_BATCH_FILES: usize = 1_024;
const CHUNK_WINDOW: usize = 64 * 1024;
const CHUNK_OVERLAP: usize = 64;
const MAX_INDEXED_FILE_SIZE: u64 = 16 * 1024 * 1024;
const FILE_FLAG_ALWAYS_SCAN: u32 = 1 << 0;
const FILE_FLAG_BINARY_NUL: u32 = 1 << 1;
const FILE_FLAG_HIDDEN_DEFAULT: u32 = 1 << 2;
const FILE_FLAG_IN_HIDDEN_DIR: u32 = 1 << 3;
const FILE_FLAG_SYMLINK: u32 = 1 << 4;
/// `st_nlink > 1`: an edit through another name of this inode never reaches our directory watches.
const FILE_FLAG_MULTI_HARDLINK: u32 = 1 << 5;
/// Goes with [`FILE_FLAG_ALWAYS_SCAN`] when the file's content is the reason (minified, BOM, late
/// NUL). That verdict holds until the file changes; one without this flag has to be taken again.
pub(super) const FILE_FLAG_BUNDLE: u32 = 1 << 6;
const DIR_SLICE_MAX_FILES: u32 = 512;

#[derive(Default, Clone, Copy)]
struct FxHasher(u64);

impl std::hash::Hasher for FxHasher {
    #[inline]
    fn finish(&self) -> u64 {
        self.0
    }

    #[inline]
    fn write(&mut self, bytes: &[u8]) {
        for &b in bytes {
            self.0 = (self.0.rotate_left(5) ^ (b as u64))
                .wrapping_mul(0x517cc1b727220a95);
        }
    }

    #[inline]
    fn write_u32(&mut self, i: u32) {
        self.0 = (self.0 ^ (i as u64)).wrapping_mul(0x517cc1b727220a95);
    }
}

type FxBuildHasher = std::hash::BuildHasherDefault<FxHasher>;
type FxHashMap<K, V> = HashMap<K, V, FxBuildHasher>;

pub(crate) const AUTO_INDEX_MIN_FILES: usize = 8;
pub(crate) const AUTO_INDEX_MIN_BYTES: u64 = 256 * 1024;
pub(crate) const AUTO_INDEX_MIN_MILLIS: u128 = 2;
pub(crate) const AUTO_INDEX_SLOW_WALK_MILLIS: u128 = 15;
pub(super) const MAX_ANCESTOR_CLIMB: usize = 16;
pub(super) const MAX_ZIDX_META_LEN: u64 = if cfg!(target_pointer_width = "64")
{
    512 * 1024 * 1024
} else {
    256 * 1024 * 1024
};
pub(super) const MAX_INDEXED_REPO_FILES: usize =
    if cfg!(target_pointer_width = "64") { 4_500_000 } else { 1_500_000 };
const REFRESH_DIRTY_THRESHOLD: usize = 64;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct StatStamp {
    mtime_sec: i64,
    mtime_nsec: i64,
    ctime_sec: i64,
    ctime_nsec: i64,
    size: u64,
    ino: u64,
    multi_hardlink: bool,
}

impl StatStamp {
    const ZERO: Self = Self {
        mtime_sec: 0,
        mtime_nsec: 0,
        ctime_sec: 0,
        ctime_nsec: 0,
        size: 0,
        ino: 0,
        multi_hardlink: false,
    };
    const STALE: Self = Self { size: u64::MAX, ino: u64::MAX, ..Self::ZERO };

    #[inline]
    fn from_meta(m: &fs::Metadata) -> Self {
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            Self {
                mtime_sec: m.mtime(),
                mtime_nsec: m.mtime_nsec(),
                ctime_sec: m.ctime(),
                ctime_nsec: m.ctime_nsec(),
                size: m.len(),
                ino: m.ino(),
                multi_hardlink: m.is_file() && m.nlink() > 1,
            }
        }
        #[cfg(windows)]
        {
            use std::os::windows::fs::MetadataExt;
            let (mtime_sec, mtime_nsec) =
                zidx_vfs::win_filetime_to_unix_ns(m.last_write_time());
            let (ctime_sec, ctime_nsec) =
                zidx_vfs::win_filetime_to_unix_ns(m.creation_time());
            Self {
                mtime_sec,
                mtime_nsec,
                ctime_sec,
                ctime_nsec,
                size: m.len(),
                ino: 1,
                multi_hardlink: false,
            }
        }
    }

    #[inline]
    fn from_file(f: &File) -> Option<Self> {
        #[cfg(unix)]
        {
            f.metadata().ok().map(|m| Self::from_meta(&m))
        }
        #[cfg(windows)]
        {
            zidx_vfs::stat_open_file(f).ok().map(|st| st.to_stamp())
        }
    }

    #[inline]
    fn from_path(path: &Path, follow_symlink: bool) -> io::Result<Self> {
        #[cfg(unix)]
        {
            let m = if follow_symlink {
                fs::metadata(path)?
            } else {
                fs::symlink_metadata(path)?
            };
            Ok(Self::from_meta(&m))
        }
        #[cfg(windows)]
        {
            zidx_vfs::stat_path_os(path, follow_symlink)
                .map(|st| st.to_stamp())
        }
    }

    #[inline]
    fn from_regular_path(path: &Path) -> Option<Self> {
        #[cfg(unix)]
        {
            fs::metadata(path)
                .ok()
                .filter(fs::Metadata::is_file)
                .map(|m| Self::from_meta(&m))
        }
        #[cfg(windows)]
        {
            zidx_vfs::stat_path_os(path, true)
                .ok()
                .filter(|st| st.is_reg())
                .map(|st| st.to_stamp())
        }
    }
}

#[cfg(unix)]
#[inline]
fn stat_mtime_nsec(st: &libc::stat) -> i64 {
    #[cfg(target_os = "netbsd")]
    {
        st.st_mtimensec as i64
    }
    #[cfg(not(target_os = "netbsd"))]
    {
        st.st_mtime_nsec as i64
    }
}

#[cfg(unix)]
#[inline]
fn stat_ctime_nsec(st: &libc::stat) -> i64 {
    #[cfg(target_os = "netbsd")]
    {
        st.st_ctimensec as i64
    }
    #[cfg(not(target_os = "netbsd"))]
    {
        st.st_ctime_nsec as i64
    }
}

#[cfg(unix)]
#[inline]
fn stat_atime_nsec(st: &libc::stat) -> i64 {
    #[cfg(target_os = "netbsd")]
    {
        st.st_atimensec as i64
    }
    #[cfg(not(target_os = "netbsd"))]
    {
        st.st_atime_nsec as i64
    }
}

#[cfg(unix)]
#[inline]
fn libc_times_ino_match(
    st: &libc::stat,
    mtime_sec: i64,
    mtime_nsec: i64,
    ctime_sec: i64,
    ctime_nsec: i64,
    ino: u64,
) -> bool {
    mtime_sec == (st.st_mtime as i64)
        && mtime_nsec == stat_mtime_nsec(st)
        && ctime_sec == (st.st_ctime as i64)
        && ctime_nsec == stat_ctime_nsec(st)
        && ino == (st.st_ino as u64)
}

/// 136-byte fixed header at byte offset 0 of `.zidx` (`ZRGIDX10`).
#[repr(C)]
#[derive(Clone, Copy, Debug)]
struct DiskHeader {
    magic: [u8; 8],
    meta_len: u64,
    postings_len: u64,
    root_off: u32,
    root_len: u32,
    dirs_off: u32,
    num_dirs: u32,
    files_off: u32,
    num_files: u32,
    ig_off: u32,
    num_ig: u32,
    sd_off: u32,
    num_sd: u32,
    sf_off: u32,
    num_sf: u32,
    chunks_off: u32,
    num_chunks: u32,
    fbi_off: u32,
    tris_off: u32,
    tri_csums_off: u32,
    num_tris: u32,
    str_pool_off: u32,
    str_pool_len: u32,
    meta_block_csums_off: u32,
    num_meta_blocks: u32,
    flags: u32,
    _pad: u32,
    ext_ignore_hash: u64,
    header_checksum: u64,
}

const HDR_SIZE: usize = std::mem::size_of::<DiskHeader>();
const HEADER_HASHED_PREFIX_BYTES: usize = 128;
// `HDR_SIZE % 8 == 0` keeps tables aligned in the mapping, which starts at the header.
const _: () = assert!(HDR_SIZE == 136 && HDR_SIZE.is_multiple_of(8));

#[repr(C)]
#[derive(Clone, Copy, Debug)]
struct DiskDirRec {
    rel_off: u32,
    rel_len_and_flags: u32,
    first_file: u32,
    num_files: u32,
    mtime_sec: i64,
    ctime_sec: i64,
    ino: u64,
    mtime_nsec: u32,
    ctime_nsec: u32,
}

impl DiskDirRec {
    #[inline]
    fn rel_len(&self) -> u32 {
        self.rel_len_and_flags & DIR_LEN_MASK
    }
    #[inline]
    fn is_hidden_default(&self) -> bool {
        (self.rel_len_and_flags & DIR_LEN_FLAG_HIDDEN_DEFAULT) != 0
    }
    #[inline]
    fn is_follow_only(&self) -> bool {
        (self.rel_len_and_flags & DIR_LEN_FLAG_FOLLOW_ONLY) != 0
    }
    #[inline]
    fn is_follow_unsafe(&self) -> bool {
        (self.rel_len_and_flags & DIR_LEN_FLAG_FOLLOW_UNSAFE) != 0
    }

    #[cfg(unix)]
    #[inline]
    fn matches_libc_dir(&self, st: &libc::stat) -> bool {
        libc_times_ino_match(
            st,
            self.mtime_sec,
            i64::from(self.mtime_nsec),
            self.ctime_sec,
            i64::from(self.ctime_nsec),
            self.ino,
        )
    }

    #[inline]
    fn matches_vfs_dir(&self, st: &zidx_vfs::VfsStat) -> bool {
        st.matches_times_ino(
            self.mtime_sec,
            i64::from(self.mtime_nsec),
            self.ctime_sec,
            i64::from(self.ctime_nsec),
            self.ino,
        )
    }
}

#[repr(C)]
#[derive(Clone, Copy, Debug)]
struct DiskFileRec {
    mtime_sec: i64,
    ctime_sec: i64,
    size: u64,
    ino: u64,
    name_off: u32,
    name_len: u32,
    dir_idx: u32,
    flags: u32,
    mtime_nsec: u32,
    ctime_nsec: u32,
}

impl DiskFileRec {
    #[inline]
    fn matches_vfs_file(&self, st: &zidx_vfs::VfsStat) -> bool {
        self.size == st.size()
            && st.matches_times_ino(
                self.mtime_sec,
                i64::from(self.mtime_nsec),
                self.ctime_sec,
                i64::from(self.ctime_nsec),
                self.ino,
            )
    }

    #[inline]
    fn matches_stamp(&self, st: &StatStamp, extra_flags: u32) -> bool {
        (self.flags & FILE_FLAG_SYMLINK) == (extra_flags & FILE_FLAG_SYMLINK)
            && self.mtime_sec == st.mtime_sec
            && self.mtime_nsec == (st.mtime_nsec as u32)
            && self.ctime_sec == st.ctime_sec
            && self.ctime_nsec == (st.ctime_nsec as u32)
            && self.size == st.size
            && self.ino == st.ino
    }
}

#[repr(C)]
#[derive(Clone, Copy, Debug)]
struct DiskIgnoreRec {
    rel_off: u32,
    rel_len: u32,
    existed: u32,
    _pad: u32,
    mtime_sec: i64,
    mtime_nsec: i64,
    ctime_sec: i64,
    ctime_nsec: i64,
    size: u64,
    ino: u64,
}

impl DiskIgnoreRec {
    #[inline]
    fn matches_vfs_file(&self, st: &zidx_vfs::VfsStat) -> bool {
        self.size == st.size()
            && st.matches_times_ino(
                self.mtime_sec,
                self.mtime_nsec,
                self.ctime_sec,
                self.ctime_nsec,
                self.ino,
            )
    }
}

#[repr(C)]
#[derive(Clone, Copy, Debug)]
struct DiskStrSpan {
    off: u32,
    len: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Debug)]
struct DiskTriEntry {
    tri: u32,
    post_offset: u32,
    post_len: u32,
    doc_freq: u32,
}

impl DiskTriEntry {
    #[inline]
    fn is_elided(&self) -> bool {
        self.post_len == POST_LEN_ELIDED
    }

    #[inline]
    fn is_valid(&self, num_chunks: u32) -> bool {
        self.doc_freq > 0
            && self.doc_freq <= num_chunks
            && self.post_len > 0
            && (!self.is_elided() || self.post_offset == 0)
    }
}

struct LoadedIndex {
    hdr: DiskHeader,
    idx_file: File,
    postings_base: u64,
    file_len: u64,
    /// Read-only mapping of the header and metadata; every table below borrows from it.
    meta_map: memmap2::Mmap,
    block_csums: Box<[u32]>,
    verified_blocks: Box<[AtomicU64]>,
    /// First-byte trigram buckets already checked: strictly ascending, all with that first byte.
    ordered_buckets: [AtomicU64; 4],
    multi_hardlink_fids: OnceLock<Option<Box<[u32]>>>,
}

#[inline]
fn pack_tri(t: [u8; 3]) -> u32 {
    (t[0] as u32) << 16 | (t[1] as u32) << 8 | (t[2] as u32)
}

#[inline]
const fn align8_len(n: usize) -> usize {
    (n + 7) & !7
}

#[inline]
fn push_cstr(pool: &mut Vec<u8>, s: &str) -> (u32, u32) {
    let off = pool.len() as u32;
    pool.extend_from_slice(s.as_bytes());
    pool.push(0);
    (off, s.len() as u32)
}

#[inline]
fn encode_varint(mut val: u32, out: &mut Vec<u8>) {
    while val >= 0x80 {
        out.push(((val as u8) & 0x7f) | 0x80);
        val >>= 7;
    }
    out.push(val as u8);
}

#[path = "simd_lower.rs"]
mod simd_lower;
use self::simd_lower::ascii_lowercase_in_place;

#[path = "zidx_vfs.rs"]
mod zidx_vfs;
#[cfg(unix)]
pub(crate) use self::zidx_vfs::ParentDirFd;
use self::zidx_vfs::{
    CachedIndexedDirFd, OwnedDirFd, RawRootDir, RootDirHandle, dir_rel_cstr,
    ensure_private_cache_dir, hash_root, index_file_path, is_valid_basename,
    lock_file_path, open_indexed_dir_owned, open_verified_zidx_file,
    pread_pod_vec, read_exact_at_file, root_dir_stat_is_rx,
    run_scoped_workers, should_retry_walk_error_index, stat_root_dir,
};
pub(crate) use self::zidx_vfs::{
    cache_dir, canonicalize_clean, is_pseudo_fs_root, read_at_full,
};
#[cfg(all(test, unix))]
use self::zidx_vfs::{dir_stat_is_rx, fstatat_dir};

#[path = "zidx_codec.rs"]
mod zidx_codec;
#[cfg(any(target_os = "linux", target_os = "macos"))]
use self::zidx_codec::EvalSet;

#[path = "zidx_scope.rs"]
mod zidx_scope;
use self::zidx_scope::{
    CachedRepoState, QueryScope, WorktreeSeedMode,
    dir_has_untracked_ignore_or_nested_git, for_each_dot_git_supplement,
    is_ignore_name, push_dot_git_supplement, rel_has_dot_component,
    rel_within_sub, resolve_and_gate_root_scope,
    resolve_index_for_target_cached,
};
#[cfg(any(target_os = "linux", target_os = "macos"))]
use self::zidx_scope::{
    format_display_path, ignore_stamps_match, indexed_dir_in_scope,
    passes_globs_and_types,
};

#[path = "index_build.rs"]
mod index_build;
pub(crate) use self::index_build::{
    build_index_for_root, build_index_for_root_opts,
};

#[inline]
fn compute_posting_csum32(tri: u32, payload: &[u8]) -> u32 {
    let h = zidx_codec::compute_bytes_checksum(
        (tri as u64).wrapping_mul(0x9e37_79b9_7f4a_7c15)
            ^ 0x517c_c1b7_2722_0a95,
        payload,
    );
    (h as u32) ^ ((h >> 32) as u32)
}

#[inline]
fn compute_meta_block_csum32(block_idx: usize, block_bytes: &[u8]) -> u32 {
    let h = zidx_codec::compute_bytes_checksum(
        (block_idx as u64).wrapping_mul(0xff51_afd7_ed55_8ccd)
            ^ 0xc4ce_b9fe_1a85_ec53,
        block_bytes,
    );
    (h as u32) ^ ((h >> 32) as u32)
}

fn compute_header_and_core_checksum(
    hdr_prefix: &[u8],
    meta_block_csums_bytes: &[u8],
) -> u64 {
    let h =
        zidx_codec::compute_bytes_checksum(0x9e37_79b9_7f4a_7c15, hdr_prefix);
    zidx_codec::compute_bytes_checksum(h, meta_block_csums_bytes)
}

#[inline]
fn check_table_bounds<T>(off: u32, count: u32, limit: usize) -> Option<()> {
    let off_u = off as usize;
    if !off_u.is_multiple_of(std::mem::align_of::<T>()) {
        return None;
    }
    let bytes = (count as usize).checked_mul(std::mem::size_of::<T>())?;
    (off_u.checked_add(bytes)? <= limit).then_some(())
}

struct ZidxHeaderSummary {
    root: String,
    hdr: DiskHeader,
    file_len: u64,
    modified: Option<SystemTime>,
}

fn open_verified_zidx_header(
    idx_path: &Path,
    require_v8_flags: bool,
) -> Option<(File, u64, DiskHeader, Box<[u32]>)> {
    let (f, file_len) = open_verified_zidx_file(idx_path)?;
    if file_len < HDR_SIZE as u64 {
        return None;
    }
    let mut hdr_aligned = [0u64; HDR_SIZE / 8];
    let hdr_bytes = unsafe {
        std::slice::from_raw_parts_mut(
            hdr_aligned.as_mut_ptr().cast::<u8>(),
            HDR_SIZE,
        )
    };
    read_exact_at_file(&f, hdr_bytes, 0).ok()?;
    let hdr: DiskHeader =
        unsafe { *(hdr_aligned.as_ptr().cast::<DiskHeader>()) };
    if &hdr.magic != MAGIC
        || (require_v8_flags
            && (hdr.flags & REQUIRED_V8_FLAGS) != REQUIRED_V8_FLAGS)
        || hdr.meta_len > MAX_ZIDX_META_LEN
        || file_len
            != (HDR_SIZE as u64)
                .checked_add(hdr.meta_len)?
                .checked_add(hdr.postings_len)?
    {
        return None;
    }
    check_table_bounds::<u32>(
        hdr.meta_block_csums_off,
        hdr.num_meta_blocks,
        hdr.meta_len as usize,
    )?;
    let block_csums = pread_pod_vec::<u32>(
        &f,
        (HDR_SIZE as u64) + (hdr.meta_block_csums_off as u64),
        hdr.num_meta_blocks as usize,
    )?
    .into_boxed_slice();
    let csums_bytes = unsafe {
        std::slice::from_raw_parts(
            block_csums.as_ptr().cast::<u8>(),
            std::mem::size_of_val(&*block_csums),
        )
    };
    (hdr.header_checksum
        == compute_header_and_core_checksum(
            &hdr_bytes[..HEADER_HASHED_PREFIX_BYTES],
            csums_bytes,
        ))
    .then_some((f, file_len, hdr, block_csums))
}

/// Single-open header + stored-root inspector shared by cache pruning and `--zrg-status`.
fn inspect_zidx_header(
    idx_path: &Path,
    require_v8_flags: bool,
) -> Option<ZidxHeaderSummary> {
    let (f, file_len, hdr, _) =
        open_verified_zidx_header(idx_path, require_v8_flags)?;
    if hdr.root_len == 0 || hdr.root_len > 8192 {
        return None;
    }
    let root_end = (hdr.str_pool_off as u64)
        .checked_add(hdr.root_off as u64)?
        .checked_add(hdr.root_len as u64)?;
    if root_end > (hdr.meta_block_csums_off as u64) {
        return None;
    }
    let modified = f.metadata().ok().and_then(|m| m.modified().ok());
    let mut root_buf = vec![0u8; hdr.root_len as usize];
    read_exact_at_file(
        &f,
        &mut root_buf,
        (HDR_SIZE as u64) + (hdr.str_pool_off as u64) + (hdr.root_off as u64),
    )
    .ok()?;
    Some(ZidxHeaderSummary {
        root: String::from_utf8(root_buf).ok()?,
        hdr,
        file_len,
        modified,
    })
}

fn load_index(canon_root: &Path) -> Option<LoadedIndex> {
    let canon_root_cow = zidx_vfs::clean_verbatim_path(canon_root);
    let canon_root = canon_root_cow.as_ref();
    let (idx_file, file_len, hdr, block_csums) =
        open_verified_zidx_header(&index_file_path(canon_root), true)?;
    if hdr.str_pool_len == 0 {
        return None;
    }
    let body_len = hdr.meta_block_csums_off as usize;
    let expected_blocks = body_len.div_ceil(META_CSUM_BLOCK_BYTES);
    if (hdr.num_meta_blocks as usize) != expected_blocks {
        return None;
    }

    check_table_bounds::<DiskDirRec>(hdr.dirs_off, hdr.num_dirs, body_len)?;
    check_table_bounds::<DiskFileRec>(hdr.files_off, hdr.num_files, body_len)?;
    check_table_bounds::<DiskIgnoreRec>(hdr.ig_off, hdr.num_ig, body_len)?;
    check_table_bounds::<DiskStrSpan>(hdr.sd_off, hdr.num_sd, body_len)?;
    check_table_bounds::<DiskStrSpan>(hdr.sf_off, hdr.num_sf, body_len)?;
    check_table_bounds::<u32>(hdr.chunks_off, hdr.num_chunks, body_len)?;
    check_table_bounds::<u32>(hdr.fbi_off, 257, body_len)?;
    check_table_bounds::<DiskTriEntry>(hdr.tris_off, hdr.num_tris, body_len)?;
    check_table_bounds::<u32>(hdr.tri_csums_off, hdr.num_tris, body_len)?;
    check_table_bounds::<u8>(hdr.str_pool_off, hdr.str_pool_len, body_len)?;

    // SAFETY: the mapping is read-only, and a published `.zidx` is only ever replaced by `rename`,
    // never rewritten in place.
    let map_len = HDR_SIZE.checked_add(hdr.meta_len as usize)?;
    let meta_map =
        unsafe { memmap2::MmapOptions::new().len(map_len).map(&idx_file) }
            .ok()?;
    if meta_map.len() != map_len {
        return None;
    }
    let idx = LoadedIndex {
        hdr,
        idx_file,
        postings_base: (HDR_SIZE as u64) + hdr.meta_len,
        file_len,
        meta_map,
        block_csums,
        verified_blocks: (0..expected_blocks.div_ceil(64))
            .map(|_| AtomicU64::new(0))
            .collect(),
        ordered_buckets: Default::default(),
        multi_hardlink_fids: OnceLock::new(),
    };
    let small = body_len <= EAGER_META_VERIFY_MAX_BYTES;
    if small && !idx.verify_all_meta_blocks() {
        return None;
    }

    // WHY: `dirs()` and friends return an empty table on a checksum failure, so every table they
    // serve is verified here first.
    idx.meta_slice::<DiskDirRec>(hdr.dirs_off, 0, hdr.num_dirs as usize)?;
    idx.meta_slice::<DiskIgnoreRec>(hdr.ig_off, 0, hdr.num_ig as usize)?;
    idx.meta_slice::<DiskStrSpan>(hdr.sd_off, 0, hdr.num_sd as usize)?;
    idx.meta_slice::<DiskStrSpan>(hdr.sf_off, 0, hdr.num_sf as usize)?;
    if idx.pool_bytes(hdr.str_pool_len - 1, 1)? != [0] {
        return None;
    }
    for sp in idx.skipped_dirs().iter().chain(idx.skipped_files()) {
        if sp.off.checked_add(sp.len)? >= hdr.str_pool_len {
            return None;
        }
    }

    for drec in idx.dirs() {
        if drec.first_file.checked_add(drec.num_files)? > hdr.num_files {
            return None;
        }
        let d_str = idx.str_at(drec.rel_off, drec.rel_len())?;
        if !d_str.is_empty() && !zidx_codec::is_clean_zidx_rel(d_str) {
            return None;
        }
    }
    for ig in idx.ignore_files() {
        if !zidx_codec::is_clean_zidx_rel(idx.str_at(ig.rel_off, ig.rel_len)?)
        {
            return None;
        }
    }
    if Path::new(idx.str_at(hdr.root_off, hdr.root_len)?) != canon_root {
        return None;
    }

    let fbi = idx.meta_slice::<u32>(hdr.fbi_off, 0, 257)?;
    if fbi[0] != 0
        || fbi[256] != hdr.num_tris
        || fbi.windows(2).any(|w| w[0] > w[1])
    {
        return None;
    }

    if small {
        for frec in idx.try_files()? {
            idx.rec_basename_cstr(frec)?;
        }
        for &packed in idx.try_chunk_to_file()? {
            let (fid, cnt) = zidx_codec::unpack_chunk_span(packed);
            if fid
                .checked_add(cnt)
                .is_none_or(|end| end > hdr.num_files as usize)
            {
                return None;
            }
        }
        let tris = idx.try_tri_entries()?;
        if tris.len() != hdr.num_tris as usize {
            return None;
        }
        let valid_tri = |t: u32| -> bool {
            (t >> 24) == 0
                && ![
                    ((t >> 16) & 0xff) as u8,
                    ((t >> 8) & 0xff) as u8,
                    (t & 0xff) as u8,
                ]
                .iter()
                .any(|&c| {
                    matches!(c, 0 | b'\n' | b'\r') || c.is_ascii_uppercase()
                })
        };
        let mut prev_t: Option<u32> = None;
        for te in tris {
            if !valid_tri(te.tri)
                || !te.is_valid(hdr.num_chunks)
                || prev_t.is_some_and(|pt| te.tri <= pt)
            {
                return None;
            }
            prev_t = Some(te.tri);
        }
        for b in 0..256usize {
            let (lo, hi) = (fbi[b] as usize, fbi[b + 1] as usize);
            if lo < hi
                && (((tris[lo].tri >> 16) as usize) != b
                    || ((tris[hi - 1].tri >> 16) as usize) != b)
            {
                return None;
            }
        }
    }
    zidx_vfs::record_index_use(&idx.idx_file);
    Some(idx)
}

impl LoadedIndex {
    /// Borrows `count` records of the table at `table_off`, starting `first` records in. Returns
    /// `None` when the range is misaligned or out of bounds, or when a 64 KiB block it touches
    /// fails its checksum.
    #[inline]
    fn meta_slice<T: Copy>(
        &self,
        table_off: u32,
        first: usize,
        count: usize,
    ) -> Option<&[T]> {
        const { assert!(std::mem::align_of::<T>() <= 8) };
        let rec = std::mem::size_of::<T>();
        let start = first.checked_mul(rec)?.checked_add(table_off as usize)?;
        let end = count.checked_mul(rec)?.checked_add(start)?;
        if !start.is_multiple_of(std::mem::align_of::<T>())
            || end > self.hdr.meta_block_csums_off as usize
            || !self.verify_meta_blocks(start, end)
        {
            return None;
        }
        // SAFETY: `open_verified_zidx_header` checked `meta_block_csums_off <= meta_len`, so the
        // range is inside the mapping. The mapping is page-aligned and `HDR_SIZE` is a multiple of
        // 8 (verified above to be `>= align_of::<T>()`), so an aligned `start` gives an aligned
        // pointer. Every table type is plain integers.
        Some(unsafe {
            std::slice::from_raw_parts(
                self.meta_map.as_ptr().add(HDR_SIZE + start).cast::<T>(),
                count,
            )
        })
    }

    /// Checksum-verifies the not-yet-verified 64 KiB blocks overlapping `[start, end)`, which must
    /// lie inside the metadata body.
    #[inline]
    fn verify_meta_blocks(&self, start: usize, end: usize) -> bool {
        start >= end
            || ((start / META_CSUM_BLOCK_BYTES)
                ..=((end - 1) / META_CSUM_BLOCK_BYTES))
                .all(|bi| {
                    let bit = 1u64 << (bi & 63);
                    (self.verified_blocks[bi >> 6].load(Ordering::Relaxed)
                        & bit)
                        != 0
                        || self.verify_meta_block(bi)
                })
    }

    #[cold]
    fn verify_meta_block(&self, bi: usize) -> bool {
        let body_end = HDR_SIZE + self.hdr.meta_block_csums_off as usize;
        let bs = HDR_SIZE + bi * META_CSUM_BLOCK_BYTES;
        let be = (bs + META_CSUM_BLOCK_BYTES).min(body_end);
        let ok = compute_meta_block_csum32(bi, &self.meta_map[bs..be])
            == self.block_csums[bi];
        if ok {
            self.verified_blocks[bi >> 6]
                .fetch_or(1u64 << (bi & 63), Ordering::Relaxed);
        }
        ok
    }

    fn verify_all_meta_blocks(&self) -> bool {
        self.verify_meta_blocks(0, self.hdr.meta_block_csums_off as usize)
    }

    /// Trusts every meta block as verified (the watcher daemon vouched for this exact inode).
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    fn mark_all_meta_verified(&self) {
        for w in self.verified_blocks.iter() {
            w.store(!0u64, Ordering::Relaxed);
        }
    }

    #[inline]
    fn dirs(&self) -> &[DiskDirRec] {
        self.meta_slice(self.hdr.dirs_off, 0, self.hdr.num_dirs as usize)
            .unwrap_or_default()
    }
    #[inline]
    pub(super) fn num_files(&self) -> usize {
        self.hdr.num_files as usize
    }
    #[inline]
    fn ignore_files(&self) -> &[DiskIgnoreRec] {
        self.meta_slice(self.hdr.ig_off, 0, self.hdr.num_ig as usize)
            .unwrap_or_default()
    }
    #[inline]
    fn skipped_dirs(&self) -> &[DiskStrSpan] {
        self.meta_slice(self.hdr.sd_off, 0, self.hdr.num_sd as usize)
            .unwrap_or_default()
    }
    #[inline]
    fn skipped_files(&self) -> &[DiskStrSpan] {
        self.meta_slice(self.hdr.sf_off, 0, self.hdr.num_sf as usize)
            .unwrap_or_default()
    }

    #[inline]
    pub(super) fn try_files(&self) -> Option<&[DiskFileRec]> {
        self.meta_slice(self.hdr.files_off, 0, self.num_files())
    }

    #[inline]
    pub(super) fn try_chunk_to_file(&self) -> Option<&[u32]> {
        self.meta_slice(self.hdr.chunks_off, 0, self.hdr.num_chunks as usize)
    }

    #[inline]
    pub(super) fn try_tri_entries(&self) -> Option<&[DiskTriEntry]> {
        self.meta_slice(self.hdr.tris_off, 0, self.hdr.num_tris as usize)
    }

    #[inline]
    pub(super) fn try_tri_csums(&self) -> Option<&[u32]> {
        self.meta_slice(self.hdr.tri_csums_off, 0, self.hdr.num_tris as usize)
    }

    /// File records `[start, end)`, verifying only the blocks that hold them.
    #[inline]
    pub(super) fn files_range(
        &self,
        start: u32,
        end: u32,
    ) -> Option<&[DiskFileRec]> {
        let count = end.checked_sub(start)? as usize;
        (end <= self.hdr.num_files)
            .then(|| {
                self.meta_slice(self.hdr.files_off, start as usize, count)
            })
            .flatten()
    }

    #[inline]
    pub(super) fn dir_files(
        &self,
        drec: &DiskDirRec,
    ) -> Option<&[DiskFileRec]> {
        self.files_range(
            drec.first_file,
            drec.first_file.checked_add(drec.num_files)?,
        )
    }

    #[inline]
    pub(super) fn file_at(&self, fid: usize) -> Option<&DiskFileRec> {
        let fid = u32::try_from(fid).ok()?;
        self.files_range(fid, fid.checked_add(1)?)?.first()
    }

    #[inline]
    fn read_u32(&self, table_off: u32, total: u32, idx: usize) -> Option<u32> {
        (idx < total as usize)
            .then(|| self.meta_slice::<u32>(table_off, idx, 1))
            .flatten()?
            .first()
            .copied()
    }

    #[inline]
    pub(super) fn read_tri_csum(&self, tri_idx: usize) -> Option<u32> {
        self.read_u32(self.hdr.tri_csums_off, self.hdr.num_tris, tri_idx)
    }

    #[inline]
    pub(super) fn read_chunk_span(&self, cid: usize) -> Option<u32> {
        self.read_u32(self.hdr.chunks_off, self.hdr.num_chunks, cid)
    }

    /// `Some(None)` means no chunk contains `tri`; `None` means the table is unusable.
    pub(super) fn lookup_tri_entry(
        &self,
        tri: u32,
    ) -> Option<Option<(usize, DiskTriEntry)>> {
        let b0 = ((tri >> 16) & 0xff) as usize;
        let &[lo, hi] = self.meta_slice::<u32>(self.hdr.fbi_off, b0, 2)?
        else {
            return None;
        };
        let (lo, hi) = (lo as usize, hi as usize);
        if lo > hi || hi > self.hdr.num_tris as usize {
            return None;
        }
        let bucket =
            self.meta_slice::<DiskTriEntry>(self.hdr.tris_off, lo, hi - lo)?;
        let (seen, bit) = (&self.ordered_buckets[b0 >> 6], 1u64 << (b0 & 63));
        if (seen.load(Ordering::Relaxed) & bit) == 0 {
            let strays = |e: Option<&DiskTriEntry>| {
                e.is_some_and(|e| (e.tri >> 16) as usize != b0)
            };
            if strays(bucket.first())
                || strays(bucket.last())
                || bucket.windows(2).any(|w| w[0].tri >= w[1].tri)
            {
                return None;
            }
            seen.fetch_or(bit, Ordering::Relaxed);
        }
        Some(
            bucket
                .binary_search_by_key(&tri, |e| e.tri)
                .ok()
                .map(|i| (lo + i, bucket[i])),
        )
    }

    #[inline]
    fn pool_bytes(&self, off: u32, len: u32) -> Option<&[u8]> {
        (off.checked_add(len)? <= self.hdr.str_pool_len)
            .then(|| {
                self.meta_slice(
                    self.hdr.str_pool_off,
                    off as usize,
                    len as usize,
                )
            })
            .flatten()
    }

    #[inline]
    pub(super) fn try_pool(&self) -> Option<&[u8]> {
        self.pool_bytes(0, self.hdr.str_pool_len)
    }

    /// The string at `off` plus its NUL-terminated `CStr`, valid while `self` lives.
    #[inline]
    pub(super) fn pool_cstr(
        &self,
        off: u32,
        len: u32,
    ) -> Option<(&str, &CStr)> {
        let bytes = self.pool_bytes(off, len.checked_add(1)?)?;
        let (&0, s) = bytes.split_last()? else { return None };
        if s.contains(&0) {
            return None;
        }
        let utf8 = std::str::from_utf8(s).ok()?;
        // SAFETY: `bytes` ends with `0` and `s` (`&bytes[..len]`) contains no interior `0`.
        let cstr = unsafe { CStr::from_bytes_with_nul_unchecked(bytes) };
        Some((utf8, cstr))
    }

    #[inline]
    fn str_at(&self, off: u32, len: u32) -> Option<&str> {
        self.pool_cstr(off, len).map(|(s, _)| s)
    }

    #[inline]
    pub(super) fn rec_name(&self, frec: &DiskFileRec) -> Option<&str> {
        self.str_at(frec.name_off, frec.name_len)
    }

    #[inline]
    pub(super) fn rec_basename_cstr(
        &self,
        frec: &DiskFileRec,
    ) -> Option<&CStr> {
        self.pool_cstr(frec.name_off, frec.name_len)
            .and_then(|(s, c)| is_valid_basename(s).then_some(c))
    }

    #[inline]
    fn reconstruct_file_rel(&self, fid: usize) -> Option<String> {
        let frec = self.file_at(fid)?;
        let drec = self.dirs().get(frec.dir_idx as usize)?;
        let d_rel = self.str_at(drec.rel_off, drec.rel_len())?;
        let name = self.rec_name(frec)?;
        is_valid_basename(name).then(|| {
            if d_rel.is_empty() {
                name.to_owned()
            } else {
                format!("{d_rel}/{name}")
            }
        })
    }

    #[inline]
    fn dir_is_hidden_default(&self, rel: &str) -> bool {
        let dirs = self.dirs();
        dirs.binary_search_by(|d| {
            self.str_at(d.rel_off, d.rel_len()).unwrap_or("").cmp(rel)
        })
        .ok()
        .is_some_and(|i| dirs[i].is_hidden_default())
    }

    pub(crate) fn matches_live_external_ignores(
        &self,
        canon_root: &Path,
    ) -> bool {
        let mut expected =
            zidx_codec::compute_external_ignore_hash(canon_root);
        if (self.hdr.flags & HDR_FLAG_HAS_NESTED_GIT) != 0 {
            let nested = zidx_codec::extract_nested_git_drels(
                self.ignore_files()
                    .iter()
                    .filter_map(|ig| self.str_at(ig.rel_off, ig.rel_len)),
            );
            if !nested.is_empty() {
                expected = zidx_codec::mix_nested_external_ignores(
                    expected, canon_root, &nested,
                );
            }
        }
        self.hdr.ext_ignore_hash == expected
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    pub(super) fn bounded_always_scan_fids(
        &self,
        cap: usize,
    ) -> Option<Vec<u32>> {
        let identity_chunks = self.hdr.num_chunks == self.hdr.num_files
            && (self.hdr.flags & HDR_FLAG_IDENTITY_CHUNKS) != 0;
        if identity_chunks || (self.hdr.flags & HDR_FLAG_NO_ALWAYS_SCAN) != 0 {
            return Some(Vec::new());
        }
        let files = self
            .try_files()
            .filter(|f| f.len() >= self.hdr.num_files as usize)?;
        let mut out = Vec::new();
        for (fid, frec) in
            files[..self.hdr.num_files as usize].iter().enumerate()
        {
            if (frec.flags & FILE_FLAG_ALWAYS_SCAN) != 0 {
                if out.len() >= cap {
                    return None;
                }
                out.push(fid as u32);
            }
        }
        Some(out)
    }

    /// True when every hard-linked file still matches its record. An edit through another name of
    /// the inode changes no directory we stat or watch, so any path that trusts directory state
    /// alone must check this as well.
    pub(super) fn verify_multi_hardlink_files(&self) -> bool {
        if (self.hdr.flags & HDR_FLAG_NO_MULTI_HARDLINK) != 0 {
            return true;
        }
        if (self.hdr.flags & HDR_FLAG_BOUNDED_HARDLINKS) == 0 {
            return false;
        }
        let fids = self.multi_hardlink_fids.get_or_init(|| {
            let fids: Box<[u32]> = (0u32..)
                .zip(self.try_files()?)
                .filter(|(_, f)| (f.flags & FILE_FLAG_MULTI_HARDLINK) != 0)
                .map(|(fid, _)| fid)
                .collect();
            (fids.len() <= MAX_BOUNDED_HARDLINKS).then_some(fids)
        });
        let Some(fids) = fids else { return false };
        if fids.is_empty() {
            return true;
        }
        let Some(root) = self.str_at(self.hdr.root_off, self.hdr.root_len)
        else {
            return false;
        };
        let Ok(root_dir) = RootDirHandle::open(Path::new(root)) else {
            return false;
        };
        let root_raw = root_dir.raw();
        let dirs = self.dirs();
        let mut cached_dir: Option<(u32, OwnedDirFd)> = None;
        for &fid in fids.iter() {
            let Some(frec) = self.file_at(fid as usize) else {
                return false;
            };
            let guard = match cached_dir {
                Some((di, ref g)) if di == frec.dir_idx => g,
                _ => {
                    let Some(drec) = dirs.get(frec.dir_idx as usize) else {
                        return false;
                    };
                    let Some(g) =
                        zidx_vfs::open_indexed_dir_guard(self, root_raw, drec)
                    else {
                        return false;
                    };
                    &cached_dir.insert((frec.dir_idx, g)).1
                }
            };
            let Some(cname) = self.rec_basename_cstr(frec) else {
                return false;
            };
            let Some(st) = guard.stat_entry(cname, false) else {
                return false;
            };
            if !st.is_reg() || !frec.matches_vfs_file(&st) {
                return false;
            }
        }
        true
    }
}

pub(super) fn index_built_within_secs(idx_root: &Path, secs: u64) -> bool {
    fs::metadata(index_file_path(idx_root))
        .and_then(|m| m.modified())
        .ok()
        .and_then(|t| t.elapsed().ok())
        .is_some_and(|el| el.as_secs() < secs)
}

pub(super) fn should_trigger_async_refresh(
    idx_root: &Path,
    num_files: usize,
    dirty_total: usize,
    changed_dirs_count: usize,
) -> bool {
    if dirty_total < REFRESH_DIRTY_THRESHOLD.max(num_files / 512)
        && changed_dirs_count < 12
    {
        return false;
    }
    if dirty_total < (num_files / 32).max(REFRESH_DIRTY_THRESHOLD * 4)
        && index_built_within_secs(idx_root, 30)
    {
        return false;
    }
    true
}

fn min_healthy_rebuild_cooldown_secs(
    canon_root: &Path,
    num_files: u32,
    file_len: u64,
) -> u64 {
    if num_files >= 1_000_000 || file_len >= (512 << 20) {
        if zidx_codec::is_valid_git_marker(canon_root) { 3_600 } else { 7_200 }
    } else if num_files >= 250_000 || file_len >= (128 << 20) {
        900
    } else if num_files >= 50_000 || file_len >= (32 << 20) {
        120
    } else if num_files >= 10_000 || file_len >= (8 << 20) {
        15
    } else {
        0
    }
}

fn has_healthy_index_within_secs(canon_root: &Path, cooldown: u64) -> bool {
    if cooldown == 0 {
        return false;
    }
    let Some(summary) =
        inspect_zidx_header(&index_file_path(canon_root), true)
    else {
        return false;
    };
    if (summary.hdr.flags & (HDR_FLAG_HAD_WALK_ERRORS | HDR_FLAG_HAS_NON_UTF8))
        != 0
    {
        return false;
    }
    summary
        .modified
        .and_then(|t| t.elapsed().ok())
        .is_some_and(|el| el.as_secs() < cooldown)
}

fn has_fresh_healthy_index_within_cooldown(canon_root: &Path) -> bool {
    let Some(summary) =
        inspect_zidx_header(&index_file_path(canon_root), true)
    else {
        return false;
    };
    if (summary.hdr.flags & (HDR_FLAG_HAD_WALK_ERRORS | HDR_FLAG_HAS_NON_UTF8))
        != 0
    {
        return false;
    }
    let cooldown = min_healthy_rebuild_cooldown_secs(
        canon_root,
        summary.hdr.num_files,
        summary.file_len,
    );
    cooldown > 0
        && summary
            .modified
            .and_then(|t| t.elapsed().ok())
            .is_some_and(|el| el.as_secs() < cooldown)
}

fn has_healthy_index_within_anti_stampede(canon_root: &Path) -> bool {
    let Some(summary) =
        inspect_zidx_header(&index_file_path(canon_root), true)
    else {
        return false;
    };
    if (summary.hdr.flags & (HDR_FLAG_HAD_WALK_ERRORS | HDR_FLAG_HAS_NON_UTF8))
        != 0
    {
        return false;
    }
    let guard_secs = if summary.hdr.num_files >= 1_000_000
        || summary.file_len >= (512 << 20)
    {
        60
    } else if summary.hdr.num_files >= 250_000
        || summary.file_len >= (128 << 20)
    {
        15
    } else {
        0
    };
    has_healthy_index_within_secs(canon_root, guard_secs)
}

fn spawn_background_index_build_inner(canon_root: &Path, urgent: bool) {
    if std::env::var_os("ZRG_CACHE_DIR").is_none()
        && (is_ephemeral_or_daemon_target(canon_root)
            || crate::safety_guard::is_umbrella_dir(canon_root)
            || (!urgent && has_healthy_index_within_anti_stampede(canon_root)))
    {
        return;
    }
    #[cfg(unix)]
    zidx_vfs::spawn_holding_flock(
        &lock_file_path(canon_root),
        "--zrg-build-index-internal",
        canon_root,
    );
    #[cfg(windows)]
    zidx_vfs::spawn_background_index_build_os(
        &lock_file_path(canon_root),
        canon_root,
    );
}

pub(crate) fn spawn_background_index_build(canon_root: &Path) {
    let canon_root_cow = zidx_vfs::clean_verbatim_path(canon_root);
    spawn_background_index_build_inner(canon_root_cow.as_ref(), false);
}

pub(crate) fn spawn_background_index_build_urgent(canon_root: &Path) {
    let canon_root_cow = zidx_vfs::clean_verbatim_path(canon_root);
    spawn_background_index_build_inner(canon_root_cow.as_ref(), true);
}

pub(crate) fn spawn_opportunistic_index_refresh(canon_root: &Path) {
    let canon_root_cow = zidx_vfs::clean_verbatim_path(canon_root);
    let canon_root = canon_root_cow.as_ref();
    if std::env::var_os("ZRG_CACHE_DIR").is_none()
        && has_fresh_healthy_index_within_cooldown(canon_root)
    {
        return;
    }
    spawn_background_index_build_inner(canon_root, false);
}

pub(crate) fn promote_to_enclosing_git_root(canon_root: &Path) -> PathBuf {
    let mut cur = canon_root;
    let mut empty_mock_root: Option<PathBuf> = None;
    for _ in 0..=MAX_ANCESTOR_CLIMB {
        if crate::safety_guard::is_umbrella_dir(cur) {
            break;
        }
        if zidx_codec::is_real_git_repo_marker(cur) {
            return cur.to_path_buf();
        }
        if empty_mock_root.is_none() && zidx_codec::is_valid_git_marker(cur) {
            empty_mock_root = Some(cur.to_path_buf());
        }
        let Some(parent) = cur.parent().filter(|&p| p != cur) else { break };
        cur = parent;
    }
    empty_mock_root.unwrap_or_else(|| canon_root.to_path_buf())
}

pub(super) fn is_hard_daemon_or_tmp_path(p: &Path) -> bool {
    zidx_vfs::is_pseudo_fs_root(p)
        || crate::proc_shared::is_ram_tmpfs_path(p)
        || p.starts_with("/var/tmp")
        || zidx_vfs::to_slash_rel(p).is_some_and(|s| {
            [
                "/.cache/zrg",
                "/zrg/v2",
                "/.grok/",
                "/.cursor/",
                "/.claude/",
                "/.codex/",
            ]
            .iter()
            .any(|sub| s.contains(sub))
        })
}

fn is_non_git_home_dot_tree_with_home(target: &Path, home: &Path) -> bool {
    if home.as_os_str().is_empty() || zidx_codec::is_valid_git_marker(target) {
        return false;
    }
    let rest = target.strip_prefix(home).ok().or_else(|| {
        canonicalize_clean(home)
            .ok()
            .and_then(|ch| target.strip_prefix(&ch).ok())
    });
    rest.and_then(|r| r.components().next()).is_some_and(|c| {
        c.as_os_str()
            .to_str()
            .is_some_and(|s| s.starts_with('.') && s.len() > 1)
    })
}

fn is_raw_ephemeral_target(target: &Path) -> bool {
    is_hard_daemon_or_tmp_path(target)
        || zidx_vfs::is_scratch_path(target)
        || crate::proc_shared::user_home_dir()
            .is_some_and(|h| is_non_git_home_dot_tree_with_home(target, &h))
}

fn is_ephemeral_or_daemon_target(target: &Path) -> bool {
    if is_hard_daemon_or_tmp_path(target) {
        return true;
    }
    if !is_raw_ephemeral_target(target) {
        return false;
    }
    if index_file_path(target).is_file() {
        return false;
    }
    ignore::resolve_verified_git_dirs(target).is_none_or(
        |(common_gd, final_gd)| {
            common_gd == final_gd || is_raw_ephemeral_target(&common_gd)
        },
    )
}

pub(super) fn should_skip_auto_scratch(target: &Path) -> bool {
    is_hard_daemon_or_tmp_path(target)
        || (std::env::var_os("ZRG_CACHE_DIR").is_none()
            && is_ephemeral_or_daemon_target(target))
}

pub(crate) fn spawn_auto_index_for_roots(roots: &[(PathBuf, PathBuf)]) {
    spawn_auto_index_for_roots_inner(roots, false);
}

pub(crate) fn spawn_auto_index_for_real_git_roots(
    roots: &[(PathBuf, PathBuf)],
) {
    spawn_auto_index_for_roots_inner(roots, true);
}

fn spawn_auto_index_for_roots_inner(
    roots: &[(PathBuf, PathBuf)],
    require_real_git_repo: bool,
) {
    let default_cache = std::env::var_os("ZRG_CACHE_DIR").is_none();
    let mut seen: Vec<PathBuf> = Vec::with_capacity(roots.len());
    for (_, canon) in roots {
        if default_cache && is_hard_daemon_or_tmp_path(canon) {
            continue;
        }
        let target = promote_to_enclosing_git_root(canon);
        if require_real_git_repo
            && !zidx_codec::is_real_git_repo_marker(&target)
        {
            continue;
        }
        if seen.iter().any(|p| p == &target) {
            continue;
        }
        seen.push(target.clone());
        if default_cache && is_ephemeral_or_daemon_target(&target) {
            continue;
        }
        if let Some(idx) = load_index(&target)
            && ((idx.hdr.flags
                & (HDR_FLAG_HAD_WALK_ERRORS | HDR_FLAG_HAS_NON_UTF8))
                == 0
                || !should_retry_walk_error_index(&target, &idx.idx_file))
        {
            continue;
        }
        spawn_background_index_build(&target);
    }
}

#[derive(Clone, Copy)]
struct DirWorkSlice {
    dir_idx: u32,
    file_start: u32,
    file_end: u32,
    check_dir_meta: bool,
}

#[path = "files_index.rs"]
mod files_index;
pub(crate) use self::files_index::try_files_indexed;

#[path = "watch_daemon.rs"]
mod watch_daemon;
pub(crate) use self::watch_daemon::run_watch_daemon_for_root;

#[path = "index_exec.rs"]
mod index_exec;
use self::index_exec::{
    CandidatePathEntry, build_glob_pass_bits, collect_whitelisted_dot_entries,
    execute_candidate_search, execute_fused_dirfd_search,
    inspect_repo_symlinks, slice_has_unexcluded_file,
};
pub(crate) use self::index_exec::{
    clear_cache, doctor_status_report, status_report, warm_roots_report,
};

enum RootSearchPrep {
    FusedDone(bool),
    Candidates {
        paths: Vec<(PathBuf, Option<(Arc<RootDirHandle>, String)>)>,
        pruned_searches: u64,
        pruned_bytes: u64,
        eligible_files: u64,
    },
}

#[cfg_attr(target_os = "linux", unsafe(link_section = ".text.hot.zrg_search"))]
#[inline(never)]
pub(crate) fn try_search_indexed(
    args: &HiArgs,
    mode: SearchMode,
) -> anyhow::Result<Option<bool>> {
    let Some(targets) = args.eligible_index_targets() else { return Ok(None) };
    if zidx_codec::global_excludes_follow_cwd(args.cwd(), targets) {
        crate::telemetry::record_index_miss(
            crate::telemetry::MISS_IGNORE_FILE,
        );
        return Ok(None);
    }
    let matcher = args.matcher()?;
    let plan: std::borrow::Cow<'_, grep::regex::TrigramPlan> = match matcher {
        PatternMatcher::RustRegex(ref regex_matcher) => {
            std::borrow::Cow::Borrowed(regex_matcher.trigram_plan())
        }
        #[cfg(feature = "pcre2")]
        PatternMatcher::PCRE2(_) => {
            let (pats, fixed, ci, csmart, no_uni) = args.pcre2_pattern_spec();
            std::borrow::Cow::Owned(zidx_codec::extract_pcre2_trigram_plan(
                pats, fixed, ci, csmart, no_uni,
            ))
        }
    };
    let has_narrowing_scope =
        !args.types().is_empty() || !args.effective_globs_empty();
    if !plan.is_selective()
        && !has_narrowing_scope
        && args.max_depth().is_none()
        && args.max_filesize().is_none()
        && args.has_implicit_path()
    {
        if args.index_mode() == IndexMode::Force {
            for target in targets {
                if let IndexTarget::Dir { canon_root, .. } = target {
                    let build_target =
                        promote_to_enclosing_git_root(canon_root);
                    if !index_file_path(&build_target).exists() {
                        let _ = build_index_for_root(
                            &build_target,
                            args.intra_file_threads(),
                        );
                    }
                }
            }
        }
        crate::telemetry::record_index_miss(
            crate::telemetry::MISS_UNSELECTIVE_PLAN,
        );
        return Ok(None);
    }
    let allow_fused_direct = targets.len() == 1;

    let mut cached_idx: Option<(PathBuf, Arc<LoadedIndex>)> = None;
    let mut cached_plan: Option<CachedRepoState> = None;
    let mut all_display_paths: Vec<CandidatePathEntry> = Vec::new();
    let (
        mut total_pruned_searches,
        mut total_pruned_bytes,
        mut total_eligible_files,
    ) = (0u64, 0u64, 0u64);

    for target in targets {
        match target {
            IndexTarget::ExplicitFile { user_path } => {
                total_eligible_files += 1;
                all_display_paths.push((user_path.clone(), None, true));
            }
            IndexTarget::Dir { user_root, canon_root } => {
                match prepare_indexed_root_search(
                    args,
                    mode,
                    &matcher,
                    &plan,
                    has_narrowing_scope,
                    user_root,
                    canon_root,
                    allow_fused_direct,
                    &mut cached_idx,
                    &mut cached_plan,
                )? {
                    None => return Ok(None),
                    Some(RootSearchPrep::FusedDone(matched)) => {
                        return Ok(Some(matched));
                    }
                    Some(RootSearchPrep::Candidates {
                        mut paths,
                        pruned_searches,
                        pruned_bytes,
                        eligible_files,
                    }) => {
                        total_pruned_searches += pruned_searches;
                        total_pruned_bytes += pruned_bytes;
                        total_eligible_files += eligible_files;
                        if args.path_sort_order() == Some(false) {
                            paths.sort_by(|(a, _), (b, _)| a.cmp(b));
                        }
                        all_display_paths.extend(
                            paths.into_iter().map(|(p, nf)| (p, nf, false)),
                        );
                    }
                }
            }
        }
    }

    if args.path_sort_order() == Some(true) {
        all_display_paths.sort_by(|(a, _, _), (b, _, _)| b.cmp(a));
    }
    if args.has_implicit_path() && total_eligible_files == 0 {
        crate::eprint_nothing_searched();
    }

    crate::telemetry::record_engine_path(
        crate::telemetry::PATH_INDEXED_SELECTIVE,
    );
    let matched = execute_candidate_search(
        args,
        mode,
        matcher,
        &all_display_paths,
        total_pruned_searches,
        total_pruned_bytes,
    )?;
    Ok(Some(matched))
}

fn ensure_forced_search_index(
    args: &HiArgs,
    canon_root: &Path,
    cached_idx: &mut Option<(PathBuf, Arc<LoadedIndex>)>,
    cached_plan: &mut Option<CachedRepoState>,
) -> anyhow::Result<()> {
    if args.index_mode() != IndexMode::Force
        || resolve_index_for_target_cached(
            canon_root,
            args.hidden(),
            WorktreeSeedMode::Forced,
            cached_idx,
        )
        .is_some()
    {
        return Ok(());
    }
    let build_target = promote_to_enclosing_git_root(canon_root);
    let skip_rebuild = load_index(&build_target).is_some_and(|i| {
        (i.hdr.flags & (HDR_FLAG_HAS_NON_UTF8 | HDR_FLAG_HAD_WALK_ERRORS)) != 0
            && !zidx_vfs::should_retry_walk_error_index_now(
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
        *cached_plan = None;
    }
    Ok(())
}

fn try_watcher_search_plan(
    qsc: &QueryScope<'_>,
    mode: SearchMode,
    has_narrowing_scope: bool,
    supplement_dot_git: bool,
    root_dir_arc: &Arc<RootDirHandle>,
    base_candidate_bits: &[u64],
) -> anyhow::Result<(Option<RootSearchPrep>, bool, bool)> {
    let hardlink_flags =
        HDR_FLAG_NO_MULTI_HARDLINK | HDR_FLAG_BOUNDED_HARDLINKS;
    if !qsc.args.watch_enabled()
        || qsc.args.follow()
        || (qsc.idx.hdr.flags & hardlink_flags) == 0
    {
        return Ok((None, false, false));
    }
    let can_sparse = mode != SearchMode::JSON && qsc.args.stats().is_none();

    let status = watch_daemon::query_repo_status(qsc.idx_root, qsc.idx);
    let watcher_clean = matches!(status, watch_daemon::WatchStatus::Clean)
        && qsc.idx.verify_multi_hardlink_files();
    let dirty_slice: &[u32] = match status {
        watch_daemon::WatchStatus::Clean if watcher_clean && can_sparse => &[],
        watch_daemon::WatchStatus::DirtyDirs(ref dirty)
            if can_sparse && qsc.idx.verify_multi_hardlink_files() =>
        {
            dirty
        }
        watch_daemon::WatchStatus::Fallback { should_spawn } => {
            return Ok((None, should_spawn, false));
        }
        _ => return Ok((None, false, watcher_clean)),
    };
    let prep = watch_daemon::try_prepare_watcher_sparse(
        qsc,
        has_narrowing_scope,
        supplement_dot_git,
        root_dir_arc,
        base_candidate_bits,
        dirty_slice,
    )?;
    Ok((prep, false, watcher_clean))
}

struct ScopedSearchSlices {
    candidate_bits: Vec<u64>,
    hidden_excluded_bits: Option<Vec<u64>>,
    slices: Vec<DirWorkSlice>,
    scoped_dirs: Vec<DiskDirRec>,
    filter_dirs: bool,
    candidate_count: usize,
    scoped_num_files: usize,
}

fn build_scoped_search_slices(
    qsc: &QueryScope<'_>,
    _mode: SearchMode,
    has_narrowing_scope: bool,
    identity_chunks: bool,
    skip_hidden_dirs: bool,
    base_candidate_bits: &[u64],
) -> Option<ScopedSearchSlices> {
    let dirs = qsc.idx.dirs();
    let num_words = qsc.idx.num_files().div_ceil(64);
    let mut candidate_bits = base_candidate_bits.to_vec();
    let glob_pass_bits =
        has_narrowing_scope.then(|| build_glob_pass_bits(qsc));

    let max_fs = qsc.args.max_filesize();
    let need_hex =
        !(qsc.args.hidden() && qsc.args.follow() && glob_pass_bits.is_none());
    let mut hex_bits =
        if need_hex { vec![0u64; num_words] } else { Vec::new() };
    let filter_dirs = qsc.sub_prefix.is_some()
        || qsc.args.max_depth().is_some()
        || skip_hidden_dirs
        || !qsc.args.follow()
        || (qsc.idx.hdr.flags & HDR_FLAG_FOLLOW_READY) == 0;

    let dir_spans = qsc.sub_scoped_dir_spans()?;
    let span_len = dir_spans[0].len() + dir_spans[1].len();
    let mut slices = Vec::with_capacity(span_len.min(256) + 16);
    let mut scoped_dirs = Vec::new();
    let (mut candidate_count, mut scoped_num_files) = (0usize, 0usize);

    for range in dir_spans {
        for di in range {
            let drec = &dirs[di];
            let Ok(Some(_)) = qsc.scoped_dir_rels(drec, skip_hidden_dirs)
            else {
                continue;
            };
            if filter_dirs {
                scoped_dirs.push(*drec);
            }
            scoped_num_files += drec.num_files as usize;
            let f_base = drec.first_file as usize;
            for (off_i, frec) in qsc.idx.dir_files(drec)?.iter().enumerate() {
                let (fid, fflags) = (f_base + off_i, frec.flags);
                let (w, bit) = (fid >> 6, 1u64 << (fid & 63));
                if !identity_chunks
                    && (fflags & FILE_FLAG_ALWAYS_SCAN) != 0
                    && max_fs.is_none_or(|lim| frec.size <= lim)
                {
                    candidate_bits[w] |= bit;
                }
                if qsc.args.stats().is_some() {
                    if (fflags & FILE_FLAG_BINARY_NUL) != 0
                        && max_fs.is_none_or(|lim| frec.size <= lim)
                    {
                        candidate_bits[w] |= bit;
                    } else if max_fs.is_some_and(|lim| frec.size > lim) {
                        candidate_bits[w] &= !bit;
                    }
                } else if (fflags & FILE_FLAG_BINARY_NUL) != 0
                    || max_fs.is_some_and(|lim| frec.size > lim)
                {
                    candidate_bits[w] &= !bit;
                }
                if need_hex {
                    let glob_excl = glob_pass_bits
                        .as_ref()
                        .is_some_and(|p| (p[w] & bit) == 0);
                    let sym_excl = !qsc.args.follow()
                        && (fflags & FILE_FLAG_SYMLINK) != 0;
                    let hid_excl = !qsc.args.hidden()
                        && (fflags & FILE_FLAG_HIDDEN_DEFAULT) != 0
                        && !qsc.hidden_file_visible(fid);
                    if glob_excl || sym_excl || hid_excl {
                        hex_bits[w] |= bit;
                        candidate_bits[w] &= !bit;
                    }
                }
                if (candidate_bits[w] & bit) != 0 {
                    candidate_count += 1;
                }
            }
            let (mut cur, end_all, mut first) =
                (drec.first_file, drec.first_file + drec.num_files, true);
            while cur < end_all || first {
                let step_end = (cur + DIR_SLICE_MAX_FILES).min(end_all);
                slices.push(DirWorkSlice {
                    dir_idx: di as u32,
                    file_start: cur,
                    file_end: step_end,
                    check_dir_meta: first,
                });
                first = false;
                cur = step_end;
            }
        }
    }

    Some(ScopedSearchSlices {
        candidate_bits,
        hidden_excluded_bits: need_hex.then_some(hex_bits),
        slices,
        scoped_dirs,
        filter_dirs,
        candidate_count,
        scoped_num_files,
    })
}

enum FusedAttempt {
    Done(bool),
    BailToWalk,
    ContinueToStat,
}

#[allow(clippy::too_many_arguments)]
fn try_fused_dirfd_fastpath(
    qsc: &QueryScope<'_>,
    mode: SearchMode,
    matcher: &PatternMatcher,
    root_raw: RawRootDir<'_>,
    has_narrowing_scope: bool,
    allow_fused_direct: bool,
    supplement_dot_git: bool,
    should_spawn_watcher: bool,
    watcher_clean: bool,
    sc: &ScopedSearchSlices,
) -> anyhow::Result<FusedAttempt> {
    let globs_need_sf =
        !qsc.args.globs().is_empty() && qsc.args.globs().num_whitelists() > 0;
    if allow_fused_direct
        && !supplement_dot_git
        && sc.candidate_count >= 64
        && qsc.args.path_sort_order().is_none()
        && qsc.args.threads() > 1
        && !qsc.args.quit_after_match()
        && !globs_need_sf
    {
        let dirs_to_stat: &[DiskDirRec] =
            if sc.filter_dirs { &sc.scoped_dirs } else { qsc.idx.dirs() };
        let check_dir_range =
            |slice_dirs: &[DiskDirRec], abort: &AtomicBool| {
                for drec in slice_dirs {
                    if abort.load(Ordering::Relaxed) {
                        return false;
                    }
                    let (Some(dir_cstr), Some(drel)) = (
                        dir_rel_cstr(qsc.idx, drec),
                        qsc.idx.str_at(drec.rel_off, drec.rel_len()),
                    ) else {
                        abort.store(true, Ordering::Relaxed);
                        return false;
                    };
                    if !stat_root_dir(
                        root_raw,
                        dir_cstr,
                        drel,
                        drec.is_follow_only(),
                    )
                    .is_ok_and(|st| {
                        root_dir_stat_is_rx(root_raw, dir_cstr, &st)
                            && drec.matches_vfs_dir(&st)
                    }) {
                        abort.store(true, Ordering::Relaxed);
                        return false;
                    }
                }
                true
            };

        let abort_dir = AtomicBool::new(false);
        let all_dirs_unchanged = if watcher_clean {
            true
        } else if dirs_to_stat.len() < 4_096 {
            check_dir_range(dirs_to_stat, &abort_dir)
        } else {
            let n_w = 4.min(qsc.args.threads()).max(1);
            let chunks: Vec<&[DiskDirRec]> = dirs_to_stat
                .chunks(dirs_to_stat.len().div_ceil(n_w))
                .collect();
            let next_c = AtomicUsize::new(0);
            run_scoped_workers(chunks.len(), 256 * 1024, || {
                loop {
                    let ci = next_c.fetch_add(1, Ordering::Relaxed);
                    if ci >= chunks.len()
                        || !check_dir_range(chunks[ci], &abort_dir)
                    {
                        break;
                    }
                }
            });
            !abort_dir.load(Ordering::Relaxed)
        };

        if all_dirs_unchanged {
            if matcher.is_pcre2()
                && sc.scoped_num_files >= 4_096
                && sc.candidate_count > sc.scoped_num_files / 3
            {
                crate::telemetry::record_index_miss(
                    crate::telemetry::MISS_UNSELECTIVE_PLAN,
                );
                return Ok(FusedAttempt::BailToWalk);
            }
            crate::telemetry::record_engine_path(
                crate::telemetry::PATH_INDEXED_FUSED,
            );
            let matched = execute_fused_dirfd_search(
                qsc,
                mode,
                matcher.clone(),
                root_raw,
                watcher_clean,
                &sc.slices,
                &sc.candidate_bits,
                sc.hidden_excluded_bits.as_deref(),
            )?;
            if should_spawn_watcher
                && (qsc.args.index_mode() == IndexMode::Force
                    || !should_skip_auto_scratch(qsc.idx_root))
            {
                watch_daemon::spawn_background_watcher(qsc.idx_root);
            }
            return Ok(FusedAttempt::Done(matched));
        }
        if sc.scoped_num_files >= 4_096
            && sc.candidate_count > sc.scoped_num_files / 8
            && !has_narrowing_scope
        {
            crate::telemetry::record_index_miss(
                crate::telemetry::MISS_UNSELECTIVE_PLAN,
            );
            return Ok(FusedAttempt::BailToWalk);
        }
    } else if sc.scoped_num_files >= 4_096
        && sc.candidate_count > sc.scoped_num_files / 4
        && qsc.args.path_sort_order().is_none()
        && !has_narrowing_scope
    {
        crate::telemetry::record_index_miss(
            crate::telemetry::MISS_UNSELECTIVE_PLAN,
        );
        return Ok(FusedAttempt::BailToWalk);
    }
    Ok(FusedAttempt::ContinueToStat)
}

struct StatSlicesOutcome {
    selected_fids: Vec<usize>,
    changed_dir_indices: Vec<u32>,
    total_muts: usize,
    pruned_totals: (u64, u64),
}

struct StatWorkerScratch {
    local_ids: Vec<usize>,
    local_dirs: Vec<u32>,
    local_muts: usize,
    local_pruned: (u64, u64),
    dir_cache: CachedIndexedDirFd,
}

impl StatWorkerScratch {
    #[allow(clippy::too_many_arguments)]
    fn stat_one_file(
        &mut self,
        qsc: &QueryScope<'_>,
        sc: &ScopedSearchSlices,
        sl: DirWorkSlice,
        batch_hint: usize,
        fid: usize,
        frec: &DiskFileRec,
        unreadable_dir: &AtomicBool,
    ) {
        if sc
            .hidden_excluded_bits
            .as_deref()
            .is_some_and(|hex| (hex[fid >> 6] & (1u64 << (fid & 63))) != 0)
        {
            return;
        }
        let Some(name_cstr) = qsc.idx.rec_basename_cstr(frec) else {
            if sl.check_dir_meta {
                self.local_dirs.push(sl.dir_idx);
            }
            self.local_muts = self.local_muts.saturating_add(1);
            return;
        };
        let follow_sym = (frec.flags & FILE_FLAG_SYMLINK) != 0;
        let st = match self
            .dir_cache
            .stat_file(name_cstr, follow_sym, batch_hint)
        {
            Ok(st) => st,
            Err(err) => {
                if !matches!(
                    err.kind(),
                    std::io::ErrorKind::NotFound
                        | std::io::ErrorKind::NotADirectory
                ) {
                    unreadable_dir.store(true, Ordering::Relaxed);
                }
                self.local_muts += 1;
                return;
            }
        };
        if !st.is_reg() {
            self.local_muts += 1;
            return;
        }
        let max_fs = qsc.args.max_filesize();
        if !frec.matches_vfs_file(&st) {
            self.local_muts += 1;
            if max_fs.is_none_or(|lim| st.size() <= lim) {
                self.local_ids.push(fid);
            }
            return;
        }
        if max_fs.is_some_and(|lim| frec.size > lim) {
            return;
        }
        if (sc.candidate_bits[fid >> 6] & (1u64 << (fid & 63))) != 0 {
            self.local_ids.push(fid);
        } else {
            self.local_pruned.0 += 1;
            self.local_pruned.1 +=
                qsc.args.max_bytes().map_or(frec.size, |mb| frec.size.min(mb));
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn process_slice(
        &mut self,
        qsc: &QueryScope<'_>,
        root_raw: RawRootDir<'_>,
        known_ig_rels: &HashSet<String>,
        sc: &ScopedSearchSlices,
        sl: DirWorkSlice,
        unreadable_dir: &AtomicBool,
        ignore_added: &AtomicBool,
    ) {
        let has_active_file = slice_has_unexcluded_file(
            sl.file_start,
            sl.file_end,
            sc.hidden_excluded_bits.as_deref(),
        );
        if !has_active_file && !sl.check_dir_meta {
            return;
        }
        let idx = qsc.idx;
        let drec = &idx.dirs()[sl.dir_idx as usize];
        let Some(dir_cstr) = dir_rel_cstr(idx, drec) else { return };
        let drel = idx.str_at(drec.rel_off, drec.rel_len()).unwrap_or("");

        if !has_active_file
            && let Ok(st_ref) =
                stat_root_dir(root_raw, dir_cstr, drel, drec.is_follow_only())
        {
            if !root_dir_stat_is_rx(root_raw, dir_cstr, &st_ref) {
                unreadable_dir.store(true, Ordering::Relaxed);
                return;
            }
            if drec.matches_vfs_dir(&st_ref) {
                return;
            }
        }

        if let Err(first_err) = self.dir_cache.open_dir(
            root_raw,
            sl.dir_idx,
            dir_cstr,
            drel,
            drec.is_follow_only(),
        ) {
            if let Some(err) = first_err
                && (err.kind() != std::io::ErrorKind::NotFound
                    || (drec.is_follow_only()
                        && stat_root_dir(root_raw, dir_cstr, drel, false)
                            .is_ok()))
            {
                unreadable_dir.store(true, Ordering::Relaxed);
            }
            if sl.check_dir_meta {
                self.local_dirs.push(sl.dir_idx);
            }
            self.local_muts += (sl.file_end - sl.file_start) as usize;
            return;
        }

        if sl.check_dir_meta {
            match self
                .dir_cache
                .check_cached_dir_meta(root_raw, dir_cstr, drec)
            {
                Ok(true) => {}
                Ok(false) => {
                    if dir_has_untracked_ignore_or_nested_git(
                        idx,
                        qsc.idx_root,
                        drel,
                        self.dir_cache.raw_dir(),
                        known_ig_rels,
                    ) {
                        ignore_added.store(true, Ordering::Relaxed);
                    }
                    self.local_dirs.push(sl.dir_idx);
                }
                Err(()) => {
                    unreadable_dir.store(true, Ordering::Relaxed);
                    return;
                }
            }
        }

        let Some(recs) = idx.files_range(sl.file_start, sl.file_end) else {
            unreadable_dir.store(true, Ordering::Relaxed);
            return;
        };
        let batch_hint = drec.num_files as usize;
        for (fid, frec) in (sl.file_start as usize..).zip(recs) {
            self.stat_one_file(
                qsc,
                sc,
                sl,
                batch_hint,
                fid,
                frec,
                unreadable_dir,
            );
        }
    }
}

/// Spawns `0` helper threads for `< 2,000` scoped files and one `64 KiB`-stack worker per
/// ~1,000 files (up to 16) for larger scopes; `fstatat` / `FindFirstFileExW` scales across cores.
fn stat_candidate_slices(
    qsc: &QueryScope<'_>,
    root_raw: RawRootDir<'_>,
    known_ig_rels: &HashSet<String>,
    watcher_clean: bool,
    sc: &ScopedSearchSlices,
) -> Option<StatSlicesOutcome> {
    if watcher_clean {
        let mut selected_fids =
            Vec::with_capacity(sc.candidate_count.min(4_096) + 16);
        let mut pruned_totals = (0u64, 0u64);
        let max_fs = qsc.args.max_filesize();
        let max_b = qsc.args.max_bytes();
        let hex = sc.hidden_excluded_bits.as_deref();
        for sl in &sc.slices {
            if sl.file_start >= sl.file_end {
                continue;
            }
            let Some(recs) = qsc.idx.files_range(sl.file_start, sl.file_end)
            else {
                spawn_background_index_build(qsc.idx_root);
                return None;
            };
            for (fid, frec) in (sl.file_start as usize..).zip(recs) {
                let (w, bit) = (fid >> 6, 1u64 << (fid & 63));
                if hex.is_some_and(|h| (h[w] & bit) != 0)
                    || (frec.flags & FILE_FLAG_SYMLINK) != 0
                {
                    continue;
                }
                if qsc.idx.rec_basename_cstr(frec).is_none() {
                    spawn_background_index_build(qsc.idx_root);
                    return None;
                }
                if max_fs.is_some_and(|lim| frec.size > lim) {
                    continue;
                }
                if (sc.candidate_bits[w] & bit) != 0 {
                    selected_fids.push(fid);
                } else {
                    pruned_totals.0 += 1;
                    pruned_totals.1 +=
                        max_b.map_or(frec.size, |mb| frec.size.min(mb));
                }
            }
        }
        debug_assert!(selected_fids.is_sorted());
        return Some(StatSlicesOutcome {
            selected_fids,
            changed_dir_indices: Vec::new(),
            total_muts: 0,
            pruned_totals,
        });
    }
    let (unreadable_dir, ignore_added) =
        (AtomicBool::new(false), AtomicBool::new(false));
    let max_verify_threads =
        qsc.args.intra_file_threads().max(qsc.args.threads());
    let stat_workers = (sc.scoped_num_files / 1_000)
        .clamp(1, 16)
        .min(max_verify_threads)
        .min(sc.slices.len())
        .max(1);

    let ids_cap = sc.candidate_count.min(4_096) + 16;
    let dirs_cap = (qsc.idx.dirs().len().div_ceil(stat_workers)).min(256) + 8;

    let slots: Vec<Mutex<Option<StatWorkerScratch>>> =
        (0..stat_workers).map(|_| Mutex::new(None)).collect();
    let (next_worker, next_slice) = (AtomicUsize::new(0), AtomicUsize::new(0));
    run_scoped_workers(stat_workers, 64 * 1024, || {
        let wi = next_worker.fetch_add(1, Ordering::Relaxed);
        let mut w = StatWorkerScratch {
            local_ids: Vec::with_capacity(ids_cap),
            local_dirs: Vec::with_capacity(dirs_cap),
            local_muts: 0,
            local_pruned: (0, 0),
            dir_cache: CachedIndexedDirFd::new(),
        };
        loop {
            let base = next_slice.fetch_add(4, Ordering::Relaxed);
            if base >= sc.slices.len() {
                break;
            }
            for &sl in &sc.slices[base..(base + 4).min(sc.slices.len())] {
                w.process_slice(
                    qsc,
                    root_raw,
                    known_ig_rels,
                    sc,
                    sl,
                    &unreadable_dir,
                    &ignore_added,
                );
            }
        }
        *slots[wi].lock().unwrap() = Some(w);
    });

    if ignore_added.load(Ordering::Relaxed) {
        spawn_background_index_build_urgent(qsc.idx_root);
        return None;
    }
    if unreadable_dir.load(Ordering::Relaxed) {
        spawn_background_index_build(qsc.idx_root);
        return None;
    }

    let mut outcome = StatSlicesOutcome {
        selected_fids: Vec::new(),
        changed_dir_indices: Vec::new(),
        total_muts: 0,
        pruned_totals: (0, 0),
    };
    for w in slots.into_iter().filter_map(|m| m.into_inner().unwrap()) {
        outcome.selected_fids.extend_from_slice(&w.local_ids);
        outcome.changed_dir_indices.extend_from_slice(&w.local_dirs);
        outcome.total_muts += w.local_muts;
        outcome.pruned_totals.0 += w.local_pruned.0;
        outcome.pruned_totals.1 += w.local_pruned.1;
    }
    outcome.selected_fids.sort_unstable();
    Some(outcome)
}

fn finalize_root_candidates(
    qsc: &QueryScope<'_>,
    root_raw: RawRootDir<'_>,
    root_dir_arc: &Arc<RootDirHandle>,
    supplement_dot_git: bool,
    should_spawn_watcher: bool,
    mut st_out: StatSlicesOutcome,
) -> Option<RootSearchPrep> {
    let mut rel_paths_to_scan = Vec::with_capacity(st_out.selected_fids.len());
    for fid in st_out.selected_fids {
        if let Some(full_rel) = qsc.idx.reconstruct_file_rel(fid)
            && let Some(local_rel) = rel_within_sub(&full_rel, qsc.sub_prefix)
        {
            rel_paths_to_scan.push(local_rel.to_owned());
        }
    }

    let has_wl =
        !qsc.args.globs().is_empty() && qsc.args.globs().num_whitelists() > 0;
    let mut already_queued: HashSet<String> =
        if !st_out.changed_dir_indices.is_empty() || has_wl {
            rel_paths_to_scan.iter().cloned().collect()
        } else {
            HashSet::new()
        };

    let mut new_files_found = 0usize;
    if !st_out.changed_dir_indices.is_empty() {
        if qsc.args.max_depth().is_some() {
            crate::telemetry::record_index_miss(
                crate::telemetry::MISS_MAX_DEPTH,
            );
            spawn_opportunistic_index_refresh(qsc.idx_root);
            return None;
        }
        st_out.changed_dir_indices.sort_unstable();
        st_out.changed_dir_indices.dedup();
        let delta = qsc.resolve_dirty_dirs_delta(
            root_raw,
            &st_out.changed_dir_indices,
            false,
            |local_rel, _| {
                let inserted = already_queued.insert(local_rel.to_owned());
                if inserted {
                    rel_paths_to_scan.push(local_rel.to_owned());
                }
                inserted
            },
        )?;
        new_files_found = delta.delta_files;
    }

    qsc.collect_whitelisted_skipped_files(|sf, _| {
        if already_queued.insert(sf.to_owned()) {
            rel_paths_to_scan.push(sf.to_owned());
        }
    });

    rel_paths_to_scan.retain(|rel| {
        (qsc.args.hidden()
            || !qsc.has_unwhitelisted_hidden(
                qsc.full_rel(rel).as_ref(),
                rel,
                false,
            ))
            && qsc.passes_globs_and_types(rel)
    });

    if should_trigger_async_refresh(
        qsc.idx_root,
        qsc.idx.num_files(),
        st_out.total_muts + new_files_found,
        st_out.changed_dir_indices.len(),
    ) {
        spawn_opportunistic_index_refresh(qsc.idx_root);
    }

    let follow_on = qsc.args.follow();
    let mut display_paths: Vec<(
        PathBuf,
        Option<(Arc<RootDirHandle>, String)>,
    )> = rel_paths_to_scan
        .into_iter()
        .map(|rel| {
            let disp = qsc.display_path(&rel);
            let nf = (!follow_on).then(|| {
                (Arc::clone(root_dir_arc), qsc.full_rel(&rel).into_owned())
            });
            (disp, nf)
        })
        .collect();

    if supplement_dot_git {
        push_dot_git_supplement(
            &mut display_paths,
            qsc.args,
            qsc.idx_root,
            qsc.user_root,
            qsc.has_implicit,
        );
    }
    if should_spawn_watcher
        && (qsc.args.index_mode() == IndexMode::Force
            || !should_skip_auto_scratch(qsc.idx_root))
    {
        watch_daemon::spawn_background_watcher(qsc.idx_root);
    }

    let eligible_files = st_out.pruned_totals.0 + (display_paths.len() as u64);
    Some(RootSearchPrep::Candidates {
        paths: display_paths,
        pruned_searches: st_out.pruned_totals.0,
        pruned_bytes: st_out.pruned_totals.1,
        eligible_files,
    })
}

#[allow(clippy::too_many_arguments)]
fn prepare_indexed_root_search(
    args: &HiArgs,
    mode: SearchMode,
    matcher: &PatternMatcher,
    plan: &grep::regex::TrigramPlan,
    has_narrowing_scope: bool,
    user_root: &Path,
    canon_root: &Path,
    allow_fused_direct: bool,
    cached_idx: &mut Option<(PathBuf, Arc<LoadedIndex>)>,
    cached_plan: &mut Option<CachedRepoState>,
) -> anyhow::Result<Option<RootSearchPrep>> {
    if cached_idx.is_none()
        && let Some(prep) = watch_daemon::try_direct_watcher_eval(
            args,
            mode,
            plan,
            has_narrowing_scope,
            user_root,
            canon_root,
        )
    {
        return Ok(Some(prep));
    }

    ensure_forced_search_index(args, canon_root, cached_idx, cached_plan)?;
    let Some(scoped) =
        resolve_and_gate_root_scope(args, user_root, canon_root, cached_idx)
    else {
        return Ok(None);
    };
    let qsc = scoped.query_scope(args, user_root);
    let allow_all_plan = has_narrowing_scope
        || qsc.sub_prefix.is_some()
        || args.max_depth().is_some()
        || args.max_filesize().is_some();
    if !plan.is_selective() && !allow_all_plan {
        crate::telemetry::record_index_miss(
            crate::telemetry::MISS_UNSELECTIVE_PLAN,
        );
        return Ok(None);
    }

    let num_files = qsc.idx.num_files();
    let num_words = num_files.div_ceil(64);
    let identity_chunks = qsc.idx.hdr.num_chunks == qsc.idx.hdr.num_files
        && (qsc.idx.hdr.flags & HDR_FLAG_IDENTITY_CHUNKS) != 0;

    let Some(plan_state) = CachedRepoState::get_or_verify(
        cached_plan,
        qsc.idx,
        &scoped.idx_root,
        || {
            qsc.idx.eval_plan_file_bits(
                plan,
                num_files,
                num_words,
                identity_chunks,
                allow_all_plan,
            )
        },
    ) else {
        crate::telemetry::record_index_miss(
            crate::telemetry::MISS_UNSELECTIVE_PLAN,
        );
        return Ok(None);
    };
    if plan_state.is_all_plan && !allow_all_plan {
        crate::telemetry::record_index_miss(
            crate::telemetry::MISS_UNSELECTIVE_PLAN,
        );
        return Ok(None);
    }
    let root_raw = plan_state.root_dir.raw();
    let root_dir_arc = Arc::clone(&plan_state.root_dir);
    let known_ig_rels = &plan_state.known_ig_rels;

    let (watcher_prep, should_spawn_watcher, watcher_clean) =
        try_watcher_search_plan(
            &qsc,
            mode,
            has_narrowing_scope,
            scoped.supplement_dot_git,
            &root_dir_arc,
            &plan_state.base_candidate_bits,
        )?;
    if let Some(prep) = watcher_prep {
        return Ok(Some(prep));
    }

    let skip_hidden_dirs = !args.hidden()
        && (args.globs().is_empty() || args.globs().num_whitelists() == 0);
    if !qsc.verify_ancestors_and_symlinks(known_ig_rels, skip_hidden_dirs) {
        return Ok(None);
    }

    let Some(sc) = build_scoped_search_slices(
        &qsc,
        mode,
        has_narrowing_scope,
        identity_chunks,
        skip_hidden_dirs,
        &plan_state.base_candidate_bits,
    ) else {
        return Ok(None);
    };
    if plan_state.is_all_plan
        && sc.candidate_count > (num_files / 4).clamp(512, 4_096)
    {
        crate::telemetry::record_index_miss(
            crate::telemetry::MISS_UNSELECTIVE_PLAN,
        );
        return Ok(None);
    }

    match try_fused_dirfd_fastpath(
        &qsc,
        mode,
        matcher,
        root_raw,
        has_narrowing_scope,
        allow_fused_direct,
        scoped.supplement_dot_git,
        should_spawn_watcher,
        watcher_clean,
        &sc,
    )? {
        FusedAttempt::Done(matched) => {
            return Ok(Some(RootSearchPrep::FusedDone(matched)));
        }
        FusedAttempt::BailToWalk => return Ok(None),
        FusedAttempt::ContinueToStat => {}
    }

    let Some(st_out) = stat_candidate_slices(
        &qsc,
        root_raw,
        known_ig_rels,
        watcher_clean,
        &sc,
    ) else {
        return Ok(None);
    };
    Ok(finalize_root_candidates(
        &qsc,
        root_raw,
        &root_dir_arc,
        scoped.supplement_dot_git,
        should_spawn_watcher,
        st_out,
    ))
}

#[cfg(test)]
mod tests {
    #[test]
    fn nibrle_posting_codec() {
        use super::zidx_codec::{
            PostingStreamEncoder, decode_nibrle_core, decode_nibrle_to_bits,
            decode_posting_nibrle_checked, mark_chunk_span_bits,
            pack_chunk_span,
        };

        let mut expected_cids: Vec<u32> = vec![0, 63, 64, 65, 67, 75, 92];
        expected_cids.extend(190..=520);
        expected_cids.extend([999, 2047]);
        let mut enc = PostingStreamEncoder::new();
        let mut bytes = Vec::new();
        for &cid in &expected_cids {
            enc.push(cid, &mut bytes);
        }
        enc.finish(&mut bytes);

        let total_chunks = 2048usize;
        let mut sparse = Vec::new();
        assert!(decode_posting_nibrle_checked(
            &bytes,
            &mut sparse,
            expected_cids.len(),
            total_chunks
        ));
        assert_eq!(sparse, expected_cids);

        let mut bits = vec![0u64; total_chunks.div_ceil(64)];
        let mut bits_all = bits.clone();
        assert!(decode_nibrle_to_bits(
            &bytes,
            expected_cids.len(),
            total_chunks,
            &mut bits
        ));
        let decoded_from_bits: Vec<u32> = (0..total_chunks as u32)
            .filter(|&c| (bits[(c as usize) >> 6] & (1u64 << (c & 63))) != 0)
            .collect();
        assert_eq!(decoded_from_bits, expected_cids);

        let mut empty_bits = vec![0u64; 2];
        assert!(decode_nibrle_to_bits(&[], 0, 128, &mut empty_bits));
        assert!(!decode_nibrle_to_bits(&[], 1, 128, &mut empty_bits));
        for bad in [&[5u8, 0x05][..], &[0u8, 0x00, 0x7f][..]] {
            assert!(
                !decode_posting_nibrle_checked(bad, &mut sparse, 8, 128)
                    && sparse.is_empty()
            );
            assert!(
                !decode_nibrle_to_bits(bad, 3, 128, &mut bits)
                    && bits.iter().all(|&w| w == 0)
            );
        }
        assert!(!decode_nibrle_to_bits(
            &bytes,
            expected_cids.len() - 1,
            total_chunks,
            &mut bits
        ));

        // A delta of `15 + (hi << 3)` with `hi = 1 << 29` must not wrap around to 15.
        let wrapping = [0u8, 0xF8, 0x80, 0x80, 0x80, 0x80, 0x02];
        assert!(!decode_posting_nibrle_checked(
            &wrapping,
            &mut sparse,
            2,
            128
        ));
        assert!(!decode_nibrle_to_bits(&wrapping, 2, 128, &mut bits));

        // Arbitrary bytes never panic, and both decoders agree on what they mean.
        let mut state = 0x9e37_79b9_7f4a_7c15u64;
        let mut valid = 0usize;
        for round in 0..50_000usize {
            let raw: Vec<u8> = (0..1 + round % 12)
                .map(|_| {
                    state ^= state << 13;
                    state ^= state >> 7;
                    state ^= state << 17;
                    (state >> 24) as u8 & [0xFF, 0x7F, 0x1F][round % 3]
                })
                .collect();
            let ids = decode_nibrle_core(&raw, total_chunks, |_, _| true);
            let df = ids.unwrap_or(total_chunks);
            assert_eq!(
                decode_posting_nibrle_checked(
                    &raw,
                    &mut sparse,
                    df,
                    total_chunks
                ),
                ids.is_some()
            );
            assert_eq!(
                decode_nibrle_to_bits(&raw, df, total_chunks, &mut bits_all),
                ids.is_some()
            );
            if ids.is_some() {
                valid += 1;
                assert_eq!(sparse.len(), df);
                assert!(sparse.is_sorted_by(|a, b| a < b));
                assert!(sparse.iter().all(|&c| {
                    (bits_all[c as usize >> 6] >> (c & 63)) & 1 == 1
                }));
                assert!(!decode_posting_nibrle_checked(
                    &raw,
                    &mut sparse,
                    df - 1,
                    total_chunks
                ));
            }
            bits_all.fill(0);
        }
        assert!(valid > 1_000, "weak draws: {valid} valid");

        let mut fbits = vec![0u64; 2];
        assert!(mark_chunk_span_bits(
            pack_chunk_span(50, 32),
            128,
            &mut fbits
        ));
        assert_eq!(
            (0..128usize)
                .filter(|&f| (fbits[f >> 6] & (1u64 << (f & 63))) != 0)
                .collect::<Vec<_>>(),
            (50..82).collect::<Vec<_>>()
        );
    }

    #[cfg(unix)]
    #[test]
    fn parent_dir_fd_known_len_rx_stat_and_home_dot_guards() {
        use grep::{
            regex::RegexMatcher,
            searcher::{Searcher, sinks::UTF8},
        };
        use std::{
            io::Read,
            os::{fd::AsRawFd, unix::fs::PermissionsExt},
        };

        let base = crate::proc_shared::safe_scratch_parent()
            .join(format!("zrg_core_fs_test_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let (sub_a, sub_b, locked) =
            (base.join("alpha"), base.join("beta"), base.join("locked"));
        for d in [&sub_a, &sub_b, &locked] {
            std::fs::create_dir_all(d).unwrap();
        }
        let (file_a1, file_a2, file_b1) = (
            sub_a.join("one.txt"),
            sub_a.join("two.txt"),
            sub_b.join("three.txt"),
        );
        std::fs::write(&file_a1, b"alpha-1").unwrap();
        std::fs::write(&file_a2, b"alpha-22").unwrap();
        std::fs::write(&file_b1, b"beta-333").unwrap();

        let mut cache = super::ParentDirFd::default();
        for (path, expected) in [
            (&file_a1, &b"alpha-1"[..]),
            (&file_a2, &b"alpha-22"[..]),
            (&file_b1, &b"beta-333"[..]),
        ] {
            let st = cache.fstatat(path).unwrap();
            assert_eq!(st.st_size as usize, expected.len());
            let mut f = cache.open_child(path).unwrap();
            let mut buf = Vec::new();
            f.read_to_end(&mut buf).unwrap();
            assert_eq!(buf, expected);
        }
        assert!(
            cache
                .open_child(std::path::Path::new("bare_name_without_slash"))
                .is_none()
        );

        let matcher = RegexMatcher::new("needle").unwrap();
        let mut searcher = Searcher::new();
        let empty_p = base.join("empty.txt");
        std::fs::write(&empty_p, b"").unwrap();
        let empty_f = std::fs::File::open(&empty_p).unwrap();
        let mut hits = 0usize;
        searcher
            .search_file_with_path_and_len(
                &matcher,
                &empty_p,
                &empty_f,
                Some(0),
                UTF8(|_, _| {
                    hits += 1;
                    Ok(true)
                }),
            )
            .unwrap();
        assert_eq!(hits, 0);

        let data_p = base.join("data.txt");
        std::fs::write(&data_p, b"alpha\nneedle_one\nneedle_two\n").unwrap();
        let data_f = std::fs::File::open(&data_p).unwrap();
        let exact_len = data_f.metadata().unwrap().len();
        for hint in [Some(exact_len), Some(4), Some(exact_len + 500)] {
            let mut count = 0usize;
            searcher
                .search_file_with_path_and_len(
                    &matcher,
                    &data_p,
                    &data_f,
                    hint,
                    UTF8(|_, _| {
                        count += 1;
                        Ok(true)
                    }),
                )
                .unwrap();
            assert_eq!(count, 2, "failed for hint={hint:?}");
        }

        let root_f = std::fs::File::open(&base).unwrap();
        let mut st =
            super::fstatat_dir(root_f.as_raw_fd(), c"locked".as_ptr(), false)
                .unwrap();
        assert!(super::dir_stat_is_rx(
            root_f.as_raw_fd(),
            c"locked".as_ptr(),
            &st
        ));
        std::fs::set_permissions(
            &locked,
            std::fs::Permissions::from_mode(0o000),
        )
        .unwrap();
        let euid = unsafe { libc::geteuid() };
        if euid != 0 {
            st.st_uid = euid.wrapping_add(1);
            st.st_mode = libc::S_IFDIR | 0o700;
            assert!(!super::dir_stat_is_rx(
                root_f.as_raw_fd(),
                c"locked".as_ptr(),
                &st
            ));
        }
        std::fs::set_permissions(
            &locked,
            std::fs::Permissions::from_mode(0o700),
        )
        .unwrap();

        let home = base.join("home_user");
        let (dot_local, dot_git_repo, normal_proj) = (
            home.join(".local/share/pip"),
            home.join(".dotfiles"),
            home.join("Projects/plain_dir"),
        );
        for d in [&dot_local, &dot_git_repo.join(".git"), &normal_proj] {
            std::fs::create_dir_all(d).unwrap();
        }
        std::fs::write(
            dot_git_repo.join(".git/HEAD"),
            b"ref: refs/heads/main\n",
        )
        .unwrap();
        assert!(super::is_non_git_home_dot_tree_with_home(&dot_local, &home));
        assert!(!super::is_non_git_home_dot_tree_with_home(
            &dot_git_repo,
            &home
        ));
        assert!(!super::is_non_git_home_dot_tree_with_home(
            &normal_proj,
            &home
        ));
        assert_eq!(
            super::min_healthy_rebuild_cooldown_secs(
                &normal_proj,
                2_000,
                1 << 20
            ),
            0
        );
        assert_eq!(
            super::min_healthy_rebuild_cooldown_secs(
                &normal_proj,
                25_000,
                12 << 20
            ),
            15
        );
        assert_eq!(
            super::min_healthy_rebuild_cooldown_secs(
                &normal_proj,
                3_400_000,
                1500 << 20
            ),
            7_200
        );
        assert_eq!(
            super::min_healthy_rebuild_cooldown_secs(
                &dot_git_repo,
                3_400_000,
                1500 << 20
            ),
            3_600
        );
        let scratch_standalone = base.join("scratch_standalone");
        std::fs::create_dir_all(scratch_standalone.join(".git")).unwrap();
        std::fs::write(
            scratch_standalone.join(".git/HEAD"),
            b"ref: refs/heads/main\n",
        )
        .unwrap();
        assert!(super::is_ephemeral_or_daemon_target(&scratch_standalone));

        let repo_target_base =
            std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("target")
                .join(format!("zrg_wt_main_test_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&repo_target_base);
        let main_wt_dir = repo_target_base.join(".git/worktrees/scratch_wt");
        let scratch_wt = base.join("scratch_wt");
        std::fs::create_dir_all(&scratch_wt).unwrap();
        std::fs::create_dir_all(&main_wt_dir).unwrap();
        std::fs::create_dir_all(repo_target_base.join(".git/objects"))
            .unwrap();
        std::fs::create_dir_all(repo_target_base.join(".git/refs")).unwrap();
        std::fs::write(
            repo_target_base.join(".git/HEAD"),
            b"ref: refs/heads/main\n",
        )
        .unwrap();
        std::fs::write(main_wt_dir.join("commondir"), b"../..\n").unwrap();
        std::fs::write(main_wt_dir.join("HEAD"), b"ref: refs/heads/wt\n")
            .unwrap();
        std::fs::write(
            main_wt_dir.join("gitdir"),
            format!("{}\n", scratch_wt.join(".git").display()),
        )
        .unwrap();
        std::fs::write(
            scratch_wt.join(".git"),
            format!("gitdir: {}\n", main_wt_dir.display()),
        )
        .unwrap();
        assert!(ignore::resolve_verified_git_dirs(&scratch_wt).is_some());
        if !super::is_hard_daemon_or_tmp_path(&scratch_wt)
            && !super::is_raw_ephemeral_target(&repo_target_base)
        {
            assert!(!super::is_ephemeral_or_daemon_target(&scratch_wt));
        }
        let _ = std::fs::remove_dir_all(&repo_target_base);
        let _ = std::fs::remove_dir_all(&base);
    }
}
