/*!
Automatic, never-stale 64 KiB superchunked trigram catalog (`ZRGIDX09`) for `ZenGrep` (`zrg`).

Architecture:
- **Zero repo pollution & zero `/tmp` usage:** Catalogs live under `$XDG_CACHE_HOME/zrg/v2/<hash>.zidx`,
  published atomically via `.tmp.<pid>` + `sync_data` + `rename` under `flock`.
- **Zero-parse `O(1)` 8-byte-aligned tables:** `core_pool` packs `root`, `dirs`, `ignore_files`,
  `skipped_dirs`, and `skipped_files` ahead of file basenames so warm queries fault only ~8 KiB
  while verifying 64 KiB metadata blocks and per-posting checksums on demand.
- **Single-hop `openat(O_DIRECTORY)` + NUL-terminated basename `fstatat`:** Files are grouped
  contiguously by parent directory for single-descriptor freshness checks and fused searches.
*/

use std::{
    collections::{HashMap, HashSet},
    fs::{self, File},
    os::{
        fd::AsRawFd,
        unix::fs::{FileExt, MetadataExt},
    },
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

const MAGIC: &[u8; 8] = b"ZRGIDX09";
const POST_FLAG_BITMAP: u32 = 1 << 31;
const META_CSUM_BLOCK_BYTES: usize = 65_536;
const EAGER_META_VERIFY_MAX_BYTES: usize = 128 * 1024;
const DIR_LEN_FLAG_HIDDEN_DEFAULT: u32 = 1 << 31;
const DIR_LEN_FLAG_FOLLOW_ONLY: u32 = 1 << 30;
const DIR_LEN_FLAG_FOLLOW_UNSAFE: u32 = 1 << 29;
const DIR_LEN_MASK: u32 =
    !(DIR_LEN_FLAG_HIDDEN_DEFAULT | DIR_LEN_FLAG_FOLLOW_ONLY | DIR_LEN_FLAG_FOLLOW_UNSAFE);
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
const REQUIRED_V8_FLAGS: u32 = HDR_FLAG_INCLUDES_BINARY_FILES
    | HDR_FLAG_INCLUDES_HIDDEN_FILES
    | HDR_FLAG_FOLLOW_CHECKED
    | HDR_FLAG_PER_DIR_FOLLOW;
const BUILD_BATCH_FILES: usize = 1_024;
const CHUNK_WINDOW: usize = 32 * 1024;
const CHUNK_OVERLAP: usize = 64;
const MAX_INDEXED_FILE_SIZE: u64 = 16 * 1024 * 1024;
const FILE_FLAG_ALWAYS_SCAN: u32 = 1 << 0;
const FILE_FLAG_BINARY_NUL: u32 = 1 << 1;
const FILE_FLAG_HIDDEN_DEFAULT: u32 = 1 << 2;
const FILE_FLAG_IN_HIDDEN_DIR: u32 = 1 << 3;
const FILE_FLAG_SYMLINK: u32 = 1 << 4;
const DIR_SLICE_MAX_FILES: u32 = 512;

#[derive(Default, Clone, Copy)]
struct FxHasher(u64);

impl std::hash::Hasher for FxHasher {
    #[inline]
    fn finish(&self) -> u64 { self.0 }

    #[inline]
    fn write(&mut self, bytes: &[u8]) {
        for &b in bytes {
            self.0 = (self.0.rotate_left(5) ^ (b as u64)).wrapping_mul(0x517cc1b727220a95);
        }
    }

    #[inline]
    fn write_u32(&mut self, i: u32) {
        self.0 = (self.0 ^ (i as u64)).wrapping_mul(0x517cc1b727220a95);
    }
}

type FxBuildHasher = std::hash::BuildHasherDefault<FxHasher>;
type FxHashMap<K, V> = HashMap<K, V, FxBuildHasher>;

pub(crate) const AUTO_INDEX_MIN_FILES: usize = 1_200;
pub(crate) const AUTO_INDEX_MIN_BYTES: u64 = 16 * 1024 * 1024;
pub(crate) const AUTO_INDEX_MIN_MILLIS: u128 = 30;
const REFRESH_DIRTY_THRESHOLD: usize = 64;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct StatStamp {
    mtime_sec: i64,
    mtime_nsec: i64,
    ctime_sec: i64,
    ctime_nsec: i64,
    size: u64,
    ino: u64,
}

impl StatStamp {
    const ZERO: Self = Self { mtime_sec: 0, mtime_nsec: 0, ctime_sec: 0, ctime_nsec: 0, size: 0, ino: 0 };
    const STALE: Self = Self { size: u64::MAX, ino: u64::MAX, ..Self::ZERO };

    #[inline]
    fn from_meta(m: &fs::Metadata) -> Self {
        Self {
            mtime_sec: m.mtime(),
            mtime_nsec: m.mtime_nsec(),
            ctime_sec: m.ctime(),
            ctime_nsec: m.ctime_nsec(),
            size: m.len(),
            ino: m.ino(),
        }
    }
}

#[inline]
fn libc_times_ino_match(
    st: &libc::stat,
    mtime_sec: i64,
    mtime_nsec: i64,
    ctime_sec: i64,
    ctime_nsec: i64,
    ino: u64,
) -> bool {
    mtime_sec == i64::from(st.st_mtime)
        && mtime_nsec == i64::from(st.st_mtime_nsec)
        && ctime_sec == i64::from(st.st_ctime)
        && ctime_nsec == i64::from(st.st_ctime_nsec)
        && ino == u64::from(st.st_ino)
}

/// 136-byte fixed header at byte offset 0 of `.zidx` (`ZRGIDX09`).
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

const HEADER_HASHED_PREFIX_BYTES: usize = 128;
const _: () = assert!(std::mem::size_of::<DiskHeader>() == 136);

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
    fn rel_len(&self) -> u32 { self.rel_len_and_flags & DIR_LEN_MASK }
    #[inline]
    fn is_hidden_default(&self) -> bool { (self.rel_len_and_flags & DIR_LEN_FLAG_HIDDEN_DEFAULT) != 0 }
    #[inline]
    fn is_follow_only(&self) -> bool { (self.rel_len_and_flags & DIR_LEN_FLAG_FOLLOW_ONLY) != 0 }
    #[inline]
    fn is_follow_unsafe(&self) -> bool { (self.rel_len_and_flags & DIR_LEN_FLAG_FOLLOW_UNSAFE) != 0 }

    #[inline]
    fn matches_libc_dir(&self, st: &libc::stat) -> bool {
        libc_times_ino_match(st, self.mtime_sec, i64::from(self.mtime_nsec), self.ctime_sec, i64::from(self.ctime_nsec), self.ino)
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
    const ZERO: Self = Self {
        mtime_sec: 0,
        ctime_sec: 0,
        size: 0,
        ino: 0,
        name_off: 0,
        name_len: 0,
        dir_idx: 0,
        flags: 0,
        mtime_nsec: 0,
        ctime_nsec: 0,
    };

    #[inline]
    fn matches_libc_file(&self, st: &libc::stat) -> bool {
        self.size == (st.st_size.max(0) as u64)
            && libc_times_ino_match(st, self.mtime_sec, i64::from(self.mtime_nsec), self.ctime_sec, i64::from(self.ctime_nsec), self.ino)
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
    fn matches_libc_file(&self, st: &libc::stat) -> bool {
        self.size == (st.st_size.max(0) as u64)
            && libc_times_ino_match(st, self.mtime_sec, self.mtime_nsec, self.ctime_sec, self.ctime_nsec, self.ino)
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

struct LoadedIndex {
    hdr: DiskHeader,
    idx_file: File,
    postings_base: u64,
    file_len: u64,
    block_csums: Box<[u32]>,
    verified_blocks: Box<[AtomicU64]>,
    dirs_buf: Box<[DiskDirRec]>,
    ig_buf: Box<[DiskIgnoreRec]>,
    sd_buf: Box<[DiskStrSpan]>,
    sf_buf: Box<[DiskStrSpan]>,
    fbi: Box<[u32; 257]>,
    core_pool: Box<[u8]>,
    pool_buf: OnceLock<Option<Box<[u8]>>>,
    files_buf: OnceLock<Option<Box<[DiskFileRec]>>>,
    chunks_buf: OnceLock<Option<Box<[u32]>>>,
    tris_buf: OnceLock<Option<Box<[DiskTriEntry]>>>,
    tri_csums_buf: OnceLock<Option<Box<[u32]>>>,
}

#[inline]
fn pack_tri(t: [u8; 3]) -> u32 { (t[0] as u32) << 16 | (t[1] as u32) << 8 | (t[2] as u32) }

#[inline]
fn ascii_lowercase_in_place(buf: &mut [u8]) {
    #[cfg(target_arch = "x86_64")]
    {
        let tier = grep::regex::active_simd_tier_label().as_bytes();
        if tier.starts_with(b"AVX-512") {
            unsafe { ascii_lower_avx512(buf) };
            return;
        }
        if tier.starts_with(b"AVX2") {
            unsafe { ascii_lower_avx2(buf) };
            return;
        }
    }
    buf.make_ascii_lowercase();
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx512f", enable = "avx512bw")]
#[allow(unsafe_op_in_unsafe_fn)]
unsafe fn ascii_lower_avx512(buf: &mut [u8]) {
    use core::arch::x86_64::{
        _mm512_add_epi8, _mm512_cmplt_epu8_mask, _mm512_loadu_si512, _mm512_mask_add_epi8,
        _mm512_set1_epi8, _mm512_storeu_si512,
    };
    let sub_a = _mm512_set1_epi8((0u8.wrapping_sub(b'A')) as i8);
    let span_26 = _mm512_set1_epi8(26);
    let bit_20 = _mm512_set1_epi8(0x20);
    let (ptr, len, mut off) = (buf.as_mut_ptr(), buf.len(), 0usize);
    while off + 64 <= len {
        let v = _mm512_loadu_si512(ptr.add(off).cast());
        let is_upper = _mm512_cmplt_epu8_mask(_mm512_add_epi8(v, sub_a), span_26);
        _mm512_storeu_si512(ptr.add(off).cast(), _mm512_mask_add_epi8(v, is_upper, v, bit_20));
        off += 64;
    }
    buf[off..].make_ascii_lowercase();
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2")]
#[allow(unsafe_op_in_unsafe_fn)]
unsafe fn ascii_lower_avx2(buf: &mut [u8]) {
    use core::arch::x86_64::{
        _mm256_add_epi8, _mm256_and_si256, _mm256_cmpgt_epi8, _mm256_loadu_si256, _mm256_or_si256,
        _mm256_set1_epi8, _mm256_storeu_si256,
    };
    // Shift `'A'..='Z'` (`65..=90`) into `-128..=-103` so signed `< -102` selects uppercase ASCII.
    let shift_a = _mm256_set1_epi8((128u8.wrapping_sub(b'A')) as i8);
    let upper_lim = _mm256_set1_epi8(-128i8 + 26);
    let bit_20 = _mm256_set1_epi8(0x20);
    let (ptr, len, mut off) = (buf.as_mut_ptr(), buf.len(), 0usize);
    while off + 32 <= len {
        let v = _mm256_loadu_si256(ptr.add(off).cast());
        let is_upper = _mm256_cmpgt_epi8(upper_lim, _mm256_add_epi8(v, shift_a));
        _mm256_storeu_si256(ptr.add(off).cast(), _mm256_or_si256(v, _mm256_and_si256(is_upper, bit_20)));
        off += 32;
    }
    buf[off..].make_ascii_lowercase();
}

#[inline]
const fn align8_len(n: usize) -> usize { (n + 7) & !7 }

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

#[path = "zidx_vfs.rs"]
mod zidx_vfs;
pub(crate) use self::zidx_vfs::{ParentDirFd, cache_dir, read_at_full};
use self::zidx_vfs::{
    CachedIndexedDirFd, OwnedDirFd, dir_rel_cptr, dir_stat_is_rx, ensure_private_cache_dir,
    fstatat_dir, hash_root, index_file_path, is_valid_basename, lock_file_path,
    open_verified_zidx_file, openat_indexed_dir, pread_pod_vec,
    run_scoped_workers, should_retry_walk_error_index,
};

#[path = "zidx_codec.rs"]
mod zidx_codec;
#[cfg(target_os = "linux")]
use self::zidx_codec::EvalSet;

#[path = "zidx_scope.rs"]
mod zidx_scope;
use self::zidx_scope::{
    CachedRepoState, QueryScope, dir_has_untracked_ignore_or_nested_git,
    for_each_dot_git_supplement, format_display_path, indexed_dir_in_scope,
    is_ignore_name, push_dot_git_supplement, rel_has_dot_component,
    rel_within_sub, resolve_and_gate_root_scope, resolve_index_for_target_cached,
};
#[cfg(target_os = "linux")]
use self::zidx_scope::{
    ancestor_scope_has_stale_ignore_or_nested_git, ignore_stamps_match, passes_globs_and_types,
};

#[path = "index_build.rs"]
mod index_build;
pub(crate) use self::index_build::{build_index_for_root, build_index_for_root_opts};

#[inline]
fn compute_posting_csum32(tri: u32, payload: &[u8]) -> u32 {
    let h = zidx_codec::compute_bytes_checksum(
        (tri as u64).wrapping_mul(0x9e37_79b9_7f4a_7c15) ^ 0x517c_c1b7_2722_0a95,
        payload,
    );
    (h as u32) ^ ((h >> 32) as u32)
}

#[inline]
fn compute_meta_block_csum32(block_idx: usize, block_bytes: &[u8]) -> u32 {
    let h = zidx_codec::compute_bytes_checksum((block_idx as u64).wrapping_mul(0xff51_afd7_ed55_8ccd) ^ 0xc4ce_b9fe_1a85_ec53, block_bytes);
    (h as u32) ^ ((h >> 32) as u32)
}

fn compute_header_and_core_checksum(hdr_prefix: &[u8], meta_block_csums_bytes: &[u8]) -> u64 {
    let h = zidx_codec::compute_bytes_checksum(0x9e37_79b9_7f4a_7c15, hdr_prefix);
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
    const HDR_SIZE: usize = std::mem::size_of::<DiskHeader>();
    let (f, file_len) = open_verified_zidx_file(idx_path)?;
    if file_len < HDR_SIZE as u64 {
        return None;
    }
    let mut hdr_aligned = [0u64; HDR_SIZE / 8];
    let hdr_bytes =
        unsafe { std::slice::from_raw_parts_mut(hdr_aligned.as_mut_ptr().cast::<u8>(), HDR_SIZE) };
    f.read_exact_at(hdr_bytes, 0).ok()?;
    let hdr: DiskHeader = unsafe { *(hdr_aligned.as_ptr().cast::<DiskHeader>()) };
    if &hdr.magic != MAGIC
        || (require_v8_flags && (hdr.flags & REQUIRED_V8_FLAGS) != REQUIRED_V8_FLAGS)
        || hdr.meta_len > 256 * 1024 * 1024
        || file_len != (HDR_SIZE as u64).checked_add(hdr.meta_len)?.checked_add(hdr.postings_len)?
    {
        return None;
    }
    check_table_bounds::<u32>(hdr.meta_block_csums_off, hdr.num_meta_blocks, hdr.meta_len as usize)?;
    let block_csums = pread_pod_vec::<u32>(
        &f,
        (HDR_SIZE as u64) + (hdr.meta_block_csums_off as u64),
        hdr.num_meta_blocks as usize,
    )?
    .into_boxed_slice();
    let csums_bytes = unsafe {
        std::slice::from_raw_parts(block_csums.as_ptr().cast::<u8>(), std::mem::size_of_val(&*block_csums))
    };
    (hdr.header_checksum
        == compute_header_and_core_checksum(&hdr_bytes[..HEADER_HASHED_PREFIX_BYTES], csums_bytes))
    .then_some((f, file_len, hdr, block_csums))
}

/// Single-open header + stored-root inspector shared by cache pruning and `--zrg-status`.
fn inspect_zidx_header(idx_path: &Path, require_v8_flags: bool) -> Option<ZidxHeaderSummary> {
    const HDR_SIZE: usize = std::mem::size_of::<DiskHeader>();
    let (f, file_len, hdr, _) = open_verified_zidx_header(idx_path, require_v8_flags)?;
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
    f.read_exact_at(&mut root_buf, (HDR_SIZE as u64) + (hdr.str_pool_off as u64) + (hdr.root_off as u64))
        .ok()?;
    Some(ZidxHeaderSummary { root: String::from_utf8(root_buf).ok()?, hdr, file_len, modified })
}

fn load_index(canon_root: &Path) -> Option<LoadedIndex> {
    const HDR_SIZE: usize = std::mem::size_of::<DiskHeader>();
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

    let num_bwords = expected_blocks.div_ceil(64);
    let (eager_body, verified_blocks): (Option<Vec<u8>>, Box<[AtomicU64]>) =
        if body_len <= EAGER_META_VERIFY_MAX_BYTES {
            let raw_body = pread_pod_vec::<u8>(&idx_file, HDR_SIZE as u64, body_len)?;
            for (bi, &want) in block_csums.iter().enumerate() {
                let bs = bi * META_CSUM_BLOCK_BYTES;
                let be = (bs + META_CSUM_BLOCK_BYTES).min(body_len);
                if compute_meta_block_csum32(bi, &raw_body[bs..be]) != want {
                    return None;
                }
            }
            (Some(raw_body), (0..num_bwords).map(|_| AtomicU64::new(!0u64)).collect())
        } else {
            (None, (0..num_bwords).map(|_| AtomicU64::new(0)).collect())
        };

    fn copy_pod_boxed<T: Copy>(raw: &[u8], rel_off: u32, count: usize) -> Option<Box<[T]>> {
        if count == 0 {
            return Some(Box::new([]));
        }
        if !(rel_off as usize).is_multiple_of(std::mem::align_of::<T>()) {
            return None;
        }
        let byte_len = count.checked_mul(std::mem::size_of::<T>())?;
        let src = raw.get(rel_off as usize..(rel_off as usize).checked_add(byte_len)?)?;
        let mut out: Vec<T> = Vec::with_capacity(count);
        unsafe {
            std::ptr::copy_nonoverlapping(src.as_ptr(), out.as_mut_ptr().cast::<u8>(), byte_len);
            out.set_len(count);
        }
        Some(out.into_boxed_slice())
    }

    let mut idx = LoadedIndex {
        hdr,
        idx_file,
        postings_base: (HDR_SIZE as u64) + hdr.meta_len,
        file_len,
        block_csums,
        verified_blocks,
        dirs_buf: Box::new([]),
        ig_buf: Box::new([]),
        sd_buf: Box::new([]),
        sf_buf: Box::new([]),
        fbi: Box::new([0u32; 257]),
        core_pool: Box::new([]),
        pool_buf: OnceLock::new(),
        files_buf: OnceLock::new(),
        chunks_buf: OnceLock::new(),
        tris_buf: OnceLock::new(),
        tri_csums_buf: OnceLock::new(),
    };

    if let Some(raw_body) = eager_body.as_deref() {
        idx.dirs_buf = copy_pod_boxed(raw_body, hdr.dirs_off, hdr.num_dirs as usize)?;
        idx.ig_buf = copy_pod_boxed(raw_body, hdr.ig_off, hdr.num_ig as usize)?;
        idx.sd_buf = copy_pod_boxed(raw_body, hdr.sd_off, hdr.num_sd as usize)?;
        idx.sf_buf = copy_pod_boxed(raw_body, hdr.sf_off, hdr.num_sf as usize)?;
        let fbi_box = copy_pod_boxed::<u32>(raw_body, hdr.fbi_off, 257)?;
        idx.fbi.copy_from_slice(&fbi_box);
        let pool_box = copy_pod_boxed::<u8>(raw_body, hdr.str_pool_off, hdr.str_pool_len as usize)?;
        if pool_box.last() != Some(&0) {
            return None;
        }
        let _ = idx.pool_buf.set(Some(pool_box));
        let _ = idx.files_buf.set(Some(copy_pod_boxed(raw_body, hdr.files_off, hdr.num_files as usize)?));
        let _ = idx.chunks_buf.set(Some(copy_pod_boxed(raw_body, hdr.chunks_off, hdr.num_chunks as usize)?));
        let _ = idx.tris_buf.set(Some(copy_pod_boxed(raw_body, hdr.tris_off, hdr.num_tris as usize)?));
        let _ = idx.tri_csums_buf.set(Some(copy_pod_boxed(raw_body, hdr.tri_csums_off, hdr.num_tris as usize)?));
    } else {
        idx.dirs_buf = idx.pread_meta_boxed(hdr.dirs_off, hdr.num_dirs as usize)?;
        idx.ig_buf = idx.pread_meta_boxed(hdr.ig_off, hdr.num_ig as usize)?;
        idx.sd_buf = idx.pread_meta_boxed(hdr.sd_off, hdr.num_sd as usize)?;
        idx.sf_buf = idx.pread_meta_boxed(hdr.sf_off, hdr.num_sf as usize)?;
        let mut fbi = Box::new([0u32; 257]);
        if !idx.pread_meta_slice(hdr.fbi_off, &mut fbi[..]) {
            return None;
        }
        idx.fbi = fbi;

        let mut last_pool_byte = [1u8; 1];
        if !idx.pread_meta_slice(hdr.str_pool_off + (hdr.str_pool_len - 1), &mut last_pool_byte)
            || last_pool_byte[0] != 0
        {
            return None;
        }
    }

    // WHY: Compute `core_end` over front-packed `root`, `dirs`, `ig`, `sd`, `sf` so warm loads
    // read ~8 KiB into `core_pool` without touching 50k–100k file basenames in `pool_buf`.
    let pool_total = hdr.str_pool_len as usize;
    let span_end = |off: u32, len: u32| -> Option<usize> {
        let e = (off as usize).checked_add(len as usize)?.checked_add(1)?;
        (e <= pool_total).then_some(e)
    };
    let mut core_end = span_end(hdr.root_off, hdr.root_len)?;
    for drec in idx.dirs_buf.iter() {
        core_end = core_end.max(span_end(drec.rel_off, drec.rel_len())?);
    }
    for ig in idx.ig_buf.iter() {
        core_end = core_end.max(span_end(ig.rel_off, ig.rel_len)?);
    }
    for sp in idx.sd_buf.iter().chain(idx.sf_buf.iter()) {
        core_end = core_end.max(span_end(sp.off, sp.len)?);
    }
    if eager_body.is_none() {
        if core_end <= 256 * 1024 {
            let cp = idx.pread_meta_boxed::<u8>(hdr.str_pool_off, core_end)?;
            if cp.last() != Some(&0) {
                return None;
            }
            idx.core_pool = cp;
        } else {
            idx.try_pool()?;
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
        if !zidx_codec::is_clean_zidx_rel(idx.str_at(ig.rel_off, ig.rel_len)?) {
            return None;
        }
    }
    if Path::new(idx.str_at(hdr.root_off, hdr.root_len)?) != canon_root {
        return None;
    }

    let fbi = idx.first_byte_index();
    if fbi[0] != 0 || fbi[256] != hdr.num_tris || fbi.windows(2).any(|w| w[0] > w[1]) {
        return None;
    }

    if body_len <= EAGER_META_VERIFY_MAX_BYTES {
        for frec in idx.try_files()? {
            idx.safe_basename_cstr(frec.name_off, frec.name_len)?;
        }
        for &packed in idx.try_chunk_to_file()? {
            let (fid, cnt) = zidx_codec::unpack_chunk_span(packed);
            if fid.checked_add(cnt).is_none_or(|end| end > hdr.num_files as usize) {
                return None;
            }
        }
        let tris = idx.try_tri_entries()?;
        if tris.len() != hdr.num_tris as usize {
            return None;
        }
        let valid_tri = |t: u32| -> bool {
            (t >> 24) == 0
                && ![((t >> 16) & 0xff) as u8, ((t >> 8) & 0xff) as u8, (t & 0xff) as u8]
                    .iter()
                    .any(|&c| matches!(c, 0 | b'\n' | b'\r') || c.is_ascii_uppercase())
        };
        let mut prev_t: Option<u32> = None;
        for te in tris {
            if !valid_tri(te.tri)
                || te.doc_freq == 0
                || te.doc_freq > hdr.num_chunks
                || (te.post_len == 0 && te.doc_freq != hdr.num_chunks)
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

#[derive(Default)]
struct TriBucketCache {
    arena: Vec<DiskTriEntry>,
    /// `(b0, lo_in_index, arena_start, arena_len)` for already-verified first-byte buckets.
    buckets: Vec<(u8, usize, usize, usize)>,
}

impl LoadedIndex {
    fn pread_meta_slice<T: Copy>(&self, rel_off: u32, dst: &mut [T]) -> bool {
        if dst.is_empty() {
            return true;
        }
        if !(rel_off as usize).is_multiple_of(std::mem::align_of::<T>()) {
            return false;
        }
        let raw = unsafe { std::slice::from_raw_parts_mut(dst.as_mut_ptr().cast::<u8>(), std::mem::size_of_val(dst)) };
        self.read_verified_meta(rel_off, raw)
    }

    fn pread_meta_boxed<T: Copy>(&self, rel_off: u32, count: usize) -> Option<Box<[T]>> {
        if count == 0 {
            return Some(Box::new([]));
        }
        let byte_len = count.checked_mul(std::mem::size_of::<T>())?;
        if !(rel_off as usize).is_multiple_of(std::mem::align_of::<T>()) {
            return None;
        }
        let mut out: Vec<T> = Vec::with_capacity(count);
        let raw = unsafe { std::slice::from_raw_parts_mut(out.as_mut_ptr().cast::<u8>(), byte_len) };
        if !self.read_verified_meta(rel_off, raw) {
            return None;
        }
        unsafe { out.set_len(count) };
        Some(out.into_boxed_slice())
    }

    /// Reads meta bytes at `rel_off` into `dst` once, then checksum-verifies every block they
    /// touch from those same bytes, so the returned data is exactly what was verified.
    fn read_verified_meta(&self, rel_off: u32, dst: &mut [u8]) -> bool {
        let start = rel_off as usize;
        let Some(end) = start.checked_add(dst.len()).filter(|&e| e <= self.hdr.meta_block_csums_off as usize) else {
            return false;
        };
        let abs_off = (std::mem::size_of::<DiskHeader>() as u64) + (start as u64);
        dst.is_empty() || (self.idx_file.read_exact_at(dst, abs_off).is_ok() && self.verify_meta_blocks(start, end, Some(dst)))
    }

    fn verify_meta_span(&self, rel_off: u32, byte_len: usize) -> bool {
        let start = rel_off as usize;
        match start.checked_add(byte_len).filter(|&e| e <= self.hdr.meta_block_csums_off as usize) {
            Some(end) => byte_len == 0 || self.verify_meta_blocks(start, end, None),
            None => false,
        }
    }

    /// Verifies the not-yet-verified 64 KiB blocks overlapping `[start, end)`. Blocks wholly inside
    /// `have` (the bytes of that range) hash in place; edge blocks read only what `have` lacks.
    fn verify_meta_blocks(&self, start: usize, end: usize, have: Option<&[u8]>) -> bool {
        let body_len = self.hdr.meta_block_csums_off as usize;
        let hdr_len = std::mem::size_of::<DiskHeader>() as u64;
        let mut scratch: Vec<u8> = Vec::new();
        for bi in (start / META_CSUM_BLOCK_BYTES)..=((end - 1) / META_CSUM_BLOCK_BYTES) {
            let (w, bit) = (bi >> 6, 1u64 << (bi & 63));
            if (self.verified_blocks[w].load(Ordering::Relaxed) & bit) != 0 {
                continue;
            }
            let bs = bi * META_CSUM_BLOCK_BYTES;
            let be = (bs + META_CSUM_BLOCK_BYTES).min(body_len);
            let block: &[u8] = match have {
                Some(buf) if bs >= start && be <= end => &buf[bs - start..be - start],
                _ => {
                    let (cs, ce) = have.map_or((be, be), |_| (bs.max(start), be.min(end)));
                    scratch.resize(be - bs, 0);
                    let (head, rest) = scratch.split_at_mut(cs - bs);
                    let (mid, tail) = rest.split_at_mut(ce - cs);
                    if let Some(buf) = have {
                        mid.copy_from_slice(&buf[cs - start..ce - start]);
                    }
                    if self.idx_file.read_exact_at(head, hdr_len + bs as u64).is_err()
                        || self.idx_file.read_exact_at(tail, hdr_len + ce as u64).is_err()
                    {
                        return false;
                    }
                    &scratch
                }
            };
            if compute_meta_block_csum32(bi, block) != self.block_csums[bi] {
                return false;
            }
            self.verified_blocks[w].fetch_or(bit, Ordering::Relaxed);
        }
        true
    }

    /// Trusts every meta block as verified (the watcher daemon vouched for this exact inode).
    #[cfg(target_os = "linux")]
    fn mark_all_meta_verified(&self) {
        for w in self.verified_blocks.iter() {
            w.store(!0u64, Ordering::Relaxed);
        }
    }

    #[inline]
    fn try_table<'a, T: Copy>(
        &'a self,
        lock: &'a OnceLock<Option<Box<[T]>>>,
        off: u32,
        count: u32,
    ) -> Option<&'a [T]> {
        lock.get_or_init(|| self.pread_meta_boxed(off, count as usize)).as_deref()
    }

    #[inline]
    fn read_elem<T: Copy>(
        &self,
        cache: &OnceLock<Option<Box<[T]>>>,
        table_off: u32,
        total: u32,
        idx: usize,
        zero: T,
    ) -> Option<T> {
        match cache.get() {
            Some(Some(arr)) => return arr.get(idx).copied(),
            Some(None) => return None,
            None => {}
        }
        if idx >= total as usize {
            return None;
        }
        let byte_off = u32::try_from(idx.checked_mul(std::mem::size_of::<T>())?).ok()?;
        let mut one = [zero; 1];
        self.pread_meta_slice(table_off.checked_add(byte_off)?, &mut one).then_some(one[0])
    }

    #[inline]
    fn dirs(&self) -> &[DiskDirRec] { &self.dirs_buf }
    #[inline]
    pub(super) fn num_files(&self) -> usize { self.hdr.num_files as usize }
    #[inline]
    fn ignore_files(&self) -> &[DiskIgnoreRec] { &self.ig_buf }
    #[inline]
    fn skipped_dirs(&self) -> &[DiskStrSpan] { &self.sd_buf }
    #[inline]
    fn skipped_files(&self) -> &[DiskStrSpan] { &self.sf_buf }
    #[inline]
    fn first_byte_index(&self) -> &[u32] { &self.fbi[..] }

    #[inline]
    pub(super) fn try_files(&self) -> Option<&[DiskFileRec]> {
        self.try_table(&self.files_buf, self.hdr.files_off, self.hdr.num_files)
    }

    #[inline]
    pub(super) fn try_chunk_to_file(&self) -> Option<&[u32]> {
        self.try_table(&self.chunks_buf, self.hdr.chunks_off, self.hdr.num_chunks)
    }

    #[inline]
    pub(super) fn try_tri_entries(&self) -> Option<&[DiskTriEntry]> {
        self.try_table(&self.tris_buf, self.hdr.tris_off, self.hdr.num_tris)
    }

    #[inline]
    pub(super) fn try_tri_csums(&self) -> Option<&[u32]> {
        self.try_table(&self.tri_csums_buf, self.hdr.tri_csums_off, self.hdr.num_tris)
    }

    #[inline]
    pub(super) fn read_files_range(&self, start_fid: usize, dst: &mut [DiskFileRec]) -> bool {
        if dst.is_empty() {
            return start_fid <= self.hdr.num_files as usize;
        }
        let Some(end_fid) = start_fid.checked_add(dst.len()).filter(|&e| e <= self.hdr.num_files as usize) else {
            return false;
        };
        match self.files_buf.get() {
            Some(Some(files)) => {
                return files.get(start_fid..end_fid).is_some_and(|s| {
                    dst.copy_from_slice(s);
                    true
                });
            }
            Some(None) => return false,
            None => {}
        }
        start_fid
            .checked_mul(std::mem::size_of::<DiskFileRec>())
            .and_then(|o| u32::try_from(o).ok())
            .and_then(|bo| self.hdr.files_off.checked_add(bo))
            .is_some_and(|rel_off| self.pread_meta_slice(rel_off, dst))
    }

    #[inline]
    pub(super) fn cached_slice_files(&self, start: u32, end: u32) -> Option<&[DiskFileRec]> {
        self.files_buf.get()?.as_deref()?.get(start as usize..end as usize)
    }

    #[inline]
    pub(super) fn read_slice_files(&self, start: u32, end: u32, buf: &mut Vec<DiskFileRec>) -> bool {
        let len = end.saturating_sub(start) as usize;
        buf.resize(len, DiskFileRec::ZERO);
        len == 0 || self.read_files_range(start as usize, buf)
    }

    #[inline]
    pub(super) fn read_dir_files(&self, drec: &DiskDirRec, buf: &mut Vec<DiskFileRec>) -> bool {
        self.read_slice_files(drec.first_file, drec.first_file + drec.num_files, buf)
    }

    #[inline]
    pub(super) fn file_at(&self, fid: usize) -> Option<DiskFileRec> {
        self.read_elem(&self.files_buf, self.hdr.files_off, self.hdr.num_files, fid, DiskFileRec::ZERO)
    }

    #[inline]
    pub(super) fn read_tri_csum(&self, tri_idx: usize) -> Option<u32> {
        self.read_elem(&self.tri_csums_buf, self.hdr.tri_csums_off, self.hdr.num_tris, tri_idx, 0)
    }

    #[inline]
    pub(super) fn read_chunk_span(&self, cid: usize) -> Option<u32> {
        self.read_elem(&self.chunks_buf, self.hdr.chunks_off, self.hdr.num_chunks, cid, 0)
    }

    /// Reads and verifies each queried first-byte bucket at most once into `cache`, avoiding
    /// duplicate `pread` syscalls, block checksums, and `Vec` allocations across multi-trigram plans.
    pub(super) fn lookup_tri_entry(
        &self,
        tri: u32,
        cache: &mut TriBucketCache,
    ) -> Option<Option<(usize, DiskTriEntry)>> {
        let ntris = self.hdr.num_tris as usize;
        let fbi = self.first_byte_index();
        let b0 = ((tri >> 16) & 0xff) as usize;
        let (lo, hi) = ((fbi[b0] as usize).min(ntris), (fbi[b0 + 1] as usize).min(ntris));
        if lo >= hi {
            return Some(None);
        }
        if let Some(&(_, c_lo, a_start, a_len)) =
            cache.buckets.iter().find(|&&(cb, _, _, _)| cb == b0 as u8)
        {
            let slice = &cache.arena[a_start..a_start + a_len];
            return Some(slice.binary_search_by_key(&tri, |e| e.tri).ok().map(|i| (c_lo + i, slice[i])));
        }
        match self.tris_buf.get() {
            Some(Some(tris)) => {
                if tris.len() != ntris {
                    return None;
                }
                let slice = &tris[lo..hi];
                if slice.windows(2).any(|w| w[0].tri >= w[1].tri) {
                    return None;
                }
                return Some(slice.binary_search_by_key(&tri, |e| e.tri).ok().map(|i| (lo + i, slice[i])));
            }
            Some(None) => return None,
            None => {}
        }
        let bucket_len = hi - lo;
        let off = self
            .hdr
            .tris_off
            .checked_add(u32::try_from(lo).ok()?.checked_mul(std::mem::size_of::<DiskTriEntry>() as u32)?)?;
        let zero_e = DiskTriEntry { tri: 0, post_offset: 0, post_len: 0, doc_freq: 0 };
        let a_start = cache.arena.len();
        cache.arena.resize(a_start + bucket_len, zero_e);
        let slice = &mut cache.arena[a_start..a_start + bucket_len];
        if !self.pread_meta_slice(off, slice) || slice.windows(2).any(|w| w[0].tri >= w[1].tri) {
            cache.arena.truncate(a_start);
            return None;
        }
        cache.buckets.push((b0 as u8, lo, a_start, bucket_len));
        Some(slice.binary_search_by_key(&tri, |e| e.tri).ok().map(|i| (lo + i, slice[i])))
    }

    fn verify_all_meta_blocks(&self) -> bool {
        self.verify_meta_span(0, self.hdr.meta_block_csums_off as usize)
    }

    #[inline]
    pub(super) fn try_pool(&self) -> Option<&[u8]> {
        self.pool_buf
            .get_or_init(|| {
                self.pread_meta_boxed(self.hdr.str_pool_off, self.hdr.str_pool_len as usize)
                    .filter(|b| b.last() == Some(&0))
            })
            .as_deref()
    }

    #[inline]
    pub(super) fn read_pool_range(&self, start_off: u32, dst: &mut [u8]) -> bool {
        if dst.is_empty() {
            return start_off <= self.hdr.str_pool_len;
        }
        let Some(end_off) = (start_off as usize)
            .checked_add(dst.len())
            .filter(|&e| e <= self.hdr.str_pool_len as usize)
        else {
            return false;
        };
        if end_off <= self.core_pool.len() {
            dst.copy_from_slice(&self.core_pool[start_off as usize..end_off]);
            return true;
        }
        match self.pool_buf.get() {
            Some(Some(pool)) => {
                return pool.get(start_off as usize..end_off).is_some_and(|s| {
                    dst.copy_from_slice(s);
                    true
                });
            }
            Some(None) => return false,
            None => {}
        }
        self.hdr
            .str_pool_off
            .checked_add(start_off)
            .is_some_and(|rel_off| self.pread_meta_slice(rel_off, dst))
    }

    pub(super) fn load_recs_pool_window(&self, recs: &[DiskFileRec], buf: &mut Vec<u8>) -> Option<u32> {
        if recs.is_empty() || self.pool_buf.get().is_some() {
            return None;
        }
        let (mut min_off, mut max_end) = (u32::MAX, 0u32);
        for r in recs {
            let end = r.name_off.checked_add(r.name_len)?.checked_add(1)?;
            if end > self.hdr.str_pool_len {
                return None;
            }
            min_off = min_off.min(r.name_off);
            max_end = max_end.max(end);
        }
        let span = (max_end - min_off) as usize;
        if span == 0 || span > 65_536 {
            return None;
        }
        buf.resize(span, 0);
        (self.read_pool_range(min_off, buf) && buf.last() == Some(&0)).then_some(min_off)
    }

    #[inline]
    fn span_cstr(buf: &[u8], start: usize, len: usize) -> Option<(&str, *const libc::c_char)> {
        let end = start.checked_add(len)?;
        (end < buf.len() && buf[end] == 0 && !buf[start..end].contains(&0))
            .then(|| std::str::from_utf8(&buf[start..end]).ok())?
            .map(|s| (s, unsafe { buf.as_ptr().add(start).cast::<libc::c_char>() }))
    }

    #[inline]
    pub(super) fn pool_span(&self, off: u32, len: u32) -> Option<(&str, *const libc::c_char)> {
        let start = off as usize;
        let buf = if start.checked_add(len as usize)? < self.core_pool.len() {
            &self.core_pool[..]
        } else {
            self.try_pool()?
        };
        Self::span_cstr(buf, start, len as usize)
    }

    #[inline]
    fn rec_span<'a>(
        &'a self,
        frec: &DiskFileRec,
        win_base: Option<u32>,
        win_buf: &'a [u8],
    ) -> Option<(&'a str, *const libc::c_char)> {
        if let Some(base) = win_base {
            Self::span_cstr(win_buf, frec.name_off.checked_sub(base)? as usize, frec.name_len as usize)
        } else {
            self.pool_span(frec.name_off, frec.name_len)
        }
    }

    #[inline]
    pub(super) fn rec_name_str<'a>(
        &'a self,
        frec: &DiskFileRec,
        win_base: Option<u32>,
        win_buf: &'a [u8],
    ) -> Option<&'a str> {
        self.rec_span(frec, win_base, win_buf).map(|(s, _)| s)
    }

    #[inline]
    pub(super) fn rec_safe_basename_cstr(
        &self,
        frec: &DiskFileRec,
        win_base: Option<u32>,
        win_buf: &[u8],
    ) -> Option<*const libc::c_char> {
        self.rec_span(frec, win_base, win_buf).and_then(|(s, p)| is_valid_basename(s).then_some(p))
    }

    #[inline]
    fn str_at(&self, off: u32, len: u32) -> Option<&str> {
        self.pool_span(off, len).map(|(s, _)| s)
    }

    #[inline]
    fn safe_basename_cstr(&self, off: u32, len: u32) -> Option<*const libc::c_char> {
        self.pool_span(off, len).and_then(|(s, p)| is_valid_basename(s).then_some(p))
    }

    /// Uses a 512-byte stack buffer when `pool_buf` is cold so sparse hits never fault `str_pool`.
    #[inline]
    fn reconstruct_file_rel(&self, fid: usize) -> Option<String> {
        let frec = self.file_at(fid)?;
        let drec = self.dirs().get(frec.dir_idx as usize)?;
        let d_rel = self.str_at(drec.rel_off, drec.rel_len())?;
        let mut stack_nm = [0u8; 512];
        let nlen = frec.name_len as usize;
        let name: &str = if self.pool_buf.get().is_some() || nlen >= stack_nm.len() {
            self.str_at(frec.name_off, frec.name_len)?
        } else {
            if !self.read_pool_range(frec.name_off, &mut stack_nm[..nlen + 1]) {
                return None;
            }
            Self::span_cstr(&stack_nm[..nlen + 1], 0, nlen)?.0
        };
        is_valid_basename(name)
            .then(|| if d_rel.is_empty() { name.to_owned() } else { format!("{d_rel}/{name}") })
    }

    #[inline]
    fn dir_is_hidden_default(&self, rel: &str) -> bool {
        let dirs = self.dirs();
        dirs.binary_search_by(|d| self.str_at(d.rel_off, d.rel_len()).unwrap_or("").cmp(rel))
            .ok()
            .is_some_and(|i| dirs[i].is_hidden_default())
    }

    pub(crate) fn matches_live_external_ignores(&self, canon_root: &Path) -> bool {
        let mut expected = zidx_codec::compute_external_ignore_hash(canon_root);
        if (self.hdr.flags & HDR_FLAG_HAS_NESTED_GIT) != 0 {
            let nested = zidx_codec::extract_nested_git_drels(
                self.ignore_files().iter().filter_map(|ig| self.str_at(ig.rel_off, ig.rel_len)),
            );
            if !nested.is_empty() {
                expected = zidx_codec::mix_nested_external_ignores(expected, canon_root, &nested);
            }
        }
        self.hdr.ext_ignore_hash == expected
    }

    pub(super) fn bounded_always_scan_fids(&self, cap: usize) -> Option<Vec<u32>> {
        let identity_chunks = self.hdr.num_chunks == self.hdr.num_files
            && (self.hdr.flags & HDR_FLAG_IDENTITY_CHUNKS) != 0;
        if identity_chunks || (self.hdr.flags & HDR_FLAG_NO_ALWAYS_SCAN) != 0 {
            return Some(Vec::new());
        }
        let files = self.try_files().filter(|f| f.len() >= self.hdr.num_files as usize)?;
        let mut out = Vec::new();
        for (fid, frec) in files[..self.hdr.num_files as usize].iter().enumerate() {
            if (frec.flags & FILE_FLAG_ALWAYS_SCAN) != 0 {
                if out.len() >= cap {
                    return None;
                }
                out.push(fid as u32);
            }
        }
        Some(out)
    }
}

pub(super) fn should_trigger_async_refresh(
    idx_root: &Path,
    num_files: usize,
    dirty_total: usize,
    changed_dirs_count: usize,
) -> bool {
    if dirty_total < REFRESH_DIRTY_THRESHOLD.max(num_files / 512) && changed_dirs_count < 12 {
        return false;
    }
    if dirty_total < (num_files / 32).max(REFRESH_DIRTY_THRESHOLD * 4)
        && fs::metadata(index_file_path(idx_root))
            .and_then(|m| m.modified())
            .ok()
            .and_then(|t| t.elapsed().ok())
            .is_some_and(|el| el.as_secs() < 30)
    {
        return false;
    }
    true
}

pub(crate) fn spawn_background_index_build(canon_root: &Path) {
    if std::env::var_os("ZRG_CACHE_DIR").is_none() && is_ephemeral_or_daemon_target(canon_root) {
        return;
    }
    zidx_vfs::spawn_holding_flock(&lock_file_path(canon_root), "--zrg-build-index-internal", canon_root);
}

pub(crate) fn promote_to_enclosing_git_root(canon_root: &Path) -> PathBuf {
    let mut cur = canon_root;
    let mut empty_mock_root: Option<PathBuf> = None;
    for _ in 0..=8 {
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

fn is_hard_daemon_or_tmp_path(p: &Path) -> bool {
    crate::proc_shared::is_ram_tmpfs_path(p)
        || p.starts_with("/var/tmp")
        || p.to_str().is_some_and(|s| {
            ["/.cache/zrg", "/.grok/", "/.cursor/", "/.claude/", "/.codex/"]
                .iter()
                .any(|sub| s.contains(sub))
        })
}

fn is_non_git_home_dot_tree_with_home(target: &Path, home: &Path) -> bool {
    if home.as_os_str().is_empty() || zidx_codec::is_valid_git_marker(target) {
        return false;
    }
    let rest = target
        .strip_prefix(home)
        .ok()
        .or_else(|| fs::canonicalize(home).ok().and_then(|ch| target.strip_prefix(&ch).ok()));
    rest.and_then(|r| r.components().next()).is_some_and(|c| {
        c.as_os_str()
            .to_str()
            .is_some_and(|s| s.starts_with('.') && s.len() > 1)
    })
}

fn is_ephemeral_or_daemon_target(target: &Path) -> bool {
    let in_tmpdir = zidx_vfs::is_under_tmpdir(target);
    is_hard_daemon_or_tmp_path(target)
        || ((in_tmpdir || target.to_str().is_some_and(|s| s.contains("/.cache/")))
            && !(in_tmpdir && target.join(".git").exists()))
        || crate::proc_shared::user_home_dir()
            .is_some_and(|h| is_non_git_home_dot_tree_with_home(target, &h))
}

pub(crate) fn spawn_auto_index_for_roots(roots: &[(PathBuf, PathBuf)]) {
    let default_cache = std::env::var_os("ZRG_CACHE_DIR").is_none();
    let mut seen: Vec<PathBuf> = Vec::with_capacity(roots.len());
    for (_, canon) in roots {
        if default_cache && is_hard_daemon_or_tmp_path(canon) {
            continue;
        }
        let target = promote_to_enclosing_git_root(canon);
        if seen.iter().any(|p| p == &target) {
            continue;
        }
        seen.push(target.clone());
        if default_cache && is_ephemeral_or_daemon_target(&target) {
            continue;
        }
        if let Some(idx) = load_index(&target)
            && ((idx.hdr.flags & HDR_FLAG_HAD_WALK_ERRORS) == 0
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
    execute_candidate_search, execute_fused_dirfd_search, inspect_repo_symlinks,
    slice_has_unexcluded_file,
};
pub(crate) use self::index_exec::{
    clear_cache, doctor_status_report, status_report, warm_roots_report,
};

enum RootSearchPrep {
    FusedDone(bool),
    Candidates {
        paths: Vec<(PathBuf, Option<(Arc<File>, String)>)>,
        pruned_searches: u64,
        pruned_bytes: u64,
        eligible_files: u64,
    },
}

#[cfg_attr(target_os = "linux", unsafe(link_section = ".text.hot.zrg_search"))]
#[inline(never)]
pub(crate) fn try_search_indexed(args: &HiArgs, mode: SearchMode) -> anyhow::Result<Option<bool>> {
    let Some(targets) = args.eligible_index_targets() else { return Ok(None) };
    if zidx_codec::global_excludes_follow_cwd(args.cwd(), targets) {
        crate::telemetry::record_index_miss(crate::telemetry::MISS_IGNORE_FILE);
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
    let has_narrowing_scope = !args.types().is_empty() || !args.effective_globs_empty();
    if !plan.is_selective()
        && !has_narrowing_scope
        && args.max_depth().is_none()
        && args.max_filesize().is_none()
        && args.has_implicit_path()
    {
        if args.index_mode() == IndexMode::Force {
            for target in targets {
                if let IndexTarget::Dir { canon_root, .. } = target {
                    let build_target = promote_to_enclosing_git_root(canon_root);
                    if !index_file_path(&build_target).exists() {
                        let _ = build_index_for_root(&build_target, args.intra_file_threads());
                    }
                }
            }
        }
        crate::telemetry::record_index_miss(crate::telemetry::MISS_UNSELECTIVE_PLAN);
        return Ok(None);
    }
    let allow_fused_direct = targets.len() == 1;

    let mut cached_idx: Option<(PathBuf, Arc<LoadedIndex>)> = None;
    let mut cached_plan: Option<CachedRepoState> = None;
    let mut all_display_paths: Vec<CandidatePathEntry> = Vec::new();
    let (mut total_pruned_searches, mut total_pruned_bytes, mut total_eligible_files) = (0u64, 0u64, 0u64);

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
                    Some(RootSearchPrep::FusedDone(matched)) => return Ok(Some(matched)),
                    Some(RootSearchPrep::Candidates { mut paths, pruned_searches, pruned_bytes, eligible_files }) => {
                        total_pruned_searches += pruned_searches;
                        total_pruned_bytes += pruned_bytes;
                        total_eligible_files += eligible_files;
                        if args.path_sort_order() == Some(false) {
                            paths.sort_by(|(a, _), (b, _)| a.cmp(b));
                        }
                        all_display_paths.extend(paths.into_iter().map(|(p, nf)| (p, nf, false)));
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

    crate::telemetry::record_engine_path(crate::telemetry::PATH_INDEXED_SELECTIVE);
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
        || resolve_index_for_target_cached(canon_root, args.hidden(), cached_idx).is_some()
    {
        return Ok(());
    }
    let build_target = promote_to_enclosing_git_root(canon_root);
    let disqualified = load_index(&build_target)
        .is_some_and(|i| (i.hdr.flags & (HDR_FLAG_HAS_NON_UTF8 | HDR_FLAG_HAD_WALK_ERRORS)) != 0);
    if !disqualified {
        build_index_for_root_opts(&build_target, args.intra_file_threads(), true)?;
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
    root_dir_arc: &Arc<File>,
    base_candidate_bits: &[u64],
) -> anyhow::Result<(Option<RootSearchPrep>, bool)> {
    if !qsc.args.watch_enabled() || qsc.args.follow() {
        return Ok((None, false));
    }
    let can_eval = (qsc.idx.hdr.flags & HDR_FLAG_NO_MULTI_HARDLINK) != 0
        && mode != SearchMode::JSON
        && qsc.args.stats().is_none();

    let status = watch_daemon::query_repo_status(qsc.idx_root, qsc.idx);
    let dirty_slice: &[u32] = match status {
        watch_daemon::WatchStatus::Clean if can_eval => &[],
        watch_daemon::WatchStatus::DirtyDirs(ref dirty) if can_eval => dirty,
        watch_daemon::WatchStatus::Fallback { should_spawn } => return Ok((None, should_spawn)),
        _ => return Ok((None, false)),
    };
    let prep = watch_daemon::try_prepare_watcher_sparse(
        qsc,
        has_narrowing_scope,
        supplement_dot_git,
        root_dir_arc,
        base_candidate_bits,
        dirty_slice,
    )?;
    Ok((prep, false))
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
    let glob_pass_bits = has_narrowing_scope.then(|| build_glob_pass_bits(qsc));

    let max_fs = qsc.args.max_filesize();
    let need_hex = !(qsc.args.hidden() && qsc.args.follow() && glob_pass_bits.is_none());
    let mut hex_bits = if need_hex { vec![0u64; num_words] } else { Vec::new() };
    let filter_dirs = qsc.sub_prefix.is_some()
        || qsc.args.max_depth().is_some()
        || skip_hidden_dirs
        || !qsc.args.follow()
        || (qsc.idx.hdr.flags & HDR_FLAG_FOLLOW_READY) == 0;

    let mut slices = Vec::with_capacity(dirs.len().min(256) + 16);
    let mut scoped_dirs = Vec::new();
    let (mut candidate_count, mut scoped_num_files) = (0usize, 0usize);
    let mut dir_recs = Vec::with_capacity(256);

    for (di, drec) in dirs.iter().enumerate() {
        let Ok(Some(_)) = qsc.scoped_dir_rels(drec, skip_hidden_dirs) else { continue };
        if filter_dirs {
            scoped_dirs.push(*drec);
        }
        scoped_num_files += drec.num_files as usize;
        let f_base = drec.first_file as usize;
        if !qsc.idx.read_dir_files(drec, &mut dir_recs) {
            return None;
        }
        for (off_i, frec) in dir_recs.iter().enumerate() {
            let (fid, fflags) = (f_base + off_i, frec.flags);
            let (w, bit) = (fid >> 6, 1u64 << (fid & 63));
            if !identity_chunks
                && (fflags & FILE_FLAG_ALWAYS_SCAN) != 0
                && max_fs.is_none_or(|lim| frec.size <= lim)
            {
                candidate_bits[w] |= bit;
            }
            if qsc.args.stats().is_some() {
                if (fflags & FILE_FLAG_BINARY_NUL) != 0 && max_fs.is_none_or(|lim| frec.size <= lim) {
                    candidate_bits[w] |= bit;
                } else if max_fs.is_some_and(|lim| frec.size > lim) {
                    candidate_bits[w] &= !bit;
                }
            } else if (fflags & FILE_FLAG_BINARY_NUL) != 0 || max_fs.is_some_and(|lim| frec.size > lim) {
                candidate_bits[w] &= !bit;
            }
            if need_hex {
                let glob_excl = glob_pass_bits.as_ref().is_some_and(|p| (p[w] & bit) == 0);
                let sym_excl = !qsc.args.follow() && (fflags & FILE_FLAG_SYMLINK) != 0;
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
        let (mut cur, end_all, mut first) = (drec.first_file, drec.first_file + drec.num_files, true);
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
    root_fd: libc::c_int,
    has_narrowing_scope: bool,
    allow_fused_direct: bool,
    supplement_dot_git: bool,
    should_spawn_watcher: bool,
    sc: &ScopedSearchSlices,
) -> anyhow::Result<FusedAttempt> {
    let globs_need_sf = !qsc.args.globs().is_empty() && qsc.args.globs().num_whitelists() > 0;
    if allow_fused_direct
        && !supplement_dot_git
        && sc.candidate_count >= 64
        && qsc.args.path_sort_order().is_none()
        && qsc.args.threads() > 1
        && !qsc.args.quit_after_match()
        && !globs_need_sf
    {
        let dirs_to_stat: &[DiskDirRec] = if sc.filter_dirs { &sc.scoped_dirs } else { qsc.idx.dirs() };
        let check_dir_range = |slice_dirs: &[DiskDirRec], abort: &AtomicBool| {
            for drec in slice_dirs {
                if abort.load(Ordering::Relaxed) {
                    return false;
                }
                let Some(dir_cptr) = dir_rel_cptr(qsc.idx, drec) else {
                    abort.store(true, Ordering::Relaxed);
                    return false;
                };
                if !fstatat_dir(root_fd, dir_cptr, drec.is_follow_only())
                    .is_ok_and(|st| dir_stat_is_rx(root_fd, dir_cptr, &st) && drec.matches_libc_dir(&st))
                {
                    abort.store(true, Ordering::Relaxed);
                    return false;
                }
            }
            true
        };

        let abort_dir = AtomicBool::new(false);
        let all_dirs_unchanged = if dirs_to_stat.len() < 4_096 {
            check_dir_range(dirs_to_stat, &abort_dir)
        } else {
            let n_w = 4.min(qsc.args.threads()).max(1);
            let chunks: Vec<&[DiskDirRec]> =
                dirs_to_stat.chunks(dirs_to_stat.len().div_ceil(n_w)).collect();
            let next_c = AtomicUsize::new(0);
            run_scoped_workers(chunks.len(), 256 * 1024, || {
                loop {
                    let ci = next_c.fetch_add(1, Ordering::Relaxed);
                    if ci >= chunks.len() || !check_dir_range(chunks[ci], &abort_dir) {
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
                crate::telemetry::record_index_miss(crate::telemetry::MISS_UNSELECTIVE_PLAN);
                return Ok(FusedAttempt::BailToWalk);
            }
            crate::telemetry::record_engine_path(crate::telemetry::PATH_INDEXED_FUSED);
            let matched = execute_fused_dirfd_search(
                qsc,
                mode,
                matcher.clone(),
                root_fd,
                &sc.slices,
                &sc.candidate_bits,
                sc.hidden_excluded_bits.as_deref(),
            )?;
            if should_spawn_watcher {
                watch_daemon::spawn_background_watcher(qsc.idx_root);
            }
            return Ok(FusedAttempt::Done(matched));
        }
        if sc.scoped_num_files >= 4_096
            && sc.candidate_count > sc.scoped_num_files / 8
            && !has_narrowing_scope
        {
            crate::telemetry::record_index_miss(crate::telemetry::MISS_UNSELECTIVE_PLAN);
            return Ok(FusedAttempt::BailToWalk);
        }
    } else if sc.scoped_num_files >= 4_096
        && sc.candidate_count > sc.scoped_num_files / 4
        && qsc.args.path_sort_order().is_none()
        && !has_narrowing_scope
    {
        crate::telemetry::record_index_miss(crate::telemetry::MISS_UNSELECTIVE_PLAN);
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
    frec_buf: Vec<DiskFileRec>,
    pool_win: Vec<u8>,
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
        dir_fd: libc::c_int,
        win_base: Option<u32>,
        fid: usize,
        frec: DiskFileRec,
        fst: &mut std::mem::MaybeUninit<libc::stat>,
        unreadable_dir: &AtomicBool,
    ) {
        if sc
            .hidden_excluded_bits
            .as_deref()
            .is_some_and(|hex| (hex[fid >> 6] & (1u64 << (fid & 63))) != 0)
        {
            return;
        }
        let Some(name_cptr) = qsc.idx.rec_safe_basename_cstr(&frec, win_base, &self.pool_win) else {
            if sl.check_dir_meta {
                self.local_dirs.push(sl.dir_idx);
            }
            self.local_muts = self.local_muts.saturating_add(1);
            return;
        };
        let flags = if (frec.flags & FILE_FLAG_SYMLINK) != 0 { 0 } else { libc::AT_SYMLINK_NOFOLLOW };
        if unsafe { libc::fstatat(dir_fd, name_cptr, fst.as_mut_ptr(), flags) } != 0 {
            if !matches!(
                std::io::Error::last_os_error().raw_os_error(),
                Some(libc::ENOENT | libc::ENOTDIR)
            ) {
                unreadable_dir.store(true, Ordering::Relaxed);
            }
            self.local_muts += 1;
            return;
        }
        let st_ref = unsafe { fst.assume_init_ref() };
        if (st_ref.st_mode & libc::S_IFMT) != libc::S_IFREG {
            self.local_muts += 1;
            return;
        }
        let max_fs = qsc.args.max_filesize();
        if !frec.matches_libc_file(st_ref) {
            self.local_muts += 1;
            if max_fs.is_none_or(|lim| (st_ref.st_size.max(0) as u64) <= lim) {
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
            self.local_pruned.1 += qsc.args.max_bytes().map_or(frec.size, |mb| frec.size.min(mb));
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn process_slice(
        &mut self,
        qsc: &QueryScope<'_>,
        root_fd: libc::c_int,
        known_ig_rels: &HashSet<String>,
        sc: &ScopedSearchSlices,
        sl: DirWorkSlice,
        unreadable_dir: &AtomicBool,
        ignore_added: &AtomicBool,
    ) {
        let has_active_file =
            slice_has_unexcluded_file(sl.file_start, sl.file_end, sc.hidden_excluded_bits.as_deref());
        if !has_active_file && !sl.check_dir_meta {
            return;
        }
        let idx = qsc.idx;
        let drec = &idx.dirs()[sl.dir_idx as usize];
        let Some(dir_cptr) = dir_rel_cptr(idx, drec) else { return };

        if !has_active_file
            && let Ok(st_ref) = fstatat_dir(root_fd, dir_cptr, drec.is_follow_only())
        {
            if !dir_stat_is_rx(root_fd, dir_cptr, &st_ref) {
                unreadable_dir.store(true, Ordering::Relaxed);
                return;
            }
            if drec.matches_libc_dir(&st_ref) {
                return;
            }
        }

        let drel = idx.str_at(drec.rel_off, drec.rel_len()).unwrap_or("");
        let dir_fd = match self.dir_cache.open_dir(root_fd, sl.dir_idx, dir_cptr, drel, drec.is_follow_only()) {
            Ok(fd) => fd,
            Err(first_err) => {
                if let Some(err) = first_err
                    && (err.raw_os_error() != Some(libc::ENOENT)
                        || (drec.is_follow_only() && fstatat_dir(root_fd, dir_cptr, false).is_ok()))
                {
                    unreadable_dir.store(true, Ordering::Relaxed);
                }
                if sl.check_dir_meta {
                    self.local_dirs.push(sl.dir_idx);
                }
                self.local_muts += (sl.file_end - sl.file_start) as usize;
                return;
            }
        };

        if sl.check_dir_meta {
            let mut dst = std::mem::MaybeUninit::<libc::stat>::uninit();
            let drc = unsafe { libc::fstat(dir_fd, dst.as_mut_ptr()) };
            if drc == 0 && !dir_stat_is_rx(root_fd, dir_cptr, unsafe { dst.assume_init_ref() }) {
                unreadable_dir.store(true, Ordering::Relaxed);
                return;
            }
            if drc != 0 || !drec.matches_libc_dir(unsafe { dst.assume_init_ref() }) {
                if unsafe { libc::faccessat(root_fd, dir_cptr, libc::X_OK, 0) } != 0 {
                    unreadable_dir.store(true, Ordering::Relaxed);
                    return;
                }
                if dir_has_untracked_ignore_or_nested_git(idx, qsc.idx_root, drel, Some(dir_fd), known_ig_rels) {
                    ignore_added.store(true, Ordering::Relaxed);
                }
                self.local_dirs.push(sl.dir_idx);
            }
        }

        let cached = idx.cached_slice_files(sl.file_start, sl.file_end);
        let (rec_count, win_base) = if let Some(s) = cached {
            (s.len(), idx.load_recs_pool_window(s, &mut self.pool_win))
        } else {
            if !idx.read_slice_files(sl.file_start, sl.file_end, &mut self.frec_buf) {
                unreadable_dir.store(true, Ordering::Relaxed);
                return;
            }
            (self.frec_buf.len(), idx.load_recs_pool_window(&self.frec_buf, &mut self.pool_win))
        };
        let mut fst = std::mem::MaybeUninit::<libc::stat>::uninit();
        let sl_base = sl.file_start as usize;
        for off_i in 0..rec_count {
            let frec = cached.map_or_else(|| self.frec_buf[off_i], |s| s[off_i]);
            self.stat_one_file(qsc, sc, sl, dir_fd, win_base, sl_base + off_i, frec, &mut fst, unreadable_dir);
        }
    }
}

/// Spawns `0` helper threads for `< 2,000` scoped files and one `64 KiB`-stack worker per
/// ~1,000 files (up to 16) for larger scopes; `fstatat` scales near-linearly to 16 threads.
fn stat_candidate_slices(
    qsc: &QueryScope<'_>,
    root_fd: libc::c_int,
    known_ig_rels: &HashSet<String>,
    sc: &ScopedSearchSlices,
) -> Option<StatSlicesOutcome> {
    let bulk_loaded = qsc.idx.files_buf.get().is_some() && qsc.idx.pool_buf.get().is_some();
    let (unreadable_dir, ignore_added) = (AtomicBool::new(false), AtomicBool::new(false));
    let max_verify_threads = qsc.args.intra_file_threads().max(qsc.args.threads());
    let stat_workers = (sc.scoped_num_files / 1_000)
        .clamp(1, 16)
        .min(max_verify_threads)
        .min(sc.slices.len())
        .max(1);

    let max_slice_files = if bulk_loaded {
        0
    } else {
        sc.slices.iter().map(|s| (s.file_end - s.file_start) as usize).max().unwrap_or(0)
    };
    let pool_win_cap = if bulk_loaded {
        0
    } else {
        (max_slice_files.saturating_mul(24)).clamp(256, 8_192)
    };
    let ids_cap = sc.candidate_count.min(4_096) + 16;
    let dirs_cap = (qsc.idx.dirs().len().div_ceil(stat_workers)).min(256) + 8;

    let slots: Vec<Mutex<Option<StatWorkerScratch>>> = (0..stat_workers).map(|_| Mutex::new(None)).collect();
    let (next_worker, next_slice) = (AtomicUsize::new(0), AtomicUsize::new(0));
    run_scoped_workers(stat_workers, 64 * 1024, || {
        let wi = next_worker.fetch_add(1, Ordering::Relaxed);
        let mut w = StatWorkerScratch {
            frec_buf: Vec::with_capacity(max_slice_files),
            pool_win: Vec::with_capacity(pool_win_cap),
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
                w.process_slice(qsc, root_fd, known_ig_rels, sc, sl, &unreadable_dir, &ignore_added);
            }
        }
        *slots[wi].lock().unwrap() = Some(w);
    });

    if ignore_added.load(Ordering::Relaxed) || unreadable_dir.load(Ordering::Relaxed) {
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
    root_fd: libc::c_int,
    root_dir_arc: &Arc<File>,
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

    let has_wl = !qsc.args.globs().is_empty() && qsc.args.globs().num_whitelists() > 0;
    let mut already_queued: HashSet<String> = if !st_out.changed_dir_indices.is_empty() || has_wl {
        rel_paths_to_scan.iter().cloned().collect()
    } else {
        HashSet::new()
    };

    let mut new_files_found = 0usize;
    if !st_out.changed_dir_indices.is_empty() {
        if qsc.args.max_depth().is_some() {
            spawn_background_index_build(qsc.idx_root);
            return None;
        }
        st_out.changed_dir_indices.sort_unstable();
        st_out.changed_dir_indices.dedup();
        let delta = qsc.resolve_dirty_dirs_delta(
            root_fd,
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
        (qsc.args.hidden() || !qsc.has_unwhitelisted_hidden(qsc.full_rel(rel).as_ref(), rel, false))
            && qsc.passes_globs_and_types(rel)
    });

    if should_trigger_async_refresh(
        qsc.idx_root,
        qsc.idx.num_files(),
        st_out.total_muts + new_files_found,
        st_out.changed_dir_indices.len(),
    ) {
        spawn_background_index_build(qsc.idx_root);
    }

    let follow_on = qsc.args.follow();
    let mut display_paths: Vec<(PathBuf, Option<(Arc<File>, String)>)> = rel_paths_to_scan
        .into_iter()
        .map(|rel| {
            let disp = qsc.display_path(&rel);
            let nf = (!follow_on).then(|| (Arc::clone(root_dir_arc), qsc.full_rel(&rel).into_owned()));
            (disp, nf)
        })
        .collect();

    if supplement_dot_git {
        push_dot_git_supplement(&mut display_paths, qsc.args, qsc.idx_root, qsc.user_root, qsc.has_implicit);
    }
    if should_spawn_watcher {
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
    let Some(scoped) = resolve_and_gate_root_scope(args, user_root, canon_root, cached_idx) else {
        return Ok(None);
    };
    let qsc = scoped.query_scope(args, user_root);
    let allow_all_plan = has_narrowing_scope
        || qsc.sub_prefix.is_some()
        || args.max_depth().is_some()
        || args.max_filesize().is_some();
    if !plan.is_selective() && !allow_all_plan {
        crate::telemetry::record_index_miss(crate::telemetry::MISS_UNSELECTIVE_PLAN);
        return Ok(None);
    }

    let num_files = qsc.idx.num_files();
    let num_words = num_files.div_ceil(64);
    let identity_chunks = qsc.idx.hdr.num_chunks == qsc.idx.hdr.num_files
        && (qsc.idx.hdr.flags & HDR_FLAG_IDENTITY_CHUNKS) != 0;

    let Some(plan_state) = CachedRepoState::get_or_verify(cached_plan, qsc.idx, &scoped.idx_root, || {
        qsc.idx.eval_plan_file_bits(plan, num_files, num_words, identity_chunks, allow_all_plan)
    }) else {
        crate::telemetry::record_index_miss(crate::telemetry::MISS_UNSELECTIVE_PLAN);
        return Ok(None);
    };
    if plan_state.is_all_plan && !allow_all_plan {
        crate::telemetry::record_index_miss(crate::telemetry::MISS_UNSELECTIVE_PLAN);
        return Ok(None);
    }
    let root_fd = plan_state.root_dir_file.as_raw_fd();
    let root_dir_arc = Arc::clone(&plan_state.root_dir_file);
    let known_ig_rels = &plan_state.known_ig_rels;

    let (watcher_prep, should_spawn_watcher) = try_watcher_search_plan(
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

    let skip_hidden_dirs =
        !args.hidden() && (args.globs().is_empty() || args.globs().num_whitelists() == 0);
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
    if plan_state.is_all_plan && sc.candidate_count > (num_files / 4).clamp(512, 4_096) {
        crate::telemetry::record_index_miss(crate::telemetry::MISS_UNSELECTIVE_PLAN);
        return Ok(None);
    }

    match try_fused_dirfd_fastpath(
        &qsc,
        mode,
        matcher,
        root_fd,
        has_narrowing_scope,
        allow_fused_direct,
        scoped.supplement_dot_git,
        should_spawn_watcher,
        &sc,
    )? {
        FusedAttempt::Done(matched) => return Ok(Some(RootSearchPrep::FusedDone(matched))),
        FusedAttempt::BailToWalk => return Ok(None),
        FusedAttempt::ContinueToStat => {}
    }

    let Some(st_out) = stat_candidate_slices(&qsc, root_fd, known_ig_rels, &sc) else {
        return Ok(None);
    };
    Ok(finalize_root_candidates(
        &qsc,
        root_fd,
        &root_dir_arc,
        scoped.supplement_dot_git,
        should_spawn_watcher,
        st_out,
    ))
}

#[cfg(test)]
mod simd_lower_tests {
    #[test]
    fn simd_lowercase_and_nibrle_posting_codec() {
        use super::zidx_codec::{
            PostingStreamEncoder, decode_nibrle_to_bits, decode_posting_nibrle_checked,
            mark_chunk_span_bits, pack_chunk_span,
        };

        let mut pat = Vec::with_capacity(520);
        for round in 0..2u8 {
            for b in 0..=255u8 {
                pat.push(b.wrapping_add(round.wrapping_mul(17)));
            }
        }
        for len in [0usize, 1, 15, 31, 32, 33, 63, 64, 65, 127, 128, 193, 257, 512] {
            let expected = pat[..len].to_ascii_lowercase();
            let mut got = pat[..len].to_vec();
            super::ascii_lowercase_in_place(&mut got);
            assert_eq!(got, expected);
            #[cfg(target_arch = "x86_64")]
            if std::is_x86_feature_detected!("avx2") {
                let mut got_avx2 = pat[..len].to_vec();
                unsafe { super::ascii_lower_avx2(&mut got_avx2) };
                assert_eq!(got_avx2, expected);
            }
            #[cfg(target_arch = "x86_64")]
            if std::is_x86_feature_detected!("avx512f") && std::is_x86_feature_detected!("avx512bw") {
                let mut got_avx512 = pat[..len].to_vec();
                unsafe { super::ascii_lower_avx512(&mut got_avx512) };
                assert_eq!(got_avx512, expected);
            }
        }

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
        assert!(decode_posting_nibrle_checked(&bytes, &mut sparse, expected_cids.len(), total_chunks));
        assert_eq!(sparse, expected_cids);

        let mut bits = vec![0u64; total_chunks.div_ceil(64)];
        assert!(decode_nibrle_to_bits(&bytes, expected_cids.len(), total_chunks, &mut bits));
        let decoded_from_bits: Vec<u32> = (0..total_chunks as u32)
            .filter(|&c| (bits[(c as usize) >> 6] & (1u64 << (c & 63))) != 0)
            .collect();
        assert_eq!(decoded_from_bits, expected_cids);

        let mut empty_bits = vec![0u64; 2];
        assert!(decode_nibrle_to_bits(&[], 0, 128, &mut empty_bits));
        assert!(!decode_nibrle_to_bits(&[], 1, 128, &mut empty_bits));
        for bad in [&[5u8, 0x05][..], &[0u8, 0x00, 0x7f][..]] {
            assert!(!decode_posting_nibrle_checked(bad, &mut sparse, 8, 128) && sparse.is_empty());
            assert!(!decode_nibrle_to_bits(bad, 3, 128, &mut bits) && bits.iter().all(|&w| w == 0));
        }
        assert!(!decode_nibrle_to_bits(&bytes, expected_cids.len() - 1, total_chunks, &mut bits));

        let mut fbits = vec![0u64; 2];
        assert!(mark_chunk_span_bits(pack_chunk_span(50, 32), 128, &mut fbits));
        assert_eq!(
            (0..128usize).filter(|&f| (fbits[f >> 6] & (1u64 << (f & 63))) != 0).collect::<Vec<_>>(),
            (50..82).collect::<Vec<_>>()
        );
    }

    #[test]
    fn parent_dir_fd_known_len_rx_stat_and_home_dot_guards() {
        use grep::{regex::RegexMatcher, searcher::{Searcher, sinks::UTF8}};
        use std::{io::Read, os::{fd::AsRawFd, unix::fs::PermissionsExt}};

        let base = crate::proc_shared::safe_scratch_parent()
            .join(format!("zrg_core_fs_test_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let (sub_a, sub_b, locked) = (base.join("alpha"), base.join("beta"), base.join("locked"));
        for d in [&sub_a, &sub_b, &locked] {
            std::fs::create_dir_all(d).unwrap();
        }
        let (file_a1, file_a2, file_b1) = (sub_a.join("one.txt"), sub_a.join("two.txt"), sub_b.join("three.txt"));
        std::fs::write(&file_a1, b"alpha-1").unwrap();
        std::fs::write(&file_a2, b"alpha-22").unwrap();
        std::fs::write(&file_b1, b"beta-333").unwrap();

        let mut cache = super::ParentDirFd::default();
        for (path, expected) in [(&file_a1, &b"alpha-1"[..]), (&file_a2, &b"alpha-22"[..]), (&file_b1, &b"beta-333"[..])] {
            let st = cache.fstatat(path).unwrap();
            assert_eq!(st.st_size as usize, expected.len());
            let mut f = cache.open_child(path).unwrap();
            let mut buf = Vec::new();
            f.read_to_end(&mut buf).unwrap();
            assert_eq!(buf, expected);
        }
        assert!(cache.open_child(std::path::Path::new("bare_name_without_slash")).is_none());

        let matcher = RegexMatcher::new("needle").unwrap();
        let mut searcher = Searcher::new();
        let empty_p = base.join("empty.txt");
        std::fs::write(&empty_p, b"").unwrap();
        let empty_f = std::fs::File::open(&empty_p).unwrap();
        let mut hits = 0usize;
        searcher.search_file_with_path_and_len(&matcher, &empty_p, &empty_f, Some(0), UTF8(|_, _| { hits += 1; Ok(true) })).unwrap();
        assert_eq!(hits, 0);

        let data_p = base.join("data.txt");
        std::fs::write(&data_p, b"alpha\nneedle_one\nneedle_two\n").unwrap();
        let data_f = std::fs::File::open(&data_p).unwrap();
        let exact_len = data_f.metadata().unwrap().len();
        for hint in [Some(exact_len), Some(4), Some(exact_len + 500)] {
            let mut count = 0usize;
            searcher.search_file_with_path_and_len(&matcher, &data_p, &data_f, hint, UTF8(|_, _| { count += 1; Ok(true) })).unwrap();
            assert_eq!(count, 2, "failed for hint={hint:?}");
        }

        let root_f = std::fs::File::open(&base).unwrap();
        let mut st = super::fstatat_dir(root_f.as_raw_fd(), c"locked".as_ptr(), false).unwrap();
        assert!(super::dir_stat_is_rx(root_f.as_raw_fd(), c"locked".as_ptr(), &st));
        std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o000)).unwrap();
        let euid = unsafe { libc::geteuid() };
        if euid != 0 {
            st.st_uid = euid.wrapping_add(1);
            st.st_mode = libc::S_IFDIR | 0o700;
            assert!(!super::dir_stat_is_rx(root_f.as_raw_fd(), c"locked".as_ptr(), &st));
        }
        std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o700)).unwrap();

        let home = base.join("home_user");
        let (dot_local, dot_git_repo, normal_proj) = (home.join(".local/share/pip"), home.join(".dotfiles"), home.join("Projects/plain_dir"));
        for d in [&dot_local, &dot_git_repo.join(".git"), &normal_proj] {
            std::fs::create_dir_all(d).unwrap();
        }
        std::fs::write(dot_git_repo.join(".git/HEAD"), b"ref: refs/heads/main\n").unwrap();
        assert!(super::is_non_git_home_dot_tree_with_home(&dot_local, &home));
        assert!(!super::is_non_git_home_dot_tree_with_home(&dot_git_repo, &home));
        assert!(!super::is_non_git_home_dot_tree_with_home(&normal_proj, &home));
        let _ = std::fs::remove_dir_all(&base);
    }
}
