use std::{
    cell::RefCell,
    collections::{HashMap, HashSet},
    ffi::{CStr, OsStr},
    fs, io,
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
};

use ignore::WalkState;

use super::{
    BUILD_BATCH_FILES, CHUNK_OVERLAP, CHUNK_WINDOW, DIR_LEN_FLAG_FOLLOW_ONLY,
    DIR_LEN_FLAG_FOLLOW_UNSAFE, DIR_LEN_FLAG_HIDDEN_DEFAULT, DiskDirRec,
    DiskFileRec, DiskTriEntry, FILE_FLAG_ALWAYS_SCAN, FILE_FLAG_BINARY_NUL,
    FILE_FLAG_BUNDLE, FILE_FLAG_HIDDEN_DEFAULT, FILE_FLAG_IN_HIDDEN_DIR,
    FILE_FLAG_MULTI_HARDLINK, FILE_FLAG_SYMLINK, FxBuildHasher, FxHashMap,
    LoadedIndex, MAX_INDEXED_FILE_SIZE, StatStamp, ascii_lowercase_in_place,
    cache_dir, collect_whitelisted_dot_entries, compute_posting_csum32,
    hash_root, index_exec, index_file_path, inspect_repo_symlinks,
    is_ignore_name, load_index, lock_file_path, push_cstr,
    rel_has_dot_component, zidx_codec,
    zidx_vfs::{
        self, BuildFlags, BuildMetaCtx, CachedIndexedDirFd, OwnedDirFd,
        PostingsWriter, RawRootDir, RootDirHandle, SeqPostingsReader,
        append_aux_pools, current_vfs_coarse_time, finalize_published_index,
        join_rel, push_bounded_err_path, read_at_full, record_ignore_err_path,
        run_scoped_workers, tmp_artifact_path, to_slash_rel,
        write_identity_incremental,
    },
};

struct RawFileItem {
    dir_idx: u32,
    name_off: u32,
    name_len: u32,
    extra_flags: u32,
    stamp: StatStamp,
}

impl RawFileItem {
    #[inline]
    fn basename<'a>(&self, raw_names: &'a [u8]) -> &'a str {
        let s = self.name_off as usize;
        std::str::from_utf8(&raw_names[s..s + (self.name_len as usize)])
            .unwrap_or("")
    }
}

/// Posting-merge shards. Extraction buckets each chunk's trigrams by shard once, so every merge
/// worker walks only the trigrams it owns.
const MERGE_SHARDS: usize = 16;
const MERGE_SHARD_SHIFT: u32 = 28;

#[inline]
fn shard_of(tri: u32) -> usize {
    (tri.wrapping_mul(0x9E37_79B9) >> MERGE_SHARD_SHIFT) as usize
}

#[derive(Default)]
struct PerFileExtracted {
    include_file: bool,
    flags: u32,
    single_chunk: bool,
    /// Distinct trigrams per chunk, bucketed by [`shard_of`].
    tris: [Vec<u32>; MERGE_SHARDS],
    /// Per-chunk end offsets into each `tris` bucket.
    chunk_ends: Vec<[u32; MERGE_SHARDS]>,
}

impl PerFileExtracted {
    #[inline]
    fn clear(&mut self) {
        self.include_file = false;
        self.flags = 0;
        self.single_chunk = false;
        self.tris.iter_mut().for_each(Vec::clear);
        self.chunk_ends.clear();
    }

    #[inline]
    fn set_always_scan(&mut self) {
        self.clear();
        self.include_file = true;
        self.flags = FILE_FLAG_ALWAYS_SCAN;
    }

    /// For a file read in full whose content rules out filtering it: true until it changes.
    #[inline]
    fn set_always_scan_for_content(&mut self) {
        self.set_always_scan();
        self.flags |= FILE_FLAG_BUNDLE;
    }

    #[inline]
    fn set_empty_single_chunk(&mut self, flags: u32) {
        self.clear();
        self.include_file = true;
        self.flags = flags;
        self.single_chunk = true;
        self.chunk_ends.push([0; MERGE_SHARDS]);
    }
}

struct LocalWalkCollector<'a> {
    dirs: Vec<(String, StatStamp)>,
    files: Vec<(String, StatStamp)>,
    dirs_mu: &'a Mutex<Vec<(String, StatStamp)>>,
    files_mu: &'a Mutex<Vec<(String, StatStamp)>>,
}

impl Drop for LocalWalkCollector<'_> {
    fn drop(&mut self) {
        if !self.dirs.is_empty() {
            self.dirs_mu.lock().unwrap().append(&mut self.dirs);
        }
        if !self.files.is_empty() {
            self.files_mu.lock().unwrap().append(&mut self.files);
        }
    }
}

#[inline(always)]
fn scan_line_tris(
    mut rem: &[u8],
    mut next_sep: impl FnMut(&[u8]) -> Option<usize>,
    mut on_tri: impl FnMut(u32) -> bool,
) {
    while rem.len() >= 3 {
        let (line, rest) = match next_sep(rem) {
            Some(pos) => (&rem[..pos], &rem[pos + 1..]),
            None => (rem, &[][..]),
        };
        rem = rest;
        if line.len() >= 3 {
            let mut roll = (u32::from(line[0]) << 8) | u32::from(line[1]);
            for &b in &line[2..] {
                roll = ((roll << 8) | u32::from(b)) & 0x00ff_ffff;
                if !on_tri(roll) {
                    return;
                }
            }
        }
    }
}

#[inline]
fn for_each_line_tri(win: &[u8], on_tri: impl FnMut(u32) -> bool) {
    if memchr::memchr(b'\r', win).is_none() {
        scan_line_tris(win, |s| memchr::memchr(b'\n', s), on_tri);
    } else {
        scan_line_tris(win, |s| memchr::memchr2(b'\n', b'\r', s), on_tri);
    }
}

/// Text with more distinct trigrams per chunk than this is minified or encoded, not prose or code.
/// Indexing it would lengthen tens of thousands of posting lists to describe one file.
const MAX_CHUNK_TRIGRAMS: usize = 40_000;

/// Chunks up to this long use a table that fits in the L1 cache. No chunk has more trigrams than
/// bytes, which leaves a quarter of its slots free.
const SMALL_TABLE_WINDOW: usize = 3_070;

/// An open-addressing set of the trigrams of one chunk, `N` slots (a power of two) in size.
/// Entries are tagged with the chunk's number, so that starting a new one empties the table.
struct SeenTris<const N: usize> {
    slots: Vec<u32>,
    chunk: u8,
}

impl<const N: usize> SeenTris<N> {
    const fn new() -> Self {
        Self { slots: Vec::new(), chunk: 0 }
    }

    /// Adds the distinct trigrams of `win` to `out`, giving up with `false` once there are more
    /// than `max`. That cap is what keeps slots free, so that probing always ends.
    fn extract(
        &mut self,
        win: &[u8],
        max: usize,
        out: &mut [Vec<u32>; MERGE_SHARDS],
    ) -> bool {
        debug_assert!(max < N);
        self.slots.resize(N, 0);
        self.chunk = self.chunk.wrapping_add(1);
        if self.chunk == 0 {
            self.slots.fill(0);
            self.chunk = 1;
        }
        let slots: &mut [u32; N] =
            self.slots.as_mut_slice().try_into().unwrap();
        let tag = u32::from(self.chunk) << 24;
        let mut distinct = 0usize;
        for_each_line_tri(win, |roll| {
            let stamped = tag | roll;
            let h = roll.wrapping_mul(0x9E37_79B9);
            let mut idx = (h >> 16) as usize & (N - 1);
            loop {
                let cur = slots[idx];
                if cur == stamped {
                    return true;
                }
                if (cur & 0xFF00_0000) != tag {
                    slots[idx] = stamped;
                    distinct += 1;
                    if distinct > max {
                        return false;
                    }
                    out[(h >> MERGE_SHARD_SHIFT) as usize].push(roll);
                    return true;
                }
                idx = (idx + 1) & (N - 1);
            }
        });
        distinct <= max
    }
}

/// Collects the distinct trigrams of one chunk. Returns `false`, leaving `out` incomplete, when
/// there are more than [`MAX_CHUNK_TRIGRAMS`].
fn extract_window_tris_into(
    win: &[u8],
    out: &mut [Vec<u32>; MERGE_SHARDS],
    seen_small: &mut SeenTris<4_096>,
    seen: &mut SeenTris<65_536>,
) -> bool {
    if win.len() <= 96 {
        let (mut small, mut n) = ([0u32; 94], 0usize);
        for_each_line_tri(win, |tri| {
            small[n] = tri;
            n += 1;
            true
        });
        small[..n].sort_unstable();
        let mut prev = u32::MAX;
        for &tri in &small[..n] {
            if tri != prev {
                out[shard_of(tri)].push(tri);
                prev = tri;
            }
        }
        return true;
    }
    // Most chunks repeat most of their trigrams, and every file of a batch holds on to its lists.
    for bucket in out.iter_mut() {
        bucket.reserve((win.len() / (MERGE_SHARDS * 16)).clamp(8, 256));
    }
    if win.len() <= SMALL_TABLE_WINDOW {
        seen_small.extract(win, SMALL_TABLE_WINDOW, out)
    } else {
        seen.extract(win, MAX_CHUNK_TRIGRAMS, out)
    }
}

struct ExtractWorkerState {
    seen_small: SeenTris<4_096>,
    seen: SeenTris<65_536>,
    file_buf: Vec<u8>,
    cstr_scratch: Vec<u8>,
    dir_cache: CachedIndexedDirFd,
}

#[derive(Clone, Copy)]
struct ExtractCtx<'a> {
    canon_root: &'a Path,
    dirs: &'a [(String, StatStamp)],
    dir_flags: &'a [u32],
    raw_names: &'a [u8],
    worker_threads: usize,
}

impl ExtractWorkerState {
    fn new() -> Self {
        Self {
            seen_small: SeenTris::new(),
            seen: SeenTris::new(),
            file_buf: Vec::with_capacity(128 * 1024),
            cstr_scratch: Vec::with_capacity(256),
            dir_cache: CachedIndexedDirFd::new(),
        }
    }

    fn extract_item(
        &mut self,
        root_raw: RawRootDir<'_>,
        ectx: ExtractCtx<'_>,
        item: &RawFileItem,
        out: &mut PerFileExtracted,
    ) {
        out.clear();
        let drel = &ectx.dirs[item.dir_idx as usize].0;
        let follow_only = (ectx.dir_flags[item.dir_idx as usize]
            & DIR_LEN_FLAG_FOLLOW_ONLY)
            != 0;
        if item.stamp.size == 0 {
            if (item.extra_flags & FILE_FLAG_SYMLINK) != 0 || follow_only {
                let bname = item.basename(ectx.raw_names);
                let full = if drel.is_empty() {
                    ectx.canon_root.join(bname)
                } else {
                    zidx_vfs::join_rel(ectx.canon_root, drel).join(bname)
                };
                if zidx_vfs::zero_size_symlink_needs_always_scan(
                    &full,
                    ectx.canon_root,
                ) {
                    out.set_always_scan();
                    return;
                }
            }
            out.set_empty_single_chunk(0);
            return;
        }
        if item.stamp.size > MAX_INDEXED_FILE_SIZE {
            out.set_always_scan();
            return;
        }
        self.cstr_scratch.clear();
        self.cstr_scratch.extend_from_slice(if drel.is_empty() {
            b"."
        } else {
            drel.as_bytes()
        });
        self.cstr_scratch.push(0);
        let Ok(dir_cstr) = CStr::from_bytes_with_nul(&self.cstr_scratch)
        else {
            out.set_always_scan();
            return;
        };
        if self
            .dir_cache
            .open_dir(root_raw, item.dir_idx, dir_cstr, drel, follow_only)
            .is_err()
        {
            if !self.dir_cache.last_err_is_not_found() {
                out.set_always_scan();
            }
            return;
        }

        self.cstr_scratch.clear();
        self.cstr_scratch
            .extend_from_slice(item.basename(ectx.raw_names).as_bytes());
        self.cstr_scratch.push(0);
        let Ok(name_cstr) = CStr::from_bytes_with_nul(&self.cstr_scratch)
        else {
            out.set_always_scan();
            return;
        };
        let (f, _) = match self.dir_cache.open_regular_file(
            name_cstr,
            (item.extra_flags & FILE_FLAG_SYMLINK) != 0,
        ) {
            Ok(Some(pair)) => pair,
            Ok(None) => return,
            Err(e) => {
                if e.kind() != io::ErrorKind::NotFound {
                    out.set_always_scan();
                }
                return;
            }
        };

        let target_len = item.stamp.size as usize;
        // `file_buf` only ever grows, so bytes it already holds are never
        // zeroed again just to be overwritten by the next read.
        if self.file_buf.len() < target_len {
            self.file_buf.resize(target_len, 0);
        }
        let now_before = current_vfs_coarse_time();
        let file_buf = &mut self.file_buf[..target_len];
        let n_read = read_at_full(&f, file_buf, 0).ok();
        let post_ok = StatStamp::from_file(&f) == Some(item.stamp);
        drop(f);
        let coarse_fs_stamp = item.stamp.mtime_nsec % 10_000_000 == 0
            && item.stamp.ctime_nsec % 10_000_000 == 0;
        let ts_racy = |sec: i64, nsec: i64, now_s: i64, now_ns: i64| {
            (sec, nsec) >= (now_s, now_ns)
                || (coarse_fs_stamp && sec >= now_s.saturating_sub(1))
        };
        let racy = now_before.is_some_and(|(now_s, now_ns)| {
            ts_racy(item.stamp.mtime_sec, item.stamp.mtime_nsec, now_s, now_ns)
                || ts_racy(
                    item.stamp.ctime_sec,
                    item.stamp.ctime_nsec,
                    now_s,
                    now_ns,
                )
        });
        if n_read != Some(target_len) || !post_ok || racy {
            out.set_always_scan();
            return;
        }

        // UTF-8/UTF-16 BOM files are stripped or transcoded by `grep-searcher` at query time.
        if file_buf.starts_with(&[0xFF, 0xFE])
            || file_buf.starts_with(&[0xFE, 0xFF])
            || file_buf.starts_with(&[0xEF, 0xBB, 0xBF])
        {
            out.set_always_scan_for_content();
            return;
        }
        // A NUL inside the searcher's first full read rejects the file unseen. Its BOM probe reads
        // 3 bytes first, though, so a line ending there is searched before any NUL is noticed.
        if let Some(nul_pos) = memchr::memchr(0, file_buf) {
            let line_in_bom_probe =
                memchr::memchr(b'\n', &file_buf[..target_len.min(3)])
                    .is_some();
            if nul_pos < 64 * 1024 && !line_in_bom_probe {
                out.set_empty_single_chunk(FILE_FLAG_BINARY_NUL);
            } else {
                out.set_always_scan_for_content();
            }
            return;
        }

        ascii_lowercase_in_place(file_buf);
        out.include_file = true;
        let (mut start, mut chunk_count) = (0usize, 0u32);
        while start < target_len {
            let end = (start + CHUNK_WINDOW + CHUNK_OVERLAP).min(target_len);
            if end - start >= 3 {
                if !extract_window_tris_into(
                    &file_buf[start..end],
                    &mut out.tris,
                    &mut self.seen_small,
                    &mut self.seen,
                ) {
                    out.set_always_scan_for_content();
                    return;
                }
                chunk_count += 1;
                out.chunk_ends
                    .push(std::array::from_fn(|s| out.tris[s].len() as u32));
            }
            if start + CHUNK_WINDOW >= target_len {
                break;
            }
            start += CHUNK_WINDOW;
        }
        out.single_chunk = chunk_count == 1;
    }
}

fn run_batched_extraction<'a>(
    ectx: ExtractCtx<'_>,
    total: usize,
    mut item_at: impl FnMut(usize) -> &'a RawFileItem,
    mut on_extracted: impl FnMut(usize, &'a RawFileItem, &mut PerFileExtracted),
    mut on_batch: impl FnMut(usize, &[PerFileExtracted]),
) -> io::Result<()> {
    if total == 0 {
        return Ok(());
    }
    let root_dir = RootDirHandle::open(ectx.canon_root)?;
    let root_raw = root_dir.raw();
    let cap = BUILD_BATCH_FILES.min(total);
    let mut slots: Vec<PerFileExtracted> =
        (0..cap).map(|_| PerFileExtracted::default()).collect();
    let mut refs: Vec<&'a RawFileItem> = Vec::with_capacity(cap);
    let mut states: Vec<Mutex<ExtractWorkerState>> =
        (0..ectx.worker_threads.max(1))
            .map(|_| Mutex::new(ExtractWorkerState::new()))
            .collect();
    let mut base = 0usize;
    while base < total {
        refs.clear();
        let mut batch_bytes = 0u64;
        while base + refs.len() < total
            && refs.len() < BUILD_BATCH_FILES
            && batch_bytes < 128 << 20
        {
            let it = item_at(base + refs.len());
            if it.stamp.size <= MAX_INDEXED_FILE_SIZE {
                batch_bytes += it.stamp.size;
            }
            refs.push(it);
        }
        let end = base + refs.len();
        let batch_len = refs.len();
        let next_in_batch = AtomicUsize::new(0);
        let slot_refs: Vec<Mutex<&mut PerFileExtracted>> =
            slots[..batch_len].iter_mut().map(Mutex::new).collect();
        let claim =
            if batch_bytes > (batch_len as u64) << 16 { 1 } else { 16 };
        let n_workers =
            ectx.worker_threads.min(batch_len.div_ceil(claim).max(1));
        let next_state = AtomicUsize::new(0);
        run_scoped_workers(n_workers, 256 * 1024, || {
            let mut st = states[next_state.fetch_add(1, Ordering::Relaxed)]
                .lock()
                .unwrap();
            loop {
                let off = next_in_batch.fetch_add(claim, Ordering::Relaxed);
                if off >= batch_len {
                    break;
                }
                for rel_i in off..(off + claim).min(batch_len) {
                    st.extract_item(
                        root_raw,
                        ectx,
                        refs[rel_i],
                        &mut slot_refs[rel_i].lock().unwrap(),
                    );
                }
            }
        });
        drop(slot_refs);
        for (k, &item) in refs.iter().enumerate() {
            on_extracted(base + k, item, &mut slots[k]);
        }
        on_batch(base, &slots[..batch_len]);
        for slot in &mut slots[..batch_len] {
            if slot.tris.iter().map(Vec::capacity).sum::<usize>() > 4 * 1024 {
                *slot = PerFileExtracted::default();
            }
        }
        for st in &mut states {
            let st = st.get_mut().unwrap();
            if st.file_buf.capacity() > 1 << 20 {
                st.file_buf = Vec::new();
            }
        }
        base = end;
    }
    Ok(())
}

#[derive(Clone, Copy)]
enum ReusedRawPlan {
    ExtractFresh,
    ReusedNoChunks { old_fid: u32 },
    ReusedSingleOrMulti { old_fid: u32, old_c0: u32, old_cn: u32 },
    ReusedSuperHead { old_fid: u32, old_cid: u32, count: u32 },
    ReusedSuperTail { old_fid: u32 },
}

struct IncrementalMatch {
    raw_plans: Vec<ReusedRawPlan>,
    changed_raw_indices: Vec<usize>,
}

#[derive(Default)]
struct SuperchunkPacker {
    open_cid: Option<u32>,
    open_dir_idx: u32,
    open_first_fid: u32,
    open_count: u32,
    open_bytes: u64,
}

impl SuperchunkPacker {
    #[inline]
    fn flush(&mut self) {
        self.open_cid = None;
    }

    #[inline]
    fn assign_file_chunks(
        &mut self,
        file_id: u32,
        dir_idx: u32,
        file_size: u64,
        ext: &PerFileExtracted,
        chunk_to_file: &mut Vec<u32>,
        mut on_chunk: impl FnMut(u32, usize),
    ) {
        if ext.chunk_ends.is_empty() {
            self.flush();
            return;
        }
        if ext.single_chunk && file_size <= zidx_codec::SUPERCHUNK_MAX_BYTES {
            if let Some(cid) = self.open_cid
                && self.open_dir_idx == dir_idx
                && file_id == self.open_first_fid + self.open_count
                && self.open_count < zidx_codec::SUPERCHUNK_MAX_FILES
                && self.open_bytes + file_size
                    <= zidx_codec::SUPERCHUNK_MAX_BYTES
            {
                self.open_count += 1;
                self.open_bytes += file_size;
                chunk_to_file[cid as usize] = zidx_codec::pack_chunk_span(
                    self.open_first_fid,
                    self.open_count,
                );
                on_chunk(cid, 0);
                return;
            }
            let cid = chunk_to_file.len() as u32;
            chunk_to_file.push(zidx_codec::pack_chunk_span(file_id, 1));
            *self = Self {
                open_cid: Some(cid),
                open_dir_idx: dir_idx,
                open_first_fid: file_id,
                open_count: 1,
                open_bytes: file_size,
            };
            on_chunk(cid, 0);
        } else if ext.single_chunk {
            self.flush();
            let cid = chunk_to_file.len() as u32;
            chunk_to_file.push(zidx_codec::pack_chunk_span(file_id, 1));
            on_chunk(cid, 0);
        } else {
            self.flush();
            for k in 0..ext.chunk_ends.len() {
                let cid = chunk_to_file.len() as u32;
                chunk_to_file.push(zidx_codec::pack_chunk_span(file_id, 1));
                on_chunk(cid, k);
            }
        }
    }
}

impl PerFileExtracted {
    #[inline]
    fn chunk_tris(&self, k: usize, shard: usize) -> &[u32] {
        let start =
            if k == 0 { 0 } else { self.chunk_ends[k - 1][shard] as usize };
        &self.tris[shard][start..self.chunk_ends[k][shard] as usize]
    }
}

#[inline]
fn append_disk_file(
    disk_files: &mut Vec<DiskFileRec>,
    disk_dirs: &mut [DiskDirRec],
    str_pool: &mut Vec<u8>,
    item: &RawFileItem,
    raw_names: &[u8],
    content_flags: u32,
) -> u32 {
    let file_id = disk_files.len() as u32;
    let d_slot = &mut disk_dirs[item.dir_idx as usize];
    if d_slot.num_files == 0 {
        d_slot.first_file = file_id;
    }
    d_slot.num_files += 1;
    let (name_off, name_len) = push_cstr(str_pool, item.basename(raw_names));
    disk_files.push(DiskFileRec {
        mtime_sec: item.stamp.mtime_sec,
        ctime_sec: item.stamp.ctime_sec,
        size: item.stamp.size,
        ino: item.stamp.ino,
        name_off,
        name_len,
        dir_idx: item.dir_idx,
        flags: content_flags | item.extra_flags,
        mtime_nsec: item.stamp.mtime_nsec as u32,
        ctime_nsec: item.stamp.ctime_nsec as u32,
    });
    file_id
}

fn visit_paired_old_new_files(
    old_idx: &LoadedIndex,
    dirs: &[(String, StatStamp)],
    grouped_raw: &[RawFileItem],
    raw_names: &[u8],
    check_monotonic: bool,
    mut on_pair: impl FnMut(usize, usize, &DiskFileRec, &RawFileItem),
) -> Option<()> {
    if !old_idx.verify_all_meta_blocks() {
        return None;
    }
    let (old_dirs, old_files) = (old_idx.dirs(), old_idx.try_files()?);
    if old_files.len() < 64 {
        return None;
    }
    let (mut oi, mut ni) = (0usize, 0usize);
    let mut prev_old_key: Option<(&str, &str)> = None;
    while ni < grouped_raw.len() && oi < old_files.len() {
        let of = &old_files[oi];
        let od = old_dirs.get(of.dir_idx as usize)?;
        let old_key = (
            old_idx.str_at(od.rel_off, od.rel_len())?,
            old_idx.str_at(of.name_off, of.name_len)?,
        );
        if check_monotonic && prev_old_key.is_some_and(|pk| old_key < pk) {
            return None;
        }
        let item = &grouped_raw[ni];
        let new_key =
            (dirs[item.dir_idx as usize].0.as_str(), item.basename(raw_names));
        match new_key.cmp(&old_key) {
            std::cmp::Ordering::Less => ni += 1,
            std::cmp::Ordering::Greater => {
                prev_old_key = Some(old_key);
                oi += 1;
            }
            std::cmp::Ordering::Equal => {
                on_pair(ni, oi, of, item);
                prev_old_key = Some(old_key);
                ni += 1;
                oi += 1;
            }
        }
    }
    Some(())
}

#[inline]
fn dirc_entry_matches(
    e: &zidx_codec::GitDircEntry,
    idx_ts: (u32, u32),
    mtime: (u32, u32),
    ctime: (u32, u32),
    size: u32,
    ino: u32,
) -> bool {
    e.ino != 0
        && (e.mtime_sec, e.mtime_nsec) < idx_ts
        && (e.ctime_sec, e.ctime_nsec) < idx_ts
        && (e.mtime_sec, e.mtime_nsec) == mtime
        && (e.ctime_sec, e.ctime_nsec) == ctime
        && e.size == size
        && e.ino == ino
}

fn visit_unique_dirc_entries(
    git_index: &Path,
    num_raw: usize,
    find_raw_idx: impl Fn(&str) -> Option<usize>,
    mut on_entry: impl FnMut(usize, bool, (u32, u32), zidx_codec::GitDircEntry),
) -> Option<()> {
    let (bytes, st) =
        zidx_codec::read_bounded_owner_regular_bytes(git_index, 256 << 20)?;
    let ts = (st.mtime_sec as u32, st.mtime_nsec as u32);
    let mut seen = vec![false; num_raw];
    zidx_codec::visit_git_dirc_entries(&bytes, |rel, ent| {
        if let Some(ni) = find_raw_idx(rel) {
            on_entry(ni, std::mem::replace(&mut seen[ni], true), ts, ent);
        }
    })
    .then_some(())
}

/// Stream-matches both `.git/index` (`DIRC`) files sequentially without building path arenas.
fn compute_worktree_dirc_reusable(
    old_idx: &LoadedIndex,
    dirs: &[(String, StatStamp)],
    grouped_raw: &[RawFileItem],
    raw_names: &[u8],
    wt_paths: &zidx_codec::WorktreeGitPaths,
) -> Option<Vec<bool>> {
    let mut pair_old_fid = vec![u32::MAX; grouped_raw.len()];
    visit_paired_old_new_files(
        old_idx,
        dirs,
        grouped_raw,
        raw_names,
        false,
        |ni, oi, of, item| {
            if (of.flags & (FILE_FLAG_SYMLINK | FILE_FLAG_ALWAYS_SCAN)) == 0
                && (item.extra_flags & FILE_FLAG_SYMLINK) == 0
                && of.size == item.stamp.size
                && of.size < (u32::MAX as u64)
            {
                pair_old_fid[ni] = oi as u32;
            }
        },
    )?;
    let old_files = old_idx.try_files()?;
    let find_raw_idx = |rel: &str| -> Option<usize> {
        let (drel, bname) = rel.rsplit_once('/').unwrap_or(("", rel));
        let di =
            dirs.binary_search_by(|(d, _)| d.as_str().cmp(drel)).ok()? as u32;
        grouped_raw
            .binary_search_by(|it| {
                it.dir_idx
                    .cmp(&di)
                    .then_with(|| it.basename(raw_names).cmp(bname))
            })
            .ok()
    };

    let mut main_oids = vec![[0u8; 20]; grouped_raw.len()];
    visit_unique_dirc_entries(
        &wt_paths.main_git_index,
        grouped_raw.len(),
        find_raw_idx,
        |ni, dup, ts, me| {
            if dup {
                main_oids[ni] = [0u8; 20];
                return;
            }
            let oi = pair_old_fid[ni];
            if oi != u32::MAX && me.oid != [0u8; 20] {
                let of = &old_files[oi as usize];
                if dirc_entry_matches(
                    &me,
                    ts,
                    (of.mtime_sec as u32, of.mtime_nsec),
                    (of.ctime_sec as u32, of.ctime_nsec),
                    of.size as u32,
                    of.ino as u32,
                ) {
                    main_oids[ni] = me.oid;
                }
            }
        },
    )?;
    drop(pair_old_fid);

    let mut dirc_reusable = vec![false; grouped_raw.len()];
    visit_unique_dirc_entries(
        &wt_paths.wt_git_index,
        grouped_raw.len(),
        find_raw_idx,
        |ni, dup, ts, we| {
            if dup {
                dirc_reusable[ni] = false;
                return;
            }
            let want_oid = main_oids[ni];
            let st = &grouped_raw[ni].stamp;
            if want_oid != [0u8; 20]
                && we.oid == want_oid
                && dirc_entry_matches(
                    &we,
                    ts,
                    (st.mtime_sec as u32, st.mtime_nsec as u32),
                    (st.ctime_sec as u32, st.ctime_nsec as u32),
                    st.size as u32,
                    st.ino as u32,
                )
            {
                dirc_reusable[ni] = true;
            }
        },
    )?;
    Some(dirc_reusable)
}

#[cfg_attr(
    target_os = "linux",
    unsafe(link_section = ".text.unlikely.zrg_idx_build")
)]
#[inline(never)]
fn try_match_incremental(
    old_idx: &LoadedIndex,
    dirs: &[(String, StatStamp)],
    grouped_raw: &[RawFileItem],
    raw_names: &[u8],
    dirc_reusable: Option<&[bool]>,
) -> Option<IncrementalMatch> {
    let old_files_len = old_idx.hdr.num_files as usize;
    let mut reused_old_fid = vec![u32::MAX; grouped_raw.len()];
    let mut old_to_new_raw = vec![u32::MAX; old_files_len];
    let mut matched_files = 0usize;
    visit_paired_old_new_files(
        old_idx,
        dirs,
        grouped_raw,
        raw_names,
        true,
        |ni, oi, of, item| {
            if dirc_reusable.map_or_else(
                || of.matches_stamp(&item.stamp, item.extra_flags),
                |dirc| dirc[ni],
            ) {
                reused_old_fid[ni] = oi as u32;
                old_to_new_raw[oi] = ni as u32;
                matched_files += 1;
            }
        },
    )?;
    let old_files = old_idx.try_files()?;
    if matched_files < old_files.len() / 2 {
        return None;
    }
    let old_c2f = old_idx.try_chunk_to_file()?;

    let mut raw_plans = vec![ReusedRawPlan::ExtractFresh; grouped_raw.len()];
    let mut old_had_chunk = vec![false; old_files.len()];
    let (mut ci, mut prev_fid) = (0usize, 0usize);
    while ci < old_c2f.len() {
        let (fid, count) = zidx_codec::unpack_chunk_span(old_c2f[ci]);
        if fid >= old_files.len()
            || fid + count > old_files.len()
            || fid < prev_fid
        {
            return None;
        }
        prev_fid = fid;
        old_had_chunk[fid..fid + count].fill(true);
        if count == 1 {
            let start_ci = ci as u32;
            while ci < old_c2f.len()
                && zidx_codec::unpack_chunk_span(old_c2f[ci]) == (fid, 1)
            {
                ci += 1;
            }
            let raw_idx = old_to_new_raw[fid];
            if raw_idx != u32::MAX {
                raw_plans[raw_idx as usize] =
                    ReusedRawPlan::ReusedSingleOrMulti {
                        old_fid: fid as u32,
                        old_c0: start_ci,
                        old_cn: (ci as u32) - start_ci,
                    };
            }
        } else {
            let ni0 = old_to_new_raw[fid];
            let ni0_u = ni0 as usize;
            let intact = ni0 != u32::MAX
                && ni0_u + count <= grouped_raw.len()
                && (1..count).all(|k| {
                    old_to_new_raw[fid + k] == ni0 + (k as u32)
                        && grouped_raw[ni0_u + k].dir_idx
                            == grouped_raw[ni0_u].dir_idx
                        && reused_old_fid[ni0_u + k] == (fid + k) as u32
                });
            if intact {
                raw_plans[ni0_u] = ReusedRawPlan::ReusedSuperHead {
                    old_fid: fid as u32,
                    old_cid: ci as u32,
                    count: count as u32,
                };
                for k in 1..count {
                    raw_plans[ni0_u + k] = ReusedRawPlan::ReusedSuperTail {
                        old_fid: (fid + k) as u32,
                    };
                }
            }
            ci += 1;
        }
    }

    for (ni_idx, &ofid) in reused_old_fid.iter().enumerate() {
        if ofid == u32::MAX
            || !matches!(raw_plans[ni_idx], ReusedRawPlan::ExtractFresh)
        {
            continue;
        }
        let of = &old_files[ofid as usize];
        let is_always_scan = (of.flags & FILE_FLAG_ALWAYS_SCAN) != 0;
        let reuse_empty = (of.flags & FILE_FLAG_BINARY_NUL) != 0
            || (!is_always_scan
                && (of.size < 3
                    || ((of.flags & FILE_FLAG_SYMLINK) != 0
                        && !old_had_chunk[ofid as usize])))
            || (of.flags & FILE_FLAG_BUNDLE) != 0
            || of.size > MAX_INDEXED_FILE_SIZE;
        if reuse_empty {
            raw_plans[ni_idx] =
                ReusedRawPlan::ReusedNoChunks { old_fid: ofid };
        }
    }

    let changed_raw_indices: Vec<usize> = raw_plans
        .iter()
        .enumerate()
        .filter_map(|(i, p)| {
            matches!(p, ReusedRawPlan::ExtractFresh).then_some(i)
        })
        .collect();
    (changed_raw_indices.len() <= grouped_raw.len() / 2)
        .then_some(IncrementalMatch { raw_plans, changed_raw_indices })
}

/// Per-directory readdir scan results; worker slices are merged with [`DirScan::absorb`].
#[derive(Default)]
struct DirScan {
    ig: Vec<(String, bool, StatStamp)>,
    sd: Vec<String>,
    cand: Vec<(String, bool)>,
    sym_parents: Vec<String>,
    mut_dirs: HashSet<String>,
    err_paths: Vec<PathBuf>,
    non_utf8: bool,
    walk_err: bool,
}

/// Rescans directories for entries the ignore walk skipped; regular files already in
/// `walked_files` are never collected as skip candidates.
fn scan_dir_slice(
    canon_root: &Path,
    dir_slice: &[(String, StatStamp)],
    follow_dir_meta: bool,
    visited_dirs_set: &HashSet<String>,
    walked_files: &HashSet<&str, FxBuildHasher>,
    observed_ignores: &HashMap<PathBuf, Option<u64>>,
) -> DirScan {
    let mut out = DirScan::default();
    let mut child_rel = String::with_capacity(128);
    for (drel, walk_stamp) in dir_slice {
        let abs_dir = join_rel(canon_root, drel);
        let allow_sym = follow_dir_meta || drel.is_empty();
        let dir_guard = match OwnedDirFd::open_strict_dir(&abs_dir, allow_sym)
        {
            Ok(g) => g,
            Err(e)
                if e.kind() == io::ErrorKind::NotFound
                    || (!follow_dir_meta
                        && (e.kind() == io::ErrorKind::NotADirectory
                            || zidx_vfs::is_eloop_err(&e))) =>
            {
                out.mut_dirs.insert(drel.clone());
                continue;
            }
            Err(_) => {
                out.walk_err = true;
                if out.err_paths.len() < 64 {
                    out.err_paths.push(abs_dir);
                }
                continue;
            }
        };
        let (mut dir_has_symlink, mut dir_had_err) = (false, false);
        let (mut dir_sd, mut dir_cand) = (Vec::new(), Vec::new());
        let iter_res = dir_guard.for_each_entry(|name_res, kind| {
            let Ok(name_str) = name_res else {
                out.non_utf8 = true;
                dir_had_err = true;
                return std::ops::ControlFlow::Continue::<()>(());
            };
            if name_str == ".git" {
                if drel.is_empty() {
                    return std::ops::ControlFlow::Continue(());
                }
                zidx_codec::collect_nested_git_rel_ignores(
                    canon_root,
                    &abs_dir,
                    drel,
                    &mut out.ig,
                );
            }
            child_rel.clear();
            if !drel.is_empty() {
                child_rel.push_str(drel);
                child_rel.push('/');
            }
            child_rel.push_str(name_str);
            if is_ignore_name(name_str)
                && matches!(
                    kind,
                    zidx_vfs::DirEntryKind::Regular
                        | zidx_vfs::DirEntryKind::Symlink
                )
                && zidx_codec::is_clean_zidx_rel(&child_rel)
            {
                let child_abs = abs_dir.join(name_str);
                if let Some(tm_st) = StatStamp::from_regular_path(&child_abs) {
                    let applied = follow_dir_meta
                        || matches!(
                            observed_ignores.get(&child_abs),
                            Some(Some(_))
                        );
                    let st = if applied
                        || ignore::gitignore::open_safe_ignore_file(&child_abs)
                            .is_err()
                    {
                        tm_st
                    } else {
                        StatStamp::STALE
                    };
                    out.ig.push((child_rel.clone(), true, st));
                }
            }
            match kind {
                zidx_vfs::DirEntryKind::Symlink => {
                    dir_has_symlink = true;
                    dir_cand.push((child_rel.clone(), true));
                }
                zidx_vfs::DirEntryKind::Dir => {
                    if !visited_dirs_set.contains(child_rel.as_str()) {
                        dir_sd.push(child_rel.clone());
                    }
                }
                zidx_vfs::DirEntryKind::Regular => {
                    if !walked_files.contains(child_rel.as_str()) {
                        dir_cand.push((child_rel.clone(), false));
                    }
                }
                zidx_vfs::DirEntryKind::Other => {}
            }
            std::ops::ControlFlow::Continue(())
        });
        if let Err(e) = iter_res {
            if e.kind() == io::ErrorKind::NotFound {
                out.mut_dirs.insert(drel.clone());
            } else {
                out.walk_err = true;
                dir_had_err = true;
            }
        }
        if dir_had_err && out.err_paths.len() < 64 {
            out.err_paths.push(abs_dir);
        }
        if dir_has_symlink {
            out.sym_parents.push(drel.clone());
        }
        if walk_stamp.ino != 0
            && !dir_had_err
            && dir_guard.matches_dir_stamp(walk_stamp, allow_sym)
        {
            out.sd.extend(dir_sd);
            out.cand.extend(dir_cand);
        } else {
            out.sd.extend(dir_sd.into_iter().filter(|s| s.ends_with("/.git")));
            out.cand.extend(
                dir_cand.into_iter().filter(|(s, _)| s.ends_with("/.git")),
            );
            out.mut_dirs.insert(drel.clone());
        }
    }
    out
}

impl DirScan {
    fn absorb(
        &mut self,
        part: DirScan,
        include_sym_parents: bool,
        keep_sd: impl Fn(&str) -> bool,
    ) {
        self.ig.extend(part.ig);
        self.sd.extend(part.sd.into_iter().filter(|d| keep_sd(d)));
        self.cand.extend(part.cand);
        if include_sym_parents {
            self.sym_parents.extend(part.sym_parents);
        }
        self.mut_dirs.extend(part.mut_dirs);
        for ep in part.err_paths {
            if self.err_paths.len() < 64 && !self.err_paths.contains(&ep) {
                self.err_paths.push(ep);
            }
        }
        self.non_utf8 |= part.non_utf8;
        self.walk_err |= part.walk_err;
    }

    fn sort_dedup_ignores(&mut self) {
        self.ig
            .sort_by(|a, b| a.0.cmp(&b.0).then_with(|| b.2.ino.cmp(&a.2.ino)));
        self.ig.dedup_by(|a, b| a.0 == b.0);
    }

    fn poison_git_exclude(&mut self) {
        self.ig.push((".git/info/exclude".to_owned(), true, StatStamp::STALE));
        self.sort_dedup_ignores();
    }
}

fn run_dir_scan(
    canon_root: &Path,
    dirs: &[(String, StatStamp)],
    worker_threads: usize,
    visited_dirs_set: &HashSet<String>,
    walked_files: &HashSet<&str, FxBuildHasher>,
    observed_ignores: &HashMap<PathBuf, Option<u64>>,
    scan: &mut DirScan,
) {
    if dirs.len() < 128 || worker_threads <= 1 {
        let part = scan_dir_slice(
            canon_root,
            dirs,
            false,
            visited_dirs_set,
            walked_files,
            observed_ignores,
        );
        scan.absorb(part, true, |_| true);
        return;
    }
    let d_workers = worker_threads.min(8).min(dirs.len().div_ceil(32).max(1));
    let chunks: Vec<&[(String, StatStamp)]> =
        dirs.chunks(dirs.len().div_ceil(d_workers)).collect();
    let slots: Vec<Mutex<DirScan>> =
        (0..chunks.len()).map(|_| Mutex::new(DirScan::default())).collect();
    let next_c = AtomicUsize::new(0);
    run_scoped_workers(chunks.len(), 256 * 1024, || {
        loop {
            let ci = next_c.fetch_add(1, Ordering::Relaxed);
            if ci >= chunks.len() {
                break;
            }
            *slots[ci].lock().unwrap() = scan_dir_slice(
                canon_root,
                chunks[ci],
                false,
                visited_dirs_set,
                walked_files,
                observed_ignores,
            );
        }
    });
    for sl in slots {
        scan.absorb(sl.into_inner().unwrap(), true, |_| true);
    }
}

struct WalkedRepoEntries {
    dirs: Vec<(String, StatStamp)>,
    raw_files: Vec<(String, StatStamp)>,
    observed_ignores: HashMap<PathBuf, Option<u64>>,
    err_paths: Vec<PathBuf>,
    root_git_changed: bool,
    saw_nested_git: bool,
    saw_non_utf8: bool,
    saw_walk_errors: bool,
}

fn walk_repo_entries(
    canon_root: &Path,
    worker_threads: usize,
) -> WalkedRepoEntries {
    let saw_nested_git = Arc::new(AtomicBool::new(false));
    let saw_nested_flt = Arc::clone(&saw_nested_git);
    let saw_non_utf8 = AtomicBool::new(false);
    let saw_walk_errors = AtomicBool::new(false);

    let mut wb = index_exec::build_repo_ignore_walk(canon_root, false, false);
    wb.threads(worker_threads);
    wb.filter_entry(move |dent| {
        if dent.depth() >= 1 && dent.file_name() == OsStr::new(".git") {
            if dent.depth() >= 2 {
                saw_nested_flt.store(true, Ordering::Relaxed);
            }
            return false;
        }
        true
    });

    let dirs_mu: Mutex<Vec<(String, StatStamp)>> = Mutex::new(Vec::new());
    let files_mu: Mutex<Vec<(String, StatStamp)>> = Mutex::new(Vec::new());
    let err_paths_mu: Mutex<Vec<PathBuf>> = Mutex::new(Vec::new());
    let (err_ref, non_utf8_ref, walk_err_ref) =
        (&err_paths_mu, &saw_non_utf8, &saw_walk_errors);

    let root_git_before =
        StatStamp::from_path(&canon_root.join(".git"), false).ok();
    let ig_obs_guard = ignore::gitignore::WalkIgnoreObserverGuard::start();
    wb.build_parallel().run(|| {
        let mut local = LocalWalkCollector {
            dirs: Vec::with_capacity(64),
            files: Vec::with_capacity(1024),
            dirs_mu: &dirs_mu,
            files_mu: &files_mu,
        };
        Box::new(move |res| {
            let dent = match res {
                Ok(d) => d,
                Err(ref err) => {
                    walk_err_ref.store(true, Ordering::Relaxed);
                    record_ignore_err_path(err_ref, err);
                    return WalkState::Continue;
                }
            };
            let Some(ft) = dent.file_type() else {
                return WalkState::Continue;
            };
            let path = dent.path();
            let Ok(rel) = path.strip_prefix(canon_root) else {
                return WalkState::Continue;
            };
            let Some(rel_str) = to_slash_rel(rel) else {
                non_utf8_ref.store(true, Ordering::Relaxed);
                for anc in path.ancestors().skip(1) {
                    if anc.starts_with(canon_root) && anc.to_str().is_some() {
                        push_bounded_err_path(err_ref, anc);
                        break;
                    }
                }
                return WalkState::Continue;
            };
            let stamp = match StatStamp::from_path(path, false) {
                Ok(s) => s,
                Err(e) => {
                    if e.kind() != io::ErrorKind::NotFound {
                        walk_err_ref.store(true, Ordering::Relaxed);
                        push_bounded_err_path(err_ref, path);
                        if let Some(par) = path.parent() {
                            push_bounded_err_path(err_ref, par);
                        }
                    }
                    return WalkState::Continue;
                }
            };
            if ft.is_dir() {
                local.dirs.push((rel_str.into_owned(), stamp));
            } else if ft.is_file() {
                local.files.push((rel_str.into_owned(), stamp));
            }
            WalkState::Continue
        })
    });

    let observed_ignores = ig_obs_guard.snapshot();
    drop(ig_obs_guard);
    let root_git_changed =
        StatStamp::from_path(&canon_root.join(".git"), false).ok()
            != root_git_before;

    let mut dirs = dirs_mu.into_inner().unwrap();
    let raw_files = files_mu.into_inner().unwrap();
    let mut known_dir_names: HashSet<String> =
        dirs.iter().map(|(d, _)| d.clone()).collect();
    for (rel_path, _) in &raw_files {
        let par = rel_path.rsplit_once('/').map_or("", |(p, _)| p);
        if known_dir_names.insert(par.to_owned()) {
            dirs.push((par.to_owned(), StatStamp::STALE));
        }
    }
    dirs.sort_by(|a, b| a.0.cmp(&b.0));
    dirs.dedup_by(|a, b| a.0 == b.0);

    WalkedRepoEntries {
        dirs,
        raw_files,
        observed_ignores,
        err_paths: err_paths_mu.into_inner().unwrap(),
        root_git_changed,
        saw_nested_git: saw_nested_git.load(Ordering::Relaxed),
        saw_non_utf8: saw_non_utf8.load(Ordering::Relaxed),
        saw_walk_errors: saw_walk_errors.load(Ordering::Relaxed),
    }
}

struct PreparedRepoScan {
    dirs: Vec<(String, StatStamp)>,
    dir_flags: Vec<u32>,
    grouped_raw: Vec<RawFileItem>,
    raw_names: Vec<u8>,
    ignore_files: Vec<(String, bool, StatStamp)>,
    skipped_dirs: Vec<String>,
    skipped_files: Vec<String>,
    err_paths: Vec<PathBuf>,
    flags: BuildFlags,
}

fn prepare_repo_scan(
    canon_root: &Path,
    worker_threads: usize,
) -> PreparedRepoScan {
    let canon_root_cow = zidx_vfs::clean_verbatim_path(canon_root);
    let canon_root = canon_root_cow.as_ref();
    let pre_walk_root_ext_hash =
        zidx_codec::compute_external_ignore_hash(canon_root);
    let mut ext_ignore_hash = pre_walk_root_ext_hash;
    let mut walked = walk_repo_entries(canon_root, worker_threads);

    let visited_dirs_set: HashSet<String> =
        walked.dirs.iter().map(|(d, _)| d.clone()).collect();
    let mut scan = DirScan::default();
    match StatStamp::from_regular_path(&join_rel(
        canon_root,
        ".git/info/exclude",
    )) {
        Some(st) => scan.ig.push((".git/info/exclude".to_owned(), true, st)),
        None => scan.ig.push((
            ".git/info/exclude".to_owned(),
            false,
            StatStamp::ZERO,
        )),
    }
    if walked.root_git_changed {
        scan.mut_dirs.insert(String::new());
    }

    let walked_files: HashSet<&str, FxBuildHasher> =
        walked.raw_files.iter().map(|(p, _)| p.as_str()).collect();
    run_dir_scan(
        canon_root,
        &walked.dirs,
        worker_threads,
        &visited_dirs_set,
        &walked_files,
        &walked.observed_ignores,
        &mut scan,
    );
    if walked.root_git_changed
        || zidx_codec::did_observed_ignores_race(&walked.observed_ignores)
    {
        scan.poison_git_exclude();
    } else {
        scan.sort_dedup_ignores();
    }

    let sym_outcome = inspect_repo_symlinks(canon_root, &scan.sym_parents);
    walked.saw_nested_git |= sym_outcome.saw_nested_git;
    let follow_ready = sym_outcome.unsafe_parent_dirs.is_empty()
        && sym_outcome.unsafe_symlink_dirs.is_empty();

    let mut follow_only_dir_set: HashSet<String> = HashSet::new();
    let mut follow_unsafe_dir_set: HashSet<String> =
        sym_outcome.unsafe_parent_dirs;
    let mut extra_sym_dirs: Vec<(String, StatStamp)> = Vec::new();
    for (sd_rel, sd_st) in sym_outcome.sym_dirs {
        if !visited_dirs_set.contains(sd_rel.as_str()) {
            follow_only_dir_set.insert(sd_rel.clone());
            extra_sym_dirs.push((sd_rel.clone(), sd_st));
            walked.dirs.push((sd_rel, sd_st));
        }
    }
    if !extra_sym_dirs.is_empty() {
        let part = scan_dir_slice(
            canon_root,
            &extra_sym_dirs,
            true,
            &visited_dirs_set,
            &walked_files,
            &walked.observed_ignores,
        );
        scan.absorb(part, false, |d| !follow_only_dir_set.contains(d));
        scan.sort_dedup_ignores();
    }

    let nested_drels = zidx_codec::extract_nested_git_drels(
        scan.ig.iter().map(|(s, _, _)| s.as_str()),
    );
    if !nested_drels.is_empty() {
        walked.saw_nested_git = true;
        ext_ignore_hash = zidx_codec::mix_nested_external_ignores(
            ext_ignore_hash,
            canon_root,
            &nested_drels,
        );
    }
    if zidx_codec::compute_external_ignore_hash(canon_root)
        != pre_walk_root_ext_hash
        || zidx_codec::did_observed_ignores_race(&walked.observed_ignores)
    {
        scan.poison_git_exclude();
    }

    drop(walked_files);
    let (mut dirs, raw_files, mut sym_files) =
        (walked.dirs, walked.raw_files, Vec::new());
    for (usd_rel, usd_st) in sym_outcome.unsafe_symlink_dirs {
        follow_unsafe_dir_set.insert(usd_rel.clone());
        if !visited_dirs_set.contains(usd_rel.as_str()) {
            follow_only_dir_set.insert(usd_rel.clone());
            dirs.push((usd_rel, usd_st));
        }
    }
    for (srel, sst) in sym_outcome.sym_files {
        let parent_str = srel.rsplit_once('/').map_or("", |(p, _)| p);
        if !visited_dirs_set.contains(parent_str)
            && !follow_only_dir_set.contains(parent_str)
            && let Ok(pst) =
                StatStamp::from_path(&join_rel(canon_root, parent_str), true)
        {
            follow_only_dir_set.insert(parent_str.to_owned());
            dirs.push((parent_str.to_owned(), pst));
        }
        sym_files.push((srel, sst));
    }
    dirs.sort_by(|a, b| a.0.cmp(&b.0));
    dirs.dedup_by(|a, b| a.0 == b.0);

    let (wl_dot_dirs, wl_dot_files) = collect_whitelisted_dot_entries(
        canon_root,
        &dirs,
        raw_files.iter().chain(&sym_files).map(|(p, _)| p.as_str()),
        !scan.sym_parents.is_empty(),
    );
    let dir_flags: Vec<u32> = dirs
        .iter()
        .map(|(drel, _)| {
            let hid = rel_has_dot_component(drel)
                && !wl_dot_dirs.contains(drel.as_str());
            (if hid { DIR_LEN_FLAG_HIDDEN_DEFAULT } else { 0 })
                | (if follow_only_dir_set.contains(drel.as_str()) {
                    DIR_LEN_FLAG_FOLLOW_ONLY
                } else {
                    0
                })
                | (if follow_unsafe_dir_set.contains(drel.as_str()) {
                    DIR_LEN_FLAG_FOLLOW_UNSAFE
                } else {
                    0
                })
        })
        .collect();
    let dir_index_map: HashMap<&str, u32> = dirs
        .iter()
        .enumerate()
        .map(|(i, (drel, _))| (drel.as_str(), i as u32))
        .collect();

    let num_files = raw_files.len() + sym_files.len();
    let mut raw_names: Vec<u8> =
        Vec::with_capacity(num_files.saturating_mul(16));
    let mut grouped_raw: Vec<RawFileItem> = Vec::with_capacity(num_files);
    let tagged =
        |sym: bool| move |(rel, st): (String, StatStamp)| (rel, st, sym);
    for (rel_path, stamp, is_symlink) in raw_files
        .into_iter()
        .map(tagged(false))
        .chain(sym_files.into_iter().map(tagged(true)))
    {
        let (parent_str, base_str) =
            rel_path.rsplit_once('/').unwrap_or(("", rel_path.as_str()));
        let Some(&dir_idx) = dir_index_map.get(parent_str) else { continue };
        let file_hidden = rel_has_dot_component(&rel_path)
            && !wl_dot_files.contains(rel_path.as_str());
        let dir_hid =
            (dir_flags[dir_idx as usize] & DIR_LEN_FLAG_HIDDEN_DEFAULT) != 0;
        let extra_flags =
            (if file_hidden { FILE_FLAG_HIDDEN_DEFAULT } else { 0 })
                | (if dir_hid { FILE_FLAG_IN_HIDDEN_DIR } else { 0 })
                | match (is_symlink, stamp.multi_hardlink) {
                    (true, _) => FILE_FLAG_SYMLINK,
                    (false, true) => FILE_FLAG_MULTI_HARDLINK,
                    (false, false) => 0,
                };
        let name_off = raw_names.len() as u32;
        raw_names.extend_from_slice(base_str.as_bytes());
        grouped_raw.push(RawFileItem {
            dir_idx,
            name_off,
            name_len: base_str.len() as u32,
            extra_flags,
            stamp,
        });
    }
    grouped_raw.sort_by(|a, b| {
        a.dir_idx
            .cmp(&b.dir_idx)
            .then_with(|| a.basename(&raw_names).cmp(b.basename(&raw_names)))
    });
    grouped_raw.dedup_by(|a, b| {
        a.dir_idx == b.dir_idx
            && a.basename(&raw_names) == b.basename(&raw_names)
    });

    let (mut cand_sf, mut sym_sf, mut sym_sd) =
        (Vec::new(), Vec::new(), Vec::new());
    for (crel, is_sym) in scan.cand {
        if dir_index_map.contains_key(crel.as_str()) {
            continue;
        }
        let (cpar, cbase) =
            crel.rsplit_once('/').unwrap_or(("", crel.as_str()));
        if let Some(&cdi) = dir_index_map.get(cpar)
            && grouped_raw
                .binary_search_by(|it| {
                    it.dir_idx
                        .cmp(&cdi)
                        .then_with(|| it.basename(&raw_names).cmp(cbase))
                })
                .is_ok()
        {
            continue;
        }
        if !is_sym {
            cand_sf.push(crel);
        } else {
            let full = canon_root.join(&crel);
            let par = crel.rsplit_once('/').map_or("", |(p, _)| p);
            match fs::symlink_metadata(&full) {
                Ok(sm) if !sm.file_type().is_symlink() => {
                    // Symlink was replaced by a real entry mid-build: never freeze it as skipped.
                    scan.mut_dirs.insert(par.to_owned());
                }
                Ok(_) => {
                    if !scan.mut_dirs.contains(par) {
                        match fs::metadata(&full) {
                            Ok(m) if m.is_file() => sym_sf.push(crel),
                            Ok(m) if m.is_dir() => sym_sd.push(crel),
                            Err(_) => sym_sd.push(crel),
                            _ => {}
                        }
                    }
                }
                Err(_) => {}
            }
        }
    }
    drop(dir_index_map);

    let (mut skipped_dirs, mut skipped_files, late_parents) =
        index_exec::verify_genuinely_ignored_candidates(
            canon_root,
            scan.sd,
            cand_sf,
            &follow_only_dir_set,
        );
    skipped_dirs.extend(sym_sd);
    skipped_files.extend(sym_sf);
    scan.mut_dirs.extend(late_parents);
    skipped_dirs.sort();
    skipped_dirs.dedup();
    skipped_files.sort();
    skipped_files.dedup();

    for (drel, dstamp) in &mut dirs {
        if scan.mut_dirs.contains(drel.as_str()) {
            *dstamp = StatStamp::STALE;
        }
    }
    let mut err_paths = walked.err_paths;
    for ep in scan.err_paths {
        if err_paths.len() < 64 && !err_paths.contains(&ep) {
            err_paths.push(ep);
        }
    }

    PreparedRepoScan {
        dirs,
        dir_flags,
        grouped_raw,
        raw_names,
        ignore_files: scan.ig,
        skipped_dirs,
        skipped_files,
        err_paths,
        flags: BuildFlags {
            follow_ready,
            saw_nested_git: walked.saw_nested_git,
            saw_non_utf8: walked.saw_non_utf8 || scan.non_utf8,
            saw_walk_errors: walked.saw_walk_errors || scan.walk_err,
            ext_ignore_hash,
        },
    }
}

pub(crate) fn build_index_for_root(
    canon_root: &Path,
    threads: usize,
) -> anyhow::Result<()> {
    build_index_for_root_opts(canon_root, threads, false)
}

#[cfg_attr(
    target_os = "linux",
    unsafe(link_section = ".text.unlikely.zrg_idx_build")
)]
#[inline(never)]
pub(crate) fn build_index_for_root_opts(
    canon_root: &Path,
    threads: usize,
    wait_lock: bool,
) -> anyhow::Result<()> {
    let canon_root_cow = zidx_vfs::clean_verbatim_path(canon_root);
    let canon_root = canon_root_cow.as_ref();
    if !canon_root.is_dir()
        || zidx_vfs::is_pseudo_fs_root(canon_root)
        || (std::env::var_os("ZRG_CACHE_DIR").is_none()
            && crate::safety_guard::is_umbrella_dir(canon_root))
    {
        return Ok(());
    }
    let dir = cache_dir();
    super::ensure_private_cache_dir(&dir)?;

    let Some(_lock_file) = zidx_vfs::acquire_or_adopt_flock(
        &lock_file_path(canon_root),
        wait_lock,
    )?
    else {
        return Ok(());
    };

    let worker_threads = threads.clamp(1, MERGE_SHARDS);
    let prep = prepare_repo_scan(canon_root, worker_threads);

    let num_raw = prep.grouped_raw.len();
    if num_raw > super::MAX_INDEXED_REPO_FILES
        || prep.raw_names.len() > (super::MAX_ZIDX_META_LEN as usize) / 2
    {
        return Ok(());
    }
    let mut str_pool: Vec<u8> = Vec::with_capacity(num_raw * 18 + 4096);
    let canon_str = canon_root
        .to_str()
        .ok_or_else(|| anyhow::anyhow!("non-UTF8 root path"))?;
    let (root_off, root_len) = push_cstr(&mut str_pool, canon_str);

    let mut disk_dirs: Vec<DiskDirRec> = prep
        .dirs
        .iter()
        .enumerate()
        .map(|(di, (drel, dstamp))| {
            let (rel_off, rel_len) = push_cstr(&mut str_pool, drel);
            DiskDirRec {
                rel_off,
                rel_len_and_flags: rel_len | prep.dir_flags[di],
                first_file: 0,
                num_files: 0,
                mtime_sec: dstamp.mtime_sec,
                ctime_sec: dstamp.ctime_sec,
                ino: dstamp.ino,
                mtime_nsec: dstamp.mtime_nsec as u32,
                ctime_nsec: dstamp.ctime_nsec as u32,
            }
        })
        .collect();

    // Front-pack `ignore_files`, `skipped_dirs`, and `skipped_files` ahead of file basenames so
    // warm queries fault ~8 KiB of strings instead of 50k+ basenames.
    let (disk_ig, disk_sd, disk_sf) = append_aux_pools(
        &mut str_pool,
        &prep.ignore_files,
        &prep.skipped_dirs,
        &prep.skipped_files,
    );
    let aux_pool_end = str_pool.len();

    let final_path = index_file_path(canon_root);
    let tmp_path = tmp_artifact_path(&dir, &hash_root(canon_root), "zidx");
    let ectx = ExtractCtx {
        canon_root,
        dirs: &prep.dirs,
        dir_flags: &prep.dir_flags,
        raw_names: &prep.raw_names,
        worker_threads,
    };
    let mut meta_ctx = BuildMetaCtx {
        canon_root,
        tmp_path: &tmp_path,
        dirs: &prep.dirs,
        disk_dirs: &mut disk_dirs,
        disk_ig: &disk_ig,
        disk_sd: &disk_sd,
        disk_sf: &disk_sf,
        str_pool: &mut str_pool,
        root_off,
        root_len,
        flags: prep.flags,
    };

    let seed_pair = if let Some(old_idx) = load_index(canon_root) {
        Some((old_idx, None))
    } else {
        zidx_codec::resolve_linked_worktree(canon_root).and_then(|wt_paths| {
            let main_idx = load_index(&wt_paths.main_root)?;
            let dirc = compute_worktree_dirc_reusable(
                &main_idx,
                &prep.dirs,
                &prep.grouped_raw,
                &prep.raw_names,
                &wt_paths,
            )?;
            Some((main_idx, Some(dirc)))
        })
    };

    let mut wrote_incremental = false;
    if let Some((seed_idx, dirc_opt)) = seed_pair
        && let Some(inc) = try_match_incremental(
            &seed_idx,
            &prep.dirs,
            &prep.grouped_raw,
            &prep.raw_names,
            dirc_opt.as_deref(),
        )
    {
        drop(dirc_opt);
        if execute_incremental_write(
            &mut meta_ctx,
            &seed_idx,
            inc,
            ectx,
            &prep.grouped_raw,
        )
        .is_ok()
        {
            wrote_incremental = true;
        } else {
            let _ = fs::remove_file(&tmp_path);
            meta_ctx.str_pool.truncate(aux_pool_end);
            for d in meta_ctx.disk_dirs.iter_mut() {
                d.first_file = 0;
                d.num_files = 0;
            }
        }
    }

    if !wrote_incremental
        && let Err(err) =
            execute_full_write(&mut meta_ctx, ectx, &prep.grouped_raw)
    {
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }
    if super::inspect_zidx_header(&tmp_path, true).is_none() {
        let _ = fs::remove_file(&tmp_path);
        return Ok(());
    }
    finalize_published_index(
        &tmp_path,
        &final_path,
        &dir,
        canon_root,
        prep.flags.saw_walk_errors || prep.flags.saw_non_utf8,
        &prep.err_paths,
    )?;
    Ok(())
}

/// Computes for every suffix `grouped_raw[i..]` a tight, sound upper bound on the number of chunks
/// it can emit starting from an empty [`SuperchunkPacker`].
fn compute_suffix_chunk_upper(grouped_raw: &[RawFileItem]) -> Vec<u32> {
    let n = grouped_raw.len();
    let mut dp = vec![0u32; n + 1];
    for i in (0..n).rev() {
        let item = &grouped_raw[i];
        let sz = item.stamp.size;
        if sz > MAX_INDEXED_FILE_SIZE {
            dp[i] = dp[i + 1];
        } else if sz > zidx_codec::SUPERCHUNK_MAX_BYTES {
            dp[i] = (sz as usize).div_ceil(CHUNK_WINDOW) as u32 + dp[i + 1];
        } else {
            let mut best = dp[i + 1];
            let (mut count, mut bytes) = (1u32, sz);
            let mut j = i + 1;
            loop {
                if j == n
                    || grouped_raw[j].dir_idx != item.dir_idx
                    || grouped_raw[j].stamp.size
                        > zidx_codec::SUPERCHUNK_MAX_BYTES
                {
                    best = best.max(1 + dp[j]);
                    break;
                }
                let sz_j = grouped_raw[j].stamp.size;
                if bytes + sz_j > zidx_codec::SUPERCHUNK_MAX_BYTES {
                    best = best.max(1 + dp[j]);
                    break;
                }
                best = best.max(1 + dp[j + 1]);
                count += 1;
                bytes += sz_j;
                if count == zidx_codec::SUPERCHUNK_MAX_FILES {
                    best = best.max(1 + dp[j + 1]);
                    break;
                }
                j += 1;
            }
            dp[i] = best;
        }
    }
    dp
}

fn execute_full_write(
    meta_ctx: &mut BuildMetaCtx<'_>,
    ectx: ExtractCtx<'_>,
    grouped_raw: &[RawFileItem],
) -> anyhow::Result<()> {
    let num_raw = grouped_raw.len();
    let rem_chunk_upper = compute_suffix_chunk_upper(grouped_raw);
    let initial_chunk_upper = rem_chunk_upper[0] as usize;
    let mut disk_files: Vec<DiskFileRec> = Vec::with_capacity(num_raw);
    let mut chunk_to_file: Vec<u32> = Vec::with_capacity(num_raw / 2 + 16);
    let chunks_so_far = std::cell::Cell::new(0usize);
    let mut sc_packer = SuperchunkPacker::default();
    let mut shards: [MergeShard<PostingAccum>; MERGE_SHARDS] =
        Default::default();
    let spans: RefCell<Vec<ChunkSpan>> = RefCell::new(Vec::new());

    run_batched_extraction(
        ectx,
        num_raw,
        |idx| &grouped_raw[idx],
        |raw_i, item, ext| {
            if !ext.include_file {
                return;
            }
            let file_id = append_disk_file(
                &mut disk_files,
                meta_ctx.disk_dirs,
                meta_ctx.str_pool,
                item,
                ectx.raw_names,
                ext.flags,
            );
            sc_packer.assign_file_chunks(
                file_id,
                item.dir_idx,
                item.stamp.size,
                ext,
                &mut chunk_to_file,
                |chunk_id, k| {
                    spans.borrow_mut().push((raw_i, chunk_id, k));
                },
            );
            chunks_so_far.set(chunk_to_file.len());
        },
        |base, batch| {
            let live_chunk_upper = chunks_so_far.get()
                + rem_chunk_upper[base + batch.len()] as usize;
            merge_batch(
                &mut shards,
                &mut spans.borrow_mut(),
                (base, batch),
                ectx.worker_threads,
                PostingAccum::new,
                |acc, cid| {
                    acc.push(cid, live_chunk_upper);
                    Ok(())
                },
            );
        },
    )?;
    debug_assert!(
        chunk_to_file.len() <= initial_chunk_upper,
        "chunk_upper {} underestimated actual total_chunks {}",
        initial_chunk_upper,
        chunk_to_file.len(),
    );
    drop(rem_chunk_upper);
    if let Some(err) = shards.iter_mut().find_map(|sh| sh.err.take()) {
        return Err(err);
    }
    if meta_ctx.str_pool.last() != Some(&0) {
        meta_ctx.str_pool.push(0);
    }

    let mut sorted_keys =
        Vec::with_capacity(shards.iter().map(|sh| sh.map.len()).sum());
    for sh in &shards {
        sorted_keys.extend(sh.map.keys().copied());
    }
    sorted_keys.sort_unstable();
    meta_ctx.write_index_with_postings(
        &disk_files,
        &chunk_to_file,
        sorted_keys.len(),
        |pw| {
            for &tri in &sorted_keys {
                shards[shard_of(tri)]
                    .map
                    .remove(&tri)
                    .unwrap()
                    .emit_into(tri, pw)?;
            }
            Ok(())
        },
    )
}

/// `(batch item index, chunk id, chunk index within file)` in chunk-id order.
type ChunkSpan = (usize, u32, usize);

struct MergeShard<A> {
    map: FxHashMap<u32, A>,
    err: Option<anyhow::Error>,
}

impl<A> Default for MergeShard<A> {
    fn default() -> Self {
        Self { map: HashMap::default(), err: None }
    }
}

/// Folds one extraction batch into the per-shard posting accumulators, one worker per shard.
fn merge_batch<A: Send>(
    shards: &mut [MergeShard<A>; MERGE_SHARDS],
    spans: &mut Vec<ChunkSpan>,
    (base, batch): (usize, &[PerFileExtracted]),
    worker_threads: usize,
    new: impl Fn() -> A + Sync,
    push: impl Fn(&mut A, u32) -> anyhow::Result<()> + Sync,
) {
    let slots: Vec<Mutex<&mut MergeShard<A>>> =
        shards.iter_mut().map(Mutex::new).collect();
    let next = AtomicUsize::new(0);
    let spans_ref: &[ChunkSpan] = spans;
    run_scoped_workers(worker_threads.min(MERGE_SHARDS), 256 * 1024, || {
        loop {
            let si = next.fetch_add(1, Ordering::Relaxed);
            let Some(slot) = slots.get(si) else { break };
            let shard = &mut **slot.lock().unwrap();
            for &(item_i, chunk_id, k) in spans_ref {
                for &tri in batch[item_i - base].chunk_tris(k, si) {
                    if let Err(err) = push(
                        shard.map.entry(tri).or_insert_with(&new),
                        chunk_id,
                    ) {
                        shard.err.get_or_insert(err);
                    }
                }
            }
        }
    });
    spans.clear();
}

enum PostingBuf {
    /// Certain to be emitted as a stop trigram: only the distinct-chunk count still matters.
    Stop {
        last: u32,
    },
    Stream {
        enc: zidx_codec::PostingStreamEncoder,
        bytes: Vec<u8>,
    },
}

struct PostingAccum {
    doc_freq: u32,
    buf: PostingBuf,
}

impl PostingAccum {
    #[inline]
    fn new() -> Self {
        Self {
            doc_freq: 0,
            buf: PostingBuf::Stream {
                enc: zidx_codec::PostingStreamEncoder::new(),
                bytes: Vec::new(),
            },
        }
    }

    #[inline]
    fn push(&mut self, cid: u32, chunk_upper: usize) {
        if let PostingBuf::Stream { ref enc, .. } = self.buf
            && zidx_codec::is_certain_stop_trigram(
                self.doc_freq as usize,
                cid as usize + 1,
                chunk_upper,
            )
        {
            self.buf = PostingBuf::Stop { last: enc.last_cid() };
        }
        match self.buf {
            PostingBuf::Stop { ref mut last } => {
                if *last != cid {
                    *last = cid;
                    self.doc_freq += 1;
                }
            }
            PostingBuf::Stream { ref mut enc, ref mut bytes } => {
                if self.doc_freq > 0 && enc.last_cid() == cid {
                    return;
                }
                self.doc_freq += 1;
                enc.push(cid, bytes);
            }
        }
    }

    fn emit_into(
        self,
        tri: u32,
        pw: &mut PostingsWriter<'_>,
    ) -> anyhow::Result<()> {
        match self.buf {
            PostingBuf::Stop { .. } => {
                pw.emit_elided(tri, self.doc_freq);
                Ok(())
            }
            PostingBuf::Stream { mut enc, mut bytes } => {
                enc.finish(&mut bytes);
                pw.emit_stream(tri, self.doc_freq, &bytes)
            }
        }
    }
}

#[cfg_attr(
    target_os = "linux",
    unsafe(link_section = ".text.unlikely.zrg_idx_build")
)]
#[inline(never)]
fn execute_incremental_write(
    ctx: &mut BuildMetaCtx<'_>,
    old_idx: &LoadedIndex,
    inc: IncrementalMatch,
    ectx: ExtractCtx<'_>,
    grouped_raw: &[RawFileItem],
) -> anyhow::Result<()> {
    let old_total_chunks = old_idx
        .try_chunk_to_file()
        .ok_or_else(|| anyhow::anyhow!("old chunk table unreadable"))?
        .len();
    let changed_total = inc.changed_raw_indices.len();
    let mut disk_files: Vec<DiskFileRec> =
        Vec::with_capacity(grouped_raw.len());
    let mut chunk_to_file: Vec<u32> =
        Vec::with_capacity(old_total_chunks + changed_total + 16);
    let mut chunk_remap: Vec<u32> = vec![u32::MAX; old_total_chunks];
    let mut delta_shards: [MergeShard<PostingAccum>; MERGE_SHARDS] =
        Default::default();
    let spans: RefCell<Vec<ChunkSpan>> = RefCell::new(Vec::new());
    let mut sc_packer = SuperchunkPacker::default();
    let old_files = old_idx
        .try_files()
        .ok_or_else(|| anyhow::anyhow!("old file table unreadable"))?;

    // Appends file `raw_i`; `fresh` carries its delta index and extraction when it was re-read.
    let mut append_raw =
        |raw_i: usize, fresh: Option<(usize, &PerFileExtracted)>| {
            let (item, plan) = (&grouped_raw[raw_i], inc.raw_plans[raw_i]);
            if let Some((delta_i, ext)) = fresh {
                if !ext.include_file {
                    return;
                }
                let file_id = append_disk_file(
                    &mut disk_files,
                    ctx.disk_dirs,
                    ctx.str_pool,
                    item,
                    ectx.raw_names,
                    ext.flags,
                );
                sc_packer.assign_file_chunks(
                    file_id,
                    item.dir_idx,
                    item.stamp.size,
                    ext,
                    &mut chunk_to_file,
                    |new_cid, k| {
                        spans.borrow_mut().push((delta_i, new_cid, k));
                    },
                );
                return;
            }

            let old_fid = match plan {
                ReusedRawPlan::ReusedNoChunks { old_fid }
                | ReusedRawPlan::ReusedSingleOrMulti { old_fid, .. }
                | ReusedRawPlan::ReusedSuperHead { old_fid, .. }
                | ReusedRawPlan::ReusedSuperTail { old_fid } => old_fid,
                ReusedRawPlan::ExtractFresh => unreachable!(),
            };
            if !matches!(plan, ReusedRawPlan::ReusedSuperTail { .. }) {
                sc_packer.flush();
            }
            let reused_flags = old_files[old_fid as usize].flags
                & (FILE_FLAG_ALWAYS_SCAN
                    | FILE_FLAG_BINARY_NUL
                    | FILE_FLAG_BUNDLE);
            let file_id = append_disk_file(
                &mut disk_files,
                ctx.disk_dirs,
                ctx.str_pool,
                item,
                ectx.raw_names,
                reused_flags,
            );
            match plan {
                ReusedRawPlan::ReusedSingleOrMulti {
                    old_c0, old_cn, ..
                } => {
                    for k in 0..old_cn {
                        let new_cid = chunk_to_file.len() as u32;
                        chunk_to_file
                            .push(zidx_codec::pack_chunk_span(file_id, 1));
                        chunk_remap[(old_c0 + k) as usize] = new_cid;
                    }
                }
                ReusedRawPlan::ReusedSuperHead { old_cid, count, .. } => {
                    let new_cid = chunk_to_file.len() as u32;
                    chunk_to_file
                        .push(zidx_codec::pack_chunk_span(file_id, count));
                    chunk_remap[old_cid as usize] = new_cid;
                }
                _ => {}
            }
        };
    let mut next_raw = 0usize;
    run_batched_extraction(
        ectx,
        changed_total,
        |idx| &grouped_raw[inc.changed_raw_indices[idx]],
        |idx, _, ext| {
            let raw_i = inc.changed_raw_indices[idx];
            (next_raw..raw_i).for_each(|r| append_raw(r, None));
            append_raw(raw_i, Some((idx, ext)));
            next_raw = raw_i + 1;
        },
        |base, batch| {
            merge_batch(
                &mut delta_shards,
                &mut spans.borrow_mut(),
                (base, batch),
                ectx.worker_threads,
                PostingAccum::new,
                |acc, cid| {
                    acc.push(cid, usize::MAX);
                    Ok(())
                },
            );
        },
    )?;
    (next_raw..grouped_raw.len()).for_each(|r| append_raw(r, None));
    drop(inc);
    if ctx.str_pool.last() != Some(&0) {
        ctx.str_pool.push(0);
    }

    let total_chunks = chunk_to_file.len();
    if delta_shards.iter().all(|sh| sh.map.is_empty())
        && total_chunks == old_total_chunks
        && chunk_remap.iter().enumerate().all(|(i, &c)| c == i as u32)
    {
        drop(chunk_remap);
        drop(delta_shards);
        return write_identity_incremental(
            ctx,
            old_idx,
            &disk_files,
            &chunk_to_file,
        );
    }

    let old_tris = old_idx
        .try_tri_entries()
        .ok_or_else(|| anyhow::anyhow!("old tri entries unreadable"))?;
    let old_tri_csums = old_idx
        .try_tri_csums()
        .ok_or_else(|| anyhow::anyhow!("old tri csums unreadable"))?;
    let mut delta_keys =
        Vec::with_capacity(delta_shards.iter().map(|sh| sh.map.len()).sum());
    for sh in &delta_shards {
        delta_keys.extend(sh.map.keys().copied());
    }
    delta_keys.sort_unstable();
    let max_union_tris = count_union_tris(old_tris, &delta_keys);

    ctx.write_index_with_postings(
        &disk_files,
        &chunk_to_file,
        max_union_tris,
        |pw| {
            let mut reader = SeqPostingsReader::new(
                &old_idx.idx_file,
                old_idx.postings_base,
            );
            let mut mg = IncrementalMerger {
                old_total_chunks,
                same_chunk_count: total_chunks == old_total_chunks,
                old_tri_csums,
                chunk_remap: &chunk_remap,
                decoded_old_cids: Vec::with_capacity(4096),
                remapped_cids: Vec::with_capacity(4096),
                enc_buf: Vec::with_capacity(4096),
                stream_enc: zidx_codec::PostingStreamEncoder::new(),
            };
            let mut delta_cids: Vec<u32> = Vec::new();
            let (mut oi, mut di) = (0usize, 0usize);
            while oi < old_tris.len() || di < delta_keys.len() {
                let (tri, opt_old, has_delta) =
                    next_union_tri(old_tris, &delta_keys, &mut oi, &mut di);
                delta_cids.clear();
                if has_delta
                    && let Some(d) =
                        delta_shards[shard_of(tri)].map.remove(&tri)
                {
                    let PostingBuf::Stream { mut enc, mut bytes } = d.buf
                    else {
                        anyhow::bail!(
                            "unexpected stop buffer in delta posting"
                        );
                    };
                    enc.finish(&mut bytes);
                    anyhow::ensure!(
                        zidx_codec::decode_posting_nibrle_checked(
                            &bytes,
                            &mut delta_cids,
                            d.doc_freq as usize,
                            total_chunks
                        ) && delta_cids.len() == d.doc_freq as usize,
                        "delta posting re-decode failed"
                    );
                }
                mg.merge_and_emit(tri, opt_old, &delta_cids, &mut reader, pw)?;
            }
            Ok(())
        },
    )
}

fn count_union_tris(old_tris: &[DiskTriEntry], delta_keys: &[u32]) -> usize {
    let (mut oi, mut di, mut count) = (0usize, 0usize, 0usize);
    while oi < old_tris.len() || di < delta_keys.len() {
        next_union_tri(old_tris, delta_keys, &mut oi, &mut di);
        count += 1;
    }
    count
}

#[inline]
fn next_union_tri(
    old_tris: &[DiskTriEntry],
    delta_keys: &[u32],
    oi: &mut usize,
    di: &mut usize,
) -> (u32, Option<(usize, DiskTriEntry)>, bool) {
    let ord = match (old_tris.get(*oi), delta_keys.get(*di)) {
        (Some(oe), Some(&dk)) => oe.tri.cmp(&dk),
        (Some(_), None) => std::cmp::Ordering::Less,
        (None, Some(_)) => std::cmp::Ordering::Greater,
        (None, None) => unreachable!(),
    };
    match ord {
        std::cmp::Ordering::Less => {
            let idx = *oi;
            *oi += 1;
            (old_tris[idx].tri, Some((idx, old_tris[idx])), false)
        }
        std::cmp::Ordering::Greater => {
            let t = delta_keys[*di];
            *di += 1;
            (t, None, true)
        }
        std::cmp::Ordering::Equal => {
            let idx = *oi;
            *oi += 1;
            *di += 1;
            (old_tris[idx].tri, Some((idx, old_tris[idx])), true)
        }
    }
}

struct IncrementalMerger<'a> {
    old_total_chunks: usize,
    same_chunk_count: bool,
    old_tri_csums: &'a [u32],
    chunk_remap: &'a [u32],
    decoded_old_cids: Vec<u32>,
    remapped_cids: Vec<u32>,
    enc_buf: Vec<u8>,
    stream_enc: zidx_codec::PostingStreamEncoder,
}

impl IncrementalMerger<'_> {
    fn read_verified_old<'b>(
        &self,
        e_idx: usize,
        e: DiskTriEntry,
        byte_len: usize,
        reader: &'b mut SeqPostingsReader<'_>,
    ) -> anyhow::Result<&'b [u8]> {
        let raw = reader.read_slice(e.post_offset as u64, byte_len)?;
        anyhow::ensure!(
            self.old_tri_csums.get(e_idx)
                == Some(&compute_posting_csum32(e.tri, raw)),
            "old posting checksum mismatch"
        );
        Ok(raw)
    }

    /// Whether an old posting still describes the exact same chunk set: every live reused chunk in
    /// the posting kept its exact id, and every re-extracted old chunk in the posting reappeared
    /// in `delta` under that same id (with no extra `delta` chunks).
    fn is_unchanged(
        &self,
        e: DiskTriEntry,
        raw: &[u8],
        delta: &[u32],
    ) -> bool {
        if !self.same_chunk_count {
            return false;
        }
        let mut rest = delta;
        zidx_codec::decode_nibrle_core(
            raw,
            self.old_total_chunks,
            |start, run| {
                (start..start + run as u32).all(|c| {
                    let mapped = self.chunk_remap[c as usize];
                    mapped == c
                        || (mapped == u32::MAX
                            && rest.split_first().is_some_and(|(&d, tail)| {
                                rest = tail;
                                d == c
                            }))
                })
            },
        ) == Some(e.doc_freq as usize)
            && rest.is_empty()
    }

    fn merge_and_emit(
        &mut self,
        tri: u32,
        opt_old: Option<(usize, DiskTriEntry)>,
        delta_slice: &[u32],
        reader: &mut SeqPostingsReader<'_>,
        pw: &mut PostingsWriter<'_>,
    ) -> anyhow::Result<()> {
        // The old chunk ids of an elided trigram were never stored, so it has to stay elided until
        // the next full build.
        if let Some((e_idx, e)) = opt_old
            && e.is_elided()
        {
            anyhow::ensure!(
                e.is_valid(self.old_total_chunks as u32)
                    && self.old_tri_csums.get(e_idx).copied() == Some(0),
                "corrupt elided old tri entry"
            );
            if pw.total_chunks > 0 {
                pw.emit_elided(tri, pw.total_chunks as u32);
            }
            return Ok(());
        }

        self.remapped_cids.clear();
        let mut non_mono = false;
        if let Some((e_idx, e)) = opt_old {
            anyhow::ensure!(
                e.is_valid(self.old_total_chunks as u32),
                "corrupt old tri entry"
            );
            let raw =
                self.read_verified_old(e_idx, e, e.post_len as usize, reader)?;
            if self.is_unchanged(e, raw, delta_slice) {
                return pw.emit_stream(e.tri, e.doc_freq, raw);
            }
            anyhow::ensure!(
                zidx_codec::decode_posting_nibrle_checked(
                    raw,
                    &mut self.decoded_old_cids,
                    e.doc_freq as usize,
                    self.old_total_chunks,
                ) && self.decoded_old_cids.len() == e.doc_freq as usize,
                "old stream decode failed"
            );
            let (mut last_nc, mut have_nc) = (0u32, false);
            for &cur in &self.decoded_old_cids {
                if let Some(&nc) = self
                    .chunk_remap
                    .get(cur as usize)
                    .filter(|&&c| c != u32::MAX)
                {
                    non_mono |= have_nc && nc <= last_nc;
                    last_nc = nc;
                    have_nc = true;
                    self.remapped_cids.push(nc);
                }
            }
        }
        if non_mono {
            self.remapped_cids.sort_unstable();
            self.remapped_cids.dedup();
        }

        let (mut ri, mut dli) = (0usize, 0usize);
        self.enc_buf.clear();
        self.stream_enc.reset();
        let mut merged_df = 0u32;
        while ri < self.remapped_cids.len() || dli < delta_slice.len() {
            let cid = match (self.remapped_cids.get(ri), delta_slice.get(dli))
            {
                (Some(&rv), Some(&dv)) if rv <= dv => {
                    dli += usize::from(rv == dv);
                    ri += 1;
                    rv
                }
                (_, Some(&dv)) => {
                    dli += 1;
                    dv
                }
                (Some(&rv), None) => {
                    ri += 1;
                    rv
                }
                (None, None) => unreachable!(),
            };
            merged_df += 1;
            self.stream_enc.push(cid, &mut self.enc_buf);
        }
        if merged_df == 0 {
            return Ok(());
        }
        self.stream_enc.finish(&mut self.enc_buf);
        pw.emit_stream(tri, merged_df, &self.enc_buf)
    }
}

#[cfg(test)]
mod tests {
    use std::{
        collections::HashMap,
        fs::{self, File},
        path::PathBuf,
        process::Command,
        time::{Duration, SystemTime},
    };

    use grep::regex::TrigramPlan;

    use super::{
        super::{
            FILE_FLAG_ALWAYS_SCAN, FILE_FLAG_BUNDLE, HDR_FLAG_IDENTITY_CHUNKS,
            LoadedIndex, index_file_path, load_index,
        },
        MERGE_SHARDS, ReusedRawPlan, SMALL_TABLE_WINDOW, SeenTris,
        build_index_for_root, extract_window_tris_into, prepare_repo_scan,
        shard_of, try_match_incremental,
    };

    const CHILD_ROOT: &str = "ZRG_TEST_REBUILD_ROOT";
    const CHILD_TEST: &str = "trigram_index::index_build::tests::rebuilds_retake_racy_verdicts_only";

    fn flags_by_name(idx: &LoadedIndex) -> HashMap<&str, u32> {
        idx.try_files()
            .unwrap()
            .iter()
            .map(|f| (idx.rec_name(f).unwrap(), f.flags))
            .collect()
    }

    /// Whether the index proposes `name` for the trigram `qzx`; `None` when it cannot tell.
    fn finds(idx: &LoadedIndex, name: &str) -> Option<bool> {
        let n = idx.num_files();
        let (bits, _) = idx.eval_plan_file_bits(
            &TrigramPlan::Tri(*b"qzx"),
            n,
            n.div_ceil(64),
            (idx.hdr.flags & HDR_FLAG_IDENTITY_CHUNKS) != 0,
            false,
        )?;
        let fid = idx
            .try_files()?
            .iter()
            .position(|f| idx.rec_name(f) == Some(name))?;
        Some((bits[fid >> 6] >> (fid & 63)) & 1 == 1)
    }

    /// The cache folder comes from the environment, which threads of a test binary share, so the
    /// actual test runs in a child process with its own.
    /// Both tables find the same trigrams as a plain set, also once their
    /// chunk numbers have wrapped around.
    #[test]
    fn chunk_trigrams_match_a_plain_set() {
        let (mut small, mut large) = (SeenTris::new(), SeenTris::new());
        let mut rng = 1u32;
        for round in 0..600usize {
            let len = [97, 500, SMALL_TABLE_WINDOW, SMALL_TABLE_WINDOW + 1]
                [round % 4];
            let win: Vec<u8> = (0..len)
                .map(|_| {
                    rng = rng
                        .wrapping_mul(1_664_525)
                        .wrapping_add(1_013_904_223);
                    // Mostly distinct trigrams, to fill the table up.
                    ((rng >> 24) as u8).max(b'\r' + 1)
                })
                .collect();
            let mut out: [Vec<u32>; MERGE_SHARDS] = Default::default();
            assert!(extract_window_tris_into(
                &win, &mut out, &mut small, &mut large
            ));
            assert!(
                out.iter().enumerate().all(|(s, tris)| tris
                    .iter()
                    .all(|&tri| shard_of(tri) == s))
            );
            let mut got = out.concat();
            got.sort_unstable();
            let want: std::collections::BTreeSet<u32> = win
                .windows(3)
                .map(|t| u32::from_be_bytes([0, t[0], t[1], t[2]]))
                .collect();
            assert!(got.iter().eq(&want), "round {round}");
        }
    }

    #[test]
    fn rebuilds_retake_racy_verdicts_only() {
        let Some(root) = std::env::var_os(CHILD_ROOT).map(PathBuf::from)
        else {
            let base = crate::proc_shared::safe_scratch_parent()
                .join(format!("zrg_rebuild_test_{}", std::process::id()));
            let _ = fs::remove_dir_all(&base);
            fs::create_dir_all(base.join("repo")).unwrap();
            let base = fs::canonicalize(base).unwrap();
            let out = Command::new(std::env::current_exe().unwrap())
                .args(["--exact", CHILD_TEST, "--nocapture"])
                .env(CHILD_ROOT, base.join("repo"))
                .env("ZRG_CACHE_DIR", base.join("cache"))
                .output()
                .unwrap();
            let _ = fs::remove_dir_all(&base);
            let text = String::from_utf8_lossy(&out.stdout);
            assert!(
                out.status.success() && text.contains("1 passed"),
                "{text}{}",
                String::from_utf8_lossy(&out.stderr)
            );
            return;
        };

        // Incremental builds need at least 64 old files.
        for i in 0..80 {
            fs::write(root.join(format!("f{i}.txt")), format!("file {i}\n"))
                .unwrap();
        }
        let mut code: Vec<u8> = (0..)
            .flat_map(|i| format!("let row_{i} = {i};\n").into_bytes())
            .take(50_000)
            .collect();
        code.extend_from_slice(b"\nqzx\n");
        let mut state = 1u32;
        let minified: Vec<u8> = (0..50_000)
            .map(|_| {
                state =
                    state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
                let b = (state >> 16) as u8 % 68;
                if b < 32 { b'!' + b } else { b'[' + (b - 32) }
            })
            .collect();
        let mut late_nul = b"text line\n".repeat(7_000);
        late_nul.push(0);
        fs::write(root.join("code.rs"), &code).unwrap();
        fs::write(root.join("min.js"), &minified).unwrap();
        fs::write(root.join("bom.txt"), b"\xEF\xBB\xBFshort\n").unwrap();
        fs::write(root.join("late_nul.dat"), &late_nul).unwrap();
        let by_content = ["min.js", "bom.txt", "late_nul.dat"];
        let bundle = FILE_FLAG_ALWAYS_SCAN | FILE_FLAG_BUNDLE;

        // Until this moment passes, the file could change again without its timestamp showing it.
        let settles = SystemTime::now() + Duration::from_secs(2);
        File::options()
            .write(true)
            .open(root.join("code.rs"))
            .unwrap()
            .set_modified(settles)
            .unwrap();
        std::thread::sleep(Duration::from_millis(50));

        let plans = |old: &LoadedIndex| -> HashMap<String, ReusedRawPlan> {
            let prep = prepare_repo_scan(&root, 2);
            let inc = try_match_incremental(
                old,
                &prep.dirs,
                &prep.grouped_raw,
                &prep.raw_names,
                None,
            )
            .expect("incremental build");
            prep.grouped_raw
                .iter()
                .map(|it| it.basename(&prep.raw_names).to_owned())
                .zip(inc.raw_plans)
                .collect()
        };
        let check_by_content = |idx: &LoadedIndex| {
            let (flags, plans) = (flags_by_name(idx), plans(idx));
            for name in by_content {
                assert_eq!(flags[name], bundle, "{name}");
                assert!(
                    matches!(
                        plans[name],
                        ReusedRawPlan::ReusedNoChunks { .. }
                    ),
                    "{name} would be read again"
                );
            }
        };

        build_index_for_root(&root, 2).unwrap();
        let racy = load_index(&root).unwrap();
        assert_eq!(flags_by_name(&racy)["code.rs"], FILE_FLAG_ALWAYS_SCAN);
        assert_eq!(finds(&racy, "code.rs"), Some(false));
        check_by_content(&racy);

        while SystemTime::now() < settles + Duration::from_millis(50) {
            std::thread::sleep(Duration::from_millis(20));
        }
        assert!(matches!(
            plans(&racy)["code.rs"],
            ReusedRawPlan::ExtractFresh
        ));
        drop(racy);
        for _ in 0..2 {
            build_index_for_root(&root, 2).unwrap();
            let settled = load_index(&root).unwrap();
            assert_eq!(flags_by_name(&settled)["code.rs"], 0);
            assert_eq!(finds(&settled, "code.rs"), Some(true));
            assert!(!matches!(
                plans(&settled)["code.rs"],
                ReusedRawPlan::ExtractFresh
            ));
            check_by_content(&settled);
        }

        // A damaged index is refused or still right, never a panic or a wrong "not in there".
        let path = index_file_path(&root);
        let good = fs::read(&path).unwrap();
        let step = (good.len() / 600).max(1);
        for (round, at) in
            (0..136).chain((136..good.len()).step_by(step)).enumerate()
        {
            let mut bad = good.clone();
            bad[at] ^= 1 << (round % 8);
            fs::write(&path, &bad).unwrap();
            if let Some(idx) = load_index(&root) {
                assert_ne!(finds(&idx, "code.rs"), Some(false), "byte {at}");
            }
            if round % 32 == 0 {
                build_index_for_root(&root, 2).unwrap();
                let rebuilt = load_index(&root).unwrap();
                assert_eq!(finds(&rebuilt, "code.rs"), Some(true));
            }
        }
    }
}
