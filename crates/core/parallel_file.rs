/*!
Lock-free L2-cache-resident `256 KiB` intra-file SIMD `pread` slicer for `ZenGrep` (`zrg`).

Streams regular files via reusable `256 KiB` (`+ 32 KiB` overlap) worker buffers using
`pread` (`POSIX_FADV_SEQUENTIAL`), keeping active buffers inside each core's L2 cache
without creating kernel page-table mappings, packing matched lines into contiguous
per-chunk arenas, bailing out early on dense chunk-0 match streams, and dynamically
scaling worker threads from an initial single-core bandwidth probe.
*/

use std::{
    fs::File,
    io,
    path::Path,
    sync::{
        Mutex,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    time::Instant,
};

use {
    grep::{
        matcher::{
            LineMatchKind, LineTerminator, Match, Matcher, NoCaptures, NoError,
        },
        searcher::{
            Searcher, Sink, SinkFinish, SinkMatch, scan_nul_and_count_lf,
        },
    },
    termcolor::WriteColor,
};

use crate::{
    flags::{HiArgs, SearchMode},
    haystack::Haystack,
    search::{Printer, SearchResult, SearchWorker, dispatch_matcher},
};

const MIN_SINGLE_FILE_BYTES: u64 = 512 * 1024;
const SMALL_CHUNK_SIZE: usize = 256 * 1024;
const LARGE_CHUNK_SIZE: usize = 1024 * 1024;
const OVERLAP: usize = 32 * 1024;
const BINARY_HEADER_CHECK: usize = 64 * 1024;
const MAX_WORKER_BATCH_CHUNKS: usize = 8;
const MAX_BUFFERED_MATCH_BYTES: usize = 4 * 1024 * 1024;
const MAX_LINE_OVERFLOW_BYTES: usize = 8 * 1024 * 1024;

#[derive(Clone, Copy, PartialEq, Eq)]
enum BinMode {
    None,
    Quit,
    Convert,
}

enum ScanOutcome {
    FallbackSeq,
    ZeroMatch,
    Replay {
        outcomes: Vec<ChunkOutcome>,
        need_line_numbers: bool,
        precounted: Option<u64>,
        binary_nul_offset: Option<u64>,
        file_len: u64,
    },
}

#[inline]
fn replace_nul_with_lf(buf: &mut [u8]) {
    let Some(first) = memchr::memchr(0, buf) else {
        return;
    };
    for b in &mut buf[first..] {
        *b = if *b == 0 { b'\n' } else { *b };
    }
}

struct FoundAnySink {
    found: bool,
}

impl Sink for FoundAnySink {
    type Error = io::Error;

    #[inline]
    fn matched(
        &mut self,
        _searcher: &Searcher,
        _mat: &SinkMatch<'_>,
    ) -> Result<bool, io::Error> {
        self.found = true;
        Ok(false)
    }
}

/// Reports the line starting at the given offset (`0`, or `1` when the byte
/// before the line is kept as look-behind) without searching it again.
struct ReplayMatcher(usize);

impl Matcher for ReplayMatcher {
    type Captures = NoCaptures;
    type Error = NoError;

    fn find_at(&self, _: &[u8], _: usize) -> Result<Option<Match>, NoError> {
        Ok(None)
    }

    fn new_captures(&self) -> Result<NoCaptures, NoError> {
        Ok(NoCaptures::new())
    }

    fn line_terminator(&self) -> Option<LineTerminator> {
        Some(LineTerminator::byte(b'\n'))
    }

    #[inline]
    fn find_candidate_line(
        &self,
        _: &[u8],
    ) -> Result<Option<LineMatchKind>, NoError> {
        Ok(Some(LineMatchKind::Confirmed(self.0)))
    }
}

/// Forwards one replayed line to `inner`, whose `begin` and `finish` calls
/// bracket the whole file rather than each line.
struct ReplaySink<'a, S> {
    inner: &'a mut S,
    keep_going: bool,
}

impl<S: Sink> Sink for ReplaySink<'_, S> {
    type Error = S::Error;

    #[inline]
    fn matched(
        &mut self,
        searcher: &Searcher,
        mat: &SinkMatch<'_>,
    ) -> Result<bool, Self::Error> {
        self.keep_going = self.inner.matched(searcher, mat)?;
        Ok(false)
    }
}

/// Lets `Searcher::finish_sink_only` finish a sink that already began.
struct FinishSink<'a, S>(&'a mut S);

impl<S: Sink> Sink for FinishSink<'_, S> {
    type Error = S::Error;

    fn matched(
        &mut self,
        _: &Searcher,
        _: &SinkMatch<'_>,
    ) -> Result<bool, Self::Error> {
        Ok(false)
    }

    fn finish(
        &mut self,
        searcher: &Searcher,
        finish: &SinkFinish,
    ) -> Result<(), Self::Error> {
        self.0.finish(searcher, finish)
    }
}

/// Replay collected `(buffer, line offset, line number)` triples in order.
///
/// Every line past file offset 0 is preceded in `buffer` by its true previous
/// byte, so look-behind (`-w`, `\b`, `^`) agrees with a sequential search.
fn replay_lines<'a, S: Sink>(
    searcher: &mut Searcher,
    lines: impl Iterator<Item = (&'a [u8], u64, Option<u64>)>,
    total_bytes: u64,
    binary_nul_offset: Option<u64>,
    sink: &mut S,
) -> Result<(), S::Error> {
    let mut go = sink.begin(searcher)?;
    if go && let Some(nul_offset) = binary_nul_offset {
        go = sink.binary_data(searcher, nul_offset)?;
    }
    if go {
        for (buffer, line_start, line_number) in lines {
            let before = usize::from(line_start > 0);
            let mut one = ReplaySink { inner: &mut *sink, keep_going: true };
            searcher.search_slice_with_offsets(
                ReplayMatcher(before),
                buffer,
                &mut one,
                line_start - before as u64,
                line_number.map(|n| n - before as u64),
            )?;
            if !one.keep_going {
                break;
            }
        }
    }
    searcher.finish_sink_only(total_bytes, FinishSink(sink), |_| {})
}

#[derive(Default)]
struct ChunkOutcome {
    has_nul: bool,
    may_grow_linebuf: bool,
    newline_count: u64,
    match_count: u64,
    base_line: u64,
    arena: Vec<u8>,
    spans: Vec<(u64, u64, u32, u32)>,
}

/// Pigeonhole bound: if every 16 KiB block in `slice` contains at least one
/// `\n`, no line inside `slice` can exceed 32 KiB (< 64 KiB `LineBuffer` cap).
#[inline]
fn slice_may_exceed_64k_line(slice: &[u8]) -> bool {
    const STEP: usize = 16 * 1024;
    slice.len() > BINARY_HEADER_CHECK
        && slice.chunks(STEP).any(|blk| memchr::memchr(b'\n', blk).is_none())
}

struct DisjointOutcomes(Box<[std::cell::UnsafeCell<ChunkOutcome>]>);

// SAFETY: Each chunk index `c` is claimed and written by at most one thread.
unsafe impl Sync for DisjointOutcomes {}

struct ChunkCollectorSink<'a> {
    arena: &'a mut Vec<u8>,
    spans: &'a mut Vec<(u64, u64, u32, u32)>,
    match_count: &'a mut u64,
    count_lines_only: bool,
    check_binary_nul: bool,
    check_gnu_utf8: bool,
    check_gnu_utf8_only_match: bool,
    hit_binary_in_match: &'a AtomicBool,
    stop_after_first: bool,
    stop_any_chunk: bool,
    chunk_idx: usize,
    max_chunk0_bytes: usize,
    first_match_chunk: &'a AtomicUsize,
    buffered_bytes: &'a AtomicUsize,
}

impl Sink for ChunkCollectorSink<'_> {
    type Error = io::Error;

    #[inline]
    fn matched(
        &mut self,
        _searcher: &Searcher,
        mat: &SinkMatch<'_>,
    ) -> Result<bool, io::Error> {
        if self.count_lines_only {
            *self.match_count += 1;
            return Ok(true);
        }
        let b = mat.bytes();
        if (self.check_binary_nul && memchr::memchr(0, b).is_some())
            || (self.check_gnu_utf8 && !grep::searcher::is_glibc_utf8(b))
            || (self.check_gnu_utf8_only_match && !b.is_ascii())
        {
            self.hit_binary_in_match.store(true, Ordering::Relaxed);
            return Ok(false);
        }
        if self.chunk_idx == 0
            && self.arena.len().saturating_add(b.len()) > self.max_chunk0_bytes
        {
            self.hit_binary_in_match.store(true, Ordering::Relaxed);
            return Ok(false);
        }
        let added = b.len() + 24;
        if self.buffered_bytes.fetch_add(added, Ordering::Relaxed) + added
            > MAX_BUFFERED_MATCH_BYTES
            || self.arena.len().saturating_add(b.len()) >= u32::MAX as usize
        {
            self.hit_binary_in_match.store(true, Ordering::Relaxed);
            return Ok(false);
        }
        // Line terminators end every line but the file's last, so only the
        // first line of an arena still lacks its preceding byte.
        if self.arena.is_empty() && mat.absolute_byte_offset() > 0 {
            self.arena.push(b'\n');
        }
        let start = self.arena.len() as u32;
        self.arena.extend_from_slice(b);
        let end = self.arena.len() as u32;
        self.spans.push((
            mat.absolute_byte_offset(),
            mat.line_number().unwrap_or(0),
            start,
            end,
        ));
        if self.stop_any_chunk {
            self.first_match_chunk.store(0, Ordering::Relaxed);
            return Ok(false);
        }
        if self.stop_after_first {
            self.first_match_chunk
                .fetch_min(self.chunk_idx, Ordering::Relaxed);
            return Ok(false);
        }
        Ok(true)
    }

    #[inline]
    fn binary_offset_needed_without_match(&self) -> bool {
        false
    }
}

fn is_pseudo_fs(path: &Path) -> bool {
    let b = path.as_os_str().as_encoded_bytes();
    b.starts_with(b"/proc/")
        || b == b"/proc"
        || b.starts_with(b"/sys/")
        || b == b"/sys"
        || b.starts_with(b"/dev/")
        || b == b"/dev"
}

pub(crate) fn search_haystack<W: WriteColor>(
    args: &HiArgs,
    mode: SearchMode,
    haystack: &Haystack,
    worker: &mut SearchWorker<W>,
    mut sampled_bytes: Option<&mut u64>,
) -> io::Result<SearchResult> {
    if !worker.uses_plain_file_search(haystack.path())
        || !haystack.is_probably_regular_file()
    {
        return worker.search(haystack);
    }
    let file = worker.open_path_file(haystack.path())?;
    let reg_len = haystack.known_len().or_else(|| {
        file.metadata().ok().filter(|m| m.is_file()).map(|m| m.len())
    });
    if let (Some(acc), Some(len)) = (sampled_bytes.as_deref_mut(), reg_len) {
        *acc = acc.saturating_add(len);
    }
    let known_len = reg_len.filter(|&n| n > 0);
    if let Some(file_len) = reg_len
        && file_len >= MIN_SINGLE_FILE_BYTES
        && args.can_parallel_slice_file()
        && args.intra_file_threads() > 1
        && !is_pseudo_fs(haystack.path())
    {
        let bin_mode = if args.binary_is_none() {
            BinMode::None
        } else if !haystack.is_explicit() && args.implicit_quits_on_nul() {
            BinMode::Quit
        } else {
            BinMode::Convert
        };
        let threads = args.intra_file_threads();
        let scanned = dispatch_matcher!(worker.matcher(), |m| {
            scan_parallel_with_matcher(
                args, mode, bin_mode, &file, file_len, threads, m,
            )?
        });
        match scanned {
            ScanOutcome::FallbackSeq => {}
            ScanOutcome::ZeroMatch => {
                return Ok(SearchResult::new(false, None));
            }
            ScanOutcome::Replay {
                outcomes,
                need_line_numbers,
                precounted,
                binary_nul_offset,
                file_len,
            } => {
                return replay_into_worker(
                    worker,
                    haystack.path(),
                    &outcomes,
                    need_line_numbers,
                    precounted,
                    binary_nul_offset,
                    file_len,
                );
            }
        }
    }
    worker.search_open_haystack_file(haystack, &file, known_len)
}

struct OverflowResetGuard<'a> {
    buf: &'a mut Vec<u8>,
    used: bool,
}

impl Drop for OverflowResetGuard<'_> {
    #[inline]
    fn drop(&mut self) {
        if self.used {
            self.buf.clear();
            self.buf.shrink_to_fit();
        }
    }
}

struct SliceCtx<'a> {
    num_chunks: usize,
    chunk_size: usize,
    file: &'a File,
    file_len: u64,
    bin_mode: BinMode,
    need_line_numbers: bool,
    count_lines_only: bool,
    check_binary_nul: bool,
    convert_nul_to_lf: bool,
    check_gnu_utf8: bool,
    check_gnu_utf8_only_match: bool,
    need_bin_even_on_zero: bool,
    stop_after_first: bool,
    stop_any_chunk: bool,
    max_chunk0_bytes: usize,
    outcomes: &'a DisjointOutcomes,
    first_match_chunk: &'a AtomicUsize,
    earliest_nul_chunk: &'a AtomicUsize,
    io_abort: &'a AtomicBool,
    fallback_to_seq: &'a AtomicBool,
    buffered_bytes: &'a AtomicUsize,
    first_io_err: &'a Mutex<Option<io::Error>>,
}

impl SliceCtx<'_> {
    #[inline]
    fn record_io_err(&self, err: io::Error) {
        let mut guard = self.first_io_err.lock().unwrap();
        if guard.is_none() {
            *guard = Some(err);
        }
        self.io_abort.store(true, Ordering::Relaxed);
    }

    #[inline]
    fn should_skip(&self, c: usize) -> bool {
        self.io_abort.load(Ordering::Relaxed)
            || self.fallback_to_seq.load(Ordering::Relaxed)
            || c > self.first_match_chunk.load(Ordering::Relaxed)
            || c > self.earliest_nul_chunk.load(Ordering::Relaxed)
    }

    fn process_chunk<M: Matcher>(
        &self,
        c: usize,
        preloaded_len: Option<usize>,
        slot_buf: &mut [u8],
        overflow_buf: &mut Vec<u8>,
        matcher: &M,
        local_searcher: &mut Searcher,
    ) -> usize {
        let nominal_start = (c as u64) * (self.chunk_size as u64);
        if nominal_start >= self.file_len {
            return 0;
        }
        let n = match preloaded_len {
            Some(0) => return 0,
            Some(n) => n,
            None => {
                let max_to_read = self
                    .file_len
                    .saturating_sub(nominal_start)
                    .min((self.chunk_size + OVERLAP) as u64)
                    .min(slot_buf.len() as u64)
                    as usize;
                match crate::trigram_index::read_at_full(
                    self.file,
                    &mut slot_buf[..max_to_read],
                    nominal_start,
                ) {
                    Ok(n) if n > 0 => n,
                    Ok(_) => return 0,
                    Err(e) => {
                        self.record_io_err(e);
                        return 0;
                    }
                }
            }
        };
        if self.convert_nul_to_lf {
            replace_nul_with_lf(&mut slot_buf[..n]);
        }

        let rel_start = if c == 0 {
            0usize
        } else {
            match memchr::memchr(b'\n', &slot_buf[..n.min(self.chunk_size)]) {
                Some(i) => i + 1,
                None => return 0,
            }
        };

        let mut ov = OverflowResetGuard { buf: overflow_buf, used: false };
        let rel_end = if c + 1 == self.num_chunks || n <= self.chunk_size {
            n
        } else if let Some(j) =
            memchr::memchr(b'\n', &slot_buf[self.chunk_size..n])
        {
            self.chunk_size + j + 1
        } else {
            ov.used = true;
            ov.buf.clear();
            ov.buf.extend_from_slice(&slot_buf[..n]);
            let mut cur_len = n;
            let mut found_end = None;
            while (nominal_start + cur_len as u64) < self.file_len {
                if cur_len >= MAX_LINE_OVERFLOW_BYTES {
                    self.fallback_to_seq.store(true, Ordering::Relaxed);
                    return 0;
                }
                let step = self
                    .file_len
                    .saturating_sub(nominal_start + cur_len as u64)
                    .min(256 * 1024) as usize;
                ov.buf.resize(cur_len + step, 0);
                let off = nominal_start + cur_len as u64;
                match crate::trigram_index::read_at_full(
                    self.file,
                    &mut ov.buf[cur_len..cur_len + step],
                    off,
                ) {
                    Ok(0) => {
                        ov.buf.truncate(cur_len);
                        break;
                    }
                    Ok(read_more) => {
                        ov.buf.truncate(cur_len + read_more);
                        if self.convert_nul_to_lf {
                            replace_nul_with_lf(
                                &mut ov.buf[cur_len..cur_len + read_more],
                            );
                        }
                        if let Some(k) = memchr::memchr(
                            b'\n',
                            &ov.buf[cur_len..cur_len + read_more],
                        ) {
                            found_end = Some(cur_len + k + 1);
                            break;
                        }
                        cur_len += read_more;
                    }
                    Err(e) => {
                        self.record_io_err(e);
                        return 0;
                    }
                }
            }
            found_end.unwrap_or(cur_len)
        };

        if rel_start >= rel_end {
            return 0;
        }

        let slice = if ov.used {
            &ov.buf[rel_start..rel_end]
        } else {
            &slot_buf[rel_start..rel_end]
        };
        let slice_len = slice.len();
        let mut local_arena = Vec::new();
        let mut local_spans = Vec::new();
        let mut local_match_count = 0u64;
        let sink = ChunkCollectorSink {
            arena: &mut local_arena,
            spans: &mut local_spans,
            match_count: &mut local_match_count,
            count_lines_only: self.count_lines_only,
            check_binary_nul: self.check_binary_nul,
            check_gnu_utf8: self.check_gnu_utf8,
            check_gnu_utf8_only_match: self.check_gnu_utf8_only_match,
            hit_binary_in_match: self.fallback_to_seq,
            stop_after_first: self.stop_after_first,
            stop_any_chunk: self.stop_any_chunk,
            chunk_idx: c,
            max_chunk0_bytes: self.max_chunk0_bytes,
            first_match_chunk: self.first_match_chunk,
            buffered_bytes: self.buffered_bytes,
        };
        let chunk_abs_start = nominal_start + rel_start as u64;
        let init_line = self.need_line_numbers.then_some(0);
        if let Err(e) = local_searcher.search_slice_with_offsets(
            matcher,
            slice,
            sink,
            chunk_abs_start,
            init_line,
        ) {
            self.record_io_err(e);
            return slice_len;
        }
        if self.fallback_to_seq.load(Ordering::Relaxed) {
            return slice_len;
        }
        if self.check_binary_nul
            && let Some(&(first_abs, _, _, _)) = local_spans.first()
        {
            let pre = (first_abs.saturating_sub(chunk_abs_start) as usize)
                .min(slice_len);
            if memchr::memchr(0, &slice[..pre]).is_some() {
                self.fallback_to_seq.store(true, Ordering::Relaxed);
                return slice_len;
            }
        }

        let has_any_local = local_match_count > 0 || !local_spans.is_empty();
        let count_lf_now = self.need_line_numbers && (c + 1) < self.num_chunks;
        let (has_nul, newline_count) =
            scan_nul_and_count_lf(slice, self.check_binary_nul, count_lf_now);
        let may_grow = self.stop_after_first
            && self.bin_mode == BinMode::Quit
            && (ov.used || slice_may_exceed_64k_line(slice));
        if has_nul && self.bin_mode == BinMode::Quit {
            self.earliest_nul_chunk.fetch_min(c, Ordering::Relaxed);
        }
        if has_nul
            && self.bin_mode == BinMode::Convert
            && !has_any_local
            && !self.need_bin_even_on_zero
        {
            let mut_slice = if ov.used {
                &mut ov.buf[rel_start..rel_end]
            } else {
                &mut slot_buf[rel_start..rel_end]
            };
            replace_nul_with_lf(mut_slice);
            let mut probe = FoundAnySink { found: false };
            if local_searcher
                .search_slice_with_offsets(
                    matcher,
                    mut_slice,
                    &mut probe,
                    chunk_abs_start,
                    None,
                )
                .is_err()
                || probe.found
            {
                self.fallback_to_seq.store(true, Ordering::Relaxed);
                return slice_len;
            }
        }
        drop(ov);

        if has_nul && (self.need_bin_even_on_zero || has_any_local) {
            self.fallback_to_seq.store(true, Ordering::Relaxed);
            return slice_len;
        }
        if has_nul || newline_count > 0 || has_any_local || may_grow {
            // SAFETY: `c` is uniquely owned by this thread.
            let slot = unsafe { &mut *self.outcomes.0[c].get() };
            slot.has_nul = has_nul;
            slot.may_grow_linebuf = may_grow;
            slot.newline_count = newline_count;
            slot.match_count = local_match_count;
            if !local_spans.is_empty() {
                slot.arena = local_arena;
                slot.spans = local_spans;
            }
        }
        slice_len
    }
}

fn scan_parallel_with_matcher<M>(
    args: &HiArgs,
    mode: SearchMode,
    bin_mode: BinMode,
    file: &File,
    file_len: u64,
    max_workers: usize,
    base_matcher: &M,
) -> io::Result<ScanOutcome>
where
    M: Matcher + Clone + Send + Sync,
{
    let chunk_size = if file_len <= 2 * (1 << 30) {
        SMALL_CHUNK_SIZE
    } else {
        LARGE_CHUNK_SIZE
    };
    let Ok(num_chunks) = usize::try_from(file_len.div_ceil(chunk_size as u64))
    else {
        return Ok(ScanOutcome::FallbackSeq);
    };
    crate::telemetry::record_engine_path(crate::telemetry::PATH_PARALLEL_FILE);

    let count_lines_only =
        matches!(mode, SearchMode::Count) && args.stats().is_none();
    let check_binary_nul_init = bin_mode != BinMode::None;
    let need_bin_even_on_zero = check_binary_nul_init
        && (args.stats().is_some()
            || args.include_zero()
            || matches!(
                mode,
                SearchMode::FilesWithoutMatch | SearchMode::JSON
            ));

    // Probe only the first 64 KiB first so implicit binary files quit before
    // allocating chunk tables, requesting readahead, or reading chunk 0's tail.
    let head_cap = file_len.min(BINARY_HEADER_CHECK as u64) as usize;
    let base_cap = chunk_size + OVERLAP;
    let c0_cap = file_len.min(base_cap as u64) as usize;
    let mut main_buf =
        vec![0u8; if check_binary_nul_init { head_cap } else { c0_cap }];
    let mut main_overflow = Vec::new();

    let first_n = crate::trigram_index::read_at_full(file, &mut main_buf, 0)?;
    let head = &main_buf[..first_n.min(BINARY_HEADER_CHECK)];
    if head.starts_with(b"\xEF\xBB\xBF")
        || head.starts_with(b"\xFF\xFE")
        || head.starts_with(b"\xFE\xFF")
    {
        return Ok(ScanOutcome::FallbackSeq);
    }

    let check_gnu_utf8 = crate::search::is_gnu_utf8_check();
    let check_gnu_utf8_only_match =
        crate::search::is_gnu_utf8_only_match_check();
    let mut convert_nul_to_lf = false;
    let mut binary_nul_offset: Option<u64> = None;
    if check_binary_nul_init && let Some(nul_pos) = memchr::memchr(0, head) {
        let line_in_bom_probe =
            memchr::memchr(b'\n', &head[..nul_pos.min(3)]).is_some();
        if bin_mode == BinMode::Quit {
            return Ok(if !line_in_bom_probe && !need_bin_even_on_zero {
                ScanOutcome::ZeroMatch
            } else {
                ScanOutcome::FallbackSeq
            });
        }
        // Under `--mmap`, ripgrep searches explicit files as a single read-only
        // slice without converting NUL bytes to `\n`, so `^` after NUL differs.
        let can_parallel_bin_convert = !args.mmap_is_enabled()
            && !line_in_bom_probe
            && !need_bin_even_on_zero
            && !check_gnu_utf8
            && !check_gnu_utf8_only_match
            && (args.quit_after_match()
                || matches!(
                    mode,
                    SearchMode::Standard
                        | SearchMode::FilesWithMatches
                        | SearchMode::Count
                ));
        if !can_parallel_bin_convert {
            return Ok(ScanOutcome::FallbackSeq);
        }
        convert_nul_to_lf = true;
        binary_nul_offset = Some(nul_pos as u64);
    }

    let c0_n = if main_buf.len() < c0_cap && first_n == head_cap {
        main_buf.resize(c0_cap, 0);
        first_n
            + crate::trigram_index::read_at_full(
                file,
                &mut main_buf[first_n..c0_cap],
                first_n as u64,
            )?
    } else {
        first_n
    };

    #[cfg(target_os = "linux")]
    unsafe {
        use std::os::fd::AsRawFd;
        let _ = libc::posix_fadvise(
            file.as_raw_fd(),
            0,
            0,
            libc::POSIX_FADV_SEQUENTIAL,
        );
    }

    let check_binary_nul = check_binary_nul_init && !convert_nul_to_lf;
    let stop_any_chunk = convert_nul_to_lf && !count_lines_only;
    let stop_after_first = stop_any_chunk
        || args.quit_after_match()
        || (args.stats().is_none()
            && matches!(
                mode,
                SearchMode::FilesWithMatches | SearchMode::FilesWithoutMatch
            ));
    let need_line_numbers = !convert_nul_to_lf
        && args.line_number_needed()
        && !args.quit_after_match()
        && matches!(mode, SearchMode::Standard | SearchMode::JSON);
    let max_chunk0_bytes =
        if count_lines_only || stop_after_first || num_chunks <= 2 {
            usize::MAX
        } else {
            (MAX_BUFFERED_MATCH_BYTES / num_chunks).clamp(4 * 1024, 64 * 1024)
        };

    let mut base_worker_searcher = grep::searcher::SearcherBuilder::new();
    base_worker_searcher
        .line_terminator(grep::matcher::LineTerminator::byte(b'\n'))
        .line_number(need_line_numbers)
        .multi_line(false)
        .memory_map(grep::searcher::MmapChoice::never())
        .bom_sniffing(false);
    let template_searcher = base_worker_searcher.build();

    let outcomes = DisjointOutcomes(
        (0..num_chunks)
            .map(|_| std::cell::UnsafeCell::new(ChunkOutcome::default()))
            .collect::<Vec<_>>()
            .into_boxed_slice(),
    );
    let first_match_chunk = AtomicUsize::new(usize::MAX);
    let earliest_nul_chunk = AtomicUsize::new(usize::MAX);
    let io_abort = AtomicBool::new(false);
    let fallback_to_seq = AtomicBool::new(false);
    let buffered_bytes = AtomicUsize::new(0);
    let first_io_err: Mutex<Option<io::Error>> = Mutex::new(None);

    let ctx = SliceCtx {
        num_chunks,
        chunk_size,
        file,
        file_len,
        bin_mode,
        need_line_numbers,
        count_lines_only,
        check_binary_nul,
        convert_nul_to_lf,
        check_gnu_utf8,
        check_gnu_utf8_only_match,
        need_bin_even_on_zero,
        stop_after_first,
        stop_any_chunk,
        max_chunk0_bytes,
        outcomes: &outcomes,
        first_match_chunk: &first_match_chunk,
        earliest_nul_chunk: &earliest_nul_chunk,
        io_abort: &io_abort,
        fallback_to_seq: &fallback_to_seq,
        buffered_bytes: &buffered_bytes,
        first_io_err: &first_io_err,
    };

    let probe_chunks = (num_chunks / 8).clamp(1, 4).min(num_chunks);
    let mut main_searcher = template_searcher.clone();
    let t_probe = Instant::now();
    let mut probed_bytes = 0usize;
    for c in 0..probe_chunks {
        if ctx.should_skip(c) {
            break;
        }
        let preloaded = (c == 0).then_some(c0_n);
        probed_bytes += ctx.process_chunk(
            c,
            preloaded,
            &mut main_buf,
            &mut main_overflow,
            base_matcher,
            &mut main_searcher,
        );
    }
    let probe_secs = t_probe.elapsed().as_secs_f64();

    if probe_chunks < num_chunks
        && !ctx.should_skip(probe_chunks)
        && first_io_err.lock().unwrap().is_none()
    {
        const DDR5_BUDGET_BPS: f64 = 56_000_000_000.0;
        let core_bps = (probed_bytes.max(1) as f64) / probe_secs.max(1e-9);
        let cap_w = match (file_len >= 64 << 20, core_bps >= 4_500_000_000.0) {
            (true, true) => max_workers.min(12),
            (true, false) => max_workers.min(16),
            (false, true) => max_workers.min(6),
            (false, false) => max_workers.min(8),
        };
        let min_w = cap_w.min(if file_len >= 32 << 20 { 4 } else { 3 });
        let rem_chunks = num_chunks - probe_chunks;
        let batch_chunks = (rem_chunks / (cap_w.max(1) * 2))
            .clamp(1, MAX_WORKER_BATCH_CHUNKS);
        let rem_batches = rem_chunks.div_ceil(batch_chunks);
        let dyn_workers = ((DDR5_BUDGET_BPS / core_bps).ceil() as usize)
            .clamp(min_w, cap_w.max(min_w))
            .min(rem_batches.max(1));

        let next_chunk = AtomicUsize::new(probe_chunks);
        let run_worker =
            |slot: &mut [u8], mut ov: Vec<u8>, mut srch: Searcher, m: &M| {
                loop {
                    let base_c =
                        next_chunk.fetch_add(batch_chunks, Ordering::Relaxed);
                    if base_c >= num_chunks || ctx.should_skip(base_c) {
                        break;
                    }
                    for c in base_c..(base_c + batch_chunks).min(num_chunks) {
                        if ctx.should_skip(c) {
                            break;
                        }
                        let _ = ctx.process_chunk(
                            c, None, slot, &mut ov, m, &mut srch,
                        );
                    }
                }
            };

        if dyn_workers <= 1 {
            run_worker(
                &mut main_buf,
                main_overflow,
                main_searcher,
                base_matcher,
            );
        } else {
            std::thread::scope(|scope| {
                for _ in 1..dyn_workers {
                    let (srch, m) =
                        (template_searcher.clone(), base_matcher.clone());
                    let _ = std::thread::Builder::new()
                        .stack_size(128 * 1024)
                        .spawn_scoped(scope, move || {
                            let mut slot = vec![0u8; base_cap];
                            run_worker(&mut slot, Vec::new(), srch, &m);
                        });
                }
                run_worker(
                    &mut main_buf,
                    main_overflow,
                    main_searcher,
                    base_matcher,
                );
            });
        }
    }
    drop(main_buf);

    if fallback_to_seq.load(Ordering::Relaxed) {
        return Ok(ScanOutcome::FallbackSeq);
    }
    if let Some(err) = first_io_err.into_inner().unwrap() {
        return Err(err);
    }

    let mut vec_outcomes: Vec<ChunkOutcome> = outcomes
        .0
        .into_vec()
        .into_iter()
        .map(std::cell::UnsafeCell::into_inner)
        .collect();
    if bin_mode == BinMode::Quit {
        let nul_c = earliest_nul_chunk.load(Ordering::Relaxed);
        if nul_c < vec_outcomes.len() {
            vec_outcomes.truncate(nul_c + 1);
        }
    }
    let (
        mut base_line,
        mut total_count,
        mut saw_any_nul,
        mut has_any_spans,
        mut saw_long_line,
    ) = (1u64, 0u64, false, false, false);
    for (idx, out) in vec_outcomes.iter_mut().enumerate() {
        // Whether a NUL past the header ends the search depends on how the file is read (`--mmap`
        // only inspects matching lines), so leave that call to the sequential searcher.
        if stop_after_first && out.has_nul && !has_any_spans {
            return Ok(ScanOutcome::FallbackSeq);
        }
        saw_any_nul |= out.has_nul;
        saw_long_line |= out.may_grow_linebuf;
        total_count += out.match_count;
        out.base_line = base_line;
        base_line += out.newline_count;
        if !out.spans.is_empty() {
            has_any_spans = true;
            if stop_after_first {
                // A NUL in the sequential read block holding the match hides
                // the match (`64 KiB`, or `96 KiB` in GNU compat mode, or a
                // grown `LineBuffer` if any earlier line exceeded 64 KiB).
                if bin_mode == BinMode::Quit {
                    let seq_read_cap = if crate::messages::is_gnu_grep_compat()
                    {
                        96 * 1024
                    } else {
                        BINARY_HEADER_CHECK
                    };
                    let (span_abs, _, s, e) = out.spans[0];
                    let span_len = (e - s) as usize;
                    if idx + 1 < num_chunks
                        && (saw_long_line || span_len >= seq_read_cap)
                    {
                        return Ok(ScanOutcome::FallbackSeq);
                    }
                    let mut tail = vec![0u8; seq_read_cap];
                    let n = crate::trigram_index::read_at_full(
                        file, &mut tail, span_abs,
                    )?;
                    if memchr::memchr(0, &tail[..n]).is_some() {
                        return Ok(ScanOutcome::FallbackSeq);
                    }
                }
                out.spans.truncate(1);
                vec_outcomes.truncate(idx + 1);
                break;
            }
        }
    }
    if stop_any_chunk && !has_any_spans {
        return Ok(ScanOutcome::ZeroMatch);
    }
    if !stop_after_first
        && saw_any_nul
        && (total_count > 0
            || has_any_spans
            || need_bin_even_on_zero
            || bin_mode == BinMode::Quit)
    {
        return Ok(ScanOutcome::FallbackSeq);
    }
    Ok(ScanOutcome::Replay {
        outcomes: vec_outcomes,
        need_line_numbers,
        precounted: count_lines_only.then_some(total_count),
        binary_nul_offset,
        file_len,
    })
}

fn replay_into_worker<W: WriteColor>(
    worker: &mut SearchWorker<W>,
    path: &Path,
    outcomes: &[ChunkOutcome],
    need_line_numbers: bool,
    precounted: Option<u64>,
    binary_nul_offset: Option<u64>,
    total_bytes: u64,
) -> io::Result<SearchResult> {
    let (matcher_enum, searcher, printer) =
        worker.matcher_searcher_and_printer_mut();
    let prev_bin = searcher.binary_detection().clone();
    searcher.set_binary_detection(if binary_nul_offset.is_some() {
        grep::searcher::BinaryDetection::convert(0)
    } else {
        grep::searcher::BinaryDetection::none()
    });
    let res = dispatch_matcher!(matcher_enum, |m| {
        replay_with_concrete_matcher(
            m,
            searcher,
            printer,
            path,
            outcomes,
            need_line_numbers,
            precounted,
            binary_nul_offset,
            total_bytes,
        )
    });
    searcher.set_binary_detection(prev_bin);
    res
}

fn replay_with_concrete_matcher<M: Matcher, W: WriteColor>(
    matcher: &M,
    searcher: &mut Searcher,
    printer: &mut Printer<W>,
    path: &Path,
    outcomes: &[ChunkOutcome],
    need_line_numbers: bool,
    precounted: Option<u64>,
    binary_nul_offset: Option<u64>,
    total_bytes: u64,
) -> io::Result<SearchResult> {
    let iter = || {
        outcomes.iter().flat_map(move |out| {
            let base = out.base_line;
            let arena = out.arena.as_slice();
            out.spans.iter().map(move |&(abs_off, line_in_chunk, s, e)| {
                let from = s as usize - usize::from(abs_off > 0);
                (
                    &arena[from..e as usize],
                    abs_off,
                    need_line_numbers.then_some(base + line_in_chunk),
                )
            })
        })
    };
    match *printer {
        Printer::Standard(ref mut p) => {
            if binary_nul_offset.is_some() {
                let has_match = outcomes.iter().any(|o| !o.spans.is_empty());
                if !has_match {
                    return Ok(SearchResult::new(false, None));
                }
                if crate::messages::is_gnu_grep_compat() {
                    let _ = io::Write::flush(p.get_mut());
                    crate::messages::eprint_gnu_binary_match(path);
                    return Ok(SearchResult::new(true, None));
                }
            }
            let mut sink = p.sink_with_path(matcher, path);
            replay_lines(
                searcher,
                iter(),
                total_bytes,
                binary_nul_offset,
                &mut sink,
            )?;
            Ok(SearchResult::new(sink.has_match(), sink.stats().cloned()))
        }
        Printer::Summary(ref mut p) => {
            let mut sink = p.sink_with_path(matcher, path);
            if let Some(cnt) = precounted {
                searcher.finish_sink_only(total_bytes, &mut sink, |s| {
                    s.add_precounted_matches(cnt)
                })?;
            } else {
                replay_lines(searcher, iter(), total_bytes, None, &mut sink)?;
            }
            Ok(SearchResult::new(sink.has_match(), sink.stats().cloned()))
        }
        Printer::JSON(ref mut p) => {
            let mut sink = p.sink_with_path(matcher, path);
            replay_lines(searcher, iter(), total_bytes, None, &mut sink)?;
            Ok(SearchResult::new(sink.has_match(), Some(sink.stats().clone())))
        }
    }
}
