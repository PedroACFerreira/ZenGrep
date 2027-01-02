/*!
Parallel search of a single large file.

The file is split into fixed-size chunks sized to stay inside one core's L2
cache. Workers claim chunks in file order, read each into a reusable buffer
with positional reads (or borrow it from a shared mapping under an explicit
`--mmap`), and collect matching lines into per-chunk arenas that are replayed
in order through the ordinary printer. Dense match streams and inputs whose
binary handling depends on read order are left to the sequential searcher.
*/

use std::{
    any::Any,
    cell::Cell,
    fs::File,
    io,
    ops::Range,
    panic::{AssertUnwindSafe, catch_unwind, resume_unwind},
    path::Path,
    sync::{
        Condvar, Mutex, MutexGuard, PoisonError,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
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
    search::{Printer, SearchResult, SearchWorker},
};

use crate::search::dispatch_matcher;
use crate::trigram_index::read_at_full as pread_full;

const MIN_SINGLE_FILE_BYTES: u64 = 512 * 1024;
/// Upper bound on the per-chunk bookkeeping table for very large files.
const MAX_CHUNKS: u64 = 64 * 1024;
const OVERLAP: usize = 32 * 1024;
const BINARY_HEADER_CHECK: usize = 64 * 1024;
/// Consecutive chunks per claim. Reading runs of neighbours is measurably
/// faster than interleaving every chunk between workers.
const MAX_WORKER_BATCH_CHUNKS: usize = 8;
const MAX_WORKERS: usize = 256;
/// What one more helper costs in wakeup, buffer page faults and teardown.
const HELPER_COST: Duration = Duration::from_micros(150);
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

/// Gives a helper thread its own handle where sharing one would serialize it.
///
/// Windows runs reads on a synchronous file object one at a time, and
/// duplicated handles (`File::try_clone`) share that object, so only opening
/// the path again lets reads overlap. `None` means "use the shared handle".
fn reopen_for_helper(path: &Path, file_len: u64) -> Option<File> {
    if !cfg!(windows) {
        return None;
    }
    let file = File::open(path).ok()?;
    file.metadata().is_ok_and(|m| m.len() == file_len).then_some(file)
}

/// Replaces every NUL in `buf` with `\n`, writing only to blocks that hold one.
fn replace_nul_with_lf(buf: &mut [u8]) {
    const BLOCK: usize = 4096;

    // Compiles to a compare-and-blend at the widest vector size enabled in
    // the caller: 16 bytes by default on x86-64 and AArch64.
    #[inline(always)]
    fn blend(block: &mut [u8]) {
        for b in block {
            *b = if *b == 0 { b'\n' } else { *b };
        }
    }
    #[cfg(target_arch = "x86_64")]
    #[target_feature(enable = "avx2")]
    fn blend_avx2(block: &mut [u8]) {
        blend(block);
    }

    #[cfg(target_arch = "x86_64")]
    let has_avx2 = std::is_x86_feature_detected!("avx2");
    let mut rest = buf;
    while let Some(first) = memchr::memchr(0, rest) {
        let end = (first + BLOCK).min(rest.len());
        let (head, tail) = rest.split_at_mut(end);
        let block = &mut head[first..];
        #[cfg(target_arch = "x86_64")]
        if has_avx2 {
            // SAFETY: AVX2 support was just detected.
            unsafe { blend_avx2(block) };
            rest = tail;
            continue;
        }
        blend(block);
        rest = tail;
    }
}

type Job<'a> = dyn Fn() + Sync + 'a;

#[derive(Default)]
struct PoolState {
    job: Option<&'static Job<'static>>,
    /// Helpers still wanted for `job`.
    wanted: usize,
    /// Helpers currently inside `job`.
    running: usize,
    panic: Option<Box<dyn Any + Send>>,
}

/// Helper threads reused by every sliced file in the process.
///
/// Threads start on first use and park on a condition variable between files.
/// They are detached and end with the process.
struct WorkerPool {
    state: Mutex<PoolState>,
    wake: Condvar,
    idle: Condvar,
    /// Threads started so far. Locked for as long as a caller owns the pool.
    started: Mutex<usize>,
}

static POOL: WorkerPool = WorkerPool {
    state: Mutex::new(PoolState {
        job: None,
        wanted: 0,
        running: 0,
        panic: None,
    }),
    wake: Condvar::new(),
    idle: Condvar::new(),
    started: Mutex::new(0),
};

impl WorkerPool {
    fn lock(&self) -> MutexGuard<'_, PoolState> {
        // No code that can panic runs while the state is locked.
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Runs `main` here while up to `helpers` pool threads run `job`.
    ///
    /// `main` must be able to finish all of the work alone: helpers may start
    /// late or, when the pool is busy or threads cannot be created, never.
    /// `job` must return only once no work is left to claim. A panic in `job`
    /// resumes on this thread after every helper has stopped.
    fn run(&'static self, helpers: usize, job: &Job<'_>, main: impl FnOnce()) {
        /// Withdraws the job and waits until no helper can still touch it,
        /// even when `main` unwinds.
        struct Retire(&'static WorkerPool);
        impl Drop for Retire {
            fn drop(&mut self) {
                let mut state = self.0.lock();
                state.wanted = 0;
                state.job = None;
                while state.running > 0 {
                    state = self
                        .0
                        .idle
                        .wait(state)
                        .unwrap_or_else(PoisonError::into_inner);
                }
            }
        }

        let Ok(mut started) = self.started.try_lock() else {
            return main();
        };
        // SAFETY: only the lifetime changes. `Retire` keeps this call from
        // returning or unwinding until every helper is done with `job`.
        let job = unsafe {
            std::mem::transmute::<&Job<'_>, &'static Job<'static>>(job)
        };
        {
            let mut state = self.lock();
            state.job = Some(job);
            state.wanted = helpers;
        }
        let retire = Retire(self);
        if *started > helpers {
            (0..helpers).for_each(|_| self.wake.notify_one());
        } else {
            self.wake.notify_all();
        }
        while *started < helpers {
            let spawned = std::thread::Builder::new()
                .name("zrg-slice".to_owned())
                .stack_size(256 * 1024)
                .spawn(move || self.helper_loop());
            if spawned.is_err() {
                break;
            }
            *started += 1;
        }
        main();
        drop(retire);
        let panic = self.lock().panic.take();
        drop(started);
        if let Some(payload) = panic {
            resume_unwind(payload);
        }
    }

    fn helper_loop(&self) {
        let mut state = self.lock();
        loop {
            let Some(job) = state.job.filter(|_| state.wanted > 0) else {
                state = self
                    .wake
                    .wait(state)
                    .unwrap_or_else(PoisonError::into_inner);
                continue;
            };
            state.wanted -= 1;
            state.running += 1;
            drop(state);
            let result = catch_unwind(AssertUnwindSafe(job));
            state = self.lock();
            state.running -= 1;
            // The work ran out, so nobody else needs to start on it.
            state.wanted = 0;
            if let Err(payload) = result {
                state.panic.get_or_insert(payload);
            }
            if state.running == 0 {
                self.idle.notify_one();
            }
        }
    }
}

/// Read buffers each thread keeps between chunks and files.
#[derive(Default)]
struct ReadBufs {
    slot: Vec<u8>,
    overflow: Vec<u8>,
}

thread_local! {
    static READ_BUFS: Cell<ReadBufs> = const {
        Cell::new(ReadBufs { slot: Vec::new(), overflow: Vec::new() })
    };
}

struct ReadBufsGuard(ReadBufs);

impl std::ops::Deref for ReadBufsGuard {
    type Target = ReadBufs;

    #[inline]
    fn deref(&self) -> &ReadBufs {
        &self.0
    }
}

impl std::ops::DerefMut for ReadBufsGuard {
    #[inline]
    fn deref_mut(&mut self) -> &mut ReadBufs {
        &mut self.0
    }
}

impl Drop for ReadBufsGuard {
    #[inline]
    fn drop(&mut self) {
        READ_BUFS.set(std::mem::take(&mut self.0));
    }
}

fn take_read_bufs(slot_len: usize) -> ReadBufsGuard {
    let mut bufs = ReadBufsGuard(READ_BUFS.take());
    if bufs.slot.len() < slot_len {
        bufs.slot = vec![0u8; slot_len];
    }
    bufs
}

/// Lends this thread's buffers to `f` with `slot` at least `slot_len` long.
fn with_read_bufs<R>(
    slot_len: usize,
    f: impl FnOnce(&mut ReadBufs) -> R,
) -> R {
    let mut bufs = take_read_bufs(slot_len);
    f(&mut bufs)
}

/// Chunk size for a file: a quarter of L2, so that the search, NUL check and
/// line count all reuse the bytes the read just brought into the cache.
/// Doubling it halves the system calls but measured no faster on any size.
fn chunk_size_for(file_len: u64, l2_bytes: usize) -> usize {
    let floor = file_len.div_ceil(MAX_CHUNKS).next_power_of_two();
    (l2_bytes / 4)
        .clamp(128 * 1024, 256 * 1024)
        .max(usize::try_from(floor).unwrap_or(usize::MAX / 4))
}

/// Threads (including the caller) worth using for `chunks` more chunks that
/// take one thread `per_chunk` each.
///
/// `n` threads finish in about `work / n + n * HELPER_COST`, which is smallest
/// at the square root of `work / HELPER_COST`. Fast literals on small files
/// stay on a few threads; slow patterns and large files use every core.
fn target_workers(
    chunks: usize,
    per_chunk: Duration,
    max_threads: usize,
) -> usize {
    let work = per_chunk.as_nanos().saturating_mul(chunks as u128);
    let best = (work / HELPER_COST.as_nanos()).isqrt();
    usize::try_from(best)
        .unwrap_or(usize::MAX)
        .min(max_threads)
        .min(chunks + 1)
        .clamp(1, MAX_WORKERS)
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
        // Windows device namespace: opening a pipe twice is not harmless.
        || (cfg!(windows) && b.starts_with(b"\\\\.\\"))
}

/// Opens `haystack` when it is a regular file searched as is, that is, without
/// a preprocessor or decompressor. Anything else is for `SearchWorker::search`.
#[cfg(unix)]
fn open_plain_file<W: WriteColor>(
    _args: &HiArgs,
    haystack: &Haystack,
    worker: &mut SearchWorker<W>,
) -> io::Result<Option<File>> {
    if !worker.uses_plain_file_search(haystack.path())
        || !haystack.is_probably_regular_file()
    {
        return Ok(None);
    }
    worker.open_path_file(haystack.path()).map(Some)
}

#[cfg(windows)]
fn open_plain_file<W: WriteColor>(
    args: &HiArgs,
    haystack: &Haystack,
    _worker: &mut SearchWorker<W>,
) -> io::Result<Option<File>> {
    // Small files and open errors are left to the sequential searcher, which
    // opens the path itself.
    if haystack.is_stdin()
        || !args.can_parallel_slice_file()
        || is_pseudo_fs(haystack.path())
        || haystack.known_len().is_some_and(|n| n < MIN_SINGLE_FILE_BYTES)
    {
        return Ok(None);
    }
    Ok(File::open(haystack.path()).ok())
}

pub(crate) fn search_haystack<W: WriteColor>(
    args: &HiArgs,
    mode: SearchMode,
    haystack: &Haystack,
    worker: &mut SearchWorker<W>,
    mut sampled_bytes: Option<&mut u64>,
) -> io::Result<SearchResult> {
    let Some(file) = open_plain_file(args, haystack, worker)? else {
        if let (Some(acc), Some(len)) = (sampled_bytes, haystack.known_len()) {
            *acc = acc.saturating_add(len);
        }
        return worker.search(haystack);
    };
    let reg_len = haystack.known_len().or_else(|| {
        file.metadata().ok().filter(|m| m.is_file()).map(|m| m.len())
    });
    if let (Some(acc), Some(len)) = (sampled_bytes.as_deref_mut(), reg_len) {
        *acc = acc.saturating_add(len);
    }
    if let Some(file_len) = reg_len
        && file_len >= MIN_SINGLE_FILE_BYTES
        && args.can_parallel_slice_file()
        && args.intra_file_threads() > 1
        && !is_pseudo_fs(haystack.path())
    {
        let bin_mode = if args.binary_is_none() {
            BinMode::None
        } else if if haystack.is_explicit() {
            args.explicit_quits_on_nul()
        } else {
            args.implicit_quits_on_nul()
        } {
            BinMode::Quit
        } else {
            BinMode::Convert
        };
        let threads = args.intra_file_threads();
        let scanned = dispatch_matcher!(worker.matcher(), |m| {
            scan_parallel_with_matcher(
                args,
                mode,
                bin_mode,
                haystack.path(),
                &file,
                file_len,
                threads,
                m,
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
    #[cfg(unix)]
    return worker.search_open_haystack_file(
        haystack,
        &file,
        reg_len.filter(|&n| n > 0),
    );
    #[cfg(not(unix))]
    worker.search(haystack)
}

/// Where the complete lines belonging to a chunk were found.
enum Lines {
    Slot(Range<usize>),
    Overflow(Range<usize>),
}

struct SliceCtx<'a> {
    num_chunks: usize,
    chunk_size: usize,
    path: &'a Path,
    file: &'a File,
    file_len: u64,
    bin_mode: BinMode,
    mmap_binary_semantics: bool,
    need_line_numbers: bool,
    count_lines_only: bool,
    /// Count the lines that do not match. Implies `count_lines_only`.
    invert_match: bool,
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

    /// Finds the lines that belong to chunk `c`: those starting after its
    /// first `\n` (or at the start of the file) up to and including the line
    /// that crosses into the next chunk.
    ///
    /// The first `have` bytes of the chunk must already be in `bufs.slot`.
    fn load_lines(
        &self,
        c: usize,
        have: usize,
        file: &File,
        bufs: &mut ReadBufs,
    ) -> io::Result<Option<Lines>> {
        let start = (c as u64) * (self.chunk_size as u64);
        let want =
            self.file_len
                .saturating_sub(start)
                .min((self.chunk_size + OVERLAP) as u64) as usize;
        let slot = &mut bufs.slot[..want];
        let n =
            have + pread_full(file, &mut slot[have..], start + have as u64)?;
        let slot = &mut slot[..n];
        if self.convert_nul_to_lf {
            replace_nul_with_lf(slot);
        }
        let first = if c == 0 {
            0
        } else {
            match memchr::memchr(b'\n', &slot[..n.min(self.chunk_size)]) {
                Some(i) => i + 1,
                None => return Ok(None),
            }
        };
        if c + 1 == self.num_chunks || n <= self.chunk_size {
            return Ok(Some(Lines::Slot(first..n)));
        }
        if let Some(i) = memchr::memchr(b'\n', &slot[self.chunk_size..]) {
            return Ok(Some(Lines::Slot(first..self.chunk_size + i + 1)));
        }

        let long = &mut bufs.overflow;
        long.clear();
        long.extend_from_slice(slot);
        while start + (long.len() as u64) < self.file_len {
            let have = long.len();
            if have >= MAX_LINE_OVERFLOW_BYTES {
                self.fallback_to_seq.store(true, Ordering::Relaxed);
                return Ok(None);
            }
            let step = (self.file_len - start - have as u64).min(256 * 1024);
            long.resize(have + step as usize, 0);
            let n = pread_full(file, &mut long[have..], start + have as u64)?;
            long.truncate(have + n);
            if n == 0 {
                break;
            }
            if self.convert_nul_to_lf {
                replace_nul_with_lf(&mut long[have..]);
            }
            if let Some(i) = memchr::memchr(b'\n', &long[have..]) {
                long.truncate(have + i + 1);
                break;
            }
        }
        Ok(Some(Lines::Overflow(first..long.len())))
    }

    fn process_chunk<M: Matcher>(
        &self,
        c: usize,
        have: usize,
        file: &File,
        bufs: &mut ReadBufs,
        matcher: &M,
        local_searcher: &mut Searcher,
    ) {
        let lines = match self.load_lines(c, have, file, bufs) {
            Ok(Some(lines)) => lines,
            Ok(None) => return,
            Err(err) => return self.record_io_err(err),
        };
        self.search_lines(c, &lines, bufs, matcher, local_searcher);
        if matches!(lines, Lines::Overflow(_)) {
            bufs.overflow = Vec::new();
        }
    }

    fn search_lines<M: Matcher>(
        &self,
        c: usize,
        lines: &Lines,
        bufs: &mut ReadBufs,
        matcher: &M,
        local_searcher: &mut Searcher,
    ) {
        let chunk_start = (c as u64) * (self.chunk_size as u64);
        let (slice, chunk_abs_start) = match *lines {
            Lines::Slot(ref r) => {
                (&bufs.slot[r.clone()], chunk_start + r.start as u64)
            }
            Lines::Overflow(ref r) => {
                (&bufs.overflow[r.clone()], chunk_start + r.start as u64)
            }
        };
        if slice.is_empty() {
            return;
        }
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
        let init_line = self.need_line_numbers.then_some(0);
        if let Err(e) = local_searcher.search_slice_with_offsets(
            matcher,
            slice,
            sink,
            chunk_abs_start,
            init_line,
        ) {
            self.record_io_err(e);
            return;
        }
        if self.fallback_to_seq.load(Ordering::Relaxed) {
            return;
        }

        if self.invert_match {
            let (has_nul, newlines) =
                scan_nul_and_count_lf(slice, self.check_binary_nul, true);
            if has_nul {
                self.fallback_to_seq.store(true, Ordering::Relaxed);
                return;
            }
            let lines = newlines + u64::from(!slice.ends_with(b"\n"));
            // SAFETY: `c` is uniquely owned by this thread.
            let slot = unsafe { &mut *self.outcomes.0[c].get() };
            slot.match_count = lines - local_match_count;
            return;
        }

        // The search already counted lines up to the last match, and the sink
        // already checked matching lines for NUL, so only scan what is left.
        let rel = |abs: u64| (abs - chunk_abs_start) as usize;
        let (first_match, last_match, lines_before_last) =
            match (local_spans.first(), local_spans.last()) {
                (Some(first), Some(last)) => {
                    (rel(first.0), rel(last.0), last.1)
                }
                _ => (0, 0, 0),
            };
        if self.check_binary_nul
            && memchr::memchr(0, &slice[..first_match]).is_some()
        {
            self.fallback_to_seq.store(true, Ordering::Relaxed);
            return;
        }
        let has_any_local = local_match_count > 0 || !local_spans.is_empty();
        let count_lf_now = self.need_line_numbers && (c + 1) < self.num_chunks;
        let (mut has_nul, mut newline_count) = scan_nul_and_count_lf(
            &slice[last_match..],
            self.check_binary_nul,
            count_lf_now,
        );
        if count_lf_now {
            newline_count += lines_before_last;
        }
        if self.check_binary_nul && !has_nul {
            has_nul =
                memchr::memchr(0, &slice[first_match..last_match]).is_some();
        }
        let may_grow = self.stop_after_first
            && self.bin_mode == BinMode::Quit
            && (matches!(lines, Lines::Overflow(_))
                || slice_may_exceed_64k_line(slice));
        if has_nul && self.bin_mode == BinMode::Quit {
            self.earliest_nul_chunk.fetch_min(c, Ordering::Relaxed);
        }
        if has_nul
            && self.bin_mode == BinMode::Convert
            && !self.mmap_binary_semantics
            && !has_any_local
            && !self.need_bin_even_on_zero
        {
            // Reading converts NUL to `\n`, which can create matches. A mapped
            // file is searched as is, so there the first search was final.
            let converted = match *lines {
                Lines::Slot(ref r) => &mut bufs.slot[r.clone()],
                Lines::Overflow(ref r) => &mut bufs.overflow[r.clone()],
            };
            replace_nul_with_lf(converted);
            let mut probe = FoundAnySink { found: false };
            if local_searcher
                .search_slice_with_offsets(
                    matcher,
                    converted,
                    &mut probe,
                    chunk_abs_start,
                    None,
                )
                .is_err()
                || probe.found
            {
                self.fallback_to_seq.store(true, Ordering::Relaxed);
                return;
            }
        }
        if has_nul && (self.need_bin_even_on_zero || has_any_local) {
            self.fallback_to_seq.store(true, Ordering::Relaxed);
            return;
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
    }
}

fn scan_parallel_with_matcher<M>(
    args: &HiArgs,
    mode: SearchMode,
    bin_mode: BinMode,
    path: &Path,
    file: &File,
    file_len: u64,
    max_threads: usize,
    base_matcher: &M,
) -> io::Result<ScanOutcome>
where
    M: Matcher + Clone + Send + Sync,
{
    let chunk_size =
        chunk_size_for(file_len, crate::hw_topo::l2_cache_bytes());
    const MAX_CHUNK_BYTES: usize = 8 * 1024 * 1024;
    if chunk_size > MAX_CHUNK_BYTES {
        return Ok(ScanOutcome::FallbackSeq);
    }
    let slot_len = chunk_size + OVERLAP;
    let Ok(num_chunks) = usize::try_from(file_len.div_ceil(chunk_size as u64))
    else {
        return Ok(ScanOutcome::FallbackSeq);
    };
    #[cfg(target_os = "linux")]
    {
        use std::os::fd::{AsFd, AsRawFd};
        let mut st = std::mem::MaybeUninit::<libc::statfs>::uninit();
        if unsafe { libc::fstatfs(file.as_fd().as_raw_fd(), st.as_mut_ptr()) }
            == 0
        {
            let f_type = unsafe { st.assume_init_ref().f_type as u64 };
            // PROC_SUPER_MAGIC (0x9fa0), SYSFS_MAGIC (0x62656572), DEBUGFS_MAGIC (0x64626720), TRACEFS_MAGIC (0x74726163)
            if matches!(
                f_type,
                0x9fa0 | 0x6265_6572 | 0x6462_6720 | 0x7472_6163
            ) {
                return Ok(ScanOutcome::FallbackSeq);
            }
        }
    }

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

    // Look at the first 64 KiB alone so implicit binary files quit before
    // allocating chunk tables, waking helpers, or requesting readahead.
    let mut main_bufs = take_read_bufs(slot_len);
    let head_cap = file_len.min(BINARY_HEADER_CHECK as u64) as usize;
    let first_n = pread_full(file, &mut main_bufs.slot[..head_cap], 0)?;
    let head = &main_bufs.slot[..first_n];
    if !args.encoding_is_disabled()
        && (head.starts_with(b"\xEF\xBB\xBF")
            || head.starts_with(b"\xFF\xFE")
            || head.starts_with(b"\xFE\xFF"))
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
        // Under `--mmap` (or `<= 10` explicit files, which mirror `SliceByLine`
        // binary semantics), ripgrep searches without converting NUL to `\n`.
        let can_parallel_bin_convert = !args.has_mmap_binary_semantics()
            && !args.invert_match()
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

    #[cfg(target_os = "linux")]
    // SAFETY: advisory only, on a descriptor that `file` keeps open.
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
    // For `--files-without-match` ripgrep keeps reading past a match, and a NUL
    // anywhere later in an implicit file changes its exit code.
    let reads_past_match = bin_mode == BinMode::Quit
        && matches!(mode, SearchMode::FilesWithoutMatch);
    let stop_after_first = stop_any_chunk
        || (!reads_past_match
            && (args.quit_after_match()
                || (args.stats().is_none()
                    && matches!(
                        mode,
                        SearchMode::FilesWithMatches
                            | SearchMode::FilesWithoutMatch
                    ))));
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

    let mut searcher_builder = grep::searcher::SearcherBuilder::new();
    searcher_builder
        .line_terminator(grep::matcher::LineTerminator::byte(b'\n'))
        .line_number(need_line_numbers)
        .multi_line(false)
        .memory_map(grep::searcher::MmapChoice::never())
        .bom_sniffing(false);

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
        path,
        file,
        file_len,
        bin_mode,
        mmap_binary_semantics: args.has_mmap_binary_semantics(),
        need_line_numbers,
        count_lines_only,
        invert_match: args.invert_match(),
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

    // The first chunk runs alone: it often settles the answer or shows that the
    // output is too dense to buffer, and it times the pattern on this machine.
    let mut main_searcher = searcher_builder.build();
    let chunk0_started = Instant::now();
    ctx.process_chunk(
        0,
        first_n,
        file,
        &mut main_bufs,
        base_matcher,
        &mut main_searcher,
    );
    let rest = num_chunks - 1;
    let workers = target_workers(rest, chunk0_started.elapsed(), max_threads);
    let batch = (rest / (workers * 4)).clamp(1, MAX_WORKER_BATCH_CHUNKS);
    let next_chunk = AtomicUsize::new(1);
    let claim_chunks =
        |file: &File, bufs: &mut ReadBufs, m: &M, searcher: &mut Searcher| {
            loop {
                let first = next_chunk.fetch_add(batch, Ordering::Relaxed);
                if first >= num_chunks {
                    return;
                }
                for c in first..(first + batch).min(num_chunks) {
                    if ctx.should_skip(c) {
                        return;
                    }
                    ctx.process_chunk(c, 0, file, bufs, m, searcher);
                }
            }
        };
    let help = || {
        let own_file = reopen_for_helper(ctx.path, file_len);
        let file = own_file.as_ref().unwrap_or(ctx.file);
        // Each clone brings its own regex scratch space, which avoids
        // contention between workers.
        let m = base_matcher.clone();
        let mut searcher = searcher_builder.build();
        with_read_bufs(slot_len, |bufs| {
            claim_chunks(file, bufs, &m, &mut searcher)
        });
    };
    if !ctx.should_skip(1) {
        POOL.run(workers - 1, &help, || {
            claim_chunks(
                file,
                &mut main_bufs,
                base_matcher,
                &mut main_searcher,
            );
        });
    }
    drop(main_bufs);

    if fallback_to_seq.load(Ordering::Relaxed) {
        return Ok(ScanOutcome::FallbackSeq);
    }
    if workers > 1 {
        crate::telemetry::record_engine_path(
            crate::telemetry::PATH_PARALLEL_FILE,
        );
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
                    let n = pread_full(file, &mut tail, span_abs)?;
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn replaces_sparse_and_dense_nuls() {
        for len in [0, 1, 31, 33, 4095, 4097, 20_000] {
            for step in [1, 2, 7, 4096, 9001] {
                let mut buf: Vec<u8> = (0..len)
                    .map(|i| if i % step == 0 { 0 } else { b'a' })
                    .collect();
                let want: Vec<u8> = buf
                    .iter()
                    .map(|&b| if b == 0 { b'\n' } else { b })
                    .collect();
                replace_nul_with_lf(&mut buf);
                assert!(buf == want, "len {len}, step {step}");
            }
        }
    }

    #[test]
    fn chunk_size_follows_l2_and_bounds_the_table() {
        const MIB: u64 = 1 << 20;
        assert_eq!(chunk_size_for(MIB, 1 << 20), 256 * 1024);
        assert_eq!(chunk_size_for(MIB, 256 * 1024), 128 * 1024);
        assert_eq!(chunk_size_for(MIB, 16 << 20), 256 * 1024);
        let tib = MIB * MIB;
        assert!(
            tib.div_ceil(chunk_size_for(tib, 1 << 20) as u64) <= MAX_CHUNKS
        );
    }

    #[test]
    fn worker_count_scales_with_work() {
        let us = Duration::from_micros;
        // A 512 KiB literal search is over before a helper would start.
        assert_eq!(target_workers(1, us(60), 16), 1);
        assert_eq!(target_workers(1600, us(60), 16), 16);
        // Slow patterns fan out even on small files, one chunk each at most.
        assert_eq!(target_workers(3, us(100_000), 16), 4);
        assert_eq!(target_workers(1600, us(60), 1), 1);
        assert_eq!(target_workers(1600, Duration::ZERO, 16), 1);
    }

    fn test_pool() -> &'static WorkerPool {
        Box::leak(Box::new(WorkerPool {
            state: Mutex::default(),
            wake: Condvar::new(),
            idle: Condvar::new(),
            started: Mutex::new(0),
        }))
    }

    #[test]
    fn pool_runs_every_item_once_and_reuses_threads() {
        let pool = test_pool();
        for helpers in [3, 0, 1, 3, 2].repeat(200) {
            let next = AtomicUsize::new(0);
            let hits: Vec<AtomicUsize> =
                (0..64).map(|_| AtomicUsize::new(0)).collect();
            let work = || {
                while let Some(hit) =
                    hits.get(next.fetch_add(1, Ordering::Relaxed))
                {
                    hit.fetch_add(1, Ordering::Relaxed);
                }
            };
            pool.run(helpers, &work, work);
            assert!(hits.iter().all(|h| h.load(Ordering::Relaxed) == 1));
        }
        assert_eq!(*pool.started.lock().unwrap(), 3);
    }

    #[test]
    fn pool_propagates_helper_panics_and_survives_them() {
        let pool = test_pool();
        let entered = AtomicBool::new(false);
        let result = catch_unwind(AssertUnwindSafe(|| {
            let job = || {
                entered.store(true, Ordering::Release);
                panic!("helper failed");
            };
            pool.run(1, &job, || {
                while !entered.load(Ordering::Acquire) {
                    std::thread::yield_now();
                }
            });
        }));
        assert!(result.is_err());
        let ran = AtomicBool::new(false);
        pool.run(1, &|| {}, || ran.store(true, Ordering::Relaxed));
        assert!(ran.into_inner());
    }
}
