use std::{
    cell::RefCell,
    cmp,
    fs::File,
    io::{self, Read},
    path::Path,
};

use {
    encoding_rs_io::DecodeReaderBytesBuilder,
    grep_matcher::{LineTerminator, Match, Matcher},
};

use crate::{
    line_buffer::{
        self, BufferAllocation, DEFAULT_BUFFER_CAPACITY, LineBuffer,
        LineBufferBuilder, LineBufferReader, MAX_RETAINED_BUFFER_CAPACITY,
        alloc_error,
    },
    searcher::glue::{MultiLine, ReadByLine, SliceByLine},
    sink::{Sink, SinkError},
};

/// The largest file, in bytes, that the single-read fast path will try to
/// hold in memory. One extra byte is read so that a file that is exactly this
/// size is still distinguishable from a larger one.
#[cfg(unix)]
const MAX_SMALL: usize = 65_536;

pub use self::core::is_glibc_utf8;
pub use self::mmap::MmapChoice;
use self::mmap::SnapshotPlan;

mod core;
mod glue;
mod mmap;

/// We use this type alias since we want the ergonomics of a matcher's `Match`
/// type, but in practice, we use it for arbitrary ranges, so give it a more
/// accurate name. This is only used in the searcher's internals.
type Range = Match;

/// The behavior of binary detection while searching.
///
/// Binary detection is the process of _heuristically_ identifying whether a
/// given chunk of data is binary or not, and then taking an action based on
/// the result of that heuristic. The motivation behind detecting binary data
/// is that binary data often indicates data that is undesirable to search
/// using textual patterns. Of course, there are many cases in which this isn't
/// true, which is why binary detection is disabled by default.
///
/// Unfortunately, binary detection works differently depending on the type of
/// search being executed:
///
/// 1. When performing a search using a fixed size buffer, binary detection is
///    applied to the buffer's contents as it is filled. Binary detection must
///    be applied to the buffer directly because binary files may not contain
///    line terminators, which could result in exorbitant memory usage.
/// 2. When performing a search using memory maps or by reading data off the
///    heap, then binary detection is only guaranteed to be applied to the
///    parts corresponding to a match. When `Quit` is enabled, then the first
///    few KB of the data are searched for binary data.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct BinaryDetection(line_buffer::BinaryDetection);

impl BinaryDetection {
    /// No binary detection is performed. Data reported by the searcher may
    /// contain arbitrary bytes.
    ///
    /// This is the default.
    pub fn none() -> BinaryDetection {
        BinaryDetection(line_buffer::BinaryDetection::None)
    }

    /// Binary detection is performed by looking for the given byte.
    ///
    /// When searching is performed using a fixed size buffer, then the
    /// contents of that buffer are always searched for the presence of this
    /// byte. If it is found, then the underlying data is considered binary
    /// and the search stops as if it reached EOF.
    ///
    /// When searching is performed with the entire contents mapped into
    /// memory, then binary detection is more conservative. Namely, only a
    /// fixed sized region at the beginning of the contents are detected for
    /// binary data. As a compromise, any subsequent matching (or context)
    /// lines are also searched for binary data. If binary data is detected at
    /// any point, then the search stops as if it reached EOF.
    pub fn quit(binary_byte: u8) -> BinaryDetection {
        BinaryDetection(line_buffer::BinaryDetection::Quit(binary_byte))
    }

    /// Binary detection is performed by looking for the given byte, and
    /// replacing it with the line terminator configured on the searcher.
    /// (If the searcher is configured to use `CRLF` as the line terminator,
    /// then this byte is replaced by just `LF`.)
    ///
    /// When searching is performed using a fixed size buffer, then the
    /// contents of that buffer are always searched for the presence of this
    /// byte and replaced with the line terminator. In effect, the caller is
    /// guaranteed to never observe this byte while searching.
    ///
    /// When searching is performed with the entire contents mapped into
    /// memory, then this setting has no effect and is ignored.
    pub fn convert(binary_byte: u8) -> BinaryDetection {
        BinaryDetection(line_buffer::BinaryDetection::Convert(binary_byte))
    }

    /// If this binary detection uses the "quit" strategy, then this returns
    /// the byte that will cause a search to quit. In any other case, this
    /// returns `None`.
    pub fn quit_byte(&self) -> Option<u8> {
        match self.0 {
            line_buffer::BinaryDetection::Quit(b) => Some(b),
            _ => None,
        }
    }

    /// If this binary detection uses the "convert" strategy, then this returns
    /// the byte that will be replaced by the line terminator. In any other
    /// case, this returns `None`.
    pub fn convert_byte(&self) -> Option<u8> {
        match self.0 {
            line_buffer::BinaryDetection::Convert(b) => Some(b),
            _ => None,
        }
    }
}

/// An encoding to use when searching.
///
/// An encoding can be used to configure a [`SearcherBuilder`] to transcode
/// source data from an encoding to UTF-8 before searching.
///
/// An `Encoding` will always be cheap to clone.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Encoding(&'static encoding_rs::Encoding);

impl Encoding {
    /// Create a new encoding for the specified label.
    ///
    /// The encoding label provided is mapped to an encoding via the set of
    /// available choices specified in the
    /// [Encoding Standard](https://encoding.spec.whatwg.org/#concept-encoding-get).
    /// If the given label does not correspond to a valid encoding, then this
    /// returns an error.
    pub fn new(label: &str) -> Result<Encoding, ConfigError> {
        let label = label.as_bytes();
        match encoding_rs::Encoding::for_label_no_replacement(label) {
            Some(encoding) => Ok(Encoding(encoding)),
            None => {
                Err(ConfigError::UnknownEncoding { label: label.to_vec() })
            }
        }
    }
}

/// The internal configuration of a searcher. This is shared among several
/// search related types, but is only ever written to by the SearcherBuilder.
#[derive(Clone, Debug)]
pub struct Config {
    /// The line terminator to use.
    line_term: LineTerminator,
    /// Whether to invert matching.
    invert_match: bool,
    /// The number of lines after a match to include.
    after_context: usize,
    /// The number of lines before a match to include.
    before_context: usize,
    /// Whether to enable unbounded context or not.
    passthru: bool,
    /// Whether to count line numbers.
    line_number: bool,
    /// The maximum amount of heap memory to use.
    ///
    /// When not given, no explicit limit is enforced. When set to `0`, then
    /// only the memory map search strategy is available.
    heap_limit: Option<usize>,
    /// The memory map strategy.
    mmap: MmapChoice,
    /// The binary data detection strategy.
    binary: BinaryDetection,
    /// Whether to enable matching across multiple lines.
    multi_line: bool,
    /// An encoding that, when present, causes the searcher to transcode all
    /// input from the encoding to UTF-8.
    encoding: Option<Encoding>,
    /// Whether to do automatic transcoding based on a BOM or not.
    bom_sniffing: bool,
    /// Whether to stop searching when a non-matching line is found after a
    /// matching line.
    stop_on_nonmatch: bool,
    /// The maximum number of matches this searcher should emit.
    max_matches: Option<u64>,
    /// The maximum number of bytes that should be read from any source.
    max_bytes: Option<u64>,
    /// Default rolling line-buffer capacity in bytes.
    line_buffer_capacity: usize,
    /// When true, lines after `max_matches` are always reported as after-context
    /// (GNU `grep -m` semantics) rather than re-tested as matches.
    strict_after_context_on_limit: bool,
    /// When true, matched or contextual lines containing invalid UTF-8 are
    /// suppressed individually and flagged via `Sink::utf8_binary_line` while
    /// continuing to emit valid UTF-8 lines (GNU `grep` UTF-8 locale semantics).
    gnu_utf8_line_check: bool,
    /// Validate each `-o` (`only_matching`) slice for valid UTF-8 (GNU `grep`).
    gnu_utf8_only_match_check: bool,
    /// Fixed chunk read size per `LineBuffer::fill` read call (GNU `grep` `fillbuf`).
    gnu_block_read_size: Option<usize>,
}

impl Default for Config {
    fn default() -> Config {
        Config {
            line_term: LineTerminator::default(),
            invert_match: false,
            after_context: 0,
            before_context: 0,
            passthru: false,
            line_number: true,
            heap_limit: None,
            mmap: MmapChoice::default(),
            binary: BinaryDetection::default(),
            multi_line: false,
            encoding: None,
            bom_sniffing: true,
            stop_on_nonmatch: false,
            max_matches: None,
            max_bytes: None,
            line_buffer_capacity: DEFAULT_BUFFER_CAPACITY,
            strict_after_context_on_limit: false,
            gnu_utf8_line_check: false,
            gnu_utf8_only_match_check: false,
            gnu_block_read_size: None,
        }
    }
}

impl Config {
    /// Return the maximal amount of lines needed to fulfill this
    /// configuration's context.
    ///
    /// If this returns `0`, then no context is ever needed.
    fn max_context(&self) -> usize {
        cmp::max(self.before_context, self.after_context)
    }

    /// Build a line buffer from this configuration.
    fn line_buffer(&self) -> LineBuffer {
        let mut builder = LineBufferBuilder::new();
        builder
            .capacity(self.line_buffer_capacity)
            .gnu_block_read_size(self.gnu_block_read_size)
            .line_terminator(self.line_term.as_byte())
            .binary_detection(self.binary.0);

        if let Some(limit) = self.heap_limit {
            let base = self.line_buffer_capacity;
            let (capacity, additional) =
                if limit <= base { (limit, 0) } else { (base, limit - base) };
            builder
                .capacity(capacity)
                .buffer_alloc(BufferAllocation::Error(additional));
        }
        builder.build()
    }
}

/// An error that can occur when building a searcher.
///
/// This error occurs when a non-sensical configuration is present when trying
/// to construct a `Searcher` from a `SearcherBuilder`.
#[derive(Clone, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum ConfigError {
    /// Indicates that the heap limit configuration prevents all possible
    /// search strategies from being used. For example, if the heap limit is
    /// set to 0 and memory map searching is disabled or unavailable.
    SearchUnavailable,
    /// Occurs when a matcher reports a line terminator that is different than
    /// the one configured in the searcher.
    MismatchedLineTerminators {
        /// The matcher's line terminator.
        matcher: LineTerminator,
        /// The searcher's line terminator.
        searcher: LineTerminator,
    },
    /// Occurs when no encoding could be found for a particular label.
    UnknownEncoding {
        /// The provided encoding label that could not be found.
        label: Vec<u8>,
    },
}

impl std::error::Error for ConfigError {}

impl std::fmt::Display for ConfigError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match *self {
            ConfigError::SearchUnavailable => {
                write!(f, "grep config error: no available searchers")
            }
            ConfigError::MismatchedLineTerminators { matcher, searcher } => {
                write!(
                    f,
                    "grep config error: mismatched line terminators, \
                     matcher has {:?} but searcher has {:?}",
                    matcher, searcher
                )
            }
            ConfigError::UnknownEncoding { ref label } => write!(
                f,
                "grep config error: unknown encoding: {}",
                String::from_utf8_lossy(label),
            ),
        }
    }
}

/// A builder for configuring a searcher.
///
/// A search builder permits specifying the configuration of a searcher,
/// including options like whether to invert the search or to enable multi
/// line search.
///
/// Once a searcher has been built, it is beneficial to reuse that searcher
/// for multiple searches, if possible.
#[derive(Clone, Debug)]
pub struct SearcherBuilder {
    config: Config,
}

impl Default for SearcherBuilder {
    fn default() -> SearcherBuilder {
        SearcherBuilder::new()
    }
}

impl SearcherBuilder {
    /// Create a new searcher builder with a default configuration.
    pub fn new() -> SearcherBuilder {
        SearcherBuilder { config: Config::default() }
    }

    /// Build a searcher with the given matcher.
    pub fn build(&self) -> Searcher {
        let mut config = self.config.clone();
        if config.passthru {
            config.before_context = 0;
            config.after_context = 0;
        }

        let mut decode_builder = DecodeReaderBytesBuilder::new();
        decode_builder
            .encoding(self.config.encoding.as_ref().map(|e| e.0))
            .utf8_passthru(true)
            .strip_bom(self.config.bom_sniffing)
            .bom_override(true)
            .bom_sniffing(self.config.bom_sniffing);

        Searcher {
            config,
            decode_builder,
            decode_buffer: RefCell::new(Vec::new()),
            line_buffer: RefCell::new(self.config.line_buffer()),
            multi_line_buffer: RefCell::new(vec![]),
            #[cfg(unix)]
            small_file_buf: Vec::new(),
            gnu_only_matching_binary_hit: std::cell::Cell::new(false),
        }
    }

    /// Set the rolling line-buffer initial capacity in bytes.
    pub fn line_buffer_capacity(
        &mut self,
        capacity: usize,
    ) -> &mut SearcherBuilder {
        self.config.line_buffer_capacity = capacity.max(4096);
        self
    }

    /// Treat all lines emitted after `max_matches` strictly as after-context.
    pub fn strict_after_context_on_limit(
        &mut self,
        yes: bool,
    ) -> &mut SearcherBuilder {
        self.config.strict_after_context_on_limit = yes;
        self
    }

    /// Suppress invalid-UTF-8 matched/context lines individually while continuing
    /// to emit valid UTF-8 lines.
    pub fn gnu_utf8_line_check(&mut self, yes: bool) -> &mut SearcherBuilder {
        self.config.gnu_utf8_line_check = yes;
        self
    }

    /// Validate individual `-o` (`only_matching`) output slices for UTF-8.
    pub fn gnu_utf8_only_match_check(
        &mut self,
        yes: bool,
    ) -> &mut SearcherBuilder {
        self.config.gnu_utf8_only_match_check = yes;
        self
    }

    /// Read fixed-size chunks on each rolling line-buffer `fill` call.
    pub fn gnu_block_read_size(
        &mut self,
        block_size: Option<usize>,
    ) -> &mut SearcherBuilder {
        self.config.gnu_block_read_size = block_size;
        self
    }

    /// Set the line terminator that is used by the searcher.
    ///
    /// When using a searcher, if the matcher provided has a line terminator
    /// set, then it must be the same as this one. If they aren't, building
    /// a searcher will return an error.
    ///
    /// By default, this is set to `b'\n'`.
    pub fn line_terminator(
        &mut self,
        line_term: LineTerminator,
    ) -> &mut SearcherBuilder {
        self.config.line_term = line_term;
        self
    }

    /// Whether to invert matching, whereby lines that don't match are reported
    /// instead of reporting lines that do match.
    ///
    /// By default, this is disabled.
    pub fn invert_match(&mut self, yes: bool) -> &mut SearcherBuilder {
        self.config.invert_match = yes;
        self
    }

    /// Whether to count and include line numbers with matching lines.
    ///
    /// This is enabled by default. There is a small performance penalty
    /// associated with computing line numbers, so this can be disabled when
    /// this isn't desirable.
    pub fn line_number(&mut self, yes: bool) -> &mut SearcherBuilder {
        self.config.line_number = yes;
        self
    }

    /// Whether to enable multi line search or not.
    ///
    /// When multi line search is enabled, matches *may* match across multiple
    /// lines. Conversely, when multi line search is disabled, it is impossible
    /// for any match to span more than one line.
    ///
    /// **Warning:** multi line search requires having the entire contents to
    /// search mapped in memory at once. When searching files, memory maps
    /// will be used if possible and if they are enabled, which avoids using
    /// your program's heap. However, if memory maps cannot be used (e.g.,
    /// for searching streams like `stdin` or if transcoding is necessary),
    /// then the entire contents of the stream are read on to the heap before
    /// starting the search.
    ///
    /// This is disabled by default.
    pub fn multi_line(&mut self, yes: bool) -> &mut SearcherBuilder {
        self.config.multi_line = yes;
        self
    }

    /// Whether to include a fixed number of lines after every match.
    ///
    /// When this is set to a non-zero number, then the searcher will report
    /// `line_count` contextual lines after every match.
    ///
    /// This is set to `0` by default.
    pub fn after_context(
        &mut self,
        line_count: usize,
    ) -> &mut SearcherBuilder {
        self.config.after_context = line_count;
        self
    }

    /// Whether to include a fixed number of lines before every match.
    ///
    /// When this is set to a non-zero number, then the searcher will report
    /// `line_count` contextual lines before every match.
    ///
    /// This is set to `0` by default.
    pub fn before_context(
        &mut self,
        line_count: usize,
    ) -> &mut SearcherBuilder {
        self.config.before_context = line_count;
        self
    }

    /// Whether to enable the "passthru" feature or not.
    ///
    /// When passthru is enabled, it effectively treats all non-matching lines
    /// as contextual lines. In other words, enabling this is akin to
    /// requesting an unbounded number of before and after contextual lines.
    ///
    /// When passthru mode is enabled, any `before_context` or `after_context`
    /// settings are ignored by setting them to `0`.
    ///
    /// This is disabled by default.
    pub fn passthru(&mut self, yes: bool) -> &mut SearcherBuilder {
        self.config.passthru = yes;
        self
    }

    /// Set an approximate limit on the amount of heap space used by a
    /// searcher.
    ///
    /// The heap limit is enforced in two scenarios:
    ///
    /// * When searching using a fixed size buffer, the heap limit controls
    ///   how big this buffer is allowed to be. Assuming contexts are disabled,
    ///   the minimum size of this buffer is the length (in bytes) of the
    ///   largest single line in the contents being searched. If any line
    ///   exceeds the heap limit, then an error will be returned.
    /// * When performing a multi line search, a fixed size buffer cannot be
    ///   used. Thus, the only choices are to read the entire contents on to
    ///   the heap, or use memory maps. In the former case, the heap limit set
    ///   here is enforced.
    ///
    /// If a heap limit is set to `0`, then no heap space is used. If there are
    /// no alternative strategies available for searching without heap space
    /// (e.g., memory maps are disabled), then the searcher will return an error
    /// immediately.
    ///
    /// By default, no limit is set.
    pub fn heap_limit(
        &mut self,
        bytes: Option<usize>,
    ) -> &mut SearcherBuilder {
        self.config.heap_limit = bytes;
        self
    }

    /// Set the strategy to employ use of memory maps.
    ///
    /// Currently, there are only two strategies that can be employed:
    ///
    /// * **Automatic** - A searcher will use heuristics, including but not
    ///   limited to file size and platform, to determine whether to use memory
    ///   maps or not.
    /// * **Never** - Memory maps will never be used. If multi line search is
    ///   enabled, then the entire contents will be read on to the heap before
    ///   searching begins.
    ///
    /// The default behavior is **never**. Generally speaking, and perhaps
    /// against conventional wisdom, memory maps don't necessarily enable
    /// faster searching. For example, depending on the platform, using memory
    /// maps while searching a large directory can actually be quite a bit
    /// slower than using normal read calls because of the overhead of managing
    /// the memory maps.
    ///
    /// Memory maps can be faster in some cases however. On some platforms,
    /// when searching a very large file that *is already in memory*, it can
    /// be slightly faster to search it as a memory map instead of using
    /// normal read calls.
    ///
    /// Finally, memory maps have a somewhat complicated safety story in Rust.
    /// If you aren't sure whether enabling memory maps is worth it, then just
    /// don't bother with it.
    ///
    /// **WARNING**: If your process is searching a file backed memory map
    /// at the same time that file is truncated, then it's possible for the
    /// process to terminate with a bus error.
    pub fn memory_map(
        &mut self,
        strategy: MmapChoice,
    ) -> &mut SearcherBuilder {
        self.config.mmap = strategy;
        self
    }

    /// Set the binary detection strategy.
    ///
    /// The binary detection strategy determines not only how the searcher
    /// detects binary data, but how it responds to the presence of binary
    /// data. See the [`BinaryDetection`] type for more information.
    ///
    /// By default, binary detection is disabled.
    pub fn binary_detection(
        &mut self,
        detection: BinaryDetection,
    ) -> &mut SearcherBuilder {
        self.config.binary = detection;
        self
    }

    /// Set the encoding used to read the source data before searching.
    ///
    /// When an encoding is provided, then the source data is _unconditionally_
    /// transcoded using the encoding, unless a BOM is present. If a BOM is
    /// present, then the encoding indicated by the BOM is used instead. If the
    /// transcoding process encounters an error, then bytes are replaced with
    /// the Unicode replacement codepoint.
    ///
    /// When no encoding is specified (the default), then BOM sniffing is
    /// used (if it's enabled, which it is, by default) to determine whether
    /// the source data is UTF-8 or UTF-16, and transcoding will be performed
    /// automatically. If no BOM could be found, then the source data is
    /// searched _as if_ it were UTF-8. However, so long as the source data is
    /// at least ASCII compatible, then it is possible for a search to produce
    /// useful results.
    pub fn encoding(
        &mut self,
        encoding: Option<Encoding>,
    ) -> &mut SearcherBuilder {
        self.config.encoding = encoding;
        self
    }

    /// Enable automatic transcoding based on BOM sniffing.
    ///
    /// When this is enabled and an explicit encoding is not set, then this
    /// searcher will try to detect the encoding of the bytes being searched
    /// by sniffing its byte-order mark (BOM). In particular, when this is
    /// enabled, UTF-16 encoded files will be searched seamlessly.
    ///
    /// When this is disabled and if an explicit encoding is not set, then
    /// the bytes from the source stream will be passed through unchanged,
    /// including its BOM, if one is present.
    ///
    /// This is enabled by default.
    pub fn bom_sniffing(&mut self, yes: bool) -> &mut SearcherBuilder {
        self.config.bom_sniffing = yes;
        self
    }

    /// Stop searching a file when a non-matching line is found after a
    /// matching line.
    ///
    /// This is useful for searching sorted files where it is expected that all
    /// the matches will be on adjacent lines.
    pub fn stop_on_nonmatch(
        &mut self,
        stop_on_nonmatch: bool,
    ) -> &mut SearcherBuilder {
        self.config.stop_on_nonmatch = stop_on_nonmatch;
        self
    }

    /// Sets the maximum number of matches that should be emitted by this
    /// searcher.
    ///
    /// If multi line search is enabled and a match spans multiple lines, then
    /// that match is counted exactly once for the purposes of enforcing this
    /// limit, regardless of how many lines it spans.
    ///
    /// Note that `0` is a legal value. This will cause the searcher to
    /// immediately quit without searching anything.
    ///
    /// By default, no limit is set.
    #[inline]
    pub fn max_matches(&mut self, limit: Option<u64>) -> &mut SearcherBuilder {
        self.config.max_matches = limit;
        self
    }

    /// Set the maximum number of bytes to examine from any haystack.
    ///
    /// When `None`, no explicit limit is applied. When set, searches will only
    /// consider up to this number of bytes from each input source.
    pub fn max_bytes(
        &mut self,
        max_bytes: Option<u64>,
    ) -> &mut SearcherBuilder {
        self.config.max_bytes = max_bytes;
        self
    }
}

/// A searcher executes searches over a haystack and writes results to a caller
/// provided sink.
///
/// Matches are detected via implementations of the `Matcher` trait, which must
/// be provided by the caller when executing a search.
///
/// When possible, a searcher should be reused.
#[derive(Clone, Debug)]
pub struct Searcher {
    /// The configuration for this searcher.
    ///
    /// We make most of these settings available to users of `Searcher` via
    /// public API methods, which can be queried in implementations of `Sink`
    /// if necessary.
    config: Config,
    /// A builder for constructing a streaming reader that transcodes source
    /// data according to either an explicitly specified encoding or via an
    /// automatically detected encoding via BOM sniffing.
    ///
    /// When no transcoding is needed, then the transcoder built will pass
    /// through the underlying bytes with no additional overhead.
    decode_builder: DecodeReaderBytesBuilder,
    /// A buffer that is used for transcoding scratch space.
    decode_buffer: RefCell<Vec<u8>>,
    /// A line buffer for use in line oriented searching.
    ///
    /// We wrap it in a RefCell to permit lending out borrows of `Searcher`
    /// to sinks. We still require a mutable borrow to execute a search, so
    /// we statically prevent callers from causing RefCell to panic at runtime
    /// due to a borrowing violation.
    line_buffer: RefCell<LineBuffer>,
    /// A buffer in which to store the contents of a reader when performing a
    /// multi line search. In particular, multi line searches cannot be
    /// performed incrementally, and need the entire haystack in memory at
    /// once.
    multi_line_buffer: RefCell<Vec<u8>>,
    /// Reusable `64 KiB` scratch buffer for one-syscall small-file searches.
    #[cfg(unix)]
    small_file_buf: Vec<u8>,
    /// Latched when an `-o` (`only_matching`) slice is suppressed as invalid UTF-8.
    gnu_only_matching_binary_hit: std::cell::Cell<bool>,
}

impl Searcher {
    /// Create a new searcher with a default configuration.
    ///
    /// To configure the searcher (e.g., invert matching, enable memory maps,
    /// enable contexts, etc.), use the [`SearcherBuilder`].
    pub fn new() -> Searcher {
        SearcherBuilder::new().build()
    }

    /// Execute a search over the file with the given path and write the
    /// results to the given sink.
    ///
    /// If memory maps are enabled and the searcher heuristically believes
    /// memory maps will help the search run faster, then this will use
    /// memory maps. For this reason, callers should prefer using this method
    /// or `search_file` over the more generic `search_reader` when possible.
    pub fn search_path<P, M, S>(
        &mut self,
        matcher: M,
        path: P,
        write_to: S,
    ) -> Result<(), S::Error>
    where
        P: AsRef<Path>,
        M: Matcher,
        S: Sink,
    {
        let path = path.as_ref();
        let file = File::open(path).map_err(S::Error::error_io)?;
        self.search_file_maybe_path(matcher, Some(path), &file, None, write_to)
    }

    /// Execute a search over a file and write the results to the given sink.
    ///
    /// If memory maps are enabled and the searcher heuristically believes
    /// memory maps will help the search run faster, then this will use
    /// memory maps. For this reason, callers should prefer using this method
    /// or `search_path` over the more generic `search_reader` when possible.
    pub fn search_file<M, S>(
        &mut self,
        matcher: M,
        file: &File,
        write_to: S,
    ) -> Result<(), S::Error>
    where
        M: Matcher,
        S: Sink,
    {
        self.search_file_maybe_path(matcher, None, file, None, write_to)
    }

    /// Execute a search over an already-opened file while preserving `path`
    /// for pseudo-fs guards, BOM/mmap heuristics, and diagnostics.
    pub fn search_file_with_path<P, M, S>(
        &mut self,
        matcher: M,
        path: P,
        file: &File,
        write_to: S,
    ) -> Result<(), S::Error>
    where
        P: AsRef<Path>,
        M: Matcher,
        S: Sink,
    {
        self.search_file_maybe_path(
            matcher,
            Some(path.as_ref()),
            file,
            None,
            write_to,
        )
    }

    /// Like `search_file_with_path`, using a recently `fstat`ed `known_len`
    /// hint to avoid a redundant EOF `pread` (or buffer setup on empty files)
    /// when the file has not changed size.
    pub fn search_file_with_path_and_len<P, M, S>(
        &mut self,
        matcher: M,
        path: P,
        file: &File,
        known_len: Option<u64>,
        write_to: S,
    ) -> Result<(), S::Error>
    where
        P: AsRef<Path>,
        M: Matcher,
        S: Sink,
    {
        self.search_file_maybe_path(
            matcher,
            Some(path.as_ref()),
            file,
            known_len,
            write_to,
        )
    }

    fn search_file_maybe_path<M, S>(
        &mut self,
        matcher: M,
        path: Option<&Path>,
        file: &File,
        known_len: Option<u64>,
        write_to: S,
    ) -> Result<(), S::Error>
    where
        M: Matcher,
        S: Sink,
    {
        if let Some(mmap) = self.config.mmap.open(file, path) {
            let slice = if let Some(max_bytes) = self.config.max_bytes {
                let max_bytes_usize =
                    usize::try_from(max_bytes).unwrap_or(usize::MAX);
                let max = cmp::min(max_bytes_usize, mmap.len());
                log::trace!(
                    "{:?}: only analyzing the first {} bytes (maximum: {})",
                    path,
                    max,
                    max_bytes,
                );
                &mmap[..max]
            } else {
                &mmap
            };
            log::trace!("{:?}: searching via memory map", path);
            return self.search_slice(matcher, slice, write_to);
        }
        let snapshot_plan = self.config.mmap.snapshot_plan(file, path);
        if let Some(plan) = snapshot_plan
            && (matches!(plan, SnapshotPlan::Whole { .. })
                || !self.multi_line_with_matcher(&matcher))
        {
            let mut rdr = file;
            let max_bytes = self.config.max_bytes.unwrap_or(u64::MAX);
            let (whole_limit, want) = match plan {
                SnapshotPlan::Whole { max_len } => {
                    (Some(max_len), max_len as u64 + 1)
                }
                SnapshotPlan::Stream => (None, DEFAULT_BUFFER_CAPACITY as u64),
            };
            let mut buf = Vec::with_capacity(want.min(64 * 1024) as usize);
            (&mut rdr)
                .take(max_bytes.min(want))
                .read_to_end(&mut buf)
                .map_err(S::Error::error_io)?;
            if whole_limit.is_some_and(|limit| buf.len() <= limit) {
                log::trace!("{:?}: searching via heap snapshot", path);
                return self.search_slice(matcher, &buf, write_to);
            }
            // The file is too big to hold in memory (or grew past the limit
            // since it was stat'ed): carry on from the bytes already read.
            return self.search_head_then_file(matcher, &buf, rdr, write_to);
        }
        // Fast path for multi-line searches of files when memory maps are not
        // enabled. This pre-allocates a buffer roughly the size of the file,
        // which isn't possible when searching an arbitrary std::io::Read.
        if self.multi_line_with_matcher(&matcher) {
            log::trace!(
                "{:?}: reading entire file on to heap for multiline",
                path
            );
            let max_bytes = self.config.max_bytes.unwrap_or(u64::MAX);
            {
                let mut decode_buffer = self.decode_buffer.borrow_mut();
                if decode_buffer.len() < 8192 {
                    decode_buffer.resize(8192, 0);
                }
                let mut rdr = self
                    .decode_builder
                    .build_with_buffer(
                        file.take(max_bytes),
                        &mut *decode_buffer,
                    )
                    .map_err(S::Error::error_io)?;
                self.fill_multi_line_buffer::<S>(
                    &mut rdr,
                    Some((file, max_bytes)),
                )?;
            }
            log::trace!("{:?}: searching via multiline strategy", path);
            return self.run_multi_line_buffer(matcher, write_to);
        } else {
            log::trace!("{:?}: searching using generic reader", path);
            if known_len == Some(0)
                && self.config.encoding.is_none()
                && path.is_some_and(|p| !mmap::is_pseudo_fs(p))
            {
                return self.search_slice(matcher, &[], write_to);
            }
            #[cfg(unix)]
            if self.config.encoding.is_none()
                && self.config.max_bytes.is_none()
                && path.is_some_and(|p| !mmap::is_pseudo_fs(p))
            {
                let mut buf = std::mem::take(&mut self.small_file_buf);
                if buf.is_empty() {
                    buf.resize(MAX_SMALL + 1, 0);
                }
                let res = match pread_up_to(file, &mut buf, known_len) {
                    Ok(n) if n <= MAX_SMALL => {
                        let data = &buf[..n];
                        match self.small_file_plan(data) {
                            SmallFilePlan::Reader => {
                                self.search_reader(matcher, data, write_to)
                            }
                            SmallFilePlan::Slice { check_binary } => self
                                .search_slice_with_binary(
                                    matcher,
                                    data,
                                    write_to,
                                    check_binary,
                                ),
                        }
                    }
                    // Continue after the bytes already read instead of
                    // re-reading them from offset 0.
                    Ok(n)
                        if io::Seek::seek(
                            &mut &*file,
                            io::SeekFrom::Start(n as u64),
                        )
                        .is_ok() =>
                    {
                        let rdr = PrefixReader { prefix: &buf[..n], file };
                        self.search_reader(matcher, rdr, write_to)
                    }
                    _ => self.search_reader(matcher, file, write_to),
                };
                self.small_file_buf = buf;
                return res;
            }
            self.search_reader(matcher, file, write_to)
        }
    }

    /// Choose between incremental reader and in-memory slice search for a
    /// small file (`<= 64 KiB`), recording when `data` was already proven free
    /// of binary bytes so `SliceByLine` skips re-scanning it.
    #[cfg(unix)]
    fn small_file_plan(&self, data: &[u8]) -> SmallFilePlan {
        // The incremental reader searches an unterminated last line, and any
        // lines that end within its 3-byte first read, as buffers of their
        // own, which look-around and GNU context separators can observe.
        let term = self.config.line_term.as_byte();
        if (data.last().is_some_and(|&b| b != term)
            && memchr::memrchr(term, data).is_some())
            || memchr::memchr(term, &data[..data.len().min(3)]).is_some()
        {
            return SmallFilePlan::Reader;
        }
        if let Some(cb) = self.config.binary.convert_byte() {
            if memchr::memchr(cb, data).is_some() {
                SmallFilePlan::Reader
            } else {
                SmallFilePlan::Slice { check_binary: false }
            }
        } else {
            // No line ends within the first read, so a quit byte anywhere
            // stops both strategies before any line is searched.
            SmallFilePlan::Slice {
                check_binary: self.config.binary.quit_byte().is_some(),
            }
        }
    }

    /// Incrementally search `head`, the first bytes of a file, followed by the
    /// `rest` of it, detecting binary data exactly as `search_slice` would on
    /// the whole file.
    fn search_head_then_file<M, S>(
        &mut self,
        matcher: M,
        head: &[u8],
        rest: &File,
        write_to: S,
    ) -> Result<(), S::Error>
    where
        M: Matcher,
        S: Sink,
    {
        let mut rdr = PrefixReader { prefix: head, file: rest };
        // `search_slice` hands these off to `search_reader` as well, or
        // searches the whole input at once.
        if self.slice_needs_transcoding(head)
            || self.config.gnu_block_read_size.is_some()
            || self.multi_line_with_matcher(&matcher)
        {
            return self.search_reader(matcher, rdr, write_to);
        }
        self.check_config(&matcher).map_err(S::Error::error_config)?;
        log::trace!("searching via roll buffer with slice binary detection");

        let max_bytes = self.config.max_bytes.unwrap_or(u64::MAX);
        let mut rdr = (&mut rdr as &mut dyn io::Read).take(max_bytes);
        let rdr: &mut dyn io::Read = &mut rdr;
        let mut line_buffer = self.line_buffer.borrow_mut();
        line_buffer.set_binary_detection(line_buffer::BinaryDetection::None);
        let res = ReadByLine::with_slice_binary(
            self,
            matcher,
            LineBufferReader::new(rdr, &mut *line_buffer),
            head,
            write_to,
        )
        .run();
        line_buffer.set_binary_detection(self.config.binary.0);
        line_buffer.shrink_if_oversized(
            self.config.line_buffer_capacity.max(MAX_RETAINED_BUFFER_CAPACITY),
        );
        res
    }

    /// Execute a search over any implementation of `std::io::Read` and write
    /// the results to the given sink.
    ///
    /// When possible, this implementation will search the reader incrementally
    /// without reading it into memory. In some cases---for example, if multi
    /// line search is enabled---an incremental search isn't possible and the
    /// given reader is consumed completely and placed on the heap before
    /// searching begins. For this reason, when multi line search is enabled,
    /// one should try to use higher level APIs (e.g., searching by file or
    /// file path) so that memory maps can be used if they are available and
    /// enabled.
    pub fn search_reader<M, R, S>(
        &mut self,
        matcher: M,
        mut read_from: R,
        write_to: S,
    ) -> Result<(), S::Error>
    where
        M: Matcher,
        R: io::Read,
        S: Sink,
    {
        self.search_reader_impl(matcher, &mut read_from, write_to)
    }

    /// The non-generic core of `search_reader`. The source reader is erased to
    /// a trait object so that the decoder, line-buffer reader and the entire
    /// per-line search loop are compiled once per `M`/`S` combination instead
    /// of once per concrete reader type `R`. Reads happen once per buffer fill
    /// (~8KB), so the single virtual `read` call is amortized.
    fn search_reader_impl<M, S>(
        &mut self,
        matcher: M,
        read_from: &mut dyn io::Read,
        write_to: S,
    ) -> Result<(), S::Error>
    where
        M: Matcher,
        S: Sink,
    {
        self.check_config(&matcher).map_err(S::Error::error_config)?;

        let max_bytes = self.config.max_bytes.unwrap_or(u64::MAX);
        if max_bytes != u64::MAX {
            log::trace!(
                "generic reader: only analyzing the first {} bytes",
                max_bytes
            );
        }
        struct FirstPeek3Reader<R> {
            inner: R,
            peek_3: bool,
        }
        impl<R: io::Read> io::Read for FirstPeek3Reader<R> {
            #[inline]
            fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
                if self.peek_3 {
                    self.peek_3 = false;
                    let cap = buf.len().min(3);
                    return self.inner.read(&mut buf[..cap]);
                }
                self.inner.read(buf)
            }
        }
        let mut raw_rdr;
        let mut decode_buffer;
        let mut decoder;
        let rdr: &mut dyn io::Read =
            if self.config.encoding.is_none() && !self.config.bom_sniffing {
                raw_rdr = FirstPeek3Reader {
                    inner: read_from.take(max_bytes),
                    peek_3: self.config.gnu_block_read_size.is_none(),
                };
                &mut raw_rdr
            } else {
                decode_buffer = self.decode_buffer.borrow_mut();
                if decode_buffer.len() < 8192 {
                    decode_buffer.resize(8192, 0);
                }
                decoder = self
                    .decode_builder
                    .build_with_buffer(
                        read_from.take(max_bytes),
                        &mut *decode_buffer,
                    )
                    .map_err(S::Error::error_io)?;
                &mut decoder
            };

        if self.multi_line_with_matcher(&matcher) {
            log::trace!(
                "generic reader: reading everything to heap for multiline"
            );
            self.fill_multi_line_buffer::<S>(rdr, None)?;
            log::trace!("generic reader: searching via multiline strategy");
            self.run_multi_line_buffer(matcher, write_to)
        } else {
            let mut line_buffer = self.line_buffer.borrow_mut();
            let rdr = LineBufferReader::new(rdr, &mut *line_buffer);
            log::trace!("generic reader: searching via roll buffer strategy");
            let res = ReadByLine::new(self, matcher, rdr, write_to).run();
            line_buffer.shrink_if_oversized(
                self.config
                    .line_buffer_capacity
                    .max(MAX_RETAINED_BUFFER_CAPACITY),
            );
            res
        }
    }

    /// Execute a search over the given slice and write the results to the
    /// given sink.
    pub fn search_slice<M, S>(
        &mut self,
        matcher: M,
        slice: &[u8],
        write_to: S,
    ) -> Result<(), S::Error>
    where
        M: Matcher,
        S: Sink,
    {
        self.search_slice_with_binary(matcher, slice, write_to, true)
    }

    fn search_slice_with_binary<M, S>(
        &mut self,
        matcher: M,
        slice: &[u8],
        write_to: S,
        check_binary: bool,
    ) -> Result<(), S::Error>
    where
        M: Matcher,
        S: Sink,
    {
        self.check_config(&matcher).map_err(S::Error::error_config)?;

        // We can search the slice directly, unless we need to do transcoding
        // or GNU grep UTF-8 / fixed-block binary chunk semantics are active.
        let has_gnu_block_binary = check_binary
            && self.config.gnu_block_read_size.is_some()
            && self
                .config
                .binary
                .convert_byte()
                .or_else(|| self.config.binary.quit_byte())
                .is_some_and(|b| memchr::memchr(b, slice).is_some());
        if self.slice_needs_transcoding(slice)
            || (has_gnu_block_binary
                && !self.multi_line_with_matcher(&matcher))
        {
            log::trace!(
                "slice reader: needs transcoding or gnu block binary, using generic reader"
            );
            return self.search_reader(matcher, slice, write_to);
        }
        if self.multi_line_with_matcher(&matcher) {
            log::trace!("slice reader: searching via multiline strategy");
            MultiLine::new(self, matcher, slice, write_to).run()
        } else {
            log::trace!("slice reader: searching via slice-by-line strategy");
            SliceByLine::new(self, matcher, slice, write_to, check_binary)
                .run()
        }
    }

    /// Execute a line-oriented search over a pre-verified UTF-8/ASCII slice
    /// starting at `(initial_byte_offset, initial_line_number)`.
    pub fn search_slice_with_offsets<M, S>(
        &mut self,
        matcher: M,
        slice: &[u8],
        write_to: S,
        initial_byte_offset: u64,
        initial_line_number: Option<u64>,
    ) -> Result<(), S::Error>
    where
        M: Matcher,
        S: Sink,
    {
        self.check_config(&matcher).map_err(S::Error::error_config)?;
        SliceByLine::with_offsets(
            self,
            matcher,
            slice,
            write_to,
            initial_byte_offset,
            initial_line_number,
        )
        .run()
    }

    /// Replay pre-matched line slices collected in parallel chunk order through
    /// a single `Sink` (`Standard`, `Summary`, or `JSON`) without copying line
    /// bytes into intermediate per-line buffers.
    pub fn replay_matched_iter<'a, S, I>(
        &mut self,
        lines: I,
        total_byte_count: u64,
        mut write_to: S,
    ) -> Result<(), S::Error>
    where
        S: Sink,
        I: IntoIterator<Item = (&'a [u8], u64, Option<u64>)>,
    {
        use crate::sink::{SinkFinish, SinkMatch};

        if write_to.begin(self)? {
            for (bytes, absolute_byte_offset, line_number) in lines {
                let keepgoing = write_to.matched(
                    self,
                    &SinkMatch {
                        line_term: self.config.line_term,
                        bytes,
                        absolute_byte_offset,
                        line_number,
                        buffer: bytes,
                        bytes_range_in_buffer: 0..bytes.len(),
                    },
                )?;
                if !keepgoing {
                    break;
                }
            }
        }
        write_to.finish(
            self,
            &SinkFinish {
                byte_count: total_byte_count,
                binary_byte_offset: None,
            },
        )
    }

    /// Finish a summary `Sink` with a precomputed line/match count without
    /// buffering or replaying individual line slices.
    pub fn finish_sink_only<S: Sink>(
        &mut self,
        total_byte_count: u64,
        mut write_to: S,
        prepare: impl FnOnce(&mut S),
    ) -> Result<(), S::Error> {
        use crate::sink::SinkFinish;
        if write_to.begin(self)? {
            prepare(&mut write_to);
        }
        write_to.finish(
            self,
            &SinkFinish {
                byte_count: total_byte_count,
                binary_byte_offset: None,
            },
        )
    }

    /// Set the binary detection method used on this searcher.
    pub fn set_binary_detection(&mut self, detection: BinaryDetection) {
        self.config.binary = detection.clone();
        self.line_buffer.borrow_mut().set_binary_detection(detection.0);
    }

    /// Check that the searcher's configuration and the matcher are consistent
    /// with each other.
    fn check_config<M: Matcher>(&self, matcher: M) -> Result<(), ConfigError> {
        if self.config.heap_limit == Some(0) && !self.config.mmap.is_enabled()
        {
            return Err(ConfigError::SearchUnavailable);
        }
        let matcher_line_term = match matcher.line_terminator() {
            None => return Ok(()),
            Some(line_term) => line_term,
        };
        if matcher_line_term != self.config.line_term {
            return Err(ConfigError::MismatchedLineTerminators {
                matcher: matcher_line_term,
                searcher: self.config.line_term,
            });
        }
        Ok(())
    }

    /// Returns true if and only if the given slice needs to be transcoded.
    fn slice_needs_transcoding(&self, slice: &[u8]) -> bool {
        self.config.encoding.is_some()
            || (self.config.bom_sniffing && slice_has_bom(slice))
    }
}

/// The following methods permit querying the configuration of a searcher.
/// These can be useful in generic implementations of [`Sink`], where the
/// output may be tailored based on how the searcher is configured.
impl Searcher {
    /// Returns the line terminator used by this searcher.
    #[inline]
    pub fn line_terminator(&self) -> LineTerminator {
        self.config.line_term
    }

    /// Returns the type of binary detection configured on this searcher.
    #[inline]
    pub fn binary_detection(&self) -> &BinaryDetection {
        &self.config.binary
    }

    /// Returns true when explicit regular files are searched with the binary
    /// detection of a memory map: only the first 64 KiB and the lines given to
    /// the sink are checked for binary data. This holds for `MmapChoice::auto`
    /// and `MmapChoice::heap_snapshot`, except on macOS, where neither applies.
    #[inline]
    pub fn has_mmap_binary_semantics(&self) -> bool {
        !cfg!(target_os = "macos")
            && (self.config.mmap.is_enabled()
                || self.config.mmap.is_heap_snapshot())
    }

    /// Returns true if and only if this searcher is configured to invert its
    /// search results. That is, matching lines are lines that do **not** match
    /// the searcher's matcher.
    #[inline]
    pub fn invert_match(&self) -> bool {
        self.config.invert_match
    }

    /// Returns true if and only if this searcher is configured to count line
    /// numbers.
    #[inline]
    pub fn line_number(&self) -> bool {
        self.config.line_number
    }

    /// Returns true if and only if this searcher is configured to perform
    /// multi line search.
    #[inline]
    pub fn multi_line(&self) -> bool {
        self.config.multi_line
    }

    /// Returns true if and only if this searcher is configured to stop when it
    /// finds a non-matching line after a matching one.
    #[inline]
    pub fn stop_on_nonmatch(&self) -> bool {
        self.config.stop_on_nonmatch
    }

    /// Returns true when GNU `grep` UTF-8 per-line / per-match validation is
    /// enabled on this searcher.
    #[inline]
    pub fn gnu_utf8_line_check(&self) -> bool {
        self.config.gnu_utf8_line_check
    }

    /// Returns true when GNU `grep` UTF-8 validation on `-o` match slices is
    /// enabled on this searcher.
    #[inline]
    pub fn gnu_utf8_only_match_check(&self) -> bool {
        self.config.gnu_utf8_only_match_check
    }

    /// Record that an `-o` match slice was suppressed as non-UTF-8 binary data.
    #[inline]
    pub fn set_gnu_only_matching_binary_hit(&self) {
        self.gnu_only_matching_binary_hit.set(true);
    }

    /// Take and clear the latched `-o` non-UTF-8 binary slice flag.
    #[inline]
    pub fn take_gnu_only_matching_binary_hit(&self) -> bool {
        self.gnu_only_matching_binary_hit.replace(false)
    }

    /// Returns the maximum number of matches emitted by this searcher, if
    /// such a limit was set.
    ///
    /// If multi line search is enabled and a match spans multiple lines, then
    /// that match is counted exactly once for the purposes of enforcing this
    /// limit, regardless of how many lines it spans.
    ///
    /// Note that `0` is a legal value. This will cause the searcher to
    /// immediately quit without searching anything.
    #[inline]
    pub fn max_matches(&self) -> Option<u64> {
        self.config.max_matches
    }

    /// Returns true if and only if this searcher will choose a multi-line
    /// strategy given the provided matcher.
    ///
    /// This may diverge from the result of `multi_line` in cases where the
    /// searcher has been configured to execute a search that can report
    /// matches over multiple lines, but where the matcher guarantees that it
    /// will never produce a match over multiple lines.
    pub fn multi_line_with_matcher<M: Matcher>(&self, matcher: M) -> bool {
        self.multi_line() && !self.matcher_is_single_line(matcher)
    }

    #[inline]
    pub(crate) fn matcher_is_single_line<M: Matcher>(
        &self,
        matcher: M,
    ) -> bool {
        matcher.line_terminator() == Some(self.line_terminator())
            || matcher.non_matching_bytes().is_some_and(|nm| {
                nm.contains(self.line_terminator().as_byte())
            })
    }

    /// Returns the number of "after" context lines to report. When context
    /// reporting is not enabled, this returns `0`.
    #[inline]
    pub fn after_context(&self) -> usize {
        self.config.after_context
    }

    /// Returns the number of "before" context lines to report. When context
    /// reporting is not enabled, this returns `0`.
    #[inline]
    pub fn before_context(&self) -> usize {
        self.config.before_context
    }

    /// Returns true if and only if the searcher has "passthru" mode enabled.
    #[inline]
    pub fn passthru(&self) -> bool {
        self.config.passthru
    }

    fn run_multi_line_buffer<M: Matcher, S: Sink>(
        &self,
        matcher: M,
        write_to: S,
    ) -> Result<(), S::Error> {
        let res = {
            let buf = self.multi_line_buffer.borrow();
            MultiLine::new(self, matcher, &*buf, write_to).run()
        };
        let mut buf = self.multi_line_buffer.borrow_mut();
        if buf.capacity() > MAX_RETAINED_BUFFER_CAPACITY {
            *buf = Vec::new();
        }
        res
    }

    /// Fill the buffer for use with multi-line searching from `read_from`
    /// until EOF or until the configured heap limit is exceeded.
    fn fill_multi_line_buffer<S: Sink>(
        &self,
        read_from: &mut dyn io::Read,
        file_cap: Option<(&File, u64)>,
    ) -> Result<(), S::Error> {
        assert!(self.config.multi_line);

        let mut buf = self.multi_line_buffer.borrow_mut();
        buf.clear();

        let Some(heap_limit) = self.config.heap_limit else {
            if let Some(quit_byte) = self.config.binary.quit_byte()
                && peek_multi_line_quit_byte(
                    read_from,
                    &mut buf,
                    quit_byte,
                    DEFAULT_BUFFER_CAPACITY,
                )
                .map_err(S::Error::error_io)?
            {
                return Ok(());
            }
            if let Some((file, max_bytes)) = file_cap {
                let file_len = file.metadata().map_or(0, |m| m.len());
                let remaining = cmp::min(file_len, max_bytes)
                    .saturating_sub(buf.len() as u64);
                buf.reserve(
                    usize::try_from(remaining.saturating_add(1))
                        .unwrap_or(usize::MAX),
                );
            }
            read_from.read_to_end(&mut *buf).map_err(S::Error::error_io)?;
            return Ok(());
        };
        if heap_limit == 0 {
            return Err(S::Error::error_io(alloc_error(heap_limit)));
        }
        if let Some(quit_byte) = self.config.binary.quit_byte()
            && peek_multi_line_quit_byte(
                read_from,
                &mut buf,
                quit_byte,
                cmp::min(DEFAULT_BUFFER_CAPACITY, heap_limit),
            )
            .map_err(S::Error::error_io)?
        {
            return Ok(());
        }

        let mut pos = buf.len();
        if pos == 0 {
            buf.resize(cmp::min(DEFAULT_BUFFER_CAPACITY, heap_limit), 0);
        }
        loop {
            if pos == buf.len() {
                if pos == heap_limit {
                    return Err(S::Error::error_io(alloc_error(heap_limit)));
                }
                buf.resize(cmp::min(pos.saturating_mul(2), heap_limit), 0);
            }
            let nread = match read_from.read(&mut buf[pos..]) {
                Ok(nread) => nread,
                Err(ref err) if err.kind() == io::ErrorKind::Interrupted => {
                    continue;
                }
                Err(err) => return Err(S::Error::error_io(err)),
            };
            if nread == 0 {
                buf.truncate(pos);
                return Ok(());
            }
            pos += nread;
        }
    }
}

#[cfg(unix)]
enum SmallFilePlan {
    Reader,
    Slice { check_binary: bool },
}

#[cfg(unix)]
fn pread_up_to(
    file: &File,
    buf: &mut [u8],
    known_len: Option<u64>,
) -> io::Result<usize> {
    use std::os::unix::fs::FileExt;
    let mut off = 0;
    while off < buf.len() {
        match file.read_at(&mut buf[off..], off as u64) {
            Ok(0) => break,
            Ok(n) => {
                off += n;
                if known_len.is_some_and(|len| off as u64 == len) {
                    break;
                }
            }
            Err(ref e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    Ok(off)
}

/// Replays bytes already read from `file`, then continues with the file itself.
///
/// Unlike `Read::chain`, a read that drains the prefix is topped up from the
/// file. Binary detection runs once per read, so a short read at the seam
/// would let lines be searched before a NUL just after them is seen.
struct PrefixReader<'a> {
    prefix: &'a [u8],
    file: &'a File,
}

impl io::Read for PrefixReader<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.prefix.len().min(buf.len());
        buf[..n].copy_from_slice(&self.prefix[..n]);
        self.prefix = &self.prefix[n..];
        if n == buf.len() {
            return Ok(n);
        }
        match self.file.read(&mut buf[n..]) {
            Ok(m) => Ok(n + m),
            // Report the bytes in hand; a lasting error recurs on the next read.
            Err(_) if n > 0 => Ok(n),
            Err(err) => Err(err),
        }
    }
}

fn peek_multi_line_quit_byte(
    read_from: &mut dyn io::Read,
    buf: &mut Vec<u8>,
    quit_byte: u8,
    max_peek: usize,
) -> io::Result<bool> {
    const INIT_PEEK: usize = 8 * (1 << 10);
    let mut target_peek = INIT_PEEK.min(max_peek);
    buf.resize(target_peek, 0);
    let mut pos = 0;
    while pos < max_peek {
        if pos == target_peek && target_peek < max_peek {
            target_peek = max_peek;
            buf.resize(target_peek, 0);
        }
        let nread = match read_from.read(&mut buf[pos..target_peek]) {
            Ok(nread) => nread,
            Err(ref err) if err.kind() == io::ErrorKind::Interrupted => {
                continue;
            }
            Err(err) => return Err(err),
        };
        if nread == 0 {
            buf.truncate(pos);
            return Ok(true);
        }
        if memchr::memchr(quit_byte, &buf[pos..pos + nread]).is_some() {
            buf.truncate(pos + nread);
            return Ok(true);
        }
        pos += nread;
    }
    Ok(false)
}

/// Returns true if and only if the given slice begins with a UTF-8 or UTF-16
/// BOM.
///
/// This is used by the searcher to determine if a transcoder is necessary.
/// Otherwise, it is advantageous to search the slice directly.
fn slice_has_bom(slice: &[u8]) -> bool {
    let enc = match encoding_rs::Encoding::for_bom(slice) {
        None => return false,
        Some((enc, _)) => enc,
    };
    log::trace!("found byte-order mark (BOM) for encoding {enc:?}");
    [encoding_rs::UTF_16LE, encoding_rs::UTF_16BE, encoding_rs::UTF_8]
        .contains(&enc)
}

#[cfg(test)]
mod tests {
    #[cfg(unix)]
    use bstr::ByteSlice;

    use crate::testutil::{KitchenSink, RegexMatcher};

    use super::*;

    #[test]
    fn config_error_heap_limit() {
        let matcher = RegexMatcher::new("");
        let sink = KitchenSink::new();
        let mut searcher = SearcherBuilder::new().heap_limit(Some(0)).build();
        let res = searcher.search_slice(matcher, &[], sink);
        assert!(res.is_err());
    }

    #[test]
    fn config_error_line_terminator() {
        let mut matcher = RegexMatcher::new("");
        matcher.set_line_term(Some(LineTerminator::byte(b'z')));

        let sink = KitchenSink::new();
        let mut searcher = Searcher::new();
        let res = searcher.search_slice(matcher, &[], sink);
        assert!(res.is_err());
    }

    #[test]
    fn uft8_bom_sniffing() {
        // See: https://github.com/BurntSushi/ripgrep/issues/1638
        // ripgrep must sniff utf-8 BOM, just like it does with utf-16
        let matcher = RegexMatcher::new("foo");
        let haystack: &[u8] = &[0xef, 0xbb, 0xbf, 0x66, 0x6f, 0x6f];

        let mut sink = KitchenSink::new();
        let mut searcher = SearcherBuilder::new().build();

        let res = searcher.search_slice(matcher, haystack, &mut sink);
        assert!(res.is_ok());

        let sink_output = String::from_utf8(sink.as_bytes().to_vec()).unwrap();
        assert_eq!(sink_output, "1:0:foo\nbyte count:3\n");
    }

    #[test]
    fn multiline_binary_quit_aborts_within_64k() {
        struct GiantBinaryStream {
            emitted: usize,
            total: usize,
        }
        impl io::Read for GiantBinaryStream {
            fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
                let start = self.emitted;
                if start >= self.total {
                    return Ok(0);
                }
                let n = cmp::min(out.len(), self.total - start);
                out[..n].fill(b'x');
                if start <= 12 && 12 < start + n {
                    out[12 - start] = 0; // NUL byte at stream offset 12
                }
                self.emitted += n;
                Ok(n)
            }
        }

        // Pattern with `\n` forces true MultiLine strategy (`multi_line_with_matcher == true`).
        let matcher = RegexMatcher::new("needle\nworld");
        let mut sink = KitchenSink::new();
        let mut searcher = SearcherBuilder::new()
            .multi_line(true)
            .binary_detection(BinaryDetection::quit(0))
            .build();
        let mut stream = GiantBinaryStream {
            emitted: 0,
            total: 512 * 1024 * 1024, // 512 MiB virtual binary blob
        };
        searcher.search_reader(&matcher, &mut stream, &mut sink).unwrap();

        assert!(
            stream.emitted <= DEFAULT_BUFFER_CAPACITY + 8192,
            "expected early abort within ~64 KiB, read {} bytes",
            stream.emitted
        );
        assert!(
            searcher.multi_line_buffer.borrow().capacity()
                <= MAX_RETAINED_BUFFER_CAPACITY
        );
        let sink_output = String::from_utf8(sink.as_bytes().to_vec()).unwrap();
        assert_eq!(sink_output, "\nbyte count:0\nbinary offset:12\n");

        // Also verify `heap_limit(Some(_))` quits cleanly on binary NUL instead of `alloc_error`.
        let mut sink_hl = KitchenSink::new();
        let mut searcher_hl = SearcherBuilder::new()
            .multi_line(true)
            .heap_limit(Some(1024 * 1024))
            .binary_detection(BinaryDetection::quit(0))
            .build();
        let mut stream_hl =
            GiantBinaryStream { emitted: 0, total: 64 * 1024 * 1024 };
        searcher_hl
            .search_reader(&matcher, &mut stream_hl, &mut sink_hl)
            .unwrap();
        assert!(stream_hl.emitted <= DEFAULT_BUFFER_CAPACITY + 8192);
        assert_eq!(
            String::from_utf8(sink_hl.as_bytes().to_vec()).unwrap(),
            "\nbyte count:0\nbinary offset:12\n"
        );

        // Oversized line & multiline buffers shrink back to <= 64 KiB after large files.
        let matcher_line = RegexMatcher::new("needle");
        let mut long_line = vec![b'a'; 3 * 1024 * 1024];
        long_line[1_500_000..1_500_006].copy_from_slice(b"needle");
        let mut sink_lb = KitchenSink::new();
        let mut searcher_lb = SearcherBuilder::new().build();
        searcher_lb
            .search_reader(&matcher_line, long_line.as_slice(), &mut sink_lb)
            .unwrap();
        assert!(
            searcher_lb.line_buffer.borrow().capacity()
                <= MAX_RETAINED_BUFFER_CAPACITY
        );

        let matcher_ml = RegexMatcher::new("needle\nworld");
        long_line[1_500_006..1_500_012].copy_from_slice(b"\nworld");
        let mut sink_ml = KitchenSink::new();
        let mut searcher_ml = SearcherBuilder::new().multi_line(true).build();
        searcher_ml
            .search_reader(&matcher_ml, long_line.as_slice(), &mut sink_ml)
            .unwrap();
        assert!(
            searcher_ml.multi_line_buffer.borrow().capacity()
                <= MAX_RETAINED_BUFFER_CAPACITY
        );

        let mut med_line = vec![b'x'; 150 * 1024];
        med_line.push(b'\n');
        searcher_lb
            .search_reader(&matcher_line, med_line.as_slice(), &mut sink_lb)
            .unwrap();
        let retained_cap = searcher_lb.line_buffer.borrow().capacity();
        assert!(
            retained_cap > 64 * 1024
                && retained_cap <= MAX_RETAINED_BUFFER_CAPACITY
        );
        searcher_lb
            .search_reader(&matcher_line, &b"short\n"[..], &mut sink_lb)
            .unwrap();
        assert_eq!(searcher_lb.line_buffer.borrow().capacity(), retained_cap);

        #[cfg(unix)]
        {
            let mut data = Vec::new();
            for i in 0..4_000 {
                data.extend_from_slice(
                    format!("line {i:05} filler text\n").as_bytes(),
                );
            }
            for at in [30, 65_520, data.len() - 40] {
                data[at..at + 6].copy_from_slice(b"needle");
            }
            let path = scratch_file("once");
            std::fs::write(&path, &data).unwrap();

            let mut expected = KitchenSink::new();
            SearcherBuilder::new()
                .build()
                .search_slice(&matcher_line, &data, &mut expected)
                .unwrap();
            let rchar = || -> Option<u64> {
                let io =
                    std::fs::read_to_string("/proc/thread-self/io").ok()?;
                io.lines()
                    .find_map(|l| l.strip_prefix("rchar: ")?.parse().ok())
            };
            let mut got = KitchenSink::new();
            let before = rchar();
            SearcherBuilder::new()
                .build()
                .search_path(&matcher_line, &path, &mut got)
                .unwrap();
            let after = rchar();
            std::fs::remove_file(&path).unwrap();

            assert_eq!(got.as_bytes(), expected.as_bytes());
            if let (Some(before), Some(after)) = (before, after) {
                assert!(after - before < data.len() as u64 + 4096);
            }
        }
    }

    /// A heap snapshot streams files over its limit, but must report exactly
    /// what searching the whole file as one slice does.
    #[test]
    #[cfg(not(target_os = "macos"))]
    fn heap_snapshot_stream_matches_slice() {
        const LINE: usize = 256;
        const CUT: u64 = 150_001;
        let base: Vec<u8> = (0..800)
            .flat_map(|i| {
                let word = if i % 7 == 0 { "foo" } else { "bar" };
                let pad = LINE - 10;
                format!("{i:05} {word}{:pad$}\n", "").into_bytes()
            })
            .collect();
        assert_eq!(base.len(), 800 * LINE);
        // Lines 14, 35 and 560 match. The first 256 lines are the header.
        let nul_sets: [&[usize]; 8] = [
            &[],
            &[40 * LINE + 20],
            &[35 * LINE + 20],
            &[500 * LINE + 20],
            &[560 * LINE + 20],
            &[561 * LINE + 20],
            &[65_535],
            &[65_536, 14 * LINE + 20, 560 * LINE],
        ];
        let path = scratch_file("snapshot-stream");
        for nuls in nul_sets {
            let mut data = base.clone();
            nuls.iter().for_each(|&i| data[i] = 0);
            data.extend_from_slice(b"last foo");
            std::fs::write(&path, &data).unwrap();
            for cfg in 0..3 * 5 * 16 {
                let bit = |n: u32| (cfg / 15) >> n & 1 == 1;
                let (invert, limit, cut, single_line) =
                    (bit(0), bit(1), bit(2), bit(3));
                let context = cfg / 3 % 5;
                let after = context & 1 == 1;
                let mut searcher = SearcherBuilder::new()
                    .binary_detection(match cfg % 3 {
                        0 => BinaryDetection::convert(0),
                        1 => BinaryDetection::quit(0),
                        _ => BinaryDetection::none(),
                    })
                    .invert_match(invert)
                    .after_context(2 * usize::from(after))
                    .max_matches(limit.then_some(300))
                    .max_bytes(cut.then_some(CUT))
                    .before_context(usize::from(context & 2 == 2))
                    .passthru(context == 4)
                    .memory_map(MmapChoice::heap_snapshot(4096))
                    .build();
                assert!(searcher.has_mmap_binary_semantics());
                let mut matcher = RegexMatcher::new("foo");
                if single_line {
                    matcher.set_line_term(Some(LineTerminator::byte(b'\n')));
                }

                let end = if cut { CUT as usize } else { data.len() };
                let mut want = KitchenSink::new();
                searcher
                    .search_slice(&matcher, &data[..end], &mut want)
                    .unwrap();
                let mut got = KitchenSink::new();
                searcher.search_path(&matcher, &path, &mut got).unwrap();
                let (mut got, mut want) = (got.as_bytes(), want.as_bytes());
                if invert && after && limit && single_line {
                    // Once an inverted search hits its limit, a slice counts
                    // everything it was given as searched.
                    let lines = |out| memchr::memmem::rfind(out, b"\nbyte");
                    got = &got[..lines(got).unwrap()];
                    want = &want[..lines(want).unwrap()];
                }
                assert!(got == want, "nuls: {nuls:?}, cfg: {cfg}");
            }
        }
        std::fs::remove_file(&path).unwrap();

        // Later searches of streams detect binary data everywhere again.
        let mut data = base.clone();
        data[500 * LINE + 20] = 0;
        std::fs::write(&path, &data).unwrap();
        let matcher = RegexMatcher::new("foo");
        let mut searcher = SearcherBuilder::new()
            .binary_detection(BinaryDetection::quit(0))
            .memory_map(MmapChoice::heap_snapshot(4096))
            .build();
        searcher.search_path(&matcher, &path, KitchenSink::new()).unwrap();
        std::fs::remove_file(&path).unwrap();
        let mut sink = KitchenSink::new();
        searcher.search_reader(&matcher, &data[..], &mut sink).unwrap();
        let tail = format!("binary offset:{}\n", 500 * LINE + 20);
        assert!(sink.as_bytes().ends_with(tail.as_bytes()));
        assert!(!Searcher::new().has_mmap_binary_semantics());
    }

    /// Matching lines within the context that follows the last permitted match
    /// are still reported as matches when searching multiple lines.
    #[test]
    fn multi_line_limit_then_context() {
        let haystack = b"foo a\nfoo b\nzz\n";
        let search = |pattern, invert| {
            let mut sink = KitchenSink::new();
            SearcherBuilder::new()
                .multi_line(true)
                .invert_match(invert)
                .max_matches(Some(1))
                .after_context(3)
                .build()
                .search_slice(RegexMatcher::new(pattern), haystack, &mut sink)
                .unwrap();
            String::from_utf8(sink.as_bytes().to_vec()).unwrap()
        };
        assert_eq!(
            search(r"foo\s", false),
            "1:0:foo a\n2:6:foo b\n3-12-zz\n\nbyte count:12\n"
        );
        assert_eq!(
            search(r"zz\s", true),
            "1:0:foo a\n2-6-foo b\n3-12-zz\n\nbyte count:15\n"
        );
    }

    /// Searching a small file in one read reports what the incremental reader
    /// does, including where the reader's buffers begin and end.
    #[test]
    #[cfg(unix)]
    fn small_file_plan_matches_reader() {
        let path = scratch_file("small-plan");
        for data in [
            &b"\0foo"[..],
            b"x\0foo",
            b"abcd\0foo",
            b"abcd\0foo\0",
            b"a\0bcd\0foo\0",
            b"abcd\nfoo",
            b"foo",
            b"",
            b"a\nbcd\0foo\n",
            b"abcd\0\nfoo\n",
        ] {
            std::fs::write(&path, data).unwrap();
            for term in [b'\n', 0] {
                for detection in [
                    BinaryDetection::none(),
                    BinaryDetection::quit(0),
                    BinaryDetection::convert(0),
                ] {
                    let mut matcher = RegexMatcher::new("^foo|zz");
                    matcher.set_line_term(Some(LineTerminator::byte(term)));
                    let mut searcher = SearcherBuilder::new()
                        .line_terminator(LineTerminator::byte(term))
                        .binary_detection(detection.clone())
                        .after_context(1)
                        .build();
                    let mut want = KitchenSink::new();
                    searcher.search_reader(&matcher, data, &mut want).unwrap();
                    let mut got = KitchenSink::new();
                    searcher.search_path(&matcher, &path, &mut got).unwrap();
                    assert_eq!(
                        got.as_bytes().as_bstr(),
                        want.as_bytes().as_bstr(),
                        "data: {:?}, term: {term}, {detection:?}",
                        data.as_bstr(),
                    );
                }
            }
        }
        std::fs::remove_file(&path).unwrap();
    }

    /// A transcoder's output depends on how its input is split up, so the
    /// bytes already read and the rest of the file have to arrive as one.
    /// (On macOS, `search_path` never reads ahead.)
    #[cfg(not(target_os = "macos"))]
    #[test]
    fn heap_snapshot_transcodes_like_slice() {
        let base = b"foo x\n".repeat(25_000);
        let path = scratch_file("snapshot-utf16");
        for nul in [32_767, 37_072, 65_530, 131_071] {
            let mut text = base.clone();
            text[nul] = 0;
            let mut data = vec![0xFF, 0xFE];
            data.extend(text.iter().flat_map(|&b| [b, 0]));
            assert!(data.len() > 2 * 128 * 1024);
            std::fs::write(&path, &data).unwrap();
            for binary in [
                BinaryDetection::convert(0),
                BinaryDetection::quit(0),
                BinaryDetection::none(),
            ] {
                let mut searcher = SearcherBuilder::new()
                    .binary_detection(binary.clone())
                    .memory_map(MmapChoice::heap_snapshot(4096))
                    .build();
                let matcher = RegexMatcher::new("foo");
                let mut want = KitchenSink::new();
                searcher.search_slice(&matcher, &data, &mut want).unwrap();
                let mut got = KitchenSink::new();
                searcher.search_path(&matcher, &path, &mut got).unwrap();
                assert!(
                    got.as_bytes() == want.as_bytes(),
                    "nul={nul} {binary:?}"
                );
            }
        }
        std::fs::remove_file(&path).unwrap();
    }

    fn scratch_file(name: &str) -> std::path::PathBuf {
        let base = ["TMPDIR", "TEMP", "TMP"]
            .into_iter()
            .find_map(std::env::var_os)
            .map(std::path::PathBuf::from)
            .filter(|p| (!cfg!(unix) || !p.starts_with("/tmp")) && p.is_dir())
            .unwrap_or_else(|| {
                if cfg!(unix) {
                    std::path::PathBuf::from("/var/tmp")
                } else {
                    std::env::temp_dir()
                }
            });
        base.join(format!("grep-searcher-{name}-{}", std::process::id()))
    }
}
