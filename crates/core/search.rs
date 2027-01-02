#![cfg_attr(not(unix), allow(dead_code))]

/*!
High-level search worker managing the matcher, searcher, and printer,
including preprocessors, decompression, cached `openat` directory fds,
and 64 KiB thread-local `BufferWriter` batch flushing.
*/

use std::{io, path::Path, sync::OnceLock};

use {grep::matcher::Matcher, termcolor::WriteColor};

pub(crate) const BATCH_FLUSH_BYTES: usize = 65_536;

/// Flush a non-empty `termcolor::Buffer` into `bufwtr` and clear it.
#[inline]
pub(crate) fn flush_buffer_writer(
    bufwtr: &termcolor::BufferWriter,
    buf: &mut termcolor::Buffer,
) -> io::Result<()> {
    if buf.as_slice().is_empty() {
        return Ok(());
    }
    let res = bufwtr.print(buf);
    buf.clear();
    res
}

#[derive(Clone, Debug)]
struct Config {
    preprocessor: Option<std::path::PathBuf>,
    preprocessor_globs: ignore::overrides::Override,
    search_zip: bool,
    explicit_files_only: bool,
    binary_implicit: grep::searcher::BinaryDetection,
    binary_explicit: grep::searcher::BinaryDetection,
}

impl Default for Config {
    fn default() -> Config {
        Config {
            preprocessor: None,
            preprocessor_globs: ignore::overrides::Override::empty(),
            search_zip: false,
            explicit_files_only: false,
            binary_implicit: grep::searcher::BinaryDetection::none(),
            binary_explicit: grep::searcher::BinaryDetection::none(),
        }
    }
}

/// A builder for configuring and constructing a search worker.
#[derive(Clone, Debug)]
pub(crate) struct SearchWorkerBuilder {
    config: Config,
    command_builder: grep::cli::CommandReaderBuilder,
}

impl Default for SearchWorkerBuilder {
    fn default() -> SearchWorkerBuilder {
        SearchWorkerBuilder::new()
    }
}

impl SearchWorkerBuilder {
    pub(crate) fn new() -> SearchWorkerBuilder {
        let mut command_builder = grep::cli::CommandReaderBuilder::new();
        command_builder.async_stderr(true);
        SearchWorkerBuilder { config: Config::default(), command_builder }
    }

    pub(crate) fn build<W: WriteColor>(
        &self,
        matcher: PatternMatcher,
        searcher: grep::searcher::Searcher,
        printer: Printer<W>,
    ) -> SearchWorker<W> {
        let decomp_builder = self.config.search_zip.then(|| {
            let mut db = grep::cli::DecompressionReaderBuilder::new();
            db.async_stderr(true);
            db
        });
        SearchWorker {
            config: self.config.clone(),
            command_builder: self.command_builder.clone(),
            decomp_builder,
            matcher,
            searcher,
            printer,
            #[cfg(unix)]
            dir_fd_cache: crate::trigram_index::ParentDirFd::default(),
            gnu_sep_state: (false, false),
        }
    }

    pub(crate) fn preprocessor(
        &mut self,
        cmd: Option<std::path::PathBuf>,
    ) -> anyhow::Result<&mut SearchWorkerBuilder> {
        self.config.preprocessor = match cmd {
            Some(ref prog) => Some(grep::cli::resolve_binary(prog)?),
            None => None,
        };
        Ok(self)
    }

    pub(crate) fn preprocessor_globs(
        &mut self,
        globs: ignore::overrides::Override,
    ) -> &mut SearchWorkerBuilder {
        self.config.preprocessor_globs = globs;
        self
    }

    pub(crate) fn search_zip(
        &mut self,
        yes: bool,
    ) -> &mut SearchWorkerBuilder {
        self.config.search_zip = yes;
        self
    }

    pub(crate) fn explicit_files_only(
        &mut self,
        yes: bool,
    ) -> &mut SearchWorkerBuilder {
        self.config.explicit_files_only = yes;
        self
    }

    pub(crate) fn binary_detection_implicit(
        &mut self,
        detection: grep::searcher::BinaryDetection,
    ) -> &mut SearchWorkerBuilder {
        self.config.binary_implicit = detection;
        self
    }

    pub(crate) fn binary_detection_explicit(
        &mut self,
        detection: grep::searcher::BinaryDetection,
    ) -> &mut SearchWorkerBuilder {
        self.config.binary_explicit = detection;
        self
    }
}

#[derive(Clone, Debug, Default)]
pub(crate) struct SearchResult {
    has_match: bool,
    stats: Option<grep::printer::Stats>,
}

impl SearchResult {
    pub(crate) fn new(
        has_match: bool,
        stats: Option<grep::printer::Stats>,
    ) -> SearchResult {
        SearchResult { has_match, stats }
    }

    pub(crate) fn has_match(&self) -> bool {
        self.has_match
    }

    pub(crate) fn stats(&self) -> Option<&grep::printer::Stats> {
        self.stats.as_ref()
    }
}

/// The pattern matcher used by a search worker.
#[derive(Clone, Debug)]
pub(crate) enum PatternMatcher {
    RustRegex(grep::regex::RegexMatcher),
    #[cfg(feature = "pcre2")]
    PCRE2(grep::pcre2::RegexMatcher),
}

impl PatternMatcher {
    #[inline]
    pub(crate) fn is_pcre2(&self) -> bool {
        #[cfg(feature = "pcre2")]
        {
            matches!(self, PatternMatcher::PCRE2(_))
        }
        #[cfg(not(feature = "pcre2"))]
        {
            false
        }
    }
}

macro_rules! dispatch_matcher {
    ($matcher:expr, |$m:ident| $body:expr) => {
        match *$matcher {
            $crate::search::PatternMatcher::RustRegex(ref $m) => $body,
            #[cfg(feature = "pcre2")]
            $crate::search::PatternMatcher::PCRE2(ref $m) => $body,
        }
    };
}
#[cfg(any(unix, windows))]
pub(crate) use dispatch_matcher;

/// The printer used by a search worker.
#[derive(Clone, Debug)]
pub(crate) enum Printer<W> {
    Standard(grep::printer::Standard<W>),
    Summary(grep::printer::Summary<W>),
    JSON(grep::printer::JSON<W>),
}

impl<W: WriteColor> Printer<W> {
    pub(crate) fn get_mut(&mut self) -> &mut W {
        match *self {
            Printer::Standard(ref mut p) => p.get_mut(),
            Printer::Summary(ref mut p) => p.get_mut(),
            Printer::JSON(ref mut p) => p.get_mut(),
        }
    }
}

/// A worker for executing searches.
#[derive(Clone, Debug)]
pub(crate) struct SearchWorker<W> {
    config: Config,
    command_builder: grep::cli::CommandReaderBuilder,
    decomp_builder: Option<grep::cli::DecompressionReaderBuilder>,
    matcher: PatternMatcher,
    searcher: grep::searcher::Searcher,
    printer: Printer<W>,
    #[cfg(unix)]
    dir_fd_cache: crate::trigram_index::ParentDirFd,
    gnu_sep_state: (bool, bool),
}

impl<W: WriteColor> SearchWorker<W> {
    pub(crate) fn search(
        &mut self,
        haystack: &crate::haystack::Haystack,
    ) -> io::Result<SearchResult> {
        let bin = if haystack.is_explicit() {
            self.config.binary_explicit.clone()
        } else {
            self.config.binary_implicit.clone()
        };
        let path = haystack.path();
        log::trace!("{}: binary detection: {:?}", path.display(), bin);

        self.searcher.set_binary_detection(bin);
        if haystack.is_stdin() {
            let measure_pipe_wait =
                crate::telemetry::should_measure_stdin_pipe_wait();
            #[cfg(unix)]
            {
                struct StdinPipeReadGuard<R> {
                    inner: R,
                    measure_pipe_wait: bool,
                }
                impl<R: io::Read> io::Read for StdinPipeReadGuard<R> {
                    #[inline]
                    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
                        if self.measure_pipe_wait {
                            let mut pfd = libc::pollfd {
                                fd: libc::STDIN_FILENO,
                                events: libc::POLLIN,
                                revents: 0,
                            };
                            if unsafe { libc::poll(&mut pfd, 1, 0) } == 0 {
                                let w0 = std::time::Instant::now();
                                loop {
                                    let rc =
                                        unsafe { libc::poll(&mut pfd, 1, -1) };
                                    if rc >= 0
                                        || io::Error::last_os_error().kind()
                                            != io::ErrorKind::Interrupted
                                    {
                                        break;
                                    }
                                }
                                crate::telemetry::record_upstream_stdin_wait(
                                    w0.elapsed(),
                                );
                            }
                        }
                        self.inner.read(buf)
                    }
                }
                use std::os::fd::FromRawFd;
                let raw = std::mem::ManuallyDrop::new(unsafe {
                    std::fs::File::from_raw_fd(libc::STDIN_FILENO)
                });
                let mut reader =
                    StdinPipeReadGuard { inner: &*raw, measure_pipe_wait };
                return self.search_reader(path, &mut reader);
            }
            #[cfg(not(unix))]
            {
                struct StdinFirstReadGuard<R> {
                    inner: R,
                    armed: bool,
                }
                impl<R: io::Read> io::Read for StdinFirstReadGuard<R> {
                    #[inline]
                    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
                        if self.armed {
                            let w0 = std::time::Instant::now();
                            let res = self.inner.read(buf);
                            if !matches!(
                                &res,
                                Err(e) if e.kind() == io::ErrorKind::Interrupted
                            ) {
                                self.armed = false;
                                crate::telemetry::record_upstream_stdin_wait(
                                    w0.elapsed(),
                                );
                            }
                            return res;
                        }
                        self.inner.read(buf)
                    }
                }
                let mut reader = StdinFirstReadGuard {
                    inner: io::stdin().lock(),
                    armed: measure_pipe_wait,
                };
                return self.search_reader(path, &mut reader);
            }
        } else if self.should_preprocess(path) {
            self.search_preprocessor(path)
        } else if self.should_decompress(path) {
            self.search_decompress(path)
        } else if self.decomp_builder.is_some() {
            self.search_decompress_by_magic(path)
        } else {
            self.search_path_with_len(path, haystack.known_len())
        }
    }

    #[cfg(unix)]
    #[inline]
    pub(crate) fn uses_plain_file_search(&self, path: &Path) -> bool {
        !self.should_preprocess(path)
            && !self.should_decompress(path)
            && self.decomp_builder.is_none()
    }

    #[cfg(unix)]
    #[inline]
    pub(crate) fn open_path_file(
        &mut self,
        path: &Path,
    ) -> io::Result<std::fs::File> {
        if !self.config.explicit_files_only
            && let Some(file) = self.dir_fd_cache.open_child(path)
        {
            return Ok(file);
        }
        std::fs::File::open(path)
    }

    #[cfg(unix)]
    pub(crate) fn search_open_haystack_file(
        &mut self,
        haystack: &crate::haystack::Haystack,
        file: &std::fs::File,
        known_len: Option<u64>,
    ) -> io::Result<SearchResult> {
        let bin = if haystack.is_explicit() {
            self.config.binary_explicit.clone()
        } else {
            self.config.binary_implicit.clone()
        };
        self.searcher.set_binary_detection(bin);
        self.run_sink_source(haystack.path(), OpenFileSource(file, known_len))
    }

    pub(crate) fn printer(&mut self) -> &mut Printer<W> {
        &mut self.printer
    }

    pub(crate) fn matcher(&self) -> &PatternMatcher {
        &self.matcher
    }

    pub(crate) fn matcher_searcher_and_printer_mut(
        &mut self,
    ) -> (&PatternMatcher, &mut grep::searcher::Searcher, &mut Printer<W>)
    {
        (&self.matcher, &mut self.searcher, &mut self.printer)
    }

    #[inline]
    fn run_sink_source(
        &mut self,
        path: &Path,
        src: impl SinkRunner,
    ) -> io::Result<SearchResult> {
        let (searcher, printer, gnu_sep) =
            (&mut self.searcher, &mut self.printer, &mut self.gnu_sep_state);
        dispatch_matcher!(&self.matcher, |m| {
            search_with_sink_runner(m, searcher, printer, path, gnu_sep, src)
        })
    }

    pub(crate) fn search_implicit_path(
        &mut self,
        path: &Path,
    ) -> io::Result<SearchResult> {
        self.searcher
            .set_binary_detection(self.config.binary_implicit.clone());
        self.search_path(path)
    }

    pub(crate) fn search_explicit_path(
        &mut self,
        path: &Path,
    ) -> io::Result<SearchResult> {
        self.searcher
            .set_binary_detection(self.config.binary_explicit.clone());
        self.search_path(path)
    }

    pub(crate) fn search_open_implicit_file(
        &mut self,
        path: &Path,
        file: &std::fs::File,
        known_len: Option<u64>,
    ) -> io::Result<SearchResult> {
        self.searcher
            .set_binary_detection(self.config.binary_implicit.clone());
        self.run_sink_source(path, OpenFileSource(file, known_len))
    }

    fn should_decompress(&self, path: &Path) -> bool {
        self.decomp_builder
            .as_ref()
            .is_some_and(|db| db.get_matcher().has_command(path))
    }

    fn should_preprocess(&self, path: &Path) -> bool {
        self.config.preprocessor.is_some()
            && (self.config.preprocessor_globs.is_empty()
                || !self
                    .config
                    .preprocessor_globs
                    .matched(path, false)
                    .is_ignore())
    }

    fn search_preprocessor(
        &mut self,
        path: &Path,
    ) -> io::Result<SearchResult> {
        use std::{fs::File, process::Stdio};
        let bin = self.config.preprocessor.as_ref().unwrap();
        let mut cmd = std::process::Command::new(bin);
        cmd.arg(path).stdin(Stdio::from(File::open(path)?));

        let mut rdr = self.command_builder.build(&mut cmd).map_err(|err| {
            io::Error::other(format!(
                "preprocessor command could not start: '{cmd:?}': {err}"
            ))
        })?;
        let result = self.search_reader(path, &mut rdr).map_err(|err| {
            io::Error::other(format!(
                "preprocessor command failed: '{cmd:?}': {err}"
            ))
        });
        let close_result = rdr.close();
        let search_result = result?;
        close_result?;
        Ok(search_result)
    }

    fn run_decomp_reader(
        &mut self,
        path: &Path,
        mut rdr: grep::cli::DecompressionReader,
    ) -> io::Result<SearchResult> {
        let result = self.search_reader(path, &mut rdr);
        let close_result = rdr.close();
        let search_result = result?;
        close_result?;
        Ok(search_result)
    }

    fn search_decompress(&mut self, path: &Path) -> io::Result<SearchResult> {
        let Some(ref decomp_builder) = self.decomp_builder else {
            return self.search_path(path);
        };
        let rdr = decomp_builder.build(path)?;
        self.run_decomp_reader(path, rdr)
    }

    fn search_decompress_by_magic(
        &mut self,
        path: &Path,
    ) -> io::Result<SearchResult> {
        let Some(ref decomp_builder) = self.decomp_builder else {
            return self.search_path(path);
        };
        let Some(rdr) =
            decomp_builder.build_by_magic(path).map_err(|err| {
                io::Error::other(format!(
                    "decompression reader could not be built for '{}': {err}",
                    path.display(),
                ))
            })?
        else {
            return self.search_path(path);
        };
        self.run_decomp_reader(path, rdr)
    }

    fn search_path(&mut self, path: &Path) -> io::Result<SearchResult> {
        self.search_path_with_len(path, None)
    }

    fn search_path_with_len(
        &mut self,
        path: &Path,
        known_len: Option<u64>,
    ) -> io::Result<SearchResult> {
        #[cfg(unix)]
        if !self.config.explicit_files_only
            && let Some(file) = self.dir_fd_cache.open_child(path)
        {
            return self
                .run_sink_source(path, OpenFileSource(&file, known_len));
        }
        self.run_sink_source(path, PathSource(known_len))
    }

    fn search_reader<R: io::Read>(
        &mut self,
        path: &Path,
        rdr: &mut R,
    ) -> io::Result<SearchResult> {
        self.run_sink_source(path, ReaderSource(rdr))
    }
}

#[inline]
fn cached_env_flag(cell: &OnceLock<bool>, key: &str) -> bool {
    *cell.get_or_init(|| std::env::var_os(key).is_some_and(|v| v == "1"))
}

pub(crate) fn is_gnu_utf8_check() -> bool {
    static F: OnceLock<bool> = OnceLock::new();
    cached_env_flag(&F, "ZRG_GNU_UTF8_CHECK")
}

pub(crate) fn is_gnu_utf8_only_match_check() -> bool {
    static F: OnceLock<bool> = OnceLock::new();
    cached_env_flag(&F, "ZRG_GNU_UTF8_ONLY_MATCH")
}

pub(crate) fn is_gnu_binary_convert() -> bool {
    static F: OnceLock<bool> = OnceLock::new();
    cached_env_flag(&F, "ZRG_GNU_BINARY_CONVERT")
}

thread_local! {
    static NL_SEARCHER: grep::searcher::Searcher = grep::searcher::SearcherBuilder::new().build();
}

struct StandardCliSink<'a, S> {
    inner: &'a mut S,
    need_bin_on_zero: bool,
    gnu_compat_convert: bool,
    want_leading_sep: bool,
    emitted_leading_sep: bool,
    printed_any_text: bool,
    saw_binary: bool,
    saw_binary_match: bool,
}

impl<'a, S> StandardCliSink<'a, S> {
    #[inline]
    fn new(
        inner: &'a mut S,
        need_bin_on_zero: bool,
        searcher: &grep::searcher::Searcher,
        want_leading_sep: bool,
    ) -> Self {
        let gnu_compat_convert = crate::messages::is_gnu_grep_compat()
            && (searcher.binary_detection().convert_byte().is_some()
                || is_gnu_binary_convert());
        Self {
            inner,
            need_bin_on_zero,
            gnu_compat_convert,
            want_leading_sep,
            emitted_leading_sep: false,
            printed_any_text: false,
            saw_binary: false,
            saw_binary_match: false,
        }
    }

    #[inline]
    fn maybe_emit_leading_sep(
        &mut self,
        searcher: &grep::searcher::Searcher,
    ) -> Result<(), S::Error>
    where
        S: grep::searcher::Sink,
    {
        if self.want_leading_sep && !self.emitted_leading_sep {
            self.emitted_leading_sep = true;
            if crate::messages::is_gnu_grep_compat() {
                let _ = NL_SEARCHER.with(|nl| self.inner.context_break(nl))?;
            } else {
                let _ = self.inner.context_break(searcher)?;
            }
        }
        self.printed_any_text = true;
        Ok(())
    }
}

impl<S: grep::searcher::Sink> grep::searcher::Sink for StandardCliSink<'_, S> {
    type Error = S::Error;

    #[inline]
    fn matched(
        &mut self,
        searcher: &grep::searcher::Searcher,
        mat: &grep::searcher::SinkMatch<'_>,
    ) -> Result<bool, Self::Error> {
        if self.gnu_compat_convert && self.saw_binary {
            self.saw_binary_match = true;
            return Ok(false);
        }
        self.maybe_emit_leading_sep(searcher)?;
        let keep = self.inner.matched(searcher, mat)?;
        if searcher.take_gnu_only_matching_binary_hit() {
            self.saw_binary_match = true;
        }
        Ok(keep)
    }

    #[inline]
    fn context(
        &mut self,
        searcher: &grep::searcher::Searcher,
        ctx: &grep::searcher::SinkContext<'_>,
    ) -> Result<bool, Self::Error> {
        if self.gnu_compat_convert && self.saw_binary {
            return Ok(true);
        }
        self.maybe_emit_leading_sep(searcher)?;
        self.inner.context(searcher, ctx)
    }

    #[inline]
    fn context_break(
        &mut self,
        searcher: &grep::searcher::Searcher,
    ) -> Result<bool, Self::Error> {
        if self.gnu_compat_convert && self.saw_binary {
            return Ok(true);
        }
        self.printed_any_text = true;
        if crate::messages::is_gnu_grep_compat()
            && searcher.line_terminator().as_byte() == 0
        {
            return NL_SEARCHER.with(|nl| self.inner.context_break(nl));
        }
        self.inner.context_break(searcher)
    }

    #[inline]
    fn utf8_binary_line(
        &mut self,
        searcher: &grep::searcher::Searcher,
    ) -> Result<bool, Self::Error> {
        self.saw_binary_match = true;
        if self.gnu_compat_convert && self.saw_binary {
            return Ok(false);
        }
        self.maybe_emit_leading_sep(searcher)?;
        Ok(true)
    }

    #[inline]
    fn binary_data(
        &mut self,
        searcher: &grep::searcher::Searcher,
        binary_byte_offset: u64,
    ) -> Result<bool, Self::Error> {
        self.saw_binary = true;
        if self.gnu_compat_convert {
            return Ok(true);
        }
        self.inner.binary_data(searcher, binary_byte_offset)
    }

    #[inline]
    fn begin(
        &mut self,
        searcher: &grep::searcher::Searcher,
    ) -> Result<bool, Self::Error> {
        (self.printed_any_text, self.saw_binary, self.saw_binary_match) =
            (false, false, false);
        let _ = searcher.take_gnu_only_matching_binary_hit();
        if crate::messages::is_gnu_grep_compat()
            && searcher.line_terminator().as_byte() == 0
        {
            return NL_SEARCHER.with(|nl| self.inner.begin(nl));
        }
        self.inner.begin(searcher)
    }

    #[inline]
    fn finish(
        &mut self,
        searcher: &grep::searcher::Searcher,
        sink_finish: &grep::searcher::SinkFinish,
    ) -> Result<(), Self::Error> {
        if searcher.take_gnu_only_matching_binary_hit() {
            self.saw_binary_match = true;
        }
        self.inner.finish(searcher, sink_finish)
    }

    #[inline]
    fn binary_offset_needed_without_match(&self) -> bool {
        self.need_bin_on_zero
    }
}

#[inline]
fn update_gnu_sep_state(
    gnu_sep: &mut (bool, bool),
    searcher: &grep::searcher::Searcher,
    printed_any_text: bool,
    saw_binary_match: bool,
) {
    let has_ctx =
        searcher.before_context() > 0 || searcher.after_context() > 0;
    if printed_any_text {
        *gnu_sep = (true, false);
    } else if has_ctx
        && saw_binary_match
        && crate::messages::is_gnu_grep_compat()
    {
        gnu_sep.1 = true;
    }
}

trait SinkRunner {
    fn run<M: Matcher, S: grep::searcher::Sink<Error = io::Error>>(
        self,
        searcher: &mut grep::searcher::Searcher,
        matcher: &M,
        path: &Path,
        sink: S,
    ) -> io::Result<()>;
}

struct OpenFileSource<'a>(&'a std::fs::File, Option<u64>);
impl SinkRunner for OpenFileSource<'_> {
    #[inline]
    fn run<M: Matcher, S: grep::searcher::Sink<Error = io::Error>>(
        self,
        s: &mut grep::searcher::Searcher,
        m: &M,
        path: &Path,
        sink: S,
    ) -> io::Result<()> {
        s.search_file_with_path_and_len(m, path, self.0, self.1, sink)
    }
}

struct PathSource(Option<u64>);
impl SinkRunner for PathSource {
    #[inline]
    fn run<M: Matcher, S: grep::searcher::Sink<Error = io::Error>>(
        self,
        s: &mut grep::searcher::Searcher,
        m: &M,
        path: &Path,
        sink: S,
    ) -> io::Result<()> {
        let file = std::fs::File::open(path)?;
        s.search_file_with_path_and_len(m, path, &file, self.0, sink)
    }
}

struct ReaderSource<'a, R>(&'a mut R);
impl<R: io::Read> SinkRunner for ReaderSource<'_, R> {
    #[inline]
    fn run<M: Matcher, S: grep::searcher::Sink<Error = io::Error>>(
        self,
        s: &mut grep::searcher::Searcher,
        m: &M,
        _path: &Path,
        sink: S,
    ) -> io::Result<()> {
        s.search_reader(m, self.0, sink)
    }
}

fn search_with_sink_runner<M: Matcher, W: WriteColor, R: SinkRunner>(
    matcher: &M,
    searcher: &mut grep::searcher::Searcher,
    printer: &mut Printer<W>,
    path: &Path,
    gnu_sep: &mut (bool, bool),
    runner: R,
) -> io::Result<SearchResult> {
    match *printer {
        Printer::Standard(ref mut p) => {
            let want_sep = crate::messages::is_gnu_grep_compat()
                && (searcher.before_context() > 0
                    || searcher.after_context() > 0)
                && (gnu_sep.0 || gnu_sep.1);
            let mut sink = p.sink_with_path(matcher, path);
            let need_bin = sink.stats().is_some();
            let mut wrapped =
                StandardCliSink::new(&mut sink, need_bin, searcher, want_sep);
            runner.run(searcher, matcher, path, &mut wrapped)?;
            let (bin_matched, printed_text) =
                (wrapped.saw_binary_match, wrapped.printed_any_text);
            let emit_bin_notice = wrapped.gnu_compat_convert && bin_matched;
            drop(wrapped);
            let gnu_without_match = crate::messages::is_gnu_grep_compat()
                && searcher.binary_detection().quit_byte().is_some()
                && sink.binary_byte_offset().is_some();
            let has_m =
                !gnu_without_match && (bin_matched || sink.has_match());
            let stats = sink.stats().cloned();
            drop(sink);
            if emit_bin_notice {
                let _ = io::Write::flush(p.get_mut());
                crate::messages::eprint_gnu_binary_match(path);
            }
            update_gnu_sep_state(gnu_sep, searcher, printed_text, bin_matched);
            Ok(SearchResult { has_match: has_m, stats })
        }
        Printer::Summary(ref mut p) => {
            let mut sink = p.sink_with_path(matcher, path);
            runner.run(searcher, matcher, path, &mut sink)?;
            if crate::messages::is_gnu_grep_compat()
                && searcher.binary_detection().convert_byte().is_some()
                && searcher.max_matches().is_some()
                && sink.has_match()
                && sink.binary_byte_offset().is_some()
                && sink.is_path_with_match()
            {
                crate::messages::eprint_gnu_binary_match(path);
            }
            Ok(SearchResult {
                has_match: sink.has_match(),
                stats: sink.stats().cloned(),
            })
        }
        Printer::JSON(ref mut p) => {
            let mut sink = p.sink_with_path(matcher, path);
            runner.run(searcher, matcher, path, &mut sink)?;
            Ok(SearchResult {
                has_match: sink.has_match(),
                stats: Some(sink.stats().clone()),
            })
        }
    }
}
