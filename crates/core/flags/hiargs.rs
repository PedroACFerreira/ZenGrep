#![cfg_attr(not(unix), allow(dead_code))]
#![cfg_attr(not(feature = "pcre2"), allow(dead_code))]

/*!
Provides the definition of high level arguments from CLI flags.
*/

use std::{
    collections::HashSet,
    path::{Path, PathBuf},
};

use anyhow::Context;

use {
    bstr::{BString, ByteSlice, io::BufReadExt},
    grep::printer::{ColorSpecs, SummaryKind},
};

use crate::{
    flags::{
        hiargs_index::{IndexTarget, extract_required_basename_suffixes},
        lowargs::{
            BinaryMode, BoundaryMode, BufferMode, CaseMode, ColorChoice,
            ContextMode, ContextSeparator, EncodingMode, EngineChoice,
            FieldContextSeparator, FieldMatchSeparator, IndexMode,
            InputSource, LowArgs, MmapMode, Mode, PatternSource, SearchMode,
            SortMode, SortModeKind, TypeChange,
        },
    },
    haystack::{Haystack, HaystackBuilder},
    search::{PatternMatcher, Printer, SearchWorker, SearchWorkerBuilder},
};

/// A high level representation of CLI arguments.
///
/// The distinction between low and high level arguments is somewhat arbitrary
/// and wishy washy. The main idea here is that high level arguments generally
/// require all of CLI parsing to be finished. For example, one cannot
/// construct a glob matcher until all of the glob patterns are known.
///
/// So while low level arguments are collected during parsing itself, high
/// level arguments aren't created until parsing has completely finished.
#[derive(Debug)]
pub(crate) struct HiArgs {
    pub(super) binary: BinaryDetection,
    boundary: Option<BoundaryMode>,
    buffer: BufferMode,
    byte_offset: bool,
    pub(super) case: CaseMode,
    color: ColorChoice,
    colors: grep::printer::ColorSpecs,
    column: bool,
    pub(super) context: ContextMode,
    context_separator: ContextSeparator,
    crlf: bool,
    pub(super) cwd: PathBuf,
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub(super) cwd_is_kernel_canonical: bool,
    dfa_size_limit: Option<usize>,
    pub(super) encoding: EncodingMode,
    engine: EngineChoice,
    field_context_separator: FieldContextSeparator,
    field_match_separator: FieldMatchSeparator,
    file_separator: Option<Vec<u8>>,
    pub(super) fixed_strings: bool,
    pub(super) follow: bool,
    pub(super) globs: ignore::overrides::Override,
    heading: bool,
    pub(super) hidden: bool,
    hyperlink_config: grep::printer::HyperlinkConfig,
    pub(super) ignore_file_case_insensitive: bool,
    pub(super) ignore_file: Vec<PathBuf>,
    pub(super) include_zero: bool,
    pub(super) index_mode: IndexMode,
    intra_file_threads: std::sync::OnceLock<usize>,
    pub(super) invert_match: bool,
    is_terminal_stdout: bool,
    line_number: bool,
    max_bytes: Option<u64>,
    max_columns: Option<u64>,
    max_columns_preview: bool,
    max_count: Option<u64>,
    pub(super) max_depth: Option<usize>,
    pub(super) max_filesize: Option<u64>,
    mmap_choice: grep::searcher::MmapChoice,
    pub(super) mode: Mode,
    multiline: bool,
    multiline_dotall: bool,
    pub(super) no_ignore_dot: bool,
    pub(super) no_ignore_exclude: bool,
    pub(super) no_ignore_files: bool,
    pub(super) no_ignore_global: bool,
    pub(super) no_ignore_parent: bool,
    pub(super) no_ignore_vcs: bool,
    pub(super) no_require_git: bool,
    pub(super) no_unicode: bool,
    null_data: bool,
    pub(super) one_file_system: bool,
    only_matching: bool,
    path_separator: Option<u8>,
    pub(super) paths: Paths,
    path_terminator: Option<u8>,
    pub(super) patterns: Patterns,
    pub(super) pre: Option<PathBuf>,
    pre_globs: ignore::overrides::Override,
    quiet: bool,
    quit_after_match: bool,
    pub(super) globs_only_exclude_dotgit: bool,
    pub(super) glob_case_insensitive: bool,
    pub(super) all_globs_case_insensitive: bool,
    pub(super) pos_globs_precede_neg_globs: bool,
    pub(super) raw_positive_globs: Vec<String>,
    pub(super) raw_negative_globs: Vec<String>,
    pub(super) required_basename_suffixes: Option<Vec<Vec<u8>>>,
    regex_size_limit: Option<usize>,
    replace: Option<BString>,
    pub(super) search_zip: bool,
    pub(super) sort: Option<SortMode>,
    pub(super) stats: Option<grep::printer::Stats>,
    stop_on_nonmatch: bool,
    threads: usize,
    trim: bool,
    pub(super) types: ignore::types::Types,
    vimgrep: bool,
    pub(super) watch_enabled: bool,
    with_filename: bool,
    pub(super) cached_index_targets:
        std::sync::OnceLock<Option<Vec<IndexTarget>>>,
    cached_matcher: std::sync::OnceLock<PatternMatcher>,
}

impl HiArgs {
    /// Convert low level arguments into high level arguments.
    ///
    /// This process can fail for a variety of reasons. For example, invalid
    /// globs or some kind of environment issue.
    pub(crate) fn from_low_args(mut low: LowArgs) -> anyhow::Result<HiArgs> {
        // Callers should not be trying to convert low-level arguments when
        // a short-circuiting special mode is present.
        assert_eq!(None, low.special, "special mode demands short-circuiting");
        // If the sorting mode isn't supported, then we bail loudly. I'm not
        // sure if this is the right thing to do. We could silently "not sort"
        // as well. If we wanted to go that route, then we could just set
        // `low.sort = None` if `supported()` returns an error.
        if let Some(ref sort) = low.sort {
            sort.supported()?;
        }

        // We modify the mode in-place on `low` so that subsequent conversions
        if low.fix {
            anyhow::bail!(
                "--fix is only valid with --audit-agents (try: zrg --audit-agents --fix)"
            );
        }
        // see the correct mode.
        match low.mode {
            Mode::Search(ref mut mode) => match *mode {
                // treat `-v --count-matches` as `-v --count`
                SearchMode::CountMatches if low.invert_match => {
                    *mode = SearchMode::Count;
                }
                // treat `-o --count` as `--count-matches`
                SearchMode::Count if low.only_matching => {
                    *mode = SearchMode::CountMatches;
                }
                _ => {}
            },
            _ => {}
        }

        let mut state = State::new()?;
        let patterns = Patterns::from_low_args(&mut state, &mut low)?;
        let mut paths = Paths::from_low_args(&mut state, &patterns, &mut low)?;
        if matches!(low.mode, Mode::Search(_) | Mode::Files)
            && !paths.is_explicit_files_only
        {
            paths.canon_dirs =
                crate::safety_guard::check_bounded_discovery_cached(
                    &paths.paths,
                    &state.cwd,
                    state.cwd_is_kernel_canonical,
                    low.max_depth,
                )?;
        }

        let globs_only_exclude_dotgit = low.iglobs.is_empty()
            && !low.globs.is_empty()
            && low.globs.iter().all(|g| {
                matches!(
                    g.as_str(),
                    "!.git"
                        | "!.git/"
                        | "!.git/**"
                        | "!**/.git"
                        | "!**/.git/"
                        | "!**/.git/**"
                )
            });
        let raw_positive_globs: Vec<String> = low
            .globs
            .iter()
            .chain(low.iglobs.iter())
            .filter(|g| !g.starts_with('!'))
            .cloned()
            .collect();
        let raw_negative_globs: Vec<String> = low
            .globs
            .iter()
            .chain(low.iglobs.iter())
            .filter_map(|g| g.strip_prefix('!'))
            .map(str::to_owned)
            .collect();
        let mut saw_neg_glob = false;
        let mut pos_globs_precede_neg_globs = true;
        for g in low.globs.iter().chain(low.iglobs.iter()) {
            if g.starts_with('!') {
                saw_neg_glob = true;
            } else if saw_neg_glob {
                pos_globs_precede_neg_globs = false;
                break;
            }
        }
        let all_globs_case_insensitive = low.glob_case_insensitive
            || (!low.iglobs.is_empty() && low.globs.is_empty());
        let binary = BinaryDetection::from_low_args(&state, &low);
        let raw_color = std::mem::replace(&mut low.color, ColorChoice::Never);
        let color = match raw_color {
            ColorChoice::Auto if !state.is_terminal_stdout => {
                ColorChoice::Never
            }
            ColorChoice::Auto if crate::messages::is_gnu_grep_compat() => {
                if std::env::var_os("TERM")
                    .is_none_or(|t| t.is_empty() || t == "dumb")
                {
                    ColorChoice::Never
                } else {
                    ColorChoice::Always
                }
            }
            other => other,
        };
        let colors = take_color_specs(&color, &mut low);
        let hyperlink_config = take_hyperlink_config(&mut state, &mut low)?;
        let stats = stats(&low);
        let skip_types_compile =
            paths.is_explicit_files_only && !matches!(low.mode, Mode::Types);
        let types = types(&low, skip_types_compile)?;
        let globs = globs(&state, &low)?;
        let pre_globs = preprocessor_globs(&state, &low)?;
        let glob_case_insensitive =
            low.glob_case_insensitive || !low.iglobs.is_empty();
        let required_basename_suffixes = if paths.is_explicit_files_only {
            None
        } else if !glob_case_insensitive && !raw_positive_globs.is_empty() {
            extract_required_basename_suffixes(
                raw_positive_globs.iter().map(String::as_str),
            )
        } else if globs.num_whitelists() == 0 && types.has_selected() {
            extract_required_basename_suffixes(types.selected_globs())
        } else {
            None
        };

        let column = low.column.unwrap_or(low.vimgrep);
        let heading = match low.heading {
            None => !low.vimgrep && state.is_terminal_stdout,
            Some(false) => false,
            Some(true) => !low.vimgrep,
        };
        let path_terminator = if low.null { Some(b'\x00') } else { None };
        let quit_after_match = stats.is_none() && low.quiet;
        let env_threads =
            if low.threads.is_none() { threads_from_env()? } else { None };
        let intra_file_threads = std::sync::OnceLock::new();
        if paths.is_only_stdin()
            || (paths.is_explicit_files_only
                && matches!(low.mode, Mode::Search(_))
                && paths.all_under_512k)
        {
            let _ = intra_file_threads.set(1);
        } else if let Some(threads) = low.threads.or(env_threads) {
            let _ = intra_file_threads.set(threads);
        }
        let threads = if low.sort.is_some()
            || paths.is_one_file
            || (crate::messages::is_gnu_grep_compat() && low.quiet)
        {
            1
        } else if let Some(threads) = low.threads {
            threads
        } else if let Some(threads) = env_threads {
            threads
        } else if paths.is_explicit_files_only {
            1
        } else {
            default_walk_threads()
        };
        log::debug!("using {threads} walk thread(s)");
        let with_filename = low
            .with_filename
            .unwrap_or_else(|| low.vimgrep || !paths.is_one_file);

        let file_separator = match low.mode {
            Mode::Search(SearchMode::Standard) => {
                if heading {
                    Some(b"".to_vec())
                } else if let ContextMode::Limited(ref limited) = low.context {
                    let (before, after) = limited.get();
                    if before > 0 || after > 0 {
                        low.context_separator.clone().into_bytes()
                    } else {
                        None
                    }
                } else {
                    None
                }
            }
            _ => None,
        };

        let line_number = low.line_number.unwrap_or_else(|| {
            if low.quiet {
                return false;
            }
            let Mode::Search(ref search_mode) = low.mode else { return false };
            match *search_mode {
                SearchMode::FilesWithMatches
                | SearchMode::FilesWithoutMatch
                | SearchMode::Count
                | SearchMode::CountMatches => return false,
                SearchMode::JSON => return true,
                SearchMode::Standard => {
                    // A few things can imply counting line numbers. In
                    // particular, we generally want to show line numbers by
                    // default when printing to a tty for human consumption,
                    // except for one interesting case: when we're only
                    // searching stdin. This makes pipelines work as expected.
                    (state.is_terminal_stdout && !paths.is_only_stdin())
                        || column
                        || low.vimgrep
                }
            }
        });

        let mmap_choice = {
            use grep::searcher::MmapChoice;
            const SNAPSHOT_MAX_LEN: usize = 128 * 1024;
            match low.mmap {
                // ripgrep maps <= 10 explicit files. A mapping dies with SIGBUS when
                // another process truncates the file mid-search, so tiny files are
                // copied to the heap and larger files stream with memory-map binary
                // semantics at bounded RAM. Real mappings are opt-in via `--mmap`.
                MmapMode::Auto => {
                    if !crate::messages::is_gnu_grep_compat()
                        && paths.paths.len() <= 10
                        && paths.all_regular_files
                    {
                        MmapChoice::heap_snapshot(SNAPSHOT_MAX_LEN)
                    } else {
                        MmapChoice::never()
                    }
                }
                // SAFETY: the user explicitly accepted the truncation hazard with `--mmap`.
                MmapMode::AlwaysTryMmap => unsafe { MmapChoice::auto() },
                MmapMode::Never => MmapChoice::never(),
            }
        };

        let watch_enabled = low.watch.unwrap_or_else(|| {
            crate::telemetry::env_bool_flag("ZRG_WATCH") != Some(false)
        });
        Ok(HiArgs {
            mode: low.mode,
            patterns,
            paths,
            binary,
            boundary: low.boundary,
            buffer: low.buffer,
            byte_offset: low.byte_offset,
            case: low.case,
            color,
            colors,
            column,
            context: low.context,
            context_separator: low.context_separator,
            crlf: low.crlf,
            cwd: state.cwd,
            cwd_is_kernel_canonical: state.cwd_is_kernel_canonical,
            dfa_size_limit: low.dfa_size_limit,
            encoding: low.encoding,
            engine: low.engine,
            field_context_separator: low.field_context_separator,
            field_match_separator: low.field_match_separator,
            file_separator,
            fixed_strings: low.fixed_strings,
            follow: low.follow,
            heading,
            hidden: low.hidden,
            hyperlink_config,
            ignore_file: low.ignore_file,
            ignore_file_case_insensitive: low.ignore_file_case_insensitive,
            include_zero: low.include_zero,
            index_mode: low.index,
            intra_file_threads,
            invert_match: low.invert_match,
            is_terminal_stdout: state.is_terminal_stdout,
            line_number,
            max_bytes: low.max_bytes,
            max_columns: low.max_columns,
            max_columns_preview: low.max_columns_preview,
            max_count: low.max_count,
            max_depth: low.max_depth,
            max_filesize: low.max_filesize,
            mmap_choice,
            multiline: low.multiline,
            multiline_dotall: low.multiline_dotall,
            no_ignore_dot: low.no_ignore_dot,
            no_ignore_exclude: low.no_ignore_exclude,
            no_ignore_files: low.no_ignore_files,
            no_ignore_global: low.no_ignore_global,
            no_ignore_parent: low.no_ignore_parent,
            no_ignore_vcs: low.no_ignore_vcs,
            no_require_git: low.no_require_git,
            no_unicode: low.no_unicode,
            null_data: low.null_data,
            one_file_system: low.one_file_system,
            only_matching: low.only_matching,
            globs,
            path_separator: low.path_separator,
            path_terminator,
            pre: low.pre,
            pre_globs,
            quiet: low.quiet,
            quit_after_match,
            globs_only_exclude_dotgit,
            glob_case_insensitive,
            all_globs_case_insensitive,
            pos_globs_precede_neg_globs,
            raw_positive_globs,
            raw_negative_globs,
            required_basename_suffixes,
            regex_size_limit: low.regex_size_limit,
            replace: low.replace,
            search_zip: low.search_zip,
            sort: low.sort,
            stats,
            stop_on_nonmatch: low.stop_on_nonmatch,
            threads,
            trim: low.trim,
            types,
            vimgrep: low.vimgrep,
            watch_enabled,
            with_filename,
            cached_index_targets: std::sync::OnceLock::new(),
            cached_matcher: std::sync::OnceLock::new(),
        })
    }

    /// Returns a writer for printing buffers to stdout.
    ///
    /// This is intended to be used from multiple threads. Namely, a buffer
    /// writer can create new buffers that are sent to threads. Threads can
    /// then independently write to the buffers. Once a unit of work is
    /// complete, a buffer can be given to the buffer writer to write to
    /// stdout.
    pub(crate) fn buffer_writer(&self) -> termcolor::BufferWriter {
        let mut wtr =
            termcolor::BufferWriter::stdout(self.color.to_termcolor());
        wtr.separator(self.file_separator.clone());
        wtr
    }

    /// Returns true when ripgrep had to guess to search the current working
    /// directory. That is, it's true when ripgrep is called without any file
    /// paths or directories to search.
    ///
    /// Other than changing how file paths are printed (i.e., without the
    /// leading `./`), it's also useful to know for diagnostic reasons. For
    /// example, ripgrep will print an error message when nothing is searched
    /// since it's possible the ignore rules in play are too aggressive. But
    /// this warning is only emitted when ripgrep was called without any
    /// explicit file paths since otherwise the warning would likely be too
    /// aggressive.
    pub(crate) fn has_implicit_path(&self) -> bool {
        self.paths.has_implicit_path
    }

    /// Return a properly configured builder for constructing haystacks.
    ///
    /// The builder can be used to turn a directory entry (from the `ignore`
    /// crate) into something that can be searched.
    pub(crate) fn haystack_builder(&self) -> HaystackBuilder {
        let mut builder = HaystackBuilder::new();
        let gnu_imp_cwd =
            std::env::var_os("ZRG_GNU_IMPLICIT_CWD").is_some_and(|v| v == "1");
        builder.strip_dot_prefix(self.paths.has_implicit_path || gnu_imp_cwd);
        builder
    }

    /// Return the matcher that should be used for searching using the engine
    /// choice made by the user.
    ///
    /// If there was a problem building the matcher (e.g., a syntax error),
    /// then this returns an error.
    pub(crate) fn matcher(&self) -> anyhow::Result<PatternMatcher> {
        if let Some(m) = self.cached_matcher.get() {
            return Ok(m.clone());
        }
        let m = self.build_matcher()?;
        let _ = self.cached_matcher.set(m.clone());
        Ok(m)
    }

    fn build_matcher(&self) -> anyhow::Result<PatternMatcher> {
        match self.engine {
            EngineChoice::Default => match self.matcher_rust() {
                Ok(m) => Ok(m),
                Err(err) => {
                    anyhow::bail!(suggest_other_engine(err.to_string()));
                }
            },
            EngineChoice::PCRE2 => Ok(self.matcher_pcre2()?),
            EngineChoice::Auto => {
                let rust_err = match self.matcher_rust() {
                    Ok(m) => return Ok(m),
                    Err(err) => err,
                };
                log::debug!(
                    "error building Rust regex in hybrid mode:\n{rust_err}",
                );

                let pcre_err = match self.matcher_pcre2() {
                    Ok(m) => return Ok(m),
                    Err(err) => err,
                };
                let divider = "~".repeat(79);
                anyhow::bail!(
                    "regex could not be compiled with either the default \
                     regex engine or with PCRE2.\n\n\
                     default regex engine error:\n\
                     {divider}\n\
                     {rust_err}\n\
                     {divider}\n\n\
                     PCRE2 regex engine error:\n{pcre_err}",
                );
            }
        }
    }

    /// Build a matcher using PCRE2.
    ///
    /// If there was a problem building the matcher (such as a regex syntax
    /// error), then an error is returned.
    ///
    /// If the `pcre2` feature is not enabled then this always returns an
    /// error.
    fn matcher_pcre2(&self) -> anyhow::Result<PatternMatcher> {
        #[cfg(feature = "pcre2")]
        {
            let mut builder = grep::pcre2::RegexMatcherBuilder::new();
            builder
                .multi_line(
                    !self.null_data || !crate::messages::is_gnu_grep_compat(),
                )
                .fixed_strings(self.fixed_strings)
                .gnu_record_terminator(if self.null_data {
                    b'\0'
                } else {
                    b'\n'
                });
            match self.case {
                CaseMode::Sensitive => builder.caseless(false),
                CaseMode::Insensitive => builder.caseless(true),
                CaseMode::Smart => builder.case_smart(true),
            };
            if let Some(ref boundary) = self.boundary {
                match *boundary {
                    BoundaryMode::Line => builder.whole_line(true),
                    BoundaryMode::Word => {
                        crate::messages::ensure_gnu_locales();
                        builder.word(true)
                    }
                };
            }
            // For whatever reason, the JIT craps out during regex compilation with
            // a "no more memory" error on 32 bit systems. So don't use it there.
            if cfg!(target_pointer_width = "64") {
                builder
                    .jit_if_available(true)
                    // The PCRE2 docs say that 32KB is the default, and that 1MB
                    // should be big enough for anything. But let's crank it to
                    // 10MB.
                    .max_jit_stack_size(Some(10 * (1 << 20)));
            }
            if !self.no_unicode {
                builder.utf(true).ucp(true);
            }
            if crate::messages::is_gnu_grep_compat() {
                builder.ascii_bsd(true);
            }
            if self.multiline {
                builder.dotall(self.multiline_dotall);
            } else if !self.stop_on_nonmatch
                && (self.max_count.is_none()
                    || (!self.invert_match
                        && matches!(self.context, ContextMode::Limited(ref l) if l.get() == (0, 0))))
            {
                // The line terminator enables a buffer-at-a-time search that
                // cannot stop between lines, which these flags rely on.
                builder.line_terminator(Some(if self.null_data {
                    b'\x00'
                } else {
                    b'\n'
                }));
            }
            if self.crlf {
                builder.crlf(true);
            }
            let m = builder.build_many(&self.patterns.patterns)?;
            Ok(PatternMatcher::PCRE2(m))
        }
        #[cfg(not(feature = "pcre2"))]
        {
            Err(anyhow::anyhow!(
                "PCRE2 is not available in this build of ripgrep"
            ))
        }
    }

    /// Build a matcher using Rust's regex engine.
    ///
    /// If there was a problem building the matcher (such as a regex syntax
    /// error), then an error is returned.
    fn matcher_rust(&self) -> anyhow::Result<PatternMatcher> {
        let mut builder = grep::regex::RegexMatcherBuilder::new();
        builder
            .multi_line(true)
            .unicode(!self.no_unicode)
            .octal(false)
            .fixed_strings(self.fixed_strings);
        match self.case {
            CaseMode::Sensitive => builder.case_insensitive(false),
            CaseMode::Insensitive => builder.case_insensitive(true),
            CaseMode::Smart => builder.case_smart(true),
        };
        if let Some(ref boundary) = self.boundary {
            match *boundary {
                BoundaryMode::Line => builder.whole_line(true),
                BoundaryMode::Word => {
                    crate::messages::ensure_gnu_locales();
                    builder.word(true)
                }
            };
        }
        if self.multiline {
            builder.dot_matches_new_line(self.multiline_dotall);
            if self.crlf {
                builder.crlf(true).line_terminator(None);
            }
        } else {
            builder.line_terminator(Some(b'\n')).dot_matches_new_line(false);
            if self.crlf {
                builder.crlf(true);
            }
            // We don't need to set this in multiline mode since multiline
            // matchers don't use optimizations related to line terminators.
            // Moreover, a multiline regex used with --null-data should
            // be allowed to match NUL bytes explicitly, which this would
            // otherwise forbid.
            if self.null_data {
                builder.line_terminator(Some(b'\x00'));
                if crate::messages::is_gnu_grep_compat() {
                    builder.dot_matches_new_line(true);
                }
            }
        }
        if let Some(limit) = self.regex_size_limit {
            builder.size_limit(limit);
        }
        if let Some(limit) = self.dfa_size_limit {
            builder.dfa_size_limit(limit);
        }
        if !self.binary.is_none() {
            builder.ban_byte(Some(b'\x00'));
        }
        if crate::messages::is_gnu_grep_compat() {
            if let Ok(filter) = std::env::var("ZRG_GNU_LINE_FILTER") {
                builder.invalid_utf8_filter(filter.split('\n'));
            }
            if std::env::var_os("ZRG_GNU_POSIX_LONGEST")
                .is_some_and(|v| v == "1")
            {
                builder.gnu_posix_longest(true);
            }
            #[cfg(unix)]
            if let Ok(superset) = std::env::var("ZRG_GNU_NON_ASCII_SUPERSET") {
                crate::messages::ensure_gnu_locales();
                let ascii_needs_posix =
                    std::env::var_os("ZRG_GNU_ASCII_NEEDS_POSIX")
                        .is_some_and(|v| v == "1");
                if let Ok(ere) = std::env::var("ZRG_GNU_POSIX_ERE") {
                    builder.gnu_posix_regex(
                        ere.split('\n'),
                        true,
                        superset.split('\n'),
                        ascii_needs_posix,
                    );
                } else if let Ok(bre) = std::env::var("ZRG_GNU_POSIX_BRE") {
                    builder.gnu_posix_regex(
                        bre.split('\n'),
                        false,
                        superset.split('\n'),
                        ascii_needs_posix,
                    );
                }
            }
        }
        let m = match builder.build_many(&self.patterns.patterns) {
            Ok(m) => m,
            Err(err) => {
                anyhow::bail!(suggest_text(suggest_multiline(err.to_string())))
            }
        };
        Ok(PatternMatcher::RustRegex(m))
    }

    /// Returns true if some non-zero number of matches is believed to be
    /// possible.
    ///
    /// When this returns false, it is impossible for ripgrep to ever report
    /// a match.
    pub(crate) fn matches_possible(&self) -> bool {
        if self.patterns.patterns.is_empty() && !self.invert_match {
            return false;
        }
        if self.max_count == Some(0) {
            return false;
        }
        true
    }

    /// Returns the "mode" that ripgrep should operate in.
    ///
    /// This is generally useful for determining what action ripgrep should
    /// take. The main mode is of course to "search," but there are other
    /// non-search modes such as `--type-list` and `--files`.
    pub(crate) fn mode(&self) -> Mode {
        self.mode
    }

    /// Returns a builder for constructing a "path printer."
    ///
    /// This is useful for the `--files` mode in ripgrep, where the printer
    /// just needs to emit paths and not need to worry about the functionality
    /// of searching.
    pub(crate) fn path_printer_builder(
        &self,
    ) -> grep::printer::PathPrinterBuilder {
        let mut builder = grep::printer::PathPrinterBuilder::new();
        builder
            .color_specs(self.colors.clone())
            .escape(self.is_terminal_stdout)
            .hyperlink(self.hyperlink_config.clone())
            .separator(self.path_separator)
            .terminator(self.path_terminator.unwrap_or(b'\n'));
        builder
    }

    /// Returns a printer for the given search mode.
    ///
    /// This chooses which printer to build (JSON, summary or standard) based
    /// on the search mode given.
    pub(crate) fn printer<W: termcolor::WriteColor>(
        &self,
        search_mode: SearchMode,
        wtr: W,
    ) -> Printer<W> {
        let summary_kind = if self.quiet {
            match search_mode {
                SearchMode::FilesWithMatches
                | SearchMode::Count
                | SearchMode::CountMatches
                | SearchMode::JSON
                | SearchMode::Standard => SummaryKind::QuietWithMatch,
                SearchMode::FilesWithoutMatch => {
                    SummaryKind::QuietWithoutMatch
                }
            }
        } else {
            match search_mode {
                SearchMode::FilesWithMatches => SummaryKind::PathWithMatch,
                SearchMode::FilesWithoutMatch => SummaryKind::PathWithoutMatch,
                SearchMode::Count => SummaryKind::Count,
                SearchMode::CountMatches => SummaryKind::CountMatches,
                SearchMode::JSON => {
                    return Printer::JSON(self.printer_json(wtr));
                }
                SearchMode::Standard => {
                    return Printer::Standard(
                        self.printer_standard(wtr, self.threads == 1),
                    );
                }
            }
        };
        Printer::Summary(self.printer_summary(wtr, summary_kind))
    }

    /// Builds a printer for an execution path known to run on a single thread
    /// (such as small candidate batches), so file separators are emitted directly
    /// without allocating a multi-threaded `BufferWriter`.
    pub(crate) fn printer_single_thread<W: termcolor::WriteColor>(
        &self,
        search_mode: SearchMode,
        wtr: W,
    ) -> Printer<W> {
        if !self.quiet && matches!(search_mode, SearchMode::Standard) {
            return Printer::Standard(self.printer_standard(wtr, true));
        }
        self.printer(search_mode, wtr)
    }

    /// Builds a JSON printer.
    fn printer_json<W: std::io::Write>(
        &self,
        wtr: W,
    ) -> grep::printer::JSON<W> {
        grep::printer::JSONBuilder::new()
            .pretty(false)
            .always_begin_end(false)
            .replacement(self.replace.clone().map(|r| r.into()))
            .build(wtr)
    }

    /// Builds a "standard" grep printer where matches are printed as plain
    /// text lines.
    fn printer_standard<W: termcolor::WriteColor>(
        &self,
        wtr: W,
        single_thread: bool,
    ) -> grep::printer::Standard<W> {
        let mut builder = grep::printer::StandardBuilder::new();
        builder
            .byte_offset(self.byte_offset)
            .color_specs(self.colors.clone())
            .column(self.column)
            .escape_path(self.is_terminal_stdout)
            .heading(self.heading)
            .hyperlink(self.hyperlink_config.clone())
            .max_columns_preview(self.max_columns_preview)
            .max_columns(self.max_columns)
            .only_matching(self.only_matching)
            .path(self.with_filename)
            .path_terminator(self.path_terminator)
            .per_match_one_line(true)
            .per_match(self.vimgrep)
            .replacement(self.replace.clone().map(|r| r.into()))
            .separator_context(self.context_separator.clone().into_bytes())
            .separator_field_context(
                self.field_context_separator.clone().into_bytes(),
            )
            .separator_field_match(
                self.field_match_separator.clone().into_bytes(),
            )
            .separator_path(self.path_separator)
            .stats(self.stats.is_some())
            .trim_ascii(self.trim);
        // When doing multi-threaded searching, the buffer writer is
        // responsible for writing separators since it is the only thing that
        // knows whether something has been printed or not. But for the single
        // threaded case, we don't use a buffer writer and thus can let the
        // printer own this.
        if single_thread
            && !(self.null_data && crate::messages::is_gnu_grep_compat())
        {
            builder.separator_search(self.file_separator.clone());
        }
        builder.build(wtr)
    }

    /// Builds a "summary" printer where search results are aggregated on a
    /// file-by-file basis.
    fn printer_summary<W: termcolor::WriteColor>(
        &self,
        wtr: W,
        kind: SummaryKind,
    ) -> grep::printer::Summary<W> {
        grep::printer::SummaryBuilder::new()
            .color_specs(self.colors.clone())
            .count_zero_on_binary_quit(crate::messages::is_gnu_grep_compat())
            .escape_path(self.is_terminal_stdout)
            .exclude_zero(!self.include_zero)
            .hyperlink(self.hyperlink_config.clone())
            .kind(kind)
            .path(self.with_filename)
            .path_terminator(self.path_terminator)
            .separator_field(b":".to_vec())
            .separator_path(self.path_separator)
            .stats(self.stats.is_some())
            .build(wtr)
    }

    /// Returns true if ripgrep should operate in "quiet" mode.
    ///
    /// Generally speaking, quiet mode means that ripgrep should not print
    /// anything to stdout. There are some exceptions. For example, when the
    /// user has provided `--stats`, then ripgrep will print statistics to
    /// stdout.
    pub(crate) fn quiet(&self) -> bool {
        self.quiet
    }

    /// Returns true when ripgrep should stop searching after a single match is
    /// found.
    ///
    /// This is useful for example when quiet mode is enabled. In that case,
    /// users generally can't tell the difference in behavior between a search
    /// that finds all matches and a search that only finds one of them. (An
    /// exception here is if `--stats` is given, then `quit_after_match` will
    /// always return false since the user expects ripgrep to find everything.)
    pub(crate) fn quit_after_match(&self) -> bool {
        self.quit_after_match
    }

    /// Build a worker for executing searches.
    ///
    /// Search results are found using the given matcher and written to the
    /// given printer.
    pub(crate) fn search_worker<W: termcolor::WriteColor>(
        &self,
        matcher: PatternMatcher,
        searcher: grep::searcher::Searcher,
        printer: Printer<W>,
    ) -> anyhow::Result<SearchWorker<W>> {
        let mut builder = SearchWorkerBuilder::new();
        builder
            .preprocessor(self.pre.clone())?
            .preprocessor_globs(self.pre_globs.clone())
            .search_zip(self.search_zip)
            .explicit_files_only(self.paths.is_explicit_files_only)
            .binary_detection_explicit(self.binary.explicit.clone())
            .binary_detection_implicit(self.binary.implicit.clone());
        Ok(builder.build(matcher, searcher, printer))
    }

    /// Build a searcher from the command line parameters.
    pub(crate) fn searcher(&self) -> anyhow::Result<grep::searcher::Searcher> {
        let line_term = if self.crlf {
            grep::matcher::LineTerminator::crlf()
        } else if self.null_data {
            grep::matcher::LineTerminator::byte(b'\x00')
        } else {
            grep::matcher::LineTerminator::byte(b'\n')
        };
        let mut builder = grep::searcher::SearcherBuilder::new();
        builder
            .max_matches(self.max_count)
            .line_terminator(line_term)
            .invert_match(self.invert_match)
            .line_number(self.line_number)
            .multi_line(self.multiline)
            .memory_map(self.mmap_choice.clone())
            .stop_on_nonmatch(self.stop_on_nonmatch)
            .max_bytes(self.max_bytes);
        if crate::messages::is_gnu_grep_compat() {
            builder
                .bom_sniffing(false)
                .line_buffer_capacity(192 * 1024)
                .gnu_block_read_size(Some(96 * 1024))
                .strict_after_context_on_limit(true)
                .gnu_utf8_line_check(crate::search::is_gnu_utf8_check())
                .gnu_utf8_only_match_check(
                    crate::search::is_gnu_utf8_only_match_check(),
                );
        }
        match self.context {
            ContextMode::Passthru => {
                builder.passthru(true);
            }
            ContextMode::Limited(ref limited) => {
                let (before, after) = limited.get();
                builder.before_context(before);
                builder.after_context(after);
            }
        }
        match self.encoding {
            EncodingMode::Auto => {} // default for the searcher
            EncodingMode::Some(ref enc) => {
                builder.encoding(Some(enc.clone()));
            }
            EncodingMode::Disabled => {
                builder.bom_sniffing(false);
            }
        }
        Ok(builder.build())
    }

    /// Given an iterator of haystacks, sort them if necessary.
    ///
    /// When sorting is necessary, this will collect the entire iterator into
    /// memory, sort them and then return a new iterator. When sorting is not
    /// necessary, then the iterator given is returned as is without collecting
    /// it into memory.
    ///
    /// Once special case is when sorting by path in ascending order has been
    /// requested. In this case, the iterator given is returned as is without
    /// any additional sorting. This is done because `walk_builder()` will sort
    /// the iterator it yields during directory traversal, so no additional
    /// sorting is needed.
    pub(crate) fn sort<'a, I>(
        &self,
        haystacks: I,
    ) -> Box<dyn Iterator<Item = Haystack> + 'a>
    where
        I: Iterator<Item = Haystack> + 'a,
    {
        let Some(ref sort) = self.sort else { return Box::new(haystacks) };
        let mut with_timestamps: Vec<_> = match sort.kind {
            SortModeKind::Path if !sort.reverse => return Box::new(haystacks),
            SortModeKind::Path => {
                let mut haystacks = haystacks.collect::<Vec<Haystack>>();
                haystacks.sort_by(|h1, h2| h1.path().cmp(h2.path()).reverse());
                return Box::new(haystacks.into_iter());
            }
            kind => haystacks
                .map(|s| {
                    let time = s
                        .path()
                        .metadata()
                        .and_then(|m| extract_sort_timestamp(&m, kind))
                        .ok();
                    (s, time)
                })
                .collect(),
        };
        with_timestamps
            .sort_by(|(_, t1), (_, t2)| cmp_ts_only(t1, t2, sort.reverse));
        Box::new(with_timestamps.into_iter().map(|(s, _)| s))
    }

    /// Returns a stats object if the user requested that ripgrep keep track
    /// of various metrics during a search.
    ///
    /// When this returns `None`, then callers may assume that the user did
    /// not request statistics.
    pub(crate) fn stats(&self) -> Option<grep::printer::Stats> {
        self.stats.clone()
    }

    /// Returns a color-enabled writer for stdout.
    ///
    /// The writer returned is also configured to do either line or block
    /// buffering, based on either explicit configuration from the user via CLI
    /// flags, or automatically based on whether stdout is connected to a tty.
    pub(crate) fn stdout(&self) -> grep::cli::StandardStream {
        let color = self.color.to_termcolor();
        match self.buffer {
            BufferMode::Auto => {
                if self.is_terminal_stdout {
                    grep::cli::stdout_buffered_line(color)
                } else {
                    grep::cli::stdout_buffered_block(color)
                }
            }
            BufferMode::Line => grep::cli::stdout_buffered_line(color),
            BufferMode::Block => grep::cli::stdout_buffered_block(color),
        }
    }

    /// Returns the total number of threads ripgrep should use to execute a
    /// search.
    ///
    /// This number is the result of reasoning about both heuristics (like
    /// the available number of cores) and whether ripgrep's mode supports
    /// parallelism. It is intended that this number be used to directly
    /// determine how many threads to spawn.
    pub(crate) fn threads(&self) -> usize {
        self.threads
    }

    /// Number of Zen 5 worker threads to use for intra-file `pread` slicing
    /// and parallel `.zidx` metadata verification.
    pub(crate) fn intra_file_threads(&self) -> usize {
        *self
            .intra_file_threads
            .get_or_init(crate::hw_topo::default_intra_file_threads)
    }

    #[inline]
    pub(crate) fn can_search_explicit_direct(&self) -> bool {
        self.paths.is_explicit_files_only
            && self.sort.is_none()
            && (self.no_ignore_files || self.ignore_file.is_empty())
    }

    pub(crate) fn explicit_dir_entries(
        &self,
    ) -> Option<Vec<Result<ignore::DirEntry, ignore::Error>>> {
        let mut out = Vec::with_capacity(self.paths.paths.len());
        for (idx, p) in self.paths.paths.iter().enumerate() {
            let meta =
                self.paths.explicit_metas.get(idx).and_then(|m| m.clone());
            let ent = ignore::DirEntry::explicit_non_dir(
                p.clone(),
                meta,
                self.follow,
            )?;
            out.push(ent);
        }
        Some(out)
    }

    /// The path terminator when paths print as raw bytes: no terminal
    /// escaping and no `--path-separator` rewrite.
    pub(crate) fn raw_path_terminator(&self) -> Option<u8> {
        (cfg!(unix)
            && !self.is_terminal_stdout
            && self.path_separator.is_none())
        .then(|| self.path_terminator.unwrap_or(b'\n'))
    }

    /// Returns true if the current CLI flags permit chunk-independent
    /// intra-file parallel `pread` slicing.
    pub(crate) fn can_parallel_slice_file(&self) -> bool {
        let zero_context = match self.context {
            ContextMode::Passthru => false,
            ContextMode::Limited(ref lim) => lim.get() == (0, 0),
        };
        self.pre.is_none()
            && !self.search_zip
            && !self.multiline
            && !self.crlf
            && !self.null_data
            && matches!(
                self.encoding,
                EncodingMode::Auto | EncodingMode::Disabled
            )
            && zero_context
            && self.max_count.is_none()
            // Inverted lines are only ever counted in parallel, and `-q` is
            // better off stopping at the first one.
            && (!self.invert_match
                || (matches!(self.mode, Mode::Search(SearchMode::Count))
                    && self.stats.is_none()
                    && !self.quit_after_match))
            && !self.stop_on_nonmatch
            && self.max_bytes.is_none()
    }

    pub(crate) fn encoding_is_disabled(&self) -> bool {
        matches!(self.encoding, EncodingMode::Disabled)
    }

    pub(crate) fn invert_match(&self) -> bool {
        self.invert_match
    }

    pub(crate) fn line_number_needed(&self) -> bool {
        self.line_number
    }

    pub(crate) fn max_bytes(&self) -> Option<u64> {
        self.max_bytes
    }

    pub(crate) fn binary_is_none(&self) -> bool {
        self.binary.is_none()
    }

    pub(crate) fn has_mmap_binary_semantics(&self) -> bool {
        self.mmap_choice.is_enabled() || self.mmap_choice.is_heap_snapshot()
    }

    pub(crate) fn include_zero(&self) -> bool {
        self.include_zero
    }

    pub(crate) fn has_file_separator(&self) -> bool {
        self.file_separator.is_some()
    }

    pub(crate) fn can_batch_buffer_writes(&self) -> bool {
        self.file_separator.is_none()
            && !matches!(self.buffer, BufferMode::Line)
            && !self.quit_after_match
    }

    /// Returns `--max-filesize` limit in bytes if specified.
    pub(crate) fn max_filesize(&self) -> Option<u64> {
        self.max_filesize
    }

    /// Returns `true` when `--hidden` / `-.` is active.
    pub(crate) fn hidden(&self) -> bool {
        self.hidden
    }

    /// Returns `true` when `--follow` / `-L` is active.
    pub(crate) fn follow(&self) -> bool {
        self.follow
    }

    /// Returns `Some(reverse)` if `--sort path` (`false`) or `--sortr path` (`true`) is active.
    pub(crate) fn path_sort_order(&self) -> Option<bool> {
        self.sort.as_ref().and_then(|s| match s.kind {
            SortModeKind::Path => Some(s.reverse),
            _ => None,
        })
    }

    /// Returns `(SortModeKind, reverse)` if `--sort` or `--sortr` is active.
    pub(crate) fn sort_mode(&self) -> Option<(SortModeKind, bool)> {
        self.sort.as_ref().map(|s| (s.kind, s.reverse))
    }

    /// Returns working directory configured on `HiArgs`.
    pub(crate) fn cwd(&self) -> &Path {
        &self.cwd
    }

    /// Returns `true` when `Mode::Files` with `--sort path` / `--sortr path`
    /// can walk a single directory root across multiple threads before sorting
    /// in memory (`SortModeKind::Path` has unique tie-free keys, whereas
    /// timestamp sorts preserve single-threaded `readdir` tie order).
    pub(crate) fn can_parallel_sorted_files(&self) -> bool {
        self.sort
            .as_ref()
            .is_some_and(|s| matches!(s.kind, SortModeKind::Path))
            && self.paths.paths.len() == 1
            && !self.paths.is_one_file
            && !self.paths.is_only_stdin()
            && self.intra_file_threads() > 1
            && !self.quit_after_match
    }

    fn configure_walk_builder(
        &self,
        builder: &mut ignore::WalkBuilder,
        threads: usize,
        skip_stdout: bool,
        emit_ignore_errs: bool,
    ) {
        if !self.no_ignore_files {
            for path in self.ignore_file.iter() {
                if let Some(err) = builder.add_ignore(path) {
                    if emit_ignore_errs {
                        ignore_message!(
                            "{}",
                            crate::messages::stderr_error(err)
                        );
                    }
                }
            }
        }
        builder
            .max_depth(self.max_depth)
            .follow_links(self.follow)
            .max_filesize(self.max_filesize)
            .threads(threads)
            .same_file_system(self.one_file_system)
            .skip_stdout(skip_stdout)
            .overrides(self.globs.clone())
            .types(self.types.clone())
            .hidden(!self.hidden)
            .parents(!self.no_ignore_parent)
            .ignore(!self.no_ignore_dot)
            .git_global(!self.no_ignore_vcs && !self.no_ignore_global)
            .git_ignore(!self.no_ignore_vcs)
            .git_exclude(!self.no_ignore_vcs && !self.no_ignore_exclude)
            .require_git(!self.no_require_git)
            .ignore_case_insensitive(self.ignore_file_case_insensitive)
            .current_dir(&self.cwd);
        if !self.no_ignore_dot {
            builder.add_custom_ignore_filename(".rgignore");
        }
    }

    /// Build a multi-threaded `WalkBuilder` for sorted `Mode::Files` walks.
    pub(crate) fn walk_builder_parallel_files(
        &self,
    ) -> anyhow::Result<ignore::WalkBuilder> {
        let mut builder = ignore::WalkBuilder::new(&self.paths.paths[0]);
        for path in self.paths.paths.iter().skip(1) {
            builder.add(path);
        }
        self.configure_walk_builder(
            &mut builder,
            self.intra_file_threads(),
            false,
            true,
        );
        Ok(builder)
    }

    /// Returns the file type matcher that was built.
    ///
    /// The matcher includes both the default rules and any rules added by the
    /// user for this specific invocation.
    pub(crate) fn types(&self) -> &ignore::types::Types {
        &self.types
    }

    /// Create a new builder for recursive directory traversal.
    pub(crate) fn walk_builder(&self) -> anyhow::Result<ignore::WalkBuilder> {
        let mut builder = ignore::WalkBuilder::new(&self.paths.paths[0]);
        for path in self.paths.paths.iter().skip(1) {
            builder.add(path);
        }
        self.configure_walk_builder(
            &mut builder,
            self.threads,
            matches!(self.mode, Mode::Search(_)),
            true,
        );
        if let Some(ref sort) = self.sort {
            assert_eq!(1, self.threads, "sorting implies single threaded");
            if !sort.reverse && matches!(sort.kind, SortModeKind::Path) {
                builder.sort_by_file_name(|a, b| a.cmp(b));
            }
        }
        Ok(builder)
    }

    /// Create a single-threaded `WalkBuilder` rooted at `root` inheriting all ignore,
    /// override glob, file-type, hidden, symlink, and filesize settings from `HiArgs`.
    pub(crate) fn walk_builder_for_root(
        &self,
        root: &Path,
    ) -> ignore::WalkBuilder {
        let mut builder = ignore::WalkBuilder::new(root);
        self.configure_walk_builder(
            &mut builder,
            1,
            matches!(self.mode, Mode::Search(_)),
            false,
        );
        builder
    }
}

/// State that only needs to be computed once during argument parsing.
///
/// This state is meant to be somewhat generic and shared across multiple
/// low->high argument conversions. The state can even be mutated by various
/// conversions as a way to communicate changes to other conversions. For
/// example, reading patterns might consume from stdin. If we know stdin
/// has been consumed and no other file paths have been given, then we know
/// for sure that we should search the CWD. In this way, a state change
/// when reading the patterns can impact how the file paths are ultimately
/// generated.
#[derive(Debug)]
struct State {
    /// Whether it's believed that tty is connected to stdout. Note that on
    /// unix systems, this is always correct. On Windows, heuristics are used
    /// by Rust's standard library, particularly for cygwin/MSYS environments.
    is_terminal_stdout: bool,
    /// Whether stdin has already been consumed. This is useful to know and for
    /// providing good error messages when the user has tried to read from stdin
    /// in two different places. For example, `rg -f - -`.
    stdin_consumed: bool,
    /// The current working directory.
    cwd: PathBuf,
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    cwd_is_kernel_canonical: bool,
    cwd_matches_process_cwd: bool,
}

impl State {
    /// Initialize state to some sensible defaults.
    ///
    /// Note that the state values may change throughout the lifetime of
    /// argument parsing.
    fn new() -> anyhow::Result<State> {
        use std::io::IsTerminal;

        let (cwd, cwd_is_kernel_canonical, cwd_matches_process_cwd) =
            current_dir()?;
        log::debug!("read CWD from environment: {}", cwd.display());
        Ok(State {
            is_terminal_stdout: std::io::stdout().is_terminal(),
            stdin_consumed: false,
            cwd,
            cwd_is_kernel_canonical,
            cwd_matches_process_cwd,
        })
    }
}

/// The disjunction of patterns to search for.
///
/// The number of patterns can be empty, e.g., via `-f /dev/null`.
#[derive(Debug)]
pub(super) struct Patterns {
    /// The actual patterns to match.
    pub(super) patterns: Vec<String>,
}

impl Patterns {
    /// Pulls the patterns out of the low arguments.
    ///
    /// This includes collecting patterns from -e/--regexp and -f/--file.
    ///
    /// If the invocation implies that the first positional argument is a
    /// pattern (the common case), then the first positional argument is
    /// extracted as well.
    fn from_low_args(
        state: &mut State,
        low: &mut LowArgs,
    ) -> anyhow::Result<Patterns> {
        // The first positional is only a pattern when ripgrep is instructed to
        // search and neither -e/--regexp nor -f/--file is given. Basically,
        // the first positional is a pattern only when a pattern hasn't been
        // given in some other way.

        // No search means no patterns. Even if -e/--regexp or -f/--file is
        // given, we know we won't use them so don't bother collecting them.
        if !matches!(low.mode, Mode::Search(_)) {
            return Ok(Patterns { patterns: vec![] });
        }
        // If we got nothing from -e/--regexp and -f/--file, then the first
        // positional is a pattern.
        if low.patterns.is_empty() {
            let Some(ospat) = low
                .inputs
                .iter()
                .position(|i| matches!(i, InputSource::PositionalArgument(_)))
                .and_then(|i| match low.inputs.remove(i) {
                    InputSource::PositionalArgument(pattern) => Some(pattern),
                    _ => None,
                })
            else {
                anyhow::bail!(
                    "ripgrep requires at least one pattern to execute a search"
                );
            };
            let Ok(pat) = ospat.into_string() else {
                anyhow::bail!("pattern given is not valid UTF-8")
            };
            return Ok(Patterns { patterns: vec![pat] });
        }
        // Otherwise, we need to slurp up our patterns from -e/--regexp and
        // -f/--file. We de-duplicate as we go. If we don't de-duplicate,
        // then it can actually lead to major slow downs for sloppy inputs.
        // This might be surprising, and the regex engine will eventually
        // de-duplicate duplicative branches in a single regex (maybe), but
        // not until after it has gone through parsing and some other layers.
        // If there are a lot of duplicates, then that can lead to a sizeable
        // extra cost. It is lamentable that we pay the extra cost here to
        // de-duplicate for a likely uncommon case, but I've seen this have a
        // big impact on real world data.
        let mut seen = HashSet::new();
        let mut patterns = Vec::with_capacity(low.patterns.len());
        let mut add = |pat: String| {
            if !seen.contains(&pat) {
                seen.insert(pat.clone());
                patterns.push(pat);
            }
        };
        for source in low.patterns.drain(..) {
            match source {
                PatternSource::Regexp(pat) => add(pat),
                PatternSource::File(path) => {
                    if path == Path::new("-") {
                        anyhow::ensure!(
                            !state.stdin_consumed,
                            "error reading -f/--file from stdin: stdin \
                             has already been consumed"
                        );
                        for pat in grep::cli::patterns_from_stdin()? {
                            add(pat);
                        }
                        state.stdin_consumed = true;
                    } else {
                        for pat in grep::cli::patterns_from_path(&path)? {
                            add(pat);
                        }
                    }
                }
            }
        }
        Ok(Patterns { patterns })
    }
}

/// The collection of paths we want to search for.
///
/// This guarantees that there is always at least one path.
#[derive(Debug)]
pub(super) struct Paths {
    /// The actual paths.
    pub(super) paths: Vec<PathBuf>,
    /// This is true when ripgrep had to guess to search the current working
    /// directory. e.g., When the user just runs `rg foo`. It is odd to need
    /// this, but it subtly changes how the paths are printed. When no explicit
    /// path is given, then ripgrep doesn't prefix each path with `./`. But
    /// otherwise it does! This curious behavior matches what GNU grep does.
    pub(super) has_implicit_path: bool,
    /// Set to true if it is known that only a single file descriptor will
    /// be searched.
    pub(super) is_one_file: bool,
    /// Set to true when `1..=16` CLI targets are all explicit files/stdin (zero directories),
    /// allowing sequential execution without spawning a 10-thread directory walker.
    pub(super) is_explicit_files_only: bool,
    /// True when `paths` is non-empty (`<= 10`) and every entry is an existing regular file.
    pub(super) all_regular_files: bool,
    /// True when every explicit input is `stdin` or a regular file `< 512 KiB`.
    pub(super) all_under_512k: bool,
    /// Cached `(fs::Metadata, was_symlink)` for `paths` when `is_explicit_files_only` is true.
    pub(super) explicit_metas: Vec<Option<(std::fs::Metadata, bool)>>,
    /// Pre-canonicalized `(resolved, canon)` directory pairs from `safety_guard`.
    pub(super) canon_dirs: Vec<(PathBuf, PathBuf)>,
}

impl Paths {
    /// Drain the search paths out of the given low arguments.
    ///
    /// This includes collecting files from `--in`/`--in0`.
    fn from_low_args(
        state: &mut State,
        _: &Patterns,
        low: &mut LowArgs,
    ) -> anyhow::Result<Paths> {
        // No search or traversal means no file paths.
        if !matches!(
            low.mode,
            Mode::Search(_) | Mode::Files | Mode::ZrgStatus | Mode::ZrgWarm
        ) {
            return Ok(Paths {
                paths: vec![],
                has_implicit_path: false,
                is_one_file: false,
                is_explicit_files_only: false,
                all_regular_files: false,
                all_under_512k: false,
                explicit_metas: Vec::new(),
                canon_dirs: Vec::new(),
            });
        }

        // We require a `&Patterns` even though we don't use it to ensure that
        // patterns have already been read from LowArgs. This lets us safely
        // assume that all remaining positional arguments are intended to be
        // file paths.
        if state.stdin_consumed && low.inputs.iter().any(|i| i.is_stdin()) {
            anyhow::bail!(
                "error: attempted to read patterns or input file paths \
                 from stdin while also searching stdin",
            );
        }

        let all_inputs_from_flags =
            low.inputs.iter().any(|i| i.is_optional_flag())
                && low.inputs.iter().all(|i| i.is_optional_flag());
        let mut paths = Vec::with_capacity(low.inputs.len());
        for input in low.inputs.drain(..) {
            Self::add_paths_from_input(state, input, &mut paths)?;
        }
        log::debug!("number of paths given to search: {}", paths.len());
        if !paths.is_empty() {
            const SLICE_MIN_BYTES: u64 = 512 * 1024;
            let stat_path =
                |p: &Path| -> std::io::Result<(std::fs::Metadata, bool)> {
                    let target =
                        if state.cwd_matches_process_cwd || p.is_absolute() {
                            std::borrow::Cow::Borrowed(p)
                        } else {
                            std::borrow::Cow::Owned(state.cwd.join(p))
                        };
                    let lmd = std::fs::symlink_metadata(&target)?;
                    if lmd.file_type().is_symlink() {
                        let md = std::fs::metadata(&target)?;
                        Ok((md, true))
                    } else {
                        Ok((lmd, false))
                    }
                };
            let mut explicit_metas = Vec::new();
            let mut first_non_dir = false;
            let mut all_existing_non_dir = paths.len() <= 16;
            let mut all_regular_files = paths.len() <= 10;
            let mut all_under_512k = paths.len() <= 16;
            if paths.len() <= 16 {
                explicit_metas.reserve(paths.len());
                for (idx, p) in paths.iter().enumerate() {
                    if p == Path::new("-") {
                        if idx == 0 {
                            first_non_dir = true;
                        }
                        all_regular_files = false;
                        explicit_metas.push(None);
                    } else if p.as_os_str().is_empty() {
                        if idx == 0 {
                            first_non_dir = true;
                        }
                        all_existing_non_dir = false;
                        all_regular_files = false;
                        all_under_512k = false;
                        explicit_metas.push(None);
                    } else {
                        match stat_path(p) {
                            Ok((md, _)) if md.is_dir() => {
                                all_existing_non_dir = false;
                                all_regular_files = false;
                                all_under_512k = false;
                                explicit_metas.clear();
                                break;
                            }
                            Ok((md, was_symlink)) => {
                                if idx == 0 {
                                    first_non_dir = true;
                                }
                                let is_reg = md.is_file();
                                all_regular_files &= is_reg;
                                all_under_512k &=
                                    is_reg && md.len() < SLICE_MIN_BYTES;
                                explicit_metas.push(Some((md, was_symlink)));
                            }
                            Err(_) => {
                                if idx == 0 {
                                    first_non_dir = true;
                                }
                                all_existing_non_dir = false;
                                all_regular_files = false;
                                explicit_metas.push(None);
                            }
                        }
                    }
                }
            }
            let is_one_file = paths.len() == 1 && first_non_dir;
            let is_explicit_files_only =
                paths.len() <= 16 && (is_one_file || all_existing_non_dir);
            if !is_explicit_files_only {
                explicit_metas.clear();
            }
            log::debug!("is_one_file? {is_one_file:?}");
            return Ok(Paths {
                paths,
                has_implicit_path: false,
                is_one_file,
                is_explicit_files_only,
                all_regular_files,
                all_under_512k,
                explicit_metas,
                canon_dirs: Vec::new(),
            });
        }
        anyhow::ensure!(
            !all_inputs_from_flags,
            "when --in or --in0 are used, ripgrep requires at least one path",
        );
        // N.B. is_readable_stdin is a heuristic! Part of the issue is that a
        // lot of "exec process" APIs will open a stdin pipe even though stdin
        // isn't really being used. ripgrep then thinks it should search stdin
        // and one gets the appearance of it hanging. It's a terrible failure
        // mode, but there really is no good way to mitigate it. It's just a
        // consequence of letting the user type 'rg foo' and "guessing" that
        // they meant to search the CWD.
        let is_readable_stdin = grep::cli::is_readable_stdin();
        let use_cwd = !is_readable_stdin
            || state.stdin_consumed
            || !matches!(low.mode, Mode::Search(_));
        log::debug!(
            "using heuristics to determine whether to read from \
             stdin or search ./ (\
             is_readable_stdin={is_readable_stdin}, \
             stdin_consumed={stdin_consumed}, \
             mode={mode:?})",
            stdin_consumed = state.stdin_consumed,
            mode = low.mode,
        );
        let (path, is_one_file) = if use_cwd {
            log::debug!("heuristic chose to search ./");
            (PathBuf::from("./"), false)
        } else {
            log::debug!("heuristic chose to search stdin");
            (PathBuf::from("-"), true)
        };
        Ok(Paths {
            paths: vec![path],
            has_implicit_path: true,
            is_one_file,
            is_explicit_files_only: is_one_file,
            all_regular_files: false,
            all_under_512k: is_one_file,
            explicit_metas: if is_one_file { vec![None] } else { Vec::new() },
            canon_dirs: Vec::new(),
        })
    }

    /// Returns true if ripgrep will only search stdin and nothing else.
    fn is_only_stdin(&self) -> bool {
        self.paths.len() == 1 && self.paths[0] == Path::new("-")
    }

    /// Interprets `input` and adds its content to `output`.
    ///
    /// `input` may be a positional argument or a source specified through
    /// an `--in` or `--in0` flag, whose goal is to reuse existing input file
    /// sets and to enable usage of chained ripgrep calls, such as:
    /// `rg foo -l0 | rg bar --in0=- -l0 | rg baz --in0=-`
    fn add_paths_from_input(
        state: &mut State,
        input: InputSource,
        output: &mut Vec<PathBuf>,
    ) -> anyhow::Result<()> {
        // We need to handle a combination of the following:
        // - Positional arguments or input files
        // - In case of input files: with LF/CRLF or NUL terminators
        // - Files or stdin: this needs to handle `stdin_consumed`
        match input {
            InputSource::PositionalArgument(_) => {
                if state.stdin_consumed && input.is_stdin() {
                    anyhow::bail!(
                        "error: attempted to read from stdin: stdin \
                         has already been consumed",
                    );
                }
                state.stdin_consumed =
                    state.stdin_consumed || input.is_stdin();
                Self::consume_input(state, std::io::empty(), input, output)?;
            }
            InputSource::LineTerminated(ref path)
            | InputSource::NulTerminated(ref path) => {
                if input.is_stdin() {
                    anyhow::ensure!(
                        !state.stdin_consumed,
                        "error: attempted to read {} from stdin: stdin \
                         has already been consumed",
                        input.flag().unwrap_or("input")
                    );
                    let stdin = std::io::stdin();
                    let locked = stdin.lock();
                    state.stdin_consumed = true;
                    Self::consume_input(state, locked, input, output)?;
                } else {
                    let file = std::fs::File::open(path).map_err(|err| {
                        std::io::Error::other(format!("{}: {}", input, err))
                    })?;
                    Self::consume_input(state, file, input, output)?;
                }
            }
        }
        Ok(())
    }

    /// Consumes `input` by adding paths from the associated `read` to `output`.
    ///
    /// In the case of positional arguments, `read` is not relevant.
    fn consume_input(
        state: &mut State,
        read: impl std::io::Read,
        input: InputSource,
        output: &mut Vec<PathBuf>,
    ) -> anyhow::Result<()> {
        let mut push_record =
            |record: &[u8], disp: &InputSource| -> std::io::Result<bool> {
                if record == b"-" {
                    if state.stdin_consumed {
                        return Err(std::io::Error::other(format!(
                            "error: attempted to read `-` line in {} from \
                         stdin: stdin has already been consumed",
                            disp.flag().unwrap_or("input"),
                        )));
                    }
                    state.stdin_consumed = true;
                }
                let s = ByteSlice::to_path(record).map_err(|err| {
                    std::io::Error::other(format!("{disp}: {err}"))
                })?;
                output.push(PathBuf::from(s));
                Ok(true)
            };
        match input {
            InputSource::PositionalArgument(osstr) => {
                output.push(PathBuf::from(osstr));
            }
            InputSource::LineTerminated(_) => std::io::BufReader::new(read)
                .for_byte_line(|line| {
                    if line.contains(&b'\x00') {
                        return Err(std::io::Error::other(format!(
                            "{}: file contains a NUL byte, \
                             did you intend to use --in0 instead of --in?",
                            input
                        )));
                    }
                    push_record(line, &input)
                })?,
            InputSource::NulTerminated(_) => std::io::BufReader::new(read)
                .for_byte_record(b'\x00', |record| {
                    push_record(record, &input)
                })?,
        };
        Ok(())
    }
}

#[inline]
pub(crate) fn extract_sort_timestamp(
    md: &std::fs::Metadata,
    kind: SortModeKind,
) -> std::io::Result<std::time::SystemTime> {
    match kind {
        SortModeKind::LastModified => md.modified(),
        SortModeKind::LastAccessed => md.accessed(),
        SortModeKind::Created => md.created(),
        SortModeKind::Path => Ok(std::time::SystemTime::UNIX_EPOCH),
    }
}

#[inline]
pub(crate) fn cmp_ts_only<T: Ord>(
    t1: &Option<T>,
    t2: &Option<T>,
    reverse: bool,
) -> std::cmp::Ordering {
    use std::cmp::Ordering;
    let ord = match (t1, t2) {
        (Some(a), Some(b)) => a.cmp(b),
        (Some(_), None) => Ordering::Less,
        (None, Some(_)) => Ordering::Greater,
        (None, None) => Ordering::Equal,
    };
    if reverse { ord.reverse() } else { ord }
}

#[inline]
pub(crate) fn cmp_optional_time(
    t1: &Option<std::time::SystemTime>,
    p1: &Path,
    t2: &Option<std::time::SystemTime>,
    p2: &Path,
    reverse: bool,
) -> std::cmp::Ordering {
    cmp_ts_only(t1, t2, reverse).then_with(|| p1.cmp(p2))
}

/// The "binary detection" configuration that ripgrep should use.
///
/// ripgrep actually uses two different binary detection heuristics depending
/// on whether a file is explicitly being searched (e.g., via a CLI argument)
/// or implicitly searched (e.g., via directory traversal). In general, the
/// former can never use a heuristic that lets it "quit" searching before
/// either getting EOF or finding a match. (Because doing otherwise would be
/// considered a filter, and ripgrep follows the rule that an explicitly given
/// file is always searched.)
#[derive(Debug)]
pub(super) struct BinaryDetection {
    pub(super) explicit: grep::searcher::BinaryDetection,
    pub(super) implicit: grep::searcher::BinaryDetection,
}

impl BinaryDetection {
    /// Determines the correct binary detection mode from low-level arguments.
    fn from_low_args(_: &State, low: &LowArgs) -> BinaryDetection {
        let none = matches!(low.binary, BinaryMode::AsText) || low.null_data;
        let convert = matches!(low.binary, BinaryMode::SearchAndSuppress);
        let gnu_explicit_quit = !none
            && !convert
            && crate::messages::is_gnu_grep_compat()
            && std::env::var_os("ZRG_GNU_EXPLICIT_BINARY_QUIT")
                .is_some_and(|v| v == "1");
        let explicit = if none {
            grep::searcher::BinaryDetection::none()
        } else if gnu_explicit_quit {
            grep::searcher::BinaryDetection::quit(b'\x00')
        } else {
            grep::searcher::BinaryDetection::convert(b'\x00')
        };
        let implicit = if none {
            grep::searcher::BinaryDetection::none()
        } else if convert {
            grep::searcher::BinaryDetection::convert(b'\x00')
        } else {
            grep::searcher::BinaryDetection::quit(b'\x00')
        };
        BinaryDetection { explicit, implicit }
    }

    /// Returns true when both implicit and explicit binary detection is
    /// disabled.
    pub(crate) fn is_none(&self) -> bool {
        let none = grep::searcher::BinaryDetection::none();
        self.explicit == none && self.implicit == none
    }
}

/// Builds the file type matcher from low level arguments.
fn types(
    low: &LowArgs,
    skip_compile: bool,
) -> anyhow::Result<ignore::types::Types> {
    if low.type_changes.is_empty() && !matches!(low.mode, Mode::Types) {
        return Ok(ignore::types::Types::empty());
    }
    if skip_compile
        && low.type_changes.iter().all(|tc| match tc {
            TypeChange::Select { name } | TypeChange::Negate { name } => {
                ignore::types::TypesBuilder::is_default_type_name(name)
            }
            TypeChange::Clear { .. } | TypeChange::Add { .. } => false,
        })
    {
        return Ok(ignore::types::Types::empty());
    }
    let mut builder = ignore::types::TypesBuilder::new();
    let selective_defaults = !matches!(low.mode, Mode::Types)
        && low.type_changes.iter().all(|tc| match tc {
            TypeChange::Select { name } | TypeChange::Negate { name } => {
                name != "all"
            }
            TypeChange::Clear { .. } | TypeChange::Add { .. } => false,
        });
    if selective_defaults {
        for tc in &low.type_changes {
            if let TypeChange::Select { name } | TypeChange::Negate { name } =
                tc
            {
                builder.add_default_by_name(name);
            }
        }
    } else {
        builder.add_defaults();
    }
    for tychange in low.type_changes.iter() {
        match *tychange {
            TypeChange::Clear { ref name } => {
                builder.clear(name);
            }
            TypeChange::Add { ref def } => {
                builder.add_def(def)?;
            }
            TypeChange::Select { ref name } => {
                builder.select(name);
            }
            TypeChange::Negate { ref name } => {
                builder.negate(name);
            }
        }
    }
    if skip_compile {
        builder.validate_selections()?;
        return Ok(ignore::types::Types::empty());
    }
    Ok(builder.build()?)
}

/// Cap VFS directory walks at physical cores (up to 8), avoiding SMT dcache/inode spinlock contention.
fn default_walk_threads() -> usize {
    crate::hw_topo::physical_cores().min(8)
}

/// Find the thread count from an environment variable.
///
/// This returns an error if the environment variable is set to something that
/// cannot be parsed into a `usize`.
fn threads_from_env() -> anyhow::Result<Option<usize>> {
    let Some(raw) = std::env::var_os("RIPGREP_THREADS") else {
        return Ok(None);
    };
    let raw = raw.to_string_lossy();
    let threads = raw
        .parse::<usize>()
        .with_context(|| format!("invalid RIPGREP_THREADS value: {raw:?}"))?;
    Ok(if threads == 0 { None } else { Some(threads) })
}

/// Builds the glob "override" matcher from the CLI `-g/--glob` and `--iglob`
/// flags.
fn globs(
    state: &State,
    low: &LowArgs,
) -> anyhow::Result<ignore::overrides::Override> {
    if low.globs.is_empty() && low.iglobs.is_empty() {
        return Ok(ignore::overrides::Override::empty());
    }
    let mut builder = ignore::overrides::OverrideBuilder::new(&state.cwd);
    // Make all globs case insensitive with --glob-case-insensitive.
    if low.glob_case_insensitive {
        builder.case_insensitive(true).unwrap();
    }
    for glob in low.globs.iter() {
        builder.add(glob)?;
    }
    // This only enables case insensitivity for subsequent globs.
    builder.case_insensitive(true).unwrap();
    for glob in low.iglobs.iter() {
        builder.add(&glob)?;
    }
    Ok(builder.build()?)
}

/// Builds a glob matcher for all of the preprocessor globs (via `--pre-glob`).
fn preprocessor_globs(
    state: &State,
    low: &LowArgs,
) -> anyhow::Result<ignore::overrides::Override> {
    if low.pre_glob.is_empty() {
        return Ok(ignore::overrides::Override::empty());
    }
    let mut builder = ignore::overrides::OverrideBuilder::new(&state.cwd);
    for glob in low.pre_glob.iter() {
        builder.add(glob)?;
    }
    Ok(builder.build()?)
}

/// Determines whether stats should be tracked for this search. If so, a stats
/// object is returned.
fn stats(low: &LowArgs) -> Option<grep::printer::Stats> {
    if !matches!(low.mode, Mode::Search(_)) {
        return None;
    }
    if low.stats || matches!(low.mode, Mode::Search(SearchMode::JSON)) {
        return Some(grep::printer::Stats::new());
    }
    None
}

/// Pulls out any color specs provided by the user and assembles them into one
/// single configuration.
fn take_color_specs(color: &ColorChoice, low: &mut LowArgs) -> ColorSpecs {
    if *color == ColorChoice::Never {
        low.colors.clear();
        return ColorSpecs::default();
    }
    let mut specs = grep::printer::default_color_specs();
    specs.append(&mut low.colors);
    ColorSpecs::new(&specs)
}

/// Pulls out the necessary info from the low arguments to build a full
/// hyperlink configuration.
fn take_hyperlink_config(
    _: &mut State,
    low: &mut LowArgs,
) -> anyhow::Result<grep::printer::HyperlinkConfig> {
    let fmt = std::mem::take(&mut low.hyperlink_format);
    if fmt.is_empty() {
        return Ok(grep::printer::HyperlinkConfig::default());
    }
    let mut env = grep::printer::HyperlinkEnvironment::new();
    if let Some(hostname) = hostname(low.hostname_bin.as_deref()) {
        log::debug!("found hostname for hyperlink configuration: {hostname}");
        env.host(Some(hostname));
    }
    if let Some(wsl_prefix) = wsl_prefix() {
        log::debug!(
            "found wsl_prefix for hyperlink configuration: {wsl_prefix}"
        );
        env.wsl_prefix(Some(wsl_prefix));
    }
    log::debug!("hyperlink format: {:?}", fmt.to_string());
    Ok(grep::printer::HyperlinkConfig::new(env, fmt))
}

/// Attempts to discover the current working directory.
///
/// This mostly just defers to the standard library, however, such things will
/// fail if ripgrep is in a directory that no longer exists. We attempt some
/// fallback mechanisms, such as querying the PWD environment variable, but
/// otherwise return an error.
fn current_dir() -> anyhow::Result<(PathBuf, bool, bool)> {
    let err = match std::env::current_dir() {
        Err(err) => err,
        Ok(cwd) => return Ok((cwd, cfg!(target_os = "linux"), true)),
    };
    if let Some(cwd) = std::env::var_os("PWD") {
        if !cwd.is_empty() {
            return Ok((PathBuf::from(cwd), false, false));
        }
    }
    anyhow::bail!(
        "failed to get current working directory: {err}\n\
         did your CWD get deleted?",
    )
}

pub(super) fn resolve_against_cwd(cwd: &Path, p: &Path) -> PathBuf {
    if p.is_absolute() { p.to_path_buf() } else { cwd.join(p) }
}

fn hostname(bin: Option<&Path>) -> Option<String> {
    let try_bin = |bin: &Path| -> Option<String> {
        let resolved = grep::cli::resolve_binary(bin).ok()?;
        let mut cmd = std::process::Command::new(&resolved);
        cmd.stdin(std::process::Stdio::null());
        let rdr = grep::cli::CommandReader::new(&mut cmd).ok()?;
        let out = std::io::read_to_string(rdr).ok()?;
        let h = out.trim();
        (!h.is_empty()).then(|| h.to_string())
    };
    bin.and_then(try_bin).or_else(platform_hostname)
}

fn platform_hostname() -> Option<String> {
    grep::cli::hostname().ok()?.to_str().map(str::to_owned)
}

fn wsl_prefix() -> Option<String> {
    if !cfg!(unix) {
        return None;
    }
    let distro_os = std::env::var_os("WSL_DISTRO_NAME")?;
    Some(format!("wsl$/{}", distro_os.to_str()?))
}

fn suggest_other_engine(msg: String) -> String {
    suggest_pcre2(&msg).unwrap_or(msg)
}

fn suggest_pcre2(msg: &str) -> Option<String> {
    (cfg!(feature = "pcre2") && (msg.contains("backreferences") || msg.contains("look-around")))
        .then(|| {
            format!(
                "{msg}\n\nConsider enabling PCRE2 with the --pcre2 flag, which can handle backreferences\nand look-around."
            )
        })
}

fn suggest_multiline(msg: String) -> String {
    if msg.contains("the literal") && msg.contains("not allowed") {
        format!(
            "{msg}\n\nConsider enabling multiline mode with the --multiline flag (or -U for short).\nWhen multiline mode is enabled, new line characters can be matched."
        )
    } else {
        msg
    }
}

fn suggest_text(msg: String) -> String {
    if msg.contains("pattern contains \"\\0\"") {
        format!(
            "{msg}\n\nConsider enabling text mode with the --text flag (or -a for short). Otherwise,\nbinary detection is enabled and matching a NUL byte is impossible."
        )
    } else {
        msg
    }
}
