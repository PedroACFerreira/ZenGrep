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
    flags::lowargs::{
        BinaryMode, BoundaryMode, BufferMode, CaseMode, ColorChoice,
        ContextMode, ContextSeparator, EncodingMode, EngineChoice,
        FieldContextSeparator, FieldMatchSeparator, IndexMode, InputSource,
        LowArgs, MmapMode, Mode, PatternSource, SearchMode, SortMode,
        SortModeKind, TypeChange,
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
    binary: BinaryDetection,
    boundary: Option<BoundaryMode>,
    buffer: BufferMode,
    byte_offset: bool,
    case: CaseMode,
    color: ColorChoice,
    colors: grep::printer::ColorSpecs,
    column: bool,
    context: ContextMode,
    context_separator: ContextSeparator,
    crlf: bool,
    cwd: PathBuf,
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    cwd_is_kernel_canonical: bool,
    dfa_size_limit: Option<usize>,
    encoding: EncodingMode,
    engine: EngineChoice,
    field_context_separator: FieldContextSeparator,
    field_match_separator: FieldMatchSeparator,
    file_separator: Option<Vec<u8>>,
    fixed_strings: bool,
    follow: bool,
    globs: ignore::overrides::Override,
    heading: bool,
    hidden: bool,
    hyperlink_config: grep::printer::HyperlinkConfig,
    ignore_file_case_insensitive: bool,
    ignore_file: Vec<PathBuf>,
    include_zero: bool,
    index_mode: IndexMode,
    intra_file_threads: usize,
    invert_match: bool,
    is_terminal_stdout: bool,
    line_number: bool,
    max_bytes: Option<u64>,
    max_columns: Option<u64>,
    max_columns_preview: bool,
    max_count: Option<u64>,
    max_depth: Option<usize>,
    max_filesize: Option<u64>,
    mmap_choice: grep::searcher::MmapChoice,
    mode: Mode,
    multiline: bool,
    multiline_dotall: bool,
    no_ignore_dot: bool,
    no_ignore_exclude: bool,
    no_ignore_files: bool,
    no_ignore_global: bool,
    no_ignore_parent: bool,
    no_ignore_vcs: bool,
    no_require_git: bool,
    no_unicode: bool,
    null_data: bool,
    one_file_system: bool,
    only_matching: bool,
    path_separator: Option<u8>,
    paths: Paths,
    path_terminator: Option<u8>,
    patterns: Patterns,
    pre: Option<PathBuf>,
    pre_globs: ignore::overrides::Override,
    quiet: bool,
    quit_after_match: bool,
    globs_only_exclude_dotgit: bool,
    glob_case_insensitive: bool,
    all_globs_case_insensitive: bool,
    pos_globs_precede_neg_globs: bool,
    raw_positive_globs: Vec<String>,
    raw_negative_globs: Vec<String>,
    required_basename_suffixes: Option<Vec<Vec<u8>>>,
    regex_size_limit: Option<usize>,
    replace: Option<BString>,
    search_zip: bool,
    sort: Option<SortMode>,
    stats: Option<grep::printer::Stats>,
    stop_on_nonmatch: bool,
    threads: usize,
    trim: bool,
    types: ignore::types::Types,
    vimgrep: bool,
    watch_enabled: bool,
    with_filename: bool,
    cached_index_targets: std::sync::OnceLock<Option<Vec<IndexTarget>>>,
}

#[cfg_attr(not(any(unix, windows)), allow(dead_code))]
pub(crate) enum PosDirSpec<'a> {
    Single(&'a str),
    Multi(Vec<Vec<u8>>),
}

#[cfg_attr(
    not(any(target_os = "linux", target_os = "macos")),
    allow(dead_code)
)]
#[derive(Default)]
pub(crate) struct WatcherFilterSpec<'a> {
    pub pos_dir: Option<PosDirSpec<'a>>,
    pub dir_pref_exact: bool,
    pub pos_names: Option<Vec<(bool, Vec<u8>)>>,
    pub pos_names_caseless: bool,
    pub approx_sufs: Option<&'a [Vec<u8>]>,
    pub neg_filter: Option<(u8, Vec<(bool, Vec<u8>)>)>,
    pub is_exact: bool,
}

#[inline]
fn is_clean_rel_dir_prefix(dir_part: &str, max_len: usize) -> bool {
    !dir_part.is_empty()
        && dir_part.len() <= max_len
        && !dir_part.starts_with('/')
        && dir_part
            .split('/')
            .all(|seg| !seg.starts_with('.') && is_plain_glob_literal(seg))
}

/// Expands a clean relative directory expression (`dir`, `a/b`, `{a,b}`, `crates/{core,regex}`)
/// into up to 16 deduplicated clean relative directory prefixes.
pub(crate) fn expand_clean_rel_dir_prefixes(
    dir_expr: &str,
    max_single_len: usize,
    out: &mut Vec<Vec<u8>>,
) -> bool {
    if dir_expr.is_empty()
        || dir_expr.ends_with(' ')
        || dir_expr.contains('\\')
    {
        return false;
    }
    if !dir_expr.contains('{') && !dir_expr.contains('}') {
        if !is_clean_rel_dir_prefix(dir_expr, max_single_len) {
            return false;
        }
        if !out.iter().any(|x| x.as_slice() == dir_expr.as_bytes()) {
            if out.len() >= 16 {
                return false;
            }
            out.push(dir_expr.as_bytes().to_vec());
        }
        return true;
    }
    let Some(open) = dir_expr.find('{') else { return false };
    let Some(close_rel) = dir_expr[open + 1..].find('}') else { return false };
    let (head, inner, tail) = (
        &dir_expr[..open],
        &dir_expr[open + 1..open + 1 + close_rel],
        &dir_expr[open + 2 + close_rel..],
    );
    if inner.is_empty()
        || inner.contains('{')
        || tail.contains('{')
        || tail.contains('}')
    {
        return false;
    }
    let start_len = out.len();
    let mut cand = String::with_capacity(dir_expr.len());
    for alt in inner.split(',') {
        cand.clear();
        cand.push_str(head);
        cand.push_str(alt);
        cand.push_str(tail);
        if !is_clean_rel_dir_prefix(&cand, 64) {
            out.truncate(start_len);
            return false;
        }
        if !out.iter().any(|x| x.as_slice() == cand.as_bytes()) {
            if out.len() >= 16 {
                out.truncate(start_len);
                return false;
            }
            out.push(cand.as_bytes().to_vec());
        }
    }
    out.len() > start_len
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
        let paths = Paths::from_low_args(&mut state, &patterns, &mut low)?;
        if matches!(low.mode, Mode::Search(_) | Mode::Files) {
            crate::safety_guard::check_bounded_discovery(
                &paths.paths,
                &state.cwd,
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
        let colors = take_color_specs(&mut state, &mut low);
        let hyperlink_config = take_hyperlink_config(&mut state, &mut low)?;
        let stats = stats(&low);
        let types = types(&low)?;
        let globs = globs(&state, &low)?;
        let pre_globs = preprocessor_globs(&state, &low)?;
        let glob_case_insensitive =
            low.glob_case_insensitive || !low.iglobs.is_empty();
        let required_basename_suffixes =
            if !glob_case_insensitive && !raw_positive_globs.is_empty() {
                extract_required_basename_suffixes(
                    raw_positive_globs.iter().map(String::as_str),
                )
            } else if globs.num_whitelists() == 0 && types.has_selected() {
                extract_required_basename_suffixes(types.selected_globs())
            } else {
                None
            };

        let color = match low.color {
            ColorChoice::Auto if !state.is_terminal_stdout => {
                ColorChoice::Never
            }
            ColorChoice::Auto if crate::messages::is_gnu_grep_compat() => {
                if std::env::var_os("TERM").is_some_and(|t| t == "dumb") {
                    ColorChoice::Never
                } else {
                    ColorChoice::Always
                }
            }
            _ => low.color,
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
        let intra_file_threads = if paths.is_only_stdin() {
            1
        } else if let Some(threads) = low.threads {
            threads
        } else if let Some(threads) = env_threads {
            threads
        } else {
            crate::hw_topo::default_intra_file_threads()
        };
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
        log::debug!(
            "using {threads} walk thread(s), {intra_file_threads} intra-file thread(s)"
        );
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
                        && paths
                            .paths
                            .iter()
                            .all(|p| p.metadata().is_ok_and(|m| m.is_file()))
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
        if crate::messages::is_gnu_grep_compat()
            && let Ok(filter) = std::env::var("ZRG_GNU_LINE_FILTER")
        {
            builder.invalid_utf8_filter(filter.split('\n'));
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
                    return Printer::Standard(self.printer_standard(wtr));
                }
            }
        };
        Printer::Summary(self.printer_summary(wtr, summary_kind))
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
        if self.threads == 1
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
        self.intra_file_threads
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

    pub(crate) fn index_mode(&self) -> IndexMode {
        self.index_mode
    }

    pub(crate) fn watch_enabled(&self) -> bool {
        self.watch_enabled && self.index_mode != IndexMode::Disabled
    }

    pub(crate) fn globs(&self) -> &ignore::overrides::Override {
        &self.globs
    }

    pub(crate) fn effective_globs_empty(&self) -> bool {
        self.globs.is_empty() || self.globs_only_exclude_dotgit
    }

    pub(crate) fn raw_positive_globs(&self) -> &[String] {
        &self.raw_positive_globs
    }

    pub(crate) fn pcre2_pattern_spec(
        &self,
    ) -> (&[String], bool, bool, bool, bool) {
        (
            &self.patterns.patterns,
            self.fixed_strings,
            matches!(self.case, CaseMode::Insensitive),
            matches!(self.case, CaseMode::Smart),
            self.no_unicode,
        )
    }

    pub(crate) fn all_target_dirs(&self) -> Vec<PathBuf> {
        self.paths
            .paths
            .iter()
            .filter(|p| *p != Path::new("-"))
            .map(|p| resolve_against_cwd(&self.cwd, p))
            .filter(|p| p.is_dir())
            .collect()
    }

    pub(crate) fn required_basename_suffixes(&self) -> Option<&[Vec<u8>]> {
        self.required_basename_suffixes.as_deref()
    }

    #[cfg_attr(not(unix), allow(dead_code))]
    pub(crate) fn max_depth(&self) -> Option<usize> {
        self.max_depth
    }

    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub(crate) fn positive_glob_dir_prefix(&self) -> Option<&str> {
        if self.hidden
            || self.glob_case_insensitive
            || !self.has_implicit_path()
            || self.raw_positive_globs.is_empty()
        {
            return None;
        }
        let mut common: Option<&str> = None;
        for g in &self.raw_positive_globs {
            if g.starts_with('/')
                || g.split('/')
                    .any(|seg| seg.is_empty() || seg.starts_with('.'))
            {
                return None;
            }
            let (dir_part, _) = g.rsplit_once('/')?;
            let mut plen = 0usize;
            for seg in dir_part.split('/') {
                if seg.bytes().any(|b| {
                    matches!(
                        b,
                        b'*' | b'?' | b'[' | b']' | b'{' | b'}' | b'\\'
                    )
                }) {
                    break;
                }
                plen =
                    if plen == 0 { seg.len() } else { plen + 1 + seg.len() };
            }
            if plen == 0 {
                return None;
            }
            let lit = &dir_part[..plen];
            common = Some(match common {
                None => lit,
                Some(prev) => {
                    let mut shared = 0usize;
                    for (a, b) in prev.split('/').zip(lit.split('/')) {
                        if a != b {
                            break;
                        }
                        shared = if shared == 0 {
                            a.len()
                        } else {
                            shared + 1 + a.len()
                        };
                    }
                    if shared == 0 {
                        return None;
                    }
                    &prev[..shared]
                }
            });
        }
        common.filter(|s| !s.is_empty())
    }

    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub(crate) fn positive_glob_dir_spec(&self) -> Option<PosDirSpec<'_>> {
        if let Some(single) = self.positive_glob_dir_prefix() {
            return Some(PosDirSpec::Single(single));
        }
        if self.hidden
            || self.glob_case_insensitive
            || !self.has_implicit_path()
            || self.raw_positive_globs.is_empty()
        {
            return None;
        }
        let mut prefs = Vec::with_capacity(self.raw_positive_globs.len());
        for g in &self.raw_positive_globs {
            if g.starts_with('/')
                || g.split('/')
                    .any(|seg| seg.is_empty() || seg.starts_with('.'))
            {
                return None;
            }
            let (dir_part, _) = g.rsplit_once('/')?;
            let lead = dir_part
                .find(['*', '?', '['])
                .map_or(dir_part, |p| &dir_part[..p])
                .trim_end_matches('/');
            if !expand_clean_rel_dir_prefixes(lead, 64, &mut prefs) {
                return None;
            }
        }
        (!prefs.is_empty()).then_some(PosDirSpec::Multi(prefs))
    }

    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub(crate) fn can_watcher_eval_whitelist_globs(&self) -> bool {
        !self.hidden
            && !self.raw_positive_globs.is_empty()
            && (self.watcher_filter_spec().is_exact
                || (!self.glob_case_insensitive
                    && ((self.required_basename_suffixes.is_some()
                        && self.raw_positive_globs.iter().all(|g| {
                            !g.split('/').any(|seg| {
                                seg.starts_with('.')
                                    || seg.starts_with("{.")
                                    || seg.contains(",.")
                                    || matches!(
                                        seg.as_bytes().first(),
                                        Some(b'?' | b'[')
                                    )
                            })
                        }))
                        || self.positive_glob_dir_spec().is_some())))
    }

    pub(crate) fn exact_watcher_wildcard_suffixes(
        &self,
    ) -> Option<&[Vec<u8>]> {
        let exact_types = self.effective_globs_empty()
            && self.types.has_selected()
            && !self.types.has_negated()
            && self.types.selected_globs().all(|g| {
                g.strip_prefix('*').is_some_and(|s| {
                    !s.is_empty() && !s.contains('/') && !s.contains('*')
                })
            });
        let exact_globs = self.types.is_empty()
            && !self.raw_positive_globs.is_empty()
            && self.globs.num_whitelists() > 0
            && self.globs.num_ignores() == 0
            && self.raw_positive_globs.iter().all(|g| {
                let t = g.trim_start_matches("**/");
                !t.contains('/')
                    && !t.starts_with('.')
                    && t.strip_prefix('*')
                        .is_some_and(|s| !s.is_empty() && !s.contains('*'))
            });
        (exact_types || exact_globs)
            .then(|| self.required_basename_suffixes())
            .flatten()
    }

    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    fn extract_exact_neg_glob_filter_inner(
        &self,
    ) -> Option<(u8, Vec<(bool, Vec<u8>)>)> {
        if self.hidden
            || self.glob_case_insensitive
            || self.effective_globs_empty()
            || self.raw_negative_globs.is_empty()
            || !self.pos_globs_precede_neg_globs
            || !self
                .raw_negative_globs
                .iter()
                .all(|g| !g.starts_with('!') && !g.starts_with('#'))
        {
            return None;
        }
        if self.raw_negative_globs.iter().all(|g| {
            let t = g.trim_start_matches("**/");
            !t.contains('/') && !t.starts_with('.')
        }) && let Some(v) = extract_exact_watcher_name_pats(
            self.raw_negative_globs
                .iter()
                .map(|g| g.trim_start_matches("**/")),
        )
        .filter(|v| v.iter().all(|(ex, b)| !(*ex && b.starts_with(b"."))))
        {
            return Some((4, v));
        }
        if self.has_implicit_path() {
            if self.raw_negative_globs.iter().all(|g| {
                !g.ends_with(' ')
                    && !g.contains('\\')
                    && g.strip_prefix("**/")
                        .and_then(|s| s.strip_suffix("/**"))
                        .is_some_and(|seg| {
                            !seg.is_empty()
                                && !seg.contains('/')
                                && !seg.starts_with('.')
                        })
            }) && let Some(v) = extract_exact_watcher_name_pats(
                self.raw_negative_globs.iter().filter_map(|g| {
                    g.strip_prefix("**/").and_then(|s| s.strip_suffix("/**"))
                }),
            )
            .filter(|v| v.iter().all(|(ex, b)| !(*ex && b.starts_with(b"."))))
            {
                return Some((7, v));
            }
            let mut prefs = Vec::with_capacity(self.raw_negative_globs.len());
            for g in &self.raw_negative_globs {
                let Some((dir_part, "**")) = g.rsplit_once('/') else {
                    return None;
                };
                if g.ends_with(' ')
                    || g.contains('\\')
                    || !expand_clean_rel_dir_prefixes(dir_part, 64, &mut prefs)
                {
                    return None;
                }
            }
            if !prefs.is_empty() {
                return Some((
                    5,
                    prefs.into_iter().map(|b| (false, b)).collect(),
                ));
            }
        }
        None
    }

    #[cfg_attr(not(unix), allow(dead_code))]
    fn extract_exact_neg_glob_filter(
        &self,
    ) -> Option<(u8, Vec<(bool, Vec<u8>)>)> {
        if !self.raw_positive_globs.is_empty()
            || self.globs.num_whitelists() != 0
        {
            return None;
        }
        self.extract_exact_neg_glob_filter_inner()
    }

    #[cfg_attr(not(unix), allow(dead_code))]
    pub(crate) fn watcher_filter_spec(&self) -> WatcherFilterSpec<'_> {
        if self.effective_globs_empty() && self.types.is_empty() {
            return WatcherFilterSpec { is_exact: true, ..Default::default() };
        }
        if !self.raw_positive_globs.is_empty()
            && self.globs.num_whitelists() > 0
        {
            if !self.hidden
                && !self.glob_case_insensitive
                && self.types.is_empty()
            {
                let neg_opt = if self.globs.num_ignores() == 0 {
                    Some(None)
                } else {
                    self.extract_exact_neg_glob_filter_inner().map(Some)
                };
                if let Some(neg_filter) = neg_opt {
                    if self.raw_positive_globs.iter().all(|g| {
                        let t = g.trim_start_matches("**/");
                        !t.contains('/') && !t.starts_with('.')
                    }) && let Some(pats) = extract_exact_watcher_name_pats(
                        self.raw_positive_globs
                            .iter()
                            .map(|g| g.trim_start_matches("**/")),
                    )
                    .filter(|v| {
                        v.iter().all(|(ex, b)| !(*ex && b.starts_with(b".")))
                    }) {
                        return WatcherFilterSpec {
                            pos_names: Some(pats),
                            neg_filter,
                            is_exact: true,
                            ..Default::default()
                        };
                    }
                    if self.has_implicit_path() {
                        if self.raw_positive_globs.len() == 1 {
                            let g = self.raw_positive_globs[0].as_str();
                            if !g.ends_with(' ')
                                && !g.contains('\\')
                                && let Some((dir_part, "**")) =
                                    g.rsplit_once('/')
                                && is_clean_rel_dir_prefix(dir_part, 2048)
                            {
                                return WatcherFilterSpec {
                                    pos_dir: Some(PosDirSpec::Single(
                                        dir_part,
                                    )),
                                    dir_pref_exact: true,
                                    neg_filter,
                                    is_exact: true,
                                    ..Default::default()
                                };
                            }
                        }
                        let mut multi_dirs =
                            Vec::with_capacity(self.raw_positive_globs.len());
                        let all_dir_all = self.raw_positive_globs.iter().all(|g| {
                            !g.ends_with(' ')
                                && !g.contains('\\')
                                && g.rsplit_once('/').is_some_and(|(dir_part, rest)| {
                                    rest == "**"
                                        && expand_clean_rel_dir_prefixes(dir_part, 64, &mut multi_dirs)
                                })
                        });
                        if all_dir_all && !multi_dirs.is_empty() {
                            return WatcherFilterSpec {
                                pos_dir: Some(PosDirSpec::Multi(multi_dirs)),
                                dir_pref_exact: true,
                                neg_filter,
                                is_exact: true,
                                ..Default::default()
                            };
                        }
                        let mut first_dir: Option<&str> = None;
                        let mut first_tail: Option<&str> = None;
                        let (mut same_dir, mut same_tail, mut all_dir_ext) =
                            (true, true, true);
                        let mut dir_prefs =
                            Vec::with_capacity(self.raw_positive_globs.len());
                        let mut tails: Vec<&str> =
                            Vec::with_capacity(self.raw_positive_globs.len());
                        for g in &self.raw_positive_globs {
                            let Some((dir_part, tail)) = g.split_once("/**/")
                            else {
                                all_dir_ext = false;
                                break;
                            };
                            if g.ends_with(' ')
                                || g.contains('\\')
                                || tail.contains('/')
                                || tail.starts_with('.')
                            {
                                all_dir_ext = false;
                                break;
                            }
                            if let Some(prev_d) = first_dir {
                                same_dir &= prev_d == dir_part;
                            } else {
                                first_dir = Some(dir_part);
                            }
                            if let Some(prev_t) = first_tail {
                                same_tail &= prev_t == tail;
                            } else {
                                first_tail = Some(tail);
                            }
                            tails.push(tail);
                        }
                        if all_dir_ext
                            && (same_dir || same_tail)
                            && let Some(pats) =
                                extract_exact_watcher_name_pats(tails).filter(
                                    |v| {
                                        v.iter().all(|(ex, b)| {
                                            !(*ex && b.starts_with(b"."))
                                        })
                                    },
                                )
                        {
                            if same_dir
                                && let Some(dir_part) = first_dir
                                && is_clean_rel_dir_prefix(dir_part, 2048)
                            {
                                return WatcherFilterSpec {
                                    pos_dir: Some(PosDirSpec::Single(
                                        dir_part,
                                    )),
                                    dir_pref_exact: true,
                                    pos_names: Some(pats),
                                    neg_filter,
                                    is_exact: true,
                                    ..Default::default()
                                };
                            }
                            let dirs_ok =
                                self.raw_positive_globs.iter().all(|g| {
                                    g.split_once("/**/").is_some_and(
                                        |(dir_part, _)| {
                                            expand_clean_rel_dir_prefixes(
                                                dir_part,
                                                64,
                                                &mut dir_prefs,
                                            )
                                        },
                                    )
                                });
                            if dirs_ok && !dir_prefs.is_empty() {
                                return WatcherFilterSpec {
                                    pos_dir: Some(PosDirSpec::Multi(
                                        dir_prefs,
                                    )),
                                    dir_pref_exact: true,
                                    pos_names: Some(pats),
                                    neg_filter,
                                    is_exact: true,
                                    ..Default::default()
                                };
                            }
                        }
                    }
                }
            } else if !self.hidden
                && self.all_globs_case_insensitive
                && self.types.is_empty()
                && self.globs.num_ignores() == 0
                && self.raw_positive_globs.iter().all(|g| {
                    let t = g.trim_start_matches("**/");
                    g.is_ascii() && !t.contains('/') && !t.starts_with('.')
                })
                && let Some(pats) = extract_exact_watcher_name_pats(
                    self.raw_positive_globs
                        .iter()
                        .map(|g| g.trim_start_matches("**/")),
                )
                .filter(|v| {
                    v.iter().all(|(ex, b)| !(*ex && b.starts_with(b".")))
                })
            {
                return WatcherFilterSpec {
                    pos_names: Some(pats),
                    pos_names_caseless: true,
                    is_exact: true,
                    ..Default::default()
                };
            }
            return WatcherFilterSpec {
                pos_dir: self.positive_glob_dir_spec(),
                approx_sufs: self.required_basename_suffixes(),
                ..Default::default()
            };
        }
        if self.types.has_selected()
            && !self.types.has_negated()
            && self.raw_positive_globs.is_empty()
            && self.globs.num_whitelists() == 0
        {
            if !self.hidden && !self.glob_case_insensitive {
                if let Some(pats) = extract_exact_watcher_name_pats(
                    self.types.selected_globs(),
                ) {
                    if self.effective_globs_empty() {
                        return WatcherFilterSpec {
                            pos_names: Some(pats),
                            is_exact: true,
                            ..Default::default()
                        };
                    }
                    if let Some(neg) = self.extract_exact_neg_glob_filter() {
                        return WatcherFilterSpec {
                            pos_names: Some(pats),
                            neg_filter: Some(neg),
                            is_exact: true,
                            ..Default::default()
                        };
                    }
                }
            }
            return WatcherFilterSpec {
                approx_sufs: self.required_basename_suffixes(),
                ..Default::default()
            };
        }
        if !self.hidden
            && !self.types.has_selected()
            && self.raw_positive_globs.is_empty()
            && self.globs.num_whitelists() == 0
        {
            if self.effective_globs_empty() && self.types.has_negated() {
                if let Some(v) =
                    extract_exact_watcher_name_pats(self.types.negated_globs())
                {
                    return WatcherFilterSpec {
                        neg_filter: Some((3, v)),
                        is_exact: true,
                        ..Default::default()
                    };
                }
            } else if self.types.is_empty()
                && let Some(neg) = self.extract_exact_neg_glob_filter()
            {
                return WatcherFilterSpec {
                    neg_filter: Some(neg),
                    is_exact: true,
                    ..Default::default()
                };
            }
        }
        WatcherFilterSpec::default()
    }

    pub(crate) fn raw_cli_paths(&self) -> &[PathBuf] {
        &self.paths.paths
    }

    #[inline]
    pub(crate) fn is_explicit_files_only(&self) -> bool {
        self.paths.is_explicit_files_only
    }

    pub(crate) fn cwd_for_status(&self) -> Option<PathBuf> {
        (!crate::safety_guard::is_umbrella_dir(&self.cwd))
            .then(|| self.cwd.clone())
    }

    pub(crate) fn first_target_dir(&self) -> Option<PathBuf> {
        let p = self.paths.paths.first().filter(|p| *p != Path::new("-"))?;
        let resolved = resolve_against_cwd(&self.cwd, p);
        resolved.is_dir().then_some(resolved)
    }

    fn targets_to_dir_roots(
        targets: &[IndexTarget],
    ) -> Option<Vec<(PathBuf, PathBuf)>> {
        let roots: Vec<(PathBuf, PathBuf)> = targets
            .iter()
            .filter_map(|t| match t {
                IndexTarget::Dir { user_root, canon_root } => {
                    Some((user_root.clone(), canon_root.clone()))
                }
                IndexTarget::ExplicitFile { .. } => None,
            })
            .collect();
        (!roots.is_empty()).then_some(roots)
    }

    fn cached_targets(&self) -> Option<&[IndexTarget]> {
        self.cached_index_targets
            .get_or_init(|| self.compute_index_targets())
            .as_deref()
    }

    fn compute_index_targets(&self) -> Option<Vec<IndexTarget>> {
        use crate::telemetry as tel;
        if self.index_mode == IndexMode::Disabled {
            tel::record_index_miss(tel::MISS_DISABLED);
            return None;
        }
        if self.paths.is_explicit_files_only
            || crate::haystack::has_gnu_file_globs()
        {
            return None;
        }
        if self.paths.paths.is_empty() || self.paths.paths.len() > 16 {
            tel::record_index_miss(tel::MISS_MULTI_OR_FILE);
            return None;
        }
        match self.mode {
            Mode::Search(search_mode) => {
                if matches!(search_mode, SearchMode::FilesWithoutMatch)
                    || self.invert_match
                    || self.include_zero
                    || matches!(self.context, ContextMode::Passthru)
                    || self
                        .sort
                        .as_ref()
                        .is_some_and(|s| !matches!(s.kind, SortModeKind::Path))
                    || (self.stats.is_some() && self.quit_after_match())
                {
                    tel::record_index_miss(tel::MISS_INVERT_OR_MODE);
                    return None;
                }
            }
            Mode::Files => {}
            _ => return None,
        }
        if !self.ignore_file.is_empty() || self.ignore_file_case_insensitive {
            tel::record_index_miss(tel::MISS_IGNORE_FILE);
            return None;
        }
        if self.one_file_system
            || self.max_depth.is_some_and(|d| d == 0 || self.hidden)
        {
            tel::record_index_miss(tel::MISS_MAX_DEPTH);
            return None;
        }
        if matches!(self.mode, Mode::Search(_))
            && (!self.implicit_quits_on_nul()
                || self.pre.is_some()
                || self.search_zip
                || !matches!(
                    self.encoding,
                    EncodingMode::Auto | EncodingMode::Disabled
                ))
        {
            tel::record_index_miss(tel::MISS_BINARY_OR_ZIP);
            return None;
        }
        if self.no_ignore_dot
            || self.no_ignore_exclude
            || self.no_ignore_files
            || self.no_ignore_global
            || self.no_ignore_parent
            || self.no_ignore_vcs
            || self.no_require_git
        {
            tel::record_index_miss(tel::MISS_NO_IGNORE);
            return None;
        }
        if crate::messages::is_gnu_grep_compat() && self.quiet() {
            return None;
        }

        let n = self.paths.paths.len();
        let (mut targets, mut dir_canons) = (
            Vec::with_capacity(n),
            Vec::with_capacity(if n > 1 { n } else { 0 }),
        );
        for user_path in &self.paths.paths {
            if user_path.as_os_str().is_empty() || user_path == Path::new("-")
            {
                tel::record_index_miss(tel::MISS_MULTI_OR_FILE);
                return None;
            }
            #[cfg(target_os = "linux")]
            if self.cwd_is_kernel_canonical
                && matches!(user_path.to_str(), Some("." | "./"))
            {
                use std::os::unix::fs::MetadataExt;
                if let (Ok(dm), Ok(cm)) = (
                    std::fs::metadata("."),
                    std::fs::symlink_metadata(&self.cwd),
                ) && dm.is_dir()
                    && cm.is_dir()
                    && (dm.dev(), dm.ino()) == (cm.dev(), cm.ino())
                {
                    let canon = self.cwd.clone();
                    if n > 1 {
                        dir_canons.push(canon.clone());
                    }
                    targets.push(IndexTarget::Dir {
                        user_root: user_path.clone(),
                        canon_root: canon,
                    });
                    continue;
                }
            }
            let resolved = resolve_against_cwd(&self.cwd, user_path);
            let Ok(meta) = std::fs::metadata(&resolved) else {
                if n > 1 {
                    tel::record_index_miss(tel::MISS_MULTI_OR_FILE);
                }
                return None;
            };
            if meta.is_dir() {
                #[cfg(any(unix, windows))]
                let canon_res =
                    crate::trigram_index::canonicalize_clean(&resolved);
                #[cfg(not(any(unix, windows)))]
                let canon_res = std::fs::canonicalize(&resolved);
                let Ok(canon) = canon_res else {
                    if n > 1 {
                        tel::record_index_miss(tel::MISS_MULTI_OR_FILE);
                    }
                    return None;
                };
                if n > 1 {
                    dir_canons.push(canon.clone());
                }
                targets.push(IndexTarget::Dir {
                    user_root: user_path.clone(),
                    canon_root: canon,
                });
            } else if meta.is_file() {
                targets.push(IndexTarget::ExplicitFile {
                    user_path: user_path.clone(),
                });
            } else {
                tel::record_index_miss(tel::MISS_MULTI_OR_FILE);
                return None;
            }
        }
        if !targets.iter().any(|t| matches!(t, IndexTarget::Dir { .. })) {
            return None;
        }
        for i in 0..dir_canons.len() {
            for j in (i + 1)..dir_canons.len() {
                if dir_canons[i].starts_with(&dir_canons[j])
                    || dir_canons[j].starts_with(&dir_canons[i])
                {
                    tel::record_index_miss(tel::MISS_MULTI_OR_FILE);
                    return None;
                }
            }
        }
        Some(targets)
    }

    pub(crate) fn eligible_index_targets(&self) -> Option<&[IndexTarget]> {
        matches!(self.mode, Mode::Search(_))
            .then(|| self.cached_targets())
            .flatten()
    }

    pub(crate) fn eligible_index_roots(
        &self,
    ) -> Option<Vec<(PathBuf, PathBuf)>> {
        matches!(self.mode, Mode::Search(_))
            .then(|| Self::targets_to_dir_roots(self.cached_targets()?))
            .flatten()
    }

    pub(crate) fn implicit_quits_on_nul(&self) -> bool {
        self.binary.implicit == grep::searcher::BinaryDetection::quit(b'\x00')
    }

    pub(crate) fn eligible_files_index_targets(
        &self,
    ) -> Option<&[IndexTarget]> {
        matches!(self.mode, Mode::Files)
            .then(|| self.cached_targets())
            .flatten()
    }

    pub(crate) fn eligible_files_index_roots(
        &self,
    ) -> Option<Vec<(PathBuf, PathBuf)>> {
        matches!(self.mode, Mode::Files)
            .then(|| Self::targets_to_dir_roots(self.cached_targets()?))
            .flatten()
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
            && self.intra_file_threads > 1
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
            self.intra_file_threads,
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
}

impl State {
    /// Initialize state to some sensible defaults.
    ///
    /// Note that the state values may change throughout the lifetime of
    /// argument parsing.
    fn new() -> anyhow::Result<State> {
        use std::io::IsTerminal;

        let (cwd, cwd_is_kernel_canonical) = current_dir()?;
        log::debug!("read CWD from environment: {}", cwd.display());
        Ok(State {
            is_terminal_stdout: std::io::stdout().is_terminal(),
            stdin_consumed: false,
            cwd,
            cwd_is_kernel_canonical,
        })
    }
}

/// The disjunction of patterns to search for.
///
/// The number of patterns can be empty, e.g., via `-f /dev/null`.
#[derive(Debug)]
struct Patterns {
    /// The actual patterns to match.
    patterns: Vec<String>,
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
#[derive(Clone, Debug)]
pub(crate) enum IndexTarget {
    Dir { user_root: PathBuf, canon_root: PathBuf },
    ExplicitFile { user_path: PathBuf },
}

#[derive(Debug)]
struct Paths {
    /// The actual paths.
    paths: Vec<PathBuf>,
    /// This is true when ripgrep had to guess to search the current working
    /// directory. e.g., When the user just runs `rg foo`. It is odd to need
    /// this, but it subtly changes how the paths are printed. When no explicit
    /// path is given, then ripgrep doesn't prefix each path with `./`. But
    /// otherwise it does! This curious behavior matches what GNU grep does.
    has_implicit_path: bool,
    /// Set to true if it is known that only a single file descriptor will
    /// be searched.
    is_one_file: bool,
    /// Set to true when `1..=16` CLI targets are all explicit files/stdin (zero directories),
    /// allowing sequential execution without spawning a 10-thread directory walker.
    is_explicit_files_only: bool,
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
            let is_non_dir = |p: &Path| {
                p.as_os_str().is_empty()
                    || p == Path::new("-")
                    || !resolve_against_cwd(&state.cwd, p).is_dir()
            };
            let is_one_file = paths.len() == 1 && is_non_dir(&paths[0]);
            let is_existing_non_dir = |p: &Path| {
                p == Path::new("-")
                    || resolve_against_cwd(&state.cwd, p)
                        .metadata()
                        .is_ok_and(|m| !m.is_dir())
            };
            let is_explicit_files_only = paths.len() <= 16
                && (is_one_file
                    || paths.iter().all(|p| is_existing_non_dir(p)));
            log::debug!("is_one_file? {is_one_file:?}");
            return Ok(Paths {
                paths,
                has_implicit_path: false,
                is_one_file,
                is_explicit_files_only,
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
struct BinaryDetection {
    explicit: grep::searcher::BinaryDetection,
    implicit: grep::searcher::BinaryDetection,
}

impl BinaryDetection {
    /// Determines the correct binary detection mode from low-level arguments.
    fn from_low_args(_: &State, low: &LowArgs) -> BinaryDetection {
        let none = matches!(low.binary, BinaryMode::AsText) || low.null_data;
        let convert = matches!(low.binary, BinaryMode::SearchAndSuppress);
        let explicit = if none {
            grep::searcher::BinaryDetection::none()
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
fn types(low: &LowArgs) -> anyhow::Result<ignore::types::Types> {
    if low.type_changes.is_empty() && !matches!(low.mode, Mode::Types) {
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
    Ok(builder.build()?)
}

/// Use 10 threads for VFS directory walks (cuts kernel dcache/inode spinlock CPU by ~2.7x vs 32 SMT threads).
fn default_walk_threads() -> usize {
    ignore::types::available_parallelism().min(10)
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

#[inline]
fn is_glob_meta_byte(b: u8) -> bool {
    matches!(b, b'*' | b'?' | b'[' | b']' | b'{' | b'}' | b'\\' | b'/')
}

#[inline]
fn is_plain_glob_literal(s: &str) -> bool {
    !s.is_empty() && !s.bytes().any(is_glob_meta_byte)
}

/// Expands a wildcard-free glob fragment containing plain text, at most one `{a,b}` brace group,
/// and up to 3 literal ASCII bracket classes (`[chH]`, `[Mm]`, excluding ranges/negations).
fn expand_simple_glob_body(
    rem: &str,
    prefix: &mut String,
    bracket_depth: usize,
    used_braces: bool,
    on_lit: &mut dyn FnMut(&str) -> bool,
) -> bool {
    let Some(i) = rem.bytes().position(is_glob_meta_byte) else {
        let orig = prefix.len();
        prefix.push_str(rem);
        let ok = on_lit(prefix);
        prefix.truncate(orig);
        return ok;
    };
    let orig = prefix.len();
    prefix.push_str(&rem[..i]);
    let mid = prefix.len();
    let ok = match rem.as_bytes()[i] {
        b'[' if bracket_depth < 3 => {
            let Some(close_rel) = rem[i + 1..].find(']') else {
                prefix.truncate(orig);
                return false;
            };
            let (cls, tail) =
                (&rem[i + 1..i + 1 + close_rel], &rem[i + 2 + close_rel..]);
            if cls.is_empty()
                || cls.len() > 8
                || !cls.is_ascii()
                || cls.bytes().any(|b| {
                    matches!(b, b'!' | b'^' | b'-') || is_glob_meta_byte(b)
                })
            {
                prefix.truncate(orig);
                return false;
            }
            cls.chars().all(|ch| {
                prefix.truncate(mid);
                prefix.push(ch);
                expand_simple_glob_body(
                    tail,
                    prefix,
                    bracket_depth + 1,
                    used_braces,
                    on_lit,
                )
            })
        }
        b'{' if !used_braces => {
            let Some(close_rel) = rem[i + 1..].find('}') else {
                prefix.truncate(orig);
                return false;
            };
            let (inner, tail) =
                (&rem[i + 1..i + 1 + close_rel], &rem[i + 2 + close_rel..]);
            if inner.is_empty()
                || inner.contains('{')
                || tail.contains('{')
                || tail.contains('}')
            {
                prefix.truncate(orig);
                return false;
            }
            inner.split(',').all(|alt| {
                if alt.is_empty() {
                    if mid == 0 && tail.is_empty() {
                        return false;
                    }
                } else if !is_plain_glob_literal(alt) {
                    return false;
                }
                prefix.truncate(mid);
                prefix.push_str(alt);
                expand_simple_glob_body(
                    tail,
                    prefix,
                    bracket_depth,
                    true,
                    on_lit,
                )
            })
        }
        _ => false,
    };
    prefix.truncate(orig);
    ok
}

/// Extracts exact basename match rules (`(is_exact_basename, bytes)`) when every glob expands to
/// `<= 48` suffixes (`*.ext`, `*.{a,b}`, `*.[chH]`) or exact basenames (`Cargo.lock`, `[Mm]akefile`).
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn extract_exact_watcher_name_pats<'a>(
    globs: impl IntoIterator<Item = &'a str>,
) -> Option<Vec<(bool, Vec<u8>)>> {
    let (mut out, mut scratch) =
        (Vec::with_capacity(8), String::with_capacity(32));
    for g in globs {
        if g.is_empty()
            || g.contains('/')
            || g.ends_with(' ')
            || g.contains('\\')
        {
            return None;
        }
        let (exact_base, body) = match g.strip_prefix('*') {
            Some(rest) if !rest.is_empty() && !rest.contains('*') => {
                (false, rest)
            }
            Some(_) => return None,
            None if !g.contains('*') => (true, g),
            None => return None,
        };
        if !expand_simple_glob_body(body, &mut scratch, 0, false, &mut |s| {
            if s.is_empty()
                || s.len() > 64
                || (exact_base && matches!(s, "." | ".."))
            {
                return false;
            }
            let item = (exact_base, s.as_bytes().to_vec());
            if !out.contains(&item) {
                out.push(item);
            }
            out.len() <= 48
        }) {
            return None;
        }
    }
    (!out.is_empty()).then_some(out)
}

/// If EVERY positive `-g` / `-t` glob requires a filename ending in one of `<= 48` exact literal
/// suffixes (such as `*.py`, `src/**/*.{ts,tsx}`, `*.[chH]`, or `Cargo.toml`), returns those
/// deduplicated suffixes so non-matching filenames are rejected by a 2-ns byte suffix compare.
fn extract_required_basename_suffixes<'a>(
    raw_positive_globs: impl IntoIterator<Item = &'a str>,
) -> Option<Vec<Vec<u8>>> {
    let (mut out, mut scratch) =
        (Vec::with_capacity(8), String::with_capacity(32));
    for g in raw_positive_globs {
        if g.is_empty()
            || g.ends_with('/')
            || g.ends_with(' ')
            || g.contains('\\')
        {
            return None;
        }
        let seg = g.rsplit('/').next()?;
        if seg.is_empty() || seg == "*" || seg == "**" {
            return None;
        }
        let after_star = seg.rsplit('*').next()?;
        if after_star.is_empty()
            || !expand_simple_glob_body(
                after_star,
                &mut scratch,
                0,
                false,
                &mut |s| {
                    if s.is_empty() || s.len() > 64 {
                        return false;
                    }
                    let b = s.as_bytes().to_vec();
                    if !out.contains(&b) {
                        out.push(b);
                    }
                    out.len() <= 48
                },
            )
        {
            return None;
        }
    }
    (!out.is_empty()).then_some(out)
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
fn take_color_specs(_: &mut State, low: &mut LowArgs) -> ColorSpecs {
    let mut specs = grep::printer::default_color_specs();
    for spec in low.colors.drain(..) {
        specs.push(spec);
    }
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
fn current_dir() -> anyhow::Result<(PathBuf, bool)> {
    let err = match std::env::current_dir() {
        Err(err) => err,
        Ok(cwd) => return Ok((cwd, cfg!(target_os = "linux"))),
    };
    if let Some(cwd) = std::env::var_os("PWD") {
        if !cwd.is_empty() {
            return Ok((PathBuf::from(cwd), false));
        }
    }
    anyhow::bail!(
        "failed to get current working directory: {err}\n\
         did your CWD get deleted?",
    )
}

fn resolve_against_cwd(cwd: &Path, p: &Path) -> PathBuf {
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
