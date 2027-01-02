/*!
The main entry point into ZenGrep (`zrg`).
*/

use std::{ffi::OsString, io::Write, path::PathBuf, process::ExitCode};

use ignore::WalkState;

use crate::flags::{HiArgs, SearchMode, SpecialMode};

#[macro_use]
mod messages;

mod search;

mod agent_bench;
mod agent_tools;
mod doctor;
mod flags;
mod haystack;
mod hw_topo;
mod logger;
#[cfg(not(any(unix, windows)))]
mod non_unix_stubs;
#[cfg(not(any(unix, windows)))]
use non_unix_stubs::{parallel_file, trigram_index};
#[cfg(any(unix, windows))]
mod parallel_file;
mod proc_shared;
mod safety_guard;
mod self_update;
mod telemetry;
#[cfg(any(unix, windows))]
mod trigram_index;

#[cfg(all(target_env = "musl", target_pointer_width = "64"))]
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

static SAW_BROKEN_PIPE: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);

#[used]
static ZRG_CORE_BINARY_MARKER: &[u8; 32] =
    b"ZRG_CORE_RELEASE_BINARY_MKR_V01\0";

#[cfg(feature = "pcre2")]
#[used]
static ZRG_PCRE2_ASCII_BSD_MARKER: &[u8; 23] = b"ZRG_PCRE2_ASCII_BSD_V01";

#[inline]
pub(crate) fn note_broken_pipe() {
    #[cfg(unix)]
    if messages::is_gnu_grep_compat() && messages::sigpipe_was_ignored() {
        messages::eprint_gnu_stdout_write_error(
            &std::io::Error::from_raw_os_error(libc::EPIPE),
        );
        return;
    }
    SAW_BROKEN_PIPE.store(true, std::sync::atomic::Ordering::Relaxed);
}

#[cold]
#[inline(never)]
pub(crate) fn handle_stdout_error(
    err: std::io::Error,
    path: Option<&std::path::Path>,
) {
    if err.kind() == std::io::ErrorKind::BrokenPipe {
        note_broken_pipe();
        return;
    }
    if messages::is_gnu_grep_compat() {
        messages::eprint_gnu_stdout_write_error(&err);
    } else if let Some(p) = path {
        err_message!("{}: {}", messages::stderr_path(p).display(), err);
    } else {
        err_message!("stdout: {}", err);
    }
}

/// Agent-tool modes reachable both as a leading argv flag (early dispatch) and via `special`.
const AGENT_TOOL_FLAGS: [(&str, &str, SpecialMode); 5] = [
    ("--audit-agents", "--zrg-audit-agents", SpecialMode::ZrgAuditAgents),
    ("--unwire-agents", "--zrg-unwire-agents", SpecialMode::ZrgUnwireAgents),
    ("--verify", "--zrg-verify", SpecialMode::ZrgVerify),
    ("--bench", "--zrg-bench", SpecialMode::ZrgBench),
    ("--update", "--zrg-update", SpecialMode::ZrgUpdate),
];

#[cold]
#[inline(never)]
fn run_agent_tool_special(
    mode: SpecialMode,
    direct_trailing: Option<Vec<OsString>>,
) -> anyhow::Result<(String, u8)> {
    let filtered_argv = || -> Vec<OsString> {
        let (a1, a2) = AGENT_TOOL_FLAGS
            .iter()
            .find(|f| f.2 == mode)
            .map_or(("", ""), |f| (f.0, f.1));
        std::env::args_os().skip(1).filter(|a| a != a1 && a != a2).collect()
    };
    match (mode, direct_trailing) {
        (SpecialMode::ZrgAuditAgents, Some(trailing)) => {
            Ok((agent_tools::run_audit_agents_cli(&trailing)?, 0))
        }
        (SpecialMode::ZrgAuditAgents, None) => {
            let fix: &[OsString] = if std::env::args_os()
                .skip(1)
                .take_while(|a| a != "--")
                .any(|a| a == "--fix" || a == "--zrg-fix")
            {
                &[OsString::from("--fix")]
            } else {
                &[]
            };
            Ok((agent_tools::run_audit_agents_cli(fix)?, 0))
        }
        (SpecialMode::ZrgBench, Some(trailing)) => {
            agent_bench::run_bench_cli(&trailing)
        }
        (SpecialMode::ZrgBench, None) => {
            let filtered = filtered_argv();
            let pos_dir =
                crate::flags::parse_low_raw(filtered).ok().and_then(|low| {
                    if let Some(crate::flags::PatternSource::Regexp(p)) =
                        low.patterns.first()
                        && low.inputs.is_empty()
                    {
                        Some(PathBuf::from(p))
                    } else {
                        low.inputs.into_iter().find_map(|inp| match inp {
                            crate::flags::InputSource::PositionalArgument(
                                os,
                            ) => Some(PathBuf::from(os)),
                            _ => None,
                        })
                    }
                });
            agent_bench::run_builtin_bench(pos_dir.as_deref())
        }
        (SpecialMode::ZrgUnwireAgents, trailing_opt) => {
            let empty: [OsString; 0] = [];
            let args = trailing_opt.as_deref().unwrap_or(&empty);
            Ok((agent_tools::run_unwire_agents_cli(args)?, 0))
        }
        (SpecialMode::ZrgVerify, trailing_opt) => {
            let fwd = trailing_opt.unwrap_or_else(filtered_argv);
            Ok((String::new(), agent_bench::run_verify_challenge(&fwd)?))
        }
        (SpecialMode::ZrgUpdate, trailing_opt) => {
            let fwd = trailing_opt.unwrap_or_else(|| {
                filtered_argv()
                    .into_iter()
                    .filter(|a| a != "--self-update")
                    .collect()
            });
            self_update::run_update_cli(&fwd)
        }
        _ => unreachable!(),
    }
}

#[cold]
#[inline(never)]
fn write_stdout_str(s: &str, ensure_newline: bool) -> std::io::Result<()> {
    let mut out = std::io::stdout().lock();
    out.write_all(s.as_bytes())?;
    if ensure_newline {
        out.write_all(b"\n")?;
    }
    out.flush()
}

#[cold]
#[inline(never)]
fn try_dispatch_early_cli(
    first: &std::ffi::OsStr,
    mut raw: std::env::ArgsOs,
    proc_started: std::time::Instant,
) -> Option<ExitCode> {
    let fb = first.as_encoded_bytes();
    if (fb == b"--version" || fb == b"-V") && !messages::is_gnu_grep_compat() {
        if raw.next().is_none() {
            telemetry::mark_skip();
            let out = if fb == b"-V" {
                flags::generate_version_short()
            } else {
                flags::generate_version_long()
            };
            let code = match write_stdout_str(out.trim_end(), true) {
                Ok(()) => 0,
                Err(e) => handle_top_level_error(e.into(), proc_started),
            };
            return Some(ExitCode::from(code));
        }
        return None;
    }
    if !fb.starts_with(b"--") {
        return None;
    }
    if first == "--zrg-build-index-internal" {
        telemetry::record_engine_path(telemetry::PATH_INDEX_BUILD_BG);
        if let Some(root) = raw.next() {
            let threads = std::env::var("ZRG_BUILD_THREADS")
                .ok()
                .and_then(|v| v.parse::<usize>().ok())
                .map(|n| n.clamp(1, 12))
                .unwrap_or_else(|| {
                    (ignore::types::available_parallelism() / 4).clamp(1, 2)
                });
            let _ = trigram_index::build_index_for_root(
                std::path::Path::new(&root),
                threads,
            );
        }
        telemetry::emit_telemetry_on_exit(proc_started, 0);
        return Some(ExitCode::from(0));
    }
    if first == "--zrg-watch-internal" {
        if let Some(root) = raw.next() {
            trigram_index::run_watch_daemon_for_root(std::path::Path::new(
                &root,
            ));
        }
        return Some(ExitCode::from(0));
    }
    let (_, _, tool_mode) = *AGENT_TOOL_FLAGS
        .iter()
        .find(|&&(a1, a2, _)| first == a1 || first == a2)?;
    telemetry::mark_skip();
    Some(match run_agent_tool_special(tool_mode, Some(raw.collect())) {
        Ok((report, code)) => {
            if !report.is_empty()
                && let Err(e) = write_stdout_str(report.trim_end(), true)
            {
                return Some(ExitCode::from(handle_top_level_error(
                    e.into(),
                    proc_started,
                )));
            }
            ExitCode::from(code)
        }
        Err(e) => {
            eprintln_locked!("{:#}", e);
            ExitCode::from(2)
        }
    })
}

#[cold]
#[inline(never)]
fn handle_top_level_error(
    err: anyhow::Error,
    proc_started: std::time::Instant,
) -> u8 {
    for cause in err.chain() {
        if let Some(ioerr) = cause.downcast_ref::<std::io::Error>()
            && ioerr.kind() == std::io::ErrorKind::BrokenPipe
        {
            if messages::is_gnu_grep_compat()
                && messages::sigpipe_was_ignored()
            {
                messages::eprint_gnu_stdout_write_error(ioerr);
                telemetry::emit_telemetry_on_exit(proc_started, 2);
                return 2;
            }
            telemetry::emit_telemetry_on_exit(proc_started, 0);
            messages::exit_broken_pipe();
        }
    }
    let raw_rendered =
        messages::strip_gnu_os_error_noise(format!("{:#}", err));
    let stderr_tty = std::io::IsTerminal::is_terminal(&std::io::stderr());
    let rendered = if stderr_tty {
        raw_rendered
            .split('\n')
            .map(messages::sanitize_display_str)
            .collect::<Vec<_>>()
            .join("\n")
    } else {
        raw_rendered
    };
    let invoked_as_rg = std::env::args_os()
        .next()
        .and_then(|a| {
            std::path::Path::new(&a)
                .file_name()
                .map(|n| n == "rg" || n == "rg.exe")
        })
        .unwrap_or(false);
    let show_hint = stderr_tty
        || proc_shared::env_bool_flag("ZRG_FORCE_HINTS") == Some(true);
    if show_hint
        && !messages::is_gnu_grep_compat()
        && !invoked_as_rg
        && (rendered.contains("regex parse error")
            || rendered.contains("PCRE2: error compiling pattern"))
    {
        eprintln_locked!(
            "{rendered}\nzrg hint: pass -F (--fixed-strings) to search literal code or punctuation \
             without escaping."
        );
    } else {
        eprintln_locked!("{rendered}");
    }
    2
}

fn main() -> ExitCode {
    std::hint::black_box(&ZRG_CORE_BINARY_MARKER);
    #[cfg(feature = "pcre2")]
    std::hint::black_box(&ZRG_PCRE2_ASCII_BSD_MARKER);
    let proc_started = std::time::Instant::now();
    {
        let mut raw = std::env::args_os();
        let _ = raw.next();
        if let Some(first) = raw.next()
            && let Some(code) =
                try_dispatch_early_cli(&first, raw, proc_started)
        {
            return code;
        }
    }
    let exit_u8 = match run(flags::parse()) {
        Ok(code) => code,
        Err(err) => handle_top_level_error(err, proc_started),
    };
    telemetry::emit_telemetry_on_exit(proc_started, exit_u8);
    self_update::maybe_spawn_background_autoupdate();
    if SAW_BROKEN_PIPE.load(std::sync::atomic::Ordering::Relaxed)
        && messages::is_gnu_grep_compat()
    {
        messages::exit_broken_pipe();
    }
    ExitCode::from(exit_u8)
}

fn run(result: crate::flags::ParseResult<HiArgs>) -> anyhow::Result<u8> {
    use crate::flags::{GenerateMode, Mode, ParseResult};

    let args = match result {
        ParseResult::Err(err) => return Err(err),
        ParseResult::Special(mode) => {
            telemetry::mark_skip();
            return special(mode);
        }
        ParseResult::Ok(args) => args,
    };
    // `zrg-grep-shim` passes `--hidden` iff `-r`/`-R` is active; when `--hidden` is off,
    // multi-operand `grep pat f1 f2` is non-recursive and must stream in exact CLI order.
    let gnu_non_recursive = !args.hidden();
    let force_gnu_seq = messages::is_gnu_grep_compat() && {
        let r = args.raw_cli_paths();
        r.len() > 1
            && (gnu_non_recursive
                || args.quit_after_match()
                || r.iter().any(|p| {
                    p == std::path::Path::new("-")
                        || p == std::path::Path::new(".")
                        || p == std::path::Path::new("./")
                })
                || (0..r.len()).any(|i| {
                    (0..r.len()).any(|j| {
                        i != j
                            && (r[i] == r[j]
                                || r[i].starts_with(&r[j])
                                || r[j].starts_with(&r[i]))
                    })
                }))
    };
    let matched = match args.mode() {
        Mode::Search(_) if !args.matches_possible() => {
            telemetry::record_engine_path(telemetry::PATH_SINGLE_OR_SEQ);
            false
        }
        Mode::Search(mode) if args.threads() == 1 || force_gnu_seq => {
            telemetry::record_engine_path(if args.is_explicit_files_only() {
                telemetry::PATH_SINGLE_OR_SEQ
            } else {
                telemetry::PATH_WALK_PARALLEL
            });
            search(&args, mode)?
        }
        Mode::Search(mode) => {
            telemetry::record_engine_path(telemetry::PATH_WALK_PARALLEL);
            search_parallel(&args, mode)?
        }
        Mode::Files if args.threads() == 1 => {
            telemetry::record_engine_path(telemetry::PATH_FILES_LISTING);
            files(&args)?
        }
        Mode::Files => {
            telemetry::record_engine_path(telemetry::PATH_FILES_LISTING);
            files_parallel(&args)?
        }
        Mode::Types => {
            telemetry::mark_skip();
            return types(&args);
        }
        Mode::Generate(g) => {
            telemetry::mark_skip();
            let out = match g {
                GenerateMode::Man => flags::generate_man_page(),
                GenerateMode::CompleteBash => flags::generate_complete_bash(),
                GenerateMode::CompleteZsh => flags::generate_complete_zsh(),
                GenerateMode::CompleteFish => flags::generate_complete_fish(),
                GenerateMode::CompleteNushell => {
                    flags::generate_complete_nushell()
                }
                GenerateMode::CompletePowerShell => {
                    flags::generate_complete_powershell()
                }
            };
            write_stdout_str(out.trim_end(), true)?;
            return Ok(0);
        }
        Mode::ZrgStatus => {
            telemetry::mark_skip();
            let target =
                args.first_target_dir().or_else(|| args.cwd_for_status());
            let msg = trigram_index::status_report(target.as_deref())?;
            let mut out = std::io::stdout().lock();
            write!(out, "{msg}\n{}", telemetry::render_telemetry_report())?;
            out.flush()?;
            return Ok(0);
        }
        Mode::ZrgWarm => {
            telemetry::mark_skip();
            let msg = trigram_index::warm_roots_report(
                &args.all_target_dirs(),
                args.intra_file_threads(),
            )?;
            write_stdout_str(&msg, false)?;
            return Ok(0);
        }
    };
    Ok(if matched && (args.quiet() || !messages::errored()) {
        0
    } else if messages::errored() {
        2
    } else {
        1
    })
}

fn maybe_spawn_auto_index(
    resolve_roots: impl FnOnce() -> Option<Vec<(PathBuf, PathBuf)>>,
    files_count: usize,
    bytes_est: u64,
    started_at: std::time::Instant,
) {
    let elapsed_ms = started_at.elapsed().as_millis();
    if elapsed_ms < trigram_index::AUTO_INDEX_MIN_MILLIS {
        return;
    }
    if files_count >= trigram_index::AUTO_INDEX_MIN_FILES
        || bytes_est >= trigram_index::AUTO_INDEX_MIN_BYTES
    {
        if let Some(roots) = resolve_roots() {
            trigram_index::spawn_auto_index_for_roots(&roots);
        }
    } else if elapsed_ms >= trigram_index::AUTO_INDEX_SLOW_WALK_MILLIS
        && let Some(roots) = resolve_roots()
    {
        trigram_index::spawn_auto_index_for_real_git_roots(&roots);
    }
}

#[cfg_attr(target_os = "linux", unsafe(link_section = ".text.hot.zrg_search"))]
#[inline(never)]
fn search(args: &HiArgs, mode: SearchMode) -> anyhow::Result<bool> {
    if !args.is_explicit_files_only()
        && let Some(matched) = trigram_index::try_search_indexed(args, mode)?
    {
        return Ok(matched);
    }

    let started_at = std::time::Instant::now();
    let haystack_builder = args.haystack_builder();
    let gnu_stream_order =
        messages::is_gnu_grep_compat() && args.sort_mode().is_none();
    let track_auto_index = !args.is_explicit_files_only()
        && trigram_index::AUTO_INDEX_MIN_FILES < usize::MAX
        && args.eligible_index_targets().is_some();

    let (mut matched, mut searched, mut files_count, mut bytes_est) =
        (false, false, 0usize, 0u64);
    let mut stats = args.stats();
    let mut searcher = args.search_worker(
        args.matcher()?,
        args.searcher()?,
        args.printer(mode, args.stdout()),
    )?;

    let mut search_one = |searcher: &mut crate::search::SearchWorker<
        grep::cli::StandardStream,
    >,
                          haystack: crate::haystack::Haystack|
     -> bool {
        searched = true;
        files_count += 1;
        let need_sample = track_auto_index
            && files_count < trigram_index::AUTO_INDEX_MIN_FILES
            && bytes_est < trigram_index::AUTO_INDEX_MIN_BYTES;
        let res = parallel_file::search_haystack(
            args,
            mode,
            &haystack,
            searcher,
            need_sample.then_some(&mut bytes_est),
        );
        let search_result = match res {
            Ok(r) => r,
            Err(err) if err.kind() == std::io::ErrorKind::BrokenPipe => {
                note_broken_pipe();
                return true;
            }
            Err(err) => {
                if searcher.printer().get_mut().take_write_error_flag() {
                    handle_stdout_error(err, Some(haystack.path()));
                    return true;
                }
                if gnu_stream_order {
                    if let Err(ferr) =
                        std::io::Write::flush(searcher.printer().get_mut())
                    {
                        let _ = searcher
                            .printer()
                            .get_mut()
                            .take_write_error_flag();
                        handle_stdout_error(ferr, None);
                        return true;
                    }
                }
                err_message!(
                    "{}: {}",
                    messages::stderr_path(haystack.path()).display(),
                    err
                );
                return false;
            }
        };
        matched = matched || search_result.has_match();
        if let Some(ref mut stats) = stats {
            *stats += search_result.stats().unwrap();
        }
        matched && args.quit_after_match()
    };

    if let Some(entries) = args
        .can_search_explicit_direct()
        .then(|| args.explicit_dir_entries())
        .flatten()
    {
        for result in entries {
            if gnu_stream_order
                && result.is_err()
                && let Err(ferr) =
                    std::io::Write::flush(searcher.printer().get_mut())
            {
                let _ = searcher.printer().get_mut().take_write_error_flag();
                handle_stdout_error(ferr, None);
                break;
            }
            if let Some(haystack) = haystack_builder.build_from_result(result)
                && search_one(&mut searcher, haystack)
            {
                break;
            }
        }
    } else if gnu_stream_order {
        for result in args.walk_builder()?.build() {
            if result.is_err()
                && let Err(ferr) =
                    std::io::Write::flush(searcher.printer().get_mut())
            {
                let _ = searcher.printer().get_mut().take_write_error_flag();
                handle_stdout_error(ferr, None);
                break;
            }
            if let Some(haystack) = haystack_builder.build_from_result(result)
                && search_one(&mut searcher, haystack)
            {
                break;
            }
        }
    } else {
        let unsorted = args
            .walk_builder()?
            .build()
            .filter_map(|r| haystack_builder.build_from_result(r));
        for haystack in args.sort(unsorted) {
            if search_one(&mut searcher, haystack) {
                break;
            }
        }
    }
    if args.has_implicit_path() && !searched {
        eprint_nothing_searched();
    }
    if let Some(ref stats) = stats
        && let Err(err) =
            print_stats(mode, stats, started_at, searcher.printer().get_mut())
    {
        let _ = searcher.printer().get_mut().take_write_error_flag();
        handle_stdout_error(err, None);
    }
    if let Err(err) = std::io::Write::flush(searcher.printer().get_mut()) {
        let _ = searcher.printer().get_mut().take_write_error_flag();
        handle_stdout_error(err, None);
    }
    maybe_spawn_auto_index(
        || args.eligible_index_roots(),
        files_count,
        bytes_est,
        started_at,
    );
    Ok(matched)
}

#[cfg_attr(target_os = "linux", unsafe(link_section = ".text.hot.zrg_search"))]
#[inline(never)]
fn search_parallel(args: &HiArgs, mode: SearchMode) -> anyhow::Result<bool> {
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    if let Some(matched) = trigram_index::try_search_indexed(args, mode)? {
        return Ok(matched);
    }

    let started_at = std::time::Instant::now();
    let haystack_builder = args.haystack_builder();
    let bufwtr = args.buffer_writer();
    let stats = args.stats().map(std::sync::Mutex::new);
    let matched = AtomicBool::new(false);
    let searched = AtomicBool::new(false);
    let files_count = AtomicUsize::new(0);
    let bytes_est = std::sync::atomic::AtomicU64::new(0);
    let need_auto_index_check = trigram_index::AUTO_INDEX_MIN_FILES
        < usize::MAX
        && args.eligible_index_targets().is_some();

    enum GnuOrderedItem {
        Stdout(termcolor::Buffer),
        Stderr(String),
    }

    let can_batch_writes = args.can_batch_buffer_writes();
    let gnu_det_order = messages::is_gnu_grep_compat() && can_batch_writes;
    let gnu_ordered_chunks: Option<
        std::sync::Mutex<Vec<(usize, Vec<u8>, usize, GnuOrderedItem)>>,
    > = gnu_det_order.then(|| std::sync::Mutex::new(Vec::new()));
    let gnu_seq = AtomicUsize::new(0);
    let cli_roots = args.raw_cli_paths();
    let gnu_rank_key = |hp: &std::path::Path| -> (usize, Vec<u8>) {
        let rank = cli_roots
            .iter()
            .position(|r| {
                r == std::path::Path::new(".")
                    || r == std::path::Path::new("./")
                    || hp == r
                    || hp.starts_with(r)
            })
            .unwrap_or(usize::MAX);
        (rank, hp.as_os_str().as_encoded_bytes().to_vec())
    };
    let quit_flag = AtomicBool::new(false);

    let mut searcher = args.search_worker(
        args.matcher()?,
        args.searcher()?,
        args.printer(mode, bufwtr.buffer()),
    )?;
    args.walk_builder()?.build_parallel().run(|| {
        let (bufwtr, stats, matched, searched) =
            (&bufwtr, &stats, &matched, &searched);
        let (files_count, bytes_est, quit_flag, haystack_builder) =
            (&files_count, &bytes_est, &quit_flag, &haystack_builder);
        let (gnu_ordered_chunks, gnu_seq) = (&gnu_ordered_chunks, &gnu_seq);

        struct WorkerFlushGuard<'a> {
            searcher: crate::search::SearchWorker<termcolor::Buffer>,
            bufwtr: &'a termcolor::BufferWriter,
            files_count: &'a AtomicUsize,
            bytes_est: &'a std::sync::atomic::AtomicU64,
            local_files: usize,
            local_bytes: u64,
            gnu_det_order: bool,
        }
        impl Drop for WorkerFlushGuard<'_> {
            fn drop(&mut self) {
                if self.local_files > 0 {
                    self.files_count
                        .fetch_add(self.local_files, Ordering::Relaxed);
                }
                if self.local_bytes > 0 {
                    self.bytes_est
                        .fetch_add(self.local_bytes, Ordering::Relaxed);
                }
                if !self.gnu_det_order
                    && let Err(err) = search::flush_buffer_writer(
                        self.bufwtr,
                        self.searcher.printer().get_mut(),
                    )
                {
                    handle_stdout_error(err, None);
                }
            }
        }

        let mut guard = WorkerFlushGuard {
            searcher: searcher.clone(),
            bufwtr,
            files_count,
            bytes_est,
            local_files: 0,
            local_bytes: 0,
            gnu_det_order,
        };
        let mut local_searched = false;

        Box::new(move |result| {
            if quit_flag.load(Ordering::Relaxed) {
                return WalkState::Quit;
            }
            let haystack = match result {
                Ok(dent) => match haystack_builder.build_from_result(Ok(dent))
                {
                    Some(haystack) => haystack,
                    None => return WalkState::Continue,
                },
                Err(err) => {
                    if haystack::gnu_file_globs_skip_error(&err) {
                        return WalkState::Continue;
                    }
                    if let Some(ref ordered_vec) = *gnu_ordered_chunks {
                        let (rank, key_bytes) =
                            messages::extract_ignore_error_path(&err)
                                .map_or_else(
                                    || (usize::MAX, Vec::new()),
                                    gnu_rank_key,
                                );
                        let (is_hard, maybe_line) =
                            messages::format_gnu_walk_error(err);
                        if is_hard {
                            messages::set_errored();
                        }
                        if let Some(line) = maybe_line {
                            let seq = gnu_seq.fetch_add(1, Ordering::Relaxed);
                            ordered_vec.lock().unwrap().push((
                                rank,
                                key_bytes,
                                seq,
                                GnuOrderedItem::Stderr(line),
                            ));
                        }
                    } else {
                        let _ = haystack_builder.build_from_result(Err(err));
                    }
                    return WalkState::Continue;
                }
            };
            if !local_searched {
                searched.store(true, Ordering::Relaxed);
                local_searched = true;
            }
            if need_auto_index_check {
                guard.local_files += 1;
                if guard.local_files < trigram_index::AUTO_INDEX_MIN_FILES
                    && guard.local_bytes < trigram_index::AUTO_INDEX_MIN_BYTES
                    && files_count.load(Ordering::Relaxed)
                        < trigram_index::AUTO_INDEX_MIN_FILES
                {
                    guard.local_bytes = guard.local_bytes.saturating_add(
                        std::fs::symlink_metadata(haystack.path())
                            .map_or(0, |m| m.len()),
                    );
                }
                if guard.local_files >= 64 {
                    files_count
                        .fetch_add(guard.local_files, Ordering::Relaxed);
                    guard.local_files = 0;
                }
            }
            if !can_batch_writes {
                guard.searcher.printer().get_mut().clear();
            }
            let mut search_err_line: Option<String> = None;
            match guard.searcher.search(&haystack) {
                Ok(search_result) => {
                    if search_result.has_match() {
                        matched.store(true, Ordering::Relaxed);
                    }
                    if let Some(ref locked_stats) = *stats {
                        *locked_stats.lock().unwrap() +=
                            search_result.stats().unwrap();
                    }
                }
                Err(err) => {
                    if gnu_ordered_chunks.is_some() {
                        messages::set_errored();
                        if messages::messages() {
                            let body =
                                messages::strip_gnu_os_error_noise(format!(
                                    "{}: {}",
                                    messages::stderr_path(haystack.path())
                                        .display(),
                                    err
                                ));
                            search_err_line = Some(format!(
                                "{}: {body}",
                                messages::diag_prog_prefix()
                            ));
                        }
                    } else {
                        err_message!(
                            "{}: {}",
                            messages::stderr_path(haystack.path()).display(),
                            err
                        );
                    }
                }
            }
            let cur_len = guard.searcher.printer().get_mut().as_slice().len();
            if let Some(ref ordered_vec) = *gnu_ordered_chunks {
                if cur_len > 0 || search_err_line.is_some() {
                    let (rank, key_bytes) = gnu_rank_key(haystack.path());
                    let mut locked = ordered_vec.lock().unwrap();
                    if cur_len > 0 {
                        let mut out_buf = bufwtr.buffer();
                        std::mem::swap(
                            guard.searcher.printer().get_mut(),
                            &mut out_buf,
                        );
                        let seq = gnu_seq.fetch_add(1, Ordering::Relaxed);
                        locked.push((
                            rank,
                            key_bytes.clone(),
                            seq,
                            GnuOrderedItem::Stdout(out_buf),
                        ));
                    }
                    if let Some(err_line) = search_err_line {
                        let seq = gnu_seq.fetch_add(1, Ordering::Relaxed);
                        locked.push((
                            rank,
                            key_bytes,
                            seq,
                            GnuOrderedItem::Stderr(err_line),
                        ));
                    }
                }
            } else if cur_len > 0
                && (!can_batch_writes || cur_len >= search::BATCH_FLUSH_BYTES)
            {
                if let Err(err) = search::flush_buffer_writer(
                    bufwtr,
                    guard.searcher.printer().get_mut(),
                ) {
                    let stop_walk = err.kind()
                        == std::io::ErrorKind::BrokenPipe
                        || messages::is_gnu_grep_compat();
                    handle_stdout_error(err, Some(haystack.path()));
                    if stop_walk {
                        quit_flag.store(true, Ordering::Relaxed);
                        return WalkState::Quit;
                    }
                }
            }
            if args.quit_after_match() && matched.load(Ordering::Relaxed) {
                WalkState::Quit
            } else {
                WalkState::Continue
            }
        })
    });
    if let Some(ordered_vec) = gnu_ordered_chunks {
        let mut items = ordered_vec.into_inner().unwrap();
        items.sort_by(|a, b| {
            a.0.cmp(&b.0)
                .then_with(|| a.1.cmp(&b.1))
                .then_with(|| a.2.cmp(&b.2))
        });
        let mut stdout_failed = false;
        for (_, _, _, item) in items {
            match item {
                GnuOrderedItem::Stdout(buf) => {
                    if !stdout_failed && let Err(err) = bufwtr.print(&buf) {
                        let is_pipe =
                            err.kind() == std::io::ErrorKind::BrokenPipe;
                        handle_stdout_error(err, None);
                        stdout_failed = true;
                        if is_pipe {
                            break;
                        }
                    }
                }
                GnuOrderedItem::Stderr(line) => {
                    messages::emit_prebuilt_stderr_line(&line)
                }
            }
        }
    }
    if args.has_implicit_path() && !searched.load(Ordering::SeqCst) {
        eprint_nothing_searched();
    }
    if let Some(ref locked_stats) = stats {
        let stats = locked_stats.lock().unwrap();
        let mut wtr = searcher.printer().get_mut();
        let _ = print_stats(mode, &stats, started_at, &mut wtr);
        if let Err(err) = bufwtr.print(&mut wtr) {
            handle_stdout_error(err, None);
        }
    }
    maybe_spawn_auto_index(
        || args.eligible_index_roots(),
        files_count.load(Ordering::Relaxed),
        bytes_est.load(Ordering::Relaxed),
        started_at,
    );
    Ok(matched.load(Ordering::SeqCst))
}

fn wrap_walkdir_io_err(
    err: ignore::Error,
    cur_path: Option<&std::path::Path>,
) -> ignore::Error {
    match err {
        ignore::Error::WithDepth { depth, err } => ignore::Error::WithDepth {
            depth,
            err: Box::new(wrap_walkdir_io_err(*err, cur_path)),
        },
        ignore::Error::WithLineNumber { line, err } => {
            ignore::Error::WithLineNumber {
                line,
                err: Box::new(wrap_walkdir_io_err(*err, cur_path)),
            }
        }
        ignore::Error::Partial(errs) => ignore::Error::Partial(
            errs.into_iter()
                .map(|e| wrap_walkdir_io_err(e, cur_path))
                .collect(),
        ),
        ignore::Error::WithPath { path, err } => {
            let inner = wrap_walkdir_io_err(*err, Some(path.as_path()));
            ignore::Error::WithPath { path, err: Box::new(inner) }
        }
        ignore::Error::Io(ioe) => {
            let Some(p) = cur_path else { return ignore::Error::Io(ioe) };
            let p_disp = if std::io::IsTerminal::is_terminal(&std::io::stderr())
            {
                crate::messages::sanitize_display_path(p)
            } else {
                p.display().to_string()
            };
            ignore::Error::Io(std::io::Error::new(
                ioe.kind(),
                format!("IO error for operation on {p_disp}: {ioe}"),
            ))
        }
        other => other,
    }
}

fn emit_files_seq<I>(
    args: &HiArgs,
    started_at: std::time::Instant,
    iter: I,
) -> anyhow::Result<bool>
where
    I: IntoIterator<Item = crate::haystack::Haystack>,
{
    let (mut matched, mut files_count) = (false, 0usize);
    let mut path_printer = args.path_printer_builder().build(args.stdout());
    for haystack in iter {
        matched = true;
        files_count += 1;
        if args.quit_after_match() {
            break;
        }
        if let Err(err) = path_printer.write(haystack.path()) {
            let _ = path_printer.get_mut().take_write_error_flag();
            if err.kind() == std::io::ErrorKind::BrokenPipe {
                note_broken_pipe();
                break;
            }
            return Err(err.into());
        }
    }
    if let Err(err) = std::io::Write::flush(path_printer.get_mut()) {
        let _ = path_printer.get_mut().take_write_error_flag();
        if err.kind() == std::io::ErrorKind::BrokenPipe {
            note_broken_pipe();
        } else {
            return Err(err.into());
        }
    }
    maybe_spawn_auto_index(
        || args.eligible_files_index_roots(),
        files_count,
        0,
        started_at,
    );
    Ok(matched)
}

#[cfg_attr(
    target_os = "linux",
    unsafe(link_section = ".text.unlikely.zrg_files")
)]
#[inline(never)]
fn files(args: &HiArgs) -> anyhow::Result<bool> {
    if let Some(matched) = trigram_index::try_files_indexed(args)? {
        return Ok(matched);
    }

    let started_at = std::time::Instant::now();
    let haystack_builder = args.haystack_builder();

    if args.can_parallel_sorted_files()
        && let Some((kind, reverse)) = args.sort_mode()
    {
        type Item = (crate::haystack::Haystack, Option<std::time::SystemTime>);
        let chunks_mu: std::sync::Mutex<Vec<Vec<Item>>> =
            std::sync::Mutex::new(Vec::new());
        args.walk_builder_parallel_files()?.build_parallel().run(|| {
            let (haystack_builder, sink) = (&haystack_builder, &chunks_mu);
            struct LocalCollector<'a> {
                items: Vec<Item>,
                sink: &'a std::sync::Mutex<Vec<Vec<Item>>>,
            }
            impl Drop for LocalCollector<'_> {
                fn drop(&mut self) {
                    if !self.items.is_empty() {
                        self.sink
                            .lock()
                            .unwrap()
                            .push(std::mem::take(&mut self.items));
                    }
                }
            }
            let mut local =
                LocalCollector { items: Vec::with_capacity(256), sink };
            Box::new(move |result| {
                let is_path = matches!(kind, crate::flags::SortModeKind::Path);
                let ts = if is_path {
                    None
                } else {
                    result.as_ref().ok().and_then(|d| {
                        d.metadata().ok().and_then(|m| {
                            crate::flags::extract_sort_timestamp(&m, kind).ok()
                        })
                    })
                };
                let normalized =
                    result.map_err(|e| wrap_walkdir_io_err(e, None));
                if let Some(haystack) =
                    haystack_builder.build_from_result(normalized)
                {
                    local.items.push((haystack, ts));
                }
                WalkState::Continue
            })
        });

        let chunks = chunks_mu.into_inner().unwrap();
        let mut all = Vec::with_capacity(chunks.iter().map(Vec::len).sum());
        for c in chunks {
            all.extend(c);
        }
        if matches!(kind, crate::flags::SortModeKind::Path) {
            all.sort_unstable_by(|(a, _), (b, _)| {
                if reverse {
                    b.path().cmp(a.path())
                } else {
                    a.path().cmp(b.path())
                }
            });
        } else {
            all.sort_unstable_by(|(a, t1), (b, t2)| {
                crate::flags::cmp_optional_time(
                    t1,
                    a.path(),
                    t2,
                    b.path(),
                    reverse,
                )
            });
        }
        return emit_files_seq(
            args,
            started_at,
            all.into_iter().map(|(h, _)| h),
        );
    }

    let unsorted = args
        .walk_builder()?
        .build()
        .filter_map(|r| haystack_builder.build_from_result(r));
    emit_files_seq(args, started_at, args.sort(unsorted))
}

fn record_files_io_err(
    err: std::io::Error,
    slot: &std::sync::Mutex<Option<std::io::Error>>,
) {
    if err.kind() == std::io::ErrorKind::BrokenPipe {
        note_broken_pipe();
    } else {
        let mut g = slot.lock().unwrap();
        if g.is_none() {
            *g = Some(err);
        }
    }
}

#[cfg_attr(
    target_os = "linux",
    unsafe(link_section = ".text.unlikely.zrg_files")
)]
#[inline(never)]
fn files_parallel(args: &HiArgs) -> anyhow::Result<bool> {
    use std::sync::{
        Mutex,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    };

    if let Some(matched) = trigram_index::try_files_indexed(args)? {
        return Ok(matched);
    }

    let started_at = std::time::Instant::now();
    let haystack_builder = args.haystack_builder();
    let bufwtr = args.buffer_writer();
    let pp_builder = args.path_printer_builder();
    let can_batch = args.can_batch_buffer_writes();
    let matched = AtomicBool::new(false);
    let files_count = AtomicUsize::new(0);
    let quit_flag = AtomicBool::new(false);
    let fatal_err: Mutex<Option<std::io::Error>> = Mutex::new(None);

    args.walk_builder()?.build_parallel().run(|| {
        let (haystack_builder, bufwtr, matched) =
            (&haystack_builder, &bufwtr, &matched);
        let (files_count, quit_flag, fatal_err) =
            (&files_count, &quit_flag, &fatal_err);

        struct FilesFlushGuard<'a> {
            pp: grep::printer::PathPrinter<termcolor::Buffer>,
            bufwtr: &'a termcolor::BufferWriter,
            fatal_err: &'a Mutex<Option<std::io::Error>>,
            files_count: &'a AtomicUsize,
            local_files: usize,
        }
        impl Drop for FilesFlushGuard<'_> {
            fn drop(&mut self) {
                if self.local_files > 0 {
                    self.files_count
                        .fetch_add(self.local_files, Ordering::Relaxed);
                }
                if let Err(err) =
                    search::flush_buffer_writer(self.bufwtr, self.pp.get_mut())
                {
                    record_files_io_err(err, self.fatal_err);
                }
            }
        }

        let mut local_matched = false;
        let mut guard = FilesFlushGuard {
            pp: pp_builder.build(bufwtr.buffer()),
            bufwtr,
            fatal_err,
            files_count,
            local_files: 0,
        };

        Box::new(move |result| {
            if quit_flag.load(Ordering::Relaxed) {
                return WalkState::Quit;
            }
            let Some(haystack) = haystack_builder.build_from_result(result)
            else {
                return WalkState::Continue;
            };
            guard.local_files += 1;
            if guard.local_files >= 64 {
                files_count.fetch_add(guard.local_files, Ordering::Relaxed);
                guard.local_files = 0;
            }
            if !local_matched {
                matched.store(true, Ordering::Relaxed);
                local_matched = true;
            }
            if args.quit_after_match() {
                quit_flag.store(true, Ordering::Relaxed);
                return WalkState::Quit;
            }
            if let Err(err) = guard.pp.write(haystack.path()) {
                record_files_io_err(err, fatal_err);
                quit_flag.store(true, Ordering::Relaxed);
                return WalkState::Quit;
            }
            let cur_len = guard.pp.get_mut().as_slice().len();
            if !can_batch || cur_len >= search::BATCH_FLUSH_BYTES {
                if let Err(err) =
                    search::flush_buffer_writer(bufwtr, guard.pp.get_mut())
                {
                    record_files_io_err(err, fatal_err);
                    quit_flag.store(true, Ordering::Relaxed);
                    return WalkState::Quit;
                }
            }
            WalkState::Continue
        })
    });
    if let Some(err) = fatal_err.into_inner().unwrap() {
        return Err(err.into());
    }
    maybe_spawn_auto_index(
        || args.eligible_files_index_roots(),
        files_count.load(Ordering::Relaxed),
        0,
        started_at,
    );
    Ok(matched.load(Ordering::Relaxed))
}

#[cold]
#[inline(never)]
fn types(args: &HiArgs) -> anyhow::Result<u8> {
    let mut count = 0;
    let mut stdout = args.stdout();
    for def in args.types().definitions() {
        count += 1;
        stdout.write_all(def.name().as_bytes())?;
        stdout.write_all(b": ")?;
        for (i, glob) in def.globs().iter().enumerate() {
            if i > 0 {
                stdout.write_all(b", ")?;
            }
            stdout.write_all(glob.as_bytes())?;
        }
        stdout.write_all(b"\n")?;
    }
    stdout.flush()?;
    Ok(if count == 0 { 1 } else { 0 })
}

#[cold]
#[inline(never)]
fn special(mode: SpecialMode) -> anyhow::Result<u8> {
    let mut exit = 0u8;
    let output = match mode {
        SpecialMode::HelpShort => flags::generate_help_short(),
        SpecialMode::HelpLong => flags::generate_help_long(),
        SpecialMode::VersionShort => flags::generate_version_short(),
        SpecialMode::VersionLong => flags::generate_version_long(),
        SpecialMode::VersionPCRE2 => {
            let (output, available) = flags::generate_version_pcre2();
            if !available {
                exit = 1;
            }
            output
        }
        SpecialMode::ZrgClearCache => trigram_index::clear_cache()?,
        SpecialMode::ZrgDoctor => doctor::render_doctor_report()?,
        SpecialMode::ZrgGain => telemetry::render_gain_report(false),
        SpecialMode::ZrgGainJson => telemetry::render_gain_report(true),
        SpecialMode::ZrgAuditAgents
        | SpecialMode::ZrgUnwireAgents
        | SpecialMode::ZrgBench
        | SpecialMode::ZrgVerify
        | SpecialMode::ZrgUpdate => {
            let (out, code) = run_agent_tool_special(mode, None)?;
            exit = code;
            out
        }
        SpecialMode::ZrgTelemetry(t) => {
            telemetry::set_telemetry_mode(t.as_str())?
        }
        SpecialMode::ZrgAutoUpdate(m) => {
            self_update::set_autoupdate_mode(m.as_str())?
        }
    };
    if !output.is_empty() {
        write_stdout_str(output.trim_end(), true)?;
    }
    Ok(exit)
}

pub(crate) fn eprint_nothing_searched() {
    err_message!(
        "No files were searched, which means ripgrep probably \
         applied a filter you didn't expect.\n\
         Running with --debug will show why files are being skipped."
    );
}

fn print_stats<W: Write>(
    mode: SearchMode,
    stats: &grep::printer::Stats,
    started: std::time::Instant,
    mut wtr: W,
) -> std::io::Result<()> {
    let elapsed = std::time::Instant::now().duration_since(started);
    if matches!(mode, SearchMode::JSON) {
        serde_json::to_writer(
            &mut wtr,
            &serde_json::json!({
                "type": "summary",
                "data": {
                    "stats": stats,
                    "elapsed_total": {
                        "secs": elapsed.as_secs(),
                        "nanos": elapsed.subsec_nanos(),
                        "human": format!("{:0.6}s", elapsed.as_secs_f64()),
                    },
                }
            }),
        )?;
        writeln!(wtr)
    } else {
        write!(
            wtr,
            "\n{} matches\n{} matched lines\n{} files contained matches\n{} files searched\n\
             {} bytes printed\n{} bytes searched\n{:0.6} seconds spent searching\n\
             {:0.6} seconds total\n",
            stats.matches(),
            stats.matched_lines(),
            stats.searches_with_match(),
            stats.searches(),
            stats.bytes_printed(),
            stats.bytes_searched(),
            stats.elapsed().as_secs_f64(),
            elapsed.as_secs_f64(),
        )
    }
}
