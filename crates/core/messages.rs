/*!
This module defines some macros and some light shared mutable state.

This state is responsible for keeping track of whether we should emit certain
kinds of messages to the user (such as errors) that are distinct from the
standard "debug" or "trace" log messages. This state is specifically set at
startup time when CLI arguments are parsed and then never changed.

The other state tracked here is whether ripgrep experienced an error
condition. Aside from errors associated with invalid CLI arguments, ripgrep
generally does not abort when an error occurs (e.g., if reading a file failed).
But when an error does occur, it will alter ripgrep's exit status. Thus, when
an error message is emitted via `err_message`, then a global flag is toggled
indicating that at least one error occurred. When ripgrep exits, this flag is
consulted to determine what the exit status ought to be.
*/

use std::{
    borrow::Cow,
    io::{IsTerminal, Write},
    path::{Path, PathBuf},
    sync::{
        OnceLock,
        atomic::{AtomicBool, Ordering},
    },
};

use bstr::{ByteSlice, ByteVec};

/// When false, "messages" will not be printed.
static MESSAGES: AtomicBool = AtomicBool::new(false);
/// When false, "messages" related to ignore rules will not be printed.
static IGNORE_MESSAGES: AtomicBool = AtomicBool::new(false);
/// Flipped to true when an error message is printed.
static ERRORED: AtomicBool = AtomicBool::new(false);

pub(crate) fn is_gnu_grep_compat() -> bool {
    static COMPAT: OnceLock<bool> = OnceLock::new();
    *COMPAT.get_or_init(|| {
        std::env::var_os("ZRG_GNU_GREP_COMPAT").is_some_and(|v| v == "1")
    })
}

pub(crate) fn ensure_gnu_locales() {
    #[cfg(unix)]
    if is_gnu_grep_compat() {
        static LOCALE_INIT: std::sync::Once = std::sync::Once::new();
        LOCALE_INIT.call_once(|| unsafe {
            let empty = c"".as_ptr();
            let _ = libc::setlocale(libc::LC_CTYPE, empty);
            let _ = libc::setlocale(libc::LC_COLLATE, empty);
            let _ = libc::setlocale(libc::LC_MESSAGES, empty);
        });
    }
}

#[cfg(all(unix, target_env = "gnu"))]
fn gnu_gettext(msgid: &'static std::ffi::CStr) -> Cow<'static, str> {
    unsafe extern "C" {
        fn dgettext(
            domainname: *const libc::c_char,
            msgid: *const libc::c_char,
        ) -> *mut libc::c_char;
    }
    if !is_gnu_grep_compat() {
        return msgid.to_string_lossy();
    }
    ensure_gnu_locales();
    unsafe {
        let ptr = dgettext(c"grep".as_ptr(), msgid.as_ptr());
        if ptr.is_null() {
            msgid.to_string_lossy()
        } else {
            Cow::Owned(
                std::ffi::CStr::from_ptr(ptr).to_string_lossy().into_owned(),
            )
        }
    }
}

#[cfg(not(all(unix, target_env = "gnu")))]
fn gnu_gettext(msgid: &'static std::ffi::CStr) -> Cow<'static, str> {
    msgid.to_string_lossy()
}

pub(crate) fn gnu_stdin_path() -> &'static Path {
    static STDIN_PATH: OnceLock<PathBuf> = OnceLock::new();
    STDIN_PATH
        .get_or_init(|| {
            PathBuf::from(gnu_gettext(c"(standard input)").into_owned())
        })
        .as_path()
}

pub(crate) fn is_gnu_implicit_cwd() -> bool {
    static IMPLICIT_CWD: OnceLock<bool> = OnceLock::new();
    *IMPLICIT_CWD.get_or_init(|| {
        is_gnu_grep_compat()
            && std::env::var_os("ZRG_GNU_IMPLICIT_CWD")
                .is_some_and(|v| v == "1")
    })
}

pub(crate) fn diag_prog_prefix() -> &'static str {
    static PREFIX: OnceLock<String> = OnceLock::new();
    PREFIX
        .get_or_init(|| {
            if is_gnu_grep_compat() {
                for key in ["ZRG_INVOKED_AS_ARGV0", "ZRG_INVOKED_AS"] {
                    if let Some(v) = std::env::var_os(key) {
                        let s = v.to_string_lossy();
                        if !s.is_empty() {
                            return s.into_owned();
                        }
                    }
                }
                "grep".to_owned()
            } else {
                "rg".to_owned()
            }
        })
        .as_str()
}

#[cfg(unix)]
static PRE_SIGPIPE_IGN: AtomicBool = AtomicBool::new(false);

#[cfg(unix)]
extern "C" fn capture_pre_rt_sigpipe() {
    unsafe {
        let mut old: libc::sigaction = std::mem::zeroed();
        if libc::sigaction(libc::SIGPIPE, std::ptr::null(), &mut old) == 0
            && old.sa_sigaction == libc::SIG_IGN
        {
            PRE_SIGPIPE_IGN.store(true, Ordering::Relaxed);
        }
    }
}

#[cfg(any(
    target_os = "linux",
    target_os = "android",
    target_os = "freebsd",
    target_os = "netbsd",
    target_os = "openbsd",
    target_os = "dragonfly",
    target_os = "solaris",
    target_os = "illumos"
))]
#[used]
#[unsafe(link_section = ".init_array")]
static PRE_RT_SIGPIPE_INIT: extern "C" fn() = capture_pre_rt_sigpipe;

#[cfg(target_vendor = "apple")]
#[used]
#[unsafe(link_section = "__DATA,__mod_init_func")]
static PRE_RT_SIGPIPE_INIT: extern "C" fn() = capture_pre_rt_sigpipe;

#[inline]
pub(crate) fn sigpipe_was_ignored() -> bool {
    #[cfg(unix)]
    {
        PRE_SIGPIPE_IGN.load(Ordering::Relaxed)
    }
    #[cfg(not(unix))]
    {
        false
    }
}

pub(crate) fn exit_broken_pipe() -> ! {
    #[cfg(unix)]
    if is_gnu_grep_compat() {
        if sigpipe_was_ignored() {
            std::process::exit(2);
        }
        unsafe {
            let _ = libc::signal(libc::SIGPIPE, libc::SIG_DFL);
            let _ = libc::raise(libc::SIGPIPE);
        }
        std::process::exit(141);
    }
    std::process::exit(0);
}

/// Lock stdout then stderr to prevent tty interleaving, exiting gracefully on `BrokenPipe`.
pub(crate) fn write_stderr_locked(
    f: impl FnOnce(&mut std::io::StderrLock<'_>) -> std::io::Result<()>,
) {
    let stdout = std::io::stdout().lock();
    let mut stderr = std::io::stderr().lock();
    if let Err(err) = f(&mut stderr) {
        if err.kind() == std::io::ErrorKind::BrokenPipe {
            exit_broken_pipe();
        }
        std::process::exit(2);
    }
    drop(stdout);
}

pub(crate) fn emit_prebuilt_stderr_line(line: &str) {
    write_stderr_locked(|stderr| writeln!(stderr, "{line}"));
}

pub(crate) fn eprint_gnu_binary_match(path: &Path) {
    let tmpl = gnu_gettext(c"%s: binary file matches");
    let p_disp = stderr_path(path).display().to_string();
    emit_prebuilt_stderr_line(&format!(
        "{}: {}",
        diag_prog_prefix(),
        tmpl.replacen("%s", &p_disp, 1)
    ));
}

pub(crate) fn eprint_gnu_stdout_write_error(err: &std::io::Error) {
    static REPORTED: AtomicBool = AtomicBool::new(false);
    set_errored();
    if !REPORTED.swap(true, Ordering::Relaxed) {
        let label = gnu_gettext(c"write error");
        let detail = strip_gnu_os_error_noise(err.to_string());
        emit_prebuilt_stderr_line(&format!(
            "{}: {label}: {detail}",
            diag_prog_prefix()
        ));
    }
}

pub(crate) fn strip_gnu_os_error_noise(mut s: String) -> String {
    if !is_gnu_grep_compat() {
        return s;
    }
    if is_gnu_implicit_cwd() && s.starts_with("./") && !s.starts_with("./:") {
        s.replace_range(..2, "");
    }
    const PCRE_PFX: &str = "PCRE2: error compiling pattern at offset ";
    if let Some(idx) = s.find(PCRE_PFX) {
        let after = &s[idx + PCRE_PFX.len()..];
        if let Some(colon_pos) = after.find(": ") {
            if after[..colon_pos].bytes().all(|b| b.is_ascii_digit()) {
                s.replace_range(idx..idx + PCRE_PFX.len() + colon_pos + 2, "");
            }
        }
    }
    if let Some(idx) = s.rfind(" (os error ") {
        let code = &s[idx + 11..s.len().saturating_sub(1)];
        if s.ends_with(')')
            && !code.is_empty()
            && code.chars().all(|c| c.is_ascii_digit() || c == '-')
        {
            s.truncate(idx);
        }
    }
    if let Some(pos) = s.find(": IO error for operation on ") {
        if let Some(rel_colon) = s[pos + 28..].find(": ") {
            s.replace_range(pos + 2..pos + 28 + rel_colon + 2, "");
        }
    } else if s.starts_with("IO error for operation on ") {
        if let Some(rel_colon) = s[26..].find(": ") {
            s.replace_range(..26 + rel_colon + 2, "");
        }
    }
    s
}

fn extract_loop_child(err: &ignore::Error) -> Option<&Path> {
    match err {
        ignore::Error::Loop { child, .. } => Some(child.as_path()),
        ignore::Error::WithDepth { err, .. }
        | ignore::Error::WithPath { err, .. }
        | ignore::Error::WithLineNumber { err, .. } => extract_loop_child(err),
        _ => None,
    }
}

pub(crate) fn extract_ignore_error_path(err: &ignore::Error) -> Option<&Path> {
    match err {
        ignore::Error::WithPath { path, .. } => Some(path.as_path()),
        ignore::Error::Loop { child, .. } => Some(child.as_path()),
        ignore::Error::WithDepth { err, .. }
        | ignore::Error::WithLineNumber { err, .. } => {
            extract_ignore_error_path(err)
        }
        _ => None,
    }
}

fn format_gnu_loop_warning_line(
    err: &ignore::Error,
) -> Option<Option<String>> {
    if !is_gnu_grep_compat() {
        return None;
    }
    let child = extract_loop_child(err)?;
    Some(messages().then(|| {
        let tmpl = gnu_gettext(c"%s: warning: recursive directory loop");
        let c_disp = stderr_path(child).display().to_string();
        format!("{}: {}", diag_prog_prefix(), tmpl.replacen("%s", &c_disp, 1))
    }))
}

pub(crate) fn format_gnu_walk_error(
    err: ignore::Error,
) -> (bool, Option<String>) {
    if let Some(line) = format_gnu_loop_warning_line(&err) {
        return (false, line);
    }
    let line = messages().then(|| {
        let body = strip_gnu_os_error_noise(format!("{}", stderr_error(err)));
        format!("{}: {body}", diag_prog_prefix())
    });
    (true, line)
}

pub(crate) fn try_emit_gnu_loop_warning(err: &ignore::Error) -> bool {
    let Some(maybe_line) = format_gnu_loop_warning_line(err) else {
        return false;
    };
    if let Some(line) = maybe_line {
        emit_prebuilt_stderr_line(&line);
    }
    true
}

/// Like eprintln, but locks stdout to prevent interleaving lines.
#[macro_export]
macro_rules! eprintln_locked {
    ($($tt:tt)*) => {{
        crate::messages::write_stderr_locked(|stderr| {
            use std::io::Write;
            write!(stderr, "{}: ", crate::messages::diag_prog_prefix())?;
            if crate::messages::is_gnu_grep_compat() {
                let msg = crate::messages::strip_gnu_os_error_noise(format!($($tt)*));
                writeln!(stderr, "{msg}")
            } else {
                writeln!(stderr, $($tt)*)
            }
        });
    }}
}

/// Emit a non-fatal error message, unless messages were disabled.
#[macro_export]
macro_rules! message {
    ($($tt:tt)*) => {
        if crate::messages::messages() {
            eprintln_locked!($($tt)*);
        }
    }
}

/// Like message, but sets ripgrep's "errored" flag, which controls the exit
/// status.
#[macro_export]
macro_rules! err_message {
    ($($tt:tt)*) => {
        crate::messages::set_errored();
        message!($($tt)*);
    }
}

/// Emit a non-fatal ignore-related error message (like a parse error), unless
/// ignore-messages were disabled.
#[macro_export]
macro_rules! ignore_message {
    ($($tt:tt)*) => {
        if crate::messages::messages() && crate::messages::ignore_messages() {
            eprintln_locked!($($tt)*);
        }
    }
}

pub(crate) fn messages() -> bool {
    MESSAGES.load(Ordering::Relaxed)
}

pub(crate) fn set_messages(yes: bool) {
    MESSAGES.store(yes, Ordering::Relaxed)
}

pub(crate) fn ignore_messages() -> bool {
    IGNORE_MESSAGES.load(Ordering::Relaxed)
}

pub(crate) fn set_ignore_messages(yes: bool) {
    IGNORE_MESSAGES.store(yes, Ordering::Relaxed)
}

pub(crate) fn errored() -> bool {
    ERRORED.load(Ordering::Relaxed)
}

pub(crate) fn set_errored() {
    ERRORED.store(true, Ordering::Relaxed);
}

/// Return `path` with control characters replaced if stderr is a terminal.
pub(crate) fn stderr_path(path: &Path) -> Cow<'_, Path> {
    let path = if is_gnu_implicit_cwd() {
        path.strip_prefix("./")
            .ok()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(path)
    } else {
        path
    };
    if !std::io::stderr().is_terminal() {
        return Cow::Borrowed(path);
    }
    escape_path(path)
}

/// Replace control characters in the paths of `err` if stderr is a terminal.
pub(crate) fn stderr_error(err: ignore::Error) -> ignore::Error {
    if !std::io::stderr().is_terminal() {
        return err;
    }
    escape_error(err)
}

/// Replace C0/C1 control characters in a path string unconditionally for
/// human-facing diagnostic reports (`--doctor`, `--zrg-status`, `--zrg-warm`).
pub(crate) fn sanitize_display_path(path: &Path) -> String {
    let bytes = Vec::from_path_lossy(path);
    match grep::printer::replace_controls(&bytes) {
        Cow::Borrowed(b) => String::from_utf8_lossy(b).into_owned(),
        Cow::Owned(out) => String::from_utf8_lossy(&out).into_owned(),
    }
}

pub(crate) fn sanitize_display_str(s: &str) -> String {
    match grep::printer::replace_controls(s.as_bytes()) {
        Cow::Borrowed(_) => s.to_owned(),
        Cow::Owned(out) => String::from_utf8_lossy(&out).into_owned(),
    }
}

fn escape_path(path: &Path) -> Cow<'_, Path> {
    let bytes = Vec::from_path_lossy(path);
    match grep::printer::replace_controls(&bytes) {
        Cow::Borrowed(_) => Cow::Borrowed(path),
        Cow::Owned(out) => Cow::Owned(out.to_path_lossy().into_owned()),
    }
}

fn escape_str(s: String) -> String {
    match grep::printer::replace_controls(s.as_bytes()) {
        Cow::Borrowed(_) => s,
        Cow::Owned(out) => String::from_utf8_lossy(&out).into_owned(),
    }
}

fn escape_error(err: ignore::Error) -> ignore::Error {
    use ignore::Error;

    let fix = |path: PathBuf| escape_path(&path).into_owned();
    let fix_err = |err: Box<Error>| Box::new(escape_error(*err));
    match err {
        Error::Partial(errs) => {
            Error::Partial(errs.into_iter().map(escape_error).collect())
        }
        Error::WithLineNumber { line, err } => {
            Error::WithLineNumber { line, err: fix_err(err) }
        }
        Error::WithPath { path, err } => {
            Error::WithPath { path: fix(path), err: fix_err(err) }
        }
        Error::WithDepth { depth, err } => {
            Error::WithDepth { depth, err: fix_err(err) }
        }
        Error::Loop { ancestor, child } => {
            Error::Loop { ancestor: fix(ancestor), child: fix(child) }
        }
        Error::Glob { glob, err } => {
            Error::Glob { glob: glob.map(escape_str), err: escape_str(err) }
        }
        Error::Io(ioe) => Error::Io(std::io::Error::new(
            ioe.kind(),
            escape_str(ioe.to_string()),
        )),
        err => err,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn escape_error_paths() {
        use ignore::Error;

        let glob = Error::Glob { glob: Some("{\x1b".into()), err: "e".into() };
        let err = Error::Partial(vec![
            Error::WithPath { path: "a\x1b[2J".into(), err: Box::new(glob) },
            Error::Loop { ancestor: "b\nc".into(), child: "d\u{9b}".into() },
        ]);
        let r = "\u{FFFD}";
        assert_eq!(
            format!(
                "a{r}[2J: error parsing glob '{{{r}': e\n\
                 File system loop found: d{r} points to an ancestor b{r}c"
            ),
            escape_error(err).to_string()
        );
        assert!(matches!(escape_path(Path::new("a é")), Cow::Borrowed(_)));
    }
}
