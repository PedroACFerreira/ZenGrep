/*!
Portable zero-dependency `grep` / `egrep` / `fgrep` accelerator shim for ZenGrep (`zrg`).

Invariants:
1. `--version` / `-V` / `--help`, interactive TTY `stdin`, `/proc|/sys|/dev`, non-recursive dirs,
   and unsupported GNU-only edge flags delegate untouched to the system `grep`; small regular
   files and seekable `stdin` execute directly in-process with zero `execvp` overhead.
2. Zero hardcoded user paths & loop immunity via `(dev, ino)`, `SHIM_BINARY_MARKER`,
   root-owned `/usr/bin/grep` fast path, and `ZRG_SHIM_DEPTH <= 2`.
*/

use std::env;
use std::ffi::{OsStr, OsString};
use std::fs;
use std::io::{Read, Write};
#[cfg(unix)]
use std::os::unix::fs::MetadataExt;
#[cfg(unix)]
use std::os::unix::process::{CommandExt, ExitStatusExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

#[rustfmt::skip]
#[path = "../../core/proc_shared.rs"]
mod proc_shared;
mod probe;
mod regex_xlate;

#[cfg(all(unix, not(target_os = "illumos"), not(target_os = "solaris")))]
use regex_xlate::ASCII_NEEDS_POSIX;
use regex_xlate::{BACKREF, DIGIT_RANGE, DOT, NEGATED, POSIX_ENGINE_MARKS, RANGE, Rendering, WIDE};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RegexFlavor {
    Bre,
    Ere,
    Fixed,
    Pcre2,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum BinaryHandling {
    #[default]
    Default,
    Text,
    WithoutMatch,
}

fn detect_prog_and_argv0() -> (&'static str, OsString) {
    let arg0 = env::args_os().next().filter(|s| !s.is_empty()).unwrap_or_else(|| "grep".into());
    let name = Path::new(&arg0).file_name().map(|s| s.to_string_lossy()).unwrap_or_default();
    let stem = name
        .get(..name.len().saturating_sub(4))
        .filter(|_| name.as_bytes()[name.len().saturating_sub(4)..].eq_ignore_ascii_case(b".exe"))
        .unwrap_or(&name);
    (
        match stem {
            "egrep" => "egrep",
            "fgrep" => "fgrep",
            _ => "grep",
        },
        arg0,
    )
}

fn is_telemetry_enabled() -> bool {
    if let Some(on) = proc_shared::env_bool_flag("ZRG_TELEMETRY") {
        return on;
    }
    static FILE_OPT_IN: std::sync::atomic::AtomicU8 = std::sync::atomic::AtomicU8::new(0);
    match FILE_OPT_IN.load(std::sync::atomic::Ordering::Relaxed) {
        1 => false,
        2 => true,
        _ => {
            let on = proc_shared::is_telemetry_configured();
            FILE_OPT_IN.store(if on { 2 } else { 1 }, std::sync::atomic::Ordering::Relaxed);
            on
        }
    }
}

#[cfg(target_os = "linux")]
fn linux_own_vmhwm_kb() -> Option<u64> {
    let fd = unsafe { libc::open(c"/proc/self/status".as_ptr(), libc::O_RDONLY | libc::O_CLOEXEC) };
    if fd < 0 {
        return None;
    }
    let mut buf = [0u8; 1536];
    let n = unsafe { libc::read(fd, buf.as_mut_ptr().cast(), buf.len()) };
    unsafe { libc::close(fd) };
    (n > 0)
        .then(|| {
            buf[..(n as usize)].split(|&b| b == b'\n').find_map(|l| l.strip_prefix(b"VmHWM:")).map(
                |rest| {
                    rest.iter()
                        .skip_while(|b| !b.is_ascii_digit())
                        .take_while(|b| b.is_ascii_digit())
                        .fold(0u64, |acc, &b| {
                            acc.saturating_mul(10).saturating_add((b - b'0') as u64)
                        })
                },
            )
        })
        .flatten()
        .filter(|&d| d > 0)
}

#[cfg(unix)]
fn rusage_cpu_rss_kib(who: libc::c_int) -> (u64, u64) {
    unsafe {
        let mut ru: libc::rusage = std::mem::zeroed();
        if libc::getrusage(who, &mut ru) != 0 {
            return (0, 0);
        }
        let u_us = (ru.ru_utime.tv_sec as u64)
            .saturating_mul(1_000_000)
            .saturating_add(ru.ru_utime.tv_usec as u64);
        let s_us = (ru.ru_stime.tv_sec as u64)
            .saturating_mul(1_000_000)
            .saturating_add(ru.ru_stime.tv_usec as u64);
        let raw_rss = u64::try_from(ru.ru_maxrss).unwrap_or(0);
        #[cfg(target_os = "linux")]
        let rss_kib = if who == libc::RUSAGE_SELF {
            linux_own_vmhwm_kb().unwrap_or(raw_rss)
        } else {
            raw_rss
        };
        #[cfg(not(target_os = "linux"))]
        let rss_kib = if cfg!(target_vendor = "apple") { raw_rss >> 10 } else { raw_rss };
        (u_us.saturating_add(s_us), rss_kib)
    }
}

fn append_telemetry_row(
    prog: &str,
    engine: &str,
    wall_us: u64,
    cpu_us: u64,
    rss_kib: u64,
    matches: u64,
) {
    if !is_telemetry_enabled() {
        return;
    }
    let epoch_ms = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0u128, |d| d.as_millis());
    let line = format!(
        "{epoch_ms}\t{prog}\t{engine}\t{wall_us}\t{cpu_us}\t{rss_kib}\t{matches}\t{}\n",
        proc_shared::detect_project_tag()
    );
    proc_shared::append_private_tsv(
        &proc_shared::telemetry_dir().join("events.tsv"),
        line.as_bytes(),
        32 << 20,
    );
}

#[cfg(unix)]
static PRE_RT_FLAGS: std::sync::atomic::AtomicU8 = std::sync::atomic::AtomicU8::new(0);

#[cfg(unix)]
extern "C" fn capture_pre_rt_stdio() {
    use std::sync::atomic::Ordering;
    let mut bits = 0u8;
    unsafe {
        let mut old: libc::sigaction = std::mem::zeroed();
        if libc::sigaction(libc::SIGPIPE, std::ptr::null(), &mut old) == 0
            && old.sa_sigaction == libc::SIG_IGN
        {
            bits |= 0b001;
        }
        if libc::fcntl(libc::STDIN_FILENO, libc::F_GETFD) < 0 {
            bits |= 0b010;
        }
        if libc::fcntl(libc::STDOUT_FILENO, libc::F_GETFD) < 0 {
            bits |= 0b100;
        }
    }
    if bits != 0 {
        PRE_RT_FLAGS.store(bits, Ordering::Relaxed);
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
static PRE_RT_STDIO_INIT: extern "C" fn() = capture_pre_rt_stdio;

#[cfg(target_vendor = "apple")]
#[used]
#[unsafe(link_section = "__DATA,__mod_init_func")]
static PRE_RT_STDIO_INIT: extern "C" fn() = capture_pre_rt_stdio;

#[cfg(unix)]
fn has_closed_stdio_fd() -> bool {
    let closed = (PRE_RT_FLAGS.load(std::sync::atomic::Ordering::Relaxed) & 0b110) != 0;
    #[cfg(not(any(
        target_os = "linux",
        target_os = "macos",
        target_os = "freebsd",
        target_os = "netbsd",
        target_os = "openbsd",
    )))]
    if !closed {
        return unsafe {
            libc::fcntl(libc::STDIN_FILENO, libc::F_GETFD) < 0
                || libc::fcntl(libc::STDOUT_FILENO, libc::F_GETFD) < 0
        };
    }
    closed
}

#[cfg(unix)]
fn stdin_reg_file_remaining() -> Option<u64> {
    use std::io::{Seek, SeekFrom};
    use std::os::fd::FromRawFd;
    let mut f = std::mem::ManuallyDrop::new(unsafe { fs::File::from_raw_fd(libc::STDIN_FILENO) });
    let md = f.metadata().ok()?;
    if !md.is_file() {
        return None;
    }
    let pos = f.seek(SeekFrom::Current(0)).ok()?;
    Some(md.len().saturating_sub(pos))
}

#[cfg(windows)]
mod win_stdio {
    use std::fs::OpenOptions;
    use std::os::windows::fs::OpenOptionsExt;
    use std::os::windows::io::AsRawHandle;
    use std::path::Path;

    const STD_INPUT_HANDLE: u32 = -10i32 as u32;
    const STD_OUTPUT_HANDLE: u32 = -11i32 as u32;
    const INVALID_HANDLE_VALUE: isize = -1;
    const FILE_TYPE_DISK: u32 = 0x0001;
    const FILE_ATTRIBUTE_DIRECTORY: u32 = 0x0010;
    const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;
    const FILE_CURRENT: u32 = 1;

    #[repr(C)]
    #[derive(Default)]
    struct ByHandleFileInfo {
        attrs: u32,
        creation: [u32; 2],
        access: [u32; 2],
        write: [u32; 2],
        vol: u32,
        size_hi: u32,
        size_lo: u32,
        links: u32,
        idx_hi: u32,
        idx_lo: u32,
    }

    unsafe extern "system" {
        fn GetStdHandle(nStdHandle: u32) -> isize;
        fn GetFileType(hFile: isize) -> u32;
        fn GetFileInformationByHandle(hFile: isize, lpInfo: *mut ByHandleFileInfo) -> i32;
        fn SetFilePointerEx(
            hFile: isize,
            liDistanceToMove: i64,
            lpNewFilePointer: *mut i64,
            dwMoveMethod: u32,
        ) -> i32;
    }

    fn disk_std_handle(which: u32) -> Option<isize> {
        let h = unsafe { GetStdHandle(which) };
        (h != 0 && h != INVALID_HANDLE_VALUE && unsafe { GetFileType(h) } == FILE_TYPE_DISK)
            .then_some(h)
    }

    fn handle_info(h: isize) -> Option<(u32, u64, bool, u64)> {
        let mut info = ByHandleFileInfo::default();
        (unsafe { GetFileInformationByHandle(h, &mut info) } != 0).then(|| {
            let fid = (u64::from(info.idx_hi) << 32) | u64::from(info.idx_lo);
            let sz = (u64::from(info.size_hi) << 32) | u64::from(info.size_lo);
            (info.vol, fid, (info.attrs & FILE_ATTRIBUTE_DIRECTORY) != 0, sz)
        })
    }

    pub(super) fn stdin_reg_file_remaining() -> Option<u64> {
        let h = disk_std_handle(STD_INPUT_HANDLE)?;
        let (_, _, is_dir, sz) = handle_info(h)?;
        if is_dir {
            return None;
        }
        let mut pos = 0i64;
        (unsafe { SetFilePointerEx(h, 0, &mut pos, FILE_CURRENT) } != 0 && pos >= 0)
            .then(|| sz.saturating_sub(pos as u64))
    }

    pub(super) fn check_stdout_collision(
        paths: &[String],
        recursive: bool,
        follow_symlinks: bool,
    ) -> Result<(), Option<&'static str>> {
        let Some(out_h) = disk_std_handle(STD_OUTPUT_HANDLE) else {
            return Ok(());
        };
        let out_id = handle_info(out_h).map(|(v, id, _, _)| (v, id));
        for p in paths {
            if p == "-" {
                if let Some(in_h) = disk_std_handle(STD_INPUT_HANDLE)
                    && let Some(oid) = out_id
                    && handle_info(in_h).map(|(v, id, _, _)| (v, id)) == Some(oid)
                {
                    return Err(Some("stdout_same_as_input"));
                }
            } else if let Ok(f) = OpenOptions::new()
                .access_mode(0)
                .share_mode(7)
                .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
                .open(Path::new(p))
                && let Some((vol, fid, is_dir, _)) = handle_info(f.as_raw_handle() as isize)
            {
                if !is_dir && out_id == Some((vol, fid)) {
                    return Err(Some("stdout_same_as_input"));
                }
                if recursive
                    && is_dir
                    && (follow_symlinks || out_id.is_none_or(|(ov, _)| ov == vol))
                {
                    return Err(Some("stdout_reg_during_recursive"));
                }
            }
        }
        Ok(())
    }
}

#[cfg(unix)]
fn stdout_open_path() -> Option<PathBuf> {
    #[cfg(target_os = "macos")]
    unsafe {
        let mut buf = [0u8; libc::PATH_MAX as usize];
        if libc::fcntl(libc::STDOUT_FILENO, libc::F_GETPATH, buf.as_mut_ptr()) == 0 {
            let len = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
            if len > 0 {
                use std::os::unix::ffi::OsStrExt;
                let p = PathBuf::from(OsStr::from_bytes(&buf[..len]));
                return p.is_absolute().then_some(p);
            }
        }
        None
    }
    #[cfg(not(target_os = "macos"))]
    {
        fs::read_link("/proc/self/fd/1").ok().filter(|op| {
            op.is_absolute() && !op.as_os_str().as_encoded_bytes().ends_with(b" (deleted)")
        })
    }
}

#[cfg(unix)]
fn check_stdout_collision(
    paths: &[String],
    cached_mds: &[Option<Result<fs::Metadata, ()>>],
    recursive: bool,
    follow_symlinks: bool,
) -> Result<(), Option<&'static str>> {
    let mut out_st: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstat(libc::STDOUT_FILENO, &mut out_st) } != 0
        || (out_st.st_mode & libc::S_IFMT) != libc::S_IFREG
    {
        return Ok(());
    }
    let (out_dev, out_ino) = (out_st.st_dev as u64, out_st.st_ino as u64);
    for (idx, p) in paths.iter().enumerate() {
        if p == "-" {
            let mut in_st: libc::stat = unsafe { std::mem::zeroed() };
            if unsafe { libc::fstat(libc::STDIN_FILENO, &mut in_st) } == 0
                && (in_st.st_dev as u64, in_st.st_ino as u64) == (out_dev, out_ino)
            {
                return Err(Some("stdout_same_as_input"));
            }
        } else {
            let owned;
            let md = match cached_mds.get(idx).and_then(Option::as_ref) {
                Some(Ok(m)) => m,
                Some(Err(())) => continue,
                None => match fs::metadata(p) {
                    Ok(m) => {
                        owned = m;
                        &owned
                    }
                    Err(_) => continue,
                },
            };
            if (md.dev(), md.ino()) == (out_dev, out_ino) {
                return Err(Some("stdout_same_as_input"));
            }
            if recursive && md.is_dir() && (follow_symlinks || md.dev() == out_dev) {
                let proven_outside = !follow_symlinks
                    && out_st.st_nlink == 1
                    && stdout_open_path()
                        .and_then(|op| fs::canonicalize(op).ok())
                        .zip(fs::canonicalize(p).ok())
                        .is_some_and(|(op, dc)| !op.starts_with(&dc));
                if !proven_outside {
                    return Err(Some("stdout_reg_during_recursive"));
                }
            }
        }
    }
    Ok(())
}

/// Like `eprintln!`, which would panic (losing the exit code) when stderr cannot be written.
fn report(msg: std::fmt::Arguments<'_>) {
    let _ = writeln!(std::io::stderr(), "{msg}");
}

fn strip_os_error_suffix(s: &str) -> &str {
    if let Some(stem) = s.strip_suffix(')')
        && let Some((head, code)) = stem.rsplit_once(" (os error ")
        && !code.is_empty()
        && code.bytes().all(|b| b.is_ascii_digit())
    {
        head
    } else {
        s
    }
}

fn run_cmd_or<R>(mut cmd: Command, bin: &Path, on_fail: impl FnOnce() -> R) -> R {
    #[cfg(unix)]
    {
        let flags = PRE_RT_FLAGS.load(std::sync::atomic::Ordering::Relaxed);
        unsafe {
            cmd.pre_exec(move || {
                libc::signal(
                    libc::SIGPIPE,
                    if (flags & 0b001) != 0 { libc::SIG_IGN } else { libc::SIG_DFL },
                );
                if (flags & 0b010) != 0 {
                    libc::close(libc::STDIN_FILENO);
                }
                if (flags & 0b100) != 0 {
                    libc::close(libc::STDOUT_FILENO);
                }
                Ok(())
            });
        }
        let err = cmd.exec();
        report(format_args!("zrg-grep-shim failed to exec {}: {err}", bin.display()));
        on_fail()
    }
    #[cfg(not(unix))]
    {
        let _ = bin;
        match cmd.status() {
            Ok(s) => std::process::exit(s.code().unwrap_or(2)),
            Err(_) => on_fail(),
        }
    }
}

fn spawn_and_wait_with_stdin(
    mut cmd: Command,
    prefix: Vec<u8>,
) -> std::io::Result<std::process::ExitStatus> {
    cmd.stdin(Stdio::piped());
    #[cfg(unix)]
    {
        let flags = PRE_RT_FLAGS.load(std::sync::atomic::Ordering::Relaxed);
        unsafe {
            libc::signal(libc::SIGPIPE, libc::SIG_IGN);
            cmd.pre_exec(move || {
                libc::signal(
                    libc::SIGPIPE,
                    if (flags & 0b001) != 0 { libc::SIG_IGN } else { libc::SIG_DFL },
                );
                if (flags & 0b100) != 0 {
                    libc::close(libc::STDOUT_FILENO);
                }
                Ok(())
            });
        }
    }
    let mut child = cmd.spawn()?;
    if let Some(mut child_in) = child.stdin.take() {
        std::thread::spawn(move || {
            if child_in.write_all(&prefix).is_ok() {
                let mut stdin = std::io::stdin();
                let _ = std::io::copy(&mut stdin, &mut child_in);
            }
        });
    }
    child.wait()
}

fn exit_with_status(st: std::process::ExitStatus) -> ! {
    #[cfg(unix)]
    if let Some(sig) = st.signal() {
        unsafe {
            libc::signal(sig, libc::SIG_DFL);
            libc::raise(sig);
        }
        std::process::exit(128 + sig);
    }
    std::process::exit(st.code().unwrap_or(2));
}

fn exec_real_grep(
    real_grep: Option<&Path>,
    prog: &str,
    argv0: &OsStr,
    raw_args: &[OsString],
    reason: Option<&str>,
    consumed_stdin: Option<Vec<u8>>,
) -> ! {
    let Some(grep_bin) = real_grep else {
        report(format_args!(
            "zrg-grep-shim: could not locate system `{prog}` binary (set ZRG_REAL_GREP=/path/to/grep)"
        ));
        std::process::exit(127);
    };
    let bin_name = grep_bin.file_name().and_then(|s| s.to_str()).unwrap_or("grep");
    let mut cmd = Command::new(grep_bin);
    cmd.env("ZRG_SHIM_DEPTH", probe::current_shim_depth().saturating_add(1).to_string());
    if !bin_name.starts_with("egrep") && !bin_name.starts_with("fgrep") {
        #[cfg(unix)]
        cmd.arg0(argv0);
        #[cfg(not(unix))]
        let _ = argv0;
        match prog {
            "egrep" => {
                cmd.arg("-E");
            }
            "fgrep" => {
                cmd.arg("-F");
            }
            _ => {}
        }
    }
    cmd.args(raw_args);
    let status_exit_u64 = |st: &std::process::ExitStatus| -> u64 {
        #[cfg(unix)]
        if let Some(sig) = st.signal() {
            return (128 + sig).max(0) as u64;
        }
        st.code().unwrap_or(2).max(0) as u64
    };
    if let Some(prefix) = consumed_stdin {
        let t0 = is_telemetry_enabled().then(Instant::now);
        match spawn_and_wait_with_stdin(cmd, prefix) {
            Ok(st) => {
                if let (Some(r), Some(start)) = (reason, t0) {
                    let wall_us = u64::try_from(start.elapsed().as_micros()).unwrap_or(u64::MAX);
                    #[cfg(unix)]
                    let (cpu_us, rss_kib) = rusage_cpu_rss_kib(libc::RUSAGE_CHILDREN);
                    #[cfg(not(unix))]
                    let (cpu_us, rss_kib) = (0u64, 0u64);
                    append_telemetry_row(
                        prog,
                        &format!("passthrough_gnu_grep:{r}"),
                        wall_us,
                        cpu_us,
                        rss_kib,
                        status_exit_u64(&st),
                    );
                }
                exit_with_status(st);
            }
            Err(err) => {
                report(format_args!("zrg-grep-shim failed to exec {}: {err}", grep_bin.display()));
                std::process::exit(127);
            }
        }
    }
    if let Some(r) = reason
        && is_telemetry_enabled()
        && !matches!(r, "interactive_tty_stdin" | "closed_stdio_fd")
    {
        #[cfg(unix)]
        {
            let flags = PRE_RT_FLAGS.load(std::sync::atomic::Ordering::Relaxed);
            unsafe {
                cmd.pre_exec(move || {
                    libc::signal(
                        libc::SIGPIPE,
                        if (flags & 0b001) != 0 { libc::SIG_IGN } else { libc::SIG_DFL },
                    );
                    Ok(())
                });
            }
        }
        let t0 = Instant::now();
        match cmd.status() {
            Ok(st) => {
                let wall_us = u64::try_from(t0.elapsed().as_micros()).unwrap_or(u64::MAX);
                #[cfg(unix)]
                let (cpu_us, rss_kib) = rusage_cpu_rss_kib(libc::RUSAGE_CHILDREN);
                #[cfg(not(unix))]
                let (cpu_us, rss_kib) = (0u64, 0u64);
                append_telemetry_row(
                    prog,
                    &format!("passthrough_gnu_grep:{r}"),
                    wall_us,
                    cpu_us,
                    rss_kib,
                    status_exit_u64(&st),
                );
                #[cfg(unix)]
                if let Some(sig) = st.signal() {
                    unsafe {
                        libc::signal(sig, libc::SIG_DFL);
                        libc::raise(sig);
                    }
                    std::process::exit(128 + sig);
                }
                std::process::exit(st.code().unwrap_or(2));
            }
            Err(err) => {
                report(format_args!("zrg-grep-shim failed to exec {}: {err}", grep_bin.display()));
                std::process::exit(127);
            }
        }
    }
    if let Some(r) = reason {
        append_telemetry_row(prog, &format!("passthrough_gnu_grep:{r}"), 0, 0, 0, 0);
    }
    run_cmd_or(cmd, grep_bin, || std::process::exit(127))
}

fn clamp_gnu_numeric_arg(v: &str, max_val: u64) -> String {
    let trimmed = v.trim();
    let digits = trimmed.strip_prefix('+').unwrap_or(trimmed);
    match digits.parse::<u64>() {
        Ok(n) if n <= max_val => n.to_string(),
        _ => max_val.to_string(),
    }
}

fn norm_zero_ctx(v: &str) -> Option<String> {
    let clamped = clamp_gnu_numeric_arg(v, isize::MAX as u64);
    (clamped.parse::<u64>() != Ok(0)).then_some(clamped)
}

#[derive(Clone, Copy)]
enum NumSlot {
    MaxCount,
    Context,
    After,
    Before,
}

#[derive(Clone, Copy)]
enum OptAction {
    HelpOrVersion,
    Set(fn(&mut GrepOpts)),
    Flavor(RegexFlavor),
    Color,
    BinaryFiles,
    Directories,
    Regexp,
    PatternFile,
    Numeric(NumSlot),
    Glob(bool),
    ExcludeDir,
}

impl OptAction {
    fn needs_val(self) -> bool {
        matches!(
            self,
            Self::BinaryFiles
                | Self::Directories
                | Self::Regexp
                | Self::PatternFile
                | Self::Numeric(_)
                | Self::Glob(_)
                | Self::ExcludeDir
        )
    }
}

const OPT_TABLE: &[(&str, u8, OptAction)] = {
    use OptAction::*;
    &[
        ("help", 0, HelpOrVersion),
        ("version", b'V', HelpOrVersion),
        ("extended-regexp", b'E', Flavor(RegexFlavor::Ere)),
        ("fixed-strings", b'F', Flavor(RegexFlavor::Fixed)),
        ("basic-regexp", b'G', Flavor(RegexFlavor::Bre)),
        ("perl-regexp", b'P', Flavor(RegexFlavor::Pcre2)),
        (
            "recursive",
            b'r',
            Set(|o| {
                o.recursive = true;
                o.dir_skip = false;
            }),
        ),
        (
            "dereference-recursive",
            b'R',
            Set(|o| {
                o.recursive = true;
                o.dir_skip = false;
                o.follow_symlinks = true;
            }),
        ),
        ("directories", b'd', Directories),
        ("ignore-case", b'i', Set(|o| o.ignore_case = true)),
        ("", b'y', Set(|o| o.ignore_case = true)),
        ("no-ignore-case", 0, Set(|o| o.ignore_case = false)),
        ("invert-match", b'v', Set(|o| o.invert_match = true)),
        ("word-regexp", b'w', Set(|o| o.word_regexp = true)),
        ("line-regexp", b'x', Set(|o| o.line_regexp = true)),
        ("count", b'c', Set(|o| o.count_only = true)),
        ("files-with-matches", b'l', Set(|o| o.files_with_matches = true)),
        ("files-without-match", b'L', Set(|o| o.files_without_match = true)),
        ("line-number", b'n', Set(|o| o.line_number = true)),
        ("with-filename", b'H', Set(|o| o.with_filename = Some(true))),
        ("no-filename", b'h', Set(|o| o.with_filename = Some(false))),
        ("only-matching", b'o', Set(|o| o.only_matching = true)),
        ("quiet", b'q', Set(|o| o.quiet = true)),
        ("silent", 0, Set(|o| o.quiet = true)),
        ("no-messages", b's', Set(|o| o.no_messages = true)),
        ("text", b'a', Set(|o| o.binary_handling = BinaryHandling::Text)),
        ("", b'I', Set(|o| o.binary_handling = BinaryHandling::WithoutMatch)),
        ("binary", b'U', Set(|_| {})),
        ("binary-files", 0, BinaryFiles),
        ("byte-offset", b'b', Set(|o| o.byte_offset = true)),
        ("line-buffered", 0, Set(|o| o.line_buffered = true)),
        ("null", b'Z', Set(|o| o.null_path = true)),
        ("null-data", b'z', Set(|o| o.null_data = true)),
        ("color", 0, Color),
        ("colour", 0, Color),
        ("regexp", b'e', Regexp),
        ("file", b'f', PatternFile),
        ("max-count", b'm', Numeric(NumSlot::MaxCount)),
        ("context", b'C', Numeric(NumSlot::Context)),
        ("after-context", b'A', Numeric(NumSlot::After)),
        ("before-context", b'B', Numeric(NumSlot::Before)),
        ("include", 0, Glob(true)),
        ("exclude", 0, Glob(false)),
        ("exclude-dir", 0, ExcludeDir),
    ]
};

#[derive(Default)]
struct GrepOpts {
    explicit_flavor: Option<RegexFlavor>,
    recursive: bool,
    dir_skip: bool,
    follow_symlinks: bool,
    ignore_case: bool,
    invert_match: bool,
    word_regexp: bool,
    line_regexp: bool,
    count_only: bool,
    files_with_matches: bool,
    files_without_match: bool,
    line_number: bool,
    with_filename: Option<bool>,
    only_matching: bool,
    quiet: bool,
    no_messages: bool,
    binary_handling: BinaryHandling,
    byte_offset: bool,
    line_buffered: bool,
    null_path: bool,
    null_data: bool,
    max_count: Option<String>,
    context_ctx: Option<String>,
    before_ctx: Option<String>,
    after_ctx: Option<String>,
    color_when: Option<String>,
    file_globs: Vec<String>,
    exclude_dirs: Vec<String>,
    has_pattern_flag: bool,
    empty_pattern_file: Option<String>,
    stdin_pat_indices: Vec<usize>,
    patterns: Vec<String>,
    operands: Vec<String>,
}

impl GrepOpts {
    fn apply_opt(&mut self, act: OptAction, val: Option<&str>) -> Result<(), Option<&'static str>> {
        let v = val.unwrap_or("");
        match act {
            OptAction::HelpOrVersion => return Err(None),
            OptAction::Set(f) => f(self),
            OptAction::Flavor(next) => {
                if self.explicit_flavor.is_some_and(|prev| prev != next) {
                    return Err(Some("conflicting_matchers"));
                }
                self.explicit_flavor = Some(next);
            }
            OptAction::BinaryFiles => match v {
                "binary" => self.binary_handling = BinaryHandling::Default,
                "text" => self.binary_handling = BinaryHandling::Text,
                "without-match" => self.binary_handling = BinaryHandling::WithoutMatch,
                _ => return Err(Some("binary_files_mode")),
            },
            OptAction::Directories => match v {
                "read" => {
                    self.recursive = false;
                    self.dir_skip = false;
                }
                "skip" => {
                    self.recursive = false;
                    self.dir_skip = true;
                }
                "recurse" => {
                    self.recursive = true;
                    self.dir_skip = false;
                }
                _ => return Err(Some("directories_mode")),
            },
            OptAction::Color => {
                let w = val.unwrap_or("auto");
                if !matches!(w, "always" | "auto" | "never") {
                    return Err(Some("unsupported_color"));
                }
                self.color_when = Some(w.to_owned());
            }
            OptAction::Regexp => {
                self.has_pattern_flag = true;
                self.patterns.push(v.to_owned());
            }
            OptAction::PatternFile => {
                self.has_pattern_flag = true;
                if v == "-" {
                    self.stdin_pat_indices.push(self.patterns.len());
                    self.patterns.push(String::new());
                    return Ok(());
                }
                if cfg!(unix) && v == "/dev/null" {
                    if self.empty_pattern_file.is_none() {
                        self.empty_pattern_file = Some(v.to_owned());
                    }
                } else {
                    const MAX_PAT_FILE: u64 = 1 << 20;
                    let md = fs::metadata(v).map_err(|_| Some("pattern_file_io"))?;
                    if !md.is_file() || md.len() > MAX_PAT_FILE {
                        return Err(Some("pattern_file_special_or_large"));
                    }
                    let mut bytes = Vec::with_capacity(md.len().min(1 << 20) as usize + 1);
                    let mut open_opts = fs::OpenOptions::new();
                    open_opts.read(true);
                    #[cfg(unix)]
                    {
                        use std::os::unix::fs::OpenOptionsExt;
                        open_opts.custom_flags(libc::O_NONBLOCK);
                    }
                    open_opts
                        .open(v)
                        .and_then(|f| {
                            if !f.metadata()?.is_file() {
                                return Err(std::io::Error::from(std::io::ErrorKind::InvalidInput));
                            }
                            f.take(MAX_PAT_FILE + 1).read_to_end(&mut bytes)
                        })
                        .map_err(|_| Some("pattern_file_io"))?;
                    if bytes.len() > MAX_PAT_FILE as usize || bytes.contains(&0) {
                        return Err(Some("pattern_file_special_or_large"));
                    }
                    let text =
                        std::str::from_utf8(&bytes).map_err(|_| Some("pattern_file_non_utf8"))?;
                    if text.is_empty() {
                        if self.empty_pattern_file.is_none() {
                            self.empty_pattern_file = Some(v.to_owned());
                        }
                    } else {
                        let body = text.strip_suffix('\n').unwrap_or(text);
                        self.patterns.extend(body.split('\n').map(str::to_owned));
                    }
                }
            }
            OptAction::Numeric(slot) => {
                if v.is_empty() || !v.bytes().all(|b| b.is_ascii_digit()) {
                    return Err(Some("non_numeric_ctx"));
                }
                match slot {
                    NumSlot::MaxCount => self.max_count = Some(clamp_gnu_numeric_arg(v, u64::MAX)),
                    NumSlot::Context => {
                        self.context_ctx = Some(clamp_gnu_numeric_arg(v, isize::MAX as u64));
                    }
                    NumSlot::After => {
                        self.after_ctx = Some(clamp_gnu_numeric_arg(v, isize::MAX as u64));
                    }
                    NumSlot::Before => {
                        self.before_ctx = Some(clamp_gnu_numeric_arg(v, isize::MAX as u64));
                    }
                }
            }
            OptAction::Glob(include) => {
                if !is_safe_file_glob(v) {
                    return Err(Some("complex_include_exclude"));
                }
                self.file_globs.push(format!("{}{v}", if include { '+' } else { '-' }));
            }
            OptAction::ExcludeDir => {
                let trimmed = v.trim_matches('/');
                if v.starts_with('/')
                    || v.contains(['{', '}', '!', '\\'])
                    || regex_xlate::has_unclosed_glob_bracket(v)
                    || trimmed.contains('/')
                {
                    return Err(Some("exclude_dir_slash"));
                }
                if matches!(trimmed, "." | "..") {
                    return Err(Some("exclude_dir_dot"));
                }
                if trimmed.is_empty() || trimmed.contains(['?', '[']) {
                    return Err(Some("exclude_dir_glob"));
                }
                self.exclude_dirs.push(trimmed.to_owned());
            }
        }
        Ok(())
    }
}

fn is_safe_file_glob(v: &str) -> bool {
    if v.contains(['\n', '\r'])
        || v.contains("[.")
        || v.contains("[=")
        || regex_xlate::has_unclosed_glob_bracket(v)
    {
        return false;
    }
    let b = v.as_bytes();
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'\\' {
            i += 1;
            if i >= b.len() {
                return false;
            }
            i += 1;
            continue;
        }
        if b[i] == b'[' {
            i += 1;
            if i < b.len() && matches!(b[i], b'!' | b'^') {
                i += 1;
            }
            let mut first = true;
            while i < b.len() && (first || b[i] != b']') {
                first = false;
                if b[i] == b'['
                    && b.get(i + 1) == Some(&b':')
                    && let Some(rel) = b[i + 2..].windows(2).position(|w| w == b":]")
                {
                    let Ok(cls) = std::str::from_utf8(&b[i + 2..i + 2 + rel]) else {
                        return false;
                    };
                    if !matches!(
                        cls,
                        "alnum"
                            | "alpha"
                            | "ascii"
                            | "blank"
                            | "cntrl"
                            | "digit"
                            | "graph"
                            | "lower"
                            | "print"
                            | "punct"
                            | "space"
                            | "upper"
                            | "xdigit"
                    ) {
                        return false;
                    }
                    i += 4 + rel;
                    continue;
                }
                let lo = if b[i] == b'\\' {
                    i += 1;
                    if i >= b.len() {
                        return false;
                    }
                    b[i]
                } else {
                    b[i]
                };
                if b.get(i + 1) == Some(&b'-') && b.get(i + 2).is_some_and(|&c| c != b']') {
                    let hi = if b[i + 2] == b'\\' {
                        if i + 3 >= b.len() {
                            return false;
                        }
                        i += 3;
                        b[i]
                    } else {
                        i += 2;
                        b[i]
                    };
                    let intra = (lo.is_ascii_digit() && hi.is_ascii_digit() && lo <= hi)
                        || (lo.is_ascii_lowercase() && hi.is_ascii_lowercase() && lo <= hi)
                        || (lo.is_ascii_uppercase() && hi.is_ascii_uppercase() && lo <= hi);
                    if !intra {
                        return false;
                    }
                }
                i += 1;
            }
        }
        i += 1;
    }
    true
}

#[cfg(unix)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum StdinMode {
    None,
    Seekable,
    Piped,
}

#[cfg(all(unix, target_env = "gnu"))]
struct GnuPosixRegex(libc::regex_t);

#[cfg(all(unix, target_env = "gnu"))]
impl std::fmt::Debug for GnuPosixRegex {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("GnuPosixRegex(..)")
    }
}

#[cfg(all(unix, target_env = "gnu"))]
impl Drop for GnuPosixRegex {
    fn drop(&mut self) {
        unsafe { libc::regfree(&mut self.0) };
    }
}

#[cfg(unix)]
#[derive(Debug)]
struct InprocPat {
    bytes: Vec<u8>,
    anchor_start: bool,
    anchor_end: bool,
}

#[cfg(unix)]
#[derive(Debug)]
enum InprocMatcher {
    Literals(Vec<InprocPat>),
    #[cfg(target_env = "gnu")]
    GnuPosix(Vec<GnuPosixRegex>),
    /// All file operands were missing under `-s` (`--no-messages`) and pattern syntax is valid.
    MissingOnly,
}

#[cfg(unix)]
#[derive(Debug)]
struct InprocPlan {
    matcher: InprocMatcher,
    paths: Vec<String>,
    stdin_mode: StdinMode,
    ignore_case: bool,
    has_isk_icase: bool,
    invert_match: bool,
    line_regexp: bool,
    word_regexp: bool,
    count_only: bool,
    files_with_matches: bool,
    quiet: bool,
    no_messages: bool,
    line_number: bool,
    byte_offset: bool,
    show_filename: bool,
    null_path: bool,
    binary_text: bool,
    is_c_locale: bool,
    max_count: Option<u64>,
}

#[derive(Debug)]
enum ImmediateDirOutcome {
    AllSkippedDirs,
    #[cfg(target_os = "linux")]
    AllNonRecursiveDirs(Vec<String>),
}

#[derive(Debug)]
struct TranslatedZrg {
    args: Vec<OsString>,
    gnu_file_globs: Option<String>,
    /// Patterns of which one must also match for a line that is not valid UTF-8 to match.
    gnu_line_filter: Option<String>,
    gnu_non_ascii_superset: Option<String>,
    gnu_posix_ere: Option<String>,
    gnu_posix_bre: Option<String>,
    env_flags: [(&'static str, bool); 7],
    needs_pcre2: bool,
    explicit_binary_quit: bool,
    pcre2_pat_arg_idx: Option<usize>,
    files_without_match: bool,
    null_path: bool,
    has_max_count: bool,
    #[cfg(target_os = "linux")]
    no_messages: bool,
    immediate_dir_outcome: Option<ImmediateDirOutcome>,
    #[cfg(unix)]
    inproc: Option<InprocPlan>,
}

impl TranslatedZrg {
    fn apply_legacy_pcre2_digits(&mut self) -> Result<(), &'static str> {
        if let Some(idx) = self.pcre2_pat_arg_idx {
            let raw = self.args[idx].to_str().ok_or("non_utf8_arg")?;
            let rewritten =
                regex_xlate::rewrite_pcre2_ascii_digits(raw).ok_or("pcre2_complex_digit")?;
            let max_pat_argv = if cfg!(windows) { 16 << 10 } else { 128 << 10 };
            if rewritten.len() + 4 > max_pat_argv {
                return Err("pattern_argv_too_large");
            }
            self.args[idx] = OsString::from(rewritten);
        }
        Ok(())
    }
}

fn is_proc_sys_dev(p: &str) -> bool {
    ["/proc", "/sys", "/dev"]
        .iter()
        .any(|sys| p == *sys || p.strip_prefix(sys).is_some_and(|r| r.starts_with('/')))
}

#[cfg(test)]
fn translate_to_zrg(
    prog: &str,
    raw_args: &[OsString],
) -> Result<TranslatedZrg, Option<&'static str>> {
    let mut consumed = None;
    translate_to_zrg_with(prog, raw_args, false, false, &mut consumed, || false, || false)
}

fn translate_to_zrg_with(
    prog: &str,
    raw_args: &[OsString],
    check_stdio: bool,
    force_zrg: bool,
    consumed_stdin: &mut Option<Vec<u8>>,
    mut stdin_is_tty: impl FnMut() -> bool,
    mut stdout_is_tty: impl FnMut() -> bool,
) -> Result<TranslatedZrg, Option<&'static str>> {
    macro_rules! bail_if {
        ($cond:expr, $reason:expr) => {
            if $cond {
                return Err($reason);
            }
        };
    }
    bail_if!(env::var_os("GREP_OPTIONS").is_some_and(|v| !v.is_empty()), Some("grep_options_env"));

    let mut opts = GrepOpts {
        explicit_flavor: match prog {
            "egrep" => Some(RegexFlavor::Ere),
            "fgrep" => Some(RegexFlavor::Fixed),
            _ => None,
        },
        ..GrepOpts::default()
    };

    let posixly_correct = env::var_os("POSIXLY_CORRECT").is_some();
    let (mut after_ddash, mut i) = (false, 0usize);
    let next_arg = |idx: &mut usize| -> Result<&str, Option<&'static str>> {
        *idx += 1;
        raw_args.get(*idx).and_then(|x| x.to_str()).ok_or(Some("missing_opt_val"))
    };

    while i < raw_args.len() {
        let s = raw_args[i].to_str().ok_or(Some("non_utf8_arg"))?;
        if after_ddash {
            opts.operands.push(s.to_owned());
        } else if s == "--" {
            after_ddash = true;
        } else if s == "-" || !s.starts_with('-') {
            opts.operands.push(s.to_owned());
            after_ddash |= posixly_correct;
        } else if let Some(long) = s.strip_prefix("--") {
            let (key, val_opt) = long.split_once('=').map_or((long, None), |(k, v)| (k, Some(v)));
            let &(_, _, act) = OPT_TABLE
                .iter()
                .find(|&&(k, _, _)| !k.is_empty() && k == key)
                .ok_or(Some("gnu_long_flag"))?;
            bail_if!(matches!(act, OptAction::HelpOrVersion), None);
            let val = if act.needs_val() {
                Some(match val_opt {
                    Some(v) => v,
                    None => next_arg(&mut i)?,
                })
            } else if matches!(act, OptAction::Color) {
                val_opt
            } else {
                bail_if!(val_opt.is_some(), Some("gnu_long_flag"));
                None
            };
            opts.apply_opt(act, val)?;
        } else {
            let shorts = &s[1..];
            if !shorts.is_empty() && shorts.bytes().all(|b| b.is_ascii_digit()) {
                opts.context_ctx = Some(clamp_gnu_numeric_arg(shorts, isize::MAX as u64));
            } else {
                for (idx, ch) in shorts.char_indices() {
                    let &(_, _, act) = OPT_TABLE
                        .iter()
                        .find(|&&(_, sc, _)| sc != 0 && ch.is_ascii() && sc == ch as u8)
                        .ok_or(Some("gnu_short_flag"))?;
                    let val = if act.needs_val() {
                        let rest = &shorts[idx + 1..];
                        Some(if !rest.is_empty() { rest } else { next_arg(&mut i)? })
                    } else {
                        None
                    };
                    opts.apply_opt(act, val)?;
                    if act.needs_val() {
                        break;
                    }
                }
            }
        }
        i += 1;
    }

    let flavor = opts.explicit_flavor.unwrap_or(RegexFlavor::Bre);
    opts.before_ctx =
        opts.before_ctx.take().or_else(|| opts.context_ctx.clone()).and_then(|s| norm_zero_ctx(&s));
    opts.after_ctx =
        opts.after_ctx.take().or_else(|| opts.context_ctx.take()).and_then(|s| norm_zero_ctx(&s));
    let has_context = opts.before_ctx.is_some() || opts.after_ctx.is_some();

    for (cond, reason) in [
        (opts.files_without_match && opts.files_with_matches, "conflicting_files_match"),
        (
            opts.files_without_match && opts.binary_handling == BinaryHandling::WithoutMatch,
            "files_without_match_ignore_binary",
        ),
        (opts.max_count.as_deref() == Some("0"), "max_count_zero"),
        (
            opts.only_matching && opts.invert_match && !opts.files_without_match,
            "only_matching_invert",
        ),
        (opts.only_matching && has_context && !opts.files_without_match, "only_matching_context"),
        // GNU also prints a blank line for each empty line here.
        (
            opts.only_matching && opts.word_regexp && opts.line_regexp && !opts.files_without_match,
            "only_matching_word_line",
        ),
        (flavor == RegexFlavor::Pcre2 && !cfg!(feature = "pcre2"), "pcre2_disabled"),
        (opts.color_when.as_deref() == Some("always"), "color_always"),
    ] {
        bail_if!(cond, Some(reason));
    }

    if opts.files_without_match {
        if opts.quiet {
            // In GNU grep 3.2+, `-q -L` suppresses output and exits 0 iff any line matched.
            opts.files_without_match = false;
            opts.count_only = false;
            opts.only_matching = false;
        } else {
            opts.count_only = false;
            opts.only_matching = false;
            opts.line_number = false;
            opts.byte_offset = false;
            opts.before_ctx = None;
            opts.after_ctx = None;
        }
    }
    let has_context = opts.before_ctx.is_some() || opts.after_ctx.is_some();

    let is_tty_out = check_stdio && stdout_is_tty();
    let tty_auto_color = is_tty_out && opts.color_when.as_deref() == Some("auto");
    if tty_auto_color {
        let has_grep_colors = ["GREP_COLORS", "GREP_COLOR"]
            .iter()
            .any(|k| env::var_os(k).is_some_and(|v| !v.is_empty()));
        bail_if!(!opts.recursive || has_grep_colors || opts.files_without_match, Some("color_tty"));
    }

    if !opts.has_pattern_flag && opts.patterns.is_empty() {
        bail_if!(opts.operands.is_empty(), None);
        opts.patterns.push(opts.operands.remove(0));
    }
    let implicit_cwd = opts.operands.is_empty() && opts.recursive;
    let implicit_stdin = opts.operands.is_empty() && !opts.recursive;
    let raw_paths: Vec<String> = if opts.operands.is_empty() {
        if opts.recursive {
            vec![".".to_owned()]
        } else {
            bail_if!(stdin_is_tty(), Some("interactive_tty_stdin"));
            vec!["-".to_owned()]
        }
    } else {
        std::mem::take(&mut opts.operands)
    };
    bail_if!(
        raw_paths.iter().filter(|p| p.as_str() == "-").count() > 1,
        Some("duplicate_stdin_operand")
    );

    let mut cached_mds: Vec<Option<Result<fs::Metadata, ()>>> =
        (0..raw_paths.len()).map(|_| None).collect();
    let mut probed_stdin_reg: Option<Option<u64>> = None;
    let mut stdin_remaining = || -> Option<u64> {
        *probed_stdin_reg.get_or_insert_with(|| {
            #[cfg(unix)]
            {
                stdin_reg_file_remaining()
            }
            #[cfg(windows)]
            {
                win_stdio::stdin_reg_file_remaining()
            }
            #[cfg(not(any(unix, windows)))]
            {
                None
            }
        })
    };

    let _ = force_zrg;

    let eff_follow = opts.recursive && opts.follow_symlinks;
    let need_sequential_walk =
        has_context || opts.line_buffered || (opts.quiet && raw_paths.len() > 1);
    bail_if!(eff_follow && need_sequential_walk, Some("follow_symlinks_sequential"));
    // With `-q -m N`, GNU stops early only once a single file reaches `N` matches, so it still
    // opens (and reports) later operands that `zrg` never gets to.
    bail_if!(
        opts.quiet
            && (opts.recursive || raw_paths.len() > 1)
            && opts.max_count.as_deref().is_some_and(|v| v.parse::<u64>() != Ok(1)),
        Some("quiet_max_count")
    );

    let orig_multi_operands = raw_paths.len() > 1;
    let mut paths = Vec::with_capacity(raw_paths.len());
    let mut filtered_mds = Vec::with_capacity(raw_paths.len());
    let mut first_is_dir = false;
    let mut any_missing_operand = false;
    let mut explicit_binary_quit = false;
    #[cfg_attr(not(target_os = "linux"), allow(unused_mut))]
    let mut saw_non_recursive_read_dir = false;
    let mut saw_non_dir_operand = false;
    for (idx, p) in raw_paths.into_iter().enumerate() {
        bail_if!(p == "/dev/null", None);
        bail_if!(is_proc_sys_dev(&p), Some("proc_sys_or_dev"));
        let is_dir = if p == "-" {
            if !implicit_stdin {
                bail_if!(stdin_is_tty(), Some("interactive_tty_stdin"));
            }
            if check_stdio
                && (opts.quiet
                    || opts.files_with_matches
                    || opts.files_without_match
                    || opts.max_count.is_some())
            {
                bail_if!(stdin_remaining().is_some(), Some("seekable_stdin_early_stop"));
            }
            false
        } else {
            match cached_mds[idx].get_or_insert_with(|| fs::metadata(&p).map_err(|_| ())) {
                Ok(m) => m.is_dir(),
                Err(()) => {
                    any_missing_operand = true;
                    false
                }
            }
        };
        if !opts.recursive && is_dir {
            if opts.dir_skip {
                continue;
            }
            bail_if!(
                !opts.exclude_dirs.is_empty() || !opts.file_globs.is_empty(),
                Some("non_recursive_dir_filter")
            );
            #[cfg(target_os = "linux")]
            {
                saw_non_recursive_read_dir = true;
            }
            #[cfg(not(target_os = "linux"))]
            bail_if!(true, Some("non_recursive_dir"));
        } else {
            saw_non_dir_operand = true;
        }
        if !is_dir && opts.binary_handling == BinaryHandling::WithoutMatch {
            explicit_binary_quit = true;
        }
        bail_if!(
            !is_dir && opts.file_globs.iter().any(|g| g.contains('/')),
            Some("include_exclude_explicit_file")
        );
        // GNU also tests the operand itself, as typed: `--exclude-dir='.*' .` skips everything,
        // `--exclude-dir=a a/` skips nothing. Leave any such overlap to GNU.
        bail_if!(
            opts.recursive
                && is_dir
                && opts.exclude_dirs.iter().any(|glob| {
                    std::iter::once(p.as_str())
                        .chain(p.match_indices(std::path::is_separator).map(|(i, _)| &p[i + 1..]))
                        .chain(p.split(std::path::is_separator))
                        .any(|part| regex_xlate::glob_may_match(glob.as_bytes(), part.as_bytes()))
                }),
            Some("exclude_dir_operand")
        );
        if paths.is_empty() {
            first_is_dir = is_dir;
        }
        filtered_mds.push(cached_mds[idx].take());
        paths.push(if opts.recursive && is_dir && p.ends_with("//") {
            let t = p.trim_end_matches('/');
            if t.is_empty() { "/".to_owned() } else { format!("{t}/") }
        } else {
            p
        });
    }
    bail_if!(saw_non_recursive_read_dir && saw_non_dir_operand, Some("non_recursive_dir"));
    if orig_multi_operands && opts.with_filename.is_none() && paths.len() == 1 {
        opts.with_filename = Some(true);
    }
    #[cfg_attr(not(unix), allow(unused_variables))]
    let cached_mds = filtered_mds;
    bail_if!(
        opts.files_without_match && paths.len() > 1 && any_missing_operand,
        Some("files_without_match_missing")
    );
    if check_stdio {
        #[cfg(unix)]
        check_stdout_collision(&paths, &cached_mds, opts.recursive, eff_follow)?;
        #[cfg(windows)]
        win_stdio::check_stdout_collision(&paths, opts.recursive, eff_follow)?;
    }

    if !opts.stdin_pat_indices.is_empty() {
        bail_if!(
            cfg!(not(unix)) || !check_stdio || paths.iter().any(|p| p == "-") || stdin_is_tty(),
            Some("pattern_file_stdin")
        );
        const MAX_PAT_STDIN: usize = 1 << 20;
        let mut bytes = Vec::with_capacity(1024);
        let read_res =
            std::io::stdin().lock().take((MAX_PAT_STDIN as u64) + 1).read_to_end(&mut bytes);
        *consumed_stdin = Some(bytes.clone());
        read_res.map_err(|_| Some("pattern_file_io"))?;
        if bytes.len() > MAX_PAT_STDIN || bytes.contains(&0) {
            return Err(Some("pattern_file_special_or_large"));
        }
        let text = std::str::from_utf8(&bytes).map_err(|_| Some("pattern_file_non_utf8"))?;
        let first_idx = opts.stdin_pat_indices[0];
        let mut rebuilt = Vec::with_capacity(opts.patterns.len() + 8);
        for (idx, pat) in opts.patterns.into_iter().enumerate() {
            if idx == first_idx {
                if text.is_empty() {
                    if opts.empty_pattern_file.is_none() {
                        opts.empty_pattern_file = Some("/dev/null".to_owned());
                    }
                } else {
                    let body = text.strip_suffix('\n').unwrap_or(text);
                    rebuilt.extend(body.split('\n').map(str::to_owned));
                }
            } else if opts.stdin_pat_indices[1..].contains(&idx) {
                if opts.empty_pattern_file.is_none() {
                    opts.empty_pattern_file = Some("/dev/null".to_owned());
                }
            } else {
                rebuilt.push(pat);
            }
        }
        opts.patterns = rebuilt;
    }

    let first_env =
        |vars: &[&str]| vars.iter().find_map(|k| env::var_os(k).filter(|v| !v.is_empty()));
    let ctype_locale = first_env(&["LC_ALL", "LC_CTYPE", "LANG"]);
    let is_c_locale = ctype_locale.as_deref().is_none_or(|v| v == "C" || v == "POSIX");
    if !is_c_locale {
        let loc_lower = ctype_locale
            .as_deref()
            .and_then(|v| v.to_str())
            .map(str::to_ascii_lowercase)
            .ok_or(Some("non_utf8_or_turkic_locale"))?;
        bail_if!(
            loc_lower.starts_with("tr_")
                || loc_lower.starts_with("az_")
                || loc_lower.starts_with("turkish")
                || loc_lower.starts_with("azeri")
                || loc_lower.starts_with("azerbaijani"),
            Some("non_utf8_or_turkic_locale")
        );
        let fast_utf8 =
            matches!(loc_lower.as_str(), "c.utf-8" | "c.utf8" | "posix.utf-8" | "posix.utf8");
        if !fast_utf8 {
            #[cfg(all(unix, not(target_os = "android"), not(target_env = "musl")))]
            {
                let ok_utf8 = unsafe {
                    let loc = libc::setlocale(libc::LC_CTYPE, c"".as_ptr());
                    !loc.is_null() && {
                        let cs = libc::nl_langinfo(libc::CODESET);
                        !cs.is_null() && {
                            let cs_bytes = std::ffi::CStr::from_ptr(cs).to_bytes();
                            cs_bytes.eq_ignore_ascii_case(b"UTF-8")
                                || cs_bytes.eq_ignore_ascii_case(b"UTF8")
                        }
                    }
                };
                bail_if!(!ok_utf8, Some("uninstalled_or_non_utf8_locale"));
            }
            #[cfg(not(all(unix, not(target_os = "android"), not(target_env = "musl"))))]
            {
                bail_if!(
                    !loc_lower.contains("utf-8") && !loc_lower.contains("utf8"),
                    Some("non_utf8_or_turkic_locale")
                );
            }
        }
    }
    let is_codepoint_collate = first_env(&["LC_ALL", "LC_COLLATE", "LANG"])
        .as_deref()
        .and_then(|v| v.to_str())
        .is_none_or(|s| {
            matches!(
                s.to_ascii_lowercase().as_str(),
                "c" | "posix" | "c.utf-8" | "c.utf8" | "posix.utf-8" | "posix.utf8"
            )
        });
    #[cfg(all(unix, not(target_os = "android"), not(target_env = "musl")))]
    if !is_c_locale && !is_codepoint_collate {
        let ok_collate = unsafe { !libc::setlocale(libc::LC_COLLATE, c"".as_ptr()).is_null() };
        bail_if!(!ok_collate, Some("uninstalled_or_non_utf8_locale"));
    }
    let (allow_posix_classes, allow_ranges) = (is_c_locale, is_c_locale || is_codepoint_collate);

    if flavor == RegexFlavor::Pcre2 {
        bail_if!(
            opts.patterns.len() > 1 || opts.patterns.iter().any(|p| p.contains('\n')),
            Some("pcre2_multi_pattern")
        );
        // GNU grep 3.11 (linked against PCRE2 <= 10.42 without default `PCRE2_UCP` or `(?aD)`)
        // and GNU grep 3.12 (linked against PCRE2 >= 10.43 with `PCRE2_UCP | PCRE2_EXTRA_ASCII_BSD`)
        // disagree on `(*UCP)`, inline `(?a`/`(?-a` toggles, and non-ASCII `\w`/`\W`/`\b`/`\B`/`\s`/`\S`;
        // delegating those patterns guarantees exact parity with whichever host GNU grep is installed.
        bail_if!(
            opts.patterns.iter().any(|p| {
                let has_inline_ascii_toggle = p.match_indices("(?").any(|(idx, _)| {
                    let tail = &p.as_bytes()[idx + 2..];
                    let end = tail.iter().position(|&c| matches!(c, b')' | b':')).unwrap_or(0);
                    end > 0
                        && tail[..end]
                            .iter()
                            .all(|&c| c.is_ascii_alphabetic() || c == b'-' || c == b'^')
                        && tail[..end].contains(&b'a')
                });
                p.contains("(*UCP)")
                    || p.contains("(*CR)")
                    || p.contains("(*CRLF)")
                    || p.contains("(*ANYCRLF)")
                    || p.contains("(*ANY)")
                    || p.contains("(*NUL)")
                    || has_inline_ascii_toggle
                    || (!is_c_locale
                        && [
                            r"\w",
                            r"\W",
                            r"\b",
                            r"\B",
                            r"\s",
                            r"\S",
                            "[:digit:]",
                            "[:xdigit:]",
                            "[:<:]",
                            "[:>:]",
                            "[:word:]",
                            "[:alpha:]",
                            "[:alnum:]",
                            "[:upper:]",
                            "[:lower:]",
                        ]
                        .iter()
                        .any(|esc| p.contains(esc)))
            }),
            Some("pcre2_ucp_or_ascii_toggle")
        );
    } else if opts.patterns.iter().any(|p| p.contains('\n')) {
        opts.patterns =
            opts.patterns.iter().flat_map(|p| p.split('\n').map(str::to_owned)).collect();
    }

    bail_if!(
        is_c_locale && flavor != RegexFlavor::Fixed && opts.patterns.iter().any(|p| !p.is_ascii()),
        Some("c_locale_non_ascii_regex")
    );
    bail_if!(
        opts.invert_match
            && !opts.line_regexp
            && !opts.word_regexp
            && opts.patterns.iter().any(String::is_empty),
        Some("invert_empty_pat")
    );
    bail_if!(
        opts.word_regexp
            && !opts.line_regexp
            && !is_c_locale
            && flavor != RegexFlavor::Pcre2
            && opts.patterns.iter().any(|p| if flavor == RegexFlavor::Fixed {
                p.is_empty()
            } else {
                regex_xlate::posix_pattern_may_match_empty(p, flavor == RegexFlavor::Bre)
            }),
        Some("gnu_nullable_word_utf8")
    );

    if opts.only_matching && !opts.count_only && flavor == RegexFlavor::Pcre2 {
        bail_if!(
            opts.patterns.iter().any(|p| regex_xlate::pcre2_pattern_may_match_empty(p)),
            Some("only_matching_nullable")
        );
    }

    let needs_gnu_utf8_icase = opts.ignore_case
        && !is_c_locale
        && matches!(flavor, RegexFlavor::Bre | RegexFlavor::Ere | RegexFlavor::Fixed);
    bail_if!(
        cfg!(not(unix)) && needs_gnu_utf8_icase && opts.patterns.iter().any(|p| !p.is_ascii()),
        Some("utf8_icase_non_ascii")
    );
    let fixed_promoted = needs_gnu_utf8_icase
        && flavor == RegexFlavor::Fixed
        && opts.patterns.iter().any(|p| p.contains(['i', 'I', 'k', 'K']) || !p.is_ascii());

    let non_summary =
        !opts.count_only && !opts.files_with_matches && !opts.files_without_match && !opts.quiet;
    let mut translated_patterns: Vec<String> = opts
        .patterns
        .iter()
        .map(|pat| match flavor {
            RegexFlavor::Fixed if fixed_promoted => {
                regex_xlate::fold_gnu_utf8_icase(pat, true).ok_or(Some("utf8_icase_non_ascii"))
            }
            RegexFlavor::Fixed | RegexFlavor::Pcre2 => Ok(pat.clone()),
            RegexFlavor::Bre | RegexFlavor::Ere => {
                let is_bre = flavor == RegexFlavor::Bre;
                let conv = regex_xlate::posix_to_rust_regex(
                    pat,
                    is_bre,
                    allow_posix_classes,
                    allow_ranges,
                    opts.ignore_case,
                    opts.word_regexp,
                    !opts.has_pattern_flag && opts.patterns.len() == 1,
                )
                .ok_or_else(|| Some(regex_xlate::diagnose_posix_failure(pat, is_bre)))?;
                if needs_gnu_utf8_icase {
                    regex_xlate::fold_gnu_utf8_icase(&conv, false).ok_or(Some("utf8_icase_bracket"))
                } else {
                    Ok(conv)
                }
            }
        })
        .collect::<Result<_, _>>()?;
    let max_pat_argv = if cfg!(windows) { 16 << 10 } else { 128 << 10 };
    let pat_argv_bytes: usize = translated_patterns.iter().map(|p| p.len() + 4).sum();
    bail_if!(pat_argv_bytes > max_pat_argv, Some("pattern_argv_too_large"));

    let mut line_filter = None;
    #[cfg(all(unix, not(target_os = "illumos"), not(target_os = "solaris")))]
    let (mut gnu_non_ascii_superset, mut gnu_posix_ere, mut gnu_posix_bre, mut ascii_needs_posix) =
        (None, None, None, false);
    #[cfg(any(not(unix), target_os = "illumos", target_os = "solaris"))]
    let (gnu_non_ascii_superset, gnu_posix_ere, gnu_posix_bre, ascii_needs_posix): (
        Option<String>,
        Option<String>,
        Option<String>,
        bool,
    ) = (None, None, None, false);
    if matches!(flavor, RegexFlavor::Bre | RegexFlavor::Ere) || fixed_promoted {
        let has = |marks: &[&str]| {
            translated_patterns.iter().any(|p| marks.iter().any(|m| p.contains(m)))
        };
        let needs_gnu_posix = has(&[BACKREF])
            || (!is_c_locale
                && (has(POSIX_ENGINE_MARKS)
                    || (opts.only_matching && non_summary && has(&[DIGIT_RANGE]))));
        if needs_gnu_posix {
            #[cfg(any(not(unix), target_os = "illumos", target_os = "solaris"))]
            return Err(Some(match flavor {
                RegexFlavor::Bre => "bre_complex",
                RegexFlavor::Ere => "ere_complex",
                _ => "utf8_icase_non_ascii",
            }));
            #[cfg(all(unix, not(target_os = "illumos"), not(target_os = "solaris")))]
            {
                let is_ere = flavor != RegexFlavor::Bre;
                let raw_pats: Vec<String> = if fixed_promoted {
                    opts.patterns.iter().map(|p| regex_xlate::ere_escape_fixed(p)).collect()
                } else if is_ere && cfg!(target_env = "gnu") {
                    opts.patterns
                        .iter()
                        .map(|p| regex_xlate::normalize_gnu_ere_trailing_brace(p))
                        .collect()
                } else {
                    opts.patterns.clone()
                };
                bail_if!(
                    opts.patterns
                        .iter()
                        .any(|p| regex_xlate::has_large_posix_interval(p, !is_ere, 1000)),
                    Some("posix_large_interval")
                );
                if let Some(bad_pat) =
                    first_invalid_posix_pattern(&raw_pats, is_ere, opts.ignore_case)
                {
                    return Err(Some(regex_xlate::diagnose_posix_failure(bad_pat, !is_ere)));
                }
                let superset: Vec<String> = translated_patterns
                    .iter()
                    .map(|p| regex_xlate::render(p, Rendering::NonAsciiSuperset))
                    .collect();
                let superset_joined = superset.join("\n");
                let raw_joined = raw_pats.join("\n");
                bail_if!(
                    pat_argv_bytes + superset_joined.len() + raw_joined.len() > max_pat_argv,
                    Some("pattern_argv_too_large")
                );
                gnu_non_ascii_superset = Some(superset_joined);
                if is_ere {
                    gnu_posix_ere = Some(raw_joined);
                } else {
                    gnu_posix_bre = Some(raw_joined);
                }
                ascii_needs_posix = has(&[ASCII_NEEDS_POSIX]);
            }
        }
        let glibc_selects =
            has(&[NEGATED, RANGE]) || needs_gnu_posix || (opts.word_regexp && !opts.line_regexp);
        let how = if !is_c_locale
            && has(&[DOT])
            && (glibc_selects || (opts.only_matching && non_summary))
        {
            let filter: Vec<_> = translated_patterns
                .iter()
                .map(|p| regex_xlate::render(p, Rendering::DfaSuperset))
                .collect();
            line_filter = Some(filter.join("\n"));
            Rendering::Glibc {
                bytewise: !opts.ignore_case
                    && !needs_gnu_posix
                    && !has(&[NEGATED, RANGE, WIDE, DIGIT_RANGE]),
            }
        } else {
            Rendering::Dfa
        };
        for p in &mut translated_patterns {
            *p = regex_xlate::render(p, how);
        }
    }

    let synth_never_match =
        translated_patterns.is_empty() && opts.files_without_match && !opts.invert_match;

    let mut out: Vec<OsString> =
        Vec::with_capacity(translated_patterns.len() * 2 + paths.len() + 34);
    out.extend(
        [
            "--no-config",
            "--no-heading",
            "--encoding",
            "none",
            if opts.line_number { "-n" } else { "-N" },
        ]
        .map(OsString::from),
    );
    match opts.with_filename {
        Some(true) => out.push("-H".into()),
        Some(false) => out.push("--no-filename".into()),
        None if opts.recursive && (paths.len() != 1 || first_is_dir) => out.push("-H".into()),
        None => {}
    }
    for (cond, flag) in [
        (flavor == RegexFlavor::Fixed && !fixed_promoted && !synth_never_match, "-F"),
        (flavor == RegexFlavor::Pcre2 && !synth_never_match, "-P"),
        (eff_follow, "-L"),
        (eff_follow && std::thread::available_parallelism().map_or(1, |n| n.get()) <= 1, "-j2"),
        (!eff_follow && need_sequential_walk, "-j1"),
        (opts.ignore_case, "-i"),
        (is_c_locale, "--no-unicode"),
        (opts.invert_match, "-v"),
        (opts.word_regexp && !synth_never_match, "-w"),
        (opts.line_regexp && !synth_never_match, "-x"),
        (opts.count_only, "-c"),
        (opts.count_only, "--include-zero"),
        (opts.files_with_matches, "-l"),
        (opts.files_without_match, "--files-without-match"),
        (opts.only_matching && !opts.count_only, "-o"),
        (opts.quiet, "-q"),
        (opts.no_messages, "--no-messages"),
        (opts.binary_handling == BinaryHandling::Text, "-a"),
        (opts.binary_handling == BinaryHandling::Default, "--binary"),
        (opts.byte_offset, "-b"),
        (opts.line_buffered, "--line-buffered"),
        (opts.null_path, "--null"),
        (opts.null_data, "--null-data"),
        (opts.recursive, "--hidden"),
        (opts.recursive, "--no-ignore"),
    ] {
        if cond {
            out.push(flag.into());
        }
    }
    if let Some(ref c) = opts.color_when {
        out.push(format!("--color={c}").into());
        if tty_auto_color {
            for spec in ["path:fg:magenta", "line:fg:green", "match:fg:red", "match:style:bold"] {
                out.extend([OsString::from("--colors"), OsString::from(spec)]);
            }
        }
    }
    let immediate_dir_outcome = if paths.is_empty() || saw_non_recursive_read_dir {
        bail_if!(flavor == RegexFlavor::Pcre2, Some("non_recursive_dir"));
        #[cfg(all(unix, not(target_os = "illumos"), not(target_os = "solaris")))]
        if matches!(flavor, RegexFlavor::Bre | RegexFlavor::Ere)
            && gnu_posix_ere.is_none()
            && gnu_posix_bre.is_none()
        {
            let is_ere = flavor == RegexFlavor::Ere;
            let raw_pats: Vec<String> = if is_ere && cfg!(target_env = "gnu") {
                opts.patterns
                    .iter()
                    .map(|p| regex_xlate::normalize_gnu_ere_trailing_brace(p))
                    .collect()
            } else {
                opts.patterns.clone()
            };
            bail_if!(
                opts.patterns
                    .iter()
                    .any(|p| regex_xlate::has_large_posix_interval(p, !is_ere, 1000)),
                Some("posix_large_interval")
            );
            if let Some(bad_pat) = first_invalid_posix_pattern(&raw_pats, is_ere, opts.ignore_case)
            {
                return Err(Some(regex_xlate::diagnose_posix_failure(bad_pat, !is_ere)));
            }
        }
        #[cfg(any(not(unix), target_os = "illumos", target_os = "solaris"))]
        bail_if!(
            matches!(flavor, RegexFlavor::Bre | RegexFlavor::Ere) && paths.is_empty(),
            Some("non_recursive_dir")
        );
        if paths.is_empty() {
            Some(ImmediateDirOutcome::AllSkippedDirs)
        } else {
            #[cfg(target_os = "linux")]
            {
                Some(ImmediateDirOutcome::AllNonRecursiveDirs(paths.clone()))
            }
            #[cfg(not(target_os = "linux"))]
            {
                return Err(Some("non_recursive_dir"));
            }
        }
    } else {
        None
    };

    #[cfg(unix)]
    let inproc = if immediate_dir_outcome.is_some() {
        None
    } else {
        build_inproc_plan(
            &opts,
            flavor,
            has_context,
            tty_auto_color,
            is_tty_out,
            is_c_locale,
            check_stdio,
            force_zrg,
            any_missing_operand,
            &paths,
            &cached_mds,
            stdin_remaining(),
        )
    };

    if let Some(m) = &opts.max_count {
        out.extend([OsString::from("-m"), OsString::from(m)]);
    }
    if let Some(b) = opts.before_ctx.as_ref().filter(|_| opts.before_ctx == opts.after_ctx) {
        out.extend([OsString::from("-C"), OsString::from(b)]);
    } else {
        if let Some(a) = opts.after_ctx {
            out.extend([OsString::from("-A"), OsString::from(a)]);
        }
        if let Some(b) = opts.before_ctx {
            out.extend([OsString::from("-B"), OsString::from(b)]);
        }
    }
    for ed in opts.exclude_dirs {
        out.extend([OsString::from("-g"), OsString::from(format!("!{ed}/"))]);
    }
    let mut pcre2_pat_arg_idx = None;
    if synth_never_match {
        out.extend([OsString::from("-e"), OsString::from("a^")]);
    } else if translated_patterns.is_empty() {
        let empty_f = opts.empty_pattern_file.ok_or(Some("empty_pattern_file"))?;
        out.extend([OsString::from("-f"), OsString::from(empty_f)]);
    } else {
        for tp in translated_patterns {
            out.push(OsString::from("-e"));
            if flavor == RegexFlavor::Pcre2 {
                pcre2_pat_arg_idx = Some(out.len());
            }
            out.push(OsString::from(tp));
        }
    }
    out.push("--".into());
    out.extend(paths.iter().map(OsString::from));

    let posix_longest =
        flavor != RegexFlavor::Pcre2 && non_summary && (opts.only_matching || tty_auto_color);

    Ok(TranslatedZrg {
        args: out,
        gnu_file_globs: (!opts.file_globs.is_empty()).then(|| opts.file_globs.join("\n")),
        gnu_line_filter: line_filter,
        gnu_non_ascii_superset,
        gnu_posix_ere,
        gnu_posix_bre,
        env_flags: [
            (
                "ZRG_GNU_UTF8_CHECK",
                !is_c_locale
                    && opts.binary_handling != BinaryHandling::Text
                    && !opts.only_matching
                    && non_summary,
            ),
            (
                "ZRG_GNU_UTF8_ONLY_MATCH",
                !is_c_locale
                    && opts.only_matching
                    && opts.binary_handling != BinaryHandling::Text
                    && non_summary,
            ),
            ("ZRG_GNU_BINARY_CONVERT", opts.binary_handling == BinaryHandling::Default),
            ("ZRG_GNU_IMPLICIT_CWD", implicit_cwd),
            ("ZRG_GNU_EXPLICIT_BINARY_QUIT", explicit_binary_quit),
            ("ZRG_GNU_POSIX_LONGEST", posix_longest),
            ("ZRG_GNU_ASCII_NEEDS_POSIX", ascii_needs_posix),
        ],
        needs_pcre2: flavor == RegexFlavor::Pcre2 && !synth_never_match,
        explicit_binary_quit,
        pcre2_pat_arg_idx,
        files_without_match: opts.files_without_match,
        null_path: opts.null_path,
        has_max_count: opts.max_count.is_some(),
        #[cfg(target_os = "linux")]
        no_messages: opts.no_messages,
        immediate_dir_outcome,
        #[cfg(unix)]
        inproc,
    })
}

#[cfg(unix)]
fn parse_inproc_branch(branch: &str, flavor: RegexFlavor, ignore_case: bool) -> Option<InprocPat> {
    let b = branch.as_bytes();
    if b.is_empty() {
        return None;
    }
    let anchor_start = b[0] == b'^';
    let mut i = usize::from(anchor_start);
    let mut end = b.len();
    let mut anchor_end = false;
    if end > i && b[end - 1] == b'$' {
        let bs = b[i..end - 1].iter().rev().take_while(|&&c| c == b'\\').count();
        if bs % 2 == 0 {
            anchor_end = true;
            end -= 1;
        }
    }
    let mut lit = Vec::with_capacity(end - i);
    while i < end {
        let ch = b[i];
        if ch == b'\\' {
            let &esc = b.get(i + 1).filter(|_| i + 1 < end)?;
            let ok = match flavor {
                RegexFlavor::Bre => {
                    matches!(esc, b'^' | b'.' | b'[' | b'$' | b'*' | b'\\')
                        || (cfg!(target_env = "gnu") && matches!(esc, b']' | b'}' | b'-'))
                }
                RegexFlavor::Ere => {
                    matches!(
                        esc,
                        b'^' | b'.'
                            | b'['
                            | b']'
                            | b'$'
                            | b'('
                            | b')'
                            | b'|'
                            | b'*'
                            | b'+'
                            | b'?'
                            | b'{'
                            | b'}'
                            | b'\\'
                    ) || (cfg!(target_env = "gnu") && esc == b'-')
                }
                _ => false,
            };
            if !ok {
                return None;
            }
            lit.push(if ignore_case { esc.to_ascii_lowercase() } else { esc });
            i += 2;
        } else {
            let is_meta = match flavor {
                RegexFlavor::Bre => matches!(ch, b'.' | b'*' | b'[' | b'^' | b'$'),
                RegexFlavor::Ere => matches!(
                    ch,
                    b'.' | b'*'
                        | b'+'
                        | b'?'
                        | b'['
                        | b']'
                        | b'('
                        | b')'
                        | b'{'
                        | b'}'
                        | b'|'
                        | b'^'
                        | b'$'
                ),
                _ => true,
            };
            if is_meta {
                return None;
            }
            lit.push(if ignore_case { ch.to_ascii_lowercase() } else { ch });
            i += 1;
        }
    }
    (!lit.is_empty() || (anchor_start && anchor_end)).then_some(InprocPat {
        bytes: lit,
        anchor_start,
        anchor_end,
    })
}

#[cfg(unix)]
fn push_inproc_pattern(
    pat: &str,
    flavor: RegexFlavor,
    ignore_case: bool,
    dst: &mut Vec<InprocPat>,
) -> Option<()> {
    if pat.is_empty() || !pat.is_ascii() {
        return None;
    }
    match flavor {
        RegexFlavor::Fixed => {
            dst.push(InprocPat {
                bytes: if ignore_case {
                    pat.as_bytes().to_ascii_lowercase()
                } else {
                    pat.as_bytes().to_vec()
                },
                anchor_start: false,
                anchor_end: false,
            });
            Some(())
        }
        RegexFlavor::Ere => {
            let b = pat.as_bytes();
            let (mut start, mut i) = (0usize, 0usize);
            while i < b.len() {
                if b[i] == b'\\' {
                    i += 2;
                    continue;
                }
                if b[i] == b'|' {
                    dst.push(parse_inproc_branch(&pat[start..i], flavor, ignore_case)?);
                    start = i + 1;
                }
                i += 1;
            }
            dst.push(parse_inproc_branch(&pat[start..], flavor, ignore_case)?);
            (dst.len() <= 16).then_some(())
        }
        RegexFlavor::Bre => {
            let b = pat.as_bytes();
            let (mut start, mut i) = (0usize, 0usize);
            while i < b.len() {
                if b[i] == b'\\' {
                    if b.get(i + 1) == Some(&b'|') && cfg!(target_env = "gnu") {
                        dst.push(parse_inproc_branch(&pat[start..i], flavor, ignore_case)?);
                        start = i + 2;
                        i += 2;
                        continue;
                    }
                    i += 2;
                    continue;
                }
                i += 1;
            }
            dst.push(parse_inproc_branch(&pat[start..], flavor, ignore_case)?);
            (dst.len() <= 16).then_some(())
        }
        RegexFlavor::Pcre2 => None,
    }
}

#[cfg(all(unix, target_env = "gnu"))]
fn has_unmatched_ere_parens(pat: &str) -> bool {
    let b = pat.as_bytes();
    let mut i = 0;
    let mut depth = 0i32;
    let mut in_bracket = false;
    while i < b.len() {
        if in_bracket {
            if b[i] == b'['
                && let Some(&d @ (b':' | b'.' | b'=')) = b.get(i + 1)
                && let Some(rel) =
                    b.get(i + 2..).and_then(|s| s.windows(2).position(|w| w == [d, b']']))
            {
                i += 4 + rel;
                continue;
            }
            if b[i] == b']' {
                in_bracket = false;
            }
            i += 1;
            continue;
        }
        match b[i] {
            b'\\' => i = (i + 2).min(b.len()),
            b'[' => {
                in_bracket = true;
                i += 1;
                if b.get(i) == Some(&b'^') {
                    i += 1;
                }
                if b.get(i) == Some(&b']') {
                    i += 1;
                }
            }
            b'(' => {
                depth += 1;
                i += 1;
            }
            b')' => {
                if depth == 0 {
                    return true;
                }
                depth -= 1;
                i += 1;
            }
            _ => i += 1,
        }
    }
    depth != 0 || in_bracket
}

#[cfg(all(unix, target_env = "gnu"))]
fn build_gnu_posix_matchers(
    opts: &GrepOpts,
    flavor: RegexFlavor,
    _is_c_locale: bool,
) -> Option<Vec<GnuPosixRegex>> {
    if !matches!(flavor, RegexFlavor::Bre | RegexFlavor::Ere)
        || !(1..=8).contains(&opts.patterns.len())
    {
        return None;
    }
    for p in &opts.patterns {
        if p.is_empty()
            || !p.is_ascii()
            || p.as_bytes().contains(&0)
            || p.contains('\n')
            || regex_xlate::has_large_posix_interval(p, flavor == RegexFlavor::Bre, 128)
        {
            return None;
        }
        if (opts.word_regexp || opts.line_regexp)
            && p.as_bytes().windows(2).any(|w| w[0] == b'\\' && w[1].is_ascii_digit())
        {
            return None;
        }
    }
    unsafe {
        libc::setlocale(libc::LC_CTYPE, c"".as_ptr());
        libc::setlocale(libc::LC_COLLATE, c"".as_ptr());
    }
    let mut cflags = libc::REG_NOSUB;
    if flavor == RegexFlavor::Ere {
        cflags |= libc::REG_EXTENDED;
    }
    if opts.ignore_case {
        cflags |= libc::REG_ICASE;
    }
    let mut out = Vec::with_capacity(opts.patterns.len());
    for p in &opts.patterns {
        let base: std::borrow::Cow<'_, str> = if flavor == RegexFlavor::Ere {
            std::borrow::Cow::Owned(regex_xlate::normalize_gnu_ere_trailing_brace(p))
        } else {
            std::borrow::Cow::Borrowed(p.as_str())
        };
        if flavor == RegexFlavor::Ere
            && (opts.line_regexp || opts.word_regexp)
            && has_unmatched_ere_parens(&base)
        {
            return None;
        }
        let wrapped = if opts.line_regexp {
            if flavor == RegexFlavor::Ere {
                format!("^({base})$")
            } else {
                format!("^\\({base}\\)$")
            }
        } else if opts.word_regexp {
            if flavor == RegexFlavor::Ere {
                format!("(^|[^[:alnum:]_])({base})($|[^[:alnum:]_])")
            } else {
                format!("\\(^\\|[^[:alnum:]_]\\)\\({base}\\)\\($\\|[^[:alnum:]_]\\)")
            }
        } else {
            base.into_owned()
        };
        let cpat = std::ffi::CString::new(wrapped).ok()?;
        let mut raw: libc::regex_t = unsafe { std::mem::zeroed() };
        if unsafe { libc::regcomp(&mut raw, cpat.as_ptr(), cflags) } != 0 {
            return None;
        }
        out.push(GnuPosixRegex(raw));
    }
    Some(out)
}

#[cfg(unix)]
#[allow(clippy::too_many_arguments)]
fn build_inproc_plan(
    opts: &GrepOpts,
    flavor: RegexFlavor,
    has_context: bool,
    tty_auto_color: bool,
    is_tty_out: bool,
    is_c_locale: bool,
    check_stdio: bool,
    force_zrg: bool,
    any_missing_operand: bool,
    paths: &[String],
    cached_mds: &[Option<Result<fs::Metadata, ()>>],
    stdin_rem: Option<u64>,
) -> Option<InprocPlan> {
    if force_zrg
        || !check_stdio
        || has_context
        || tty_auto_color
        || opts.color_when.as_deref() == Some("always")
        || opts.only_matching
        || opts.files_without_match
        || opts.null_data
        || (opts.null_path && !opts.files_with_matches)
        || !opts.file_globs.is_empty()
        || !opts.exclude_dirs.is_empty()
        || opts.patterns.is_empty()
    {
        return None;
    }
    let has_isk_icase = opts.ignore_case
        && !is_c_locale
        && opts.patterns.iter().any(|p| p.contains(['i', 'I', 's', 'S', 'k', 'K']));
    let mut lit_pats = Vec::with_capacity(opts.patterns.len());
    let all_lit = opts
        .patterns
        .iter()
        .all(|p| push_inproc_pattern(p, flavor, opts.ignore_case, &mut lit_pats).is_some());
    let all_silent_missing = opts.no_messages
        && !opts.recursive
        && flavor != RegexFlavor::Pcre2
        && (1..=8).contains(&paths.len())
        && !paths.iter().any(|p| p == "-")
        && cached_mds.len() == paths.len()
        && cached_mds.iter().all(|s| matches!(s, Some(Err(()))));
    let matcher = if all_lit {
        InprocMatcher::Literals(lit_pats)
    } else if all_silent_missing {
        #[cfg(all(unix, not(target_os = "illumos"), not(target_os = "solaris")))]
        if matches!(flavor, RegexFlavor::Bre | RegexFlavor::Ere)
            && first_invalid_posix_pattern(
                &opts.patterns,
                flavor == RegexFlavor::Ere,
                opts.ignore_case,
            )
            .is_some()
        {
            return None;
        }
        InprocMatcher::MissingOnly
    } else {
        #[cfg(target_env = "gnu")]
        {
            InprocMatcher::GnuPosix(build_gnu_posix_matchers(opts, flavor, is_c_locale)?)
        }
        #[cfg(not(target_env = "gnu"))]
        {
            return None;
        }
    };
    let is_lit_matcher = matches!(matcher, InprocMatcher::Literals(_));
    let max_count = match opts.max_count.as_deref() {
        Some(s) => Some(s.parse::<u64>().ok().filter(|&v| v > 0)?),
        None => None,
    };
    let limit: u64 = if !is_lit_matcher {
        65_536
    } else if !opts.ignore_case {
        524_288
    } else {
        262_144
    };
    let stdin_cap: u64 = if is_lit_matcher { 262_144 } else { 65_536 };
    let stdin_mode = if paths.len() == 1 && paths[0] == "-" {
        if opts.recursive || !opts.stdin_pat_indices.is_empty() {
            return None;
        }
        if let Some(rem) = stdin_rem {
            if rem > stdin_cap {
                return None;
            }
            StdinMode::Seekable
        } else if !opts.line_buffered
            && (opts.quiet
                || opts.files_with_matches
                || ((!is_tty_out || opts.count_only)
                    && max_count.is_none()
                    && opts.binary_handling != BinaryHandling::WithoutMatch))
        {
            StdinMode::Piped
        } else {
            return None;
        }
    } else if (1..=8).contains(&paths.len())
        && (!any_missing_operand || (opts.no_messages && !opts.recursive))
        && !paths.iter().any(|p| p == "-")
    {
        let mut total = 0u64;
        for slot in cached_mds {
            match slot {
                Some(Ok(md)) => {
                    if !md.is_file() {
                        return None;
                    }
                    total = total.saturating_add(md.len());
                    if total >= limit {
                        return None;
                    }
                }
                Some(Err(())) if opts.no_messages && !opts.recursive => {}
                _ => return None,
            }
        }
        StdinMode::None
    } else {
        return None;
    };
    Some(InprocPlan {
        matcher,
        paths: paths.to_vec(),
        stdin_mode,
        ignore_case: opts.ignore_case,
        has_isk_icase,
        invert_match: opts.invert_match,
        line_regexp: opts.line_regexp,
        word_regexp: opts.word_regexp,
        count_only: opts.count_only,
        files_with_matches: opts.files_with_matches,
        quiet: opts.quiet,
        no_messages: opts.no_messages,
        line_number: opts.line_number,
        byte_offset: opts.byte_offset,
        show_filename: opts.with_filename.unwrap_or(paths.len() > 1),
        null_path: opts.null_path,
        binary_text: opts.binary_handling == BinaryHandling::Text,
        is_c_locale,
        max_count,
    })
}

#[cfg(unix)]
#[inline]
fn is_ascii_word_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

#[cfg(unix)]
#[inline]
fn has_word_bounds(line: &[u8], idx: usize, end: usize) -> bool {
    (idx == 0 || !is_ascii_word_byte(line[idx - 1]))
        && (end == line.len() || !is_ascii_word_byte(line[end]))
}

#[cfg(unix)]
#[inline]
fn contains_subslice_word(hay: &[u8], needle: &[u8], word: bool) -> bool {
    let n = needle.len();
    if n == 0 {
        return !word || (0..=hay.len()).any(|idx| has_word_bounds(hay, idx, idx));
    }
    if n > hay.len() {
        return false;
    }
    let first = needle[0];
    if n == 1 {
        if !word {
            return hay.contains(&first);
        }
        let mut pos = 0;
        while let Some(rel) = hay[pos..].iter().position(|&b| b == first) {
            let idx = pos + rel;
            if has_word_bounds(hay, idx, idx + 1) {
                return true;
            }
            pos = idx + 1;
        }
        return false;
    }
    let last = needle[n - 1];
    let end = hay.len() - n;
    let mut pos = 0;
    while let Some(rel) = hay[pos..=end].iter().position(|&b| b == first) {
        let idx = pos + rel;
        if hay[idx + n - 1] == last
            && hay[idx + 1..idx + n - 1] == needle[1..n - 1]
            && (!word || has_word_bounds(hay, idx, idx + n))
        {
            return true;
        }
        pos = idx + 1;
    }
    false
}

#[cfg(unix)]
#[inline]
fn contains_subslice_icase_word(hay: &[u8], needle_lower: &[u8], word: bool) -> bool {
    let n = needle_lower.len();
    if n == 0 {
        return !word || (0..=hay.len()).any(|idx| has_word_bounds(hay, idx, idx));
    }
    if n > hay.len() {
        return false;
    }
    let first_lo = needle_lower[0];
    let first_hi = first_lo.to_ascii_uppercase();
    if n == 1 {
        if !word {
            return hay.iter().any(|&b| b == first_lo || b == first_hi);
        }
        let mut pos = 0;
        while let Some(rel) = hay[pos..].iter().position(|&b| b == first_lo || b == first_hi) {
            let idx = pos + rel;
            if has_word_bounds(hay, idx, idx + 1) {
                return true;
            }
            pos = idx + 1;
        }
        return false;
    }
    let last_lo = needle_lower[n - 1];
    let end = hay.len() - n;
    let mut pos = 0;
    while let Some(rel) = hay[pos..=end].iter().position(|&b| b == first_lo || b == first_hi) {
        let idx = pos + rel;
        if hay[idx + n - 1].to_ascii_lowercase() == last_lo
            && hay[idx + 1..idx + n - 1].eq_ignore_ascii_case(&needle_lower[1..n - 1])
            && (!word || has_word_bounds(hay, idx, idx + n))
        {
            return true;
        }
        pos = idx + 1;
    }
    false
}

#[cfg(unix)]
fn push_u64_ascii(buf: &mut Vec<u8>, mut val: u64) {
    let mut tmp = [0u8; 20];
    let mut i = 20;
    loop {
        i -= 1;
        tmp[i] = b'0' + (val % 10) as u8;
        val /= 10;
        if val == 0 {
            break;
        }
    }
    buf.extend_from_slice(&tmp[i..]);
}

#[cfg(unix)]
enum InprocOutcome {
    Done(i32),
    Fallback,
    ForwardStdin(Vec<u8>),
}

#[cfg(unix)]
#[inline]
fn read_raw_stdin_excluding_pipe_wait(
    buf: &mut [u8],
    t0: &mut Option<Instant>,
) -> std::io::Result<usize> {
    if t0.is_some() {
        let mut pfd = libc::pollfd { fd: libc::STDIN_FILENO, events: libc::POLLIN, revents: 0 };
        if unsafe { libc::poll(&mut pfd, 1, 0) } == 0 {
            let wait_t0 = Instant::now();
            loop {
                let rc = unsafe { libc::poll(&mut pfd, 1, -1) };
                if rc >= 0
                    || std::io::Error::last_os_error().kind() != std::io::ErrorKind::Interrupted
                {
                    break;
                }
            }
            if let Some(start) = t0 {
                *start += wait_t0.elapsed();
            }
        }
    }
    loop {
        let n = unsafe {
            libc::read(libc::STDIN_FILENO, buf.as_mut_ptr().cast::<libc::c_void>(), buf.len())
        };
        if n >= 0 {
            return Ok(n as usize);
        }
        let err = std::io::Error::last_os_error();
        if err.kind() != std::io::ErrorKind::Interrupted {
            return Err(err);
        }
    }
}

#[cfg(unix)]
#[inline]
fn match_inproc_pat(
    line: &[u8],
    pat: &InprocPat,
    line_regexp: bool,
    word_regexp: bool,
    ignore_case: bool,
) -> bool {
    let n = pat.bytes.len();
    if line_regexp || (pat.anchor_start && pat.anchor_end) {
        return if ignore_case {
            line.eq_ignore_ascii_case(&pat.bytes)
        } else {
            line == pat.bytes.as_slice()
        };
    }
    if n > line.len() {
        return false;
    }
    if pat.anchor_start {
        let eq = if ignore_case {
            line[..n].eq_ignore_ascii_case(&pat.bytes)
        } else {
            &line[..n] == pat.bytes.as_slice()
        };
        return eq && (!word_regexp || has_word_bounds(line, 0, n));
    }
    if pat.anchor_end {
        let idx = line.len() - n;
        let tail = &line[idx..];
        let eq = if ignore_case {
            tail.eq_ignore_ascii_case(&pat.bytes)
        } else {
            tail == pat.bytes.as_slice()
        };
        return eq && (!word_regexp || has_word_bounds(line, idx, line.len()));
    }
    if ignore_case {
        contains_subslice_icase_word(line, &pat.bytes, word_regexp)
    } else {
        contains_subslice_word(line, &pat.bytes, word_regexp)
    }
}

#[cfg(unix)]
#[inline]
fn inproc_chunk_disallowed(plan: &InprocPlan, chunk: &[u8]) -> bool {
    if ((plan.word_regexp && !plan.is_c_locale) || plan.has_isk_icase) && !chunk.is_ascii() {
        return true;
    }
    if !plan.binary_text && chunk.contains(&0) {
        return true;
    }
    #[cfg(target_env = "gnu")]
    if matches!(plan.matcher, InprocMatcher::GnuPosix(_))
        && (!chunk.is_ascii() || chunk.contains(&0))
    {
        return true;
    }
    false
}

#[cfg(unix)]
#[inline]
fn match_inproc_line(plan: &InprocPlan, line: &[u8], cstr_buf: &mut Vec<u8>) -> bool {
    match &plan.matcher {
        InprocMatcher::Literals(pats) => {
            let _ = cstr_buf;
            pats.iter().any(|p| {
                match_inproc_pat(line, p, plan.line_regexp, plan.word_regexp, plan.ignore_case)
            })
        }
        #[cfg(target_env = "gnu")]
        InprocMatcher::GnuPosix(rxs) => {
            cstr_buf.clear();
            cstr_buf.extend_from_slice(line);
            cstr_buf.push(0);
            let ptr = cstr_buf.as_ptr().cast::<libc::c_char>();
            rxs.iter()
                .any(|rx| unsafe { libc::regexec(&rx.0, ptr, 0, std::ptr::null_mut(), 0) == 0 })
        }
        InprocMatcher::MissingOnly => false,
    }
}

#[cfg(unix)]
fn try_run_inproc(prog: &str, argv0: &OsStr, plan: &InprocPlan) -> InprocOutcome {
    let mut t0 = is_telemetry_enabled().then(Instant::now);
    let abort_write = |err: std::io::Error| -> ! {
        let msg = err.to_string();
        report(format_args!(
            "{}: write error: {}",
            argv0.to_string_lossy(),
            strip_os_error_suffix(&msg)
        ));
        std::process::exit(2);
    };
    let arm_sigpipe = || {
        let flags = PRE_RT_FLAGS.load(std::sync::atomic::Ordering::Relaxed);
        unsafe {
            libc::signal(
                libc::SIGPIPE,
                if (flags & 0b001) != 0 { libc::SIG_IGN } else { libc::SIG_DFL },
            );
        }
    };
    let is_lit_matcher = matches!(plan.matcher, InprocMatcher::Literals(_));
    let stdin_cap: usize = if is_lit_matcher { 262_144 } else { 65_536 };

    let mut inputs: Vec<(&str, Vec<u8>)> = Vec::with_capacity(plan.paths.len());
    let mut had_open_err = false;
    match plan.stdin_mode {
        StdinMode::Seekable => {
            let orig_pos = unsafe { libc::lseek(libc::STDIN_FILENO, 0, libc::SEEK_CUR) };
            if orig_pos < 0 {
                return InprocOutcome::Fallback;
            }
            let mut buf = Vec::with_capacity(4096);
            let read_ok =
                std::io::stdin().lock().take((stdin_cap as u64) + 1).read_to_end(&mut buf).is_ok();
            if !read_ok
                || buf.len() > stdin_cap
                || inproc_chunk_disallowed(plan, &buf)
                || (!plan.binary_text && !plan.is_c_locale && std::str::from_utf8(&buf).is_err())
            {
                unsafe {
                    let _ = libc::lseek(libc::STDIN_FILENO, orig_pos, libc::SEEK_SET);
                }
                return InprocOutcome::Fallback;
            }
            inputs.push(("(standard input)", buf));
        }
        StdinMode::Piped if plan.quiet || plan.files_with_matches => {
            let mut buf = Vec::with_capacity(8192);
            let mut chunk = [0u8; 8192];
            let mut cstr_buf = Vec::with_capacity(256);
            let mut scan_pos = 0usize;
            loop {
                let n = match read_raw_stdin_excluding_pipe_wait(&mut chunk, &mut t0) {
                    Ok(n) => n,
                    Err(_) if buf.is_empty() => return InprocOutcome::Fallback,
                    Err(_) => return InprocOutcome::ForwardStdin(buf),
                };
                if n > 0 {
                    buf.extend_from_slice(&chunk[..n]);
                    if buf.len() > stdin_cap || inproc_chunk_disallowed(plan, &chunk[..n]) {
                        return InprocOutcome::ForwardStdin(buf);
                    }
                }
                while scan_pos < buf.len() {
                    let line_end = match buf[scan_pos..].iter().position(|&b| b == b'\n') {
                        Some(rel) => scan_pos + rel,
                        None if n == 0 => buf.len(),
                        None => break,
                    };
                    let line = &buf[scan_pos..line_end];
                    scan_pos = (line_end + 1).min(buf.len());
                    if !plan.binary_text
                        && !plan.is_c_locale
                        && !line.is_ascii()
                        && std::str::from_utf8(line).is_err()
                    {
                        return InprocOutcome::ForwardStdin(buf);
                    }
                    let raw_hit = match_inproc_line(plan, line, &mut cstr_buf);
                    let matched = if plan.invert_match { !raw_hit } else { raw_hit };
                    if matched {
                        arm_sigpipe();
                        if !plan.quiet {
                            let mut stdout = std::io::stdout().lock();
                            let mut out_buf = Vec::with_capacity(20);
                            if plan.show_filename || plan.files_with_matches {
                                out_buf.extend_from_slice(b"(standard input)");
                                out_buf.push(if plan.null_path { 0 } else { b'\n' });
                            }
                            if let Err(e) = stdout.write_all(&out_buf).and_then(|()| stdout.flush())
                            {
                                abort_write(e);
                            }
                        }
                        if let Some(start) = t0 {
                            let wall_us =
                                u64::try_from(start.elapsed().as_micros()).unwrap_or(u64::MAX);
                            let (cpu_us, rss_kib) = rusage_cpu_rss_kib(libc::RUSAGE_SELF);
                            append_telemetry_row(
                                prog,
                                "single_or_seq",
                                wall_us,
                                cpu_us,
                                rss_kib,
                                0,
                            );
                        }
                        return InprocOutcome::Done(0);
                    }
                }
                if n == 0 {
                    arm_sigpipe();
                    let mut stdout = std::io::stdout().lock();
                    if let Err(e) = stdout.flush() {
                        abort_write(e);
                    }
                    drop(stdout);
                    if let Some(start) = t0 {
                        let wall_us =
                            u64::try_from(start.elapsed().as_micros()).unwrap_or(u64::MAX);
                        let (cpu_us, rss_kib) = rusage_cpu_rss_kib(libc::RUSAGE_SELF);
                        append_telemetry_row(prog, "single_or_seq", wall_us, cpu_us, rss_kib, 1);
                    }
                    return InprocOutcome::Done(1);
                }
            }
        }
        StdinMode::Piped => {
            let mut buf = Vec::with_capacity(8192);
            let mut chunk = [0u8; 8192];
            let mut read_ok = true;
            while buf.len() <= stdin_cap {
                let want = (stdin_cap + 1 - buf.len()).min(chunk.len());
                match read_raw_stdin_excluding_pipe_wait(&mut chunk[..want], &mut t0) {
                    Ok(0) => break,
                    Ok(n) => buf.extend_from_slice(&chunk[..n]),
                    Err(_) => {
                        read_ok = false;
                        break;
                    }
                }
            }
            if !read_ok && buf.is_empty() {
                return InprocOutcome::Fallback;
            }
            if !read_ok
                || buf.len() > stdin_cap
                || inproc_chunk_disallowed(plan, &buf)
                || (!plan.binary_text && !plan.is_c_locale && std::str::from_utf8(&buf).is_err())
            {
                return InprocOutcome::ForwardStdin(buf);
            }
            inputs.push(("(standard input)", buf));
        }
        StdinMode::None => {
            let cap: usize = if !is_lit_matcher {
                65_536
            } else if !plan.ignore_case {
                524_288
            } else {
                262_144
            };
            let mut total = 0usize;
            for p in &plan.paths {
                let Ok(mut f) = fs::File::open(p) else {
                    if plan.no_messages {
                        had_open_err = true;
                        continue;
                    }
                    return InprocOutcome::Fallback;
                };
                if matches!(plan.matcher, InprocMatcher::MissingOnly) {
                    return InprocOutcome::Fallback;
                }
                let Ok(md) = f.metadata() else {
                    return InprocOutcome::Fallback;
                };
                if !md.is_file() {
                    return InprocOutcome::Fallback;
                }
                let mut buf = Vec::with_capacity(md.len().min(cap as u64) as usize + 1);
                if (&mut f).take((cap as u64) + 1).read_to_end(&mut buf).is_err() {
                    return InprocOutcome::Fallback;
                }
                total = total.saturating_add(buf.len());
                if total > cap
                    || inproc_chunk_disallowed(plan, &buf)
                    || (!plan.binary_text
                        && !plan.is_c_locale
                        && std::str::from_utf8(&buf).is_err())
                {
                    return InprocOutcome::Fallback;
                }
                inputs.push((p.as_str(), buf));
            }
        }
    }

    arm_sigpipe();

    let mut out_buf = Vec::with_capacity(4096);
    let mut cstr_buf = Vec::with_capacity(256);
    let mut stdout = std::io::stdout().lock();
    let mut any_match = false;

    for (disp_name, data) in &inputs {
        let mut file_matches = 0u64;
        if plan.max_count != Some(0) && !data.is_empty() {
            let mut pos = 0usize;
            let mut line_no = 0u64;
            while pos < data.len() {
                line_no += 1;
                let line_start = pos;
                let line_end = match data[pos..].iter().position(|&b| b == b'\n') {
                    Some(rel) => {
                        pos += rel + 1;
                        line_start + rel
                    }
                    None => {
                        pos = data.len();
                        data.len()
                    }
                };
                let line = &data[line_start..line_end];
                let raw_hit = match_inproc_line(plan, line, &mut cstr_buf);
                let matched = if plan.invert_match { !raw_hit } else { raw_hit };
                if !matched {
                    continue;
                }
                any_match = true;
                file_matches += 1;
                if plan.quiet {
                    break;
                }
                if plan.files_with_matches {
                    out_buf.extend_from_slice(disp_name.as_bytes());
                    out_buf.push(if plan.null_path { 0 } else { b'\n' });
                    break;
                }
                if !plan.count_only {
                    if plan.show_filename {
                        out_buf.extend_from_slice(disp_name.as_bytes());
                        out_buf.push(b':');
                    }
                    if plan.line_number {
                        push_u64_ascii(&mut out_buf, line_no);
                        out_buf.push(b':');
                    }
                    if plan.byte_offset {
                        push_u64_ascii(&mut out_buf, line_start as u64);
                        out_buf.push(b':');
                    }
                    out_buf.extend_from_slice(line);
                    out_buf.push(b'\n');
                    if out_buf.len() >= 65_536 {
                        if let Err(e) = stdout.write_all(&out_buf) {
                            abort_write(e);
                        }
                        out_buf.clear();
                    }
                }
                if plan.max_count == Some(file_matches) {
                    break;
                }
            }
        }
        if plan.quiet && any_match {
            break;
        }
        if plan.count_only && !plan.quiet && !plan.files_with_matches {
            if plan.show_filename {
                out_buf.extend_from_slice(disp_name.as_bytes());
                out_buf.push(b':');
            }
            push_u64_ascii(&mut out_buf, file_matches);
            out_buf.push(b'\n');
        }
    }

    if !out_buf.is_empty()
        && let Err(e) = stdout.write_all(&out_buf)
    {
        abort_write(e);
    }
    if let Err(e) = stdout.flush() {
        abort_write(e);
    }
    drop(stdout);

    let exit_code: i32 = if plan.quiet && any_match {
        0
    } else if had_open_err {
        2
    } else if any_match {
        0
    } else {
        1
    };
    if let Some(start) = t0 {
        let wall_us = u64::try_from(start.elapsed().as_micros()).unwrap_or(u64::MAX);
        let (cpu_us, rss_kib) = rusage_cpu_rss_kib(libc::RUSAGE_SELF);
        append_telemetry_row(prog, "single_or_seq", wall_us, cpu_us, rss_kib, exit_code as u64);
    }
    InprocOutcome::Done(exit_code)
}

#[cfg(all(unix, not(target_os = "illumos"), not(target_os = "solaris")))]
fn first_invalid_posix_pattern(raw_patterns: &[String], is_ere: bool, icase: bool) -> Option<&str> {
    static LOCALE_INIT: std::sync::Once = std::sync::Once::new();
    LOCALE_INIT.call_once(|| {
        // SAFETY: Initializes CTYPE and COLLATE once from process environment.
        unsafe {
            let empty = c"".as_ptr();
            let _ = libc::setlocale(libc::LC_CTYPE, empty);
            let _ = libc::setlocale(libc::LC_COLLATE, empty);
        }
    });
    let icase_flag = if icase { libc::REG_ICASE } else { 0 };
    for pat in raw_patterns {
        #[cfg(target_env = "gnu")]
        let (Ok(cstr), base_flag) =
            (std::ffi::CString::new(pat.as_str()), if is_ere { libc::REG_EXTENDED } else { 0 })
        else {
            return Some(pat.as_str());
        };
        #[cfg(not(target_env = "gnu"))]
        let (cstr_res, base_flag) = if regex_xlate::uses_native_posix_bre(pat, is_ere) {
            (std::ffi::CString::new(pat.as_str()), 0)
        } else {
            (
                std::ffi::CString::new(regex_xlate::portable_ere_for_regcomp(pat, is_ere)),
                libc::REG_EXTENDED,
            )
        };
        #[cfg(not(target_env = "gnu"))]
        let Ok(cstr) = cstr_res else {
            return Some(pat.as_str());
        };
        let mut raw = std::mem::MaybeUninit::<libc::regex_t>::zeroed();
        // SAFETY: `cstr` is a valid NUL-terminated string and `raw` is writable.
        let rc = unsafe { libc::regcomp(raw.as_mut_ptr(), cstr.as_ptr(), base_flag | icase_flag) };
        if rc != 0 {
            return Some(pat.as_str());
        }
        // SAFETY: `rc == 0` guarantees `raw` is initialized.
        unsafe {
            libc::regfree(raw.as_mut_ptr());
        }
    }
    None
}

fn run_files_without_match<R>(
    mut cmd: Command,
    tx: &TranslatedZrg,
    argv0: &OsStr,
    on_fail: impl FnOnce() -> R,
) -> R {
    let mut c_args = Vec::with_capacity(tx.args.len() + 6);
    let mut k = 0;
    while k < tx.args.len() {
        if tx.args[k] == "--" {
            break;
        }
        match tx.args[k].to_str() {
            Some("--encoding" | "-m" | "-g" | "-e" | "-f" | "--colors") => {
                c_args.push(tx.args[k].clone());
                if let Some(val) = tx.args.get(k + 1) {
                    c_args.push(val.clone());
                }
                k += 2;
            }
            Some("--files-without-match" | "--no-filename" | "-H" | "--null") => {
                k += 1;
            }
            _ => {
                c_args.push(tx.args[k].clone());
                k += 1;
            }
        }
    }
    c_args.extend(["-H", "--null", "-c", "--include-zero"].map(OsString::from));
    if !tx.has_max_count {
        c_args.extend(["-m", "1"].map(OsString::from));
    }
    c_args.extend_from_slice(&tx.args[k..]);
    cmd.args(c_args).stdout(Stdio::piped());

    #[cfg(unix)]
    {
        let flags = PRE_RT_FLAGS.load(std::sync::atomic::Ordering::Relaxed);
        unsafe {
            libc::signal(
                libc::SIGPIPE,
                if (flags & 0b001) != 0 { libc::SIG_IGN } else { libc::SIG_DFL },
            );
            cmd.pre_exec(move || {
                libc::signal(libc::SIGPIPE, libc::SIG_DFL);
                if (flags & 0b010) != 0 {
                    libc::close(libc::STDIN_FILENO);
                }
                Ok(())
            });
        }
    }

    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(_) => return on_fail(),
    };
    let sep = if tx.null_path { b'\0' } else { b'\n' };
    if let Some(mut rd) = child.stdout.take() {
        let mut out = std::io::stdout().lock();
        let mut rem = Vec::with_capacity(4096);
        let mut chunk = [0u8; 65_536];
        let mut out_buf = Vec::with_capacity(65_536);
        let abort_write = |err: std::io::Error, mut ch: std::process::Child| -> ! {
            let _ = ch.kill();
            let _ = ch.wait();
            let msg = err.to_string();
            report(format_args!(
                "{}: write error: {}",
                argv0.to_string_lossy(),
                strip_os_error_suffix(&msg)
            ));
            std::process::exit(2);
        };
        loop {
            let n = match rd.read(&mut chunk) {
                Ok(0) => break,
                Ok(n) => n,
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(_) => break,
            };
            rem.extend_from_slice(&chunk[..n]);
            let mut pos = 0usize;
            while let Some(nul_rel) = rem[pos..].iter().position(|&b| b == 0) {
                let nul = pos + nul_rel;
                let Some(nl_rel) = rem[nul + 1..].iter().position(|&b| b == b'\n') else {
                    break;
                };
                let nl = nul + 1 + nl_rel;
                if &rem[nul + 1..nl] == b"0" {
                    out_buf.extend_from_slice(&rem[pos..nul]);
                    out_buf.push(sep);
                }
                pos = nl + 1;
            }
            if pos > 0 {
                rem.drain(..pos);
            }
            if !out_buf.is_empty() {
                if let Err(e) = out.write_all(&out_buf) {
                    drop(rd);
                    abort_write(e, child);
                }
                out_buf.clear();
            }
        }
        drop(rd);
        if let Err(e) = out.flush() {
            abort_write(e, child);
        }
    }
    match child.wait() {
        Ok(st) => {
            #[cfg(unix)]
            if let Some(sig) = st.signal() {
                unsafe {
                    libc::signal(sig, libc::SIG_DFL);
                    libc::raise(sig);
                }
                std::process::exit(128 + sig);
            }
            std::process::exit(st.code().unwrap_or(2));
        }
        Err(_) => std::process::exit(2),
    }
}

fn main() {
    let (prog, argv0) = detect_prog_and_argv0();
    let raw_args: Vec<OsString> = env::args_os().skip(1).collect();
    let force_zrg = env::var_os("ZRG_FORCE_SHIM_ZRG").is_some_and(|v| v == "1");
    let self_exe = env::current_exe().ok();
    let self_id = self_exe.as_deref().and_then(probe::file_id);
    let mut cached_rg: Option<Option<PathBuf>> = None;
    let mut get_real_grep = || -> Option<PathBuf> {
        cached_rg.get_or_insert_with(|| probe::resolve_real_grep(prog, self_id.as_ref())).clone()
    };
    let mut consumed_pat_stdin: Option<Vec<u8>> = None;
    let mut forwarded_data_stdin: Option<Vec<u8>> = None;
    #[cfg(unix)]
    if has_closed_stdio_fd() {
        if force_zrg {
            report(format_args!(
                "zrg-grep-shim: ZRG_FORCE_SHIM_ZRG=1 refused delegation (closed_stdio_fd)"
            ));
            std::process::exit(99);
        }
        let rg = get_real_grep();
        exec_real_grep(rg.as_deref(), prog, &argv0, &raw_args, Some("closed_stdio_fd"), None)
    }
    let translated = translate_to_zrg_with(
        prog,
        &raw_args,
        true,
        force_zrg,
        &mut consumed_pat_stdin,
        || std::io::IsTerminal::is_terminal(&std::io::stdin()),
        || std::io::IsTerminal::is_terminal(&std::io::stdout()),
    );
    let delegate = |reason: Option<&str>,
                    stdin_prefix: Option<Vec<u8>>,
                    rg_fn: &mut dyn FnMut() -> Option<PathBuf>|
     -> ! {
        if force_zrg {
            let why = reason.unwrap_or("passthrough");
            report(format_args!("zrg-grep-shim: ZRG_FORCE_SHIM_ZRG=1 refused delegation ({why})"));
            std::process::exit(99);
        }
        let rg = rg_fn();
        exec_real_grep(rg.as_deref(), prog, &argv0, &raw_args, reason, stdin_prefix)
    };

    let mut tx = match translated {
        Ok(tx) => tx,
        Err(reason_opt) => delegate(reason_opt, consumed_pat_stdin.take(), &mut get_real_grep),
    };
    if let Some(outcome) = tx.immediate_dir_outcome.take() {
        let t0 = is_telemetry_enabled().then(Instant::now);
        let code = match outcome {
            ImmediateDirOutcome::AllSkippedDirs => 1,
            #[cfg(target_os = "linux")]
            ImmediateDirOutcome::AllNonRecursiveDirs(dirs) => {
                if !tx.no_messages {
                    let who = argv0.to_string_lossy();
                    for d in &dirs {
                        report(format_args!("{who}: {d}: Is a directory"));
                    }
                }
                2
            }
        };
        if let Some(start) = t0 {
            let wall_us = u64::try_from(start.elapsed().as_micros()).unwrap_or(u64::MAX);
            #[cfg(unix)]
            let (cpu_us, rss_kib) = rusage_cpu_rss_kib(libc::RUSAGE_SELF);
            #[cfg(not(unix))]
            let (cpu_us, rss_kib) = (0u64, 0u64);
            append_telemetry_row(prog, "single_or_seq", wall_us, cpu_us, rss_kib, code as u64);
        }
        std::process::exit(code);
    }
    #[cfg(unix)]
    if let Some(ref inproc_plan) = tx.inproc {
        match try_run_inproc(prog, &argv0, inproc_plan) {
            InprocOutcome::Done(code) => std::process::exit(code),
            InprocOutcome::Fallback => {}
            InprocOutcome::ForwardStdin(buf) => {
                forwarded_data_stdin = Some(buf);
            }
        }
    }
    #[cfg(not(unix))]
    let _ = &mut forwarded_data_stdin;
    let check_caps = tx.needs_pcre2 || tx.explicit_binary_quit;
    let Some((zrg_bin, caps)) =
        probe::resolve_zrg_bin(self_exe.as_deref(), self_id.as_ref(), check_caps)
    else {
        delegate(
            Some("zrg_missing"),
            consumed_pat_stdin.take().or_else(|| forwarded_data_stdin.take()),
            &mut get_real_grep,
        );
    };
    if tx.needs_pcre2 && caps.lacks_pcre2 {
        delegate(
            Some("zrg_lacks_pcre2"),
            consumed_pat_stdin.take().or_else(|| forwarded_data_stdin.take()),
            &mut get_real_grep,
        );
    }
    if tx.explicit_binary_quit && !caps.has_ascii_bsd {
        delegate(
            Some("explicit_file_ignore_binary"),
            consumed_pat_stdin.take().or_else(|| forwarded_data_stdin.take()),
            &mut get_real_grep,
        );
    }
    if tx.needs_pcre2
        && !caps.has_ascii_bsd
        && let Err(why) = tx.apply_legacy_pcre2_digits()
    {
        delegate(
            Some(why),
            consumed_pat_stdin.take().or_else(|| forwarded_data_stdin.take()),
            &mut get_real_grep,
        );
    }
    let mut cmd = Command::new(&zrg_bin);
    cmd.env("ZRG_INVOKED_AS", prog)
        .env("ZRG_INVOKED_AS_ARGV0", &argv0)
        .env("ZRG_GNU_GREP_COMPAT", "1")
        .env_remove("NO_COLOR");
    let set_opt_env = |cmd: &mut Command, k: &str, v: Option<&str>| match v {
        Some(val) => {
            cmd.env(k, val);
        }
        None => {
            cmd.env_remove(k);
        }
    };
    set_opt_env(&mut cmd, "ZRG_GNU_FILE_GLOBS", tx.gnu_file_globs.as_deref());
    set_opt_env(&mut cmd, "ZRG_GNU_LINE_FILTER", tx.gnu_line_filter.as_deref());
    set_opt_env(&mut cmd, "ZRG_GNU_NON_ASCII_SUPERSET", tx.gnu_non_ascii_superset.as_deref());
    set_opt_env(&mut cmd, "ZRG_GNU_POSIX_ERE", tx.gnu_posix_ere.as_deref());
    set_opt_env(&mut cmd, "ZRG_GNU_POSIX_BRE", tx.gnu_posix_bre.as_deref());
    for (key, on) in tx.env_flags {
        set_opt_env(&mut cmd, key, on.then_some("1"));
    }
    if tx.files_without_match {
        return run_files_without_match(cmd, &tx, &argv0, || {
            delegate(Some("zrg_exec_err"), consumed_pat_stdin.take(), &mut get_real_grep)
        });
    }
    cmd.args(&tx.args);
    if let Some(prefix) = forwarded_data_stdin.take() {
        match spawn_and_wait_with_stdin(cmd, prefix.clone()) {
            Ok(st) => exit_with_status(st),
            Err(_) => delegate(Some("zrg_exec_err"), Some(prefix), &mut get_real_grep),
        }
    }
    run_cmd_or(cmd, &zrg_bin, || {
        delegate(Some("zrg_exec_err"), consumed_pat_stdin.take(), &mut get_real_grep)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn count_delegation_and_workspace_tag_privacy() {
        let to_args = |xs: &[&str]| xs.iter().map(OsString::from).collect::<Vec<_>>();
        assert_eq!(strip_os_error_suffix("Broken pipe (os error 32)"), "Broken pipe");
        assert_eq!(
            strip_os_error_suffix("No space left on device (os error 28)"),
            "No space left on device"
        );
        assert_eq!(strip_os_error_suffix("Broken pipe"), "Broken pipe");
        assert!(
            proc_shared::has_executable_magic(b"\x7fELF")
                && proc_shared::has_executable_magic(b"#!/bin/sh")
                && proc_shared::has_executable_magic(b"MZ\x90\0")
                && !proc_shared::has_executable_magic(b"plain text")
        );
        let rlz =
            translate_to_zrg("grep", &to_args(&["-rlZ", "--exclude-dir=.git", "needle", "crates"]))
                .unwrap();
        let rlz_strs: Vec<&str> = rlz.args.iter().map(|s| s.to_str().unwrap()).collect();
        for expected in ["--no-config", "--hidden", "--no-ignore", "--null", "-l", "!.git/"] {
            assert!(rlz_strs.contains(&expected), "missing {expected}");
        }
        let out = translate_to_zrg("grep", &to_args(&["-co", "needle", "Cargo.toml"])).unwrap();
        let strs: Vec<&str> = out.args.iter().map(|s| s.to_str().unwrap()).collect();
        assert!(strs.contains(&"-c") && strs.contains(&"--include-zero") && !strs.contains(&"-o"));
        let l_out = translate_to_zrg("grep", &to_args(&["-L", "needle", "Cargo.toml"])).unwrap();
        assert!(
            l_out.files_without_match && l_out.args.iter().any(|a| a == "--files-without-match")
        );
        let i_out = translate_to_zrg("grep", &to_args(&["-I", "needle", "Cargo.toml"])).unwrap();
        assert!(
            i_out.explicit_binary_quit
                && i_out.env_flags.contains(&("ZRG_GNU_EXPLICIT_BINARY_QUIT", true))
        );
        #[cfg(feature = "pcre2")]
        {
            let mut p_out =
                translate_to_zrg("grep", &to_args(&["-P", r"[^\D]", "Cargo.toml"])).unwrap();
            assert!(p_out.args.iter().any(|a| a == r"[^\D]"));
            assert_eq!(p_out.apply_legacy_pcre2_digits(), Err("pcre2_complex_digit"));
            assert!(translate_to_zrg("grep", &to_args(&["-P", r"(?-a)\d", "Cargo.toml"])).is_err());
        }
        let c0 = translate_to_zrg(
            "grep",
            &to_args(&["-C", "2", "-A", "0", "--binary-files=binary", "needle", "Cargo.toml"]),
        )
        .unwrap();
        let c0_strs: Vec<&str> = c0.args.iter().map(|s| s.to_str().unwrap()).collect();
        assert!(
            c0_strs.contains(&"-B") && c0_strs.contains(&"--binary") && !c0_strs.contains(&"-A")
        );
        let a0_c2 =
            translate_to_zrg("grep", &to_args(&["-A", "0", "-C", "2", "needle", "Cargo.toml"]))
                .unwrap();
        let a0_c2_strs: Vec<&str> = a0_c2.args.iter().map(|s| s.to_str().unwrap()).collect();
        assert!(a0_c2_strs.windows(2).any(|w| w == ["-B", "2"]) && !a0_c2_strs.contains(&"-A"));
        let a1_c3 =
            translate_to_zrg("grep", &to_args(&["-A", "1", "-C", "3", "needle", "Cargo.toml"]))
                .unwrap();
        let a1_c3_strs: Vec<&str> = a1_c3.args.iter().map(|s| s.to_str().unwrap()).collect();
        assert!(
            a1_c3_strs.windows(2).any(|w| w == ["-A", "1"])
                && a1_c3_strs.windows(2).any(|w| w == ["-B", "3"])
        );
        for delegated in [
            &["-ov", "needle", "Cargo.toml"][..],
            &["-lL", "needle", "Cargo.toml"][..],
            &["-LI", "needle", "Cargo.toml"][..],
            &["-wxo", "needle", "Cargo.toml"][..],
            &["-E", "{[^a]", "Cargo.toml"][..],
            &["-E", "a{[1]}", "Cargo.toml"][..],
            &["-rn", "--exclude-dir=.", "needle", "."][..],
            &["-rn", "--exclude-dir=..", "needle", "."][..],
            &["-rn", "--exclude-dir=.*", "needle", "."][..],
            &["-rn", "--exclude-dir=src", "needle", "src/"][..],
            &["-rn", "--exclude-dir=s?c", "needle", "./src"][..],
            &["-rn", "--exclude-dir=", "needle", "src/"][..],
            &["-rn", "--exclude-dir=core*flags", "needle", "../core/flags"][..],
            &["-rn", "--exclude-dir=a?", "needle", "."][..],
            &["-rn", "--exclude-dir=crates", "needle", env!("CARGO_MANIFEST_DIR")][..],
            &["-rqc", "-m2", "needle", "Cargo.toml", "missing"][..],
            &["-q", "-m2", "needle", "Cargo.toml", "missing"][..],
            &["-rq", "-m0", "needle", "."][..],
        ] {
            assert!(
                translate_to_zrg("grep", &to_args(delegated)).is_err(),
                "expected delegation for {delegated:?}"
            );
        }
        for native in [
            &["-rq", "-m1", "needle", "."][..],
            &["-q", "-m2", "needle", "Cargo.toml"][..],
            &["-r", "-m2", "needle", "."][..],
            &["-C", "0", "-A", "0", "-B", "0", "-0", "needle", "Cargo.toml"][..],
            &["-R", "-C", "0", "needle", "."][..],
            &["-o", "-C", "0", "needle", "Cargo.toml"][..],
            &["-Eo", "a|ab", "Cargo.toml"][..],
            &["-o", r"a\{2\}", "Cargo.toml"][..],
            &["-o", "^", "Cargo.toml"][..],
            &["--binary-files=binary", "needle", "Cargo.toml"][..],
            &["-I", "needle", "Cargo.toml"][..],
            &["needle"][..],
            &["-n", "-E", "needle|hay", "-"][..],
            &["needle", "Cargo.toml"][..],
        ] {
            assert!(translate_to_zrg("grep", &to_args(native)).is_ok(), "{native:?}");
        }
        let mut consumed = None;
        assert_eq!(
            translate_to_zrg_with(
                "grep",
                &to_args(&["--color=auto", "needle", "Cargo.toml"]),
                true,
                true,
                &mut consumed,
                || false,
                || true,
            )
            .unwrap_err(),
            Some("color_tty")
        );
        let tty_rec = translate_to_zrg_with(
            "grep",
            &to_args(&["-rn", "--color=auto", "needle", "."]),
            true,
            true,
            &mut consumed,
            || false,
            || true,
        )
        .unwrap();
        assert!(tty_rec.args.iter().any(|a| a == "path:fg:magenta"));
        assert_eq!(
            translate_to_zrg_with(
                "grep",
                &to_args(&["needle"]),
                false,
                false,
                &mut consumed,
                || true,
                || false,
            )
            .unwrap_err(),
            Some("interactive_tty_stdin")
        );
        assert_eq!(
            translate_to_zrg_with(
                "grep",
                &to_args(&["needle", "-"]),
                false,
                false,
                &mut consumed,
                || true,
                || false,
            )
            .unwrap_err(),
            Some("interactive_tty_stdin")
        );
        assert_eq!(
            translate_to_zrg("grep", &to_args(&["needle", "-", "-"])).unwrap_err(),
            Some("duplicate_stdin_operand")
        );
        #[cfg(unix)]
        {
            use std::os::unix::ffi::OsStrExt;
            let raw = OsStr::from_bytes(b"\xf5\x80\x80\x80").to_owned();
            for prefix in [&[][..], &["-e"], &["--regexp"], &["--"]] {
                let args = [to_args(prefix), vec![raw.clone(), "Cargo.toml".into()]].concat();
                assert!(translate_to_zrg("grep", &args).is_err(), "{prefix:?}");
            }
        }
        let tag = proc_shared::detect_project_tag();
        let (_, hex) = tag.split_once(":ws-").expect("expected :ws-<8hex>");
        assert_eq!(hex.len(), 8);
        assert!(hex.chars().all(|c| c.is_ascii_hexdigit()));
        assert!(!tag.contains("ZenGrep") && !tag.contains("grep-shim"));

        let d_skip_only =
            translate_to_zrg("grep", &to_args(&["-d", "skip", "needle", "src"])).unwrap();
        assert!(matches!(
            d_skip_only.immediate_dir_outcome,
            Some(ImmediateDirOutcome::AllSkippedDirs)
        ));
        let d_skip_mixed =
            translate_to_zrg("grep", &to_args(&["-d", "skip", "needle", "src", "Cargo.toml"]))
                .unwrap();
        assert!(d_skip_mixed.immediate_dir_outcome.is_none());
        assert!(d_skip_mixed.args.iter().any(|a| a == "-H"));
        let d_rec = translate_to_zrg("grep", &to_args(&["--directories=recurse", "needle", "src"]))
            .unwrap();
        assert!(d_rec.args.iter().any(|a| a == "--hidden"));
        assert!(
            translate_to_zrg("grep", &to_args(&["--include=*.toml", "needle", "Cargo.toml"]))
                .is_ok()
        );
        assert_eq!(
            translate_to_zrg("grep", &to_args(&["--include=sub/*.toml", "needle", "Cargo.toml"]))
                .unwrap_err(),
            Some("include_exclude_explicit_file")
        );
        #[cfg(target_os = "linux")]
        {
            let non_rec_dir = translate_to_zrg("grep", &to_args(&["needle", "src"])).unwrap();
            assert!(matches!(
                non_rec_dir.immediate_dir_outcome,
                Some(ImmediateDirOutcome::AllNonRecursiveDirs(ref ds)) if ds == &["src"]
            ));
            assert!(translate_to_zrg("grep", &to_args(&["[", "src"])).is_err());
            assert!(translate_to_zrg("grep", &to_args(&["-d", "skip", "[", "src"])).is_err());
        }
        #[cfg(target_env = "gnu")]
        {
            for pat in [r"\-b", r"a\]b", r"a\}b"] {
                assert!(translate_to_zrg("grep", &to_args(&[pat, "Cargo.toml"])).is_ok(), "{pat}");
            }
            // GNU grep 3.8+ emits `warning: stray \ before <c>` on stderr for `a\/b`, `a\-b`, and `-e \-b`.
            assert!(translate_to_zrg("grep", &to_args(&[r"a\/b", "Cargo.toml"])).is_err());
            assert!(translate_to_zrg("grep", &to_args(&[r"a\-b", "Cargo.toml"])).is_err());
            assert!(translate_to_zrg("grep", &to_args(&["-e", r"\-b", "Cargo.toml"])).is_err());
        }

        // Numeric normalization, -m 0 bailout, and -R -d skip -d recurse symlink preservation.
        assert_eq!(super::clamp_gnu_numeric_arg("+2", 10), "2");
        assert_eq!(super::clamp_gnu_numeric_arg("00", 10), "0");
        assert_eq!(
            translate_to_zrg("grep", &to_args(&["-m", "0", "needle", "Cargo.toml"])).unwrap_err(),
            Some("max_count_zero")
        );
        let r_d = translate_to_zrg(
            "grep",
            &to_args(&["-R", "-d", "skip", "-d", "recurse", "needle", "src"]),
        )
        .unwrap();
        assert!(r_d.args.iter().any(|a| a == "-L"));
        #[cfg(unix)]
        {
            assert!(super::contains_subslice_word(b"", b"", true));
            assert!(super::contains_subslice_word(b" ", b"", true));
            assert!(!super::contains_subslice_word(b"foo", b"", true));
            assert!(!super::contains_subslice_word(b"a b", b"", true));
        }
    }
}
