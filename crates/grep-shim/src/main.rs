/*!
Portable zero-dependency `grep` / `egrep` / `fgrep` accelerator shim for ZenGrep (`zrg`).

Invariants:
1. `--version` / `-V` / `--help`, `stdin` filters, `/proc|/sys|/dev`, non-recursive dirs,
   and GNU-only flags/regexes delegate untouched to the system `grep`.
2. Zero hardcoded user paths & loop immunity via `(dev, ino)`, `SHIM_BINARY_MARKER`,
   root-owned `/usr/bin/grep` fast path, and `ZRG_SHIM_DEPTH <= 2`.
*/

use std::env;
use std::ffi::{OsStr, OsString};
use std::fs;
use std::hint::black_box;
#[cfg(unix)]
use std::io::Read;
use std::io::Write;
#[cfg(unix)]
use std::os::unix::fs::MetadataExt;
#[cfg(unix)]
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

#[rustfmt::skip]
#[path = "../../core/proc_shared.rs"]
mod proc_shared;

#[used]
static SHIM_BINARY_MARKER: &[u8; 32] = b"ZRG_GREP_SHIM_BINARY_MARKER_V01\0";

const EXE_SUFFIXES: &[&str] = if cfg!(windows) { &["", ".exe"] } else { &[""] };

/// Known system `grep` locations. The first two are tried before `PATH`: Debian 9/10 and Ubuntu
/// 18.04 (before `/usr` merge) and Alpine only have `/bin/grep`; macOS and BSD have
/// `/usr/bin/grep`. Windows has no fixed location, so only `ZRG_REAL_GREP` and `PATH` count there.
const SYSTEM_GREPS: &[&str] = if cfg!(windows) {
    &[]
} else {
    &[
        "/usr/bin/grep",
        "/bin/grep",
        "/opt/homebrew/bin/ggrep",
        "/usr/local/bin/ggrep",
        "/usr/local/bin/grep",
    ]
};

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

#[cfg(unix)]
type FileId = (u64, u64, u32);
#[cfg(not(unix))]
type FileId = PathBuf;

fn file_id(p: &Path) -> Option<FileId> {
    #[cfg(unix)]
    {
        fs::metadata(p).ok().filter(|m| m.is_file()).map(|m| (m.dev(), m.ino(), m.uid()))
    }
    #[cfg(not(unix))]
    {
        p.is_file().then(|| fs::canonicalize(p).unwrap_or_else(|_| p.to_path_buf()))
    }
}

#[inline]
#[cfg(unix)]
fn same_file_id(self_id: Option<&FileId>, dev: u64, ino: u64) -> bool {
    self_id.is_some_and(|&(sdev, sino, _)| sdev == dev && sino == ino)
}

fn is_distinct_regular_file(cand: &Path, self_id: Option<&FileId>) -> bool {
    #[cfg(unix)]
    {
        file_id(cand).is_some_and(|(dev, ino, _)| !same_file_id(self_id, dev, ino))
    }
    #[cfg(not(unix))]
    {
        file_id(cand).is_some_and(|id| self_id != Some(&id))
    }
}

fn scan_markers(
    cand: &Path,
    needles: &[&[u8]],
    max_bytes: usize,
    abort: u8,
    done_after_64k: u8,
) -> u8 {
    proc_shared::scan_file_markers(cand, needles, max_bytes as u64, None, abort, done_after_64k)
}

const fn xor_bytes<const N: usize>(src: &[u8; N], key: u8) -> [u8; N] {
    let (mut out, mut i) = ([0u8; N], 0);
    while i < N {
        out[i] = src[i] ^ key;
        i += 1;
    }
    out
}

fn unmask<const N: usize>(masked: &[u8; N], key: u8) -> [u8; N] {
    let k = black_box(key);
    std::array::from_fn(|i| black_box(masked)[i] ^ k)
}

fn shim_needles() -> ([u8; 31], [u8; 29]) {
    const LEGACY: [u8; 29] = xor_bytes(b"zrg-grep-shim failed to exec ", 0x5a);
    let mut shim = [0u8; 31];
    shim.copy_from_slice(black_box(&SHIM_BINARY_MARKER[..31]));
    (shim, unmask(&LEGACY, 0x5a))
}

fn has_shim_path(cand: &Path) -> bool {
    let is_name = |p: &Path| {
        p.file_name()
            .and_then(|s| s.to_str())
            .is_some_and(|n| n.starts_with("zrg-grep-shim") || n.starts_with("grep-shim"))
    };
    is_name(cand)
        || (fs::symlink_metadata(cand).is_ok_and(|m| m.file_type().is_symlink())
            && fs::canonicalize(cand).is_ok_and(|c| is_name(&c)))
}

fn is_shim_binary(cand: &Path) -> bool {
    if has_shim_path(cand) {
        return true;
    }
    let (shim, legacy) = shim_needles();
    scan_markers(cand, &[&shim, &legacy], 1 << 20, 0b11, 0) != 0
}

fn is_root_owned_system_grep(cand: &Path, self_id: Option<&FileId>) -> bool {
    #[cfg(unix)]
    if matches!(cand.to_str(), Some("/usr/bin/grep" | "/bin/grep" | "/usr/bin/ggrep"))
        && let Ok(m) = fs::metadata(cand)
        && m.is_file()
        && m.uid() == 0
        && unsafe { libc::geteuid() } != 0
    {
        return !same_file_id(self_id, m.dev(), m.ino());
    }
    let _ = (cand, self_id);
    false
}

fn is_valid_real_grep(cand: &Path, self_id: Option<&FileId>) -> bool {
    is_root_owned_system_grep(cand, self_id)
        || (is_distinct_regular_file(cand, self_id) && !is_shim_binary(cand))
}

fn is_trusted_sibling_zrg(cand: &Path, self_exe: &Path, self_id: Option<&FileId>) -> bool {
    #[cfg(unix)]
    if self_exe.parent() == cand.parent()
        && !has_shim_path(cand)
        && let Ok(cm) = fs::metadata(cand)
        && cm.is_file()
        && cm.len() >= 1 << 20
        && !same_file_id(self_id, cm.dev(), cm.ino())
        && self_id
            .map(|&(_, _, uid)| uid)
            .or_else(|| fs::metadata(self_exe).ok().map(|em| em.uid()))
            == Some(cm.uid())
        && let Ok(mut f) = fs::File::open(cand)
    {
        let mut magic = [0u8; 4];
        return f.read_exact(&mut magic).is_ok() && proc_shared::has_native_bin_magic(&magic);
    }
    let _ = (cand, self_exe, self_id);
    false
}

#[cfg(unix)]
const SHIM_PROBE_MAGIC: &[u8; 8] = b"ZRGPRB01";

#[cfg(unix)]
fn shim_zrg_probe_cache_path() -> Option<PathBuf> {
    let base = proc_shared::safe_non_tmp_env_dir("XDG_CACHE_HOME").or_else(|| {
        proc_shared::user_home_dir()
            .and_then(|h| proc_shared::normalize_safe_non_tmp_abs_path(&h.join(".cache")))
    })?;
    Some(base.join("zrg/v2/.shim_zrg_probe"))
}

#[cfg(unix)]
fn read_zrg_pcre2_probe_cache(cand: &Path) -> Option<bool> {
    let md = fs::metadata(cand).ok()?;
    let path = shim_zrg_probe_cache_path()?;
    let mut f = proc_shared::open_owned_regular(&path, Some(64))?;
    let mut buf = [0u8; 64];
    f.read_exact(&mut buf).ok()?;
    if &buf[..8] != SHIM_PROBE_MAGIC || buf[48] > 1 {
        return None;
    }
    let u64_at = |o: usize| u64::from_le_bytes(buf[o..o + 8].try_into().unwrap());
    let i64_at = |o: usize| i64::from_le_bytes(buf[o..o + 8].try_into().unwrap());
    (u64_at(8) == md.dev()
        && u64_at(16) == md.ino()
        && u64_at(24) == md.len()
        && i64_at(32) == md.mtime()
        && i64_at(40) == md.mtime_nsec())
    .then_some(buf[48] != 0)
}

#[cfg(unix)]
fn write_zrg_pcre2_probe_cache(cand: &Path, lacks_pcre2: bool) {
    use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
    let (Ok(md), Some(path)) = (fs::metadata(cand), shim_zrg_probe_cache_path()) else {
        return;
    };
    let Some(parent) = path.parent() else { return };
    if !parent.is_dir() {
        let _ = fs::DirBuilder::new().recursive(true).mode(0o700).create(parent);
    }
    let euid = unsafe { libc::geteuid() };
    if !fs::symlink_metadata(parent)
        .is_ok_and(|m| m.is_dir() && !m.file_type().is_symlink() && m.uid() == euid)
    {
        return;
    }
    let mut buf = [0u8; 64];
    buf[..8].copy_from_slice(SHIM_PROBE_MAGIC);
    buf[8..16].copy_from_slice(&md.dev().to_le_bytes());
    buf[16..24].copy_from_slice(&md.ino().to_le_bytes());
    buf[24..32].copy_from_slice(&md.len().to_le_bytes());
    buf[32..40].copy_from_slice(&md.mtime().to_le_bytes());
    buf[40..48].copy_from_slice(&md.mtime_nsec().to_le_bytes());
    buf[48] = u8::from(lacks_pcre2);
    let tmp = parent.join(format!(".shim_zrg_probe.tmp.{}", std::process::id()));
    let Ok(mut f) = fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(&tmp)
    else {
        return;
    };
    if f.write_all(&buf).is_ok() {
        drop(f);
        if fs::rename(&tmp, &path).is_err() {
            let _ = fs::remove_file(&tmp);
        }
    } else {
        drop(f);
        let _ = fs::remove_file(&tmp);
    }
}

/// Validates `cand` as a genuine `zrg` binary in a single pass and returns `Some(lacks_pcre2)`.
fn probe_zrg_bin(
    cand: &Path,
    self_id: Option<&FileId>,
    sib_exe: Option<&Path>,
    check_pcre2: bool,
) -> Option<bool> {
    const PCRE2_MSG: &[u8] = b"PCRE2 is not available in this build of ripgrep";
    // XOR-mask at compile time so `zrg-grep-shim` never embeds `ZRG_CORE_RELEASE_BINARY_MKR_V01` in `.rodata`.
    const CORE: [u8; 31] = xor_bytes(b"ZRG_CORE_RELEASE_BINARY_MKR_V01", 0x5a);

    if sib_exe.is_some_and(|exe| is_trusted_sibling_zrg(cand, exe, self_id)) {
        if !check_pcre2 {
            return Some(false);
        }
        #[cfg(unix)]
        if let Some(cached) = read_zrg_pcre2_probe_cache(cand) {
            return Some(cached);
        }
        let lacks_pcre2 = scan_markers(cand, &[PCRE2_MSG], 8 << 20, 0b1, 0) != 0;
        #[cfg(unix)]
        write_zrg_pcre2_probe_cache(cand, lacks_pcre2);
        return Some(lacks_pcre2);
    }
    if !is_distinct_regular_file(cand, self_id) || has_shim_path(cand) {
        return None;
    }
    let ((shim, legacy), core) = (shim_needles(), unmask(&CORE, 0x5a));
    let hits = if check_pcre2 {
        scan_markers(cand, &[&shim, &legacy, &core, PCRE2_MSG], 8 << 20, 0b0011, 0b1100)
    } else {
        scan_markers(cand, &[&shim, &legacy, &core], 8 << 20, 0b0011, 0b0100)
    };
    ((hits & 0b0011) == 0 && (hits & 0b0100) != 0).then_some((hits & 0b1000) != 0)
}

fn find_in_dirs<T>(
    dirs: impl IntoIterator<Item = PathBuf>,
    names: &[&str],
    mut f: impl FnMut(&Path) -> Option<T>,
) -> Option<T> {
    for dir in dirs.into_iter().filter(|d| d.is_absolute()) {
        for name in names {
            for sfx in EXE_SUFFIXES {
                if let Some(v) = f(&dir.join(format!("{name}{sfx}"))) {
                    return Some(v);
                }
            }
        }
    }
    None
}

fn resolve_zrg_bin(
    self_exe: Option<&Path>,
    self_id: Option<&FileId>,
    check_pcre2: bool,
) -> Option<(PathBuf, bool)> {
    let probe = |c: &Path, sib: Option<&Path>| {
        probe_zrg_bin(c, self_id, sib, check_pcre2).map(|np| (c.to_path_buf(), np))
    };
    if let Some(hit) = env::var_os("ZRG_BIN")
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
        .and_then(|p| probe(&p, None))
    {
        return Some(hit);
    }
    if let Some(exe) = self_exe {
        if let Some(hit) =
            find_in_dirs(exe.parent().map(Path::to_path_buf), &["zrg"], |c| probe(c, Some(exe)))
        {
            return Some(hit);
        }
        if let Ok(canon) = fs::canonicalize(exe)
            && canon != exe
            && let Some(hit) = find_in_dirs(canon.parent().map(Path::to_path_buf), &["zrg"], |c| {
                probe(c, Some(&canon))
            })
        {
            return Some(hit);
        }
    }
    find_in_dirs(env::split_paths(&env::var_os("PATH")?), &["zrg"], |c| probe(c, None))
}

fn current_shim_depth() -> u32 {
    env::var("ZRG_SHIM_DEPTH").ok().and_then(|v| v.parse().ok()).unwrap_or(0)
}

fn resolve_real_grep(prog: &str, self_id: Option<&FileId>) -> Option<PathBuf> {
    let ok = |p: &Path| is_valid_real_grep(p, self_id);
    let depth = current_shim_depth();
    if depth == 0 {
        if let Some(pb) =
            env::var_os("ZRG_REAL_GREP").map(PathBuf::from).filter(|p| p.is_absolute() && ok(p))
        {
            return Some(pb);
        }
        if let Some(sys) = SYSTEM_GREPS.iter().take(2).map(Path::new).find(|p| ok(p)) {
            return Some(sys.to_path_buf());
        }
        let names: &[&str] = if prog == "grep" { &["grep"] } else { &["grep", prog] };
        if let Some(found) = env::var_os("PATH").and_then(|pv| {
            find_in_dirs(env::split_paths(&pv), names, |c| ok(c).then(|| c.to_path_buf()))
        }) {
            return Some(found);
        }
    }
    (depth <= 2).then(|| SYSTEM_GREPS.iter().map(PathBuf::from).find(|p| ok(p)))?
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

fn log_passthrough(prog: &str, reason: &str) {
    if !proc_shared::is_telemetry_configured() {
        return;
    }
    let epoch_ms = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0u128, |d| d.as_millis());
    let line = format!(
        "{epoch_ms}\t{prog}\tpassthrough_gnu_grep:{reason}\t0\t0\t0\t0\t{}\n",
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
    let bits = PRE_RT_FLAGS.load(std::sync::atomic::Ordering::Relaxed);
    (bits & 0b110) != 0
        || unsafe {
            libc::fcntl(libc::STDIN_FILENO, libc::F_GETFD) < 0
                || libc::fcntl(libc::STDOUT_FILENO, libc::F_GETFD) < 0
        }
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
    }

    fn disk_std_handle(which: u32) -> Option<isize> {
        let h = unsafe { GetStdHandle(which) };
        (h != 0 && h != INVALID_HANDLE_VALUE && unsafe { GetFileType(h) } == FILE_TYPE_DISK)
            .then_some(h)
    }

    fn handle_info(h: isize) -> Option<(u32, u64, bool)> {
        let mut info = ByHandleFileInfo::default();
        (unsafe { GetFileInformationByHandle(h, &mut info) } != 0).then(|| {
            let fid = (u64::from(info.idx_hi) << 32) | u64::from(info.idx_lo);
            (info.vol, fid, (info.attrs & FILE_ATTRIBUTE_DIRECTORY) != 0)
        })
    }

    pub(super) fn stdin_is_seekable_reg_file() -> bool {
        disk_std_handle(STD_INPUT_HANDLE).is_some()
    }

    pub(super) fn check_stdout_collision(
        paths: &[String],
        recursive: bool,
        follow_symlinks: bool,
    ) -> Result<(), Option<&'static str>> {
        let Some(out_h) = disk_std_handle(STD_OUTPUT_HANDLE) else {
            return Ok(());
        };
        let out_id = handle_info(out_h).map(|(v, id, _)| (v, id));
        for p in paths {
            if p == "-" {
                if let Some(in_h) = disk_std_handle(STD_INPUT_HANDLE)
                    && let Some(oid) = out_id
                    && handle_info(in_h).map(|(v, id, _)| (v, id)) == Some(oid)
                {
                    return Err(Some("stdout_same_as_input"));
                }
            } else if let Ok(f) = OpenOptions::new()
                .access_mode(0)
                .share_mode(7)
                .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
                .open(Path::new(p))
                && let Some((vol, fid, is_dir)) = handle_info(f.as_raw_handle() as isize)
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
fn check_stdout_collision(
    paths: &[String],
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
    for p in paths {
        if p == "-" {
            let mut in_st: libc::stat = unsafe { std::mem::zeroed() };
            if unsafe { libc::fstat(libc::STDIN_FILENO, &mut in_st) } == 0
                && (in_st.st_dev as u64, in_st.st_ino as u64) == (out_dev, out_ino)
            {
                return Err(Some("stdout_same_as_input"));
            }
        } else if let Ok(md) = fs::metadata(p) {
            if (md.dev(), md.ino()) == (out_dev, out_ino) {
                return Err(Some("stdout_same_as_input"));
            }
            if recursive && md.is_dir() && (follow_symlinks || md.dev() == out_dev) {
                let proven_outside = !follow_symlinks
                    && out_st.st_nlink == 1
                    && fs::read_link("/proc/self/fd/1")
                        .ok()
                        .filter(|op| {
                            op.is_absolute()
                                && !op.as_os_str().as_encoded_bytes().ends_with(b" (deleted)")
                        })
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

fn exec_real_grep(
    real_grep: Option<&Path>,
    prog: &str,
    argv0: &OsStr,
    raw_args: &[OsString],
    reason: Option<&str>,
) -> ! {
    let Some(grep_bin) = real_grep else {
        report(format_args!(
            "zrg-grep-shim: could not locate system `{prog}` binary (set ZRG_REAL_GREP=/path/to/grep)"
        ));
        std::process::exit(127);
    };
    if let Some(r) = reason {
        log_passthrough(prog, r);
    }
    let bin_name = grep_bin.file_name().and_then(|s| s.to_str()).unwrap_or("grep");
    let mut cmd = Command::new(grep_bin);
    cmd.env("ZRG_SHIM_DEPTH", current_shim_depth().saturating_add(1).to_string());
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
    run_cmd_or(cmd, grep_bin, || std::process::exit(127))
}

#[cfg(test)]
pub fn bre_to_rust_regex(pat: &str) -> Option<String> {
    posix_to_rust_regex(pat, true, true, true, false, false)
}
#[cfg(test)]
pub fn ere_to_rust_regex(pat: &str) -> Option<String> {
    posix_to_rust_regex(pat, false, true, true, false, false)
}

/// The character starting at byte offset `i` of `s`, plus its UTF-8 length.
#[inline]
fn char_at(s: &str, i: usize) -> Option<(char, usize)> {
    let c = s.get(i..)?.chars().next()?;
    Some((c, c.len_utf8()))
}

/// Byte offset just past the character at `i`, i.e. past an escape's operand.
#[inline]
fn after_char(s: &str, i: usize) -> Option<usize> {
    char_at(s, i).map(|(_, len)| i + len)
}

fn find_bracket_close(s: &str, start: usize, is_glob: bool) -> Option<usize> {
    let (b, n) = (s.as_bytes(), s.len());
    let mut i = start
        + 1
        + usize::from(start + 1 < n && (b[start + 1] == b'^' || (is_glob && b[start + 1] == b'!')));
    i += usize::from(b.get(i) == Some(&b']'));
    while i < n {
        if is_glob && b[i] == b'\\' {
            i = after_char(s, i + 1)?;
        } else if !is_glob
            && b[i] == b'['
            && let Some(&d @ (b':' | b'.' | b'=')) = b.get(i + 1)
        {
            i += 4 + b.get(i + 2..)?.windows(2).position(|w| w == [d, b']'])?;
        } else if b[i] == b']' {
            return Some(i + 1);
        } else {
            i += 1;
        }
    }
    None
}

/// What glibc also decodes as one character in UTF-8 locales: the sequences for code points past
/// U+10FFFF that UTF-8 once had. A negated bracket expression matches those; for `.`, see
/// `Rendering`.
const PAST_UNICODE: &str = r"(?-u:\xF4[\x90-\xBF][\x80-\xBF]{2}|[\xF5-\xF7][\x80-\xBF]{3}|\xF8[\x88-\xBF][\x80-\xBF]{3}|[\xF9-\xFB][\x80-\xBF]{4}|\xFC[\x84-\xBF][\x80-\xBF]{4}|\xFD[\x80-\xBF]{5})";

/// Surrogates, which glibc's matcher takes for a `.` if it can work on bytes.
const SURROGATE: &str = r"(?-u:\xED[\xA0-\xBF][\x80-\xBF])";

// Marks in a translated pattern, for `render`. No argument can contain a NUL byte.
/// An unescaped `.`.
const DOT: &str = "\0d";
/// Before and after a negated bracket expression. Not used in the C locale, nor are those below.
const NEGATED: &str = "\0n";
const NEGATED_END: &str = "\0m";
/// Before and after a bracket expression with a range other than of digits.
const RANGE: &str = "\0r";
const RANGE_END: &str = "\0q";
/// A bracket expression that glibc cannot match bytewise, for another reason than the above.
const WIDE: &str = "\0w";

/// How to spell what `.` and some bracket expressions match.
///
/// In UTF-8 locales GNU grep has two matchers, which disagree on invalid UTF-8. Its DFA only takes
/// valid characters for a `.`, and leaves negated bracket expressions, ranges and `-w` to glibc's
/// matcher, which also finds the spans for `-o` and takes whatever glibc decodes for a `.`. But the
/// DFA has a say in all of that: it first rules out the lines that do not match the pattern with
/// each bracket expression it does not support replaced by "anything".
#[derive(Clone, Copy, PartialEq, Eq)]
enum Rendering {
    Dfa,
    DfaSuperset,
    Glibc { bytewise: bool },
}

/// Replaces the marks in `marked`, the translation of one pattern.
fn render(marked: &str, how: Rendering) -> String {
    let superset = how == Rendering::DfaSuperset;
    let mut out = String::with_capacity(marked.len());
    let mut parts = marked.split('\0');
    out.push_str(parts.next().unwrap_or(""));
    for part in parts {
        let (mark, rest) = part.split_at(1);
        let skip = superset && matches!(mark, "n" | "r");
        match (mark, how) {
            ("d", Rendering::Glibc { bytewise: true }) => {
                out.extend(["(?:.|", PAST_UNICODE, "|", SURROGATE, ")"]);
            }
            ("d", Rendering::Glibc { .. }) => out.extend(["(?:.|", PAST_UNICODE, ")"]),
            ("d", _) => out.push('.'),
            ("n" | "r", Rendering::DfaSuperset) => out.push_str("(?:(?-u:.)*)"),
            ("n", _) => out.push_str("(?:"),
            ("m", Rendering::Dfa | Rendering::Glibc { .. }) => {
                out.extend(["|", PAST_UNICODE, ")"]);
            }
            _ => {}
        }
        if !skip {
            out.push_str(rest);
        }
    }
    out
}

/// Copies the bracket expression at `start`, returning where it ends. `allow_classes` is only set
/// in the C locale, where characters are bytes.
fn copy_bracket_expr(
    pat: &str,
    start: usize,
    out: &mut String,
    allow_classes: bool,
    allow_ranges: bool,
    icase: bool,
) -> Option<usize> {
    #[derive(Clone, Copy, PartialEq, Eq)]
    enum State {
        Start,
        Single(char),
        Dash(char),
        Atom,
    }
    const CLASSES: &[&str] = &[
        "alnum", "alpha", "blank", "cntrl", "digit", "graph", "lower", "print", "punct", "space",
        "upper", "xdigit",
    ];

    if matches!(pat.as_bytes().get(start + 1), Some(b':' | b'.' | b'=')) {
        return None;
    }
    let end = find_bracket_close(pat, start, false)?;
    let (mut body, mut state) = (&pat[start + 1..end - 1], State::Start);
    let negated = body.starts_with('^');
    let non_ascii = !body.is_ascii();
    let (from, mut has_range, mut only_digit_ranges) = (out.len(), false, true);
    out.push('[');
    if let Some(r) = body.strip_prefix('^') {
        out.push('^');
        body = r;
    }
    if let Some(r) = body.strip_prefix(']') {
        out.push_str(r"\]");
        state = State::Single(']');
        body = r;
    }
    while !body.is_empty() {
        if body.starts_with("[.") || body.starts_with("[=") {
            return None;
        }
        if let Some(after) = body.strip_prefix("[:") {
            let (cls, rest) = after.split_once(":]")?;
            if !allow_classes || matches!(state, State::Dash(_)) || !CLASSES.contains(&cls) {
                return None;
            }
            out.push_str("[:");
            out.push_str(cls);
            out.push_str(":]");
            (state, body) = (State::Atom, rest);
            continue;
        }
        if ["&&", "~~", "--"].iter().any(|op| body.starts_with(op))
            || (icase && allow_classes && body.starts_with(r"\-"))
        {
            return None;
        }
        let mut chars = body.chars();
        let c = chars.next()?;
        body = chars.as_str();
        if c == '-' {
            match state {
                _ if state == State::Start || body.is_empty() => {
                    out.push_str(r"\-");
                    state = State::Atom;
                }
                State::Single(s) if allow_ranges => {
                    out.push('-');
                    state = State::Dash(s);
                    has_range = true;
                }
                _ => return None,
            }
        } else {
            if let State::Dash(s) = state {
                if !s.is_ascii()
                    || !c.is_ascii()
                    || s > c
                    || (icase && s.to_ascii_uppercase() > c.to_ascii_uppercase())
                {
                    return None;
                }
                only_digit_ranges &= s.is_ascii_digit() && c.is_ascii_digit();
                state = State::Atom;
            } else {
                state = State::Single(c);
            }
            if matches!(c, '[' | '\\') {
                out.push('\\');
            }
            out.push(c);
        }
    }
    out.push(']');
    if !allow_classes {
        let (before, after) = if negated {
            (NEGATED, NEGATED_END)
        } else if !only_digit_ranges {
            (RANGE, RANGE_END)
        } else if has_range || non_ascii {
            (WIDE, "")
        } else {
            ("", "")
        };
        out.insert_str(from, before);
        out.push_str(after);
    }
    Some(end)
}

fn scan_outside_brackets(s: &str, is_glob: bool, mut on_outside: impl FnMut(u8) -> bool) -> bool {
    let (b, mut i) = (s.as_bytes(), 0);
    while i < b.len() {
        match b[i] {
            b'\\' => {
                let Some(next) = after_char(s, i + 1) else {
                    return is_glob;
                };
                i = next;
            }
            b'[' => {
                let Some(next) = find_bracket_close(s, i, is_glob) else {
                    return is_glob;
                };
                i = next;
            }
            ch if on_outside(ch) => return true,
            _ => i += 1,
        }
    }
    false
}

/// Whether shell glob `glob` could match all of `text` in `O(glob.len() * text.len())` time.
/// Errs towards `true`: a bracket expression or escape can match any suffix, and `?` advances
/// one or more bytes (conservative for multi-byte UTF-8 characters).
fn glob_may_match(glob: &[u8], text: &[u8]) -> bool {
    let n = text.len();
    let mut cur = vec![false; n + 1];
    let mut next = vec![false; n + 1];
    cur[0] = true;
    for &g in glob {
        match g {
            b'[' | b'\\' => return cur.iter().any(|&ok| ok),
            b'*' => {
                let mut seen = false;
                for i in 0..=n {
                    seen |= cur[i];
                    next[i] = seen;
                }
            }
            b'?' => {
                next[0] = false;
                let mut seen = false;
                for i in 1..=n {
                    seen |= cur[i - 1];
                    next[i] = seen;
                }
            }
            _ => {
                next[0] = false;
                for i in 0..n {
                    next[i + 1] = cur[i]
                        && (g == text[i] || (cfg!(windows) && g.eq_ignore_ascii_case(&text[i])));
                }
            }
        }
        std::mem::swap(&mut cur, &mut next);
        if !cur.iter().any(|&ok| ok) {
            return false;
        }
    }
    cur[n]
}

fn has_unescaped_ere_alt(pat: &str) -> bool {
    scan_outside_brackets(pat, false, |c| c == b'|')
}
fn has_unclosed_glob_bracket(g: &str) -> bool {
    scan_outside_brackets(g, true, |_| false)
}

/// Translates a pattern, leaving marks in it that `render` has to replace.
fn posix_to_rust_regex(
    pat: &str,
    is_bre: bool,
    allow_classes: bool,
    allow_ranges: bool,
    icase: bool,
    word_regexp: bool,
) -> Option<String> {
    let (b, n, mut out) = (pat.as_bytes(), pat.len(), String::with_capacity(pat.len() + 8));
    let (mut i, mut has_atom, mut bre_anchor_ok, mut groups) =
        (0usize, false, true, Vec::<bool>::new());
    let mark = |atom: &mut bool, stk: &mut [bool]| {
        *atom = true;
        if let Some(t) = stk.last_mut() {
            *t = true;
        }
    };

    while i < n {
        let at_bre_start = bre_anchor_ok;
        bre_anchor_ok = false;
        let (esc, ch, step) = if b[i] == b'\\' {
            let (nxt, len) = char_at(pat, i + 1)?;
            (true, nxt, 1 + len)
        } else {
            let (cur, len) = char_at(pat, i)?;
            (false, cur, len)
        };
        match (esc, ch) {
            (false, '[') => {
                i = copy_bracket_expr(pat, i, &mut out, allow_classes, allow_ranges, icase)?;
                mark(&mut has_atom, &mut groups);
                continue;
            }
            (e, '(') if e == is_bre => {
                groups.push(false);
                (has_atom, bre_anchor_ok) = (false, true);
                out.push('(');
            }
            (e, ')') if e == is_bre => {
                if !groups.pop()? {
                    return None;
                }
                mark(&mut has_atom, &mut groups);
                out.push(')');
            }
            (e, '|') if e == is_bre => {
                (has_atom, bre_anchor_ok) = (false, true);
                out.push('|');
            }
            (false, '*') => {
                if !has_atom {
                    return None;
                }
                has_atom = false;
                out.push('*');
            }
            (e, '+' | '?') if e == is_bre => {
                if !has_atom {
                    return None;
                }
                has_atom = false;
                out.push(ch);
            }
            (false, '{') if !is_bre => {
                let &nxt = b.get(i + 1)?;
                // GNU's DFA and regex engines disagree on `{[`, so only it knows the answer.
                if matches!(nxt, b',' | b'[') || (has_atom && nxt == b'}') {
                    return None;
                }
                if nxt.is_ascii_digit() {
                    if !has_atom {
                        return None;
                    }
                    let bound = |idx: &mut usize| -> Option<u32> {
                        let st = *idx;
                        while *idx < n && b[*idx].is_ascii_digit() {
                            *idx += 1;
                        }
                        pat[st..*idx].parse::<u32>().ok().filter(|&v| v <= 255)
                    };
                    let mut j = i + 1;
                    let d1 = bound(&mut j)?;
                    if b.get(j) == Some(&b',') {
                        j += 1;
                        if b.get(j).is_some_and(u8::is_ascii_digit) && d1 > bound(&mut j)? {
                            return None;
                        }
                    }
                    if b.get(j) != Some(&b'}') {
                        return None;
                    }
                    out.push_str(&pat[i..=j]);
                    (has_atom, i) = (false, j + 1);
                    continue;
                }
                if word_regexp {
                    return None;
                }
                mark(&mut has_atom, &mut groups);
                out.push_str(r"\{");
            }
            (false, '^') if !is_bre || at_bre_start => {
                has_atom = false;
                out.push('^');
            }
            (false, '$')
                if !is_bre
                    || i + 1 == n
                    || matches!(b.get(i + 1..i + 3), Some(br"\)" | br"\|")) =>
            {
                has_atom = false;
                out.push('$');
            }
            (true, _) => {
                let ok = if is_bre {
                    matches!(ch, '^' | '.' | '[' | '$' | '*' | '\\')
                } else {
                    matches!(
                        ch,
                        '^' | '.'
                            | '['
                            | ']'
                            | '$'
                            | '('
                            | ')'
                            | '|'
                            | '*'
                            | '+'
                            | '?'
                            | '{'
                            | '}'
                            | '\\'
                    )
                };
                if !ok {
                    return None;
                }
                mark(&mut has_atom, &mut groups);
                out.push('\\');
                out.push(ch);
            }
            (false, '.') => {
                mark(&mut has_atom, &mut groups);
                out.push_str(DOT);
            }
            (false, _) => {
                mark(&mut has_atom, &mut groups);
                if matches!(ch, '(' | ')' | '{' | '}' | '+' | '?' | '|' | '^' | '$') {
                    out.push('\\');
                }
                out.push(ch);
            }
        }
        i += step;
    }
    groups.is_empty().then_some(out)
}

fn clamp_gnu_numeric_arg(v: &str, max_val: u64) -> String {
    match v.parse::<u64>() {
        Ok(n) if n <= max_val => v.to_owned(),
        _ => max_val.to_string(),
    }
}

fn pattern_may_match_empty(pat: &str) -> bool {
    const EMPTY_TOKENS: &[&str] = &[
        "{0", "{,", "()", r"\(\)", r"\b", r"\B", r"\<", r"\>", r"\`", r"\'", r"\A", r"\Z", r"\z",
        r"\G", r"\K", "(?=", "(?!", "(?<=", "(?<!", r"\|", "(|", "|)", "||",
    ];
    pat.is_empty()
        || pat.starts_with('|')
        || pat.ends_with('|')
        || pat.contains(['*', '?', '^', '$'])
        || EMPTY_TOKENS.iter().any(|tok| pat.contains(tok))
}

fn fold_gnu_utf8_icase(s: &str, is_fixed: bool) -> Option<String> {
    let (mut out, mut chars) = (String::with_capacity(s.len() + 16), s.chars());
    while let Some(c) = chars.next() {
        match c {
            '\\' if !is_fixed => {
                out.push('\\');
                out.push(chars.next()?);
            }
            '[' if !is_fixed => return None,
            'i' | 'I' => out.push_str(r"(?-i:[iI\u{0131}])"),
            'k' | 'K' => out.push_str("(?-i:[kK])"),
            _ => {
                if is_fixed
                    && matches!(
                        c,
                        '\\' | '.'
                            | '+'
                            | '*'
                            | '?'
                            | '('
                            | ')'
                            | '|'
                            | '['
                            | ']'
                            | '{'
                            | '}'
                            | '^'
                            | '$'
                    )
                {
                    out.push('\\');
                }
                out.push(c);
            }
        }
    }
    Some(out)
}

#[derive(Clone, Copy)]
#[repr(usize)]
enum NumSlot {
    MaxCount = 0,
    Context = 1,
    After = 2,
    Before = 3,
}

#[derive(Clone, Copy)]
enum OptAction {
    HelpOrVersion,
    Set(fn(&mut GrepOpts)),
    Flavor(RegexFlavor),
    Color,
    BinaryFiles,
    Regexp,
    Numeric(NumSlot),
    Glob(bool),
    ExcludeDir,
}

impl OptAction {
    fn needs_val(self) -> bool {
        matches!(
            self,
            Self::BinaryFiles | Self::Regexp | Self::Numeric(_) | Self::Glob(_) | Self::ExcludeDir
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
        ("recursive", b'r', Set(|o| o.recursive = true)),
        (
            "dereference-recursive",
            b'R',
            Set(|o| {
                o.recursive = true;
                o.follow_symlinks = true;
            }),
        ),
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
    nums: [Option<String>; 4],
    color_when: Option<String>,
    file_globs: Vec<String>,
    exclude_dirs: Vec<String>,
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
                "text" => self.binary_handling = BinaryHandling::Text,
                "without-match" => self.binary_handling = BinaryHandling::WithoutMatch,
                _ => return Err(Some("binary_files_mode")),
            },
            OptAction::Color => {
                let w = val.unwrap_or("auto");
                if !matches!(w, "always" | "auto" | "never") {
                    return Err(Some("unsupported_color"));
                }
                self.color_when = Some(w.to_owned());
            }
            OptAction::Regexp => self.patterns.push(v.to_owned()),
            OptAction::Numeric(slot) => {
                if v.is_empty() || !v.bytes().all(|b| b.is_ascii_digit()) {
                    return Err(Some("non_numeric_ctx"));
                }
                let max =
                    if matches!(slot, NumSlot::MaxCount) { u64::MAX } else { isize::MAX as u64 };
                self.nums[slot as usize] = Some(clamp_gnu_numeric_arg(v, max));
            }
            OptAction::Glob(include) => {
                if v.contains(['[', ']', '\\', '\n', '\r']) {
                    return Err(Some("complex_include_exclude"));
                }
                self.file_globs.push(format!("{}{v}", if include { '+' } else { '-' }));
            }
            OptAction::ExcludeDir => {
                let trimmed = v.trim_matches('/');
                if v.starts_with('/')
                    || v.contains(['{', '}', '!'])
                    || has_unclosed_glob_bracket(v)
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

#[derive(Debug)]
struct TranslatedZrg {
    args: Vec<OsString>,
    gnu_file_globs: Option<String>,
    /// Patterns of which one must also match for a line that is not valid UTF-8 to match.
    gnu_line_filter: Option<String>,
    env_flags: [(&'static str, bool); 4],
    needs_pcre2: bool,
}

#[cfg(test)]
fn translate_to_zrg(
    prog: &str,
    raw_args: &[OsString],
) -> Result<TranslatedZrg, Option<&'static str>> {
    translate_to_zrg_with(prog, raw_args, false, || false)
}

fn translate_to_zrg_with(
    prog: &str,
    raw_args: &[OsString],
    check_stdio: bool,
    mut stdin_is_tty: impl FnMut() -> bool,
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
                opts.nums[NumSlot::Context as usize] =
                    Some(clamp_gnu_numeric_arg(shorts, isize::MAX as u64));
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

    let (flavor, ctx_slots) = (opts.explicit_flavor.unwrap_or(RegexFlavor::Bre), &opts.nums[1..]);
    let has_context = ctx_slots.iter().any(Option::is_some);

    for (cond, reason) in [
        (opts.files_without_match, "files_without_match"),
        (opts.only_matching && opts.invert_match, "only_matching_invert"),
        (opts.only_matching && has_context, "only_matching_context"),
        // GNU also prints a blank line for each empty line here.
        (opts.only_matching && opts.word_regexp && opts.line_regexp, "only_matching_word_line"),
        (
            ctx_slots.iter().any(|o| o.as_deref().is_some_and(|v| v.parse::<u64>() == Ok(0))),
            "zero_context_flag",
        ),
        (opts.count_only && opts.null_data, "count_null_data"),
        (
            opts.files_with_matches && opts.null_data && !opts.null_path,
            "files_with_matches_null_data",
        ),
        (flavor == RegexFlavor::Pcre2 && !cfg!(feature = "pcre2"), "pcre2_disabled"),
        (flavor == RegexFlavor::Pcre2 && opts.null_data, "pcre2_null_data"),
        (opts.color_when.as_deref() == Some("always"), "color_always"),
    ] {
        bail_if!(cond, Some(reason));
    }

    if opts.patterns.is_empty() {
        bail_if!(opts.operands.is_empty(), None);
        opts.patterns.push(opts.operands.remove(0));
    }
    let implicit_cwd = opts.operands.is_empty() && opts.recursive;
    let raw_paths: Vec<String> = if opts.operands.is_empty() {
        if opts.recursive {
            vec![".".to_owned()]
        } else {
            bail_if!(stdin_is_tty(), Some("interactive_tty_stdin"));
            vec!["-".to_owned()]
        }
    } else {
        opts.operands
    };
    bail_if!(
        raw_paths.iter().filter(|p| p.as_str() == "-").count() > 1,
        Some("duplicate_stdin_operand")
    );

    let need_sequential_walk =
        has_context || opts.line_buffered || (opts.quiet && raw_paths.len() > 1);
    bail_if!(opts.follow_symlinks && need_sequential_walk, Some("follow_symlinks_sequential"));
    // With `-q -m N`, GNU stops early only once a single file reaches `N` matches, so it still
    // opens (and reports) later operands that `zrg` never gets to.
    bail_if!(
        opts.quiet
            && (opts.recursive || raw_paths.len() > 1)
            && opts.nums[NumSlot::MaxCount as usize]
                .as_deref()
                .is_some_and(|v| v.parse::<u64>() != Ok(1)),
        Some("quiet_max_count")
    );

    let mut paths = Vec::with_capacity(raw_paths.len());
    let mut first_is_dir = false;
    for (idx, p) in raw_paths.into_iter().enumerate() {
        bail_if!(p == "/dev/null", None);
        bail_if!(
            ["/proc", "/sys", "/dev"]
                .iter()
                .any(|sys| p == *sys || p.strip_prefix(sys).is_some_and(|r| r.starts_with('/'))),
            Some("proc_sys_or_dev")
        );
        let is_dir = if p == "-" {
            bail_if!(stdin_is_tty(), Some("interactive_tty_stdin"));
            if check_stdio
                && (opts.quiet
                    || opts.files_with_matches
                    || opts.nums[NumSlot::MaxCount as usize].is_some())
            {
                #[cfg(unix)]
                let seekable_reg = unsafe {
                    let mut st: libc::stat = std::mem::zeroed();
                    libc::fstat(libc::STDIN_FILENO, &mut st) == 0
                        && (st.st_mode & libc::S_IFMT) == libc::S_IFREG
                };
                #[cfg(windows)]
                let seekable_reg = win_stdio::stdin_is_seekable_reg_file();
                #[cfg(not(any(unix, windows)))]
                let seekable_reg = false;
                bail_if!(seekable_reg, Some("seekable_stdin_early_stop"));
            }
            false
        } else {
            match fs::symlink_metadata(&p) {
                Ok(m) if m.file_type().is_symlink() => Path::new(&p).is_dir(),
                Ok(m) => m.is_dir(),
                Err(_) => false,
            }
        };
        bail_if!(!opts.recursive && is_dir, Some("non_recursive_dir"));
        bail_if!(
            !is_dir && opts.binary_handling == BinaryHandling::WithoutMatch,
            Some("explicit_file_ignore_binary")
        );
        bail_if!(!is_dir && !opts.file_globs.is_empty(), Some("include_exclude_explicit_file"));
        // GNU also tests the operand itself, as typed: `--exclude-dir='.*' .` skips everything,
        // `--exclude-dir=a a/` skips nothing. Leave any such overlap to GNU.
        bail_if!(
            opts.recursive
                && is_dir
                && opts.exclude_dirs.iter().any(|glob| {
                    std::iter::once(p.as_str())
                        .chain(p.match_indices(std::path::is_separator).map(|(i, _)| &p[i + 1..]))
                        .chain(p.split(std::path::is_separator))
                        .any(|part| glob_may_match(glob.as_bytes(), part.as_bytes()))
                }),
            Some("exclude_dir_operand")
        );
        if idx == 0 {
            first_is_dir = is_dir;
        }
        paths.push(if opts.recursive && is_dir && p.ends_with("//") {
            let t = p.trim_end_matches('/');
            if t.is_empty() { "/".to_owned() } else { format!("{t}/") }
        } else {
            p
        });
    }
    if check_stdio {
        #[cfg(unix)]
        check_stdout_collision(&paths, opts.recursive, opts.follow_symlinks)?;
        #[cfg(windows)]
        win_stdio::check_stdout_collision(&paths, opts.recursive, opts.follow_symlinks)?;
    }

    let first_env =
        |vars: &[&str]| vars.iter().find_map(|k| env::var_os(k).filter(|v| !v.is_empty()));
    let ctype_locale = first_env(&["LC_ALL", "LC_CTYPE", "LANG"]);
    let is_c_locale = ctype_locale.as_deref().is_none_or(|v| v == "C" || v == "POSIX");
    if !is_c_locale {
        let is_utf8 = ctype_locale
            .as_deref()
            .and_then(|v| v.to_str())
            .map(str::to_ascii_lowercase)
            .is_some_and(|s| {
                (s.contains("utf-8") || s.contains("utf8"))
                    && !s.starts_with("tr_")
                    && !s.starts_with("az_")
            });
        bail_if!(!is_utf8, Some("non_utf8_or_turkic_locale"));
        #[cfg(all(unix, not(target_os = "android")))]
        {
            let ok_utf8 = unsafe {
                let loc = libc::setlocale(libc::LC_CTYPE, c"".as_ptr());
                !loc.is_null() && {
                    let cs = libc::nl_langinfo(libc::CODESET);
                    !cs.is_null()
                        && std::ffi::CStr::from_ptr(cs).to_bytes().eq_ignore_ascii_case(b"UTF-8")
                }
            };
            bail_if!(!ok_utf8, Some("uninstalled_or_non_utf8_locale"));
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
    let (allow_posix_classes, allow_ranges) = (is_c_locale, is_c_locale || is_codepoint_collate);

    if flavor == RegexFlavor::Pcre2 {
        bail_if!(
            opts.patterns.len() > 1 || opts.patterns.iter().any(|p| p.contains('\n')),
            Some("pcre2_multi_pattern")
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
                pattern_may_match_empty(p)
            }),
        Some("gnu_nullable_word_utf8")
    );

    if opts.only_matching && !opts.count_only {
        bail_if!(
            opts.patterns.len() > 1 || opts.patterns.iter().any(String::is_empty),
            Some("only_matching_multi_or_empty")
        );
        bail_if!(
            flavor == RegexFlavor::Ere && opts.patterns.iter().any(|p| p.contains('{')),
            Some("ere_only_matching_brace")
        );
        if flavor != RegexFlavor::Fixed {
            bail_if!(
                opts.patterns.iter().any(|p| pattern_may_match_empty(p)),
                Some("only_matching_nullable")
            );
            let has_alt = match flavor {
                RegexFlavor::Bre => opts.patterns.iter().any(|p| p.contains(r"\|")),
                RegexFlavor::Ere | RegexFlavor::Pcre2 => {
                    opts.patterns.iter().any(|p| has_unescaped_ere_alt(p))
                }
                RegexFlavor::Fixed => false,
            };
            bail_if!(has_alt, Some("only_matching_alternation"));
        }
    }

    let needs_gnu_utf8_icase = opts.ignore_case
        && !is_c_locale
        && matches!(flavor, RegexFlavor::Bre | RegexFlavor::Ere | RegexFlavor::Fixed);
    bail_if!(
        needs_gnu_utf8_icase && opts.patterns.iter().any(|p| !p.is_ascii()),
        Some("utf8_icase_non_ascii")
    );
    let fixed_promoted = needs_gnu_utf8_icase
        && flavor == RegexFlavor::Fixed
        && opts.patterns.iter().any(|p| p.contains(['i', 'I', 'k', 'K']));

    let non_summary = !opts.count_only && !opts.files_with_matches && !opts.quiet;
    let mut translated_patterns: Vec<String> = opts
        .patterns
        .iter()
        .map(|pat| match flavor {
            RegexFlavor::Fixed if fixed_promoted => Ok(fold_gnu_utf8_icase(pat, true).unwrap()),
            RegexFlavor::Fixed | RegexFlavor::Pcre2 => Ok(pat.clone()),
            RegexFlavor::Bre | RegexFlavor::Ere => {
                let is_bre = flavor == RegexFlavor::Bre;
                let conv = posix_to_rust_regex(
                    pat,
                    is_bre,
                    allow_posix_classes,
                    allow_ranges,
                    opts.ignore_case,
                    opts.word_regexp,
                )
                .ok_or(Some(if is_bre { "bre_complex" } else { "ere_complex" }))?;
                if needs_gnu_utf8_icase {
                    fold_gnu_utf8_icase(&conv, false).ok_or(Some("utf8_icase_bracket"))
                } else {
                    Ok(conv)
                }
            }
        })
        .collect::<Result<_, _>>()?;
    let mut line_filter = None;
    if matches!(flavor, RegexFlavor::Bre | RegexFlavor::Ere) {
        let has = |marks: &[&str]| {
            translated_patterns.iter().any(|p| marks.iter().any(|m| p.contains(m)))
        };
        let glibc_selects = has(&[NEGATED, RANGE]) || (opts.word_regexp && !opts.line_regexp);
        let how = if !is_c_locale
            && has(&[DOT])
            && (glibc_selects || (opts.only_matching && non_summary))
        {
            let filter: Vec<_> =
                translated_patterns.iter().map(|p| render(p, Rendering::DfaSuperset)).collect();
            line_filter = Some(filter.join("\n"));
            Rendering::Glibc { bytewise: !opts.ignore_case && !has(&[NEGATED, RANGE, WIDE]) }
        } else {
            Rendering::Dfa
        };
        for p in &mut translated_patterns {
            *p = render(p, how);
        }
    }

    let mut out: Vec<OsString> =
        Vec::with_capacity(translated_patterns.len() * 2 + paths.len() + 26);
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
        (flavor == RegexFlavor::Fixed && !fixed_promoted, "-F"),
        (flavor == RegexFlavor::Pcre2, "-P"),
        (opts.follow_symlinks, "-L"),
        (
            opts.follow_symlinks
                && std::thread::available_parallelism().map_or(1, |n| n.get()) <= 1,
            "-j2",
        ),
        (!opts.follow_symlinks && need_sequential_walk, "-j1"),
        (opts.ignore_case, "-i"),
        (is_c_locale, "--no-unicode"),
        (opts.invert_match, "-v"),
        (opts.word_regexp, "-w"),
        (opts.line_regexp, "-x"),
        (opts.count_only, "-c"),
        (opts.count_only, "--include-zero"),
        (opts.files_with_matches, "-l"),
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
    if let Some(c) = opts.color_when {
        out.push(format!("--color={c}").into());
    }
    for (flag, val) in ["-m", "-C", "-A", "-B"].into_iter().zip(opts.nums) {
        if let Some(v) = val {
            out.extend([OsString::from(flag), OsString::from(v)]);
        }
    }
    for ed in opts.exclude_dirs {
        out.extend([OsString::from("-g"), OsString::from(format!("!{ed}/"))]);
    }
    for tp in translated_patterns {
        out.extend([OsString::from("-e"), OsString::from(tp)]);
    }
    out.push("--".into());
    out.extend(paths.iter().map(OsString::from));

    Ok(TranslatedZrg {
        args: out,
        gnu_file_globs: (!opts.file_globs.is_empty()).then(|| opts.file_globs.join("\n")),
        gnu_line_filter: line_filter,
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
        ],
        needs_pcre2: flavor == RegexFlavor::Pcre2,
    })
}

fn main() {
    let (prog, argv0) = detect_prog_and_argv0();
    let raw_args: Vec<OsString> = env::args_os().skip(1).collect();
    let self_exe = env::current_exe().ok();
    let self_id = self_exe.as_deref().and_then(file_id);
    let mut cached_rg: Option<Option<PathBuf>> = None;
    let mut get_real_grep = || -> Option<PathBuf> {
        cached_rg.get_or_insert_with(|| resolve_real_grep(prog, self_id.as_ref())).clone()
    };
    let mut delegate = |reason: Option<&str>| -> ! {
        let rg = get_real_grep();
        exec_real_grep(rg.as_deref(), prog, &argv0, &raw_args, reason)
    };
    #[cfg(unix)]
    if has_closed_stdio_fd() {
        delegate(Some("closed_stdio_fd"));
    }
    let translated = translate_to_zrg_with(prog, &raw_args, true, || {
        std::io::IsTerminal::is_terminal(&std::io::stdin())
    });

    let tx = match translated {
        Ok(tx) => tx,
        Err(reason_opt) => delegate(reason_opt),
    };
    let Some((zrg_bin, lacks_pcre2)) =
        resolve_zrg_bin(self_exe.as_deref(), self_id.as_ref(), tx.needs_pcre2)
    else {
        delegate(Some("zrg_missing"));
    };
    if tx.needs_pcre2 && lacks_pcre2 {
        delegate(Some("zrg_lacks_pcre2"));
    }
    let mut cmd = Command::new(&zrg_bin);
    cmd.env("ZRG_INVOKED_AS", prog)
        .env("ZRG_INVOKED_AS_ARGV0", &argv0)
        .env("ZRG_GNU_GREP_COMPAT", "1");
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
    for (key, on) in tx.env_flags {
        set_opt_env(&mut cmd, key, on.then_some("1"));
    }
    cmd.args(&tx.args);
    run_cmd_or(cmd, &zrg_bin, || delegate(Some("zrg_exec_err")))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bre_and_ere_translation_and_null_flags() {
        assert_eq!(bre_to_rust_regex("fn foo(x: i32)").as_deref(), Some(r"fn foo\(x: i32\)"));
        assert_eq!(bre_to_rust_regex(r"\(ab\)\1"), None);
        assert_eq!(bre_to_rust_regex(r"\d+"), None);
        assert_eq!(bre_to_rust_regex("a^b$c").as_deref(), Some(r"a\^b\$c"));
        assert_eq!(bre_to_rust_regex("^head$").as_deref(), Some("^head$"));
        assert_eq!(bre_to_rust_regex("[[:alpha:]]").as_deref(), Some("[[:alpha:]]"));
        for bad in ["[[:bogus:]]", "[[:ALPHA:]]", "[[:word:]]", "[[:ascii:]]"] {
            assert_eq!(bre_to_rust_regex(bad), None);
        }
        assert_eq!(
            ere_to_rust_regex(r#"{"status": [0-9]{3}}"#).as_deref(),
            Some(r#"\{"status": [0-9]{3}\}"#)
        );
        assert_eq!(ere_to_rust_regex(r"\t"), None);
        assert!(!has_unclosed_glob_bracket("*.[ch]"));
        assert!(has_unclosed_glob_bracket("[") && has_unclosed_glob_bracket("foo[bar"));
        assert!(
            proc_shared::has_executable_magic(b"\x7fELF")
                && proc_shared::has_executable_magic(b"#!/bin/sh")
                && proc_shared::has_executable_magic(b"MZ\x90\0")
                && !proc_shared::has_executable_magic(b"plain text")
        );

        let args: Vec<OsString> =
            ["-rlZ", "--exclude-dir=.git", "needle", "crates"].iter().map(OsString::from).collect();
        let out = translate_to_zrg("grep", &args).unwrap();
        let strs: Vec<&str> = out.args.iter().map(|s| s.to_str().unwrap()).collect();
        for expected in ["--no-config", "--hidden", "--no-ignore", "--null", "-l", "!.git/"] {
            assert!(strs.contains(&expected), "missing {expected}");
        }
        assert_eq!(
            posix_to_rust_regex(r"\(^a\)", true, true, true, false, false).as_deref(),
            Some("(^a)")
        );
        assert_eq!(
            posix_to_rust_regex(r"\(a\|^b\)", true, true, true, false, false).as_deref(),
            Some("(a|^b)")
        );
        assert_eq!(
            posix_to_rust_regex(r"\\(^a", true, true, true, false, false).as_deref(),
            Some(r"\\\(\^a")
        );
        assert_eq!(posix_to_rust_regex("{x", false, true, true, false, true), None);
    }

    #[test]
    fn count_delegation_and_workspace_tag_privacy() {
        let to_args = |xs: &[&str]| xs.iter().map(OsString::from).collect::<Vec<_>>();
        let out = translate_to_zrg("grep", &to_args(&["-co", "needle", "Cargo.toml"])).unwrap();
        let strs: Vec<&str> = out.args.iter().map(|s| s.to_str().unwrap()).collect();
        assert!(strs.contains(&"-c") && strs.contains(&"--include-zero") && !strs.contains(&"-o"));
        for delegated in [
            &["-ov", "needle", "Cargo.toml"][..],
            &["-L", "needle", "Cargo.toml"][..],
            &["-Eo", "a|ab", "Cargo.toml"][..],
            &["-wxo", "needle", "Cargo.toml"][..],
            &["-E", "{[^a]", "Cargo.toml"][..],
            &["-E", "a{[1]}", "Cargo.toml"][..],
            &["-o", "^", "Cargo.toml"][..],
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
            &["needle"][..],
            &["-n", "-E", "needle|hay", "-"][..],
            &["needle", "Cargo.toml"][..],
        ] {
            assert!(translate_to_zrg("grep", &to_args(native)).is_ok(), "{native:?}");
        }
        assert_eq!(
            translate_to_zrg_with("grep", &to_args(&["needle"]), false, || true).unwrap_err(),
            Some("interactive_tty_stdin")
        );
        assert_eq!(
            translate_to_zrg_with("grep", &to_args(&["needle", "-"]), false, || true).unwrap_err(),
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
    }

    #[test]
    fn glob_may_match_polynomial_on_pathological_wildcards() {
        let a40 = vec![b'a'; 40];
        let stars = b"*a*a*a*a*a*a*a*a*a*aX";
        let qmarks = b"??????????X";
        let t0 = std::time::Instant::now();
        assert!(!glob_may_match(stars, &a40));
        assert!(!glob_may_match(qmarks, &a40));
        assert!(t0.elapsed() < std::time::Duration::from_millis(50));
        assert!(glob_may_match(b"*a*a*", &a40));
        assert!(glob_may_match(b"src", b"src"));
        assert!(glob_may_match(b"s?c", b"src"));
        assert!(glob_may_match(b"s[a-z]c", b"src"));
        assert!(!glob_may_match(b"foo", b"bar"));
    }
}
