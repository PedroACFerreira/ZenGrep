use std::fs::{self, File};
use std::io::{Read, Write};
use std::path::{Component, Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

pub(crate) const CALLER_AGENTS: &[(&str, &[&str], &[&str])] = &[
    ("claude", &["CLAUDECODE", "CLAUDE_CODE_ENTRYPOINT"], &["claude"]),
    (
        "cursor",
        &["CURSOR_AGENT", "CURSOR_AGENT_HOST_RIPGREP_PATH"],
        &["cursor-agent", "=cursor"],
    ),
    ("codex", &["CODEX_SANDBOX", "CODEX_THREAD_ID", "CODEX_CI"], &["codex"]),
    ("grok", &["GROK_CLI", "GROK_AGENT", "GROKBOX_SESSION_ID"], &["grok"]),
    ("windsurf", &["WINDSURF_SESSION", "WINDSURF_CASCADE"], &["windsurf"]),
    ("zed", &["ZED_TERM"], &["=zed"]),
    ("aider", &["AIDER"], &["aider"]),
    ("goose", &["GOOSE_PROVIDER", "GOOSE_SESSION"], &["goose"]),
    ("opencode", &["OPENCODE", "OPENCODE_AGENT"], &["opencode"]),
    ("cline", &["CLINE_SESSION"], &["cline"]),
    ("roo", &["ROO_CODE"], &["=roo"]),
    ("amp", &["AMP_CURRENT_THREAD_ID"], &["=amp"]),
    ("devin", &["DEVIN_SESSION"], &["devin"]),
    (
        "antigravity",
        &["ANTIGRAVITY_CLI", "ANTIGRAVITY_AGENT", "AGY_SESSION_ID"],
        &["antigravity", "=agy"],
    ),
    ("gemini", &["GEMINI_CLI"], &["gemini"]),
    ("copilot", &["GITHUB_COPILOT"], &["copilot"]),
    ("continue", &["CONTINUE_GLOBAL_DIR"], &["continue"]),
    ("trae", &["TRAE_SESSION"], &["trae"]),
    ("kiro", &["KIRO_SESSION"], &["kiro"]),
    ("qoder", &["QODER_SESSION"], &["qoder"]),
    ("augment", &["AUGMENT_SESSION"], &["augment"]),
    ("openhands", &["OPENHANDS", "OPENHANDS_SESSION"], &["openhands"]),
];

pub(crate) fn fnv1a_32(bytes: &[u8]) -> u32 {
    bytes.iter().fold(0x811c_9dc5u32, |h, &b| {
        (h ^ u32::from(b)).wrapping_mul(0x0100_0193)
    })
}

pub(crate) fn parse_bool_flag(raw: &str) -> Option<bool> {
    let t = raw.trim();
    if ["1", "true", "on", "yes"].iter().any(|k| t.eq_ignore_ascii_case(k)) {
        Some(true)
    } else if ["0", "false", "off", "no"]
        .iter()
        .any(|k| t.eq_ignore_ascii_case(k))
    {
        Some(false)
    } else {
        None
    }
}

pub(crate) fn env_bool_flag(key: &str) -> Option<bool> {
    parse_bool_flag(&std::env::var_os(key)?.to_string_lossy())
}

pub(crate) fn env_non_empty_path(key: &str) -> Option<PathBuf> {
    std::env::var_os(key).filter(|v| !v.is_empty()).map(PathBuf::from)
}

pub(crate) fn user_home_dir() -> Option<PathBuf> {
    #[cfg(not(windows))]
    {
        env_non_empty_path("HOME")
    }
    #[cfg(windows)]
    {
        env_non_empty_path("HOME")
            .or_else(|| env_non_empty_path("USERPROFILE"))
            .or_else(|| {
                Some(
                    env_non_empty_path("HOMEDRIVE")?
                        .join(env_non_empty_path("HOMEPATH")?),
                )
            })
    }
}

pub(crate) fn xdg_or_home_dir(
    xdg_key: &str,
    home_rel: &str,
) -> Option<PathBuf> {
    env_non_empty_path(xdg_key).filter(|p| p.is_absolute()).or_else(|| {
        user_home_dir().filter(|p| p.is_absolute()).map(|h| h.join(home_rel))
    })
}

#[inline]
pub(crate) fn is_ram_tmpfs_path(p: &Path) -> bool {
    p.starts_with("/tmp")
        || p.starts_with("/private/tmp")
        || p.starts_with("/dev/shm")
        || p.starts_with("/run/user")
}

pub(crate) fn lexical_clean(pb: &Path) -> PathBuf {
    let mut norm = PathBuf::new();
    let has_root = pb.has_root();
    for comp in pb.components() {
        match comp {
            Component::Prefix(p) => norm.push(p.as_os_str()),
            Component::RootDir => norm.push(comp.as_os_str()),
            Component::CurDir => {}
            Component::ParentDir => {
                if matches!(
                    norm.components().next_back(),
                    Some(Component::Normal(_))
                ) {
                    norm.pop();
                    if has_root && norm.as_os_str().is_empty() {
                        norm.push(std::path::MAIN_SEPARATOR_STR);
                    }
                } else if !has_root {
                    norm.push("..");
                }
            }
            Component::Normal(c) => norm.push(c),
        }
    }
    if norm.as_os_str().is_empty() { PathBuf::from(".") } else { norm }
}

pub(crate) fn normalize_safe_non_tmp_abs_path(pb: &Path) -> Option<PathBuf> {
    if !pb.is_absolute() {
        return None;
    }
    let norm = lexical_clean(pb);
    if is_ram_tmpfs_path(&norm) {
        return None;
    }
    let (mut probe, mut tail) = (norm.as_path(), Vec::new());
    while !probe.exists() {
        let (Some(name), Some(par)) = (probe.file_name(), probe.parent())
        else {
            break;
        };
        tail.push(name);
        probe = par;
    }
    if let Ok(mut canon) = fs::canonicalize(probe) {
        canon.extend(tail.into_iter().rev());
        if is_ram_tmpfs_path(&canon) {
            return None;
        }
    }
    Some(norm)
}

pub(crate) fn safe_non_tmp_env_dir(key: &str) -> Option<PathBuf> {
    env_non_empty_path(key).and_then(|p| normalize_safe_non_tmp_abs_path(&p))
}

#[cfg(unix)]
pub(crate) fn is_trusted_owner_dir(p: &Path) -> bool {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    fs::symlink_metadata(p).is_ok_and(|m| {
        m.is_dir()
            && !m.file_type().is_symlink()
            && m.uid() == unsafe { libc::geteuid() }
            && (m.permissions().mode() & 0o777) == 0o700
    })
}

#[cfg(not(unix))]
pub(crate) fn is_trusted_owner_dir(p: &Path) -> bool {
    fs::symlink_metadata(p)
        .is_ok_and(|m| m.is_dir() && !m.file_type().is_symlink())
}

#[cfg(unix)]
pub(crate) fn lock_down_owned_dir(p: &Path) -> bool {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    if fs::symlink_metadata(p).is_ok_and(|m| {
        m.is_dir()
            && !m.file_type().is_symlink()
            && m.uid() == unsafe { libc::geteuid() }
            && (m.permissions().mode() & 0o777) != 0o700
    }) {
        let _ = fs::set_permissions(p, fs::Permissions::from_mode(0o700));
    }
    is_trusted_owner_dir(p)
}

#[cfg(not(unix))]
#[allow(dead_code)]
pub(crate) fn lock_down_owned_dir(p: &Path) -> bool {
    is_trusted_owner_dir(p)
}

pub(crate) fn trusted_var_tmp_base() -> PathBuf {
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        let (uid, pid) = (unsafe { libc::geteuid() }, std::process::id());
        let mut bases = vec![PathBuf::from("/var/tmp")];
        if let Some(xdg) = safe_non_tmp_env_dir("XDG_CACHE_HOME") {
            bases.push(xdg);
        }
        if let Some(home) = safe_non_tmp_env_dir("HOME") {
            bases.push(home.join(".cache"));
        }
        for base in bases {
            for cand in [
                base.join(format!("zrg-cache-{uid}")),
                base.join(format!("zrg-cache-{uid}-p{pid}")),
            ] {
                let _ = fs::DirBuilder::new()
                    .recursive(true)
                    .mode(0o700)
                    .create(&cand);
                if lock_down_owned_dir(&cand) {
                    return cand;
                }
            }
        }
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let unique = PathBuf::from(format!(
            "/var/tmp/zrg-cache-{uid}-p{pid}-{nanos:x}"
        ));
        let _ =
            fs::DirBuilder::new().recursive(true).mode(0o700).create(&unique);
        unique
    }
    #[cfg(not(unix))]
    {
        let _ = SystemTime::UNIX_EPOCH.duration_since(UNIX_EPOCH);
        std::env::temp_dir().join("zrg-cache")
    }
}

#[allow(dead_code)]
pub(crate) fn safe_scratch_parent() -> PathBuf {
    for key in ["TMPDIR", "XDG_CACHE_HOME"] {
        if let Some(norm) = safe_non_tmp_env_dir(key).filter(|p| p.is_dir()) {
            return norm;
        }
    }
    if let Some(norm) = user_home_dir()
        .and_then(|h| normalize_safe_non_tmp_abs_path(&h.join(".cache")))
    {
        let _ = fs::create_dir_all(&norm);
        if norm.is_dir() {
            return norm;
        }
    }
    trusted_var_tmp_base()
}

pub(crate) fn telemetry_dir() -> PathBuf {
    safe_non_tmp_env_dir("ZRG_TELEMETRY_DIR")
        .or_else(|| {
            safe_non_tmp_env_dir("XDG_CACHE_HOME")
                .map(|p| p.join("zrg/telemetry"))
        })
        .or_else(|| {
            user_home_dir()
                .and_then(|p| normalize_safe_non_tmp_abs_path(&p))
                .map(|p| p.join(".cache/zrg/telemetry"))
        })
        .unwrap_or_else(|| trusted_var_tmp_base().join("telemetry"))
}

#[allow(dead_code)]
pub(crate) fn read_telemetry_config_flag() -> Option<bool> {
    let mut path = xdg_or_home_dir("XDG_CONFIG_HOME", ".config")?;
    path.push("zrg/telemetry");
    let mut f = open_owned_regular(&path, Some(64))?;
    let mut buf = [0u8; 64];
    let n = f.read(&mut buf).ok()?;
    parse_bool_flag(std::str::from_utf8(&buf[..n]).ok()?)
}

pub(crate) fn is_telemetry_configured() -> bool {
    env_bool_flag("ZRG_TELEMETRY")
        .or_else(read_telemetry_config_flag)
        .unwrap_or(false)
}

#[cfg(target_os = "linux")]
fn read_proc_pid_bytes<'a>(
    pid: u32,
    leaf: &[u8],
    out: &'a mut [u8],
) -> Option<&'a [u8]> {
    let mut pbuf = [0u8; 48];
    pbuf[..6].copy_from_slice(b"/proc/");
    let mut pos = 6usize;
    let mut digits = [0u8; 10];
    let mut dlen = 0usize;
    let mut n = pid;
    while n > 0 {
        digits[dlen] = b'0' + (n % 10) as u8;
        n /= 10;
        dlen += 1;
    }
    while dlen > 0 {
        dlen -= 1;
        pbuf[pos] = digits[dlen];
        pos += 1;
    }
    pbuf[pos] = b'/';
    pos += 1;
    pbuf[pos..pos + leaf.len()].copy_from_slice(leaf);
    pos += leaf.len();
    pbuf[pos] = 0;

    let fd = unsafe {
        libc::open(pbuf.as_ptr().cast(), libc::O_RDONLY | libc::O_CLOEXEC)
    };
    if fd < 0 {
        return None;
    }
    let nread = unsafe { libc::read(fd, out.as_mut_ptr().cast(), out.len()) };
    unsafe {
        libc::close(fd);
    }
    (nread > 0).then(|| &out[..nread as usize])
}

#[cfg(target_os = "linux")]
fn contains_ascii_case_insensitive(hay: &[u8], needle_lower: &[u8]) -> bool {
    needle_lower.is_empty()
        || hay
            .windows(needle_lower.len())
            .any(|w| w.eq_ignore_ascii_case(needle_lower))
}

fn detect_caller_agent() -> &'static str {
    for &(agent, env_keys, _) in CALLER_AGENTS {
        if env_keys
            .iter()
            .any(|k| std::env::var_os(k).is_some_and(|v| !v.is_empty()))
        {
            return agent;
        }
    }
    #[cfg(target_os = "linux")]
    {
        let mut buf = [0u8; 512];
        let mut pid = unsafe { libc::getppid() as u32 };
        for _ in 0..4 {
            if pid <= 1 {
                break;
            }
            if let Some(comm) = read_proc_pid_bytes(pid, b"comm", &mut buf) {
                let c = comm.trim_ascii();
                if let Some(&(agent, _, _)) =
                    CALLER_AGENTS.iter().find(|(_, _, pats)| {
                        pats.iter().any(|p| match p.strip_prefix('=') {
                            Some(exact) => {
                                c.eq_ignore_ascii_case(exact.as_bytes())
                            }
                            None => contains_ascii_case_insensitive(
                                c,
                                p.as_bytes(),
                            ),
                        })
                    })
                {
                    return agent;
                }
            }
            let Some(stat) = read_proc_pid_bytes(pid, b"stat", &mut buf)
            else {
                break;
            };
            let Some(rparen) = stat.iter().rposition(|&b| b == b')') else {
                break;
            };
            let Some(ppid_tok) = stat[rparen + 1..]
                .split(|b| b.is_ascii_whitespace())
                .filter(|s| !s.is_empty())
                .nth(1)
            else {
                break;
            };
            let Some(next) = std::str::from_utf8(ppid_tok)
                .ok()
                .and_then(|s| s.parse().ok())
            else {
                break;
            };
            if next <= 1 || next == pid {
                break;
            }
            pid = next;
        }
    }
    "term"
}

pub(crate) fn detect_project_tag() -> String {
    let digest = std::env::current_dir()
        .map_or(0, |cwd| fnv1a_32(cwd.as_os_str().as_encoded_bytes()));
    format!("{}:ws-{digest:08x}", detect_caller_agent())
}

#[cfg(not(unix))]
fn is_device_path(p: &Path) -> bool {
    let lower = p.to_string_lossy().to_ascii_lowercase();
    [r"\\.\", r"\\?\", "//./", "//?/"].iter().any(|pfx| lower.starts_with(pfx))
}

pub(crate) fn open_owned_regular(
    path: &Path,
    max_len: Option<u64>,
) -> Option<File> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
        let f = fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(path)
            .ok()?;
        let md = f.metadata().ok()?;
        (md.is_file()
            && md.uid() == unsafe { libc::geteuid() }
            && max_len.is_none_or(|n| md.len() <= n))
        .then_some(f)
    }
    #[cfg(not(unix))]
    {
        if is_device_path(path)
            || fs::symlink_metadata(path).ok()?.file_type().is_symlink()
        {
            return None;
        }
        let mut opts = fs::OpenOptions::new();
        opts.read(true);
        #[cfg(windows)]
        {
            use std::os::windows::fs::OpenOptionsExt;
            opts.custom_flags(0x0020_0000);
        }
        let f = opts.open(path).ok()?;
        let md = f.metadata().ok()?;
        (md.is_file() && max_len.is_none_or(|n| md.len() <= n)).then_some(f)
    }
}

#[cfg(unix)]
pub(crate) fn append_private_tsv(path: &Path, line: &[u8], max_bytes: u64) {
    use std::ffi::CString;
    use std::os::fd::{AsRawFd, FromRawFd};
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::{DirBuilderExt, MetadataExt};

    let (Some(parent), Some(fname)) = (path.parent(), path.file_name()) else {
        return;
    };
    let (Ok(cparent), Ok(cfname)) = (
        CString::new(parent.as_os_str().as_bytes()),
        CString::new(fname.as_bytes()),
    ) else {
        return;
    };
    let dir_flags = libc::O_RDONLY
        | libc::O_DIRECTORY
        | libc::O_NOFOLLOW
        | libc::O_CLOEXEC;
    let mut raw_dfd = unsafe { libc::open(cparent.as_ptr(), dir_flags) };
    if raw_dfd < 0 {
        let _ =
            fs::DirBuilder::new().recursive(true).mode(0o700).create(parent);
        raw_dfd = unsafe { libc::open(cparent.as_ptr(), dir_flags) };
        if raw_dfd < 0 {
            return;
        }
    }
    let dir_file = unsafe { File::from_raw_fd(raw_dfd) };
    let euid = unsafe { libc::geteuid() };
    if !dir_file.metadata().is_ok_and(|m| m.is_dir() && m.uid() == euid) {
        return;
    }

    let open_flags = libc::O_WRONLY
        | libc::O_CREAT
        | libc::O_APPEND
        | libc::O_NOFOLLOW
        | libc::O_NONBLOCK
        | libc::O_CLOEXEC;
    let open_reg = || -> Option<(File, u64)> {
        let fd = unsafe {
            libc::openat(
                dir_file.as_raw_fd(),
                cfname.as_ptr(),
                open_flags,
                0o600,
            )
        };
        (fd >= 0).then(|| unsafe { File::from_raw_fd(fd) }).and_then(|f| {
            let md = f.metadata().ok()?;
            (md.is_file() && md.uid() == euid).then_some((f, md.len()))
        })
    };
    let Some((mut f, len)) = open_reg() else { return };
    if len > max_bytes {
        drop(f);
        if let Ok(crot) = CString::new("events.tsv.1") {
            unsafe {
                let _ = libc::renameat(
                    dir_file.as_raw_fd(),
                    cfname.as_ptr(),
                    dir_file.as_raw_fd(),
                    crot.as_ptr(),
                );
            }
        }
        let Some((nf, _)) = open_reg() else { return };
        f = nf;
    }
    let _ = f.write(line);
}

#[cfg(not(unix))]
pub(crate) fn append_private_tsv(path: &Path, line: &[u8], max_bytes: u64) {
    if is_device_path(path) {
        return;
    }
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        if fs::create_dir_all(parent).is_err() && !parent.is_dir() {
            return;
        }
        if fs::symlink_metadata(parent)
            .is_ok_and(|m| m.file_type().is_symlink())
        {
            return;
        }
    }
    let open_app = || -> Option<File> {
        if fs::symlink_metadata(path)
            .is_ok_and(|m| m.file_type().is_symlink() || !m.is_file())
        {
            return None;
        }
        let mut opts = fs::OpenOptions::new();
        opts.write(true).create(true).append(true);
        #[cfg(windows)]
        {
            use std::os::windows::fs::OpenOptionsExt;
            opts.custom_flags(0x0020_0000);
        }
        let f = opts.open(path).ok()?;
        f.metadata().ok()?.is_file().then_some(f)
    };
    let Some(mut f) = open_app() else { return };
    if f.metadata().is_ok_and(|m| m.len() > max_bytes) {
        drop(f);
        let _ = fs::rename(path, path.with_extension("tsv.1"));
        let Some(nf) = open_app() else { return };
        f = nf;
    }
    let _ = f.write_all(line);
}

pub(crate) fn has_native_bin_magic(b: &[u8]) -> bool {
    b.get(..4).and_then(|s| <[u8; 4]>::try_from(s).ok()).is_some_and(|b4| {
        matches!(
            u32::from_be_bytes(b4),
            0x7f45_4c46
                | 0xfeed_face
                | 0xfeed_facf
                | 0xcefa_edfe
                | 0xcffa_edfe
                | 0xcafe_babe
                | 0xcafe_babf
                | 0xbeba_feca
        )
    })
}

pub(crate) fn has_executable_magic(hdr: &[u8]) -> bool {
    has_native_bin_magic(hdr)
        || matches!(
            hdr.get(..2),
            Some(b"MZ" | b"#!" | b"@e" | b"@E" | b"@r" | b"@R")
        )
        || hdr.starts_with(b"\0asm")
}

fn contains_bytes(hay: &[u8], needle: &[u8]) -> bool {
    let m = needle.len();
    if m == 0 || hay.len() < m {
        return false;
    }
    let (first, last, limit, mut pos) =
        (needle[0], needle[m - 1], hay.len() - m + 1, 0);
    while let Some(rel) = hay[pos..limit].iter().position(|&b| b == first) {
        let idx = pos + rel;
        if hay[idx + m - 1] == last && &hay[idx..idx + m] == needle {
            return true;
        }
        pos = idx + 1;
    }
    false
}

pub(crate) fn scan_file_markers(
    path: &Path,
    needles: &[&[u8]],
    max_read: u64,
    hard_max_len: Option<u64>,
    abort_mask: u8,
    done_after_64k: u8,
    done_any_after_64k: u8,
) -> u8 {
    let max_m = needles.iter().map(|n| n.len()).max().unwrap_or(0);
    if max_m == 0 || max_read == 0 {
        return 0;
    }
    let Ok(mut f) = File::open(path) else { return 0 };
    let Ok(md) = f.metadata() else { return 0 };
    if !md.is_file()
        || md.len() < 2
        || hard_max_len.is_some_and(|lim| md.len() > lim)
    {
        return 0;
    }
    let mut buf = vec![0u8; 64 * 1024 + max_m - 1];
    let (mut carry, mut scanned, mut hits, mut saw_magic) =
        (0usize, 0u64, 0u8, false);
    while scanned < max_read {
        let want =
            ((buf.len() - carry) as u64).min(max_read - scanned) as usize;
        if want == 0 {
            break;
        }
        let Ok(n @ 1..) = f.read(&mut buf[carry..carry + want]) else { break };
        let total = carry + n;
        if !saw_magic && !has_executable_magic(&buf[..total]) {
            return 0;
        }
        saw_magic = true;
        scanned += n as u64;
        for (i, nd) in needles.iter().enumerate().take(8) {
            if hits & (1 << i) == 0 && contains_bytes(&buf[..total], nd) {
                hits |= 1 << i;
            }
        }
        let satisfied_after_64k = (done_after_64k != 0
            || done_any_after_64k != 0)
            && (hits & done_after_64k) == done_after_64k
            && (done_any_after_64k == 0 || (hits & done_any_after_64k) != 0)
            && scanned >= 64 * 1024;
        if (hits & abort_mask) != 0 || satisfied_after_64k {
            break;
        }
        carry = total.min(max_m - 1);
        buf.copy_within(total - carry..total, 0);
    }
    hits
}
