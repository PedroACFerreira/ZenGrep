/*!
Zero-dependency GitHub Release self-update and 24h background auto-update for `zrg`.

Design invariants:
- Zero external HTTP/TLS/crypto crates: reuses system `curl` / `tar` (or PowerShell on
  Windows) for transport and verifies full 256-bit FIPS 180-4 SHA-256 in pure safe Rust
  before unpacking or executing anything.
- Zero GitHub API rate-limit susceptibility: resolves the latest release tag via GitHub's
  unauthenticated `/releases/latest` HTTP 302 `Location` redirect first, falling back to
  the REST JSON endpoint only if needed.
- Never overwrites package-manager installs (`/nix/store`, Homebrew Cellar, `/usr/bin`)
  unless `--force` is explicitly passed, and never spawns background checks during Cargo
  test runs, CI runs, or GNU `grep` compatibility invocations.
*/
#![cfg_attr(not(any(unix, windows)), allow(dead_code))]

use std::ffi::OsString;
use std::fs;
use std::io::Write;
use std::path::{Component, Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

const REPO_URL: &str = env!("CARGO_PKG_REPOSITORY");
const CURRENT_VERSION: &str = env!("CARGO_PKG_VERSION");
const AUTOUPDATE_INTERVAL_SECS: u64 = 24 * 60 * 60;

const K256: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1,
    0x923f82a4, 0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3,
    0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786,
    0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147,
    0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13,
    0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
    0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a,
    0x5b9cca4f, 0x682e6ff3, 0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208,
    0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

fn zrg_config_dir() -> Option<PathBuf> {
    #[cfg(windows)]
    if let Some(appdata) = crate::proc_shared::env_non_empty_path("APPDATA")
        .filter(|p| p.is_absolute())
    {
        return Some(appdata.join("zrg"));
    }
    crate::proc_shared::xdg_or_home_dir("XDG_CONFIG_HOME", ".config")
        .map(|d| d.join("zrg"))
}

fn zrg_cache_root() -> Option<PathBuf> {
    if let Some(ov) = crate::proc_shared::env_non_empty_path("ZRG_CACHE_DIR")
        .filter(|p| p.is_absolute())
    {
        return Some(ov);
    }
    #[cfg(windows)]
    if let Some(ld) = crate::proc_shared::env_non_empty_path("LOCALAPPDATA")
        .filter(|p| p.is_absolute())
    {
        return Some(ld.join("zrg"));
    }
    crate::proc_shared::xdg_or_home_dir("XDG_CACHE_HOME", ".cache")
        .map(|d| d.join("zrg"))
}

pub(crate) fn autoupdate_config_path() -> Option<PathBuf> {
    Some(zrg_config_dir()?.join("autoupdate"))
}

fn autoupdate_stamp_path() -> Option<PathBuf> {
    Some(zrg_cache_root()?.join("autoupdate.stamp"))
}

pub(crate) fn is_package_managed_binary(exe: &Path) -> bool {
    let s = exe.to_string_lossy();
    s.starts_with("/nix/store/")
        || s.contains("/Cellar/")
        || s.starts_with("/opt/homebrew/")
        || s.starts_with("/usr/bin/")
        || s.starts_with("/bin/")
        || s.contains("/cargo/bin/")
        || s.contains("\\scoop\\apps\\")
        || s.contains("\\ Chocolatey\\")
}

pub(crate) fn is_autoupdate_enabled() -> bool {
    if let Some(b) = crate::proc_shared::env_bool_flag("ZRG_AUTO_UPDATE") {
        return b;
    }
    let Some(cfg) = autoupdate_config_path() else {
        return false;
    };
    let Ok(raw) = fs::read_to_string(cfg) else {
        return false;
    };
    crate::proc_shared::parse_bool_flag(&raw).unwrap_or(false)
}

pub(crate) fn doctor_autoupdate_summary(exe: &Path) -> String {
    if is_package_managed_binary(exe) {
        return "managed externally (package-manager path)".to_owned();
    }
    if let Some(b) = crate::proc_shared::env_bool_flag("ZRG_AUTO_UPDATE") {
        return if b {
            "enabled via ZRG_AUTO_UPDATE".to_owned()
        } else {
            "disabled via ZRG_AUTO_UPDATE".to_owned()
        };
    }
    let cfg_disp = autoupdate_config_path()
        .map(|p| crate::doctor::redact_home_path(&p))
        .unwrap_or_else(|| "~/.config/zrg/autoupdate".to_owned());
    if is_autoupdate_enabled() {
        format!("enabled (24h background GitHub Release check; {cfg_disp})")
    } else {
        format!("disabled (enable with: zrg --auto-update on; {cfg_disp})")
    }
}

pub(crate) fn set_autoupdate_mode(mode: &str) -> anyhow::Result<String> {
    let norm = mode.trim().to_ascii_lowercase();
    let cfg = autoupdate_config_path().ok_or_else(|| {
        anyhow::anyhow!(
            "cannot resolve user config directory (HOME / XDG_CONFIG_HOME unset)"
        )
    })?;
    match norm.as_str() {
        "on" | "enable" | "true" | "1" => {
            write_small_atomic(&cfg, b"on\n")?;
            Ok(format!(
                "ZenGrep automatic updates enabled ({}).\n\
                 zrg checks GitHub Releases in the background at most once every 24h and verifies SHA-256 checksums before replacing binaries.\n\
                 Disable anytime with: zrg --auto-update off",
                cfg.display()
            ))
        }
        "off" | "disable" | "false" | "0" => {
            write_small_atomic(&cfg, b"off\n")?;
            Ok(format!(
                "ZenGrep automatic updates disabled ({}).\n\
                 You can still update manually anytime with: zrg --update",
                cfg.display()
            ))
        }
        "status" => {
            let exe = std::env::current_exe().unwrap_or_default();
            let status = if is_package_managed_binary(&exe) {
                "disabled (package-managed binary path)"
            } else if is_autoupdate_enabled() {
                "enabled (checks GitHub Releases at most once every 24h)"
            } else {
                "disabled"
            };
            Ok(format!(
                "Auto-update: {status}\nConfig file: {}",
                cfg.display()
            ))
        }
        other => anyhow::bail!(
            "invalid --auto-update mode '{other}' (expected: on, off, or status)"
        ),
    }
}

fn write_small_atomic(dst: &Path, bytes: &[u8]) -> std::io::Result<()> {
    if let Some(parent) = dst.parent() {
        fs::create_dir_all(parent)?;
    }
    let tmp = dst.with_extension(format!("tmp.{}", std::process::id()));
    {
        let mut f = fs::File::create(&tmp)?;
        f.write_all(bytes)?;
        f.sync_all()?;
    }
    fs::rename(&tmp, dst).inspect_err(|_| {
        let _ = fs::remove_file(&tmp);
    })
}

fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

#[cfg(any(unix, windows))]
fn claim_24h_stamp(stamp: &Path) -> bool {
    let now = now_unix_secs();
    if let Ok(raw) = fs::read_to_string(stamp)
        && let Ok(last) = raw.trim().parse::<u64>()
        && now.saturating_sub(last) < AUTOUPDATE_INTERVAL_SECS
    {
        return false;
    }
    write_small_atomic(stamp, format!("{now}\n").as_bytes()).is_ok()
}

#[cfg(any(unix, windows))]
pub(crate) fn maybe_spawn_background_autoupdate() {
    if crate::messages::is_gnu_grep_compat()
        || !is_autoupdate_enabled()
        || std::env::var_os("CI").is_some()
        || std::env::var_os("NEXTEST_RUN_ID").is_some()
        || std::env::var_os("CARGO_MANIFEST_DIR").is_some()
    {
        return;
    }
    let Ok(exe) = std::env::current_exe() else {
        return;
    };
    let canon = fs::canonicalize(&exe).unwrap_or(exe);
    if is_package_managed_binary(&canon) {
        return;
    }
    let s = canon.to_string_lossy();
    if s.contains("/target/debug/")
        || s.contains("/target/release/")
        || s.contains("\\target\\debug\\")
        || s.contains("\\target\\release\\")
    {
        return;
    }
    let Some(stamp) = autoupdate_stamp_path() else {
        return;
    };
    if !claim_24h_stamp(&stamp) {
        return;
    }
    use std::process::{Command, Stdio};
    let mut cmd = Command::new(&canon);
    cmd.args(["--update", "--quiet-auto"])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        const DETACHED_PROCESS: u32 = 0x0000_0008;
        cmd.creation_flags(CREATE_NO_WINDOW | DETACHED_PROCESS);
    }
    let _ = cmd.spawn();
}

#[cfg(not(any(unix, windows)))]
pub(crate) fn maybe_spawn_background_autoupdate() {}

fn sha256_compress(state: &mut [u32; 8], block: &[u8; 64]) {
    let mut w = [0u32; 64];
    for (i, chunk) in block.as_chunks::<4>().0.iter().enumerate() {
        w[i] = u32::from_be_bytes(*chunk);
    }
    for i in 16..64 {
        let s0 = w[i - 15].rotate_right(7)
            ^ w[i - 15].rotate_right(18)
            ^ (w[i - 15] >> 3);
        let s1 = w[i - 2].rotate_right(17)
            ^ w[i - 2].rotate_right(19)
            ^ (w[i - 2] >> 10);
        w[i] =
            w[i - 16].wrapping_add(s0).wrapping_add(w[i - 7]).wrapping_add(s1);
    }
    let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = *state;
    for i in 0..64 {
        let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
        let ch = (e & f) ^ ((!e) & g);
        let temp1 = h
            .wrapping_add(s1)
            .wrapping_add(ch)
            .wrapping_add(K256[i])
            .wrapping_add(w[i]);
        let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
        let maj = (a & b) ^ (a & c) ^ (b & c);
        let temp2 = s0.wrapping_add(maj);
        h = g;
        g = f;
        f = e;
        e = d.wrapping_add(temp1);
        d = c;
        c = b;
        b = a;
        a = temp1.wrapping_add(temp2);
    }
    state[0] = state[0].wrapping_add(a);
    state[1] = state[1].wrapping_add(b);
    state[2] = state[2].wrapping_add(c);
    state[3] = state[3].wrapping_add(d);
    state[4] = state[4].wrapping_add(e);
    state[5] = state[5].wrapping_add(f);
    state[6] = state[6].wrapping_add(g);
    state[7] = state[7].wrapping_add(h);
}

fn sha256_bytes(data: &[u8]) -> [u8; 32] {
    let mut state: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f,
        0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
    ];
    let (blocks, rem) = data.as_chunks::<64>();
    for blk in blocks {
        sha256_compress(&mut state, blk);
    }
    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut tail = [0u8; 128];
    tail[..rem.len()].copy_from_slice(rem);
    tail[rem.len()] = 0x80;
    let total_tail = if rem.len() < 56 { 64 } else { 128 };
    tail[total_tail - 8..total_tail].copy_from_slice(&bit_len.to_be_bytes());
    for blk in tail[..total_tail].as_chunks::<64>().0 {
        sha256_compress(&mut state, blk);
    }
    let mut out = [0u8; 32];
    for (i, word) in state.iter().enumerate() {
        out[i * 4..(i + 1) * 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

fn sha256_hex(data: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let digest = sha256_bytes(data);
    let mut s = String::with_capacity(64);
    for b in digest {
        s.push(HEX[(b >> 4) as usize] as char);
        s.push(HEX[(b & 0x0f) as usize] as char);
    }
    s
}

fn semver_key(raw: &str) -> Option<(u64, u64, u64, bool, &str)> {
    let trimmed = raw.trim().strip_prefix('v').unwrap_or(raw.trim());
    let (core, pre) = match trimmed.split_once('-') {
        Some((c, p)) => (c, Some(p)),
        None => (trimmed.split('+').next().unwrap_or(trimmed), None),
    };
    let mut parts = core.split('.');
    let major = parts.next()?.parse::<u64>().ok()?;
    let minor = parts.next()?.parse::<u64>().ok()?;
    let patch = parts.next()?.parse::<u64>().ok()?;
    if parts.next().is_some() {
        return None;
    }
    Some((major, minor, patch, pre.is_none(), pre.unwrap_or("")))
}

fn is_newer_version(candidate: &str, current: &str) -> bool {
    match (semver_key(candidate), semver_key(current)) {
        (Some(cand), Some(curr)) => cand > curr,
        _ => {
            candidate.trim_start_matches('v')
                != current.trim_start_matches('v')
        }
    }
}

fn parse_sha256sums_for(
    sums_text: &str,
    archive_name: &str,
) -> Option<String> {
    for line in sums_text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let mut fields = trimmed.split_whitespace();
        let hash = fields.next()?;
        let file = fields.next()?.trim_start_matches('*');
        let base = Path::new(file)
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or(file);
        if base == archive_name
            && hash.len() == 64
            && hash.bytes().all(|b| b.is_ascii_hexdigit())
        {
            return Some(hash.to_ascii_lowercase());
        }
    }
    None
}

#[cfg_attr(not(any(unix, windows)), allow(dead_code))]
fn parse_latest_tag_json(body: &str) -> Option<String> {
    let needle = "\"tag_name\"";
    let idx = body.find(needle)?;
    let rest = &body[idx + needle.len()..];
    let colon = rest.find(':')?;
    let after_colon = rest[colon + 1..].trim_start();
    let stripped = after_colon.strip_prefix('"')?;
    let end = stripped.find('"')?;
    let tag = stripped[..end].trim();
    if tag.is_empty() { None } else { Some(tag.to_owned()) }
}

#[cfg_attr(not(any(unix, windows)), allow(dead_code))]
fn validate_archive_member_paths(listing: &str) -> anyhow::Result<()> {
    for line in listing.lines() {
        let entry = line.trim();
        if entry.is_empty() {
            continue;
        }
        let p = Path::new(entry);
        for comp in p.components() {
            if matches!(
                comp,
                Component::ParentDir
                    | Component::RootDir
                    | Component::Prefix(_)
            ) {
                anyhow::bail!(
                    "refusing to extract archive with unsafe member path: {entry}"
                );
            }
        }
    }
    Ok(())
}

#[cfg(not(any(unix, windows)))]
pub(crate) fn run_update_cli(
    _args: &[OsString],
) -> anyhow::Result<(String, u8)> {
    anyhow::bail!("self-update is only supported on Unix and Windows hosts")
}

#[cfg(any(unix, windows))]
pub(crate) fn run_update_cli(
    args: &[OsString],
) -> anyhow::Result<(String, u8)> {
    let mut check_only = false;
    let mut force = false;
    let mut quiet_auto = false;
    for raw in args {
        match raw.to_string_lossy().as_ref() {
            "--check" => check_only = true,
            "--force" => force = true,
            "--quiet-auto" => quiet_auto = true,
            "-h" | "--help" => {
                let help = "Usage: zrg --update [--check] [--force]\n\n\
                     Download, verify (SHA-256), and atomically install the latest ZenGrep GitHub Release.\n\n\
                     Options:\n\
                       --check   Check whether a newer GitHub Release is available without installing\n\
                       --force   Reinstall even if already on the latest version\n\n\
                     Automatic background updates (24h check):\n\
                       zrg --auto-update on|off|status";
                return Ok((help.to_owned(), 0));
            }
            other => anyhow::bail!("unknown --update option: {other}"),
        }
    }

    let result = perform_update(check_only, force, quiet_auto);
    match result {
        Ok(msg) => Ok((if quiet_auto { String::new() } else { msg }, 0)),
        Err(e) if quiet_auto => {
            let _ = e;
            Ok((String::new(), 0))
        }
        Err(e) => Err(e),
    }
}

#[cfg(any(unix, windows))]
fn detect_release_target() -> anyhow::Result<(&'static str, &'static str)> {
    if let Ok(ov) = std::env::var("ZRG_UPDATE_TARGET") {
        return match ov.trim() {
            "x86_64-unknown-linux-musl" => {
                Ok(("x86_64-unknown-linux-musl", "tar.gz"))
            }
            "aarch64-unknown-linux-musl" => {
                Ok(("aarch64-unknown-linux-musl", "tar.gz"))
            }
            "x86_64-unknown-linux-gnu" => {
                Ok(("x86_64-unknown-linux-gnu", "tar.gz"))
            }
            "aarch64-unknown-linux-gnu" => {
                Ok(("aarch64-unknown-linux-gnu", "tar.gz"))
            }
            "aarch64-apple-darwin" => Ok(("aarch64-apple-darwin", "tar.gz")),
            "x86_64-apple-darwin" => Ok(("x86_64-apple-darwin", "tar.gz")),
            "x86_64-pc-windows-msvc" => Ok(("x86_64-pc-windows-msvc", "zip")),
            "aarch64-pc-windows-msvc" => {
                Ok(("aarch64-pc-windows-msvc", "zip"))
            }
            other => anyhow::bail!("unsupported ZRG_UPDATE_TARGET '{other}'"),
        };
    }
    match (std::env::consts::OS, std::env::consts::ARCH) {
        ("linux", "x86_64") => Ok(if cfg!(target_env = "musl") {
            ("x86_64-unknown-linux-musl", "tar.gz")
        } else {
            ("x86_64-unknown-linux-gnu", "tar.gz")
        }),
        ("linux", "aarch64") => Ok(if cfg!(target_env = "musl") {
            ("aarch64-unknown-linux-musl", "tar.gz")
        } else {
            ("aarch64-unknown-linux-gnu", "tar.gz")
        }),
        ("macos", "aarch64") => Ok(("aarch64-apple-darwin", "tar.gz")),
        ("macos", "x86_64") => Ok(("x86_64-apple-darwin", "tar.gz")),
        ("windows", "x86_64") => Ok(("x86_64-pc-windows-msvc", "zip")),
        ("windows", "aarch64") => Ok(("aarch64-pc-windows-msvc", "zip")),
        (os, arch) => anyhow::bail!(
            "prebuilt GitHub Release binaries are not published for {os}/{arch}; build from source with cargo install"
        ),
    }
}

#[cfg(any(unix, windows))]
fn repo_base_url() -> String {
    let trimmed = REPO_URL.trim_end_matches('/');
    if trimmed.is_empty() {
        "https://github.com/OWNER/REPO".to_owned()
    } else {
        trimmed.to_owned()
    }
}

#[cfg(any(unix, windows))]
fn fetch_url_to_file(url: &str, dest: &Path) -> anyhow::Result<()> {
    use std::process::Command;
    if let Some(local_path) = url.strip_prefix("file://") {
        fs::copy(Path::new(local_path), dest).map_err(|e| {
            anyhow::anyhow!(
                "failed to read local release asset {local_path}: {e}"
            )
        })?;
        return Ok(());
    }
    #[cfg(unix)]
    {
        let out = Command::new("curl")
            .args([
                "-fsSL",
                "--retry",
                "3",
                "--connect-timeout",
                "10",
                "--max-time",
                "120",
                "-o",
            ])
            .arg(dest)
            .arg(url)
            .output()
            .map_err(|e| {
                anyhow::anyhow!(
                    "failed to execute curl to download {url}: {e}"
                )
            })?;
        if !out.status.success() {
            let stderr = String::from_utf8_lossy(&out.stderr);
            anyhow::bail!("download failed for {url}: {}", stderr.trim());
        }
        Ok(())
    }
    #[cfg(windows)]
    {
        let ps_script = format!(
            "$ProgressPreference='SilentlyContinue'; Invoke-WebRequest -UseBasicParsing -Uri '{}' -OutFile '{}'",
            url.replace('\'', "''"),
            dest.display().to_string().replace('\'', "''")
        );
        let out = Command::new("powershell")
            .args(["-NoProfile", "-NonInteractive", "-Command", &ps_script])
            .output()
            .map_err(|e| {
                anyhow::anyhow!("failed to invoke PowerShell download: {e}")
            })?;
        if !out.status.success() {
            let stderr = String::from_utf8_lossy(&out.stderr);
            anyhow::bail!("download failed for {url}: {}", stderr.trim());
        }
        Ok(())
    }
}

#[cfg(any(unix, windows))]
fn resolve_latest_release_tag(scratch: &Path) -> anyhow::Result<String> {
    use std::process::Command;
    if let Ok(tag) = std::env::var("ZRG_UPDATE_LATEST_TAG") {
        let trimmed = tag.trim();
        if !trimmed.is_empty() {
            return Ok(trimmed.to_owned());
        }
    }
    let base = repo_base_url();
    let latest_url = format!("{base}/releases/latest");
    #[cfg(unix)]
    {
        if let Ok(out) = Command::new("curl")
            .args([
                "-fsSLI",
                "--connect-timeout",
                "10",
                "--max-time",
                "20",
                "-o",
                "/dev/null",
                "-w",
                "%{url_effective}",
                &latest_url,
            ])
            .output()
            && out.status.success()
        {
            let eff = String::from_utf8_lossy(&out.stdout);
            if let Some((_, tag)) = eff.trim().rsplit_once("/releases/tag/") {
                let clean = tag.trim_matches('/');
                if !clean.is_empty() {
                    return Ok(clean.to_owned());
                }
            }
        }
    }
    let slug =
        base.strip_prefix("https://github.com/").unwrap_or("OWNER/REPO");
    let api_url =
        format!("https://api.github.com/repos/{slug}/releases/latest");
    let json_file = scratch.join("latest.json");
    fetch_url_to_file(&api_url, &json_file)?;
    let body = fs::read_to_string(&json_file)?;
    parse_latest_tag_json(&body).ok_or_else(|| {
        anyhow::anyhow!(
            "could not parse latest release tag from GitHub response"
        )
    })
}

#[cfg(any(unix, windows))]
fn resolve_install_dir() -> anyhow::Result<PathBuf> {
    if let Some(ov) =
        crate::proc_shared::env_non_empty_path("ZRG_UPDATE_INSTALL_DIR")
    {
        return Ok(ov);
    }
    let exe = std::env::current_exe().map_err(|e| {
        anyhow::anyhow!("cannot locate current zrg executable: {e}")
    })?;
    let canon = fs::canonicalize(&exe).unwrap_or(exe);
    if is_package_managed_binary(&canon) {
        anyhow::bail!(
            "zrg at {} appears to be managed by a system or package manager; update via your package manager instead",
            canon.display()
        );
    }
    let dir = canon.parent().ok_or_else(|| {
        anyhow::anyhow!(
            "executable has no parent directory: {}",
            canon.display()
        )
    })?;
    Ok(dir.to_path_buf())
}

#[cfg(any(unix, windows))]
fn extract_archive(
    archive_path: &Path,
    archive_ext: &str,
    unpack_dir: &Path,
) -> anyhow::Result<()> {
    use std::process::Command;
    fs::create_dir_all(unpack_dir)?;
    if archive_ext == "tar.gz" {
        let list_out = Command::new("tar")
            .arg("-tzf")
            .arg(archive_path)
            .output()
            .map_err(|e| anyhow::anyhow!("failed to run tar -tzf: {e}"))?;
        if !list_out.status.success() {
            anyhow::bail!("release archive failed tar integrity listing");
        }
        validate_archive_member_paths(&String::from_utf8_lossy(
            &list_out.stdout,
        ))?;
        let untar = Command::new("tar")
            .arg("-xzf")
            .arg(archive_path)
            .arg("-C")
            .arg(unpack_dir)
            .output()
            .map_err(|e| anyhow::anyhow!("failed to run tar -xzf: {e}"))?;
        if !untar.status.success() {
            let stderr = String::from_utf8_lossy(&untar.stderr);
            anyhow::bail!("tar extraction failed: {}", stderr.trim());
        }
        Ok(())
    } else {
        #[cfg(windows)]
        {
            let ps = format!(
                "$ProgressPreference='SilentlyContinue'; Expand-Archive -LiteralPath '{}' -DestinationPath '{}' -Force",
                archive_path.display().to_string().replace('\'', "''"),
                unpack_dir.display().to_string().replace('\'', "''")
            );
            let out = Command::new("powershell")
                .args(["-NoProfile", "-NonInteractive", "-Command", &ps])
                .output()
                .map_err(|e| {
                    anyhow::anyhow!("failed to invoke Expand-Archive: {e}")
                })?;
            if !out.status.success() {
                let stderr = String::from_utf8_lossy(&out.stderr);
                anyhow::bail!("zip extraction failed: {}", stderr.trim());
            }
            Ok(())
        }
        #[cfg(not(windows))]
        {
            anyhow::bail!("zip extraction is only used on Windows targets")
        }
    }
}

#[cfg(any(unix, windows))]
fn replace_binary_atomic(src: &Path, dst: &Path) -> anyhow::Result<()> {
    let parent = dst.parent().ok_or_else(|| {
        anyhow::anyhow!("destination has no parent: {}", dst.display())
    })?;
    fs::create_dir_all(parent)?;
    let pid = std::process::id();
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.subsec_nanos())
        .unwrap_or(0);
    let file_name =
        dst.file_name().and_then(|n| n.to_str()).unwrap_or("zrg-bin");
    let staged = parent.join(format!(".{file_name}.upd.{pid}.{nanos}"));
    fs::copy(src, &staged).map_err(|e| {
        anyhow::anyhow!(
            "cannot write to {} (permission denied or read-only filesystem): {e}",
            parent.display()
        )
    })?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&staged, fs::Permissions::from_mode(0o755))?;
    }
    #[cfg(windows)]
    {
        if dst.exists() {
            let aside =
                parent.join(format!(".zrg-old-{file_name}.{pid}.{nanos}"));
            let _ = fs::remove_file(&aside);
            if fs::rename(dst, &aside).is_ok() {
                if let Err(e) = fs::rename(&staged, dst) {
                    let _ = fs::rename(&aside, dst);
                    let _ = fs::remove_file(&staged);
                    anyhow::bail!("failed to install {}: {e}", dst.display());
                }
                let _ = fs::remove_file(&aside);
                return Ok(());
            }
        }
    }
    if let Err(e) = fs::rename(&staged, dst) {
        let _ = fs::remove_file(&staged);
        anyhow::bail!("failed to atomically replace {}: {e}", dst.display());
    }
    Ok(())
}

#[cfg(any(unix, windows))]
fn perform_update(
    check_only: bool,
    force: bool,
    quiet_auto: bool,
) -> anyhow::Result<String> {
    use std::process::{Command, Stdio};

    let scratch_parent = crate::proc_shared::safe_scratch_parent();
    let scratch = scratch_parent.join(format!(
        "zrg-upd-{}-{}",
        std::process::id(),
        now_unix_secs()
    ));
    fs::create_dir_all(&scratch)?;
    struct ScratchGuard(PathBuf);
    impl Drop for ScratchGuard {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }
    let _guard = ScratchGuard(scratch.clone());

    let latest_tag = resolve_latest_release_tag(&scratch)?;
    let latest_ver = latest_tag.strip_prefix('v').unwrap_or(&latest_tag);
    let newer = is_newer_version(latest_ver, CURRENT_VERSION);

    if let Some(stamp) = autoupdate_stamp_path() {
        let _ = write_small_atomic(
            &stamp,
            format!("{}\n", now_unix_secs()).as_bytes(),
        );
    }

    if check_only {
        return if newer {
            Ok(format!(
                "Update available: zrg {CURRENT_VERSION} -> {latest_ver} (run `zrg --update` to install)"
            ))
        } else {
            Ok(format!("zrg {CURRENT_VERSION} is already up to date."))
        };
    }

    if !newer && !force {
        return Ok(format!(
            "zrg {CURRENT_VERSION} is already up to date (latest release: v{latest_ver})."
        ));
    }

    let install_dir = resolve_install_dir()?;
    let (target, ext) = detect_release_target()?;
    let base_url = std::env::var("ZRG_UPDATE_BASE_URL").unwrap_or_else(|_| {
        format!("{}/releases/download/{latest_tag}", repo_base_url())
    });
    let base_url = base_url.trim_end_matches('/');

    let archive_name = format!("zengrep-{latest_ver}-{target}.{ext}");
    let sums_url = format!("{base_url}/SHA256SUMS");
    let archive_url = format!("{base_url}/{archive_name}");

    let sums_path = scratch.join("SHA256SUMS");
    let archive_path = scratch.join(&archive_name);
    fetch_url_to_file(&sums_url, &sums_path)?;
    let sums_text = fs::read_to_string(&sums_path)?;
    let expected_sha = parse_sha256sums_for(&sums_text, &archive_name)
        .ok_or_else(|| {
            anyhow::anyhow!(
                "SHA256SUMS for {latest_tag} has no entry for {archive_name}"
            )
        })?;

    fetch_url_to_file(&archive_url, &archive_path)?;
    let archive_bytes = fs::read(&archive_path)?;
    let actual_sha = sha256_hex(&archive_bytes);
    if actual_sha != expected_sha {
        anyhow::bail!(
            "SHA-256 verification failed for {archive_name}: expected {expected_sha}, got {actual_sha}"
        );
    }

    let unpack_dir = scratch.join("unpack");
    extract_archive(&archive_path, ext, &unpack_dir)?;
    let stage_dir = unpack_dir.join(format!("zengrep-{latest_ver}-{target}"));
    let bin_root =
        if stage_dir.is_dir() { stage_dir } else { unpack_dir.clone() };

    let bin_sfx = if cfg!(windows) { ".exe" } else { "" };
    let new_zrg = bin_root.join(format!("zrg{bin_sfx}"));
    if !new_zrg.is_file() {
        anyhow::bail!("release archive missing expected binary zrg{bin_sfx}");
    }
    let ver_probe = Command::new(&new_zrg)
        .arg("--version")
        .stdin(Stdio::null())
        .output()
        .map_err(|e| {
            anyhow::anyhow!("unpacked zrg binary could not execute: {e}")
        })?;
    if !ver_probe.status.success() {
        anyhow::bail!("unpacked zrg --version returned non-zero status");
    }

    let dst_zrg = install_dir.join(format!("zrg{bin_sfx}"));
    replace_binary_atomic(&new_zrg, &dst_zrg)?;

    let new_shim = bin_root.join(format!("zrg-grep-shim{bin_sfx}"));
    let dst_shim = install_dir.join(format!("zrg-grep-shim{bin_sfx}"));
    let mut updated = vec![format!("zrg{bin_sfx}")];
    if new_shim.is_file()
        && (dst_shim.exists()
            || ["grep", "egrep", "fgrep"].iter().any(|g| {
                crate::doctor::contains_shim_marker(
                    &install_dir.join(format!("{g}{bin_sfx}")),
                )
            }))
    {
        replace_binary_atomic(&new_shim, &dst_shim)?;
        updated.push(format!("zrg-grep-shim{bin_sfx}"));
    }

    // Refresh non-symlink copies in install_dir (primarily Windows hardlink/copy aliases).
    let rg_alias = install_dir.join(format!("rg{bin_sfx}"));
    if fs::symlink_metadata(&rg_alias)
        .is_ok_and(|m| m.is_file() && !m.file_type().is_symlink())
        && crate::doctor::contains_zengrep_marker(&rg_alias)
    {
        replace_binary_atomic(&new_zrg, &rg_alias)?;
        updated.push(format!("rg{bin_sfx}"));
    }
    if new_shim.is_file() {
        for g in ["grep", "egrep", "fgrep"] {
            let g_alias = install_dir.join(format!("{g}{bin_sfx}"));
            if fs::symlink_metadata(&g_alias)
                .is_ok_and(|m| m.is_file() && !m.file_type().is_symlink())
                && crate::doctor::contains_shim_marker(&g_alias)
            {
                replace_binary_atomic(&new_shim, &g_alias)?;
                updated.push(format!("{g}{bin_sfx}"));
            }
        }
    }

    let isolated_test_install =
        std::env::var_os("ZRG_UPDATE_INSTALL_DIR").is_some();
    if !isolated_test_install && fs::symlink_metadata(&rg_alias).is_ok() {
        let mut heal = Command::new(&dst_zrg);
        heal.args(["--audit-agents", "--fix"]).stdin(Stdio::null());
        if quiet_auto {
            heal.stdout(Stdio::null()).stderr(Stdio::null());
        }
        let _ = heal.status();
    }

    Ok(format!(
        "Updated ZenGrep {CURRENT_VERSION} -> {latest_ver} in {} ({}, SHA-256 verified).",
        install_dir.display(),
        updated.join(", ")
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sha256_semver_and_archive_guards() {
        assert_eq!(
            sha256_hex(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        let sixty_four = [b'z'; 64];
        assert_eq!(sha256_hex(&sixty_four).len(), 64);

        assert!(is_newer_version("16.2.0", "16.1.0"));
        assert!(is_newer_version("v17.0.0", "16.9.9"));
        assert!(!is_newer_version("16.1.0", "16.1.0"));
        assert!(!is_newer_version("16.2.0-rc.1", "16.2.0"));
        assert!(is_newer_version("16.2.0", "16.2.0-rc.1"));

        let sums = "\
ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad  zengrep-16.2.0-x86_64-unknown-linux-musl.tar.gz\n\
e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855 *zengrep-16.2.0-aarch64-apple-darwin.tar.gz\n";
        assert_eq!(
            parse_sha256sums_for(
                sums,
                "zengrep-16.2.0-x86_64-unknown-linux-musl.tar.gz"
            )
            .as_deref(),
            Some(
                "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
            )
        );
        assert_eq!(
            parse_latest_tag_json(
                r#"{"id":1,"tag_name": "v16.2.0","draft":false}"#
            )
            .as_deref(),
            Some("v16.2.0")
        );
        assert!(validate_archive_member_paths(
            "zengrep-16.2.0-x86_64-unknown-linux-musl/zrg\nzengrep-16.2.0-x86_64-unknown-linux-musl/zrg-grep-shim\n"
        )
        .is_ok());
        assert!(validate_archive_member_paths("../etc/passwd\n").is_err());
        assert!(validate_archive_member_paths("/usr/bin/zrg\n").is_err());
        assert!(is_package_managed_binary(Path::new(
            "/nix/store/abc-zengrep/bin/zrg"
        )));
        assert!(!is_package_managed_binary(Path::new(
            "/home/alice/.local/bin/zrg"
        )));
    }
}
