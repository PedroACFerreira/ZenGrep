/*!
Zero-dependency GitHub Release self-update and 24h background auto-update for `zrg`.

Design invariants:
- Zero external HTTP/TLS/crypto crates: reuses system `curl` / `tar` (or PowerShell on
  Windows) for transport and verifies full 256-bit FIPS 180-4 SHA-256 in pure safe Rust
  before unpacking or executing anything.
- Zero GitHub API rate-limit susceptibility: resolves the latest release tag via GitHub's
  unauthenticated `/releases/latest` HTTP 302 `Location` redirect first, falling back to
  the REST JSON endpoint only if needed.
- Never overwrites package-manager installs (`/nix/store`, Homebrew Cellar, `/usr/bin`,
  Scoop, Chocolatey, Winget, Cargo) unless `--force` is explicitly passed, and never
  spawns background checks during Cargo test runs, CI runs, or GNU `grep` invocations.
*/
#![cfg_attr(not(any(unix, windows)), allow(dead_code))]

use std::cmp::Ordering;
use std::ffi::OsString;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Component, Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

const REPO_URL: &str = env!("CARGO_PKG_REPOSITORY");
const CURRENT_VERSION: &str = env!("CARGO_PKG_VERSION");
const AUTOUPDATE_INTERVAL_SECS: u64 = 24 * 60 * 60;
const AUTOUPDATE_LOCK_STALE_SECS: u64 = 600;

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
        .filter(|p| {
            p.is_absolute() && !crate::proc_shared::is_ram_tmpfs_path(p)
        })
    {
        return Some(ov);
    }
    #[cfg(windows)]
    if let Some(ld) = crate::proc_shared::env_non_empty_path("LOCALAPPDATA")
        .filter(|p| {
            p.is_absolute() && !crate::proc_shared::is_ram_tmpfs_path(p)
        })
    {
        return Some(ld.join("zrg"));
    }
    crate::proc_shared::xdg_or_home_dir("XDG_CACHE_HOME", ".cache")
        .filter(|p| !crate::proc_shared::is_ram_tmpfs_path(p))
        .map(|d| d.join("zrg"))
}

pub(crate) fn autoupdate_config_path() -> Option<PathBuf> {
    Some(zrg_config_dir()?.join("autoupdate"))
}

fn autoupdate_stamp_path() -> Option<PathBuf> {
    Some(zrg_cache_root()?.join("autoupdate.stamp"))
}

fn autoupdate_lock_path() -> Option<PathBuf> {
    Some(zrg_cache_root()?.join("autoupdate.lock"))
}

pub(crate) fn is_package_managed_binary(exe: &Path) -> bool {
    let norm = exe.to_string_lossy().replace('\\', "/");
    let lower = norm.to_ascii_lowercase();
    lower.starts_with("/nix/store/")
        || lower.contains("/cellar/")
        || lower.starts_with("/opt/homebrew/")
        || lower.starts_with("/usr/bin/")
        || lower.starts_with("/bin/")
        || lower.starts_with("/sbin/")
        || lower.starts_with("/usr/sbin/")
        || lower.contains("/.cargo/bin/")
        || lower.contains("/cargo/bin/")
        || lower.contains("/scoop/apps/")
        || lower.contains("/scoop/shims/")
        || lower.contains("/chocolatey/")
        || lower.contains("/microsoft/winget/")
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
        #[cfg(unix)]
        crate::telemetry::lock_down_owned_dir(parent);
    }
    let tmp = dst.with_extension(format!("tmp.{}", std::process::id()));
    let mut opts = OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600).custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC);
    }
    {
        let mut f = opts.open(&tmp)?;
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
fn claim_24h_stamp(stamp: &Path, lock: &Path) -> bool {
    let now = now_unix_secs();
    if let Ok(raw) = fs::read_to_string(stamp)
        && let Ok(last) = raw.trim().parse::<u64>()
        && now.saturating_sub(last) < AUTOUPDATE_INTERVAL_SECS
    {
        return false;
    }
    if let Some(parent) = lock.parent() {
        let _ = fs::create_dir_all(parent);
    }
    if let Ok(lmeta) = fs::metadata(lock)
        && lmeta
            .modified()
            .ok()
            .and_then(|m| m.elapsed().ok())
            .is_some_and(|age| age.as_secs() >= AUTOUPDATE_LOCK_STALE_SECS)
    {
        let _ = fs::remove_file(lock);
    }
    let Ok(mut lf) =
        OpenOptions::new().write(true).create_new(true).open(lock)
    else {
        return false;
    };
    let _ = writeln!(lf, "{}", std::process::id());
    drop(lf);

    let ok = write_small_atomic(stamp, format!("{now}\n").as_bytes()).is_ok();
    let _ = fs::remove_file(lock);
    ok
}

#[cfg(any(unix, windows))]
pub(crate) fn maybe_spawn_background_autoupdate() {
    if crate::messages::is_gnu_grep_compat()
        || !is_autoupdate_enabled()
        || std::env::var_os("CI").is_some()
        || std::env::var_os("NEXTEST_RUN_ID").is_some()
        || std::env::var_os("RUST_TEST_THREADS").is_some()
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
    if crate::agent_tools::is_ephemeral_build_path(&canon) {
        return;
    }
    let (Some(stamp), Some(lock)) =
        (autoupdate_stamp_path(), autoupdate_lock_path())
    else {
        return;
    };
    if !claim_24h_stamp(&stamp, &lock) {
        return;
    }
    use std::process::{Command, Stdio};
    let mut cmd = Command::new(&canon);
    cmd.args(["--update", "--quiet-auto"])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    #[cfg(unix)]
    std::os::unix::process::CommandExt::process_group(&mut cmd, 0);
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NEW_PROCESS_GROUP: u32 = 0x0000_0200;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        cmd.creation_flags(CREATE_NO_WINDOW | CREATE_NEW_PROCESS_GROUP);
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

#[derive(Debug, Clone, Eq, PartialEq)]
struct SemverKey {
    major: u64,
    minor: u64,
    patch: u64,
    pre: Vec<String>,
}

impl Ord for SemverKey {
    fn cmp(&self, other: &Self) -> Ordering {
        (self.major, self.minor, self.patch)
            .cmp(&(other.major, other.minor, other.patch))
            .then_with(|| match (self.pre.is_empty(), other.pre.is_empty()) {
                (true, true) => Ordering::Equal,
                (true, false) => Ordering::Greater,
                (false, true) => Ordering::Less,
                (false, false) => {
                    for (a, b) in self.pre.iter().zip(&other.pre) {
                        let ord = match (a.parse::<u64>(), b.parse::<u64>()) {
                            (Ok(na), Ok(nb)) => na.cmp(&nb),
                            (Ok(_), Err(_)) => Ordering::Less,
                            (Err(_), Ok(_)) => Ordering::Greater,
                            (Err(_), Err(_)) => a.cmp(b),
                        };
                        if ord != Ordering::Equal {
                            return ord;
                        }
                    }
                    self.pre.len().cmp(&other.pre.len())
                }
            })
    }
}

impl PartialOrd for SemverKey {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

fn parse_semver(raw: &str) -> Option<SemverKey> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 64 {
        return None;
    }
    let clean = trimmed.strip_prefix('v').unwrap_or(trimmed);
    if clean.contains('+') {
        let (_, build) = clean.split_once('+')?;
        if build.is_empty()
            || !build
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
        {
            return None;
        }
    }
    let without_build = clean.split('+').next().unwrap_or(clean);
    let (core, pre_opt) = match without_build.split_once('-') {
        Some((c, p)) => (c, Some(p)),
        None => (without_build, None),
    };
    let mut parts = core.split('.');
    let major = parts.next()?.parse::<u64>().ok()?;
    let minor = parts.next()?.parse::<u64>().ok()?;
    let patch = parts.next()?.parse::<u64>().ok()?;
    if parts.next().is_some() {
        return None;
    }
    let mut pre = Vec::new();
    if let Some(p) = pre_opt {
        if p.is_empty() {
            return None;
        }
        for seg in p.split('.') {
            if seg.is_empty()
                || !seg.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
            {
                return None;
            }
            pre.push(seg.to_owned());
        }
    }
    Some(SemverKey { major, minor, patch, pre })
}

fn is_valid_release_tag(raw: &str) -> bool {
    let t = raw.trim();
    !t.is_empty()
        && t.len() <= 64
        && !t.contains(['/', '\\', '?', '#'])
        && !t.contains("..")
        && t.bytes().all(|b| b.is_ascii_graphic())
        && parse_semver(t).is_some()
}

fn is_newer_version(candidate: &str, current: &str) -> bool {
    match (parse_semver(candidate), parse_semver(current)) {
        (Some(cand), Some(curr)) => cand > curr,
        _ => false,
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
    let v: serde_json::Value = serde_json::from_str(body).ok()?;
    let tag = v.get("tag_name")?.as_str()?.trim();
    is_valid_release_tag(tag).then(|| tag.to_owned())
}

#[cfg_attr(not(any(unix, windows)), allow(dead_code))]
fn extract_tag_from_effective_url(eff: &str) -> Option<String> {
    let before_q = eff.trim().split(['?', '#']).next().unwrap_or("");
    let (_, raw_tag) = before_q.rsplit_once("/releases/tag/")?;
    let clean = raw_tag.trim_matches('/');
    is_valid_release_tag(clean).then(|| clean.to_owned())
}

#[cfg_attr(not(any(unix, windows)), allow(dead_code))]
fn validate_archive_member_paths(listing: &str) -> anyhow::Result<()> {
    let mut saw_any = false;
    for raw_line in listing.lines() {
        let entry = raw_line.trim_end_matches(['\r', '\n']);
        if entry.is_empty() {
            continue;
        }
        saw_any = true;
        if entry.starts_with('/')
            || entry.starts_with('\\')
            || entry.starts_with(' ')
            || entry.contains(':')
            || entry.bytes().any(|b| b < 0x20)
            || entry.split(['/', '\\']).any(|seg| seg.trim() == "..")
        {
            anyhow::bail!(
                "refusing to extract archive with unsafe member path: {entry}"
            );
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
    if !saw_any {
        anyhow::bail!("refusing empty release archive");
    }
    Ok(())
}

#[cfg_attr(not(any(unix, windows)), allow(dead_code))]
fn validate_tar_verbose_listing(verbose: &str) -> anyhow::Result<()> {
    let mut saw_any = false;
    for raw_line in verbose.lines() {
        let clean = raw_line.trim_end_matches(['\r', '\n']);
        if clean.is_empty() {
            continue;
        }
        saw_any = true;
        let Some(first) = clean.bytes().next() else {
            anyhow::bail!("invalid tar verbose entry");
        };
        if !matches!(first, b'-' | b'd') {
            anyhow::bail!(
                "refusing archive containing symlink, hardlink, or special entry: {clean}"
            );
        }
    }
    if !saw_any {
        anyhow::bail!("refusing empty tar archive");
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
        ("macos", "x86_64") => {
            let rosetta_arm64 = std::process::Command::new("sysctl")
                .args(["-n", "hw.optional.arm64"])
                .output()
                .ok()
                .is_some_and(|o| {
                    String::from_utf8_lossy(&o.stdout).trim() == "1"
                });
            Ok(if rosetta_arm64 {
                ("aarch64-apple-darwin", "tar.gz")
            } else {
                ("x86_64-apple-darwin", "tar.gz")
            })
        }
        ("windows", "x86_64") => Ok(("x86_64-pc-windows-msvc", "zip")),
        ("windows", "aarch64") => Ok(("aarch64-pc-windows-msvc", "zip")),
        (os, arch) => anyhow::bail!(
            "prebuilt GitHub Release binaries are not published for {os}/{arch}; build from source with cargo install"
        ),
    }
}

#[cfg(any(unix, windows))]
fn repo_base_url() -> String {
    let trimmed = REPO_URL.trim_end_matches('/').trim_end_matches(".git");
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
    if !url.starts_with("https://") {
        anyhow::bail!("refusing non-HTTPS update URL: {url}");
    }
    let curl_bin = if cfg!(windows) { "curl.exe" } else { "curl" };
    if let Ok(out) = Command::new(curl_bin)
        .args([
            "-fsSL",
            "--proto",
            "=https",
            "--tlsv1.2",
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
    {
        if out.status.success() {
            return Ok(());
        }
        #[cfg(not(windows))]
        {
            let stderr = String::from_utf8_lossy(&out.stderr);
            anyhow::bail!("download failed for {url}: {}", stderr.trim());
        }
    } else {
        #[cfg(not(windows))]
        anyhow::bail!("failed to execute curl to download {url}");
    }
    #[cfg(windows)]
    {
        let out = Command::new("powershell")
            .args([
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                "$ProgressPreference='SilentlyContinue'; [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12; Invoke-WebRequest -UseBasicParsing -Uri $env:ZRG_UPD_URL -OutFile $env:ZRG_UPD_OUT",
            ])
            .env("ZRG_UPD_URL", url)
            .env("ZRG_UPD_OUT", dest)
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
            if !is_valid_release_tag(trimmed) {
                anyhow::bail!("refusing invalid release tag '{trimmed}'");
            }
            return Ok(trimmed.to_owned());
        }
    }
    let base = repo_base_url();
    let latest_url = format!("{base}/releases/latest");
    let curl_bin = if cfg!(windows) { "curl.exe" } else { "curl" };
    let null_sink = if cfg!(windows) { "NUL" } else { "/dev/null" };
    if let Ok(out) = Command::new(curl_bin)
        .args([
            "-fsSLI",
            "--proto",
            "=https",
            "--tlsv1.2",
            "--connect-timeout",
            "10",
            "--max-time",
            "20",
            "-o",
            null_sink,
            "-w",
            "%{url_effective}",
            &latest_url,
        ])
        .output()
        && out.status.success()
        && let Some(tag) = extract_tag_from_effective_url(
            &String::from_utf8_lossy(&out.stdout),
        )
    {
        return Ok(tag);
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
            "could not parse valid latest release tag from GitHub response"
        )
    })
}

#[cfg(any(unix, windows))]
fn resolve_install_dir(force: bool) -> anyhow::Result<PathBuf> {
    if let Some(ov) =
        crate::proc_shared::env_non_empty_path("ZRG_UPDATE_INSTALL_DIR")
    {
        return Ok(ov);
    }
    let exe = std::env::current_exe().map_err(|e| {
        anyhow::anyhow!("cannot locate current zrg executable: {e}")
    })?;
    let canon = fs::canonicalize(&exe).unwrap_or(exe);
    if !force && is_package_managed_binary(&canon) {
        anyhow::bail!(
            "zrg at {} appears to be managed by a system or package manager; update via your package manager instead (or pass --force)",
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
        let verbose_out = Command::new("tar")
            .arg("-tvzf")
            .arg(archive_path)
            .output()
            .map_err(|e| anyhow::anyhow!("failed to run tar -tvzf: {e}"))?;
        if !verbose_out.status.success() {
            anyhow::bail!("release archive failed tar verbose listing");
        }
        validate_tar_verbose_listing(&String::from_utf8_lossy(
            &verbose_out.stdout,
        ))?;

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
            let ps_extract = "\
$ErrorActionPreference='Stop'; \
Add-Type -AssemblyName System.IO.Compression.FileSystem; \
$destFull = [IO.Path]::GetFullPath($env:ZRG_UPD_DEST); \
$prefix = $destFull.TrimEnd('\\') + '\\'; \
$z = [IO.Compression.ZipFile]::OpenRead($env:ZRG_UPD_ZIP); \
try { \
  foreach ($e in $z.Entries) { \
    if ([string]::IsNullOrWhiteSpace($e.FullName)) { continue } \
    $target = [IO.Path]::GetFullPath((Join-Path $destFull $e.FullName)); \
    if (-not $target.StartsWith($prefix, [StringComparison]::OrdinalIgnoreCase)) { \
      throw \"Unsafe zip entry: $($e.FullName)\" \
    } \
  } \
} finally { $z.Dispose() } \
[IO.Compression.ZipFile]::ExtractToDirectory($env:ZRG_UPD_ZIP, $destFull)";
            let out = Command::new("powershell")
                .args([
                    "-NoProfile",
                    "-NonInteractive",
                    "-Command",
                    ps_extract,
                ])
                .env("ZRG_UPD_ZIP", archive_path)
                .env("ZRG_UPD_DEST", unpack_dir)
                .output()
                .map_err(|e| {
                    anyhow::anyhow!("failed to invoke zip extraction: {e}")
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
fn is_regular_non_symlink(path: &Path) -> bool {
    fs::symlink_metadata(path)
        .is_ok_and(|m| m.is_file() && !m.file_type().is_symlink())
}

#[cfg(any(unix, windows))]
fn sweep_retired_binaries(dir: &Path) {
    let Ok(rd) = fs::read_dir(dir) else { return };
    for ent in rd.flatten() {
        let name = ent.file_name();
        let s = name.to_string_lossy();
        if s.starts_with(".zrg-old-") || s.contains(".zrg-old.") {
            let _ = fs::remove_file(ent.path());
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
fn download_verify_and_stage_target(
    base_url: &str,
    latest_tag: &str,
    latest_ver: &str,
    sums_text: &str,
    target: &str,
    ext: &str,
    scratch: &Path,
) -> anyhow::Result<PathBuf> {
    use std::process::{Command, Stdio};

    let archive_name = format!("zengrep-{latest_ver}-{target}.{ext}");
    let expected_sha = parse_sha256sums_for(sums_text, &archive_name)
        .ok_or_else(|| {
            anyhow::anyhow!(
                "SHA256SUMS for {latest_tag} has no entry for {archive_name}"
            )
        })?;
    let archive_url = format!("{base_url}/{archive_name}");
    let archive_path = scratch.join(&archive_name);
    fetch_url_to_file(&archive_url, &archive_path)?;
    let archive_bytes = fs::read(&archive_path)?;
    let actual_sha = sha256_hex(&archive_bytes);
    if actual_sha != expected_sha {
        anyhow::bail!(
            "SHA-256 verification failed for {archive_name}: expected {expected_sha}, got {actual_sha}"
        );
    }

    let unpack_dir = scratch.join(format!("unpack-{target}"));
    extract_archive(&archive_path, ext, &unpack_dir)?;
    let stage_dir = unpack_dir.join(format!("zengrep-{latest_ver}-{target}"));
    let bin_root = if stage_dir.is_dir() { stage_dir } else { unpack_dir };

    let bin_sfx = if cfg!(windows) { ".exe" } else { "" };
    let new_zrg = bin_root.join(format!("zrg{bin_sfx}"));
    if !is_regular_non_symlink(&new_zrg) {
        anyhow::bail!("release archive missing regular binary zrg{bin_sfx}");
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ =
            fs::set_permissions(&new_zrg, fs::Permissions::from_mode(0o755));
    }
    let ver_probe = {
        let mut res = Err(std::io::Error::other("unprobed"));
        for attempt in 0..6 {
            match Command::new(&new_zrg)
                .arg("--version")
                .stdin(Stdio::null())
                .output()
            {
                Ok(out) => {
                    res = Ok(out);
                    break;
                }
                Err(e) if attempt < 5 && e.raw_os_error() == Some(26) => {
                    std::thread::sleep(std::time::Duration::from_millis(5));
                    res = Err(e);
                }
                Err(e) => {
                    res = Err(e);
                    break;
                }
            }
        }
        res
    }
    .map_err(|e| {
        anyhow::anyhow!("unpacked zrg binary could not execute: {e}")
    })?;
    if !ver_probe.status.success() {
        anyhow::bail!("unpacked zrg --version returned non-zero status");
    }
    Ok(bin_root)
}

#[cfg(any(unix, windows))]
fn perform_update(
    check_only: bool,
    force: bool,
    quiet_auto: bool,
) -> anyhow::Result<String> {
    let _ = quiet_auto;
    let scratch_parent = crate::proc_shared::safe_scratch_parent();
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let scratch = scratch_parent
        .join(format!("zrg-upd-{}-{nanos}", std::process::id(),));
    fs::create_dir_all(&scratch)?;
    #[cfg(unix)]
    crate::telemetry::lock_down_owned_dir(&scratch);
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

    let install_dir = resolve_install_dir(force)?;
    sweep_retired_binaries(&install_dir);
    let (target, ext) = detect_release_target()?;
    let base_url = std::env::var("ZRG_UPDATE_BASE_URL").unwrap_or_else(|_| {
        format!("{}/releases/download/{latest_tag}", repo_base_url())
    });
    let base_url = base_url.trim_end_matches('/');

    let sums_url = format!("{base_url}/SHA256SUMS");
    let sums_path = scratch.join("SHA256SUMS");
    fetch_url_to_file(&sums_url, &sums_path)?;
    let sums_text = fs::read_to_string(&sums_path)?;

    let bin_root = match download_verify_and_stage_target(
        base_url,
        &latest_tag,
        latest_ver,
        &sums_text,
        target,
        ext,
        &scratch,
    ) {
        Ok(root) => root,
        Err(primary_err) => {
            if std::env::var_os("ZRG_UPDATE_TARGET").is_none()
                && let Some(musl_target) = target
                    .strip_suffix("-unknown-linux-gnu")
                    .map(|arch| format!("{arch}-unknown-linux-musl"))
                && let Ok(fallback_root) = download_verify_and_stage_target(
                    base_url,
                    &latest_tag,
                    latest_ver,
                    &sums_text,
                    &musl_target,
                    ext,
                    &scratch,
                )
            {
                fallback_root
            } else {
                return Err(primary_err);
            }
        }
    };

    let bin_sfx = if cfg!(windows) { ".exe" } else { "" };
    let new_zrg = bin_root.join(format!("zrg{bin_sfx}"));
    let dst_zrg = install_dir.join(format!("zrg{bin_sfx}"));
    replace_binary_atomic(&new_zrg, &dst_zrg)?;

    let new_shim = bin_root.join(format!("zrg-grep-shim{bin_sfx}"));
    let dst_shim = install_dir.join(format!("zrg-grep-shim{bin_sfx}"));
    let mut updated = vec![format!("zrg{bin_sfx}")];
    if is_regular_non_symlink(&new_shim)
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
    if is_regular_non_symlink(&rg_alias)
        && crate::doctor::contains_zengrep_marker(&rg_alias)
    {
        replace_binary_atomic(&new_zrg, &rg_alias)?;
        updated.push(format!("rg{bin_sfx}"));
    }
    if is_regular_non_symlink(&new_shim) {
        for g in ["grep", "egrep", "fgrep"] {
            let g_alias = install_dir.join(format!("{g}{bin_sfx}"));
            if is_regular_non_symlink(&g_alias)
                && crate::doctor::contains_shim_marker(&g_alias)
            {
                replace_binary_atomic(&new_shim, &g_alias)?;
                updated.push(format!("{g}{bin_sfx}"));
            }
        }
    }

    // Refresh already-wired private agent copies without escalating shim mode or touching unwired agents.
    let isolated_test_install =
        std::env::var_os("ZRG_UPDATE_INSTALL_DIR").is_some();
    if !isolated_test_install {
        let _ = crate::agent_tools::refresh_existing_wired_targets(&dst_zrg);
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
        assert!(is_newer_version("16.2.0-rc.10+build.1", "16.2.0-rc.2"));
        assert!(!is_newer_version("not-a-semver", "16.2.0"));
        assert!(!is_valid_release_tag("v16.2.0/../../evil"));

        assert_eq!(
            extract_tag_from_effective_url(
                "https://github.com/example/zengrep/releases/tag/v16.2.0?utm=1#top"
            )
            .as_deref(),
            Some("v16.2.0")
        );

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
        assert!(
            validate_archive_member_paths(
                "zengrep-16.2.0-x86_64-unknown-linux-musl/zrg\nzengrep-16.2.0-x86_64-unknown-linux-musl/zrg-grep-shim\n"
            )
            .is_ok()
        );
        assert!(validate_archive_member_paths("../etc/passwd\n").is_err());
        assert!(validate_archive_member_paths(" ../etc/passwd\n").is_err());
        assert!(validate_archive_member_paths("/usr/bin/zrg\n").is_err());
        assert!(
            validate_tar_verbose_listing(
                "-rwxr-xr-x 0/0 4194304 2026-12-29 20:00 zengrep-16.2.0/zrg\n"
            )
            .is_ok()
        );
        assert!(
            validate_tar_verbose_listing(
                "lrwxrwxrwx 0/0 0 2026-12-29 20:00 zengrep-16.2.0/zrg -> /etc/passwd\n"
            )
            .is_err()
        );
        assert!(is_package_managed_binary(Path::new(
            "/nix/store/abc-zengrep/bin/zrg"
        )));
        assert!(is_package_managed_binary(Path::new(
            r"C:\ProgramData\chocolatey\bin\zrg.exe"
        )));
        assert!(is_package_managed_binary(Path::new(
            "/home/alice/.cargo/bin/zrg"
        )));
        assert!(!is_package_managed_binary(Path::new(
            "/home/alice/.local/bin/zrg"
        )));
    }
}
