/*!
Built-in agent discovery, audit, repair, and unwire modes for `ZenGrep` (`zrg`):
- `zrg --audit-agents [--fix]` and `zrg --unwire-agents`
*/

use std::{
    env,
    ffi::OsString,
    fmt::Write as _,
    fs,
    io::IsTerminal,
    path::{Path, PathBuf},
};
#[cfg(unix)]
use std::{
    io::{Read, Write},
    process::{Command, Stdio},
    sync::mpsc,
    time::{Duration, Instant},
};

pub(crate) fn is_zrg_binary(cand: &Path, self_exe: &Path) -> bool {
    crate::doctor::same_inode(cand, self_exe)
        || crate::doctor::contains_zengrep_marker(cand)
}

fn is_shim_binary(cand: &Path, shim_exe: Option<&Path>) -> bool {
    shim_exe.is_some_and(|s| crate::doctor::same_inode(cand, s))
        || crate::doctor::contains_shim_marker(cand)
}

fn sibling_grep_shim(zrg_exe: &Path) -> Option<PathBuf> {
    let dir = zrg_exe.parent()?;
    let name =
        if cfg!(windows) { "zrg-grep-shim.exe" } else { "zrg-grep-shim" };
    let cand = dir.join(name);
    (cand.is_file() && crate::doctor::contains_shim_marker(&cand))
        .then_some(cand)
}

pub(crate) fn simd_short_tag() -> &'static str {
    let simd = grep::regex::active_simd_tier_label();
    if simd.contains("AVX-512") {
        "avx512"
    } else if simd.contains("AVX2") {
        "avx2"
    } else if simd.contains("NEON") {
        "neon"
    } else {
        "simd"
    }
}

pub(crate) fn push_paste_footer(
    out: &mut String,
    tty: bool,
    paste_line: &str,
) {
    if tty {
        let _ = writeln!(out, "\n\x1b[1;32m{paste_line}\x1b[0m");
    } else {
        let _ = writeln!(out, "\n{paste_line}");
    }
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum AgentState {
    Wired,
    PathWired,
    BypassingBuiltin,
    BypassingPrivate,
    UnwiredPath,
    Absent,
}

impl AgentState {
    fn paste_tag(self) -> &'static str {
        match self {
            Self::Wired | Self::PathWired => "ok",
            Self::BypassingBuiltin => "builtin",
            Self::BypassingPrivate => "priv",
            Self::UnwiredPath => "stock",
            Self::Absent => "off",
        }
    }
    fn status_badge(self, tty: bool) -> &'static str {
        match (self, tty) {
            (Self::Wired, true) => "\x1b[32mWIRED\x1b[0m       ",
            (Self::Wired, false) => "WIRED       ",
            (Self::PathWired, true) => "\x1b[32mPATH->ZRG\x1b[0m   ",
            (Self::PathWired, false) => "PATH->ZRG   ",
            (Self::BypassingBuiltin, true) => "\x1b[33mBUILTIN RG\x1b[0m  ",
            (Self::BypassingBuiltin, false) => "BUILTIN RG  ",
            (Self::BypassingPrivate, true) => "\x1b[33mPRIVATE RG\x1b[0m  ",
            (Self::BypassingPrivate, false) => "PRIVATE RG  ",
            (Self::UnwiredPath, true) => "\x1b[33mSTOCK PATH\x1b[0m  ",
            (Self::UnwiredPath, false) => "STOCK PATH  ",
            (Self::Absent, _) => "absent      ",
        }
    }
}

#[derive(Clone, Copy)]
enum RootKind {
    Home,
    XdgData,
    XdgCfg,
    AppData,
    LocalAppData,
}

struct AgentEnvRoots {
    home: PathBuf,
    xdg_data: PathBuf,
    xdg_cfg: PathBuf,
    appdata: PathBuf,
    local_appdata: PathBuf,
}

impl AgentEnvRoots {
    fn from_env() -> Option<Self> {
        let home = crate::telemetry::user_home_dir()?;
        let xdg_data = crate::proc_shared::xdg_or_home_dir(
            "XDG_DATA_HOME",
            ".local/share",
        )?;
        let xdg_cfg =
            crate::proc_shared::xdg_or_home_dir("XDG_CONFIG_HOME", ".config")?;
        let appdata = crate::proc_shared::env_non_empty_path("APPDATA")
            .unwrap_or_else(|| home.join("AppData/Roaming"));
        let local_appdata =
            crate::proc_shared::env_non_empty_path("LOCALAPPDATA")
                .unwrap_or_else(|| home.join("AppData/Local"));
        Some(Self { home, xdg_data, xdg_cfg, appdata, local_appdata })
    }
    fn root(&self, k: RootKind) -> &Path {
        match k {
            RootKind::Home => &self.home,
            RootKind::XdgData => &self.xdg_data,
            RootKind::XdgCfg => &self.xdg_cfg,
            RootKind::AppData => &self.appdata,
            RootKind::LocalAppData => &self.local_appdata,
        }
    }
}

#[derive(Clone, Copy)]
enum AdapterKind {
    ClaudeJsonEnv,
    Bundled {
        globs: &'static [(RootKind, &'static str)],
        marker_dirs: &'static [(RootKind, &'static str)],
        cli_names: &'static [&'static str],
        override_hint: &'static str,
    },
}

struct AgentSpec {
    display_name: &'static str,
    paste_key: &'static str,
    kind: AdapterKind,
}

const AGENT_ADAPTERS: &[AgentSpec] = &[
    AgentSpec {
        display_name: "Claude Code",
        paste_key: "claude",
        kind: AdapterKind::ClaudeJsonEnv,
    },
    AgentSpec {
        display_name: "Cursor CLI",
        paste_key: "cursor",
        kind: AdapterKind::Bundled {
            globs: &[
                (RootKind::Home, ".local/share/cursor-agent/versions/*/rg"),
                (RootKind::XdgData, "cursor-agent/versions/*/rg"),
                (RootKind::LocalAppData, "cursor-agent/versions/*/rg"),
                (
                    RootKind::LocalAppData,
                    "Programs/cursor/resources/app/node_modules/@vscode/ripgrep/bin/rg",
                ),
                (
                    RootKind::LocalAppData,
                    "Programs/cursor/resources/app/node_modules.asar.unpacked/@vscode/ripgrep/bin/rg",
                ),
                (
                    RootKind::XdgCfg,
                    "Cursor/User/globalStorage/anysphere.cursor-agent-worker/agent-cli/.local/share/cursor-agent/versions/*/rg",
                ),
                (
                    RootKind::Home,
                    "Library/Application Support/Cursor/User/globalStorage/anysphere.cursor-agent-worker/agent-cli/.local/share/cursor-agent/versions/*/rg",
                ),
                (
                    RootKind::AppData,
                    "Cursor/User/globalStorage/anysphere.cursor-agent-worker/agent-cli/.local/share/cursor-agent/versions/*/rg",
                ),
            ],
            marker_dirs: &[
                (RootKind::Home, ".cursor"),
                (RootKind::XdgCfg, "Cursor"),
                (RootKind::Home, "Library/Application Support/Cursor"),
                (RootKind::AppData, "Cursor"),
            ],
            cli_names: &["cursor-agent"],
            override_hint: "cursor-agent/versions/*/rg",
        },
    },
    AgentSpec {
        display_name: "Codex CLI",
        paste_key: "codex",
        kind: AdapterKind::Bundled {
            globs: &[
                (RootKind::Home, ".codex/bin/rg"),
                (RootKind::Home, ".codex/packages/*/releases/*/codex-path/rg"),
                (
                    RootKind::Home,
                    ".local/lib/node_modules/@openai/codex/node_modules/@openai/codex-*/vendor/*/codex-path/rg",
                ),
                (
                    RootKind::AppData,
                    "npm/node_modules/@openai/codex/node_modules/@openai/codex-*/vendor/*/codex-path/rg",
                ),
            ],
            marker_dirs: &[(RootKind::Home, ".codex")],
            cli_names: &["codex"],
            override_hint: ".../codex-path/rg",
        },
    },
    AgentSpec {
        display_name: "Antigravity",
        paste_key: "antigravity",
        kind: AdapterKind::Bundled {
            globs: &[
                (
                    RootKind::Home,
                    ".local/opt/antigravity*/resources/app/node_modules/@vscode/ripgrep/bin/rg",
                ),
                (
                    RootKind::Home,
                    ".local/opt/antigravity*/resources/app.asar.unpacked/node_modules/@vscode/ripgrep/bin/rg",
                ),
                (
                    RootKind::LocalAppData,
                    "Programs/antigravity/resources/app/node_modules/@vscode/ripgrep/bin/rg",
                ),
                (
                    RootKind::LocalAppData,
                    "Programs/antigravity/resources/app/node_modules.asar.unpacked/@vscode/ripgrep/bin/rg",
                ),
            ],
            marker_dirs: &[
                (RootKind::Home, ".antigravity"),
                (RootKind::XdgCfg, "Antigravity"),
                (RootKind::Home, "Library/Application Support/Antigravity"),
                (RootKind::AppData, "Antigravity"),
                (RootKind::Home, ".gemini/antigravity"),
                (RootKind::Home, ".gemini/antigravity-cli"),
                (RootKind::Home, ".gemini/antigravity-ide"),
            ],
            cli_names: &["antigravity", "agy"],
            override_hint: "~/.local/opt/antigravity*/.../rg",
        },
    },
    AgentSpec {
        display_name: "Grok CLI",
        paste_key: "grok",
        kind: AdapterKind::Bundled {
            globs: &[
                (RootKind::Home, ".grok/vendor/rg"),
                (RootKind::Home, ".grok/vendor/rg-*"),
            ],
            marker_dirs: &[(RootKind::Home, ".grok")],
            cli_names: &["grok"],
            override_hint: "~/.grok/vendor/rg-*",
        },
    },
    AgentSpec {
        display_name: "OpenCode",
        paste_key: "opencode",
        kind: AdapterKind::Bundled {
            globs: &[
                (RootKind::Home, ".opencode/bin/rg"),
                (RootKind::Home, ".local/share/opencode/bin/rg"),
                (RootKind::XdgData, "opencode/bin/rg"),
            ],
            marker_dirs: &[
                (RootKind::Home, ".opencode"),
                (RootKind::XdgCfg, "opencode"),
                (RootKind::XdgData, "opencode"),
            ],
            cli_names: &["opencode"],
            override_hint: "~/.local/share/opencode/bin/rg",
        },
    },
];

pub(crate) fn expand_rel_glob(
    cur: &Path,
    segs: &[&str],
    raw: &mut Vec<PathBuf>,
) {
    let Some((&seg, rest)) = segs.split_first() else { return };
    if rest.is_empty() {
        if seg == "rg" {
            raw.extend([cur.join("rg"), cur.join("rg.exe")]);
        } else if let Ok(rd) = fs::read_dir(cur) {
            // `rg-*` is a prefix match; `rg-*override*` also requires the middle text.
            // A trailing `*` is not a literal character in the filename.
            let (pfx, rest) = seg.split_once('*').unwrap_or((seg, ""));
            let sub = rest.trim_end_matches('*');
            for e in rd.flatten() {
                if e.file_name()
                    .to_str()
                    .is_some_and(|n| n.starts_with(pfx) && n.contains(sub))
                {
                    raw.push(e.path());
                }
            }
        }
    } else if let Some(pfx) = seg.strip_suffix('*') {
        if let Ok(rd) = fs::read_dir(cur) {
            for p in rd.flatten().map(|e| e.path()).filter(|p| p.is_dir()) {
                if pfx.is_empty()
                    || p.file_name().and_then(|n| n.to_str()).is_some_and(
                        |n| n.to_ascii_lowercase().starts_with(pfx),
                    )
                {
                    expand_rel_glob(&p, rest, raw);
                }
            }
        }
    } else {
        let next = cur.join(seg);
        if next.is_dir() {
            expand_rel_glob(&next, rest, raw);
        }
    }
}

fn is_non_binary_sidecar_name(name: &str) -> bool {
    const SIDECAR_SUFFIXES: &[&str] = &[
        ".sha256", ".sha512", ".sig", ".asc", ".json", ".txt", ".md", ".toml",
        ".yaml", ".yml", ".tar", ".gz", ".tgz", ".xz", ".zst", ".zip", ".bz2",
        ".old", ".orig", ".pdb", ".dwp",
    ];
    let lower = name.to_ascii_lowercase();
    SIDECAR_SUFFIXES.iter().any(|sfx| lower.ends_with(sfx))
}

/// Whether `name` could be an agent's own search binary, as opposed to a
/// sidecar file or something that wiring left behind.
fn is_agent_binary_name(name: &str) -> bool {
    !is_non_binary_sidecar_name(name)
        && !name.ends_with(".stock")
        && !name.contains(".bak.")
        && !name.contains(".zrg-link.")
        && !name.contains(".zrg-bin.")
        && !name.contains(".zrg-old")
        && !name.contains(".upd.")
        && !name.contains(".tmp.")
}

/// Private `rg` paths of npm-installed Codex CLIs, wherever npm put them: for
/// each `codex` on `PATH`, every `node_modules` above its real location.
fn push_npm_codex_rgs(raw: &mut Vec<PathBuf>) {
    const SEGS: [&str; 7] = [
        "node_modules",
        "@openai",
        "codex-*",
        "vendor",
        "*",
        "codex-path",
        "rg",
    ];
    for cli in crate::doctor::which_all("codex") {
        let Ok(real) = fs::canonicalize(&cli) else { continue };
        for dir in real.ancestors().skip(1) {
            expand_rel_glob(dir, &SEGS, raw);
        }
    }
}

fn raw_agent_paths(
    roots: &AgentEnvRoots,
    globs: &[(RootKind, &'static str)],
    cli_names: &[&str],
) -> Vec<PathBuf> {
    let mut raw = Vec::new();
    for &(rk, pat) in globs {
        let segs: Vec<&str> = pat.split('/').collect();
        expand_rel_glob(roots.root(rk), &segs, &mut raw);
    }
    if cli_names.contains(&"codex") {
        push_npm_codex_rgs(&mut raw);
    }
    raw
}

fn expand_agent_globs(
    roots: &AgentEnvRoots,
    globs: &[(RootKind, &'static str)],
    cli_names: &[&str],
) -> Vec<PathBuf> {
    let mut out = Vec::new();
    for p in raw_agent_paths(roots, globs, cli_names) {
        let Some(name) = p.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if is_agent_binary_name(name)
            && (p.is_file() || p.is_symlink())
            && !p.is_dir()
            && !out.contains(&p)
        {
            out.push(p);
        }
    }
    out
}

fn expand_agent_restore_targets(
    roots: &AgentEnvRoots,
    globs: &[(RootKind, &'static str)],
    cli_names: &[&str],
) -> Vec<PathBuf> {
    let mut out = Vec::new();
    for p in raw_agent_paths(roots, globs, cli_names) {
        let cand = match p
            .file_name()
            .and_then(|n| n.to_str())
            .and_then(|n| n.strip_suffix(".stock"))
        {
            Some(base) if !base.is_empty() => p.with_file_name(base),
            _ => p,
        };
        let Some(name) = cand.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if !is_agent_binary_name(name) || cand.is_dir() {
            continue;
        }
        let stock = path_with_suffix(&cand, ".stock");
        if (fs::symlink_metadata(&cand).is_ok()
            || fs::symlink_metadata(&stock).is_ok())
            && !out.contains(&cand)
        {
            out.push(cand);
        }
    }
    out
}

fn path_with_suffix(path: &Path, suffix: &str) -> PathBuf {
    let mut name =
        path.file_name().unwrap_or(std::ffi::OsStr::new("rg")).to_os_string();
    name.push(suffix);
    path.with_file_name(name)
}

fn copy_regular_atomic(src: &Path, dest: &Path) -> anyhow::Result<()> {
    let tmp = path_with_suffix(dest, &format!(".tmp.{}", std::process::id()));
    let _ = fs::remove_file(&tmp);
    fs::copy(src, &tmp)?;
    fs::rename(&tmp, dest).inspect_err(|_| {
        let _ = fs::remove_file(&tmp);
    })?;
    Ok(())
}

fn preserve_agent_symlink(target: &Path, dest: &Path) -> anyhow::Result<()> {
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(fs::read_link(target)?, dest)?;
        Ok(())
    }
    #[cfg(all(not(unix), windows))]
    {
        if std::os::windows::fs::symlink_file(fs::read_link(target)?, dest)
            .is_err()
        {
            copy_regular_atomic(target, dest)?;
        }
        Ok(())
    }
    #[cfg(all(not(unix), not(windows)))]
    {
        copy_regular_atomic(target, dest)
    }
}

fn same_regular_file_bytes(a: &Path, b: &Path) -> bool {
    use std::io::Read;
    let (Ok(ma), Ok(mb)) = (fs::symlink_metadata(a), fs::symlink_metadata(b))
    else {
        return false;
    };
    if ma.file_type().is_symlink()
        || mb.file_type().is_symlink()
        || !ma.is_file()
        || !mb.is_file()
        || ma.len() != mb.len()
    {
        return false;
    }
    let (Ok(mut fa), Ok(mut fb)) = (fs::File::open(a), fs::File::open(b))
    else {
        return false;
    };
    let (mut ba, mut bb) = ([0u8; 8192], [0u8; 8192]);
    loop {
        let Ok(na) = fa.read(&mut ba) else { return false };
        if na == 0 {
            return matches!(fb.read(&mut bb[..1]), Ok(0));
        }
        if fb.read_exact(&mut bb[..na]).is_err() || ba[..na] != bb[..na] {
            return false;
        }
    }
}

fn same_agent_backup(
    target: &Path,
    meta: &fs::Metadata,
    stock: &Path,
) -> bool {
    if meta.file_type().is_symlink() {
        matches!((fs::read_link(target), fs::read_link(stock)), (Ok(a), Ok(b)) if a == b)
    } else {
        same_regular_file_bytes(target, stock)
    }
}

/// The existing `.stock` or `.bak.*` backup beside `target` that holds exactly
/// what `target` holds now, which means it was put back by its vendor.
fn matching_agent_backup(
    target: &Path,
    meta: &fs::Metadata,
) -> Option<PathBuf> {
    let stock = path_with_suffix(target, ".stock");
    if same_agent_backup(target, meta, &stock) {
        return Some(stock);
    }
    let prefix = format!("{}.bak.", target.file_name()?.to_str()?);
    fs::read_dir(target.parent()?).ok()?.flatten().map(|e| e.path()).find(
        |p| {
            p.file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.starts_with(&prefix))
                && same_agent_backup(target, meta, p)
        },
    )
}

fn record_backup_manifest(dest: &Path, btarget: &Path) {
    let (Some(d_str), Some(b_str)) = (dest.to_str(), btarget.to_str()) else {
        return;
    };
    if d_str.contains(['\n', '\t']) || b_str.contains(['\n', '\t']) {
        return;
    }
    let Some(roots) = AgentEnvRoots::from_env() else { return };
    let zrg_cfg = roots.xdg_cfg.join("zrg");
    let _ = fs::create_dir_all(&zrg_cfg);
    #[cfg(unix)]
    crate::telemetry::lock_down_owned_dir(&zrg_cfg);
    let mf = zrg_cfg.join("backup_manifest.tsv");
    let mut lines: Vec<String> = fs::read_to_string(&mf)
        .unwrap_or_default()
        .lines()
        .filter(|l| l.split('\t').next() != Some(d_str))
        .map(str::to_owned)
        .collect();
    lines.push(format!("{d_str}\t{b_str}"));
    let payload = lines.join("\n") + "\n";
    let tmp = zrg_cfg
        .join(format!(".backup_manifest.tsv.zrg.{}", std::process::id()));
    let _ =
        crate::telemetry::write_atomic_private(&tmp, &mf, payload.as_bytes());
}

/// Save `target` without ever clobbering an existing `*.stock` backup.
/// A missing `.stock` is filled atomically (regular file via `.stock.tmp.<pid>`,
/// or a recreated symlink). A target identical to a backup that is already
/// there reuses it, while a distinct one is copied to `*.bak.<epoch>`. Either
/// way, `backup_manifest.tsv` records which backup unwiring should restore.
fn backup_unwired_agent_target(
    target: &Path,
    meta: &fs::Metadata,
) -> anyhow::Result<()> {
    if let Some(existing) = matching_agent_backup(target, meta) {
        record_backup_manifest(target, &existing);
        return Ok(());
    }
    let stock = path_with_suffix(target, ".stock");
    let dest = if fs::symlink_metadata(&stock).is_err() {
        stock
    } else {
        let epoch = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());
        let mut bak = path_with_suffix(target, &format!(".bak.{epoch}"));
        let mut n = 1u32;
        while fs::symlink_metadata(&bak).is_ok() {
            if n > 1000 {
                anyhow::bail!("too many backups beside {}", target.display());
            }
            bak = path_with_suffix(target, &format!(".bak.{epoch}.{n}"));
            n += 1;
        }
        bak
    };
    if meta.file_type().is_symlink() {
        preserve_agent_symlink(target, &dest)?;
    } else {
        copy_regular_atomic(target, &dest)?;
    }
    record_backup_manifest(target, &dest);
    Ok(())
}

fn wire_or_create_bin_link(
    target: &Path,
    src_bin: &Path,
    already_wired: impl FnOnce(&Path) -> bool,
) -> anyhow::Result<bool> {
    let dangling_zrg_link = fs::read_link(target)
        .ok()
        .and_then(|dst| dst.file_name().map(|n| n.to_owned()))
        .and_then(|n| n.into_string().ok())
        .is_some_and(|n| {
            matches!(
                n.as_str(),
                "zrg" | "zrg.exe" | "zrg-grep-shim" | "zrg-grep-shim.exe"
            )
        });
    let was_wired = already_wired(target);
    #[cfg(unix)]
    if was_wired {
        return Ok(false);
    }
    #[cfg(not(unix))]
    if was_wired && same_regular_file_bytes(target, src_bin) {
        return Ok(false);
    }
    if let Ok(lmd) = fs::symlink_metadata(target) {
        if lmd.is_dir() {
            return Ok(false);
        }
        if !was_wired && !dangling_zrg_link {
            backup_unwired_agent_target(target, &lmd)?;
        }
    }
    let sfx = if cfg!(unix) { "link" } else { "bin" };
    let tmp = path_with_suffix(
        target,
        &format!(".zrg-{sfx}.{}", std::process::id()),
    );
    let _ = fs::remove_file(&tmp);
    #[cfg(unix)]
    std::os::unix::fs::symlink(src_bin, &tmp)?;
    #[cfg(not(unix))]
    fs::copy(src_bin, &tmp)?;
    #[cfg(windows)]
    if target.exists() && fs::rename(&tmp, target).is_err() {
        let aside = path_with_suffix(
            target,
            &format!(".zrg-old.{}", std::process::id()),
        );
        let _ = fs::remove_file(&aside);
        if fs::rename(target, &aside).is_ok() {
            if let Err(e) = fs::rename(&tmp, target) {
                let _ = fs::rename(&aside, target);
                let _ = fs::remove_file(&tmp);
                return Err(e.into());
            }
            let _ = fs::remove_file(&aside);
            return Ok(true);
        }
    }
    fs::rename(&tmp, target).inspect_err(|_| {
        let _ = fs::remove_file(&tmp);
    })?;
    Ok(true)
}

/// Refreshes already-wired non-symlink `zrg` agent copies recorded in `backup_manifest.tsv`
/// (primarily Windows agent copies) without touching unwired agents or escalating shim mode.
#[cfg_attr(not(any(unix, windows)), allow(dead_code))]
pub(crate) fn refresh_existing_wired_targets(zrg_exe: &Path) -> usize {
    let Some(roots) = AgentEnvRoots::from_env() else {
        return 0;
    };
    let mf = roots.xdg_cfg.join("zrg/backup_manifest.tsv");
    let Ok(raw) = fs::read_to_string(&mf) else {
        return 0;
    };
    let mut refreshed = 0usize;
    for line in raw.lines() {
        let Some((dest_s, _)) = line.split_once('\t') else {
            continue;
        };
        let dest = Path::new(dest_s);
        let Ok(lmd) = fs::symlink_metadata(dest) else {
            continue;
        };
        if lmd.file_type().is_symlink() || !lmd.is_file() {
            continue;
        }
        if is_zrg_binary(dest, zrg_exe)
            && !same_regular_file_bytes(dest, zrg_exe)
            && wire_or_create_bin_link(dest, zrg_exe, |_| true)
                .unwrap_or(false)
        {
            refreshed += 1;
        }
    }
    refreshed
}

fn wire_one_agent_binary(
    target: &Path,
    zrg_exe: &Path,
) -> anyhow::Result<bool> {
    if fs::symlink_metadata(target).is_err() {
        return Ok(false);
    }
    wire_or_create_bin_link(target, zrg_exe, |p| is_zrg_binary(p, zrg_exe))
}

/// Whether `rg` resolves to zrg on `path_var` (the process `PATH` when `None`).
fn rg_is_zrg_on(path_var: Option<&str>, self_exe: &Path) -> bool {
    let hits = match path_var {
        Some(p) => crate::doctor::which_all_in(std::ffi::OsStr::new(p), "rg"),
        None => crate::doctor::which_all("rg"),
    };
    hits.first().is_some_and(|p| is_zrg_binary(p, self_exe))
}

fn grep_cmds_wired_on(
    path_var: Option<&str>,
    shim_opt: Option<&Path>,
) -> usize {
    ["grep", "egrep", "fgrep"]
        .into_iter()
        .filter(|cmd| {
            let hits = match path_var {
                Some(p) => {
                    crate::doctor::which_all_in(std::ffi::OsStr::new(p), cmd)
                }
                None => crate::doctor::which_all(cmd),
            };
            hits.first().is_some_and(|p| is_shim_binary(p, shim_opt))
        })
        .count()
}

fn check_owned_writable_bin_dir(target_zrg: &Path) -> Result<PathBuf, String> {
    let zrg_dir = target_zrg
        .parent()
        .filter(|d| d.is_absolute())
        .ok_or("zrg has no absolute parent directory")?;
    if is_ephemeral_build_path(target_zrg) {
        return Err(format!(
            "{} is a build directory; install zrg with ./scripts/install.sh",
            zrg_dir.display()
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let owned_writable = fs::symlink_metadata(zrg_dir).is_ok_and(|m| {
            let mode = m.permissions().mode();
            m.is_dir()
                && m.uid() == unsafe { libc::geteuid() }
                && mode & 0o200 != 0
                && mode & 0o002 == 0
        });
        if !owned_writable {
            return Err(format!(
                "{} is not a private directory you own",
                zrg_dir.display()
            ));
        }
    }
    #[cfg(not(unix))]
    if !zrg_dir.is_dir() {
        return Err(format!(
            "{} is not an existing directory",
            zrg_dir.display()
        ));
    }
    Ok(zrg_dir.to_path_buf())
}

/// Ensures `<zrg_dir>/rg` -> `target_zrg` (and `<zrg_dir>/{grep,egrep,fgrep}` -> `zrg-grep-shim`
/// when `zrg-grep-shim` sits beside `target_zrg`), backing up any foreign binaries as `.stock`.
fn ensure_bin_dir_shims(
    target_zrg: &Path,
    self_exe: &Path,
) -> Result<(PathBuf, usize, Option<PathBuf>), String> {
    let shim_opt = sibling_grep_shim(target_zrg);
    let zrg_dir = target_zrg
        .parent()
        .filter(|d| d.is_absolute())
        .ok_or("zrg has no absolute parent directory")?;
    let ext = if cfg!(windows) { ".exe" } else { "" };
    let rg_link = zrg_dir.join(format!("rg{ext}"));
    let rg_done = is_zrg_binary(&rg_link, self_exe);
    let grep_done = shim_opt.as_ref().is_none_or(|sh| {
        ["grep", "egrep", "fgrep"].into_iter().all(|g| {
            is_shim_binary(&zrg_dir.join(format!("{g}{ext}")), Some(sh))
        })
    });
    if rg_done && grep_done {
        return Ok((zrg_dir.to_path_buf(), 0, shim_opt));
    }
    let zrg_dir = check_owned_writable_bin_dir(target_zrg)?;
    let mut count = 0usize;
    if !rg_done {
        count += usize::from(
            wire_or_create_bin_link(&rg_link, target_zrg, |p| {
                is_zrg_binary(p, self_exe)
            })
            .map_err(|e| format!("cannot wire {}: {e}", rg_link.display()))?,
        );
    }
    if let Some(ref sh) = shim_opt {
        for g in ["grep", "egrep", "fgrep"] {
            let glink = zrg_dir.join(format!("{g}{ext}"));
            count += usize::from(
                wire_or_create_bin_link(&glink, sh, |p| {
                    is_shim_binary(p, Some(sh))
                })
                .map_err(|e| {
                    format!("cannot wire {}: {e}", glink.display())
                })?,
            );
        }
    }
    Ok((zrg_dir, count, shim_opt))
}

const ZRG_RC_BEGIN: &[u8] = b"# >>> ZenGrep (zrg) PATH >>>";
const ZRG_RC_END: &[u8] = b"# <<< ZenGrep (zrg) PATH <<<";
#[cfg(unix)]
const PATH_ENV_CONF_HEADER: &str = "# Prepend ZenGrep bin directory for non-interactive user services and agents";
#[cfg(unix)]
const DEFAULT_SYS_PATH_FALLBACK: &str =
    "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin";

fn find_subslice(hay: &[u8], needle: &[u8]) -> Option<usize> {
    (!needle.is_empty())
        .then(|| hay.windows(needle.len()).position(|w| w == needle))
        .flatten()
}

fn strip_rc_block_bytes(
    mut raw: Vec<u8>,
    begin: &[u8],
    end: &[u8],
) -> Vec<u8> {
    while let Some(b) = find_subslice(&raw, begin) {
        let Some(rel_e) = find_subslice(&raw[b..], end) else { break };
        let mut after = b + rel_e + end.len();
        if raw[after..].starts_with(b"\r\n") {
            after += 2;
        } else if raw[after..].starts_with(b"\n") {
            after += 1;
        }
        raw.drain(b..after);
    }
    raw
}

#[cfg(unix)]
fn strip_zenfind_blocks_bytes(raw: &[u8]) -> Vec<u8> {
    let out = strip_rc_block_bytes(
        raw.to_vec(),
        b"# >>> zenfind-path >>>",
        b"# <<< zenfind-path <<<",
    );
    strip_rc_block_bytes(
        out,
        b"# >>> ZenFind (zf) PATH >>>",
        b"# <<< ZenFind (zf) PATH <<<",
    )
}

fn write_file_preserving_mode(
    dest_p: &Path,
    contents: &[u8],
    default_mode: u32,
) -> anyhow::Result<()> {
    if fs::symlink_metadata(dest_p).is_ok_and(|m| m.file_type().is_symlink()) {
        anyhow::bail!("refusing to overwrite symlink '{}'", dest_p.display());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
        let meta = fs::metadata(dest_p).ok();
        if meta.as_ref().is_some_and(|m| m.nlink() > 1) {
            fs::write(dest_p, contents)?;
            return Ok(());
        }
        let mode =
            meta.map_or(default_mode, |m| m.permissions().mode() & 0o7777);
        let tmp = dest_p.with_file_name(format!(
            ".{}.zrg.{}",
            dest_p.file_name().and_then(|n| n.to_str()).unwrap_or("cfg"),
            std::process::id()
        ));
        let _ = fs::remove_file(&tmp);
        let mut f = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(mode)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&tmp)?;
        f.write_all(contents)?;
        let _ = fs::set_permissions(&tmp, fs::Permissions::from_mode(mode));
        f.sync_all()?;
        drop(f);
        fs::rename(&tmp, dest_p).inspect_err(|_| {
            let _ = fs::remove_file(&tmp);
        })?;
        Ok(())
    }
    #[cfg(not(unix))]
    {
        let _ = default_mode;
        let tmp = dest_p.with_file_name(format!(
            ".{}.zrg.{}",
            dest_p.file_name().and_then(|n| n.to_str()).unwrap_or("cfg"),
            std::process::id()
        ));
        crate::telemetry::write_atomic_private(&tmp, dest_p, contents)
    }
}

#[cfg(unix)]
fn noninteractive_bashrc_covers(
    home: &Path,
    zrg_exe: &Path,
    shim_opt: Option<&Path>,
) -> bool {
    use std::os::unix::{ffi::OsStrExt, process::CommandExt};
    let rc = home.join(".bashrc");
    let raw_opt = fs::read(&rc).ok();
    let stripped_opt = raw_opt.as_deref().and_then(|raw| {
        let s = strip_zenfind_blocks_bytes(raw);
        (s.len() != raw.len() && !s.contains(&0)).then_some(s)
    });
    let mut cmd = Command::new("bash");
    cmd.env_clear()
        .env("HOME", home)
        .env("PATH", "/usr/local/bin:/usr/bin:/bin")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .process_group(0);
    if let Some(ref body) = stripped_opt {
        cmd.env("ZRG_RC_BODY", std::ffi::OsStr::from_bytes(body)).args([
            "--noprofile",
            "--norc",
            "-c",
            "__zrg_rc() { local _b=\"$ZRG_RC_BODY\"; unset ZRG_RC_BODY; eval \"$_b\"; }; __zrg_rc >/dev/null 2>&1 || true; printf '%s' \"$PATH\"",
        ]);
    } else {
        cmd.args([
            "--noprofile",
            "--norc",
            "-c",
            "[ ! -f \"$1\" ] || . \"$1\" >/dev/null 2>&1 || true; printf '%s' \"$PATH\"",
            "_",
        ])
        .arg(&rc);
    }
    let Ok(mut child) = cmd.spawn() else { return true };
    let pid = child.id() as i32;
    let mut stdout = child.stdout.take();
    let (tx, rx) = mpsc::sync_channel(1);
    let reader = std::thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(ref mut r) = stdout {
            let _ = r.read_to_end(&mut buf);
        }
        let _ = tx.send(buf);
    });
    let t0 = Instant::now();
    let cap = Duration::from_millis(1500);
    let kill_probe = |c: &mut std::process::Child| {
        unsafe {
            let _ = libc::kill(-pid, libc::SIGKILL);
        }
        let _ = c.kill();
        let _ = c.wait();
    };
    let Ok(out_bytes) = rx.recv_timeout(cap) else {
        kill_probe(&mut child);
        let _ = reader.join();
        eprintln!("zrg: warning: ~/.bashrc probe timed out after 1.5s");
        return false;
    };
    loop {
        match child.try_wait() {
            Ok(Some(_)) => break,
            Ok(None) if t0.elapsed() < cap => {
                std::thread::sleep(Duration::from_millis(2));
            }
            _ => {
                kill_probe(&mut child);
                let _ = reader.join();
                eprintln!(
                    "zrg: warning: ~/.bashrc probe timed out after 1.5s"
                );
                return false;
            }
        }
    }
    let _ = reader.join();
    let path_s = String::from_utf8_lossy(&out_bytes);
    rg_is_zrg_on(Some(&path_s), zrg_exe)
        && (shim_opt.is_none()
            || grep_cmds_wired_on(Some(&path_s), shim_opt) == 3)
}

#[cfg(unix)]
fn ensure_unix_path_env_conf(roots: &AgentEnvRoots, zrg_dir: &Path) -> bool {
    if zrg_dir == Path::new("/usr/bin") || zrg_dir == Path::new("/bin") {
        return false;
    }
    let Some(dir_s) = zrg_dir.to_str() else { return false };
    if dir_s.contains(['"', '$', '`', '\\', '\n', '\r', '\t']) {
        return false;
    }
    let env_d = roots.xdg_cfg.join("environment.d");
    let conf_p = env_d.join("10-zengrep-path.conf");
    if let Ok(lmd) = fs::symlink_metadata(&conf_p) {
        if lmd.file_type().is_symlink() || !lmd.is_file() {
            return false;
        }
        let Ok(cur) = fs::read_to_string(&conf_p) else { return false };
        if !cur.starts_with("# Prepend ZenGrep bin directory") {
            return false;
        }
    }
    let desired = format!(
        "{PATH_ENV_CONF_HEADER}\nPATH={dir_s}:${{PATH:-{DEFAULT_SYS_PATH_FALLBACK}}}\n"
    );
    if fs::read_to_string(&conf_p).ok().as_deref() == Some(desired.as_str()) {
        return false;
    }
    if fs::create_dir_all(&env_d).is_err() {
        return false;
    }
    write_file_preserving_mode(&conf_p, desired.as_bytes(), 0o644).is_ok()
}

#[cfg(unix)]
fn ensure_unix_noninteractive_bashrc_path(
    roots: &AgentEnvRoots,
    zrg_dir: &Path,
    target_zrg: &Path,
    shim_opt: Option<&Path>,
) -> anyhow::Result<bool> {
    let _ = ensure_unix_path_env_conf(roots, zrg_dir);
    if noninteractive_bashrc_covers(&roots.home, target_zrg, shim_opt) {
        return Ok(false);
    }
    let Some(dir_s) = zrg_dir.to_str() else {
        eprintln!(
            "zrg: warning: skipping ~/.bashrc update because zrg path is not UTF-8"
        );
        return Ok(false);
    };
    if dir_s.contains(['"', '$', '`', '\\', '\n', '\r', '\t']) {
        return Ok(false);
    }
    let rc_link = roots.home.join(".bashrc");
    if let Ok(lmd) = fs::symlink_metadata(&rc_link)
        && (lmd.is_dir()
            || (lmd.file_type().is_symlink() && !rc_link.exists()))
    {
        return Ok(false);
    }
    let had_rc = rc_link.exists();
    let rc_target = if had_rc && rc_link.is_symlink() {
        fs::canonicalize(&rc_link)?
    } else {
        rc_link.clone()
    };
    let existing = if had_rc { fs::read(&rc_target)? } else { Vec::new() };
    if had_rc && std::str::from_utf8(&existing).is_err() {
        eprintln!(
            "zrg: warning: {} contains non-UTF-8 bytes; updating raw bytes safely",
            rc_target.display()
        );
    }
    let mut block = Vec::with_capacity(192);
    block.extend_from_slice(ZRG_RC_BEGIN);
    let _ = write!(
        &mut block,
        "\ncase \"${{PATH:-}}\" in \"{dir_s}\"|\"{dir_s}:\"*) ;; *) export PATH=\"{dir_s}${{PATH:+:$PATH}}\" ;; esac\n"
    );
    block.extend_from_slice(ZRG_RC_END);
    block.push(b'\n');

    let stripped =
        strip_rc_block_bytes(existing.clone(), ZRG_RC_BEGIN, ZRG_RC_END);
    let mut updated = Vec::with_capacity(stripped.len() + block.len());
    if let Some(nl) = stripped
        .iter()
        .position(|&b| b == b'\n')
        .filter(|_| stripped.starts_with(b"#!"))
    {
        updated.extend_from_slice(&stripped[..=nl]);
        updated.extend_from_slice(&block);
        updated.extend_from_slice(&stripped[nl + 1..]);
    } else {
        updated.extend_from_slice(&block);
        updated.extend_from_slice(&stripped);
    }
    if updated == existing {
        return Ok(false);
    }
    write_file_preserving_mode(&rc_target, &updated, 0o644)?;
    if let Some(rc_s) = rc_link.to_str() {
        let zrg_cfg = roots.xdg_cfg.join("zrg");
        let _ = fs::create_dir_all(&zrg_cfg);
        crate::telemetry::lock_down_owned_dir(&zrg_cfg);
        let sf = zrg_cfg.join("shell_path_state.tsv");
        let prev = fs::read_to_string(&sf).unwrap_or_default();
        if !prev.lines().any(|l| l.split('\t').next() == Some(rc_s)) {
            let body =
                format!("{prev}{rc_s}\t{}\n", if had_rc { "0" } else { "1" });
            let tmp = zrg_cfg
                .join(format!(".shell_path_state.zrg.{}", std::process::id()));
            let _ = crate::telemetry::write_atomic_private(
                &tmp,
                &sf,
                body.as_bytes(),
            );
        }
    }
    Ok(true)
}

/// Turns off Claude Code's embedded rg and leads `env.PATH` with `zrg_dir` when needed.
fn repair_claude_settings(
    roots: &AgentEnvRoots,
    target_zrg: &Path,
    self_exe: &Path,
    zrg_dir_opt: Result<&Path, &str>,
    shim_opt: Option<&Path>,
) -> anyhow::Result<bool> {
    let claude_dir = roots.home.join(".claude");
    if !claude_dir.is_dir() {
        return Ok(false);
    }
    let settings_p = claude_dir.join("settings.json");
    if fs::symlink_metadata(&settings_p)
        .is_ok_and(|m| m.file_type().is_symlink())
    {
        anyhow::bail!("refusing to modify symlinked ~/.claude/settings.json");
    }
    let state_dir = roots.xdg_cfg.join("zrg");
    let state_p = state_dir.join("claude_wiring_state.json");
    if fs::symlink_metadata(&state_p).is_ok_and(|m| m.file_type().is_symlink())
    {
        anyhow::bail!("refusing to modify symlinked {}", state_p.display());
    }
    let st_exists = state_p.is_file();
    let st: serde_json::Map<String, serde_json::Value> = if st_exists {
        fs::read_to_string(&state_p)
            .ok()
            .and_then(|s| serde_json::from_str(&s).ok())
            .unwrap_or_default()
    } else {
        serde_json::Map::new()
    };
    let had_existing = settings_p.exists();
    let mut existing_raw: Option<String> = None;
    let mut root: serde_json::Value = if settings_p.is_file() {
        let raw = fs::read_to_string(&settings_p)?;
        if raw.trim().is_empty() {
            serde_json::json!({})
        } else {
            match serde_json::from_str(&raw) {
                Ok(parsed) => {
                    existing_raw = Some(raw);
                    parsed
                }
                Err(err) => {
                    eprintln!(
                        "zrg: ~/.claude/settings.json is not valid JSON ({err}); leaving file untouched"
                    );
                    return Ok(false);
                }
            }
        }
    } else {
        serde_json::json!({})
    };
    let Some(obj) = root.as_object_mut() else {
        eprintln!(
            "zrg: ~/.claude/settings.json top-level value is not an object; leaving file untouched"
        );
        return Ok(false);
    };
    let Some(env_map) = obj
        .entry("env")
        .or_insert_with(|| serde_json::json!({}))
        .as_object_mut()
    else {
        eprintln!(
            "zrg: ~/.claude/settings.json 'env' field is not an object; leaving file untouched"
        );
        return Ok(false);
    };
    let prior_pair = |ek: &str,
                      hk: &str,
                      pk: &str|
     -> (bool, serde_json::Value) {
        if let Some(b) = st.get(hk).and_then(|v| v.as_bool()) {
            (b, st.get(pk).cloned().unwrap_or(serde_json::Value::Null))
        } else {
            (
                env_map.contains_key(ek),
                env_map.get(ek).cloned().unwrap_or(serde_json::Value::Null),
            )
        }
    };
    let priors = [
        prior_pair("ZRG_TELEMETRY", "had_prior_telemetry", "prior_telemetry"),
        prior_pair(
            "USE_BUILTIN_RIPGREP",
            "had_prior_use_builtin_rg",
            "prior_use_builtin_rg",
        ),
        prior_pair(
            "CURSOR_RIPGREP_PATH",
            "had_prior_cursor_rg_path",
            "prior_cursor_rg_path",
        ),
    ];
    let builtin_off =
        env_map.get("USE_BUILTIN_RIPGREP").and_then(|v| v.as_str())
            == Some("0");
    let claude_path = match env_map.get("PATH") {
        None => None,
        Some(v) => match v.as_str() {
            Some(s) => Some(s.to_owned()).filter(|s| !s.is_empty()),
            None => {
                eprintln!(
                    "zrg: ~/.claude/settings.json 'env.PATH' is not a string; leaving file untouched"
                );
                return Ok(false);
            }
        },
    };
    let sep = if cfg!(windows) { ';' } else { ':' };
    let inherited_ok = rg_is_zrg_on(claude_path.as_deref(), self_exe)
        && (shim_opt.is_none()
            || grep_cmds_wired_on(claude_path.as_deref(), shim_opt) == 3);
    let lead: Option<&str> = match zrg_dir_opt {
        Ok(d) => match d.to_str() {
            Some(dir) => Some(dir),
            None => {
                eprintln!(
                    "zrg: warning: kept Claude Code on its embedded rg because the zrg directory is not UTF-8"
                );
                return Ok(false);
            }
        },
        Err(_) if inherited_ok => None,
        Err(why) => {
            eprintln!(
                "zrg: warning: kept Claude Code on its embedded rg because `rg` cannot point at zrg: {why}"
            );
            return Ok(false);
        }
    };
    let mut prev_pfxs: Vec<String> = st
        .get("added_prefixes")
        .and_then(|v| v.as_array())
        .map(|a| {
            a.iter()
                .filter_map(|x| {
                    x.as_str().filter(|s| !s.is_empty()).map(str::to_owned)
                })
                .collect()
        })
        .unwrap_or_default();
    let had_prior_path = st
        .get("had_prior_path")
        .and_then(|v| v.as_bool())
        .unwrap_or_else(|| claude_path.is_some());
    let prior_path: Option<String> = if st_exists {
        st.get("prior_path").and_then(|v| v.as_str()).map(str::to_owned)
    } else {
        claude_path.clone()
    };
    let mut added_pfx =
        st.get("added_prefix").and_then(|v| v.as_bool()).unwrap_or(false);
    let mut created_path =
        st.get("created_path").and_then(|v| v.as_bool()).unwrap_or(false);
    let new_path = match (lead, claude_path.as_deref()) {
        (Some(dir), Some(p)) => {
            let user_already_had_dir = prior_path
                .as_deref()
                .is_some_and(|orig| orig.split(sep).any(|x| x == dir));
            let mut parts: Vec<&str> = p
                .split(sep)
                .filter(|x| {
                    !x.is_empty()
                        && *x != dir
                        && !prev_pfxs.iter().any(|old| old == x)
                })
                .collect();
            parts.insert(0, dir);
            let joined = parts.join(&sep.to_string());
            if joined == p {
                None
            } else {
                if !user_already_had_dir {
                    added_pfx = true;
                    if !prev_pfxs.iter().any(|x| x == dir) {
                        prev_pfxs.push(dir.to_owned());
                    }
                }
                Some(joined)
            }
        }
        (Some(_), None) if inherited_ok => None,
        (Some(dir), None) => {
            added_pfx = true;
            created_path = true;
            if !prev_pfxs.iter().any(|x| x == dir) {
                prev_pfxs.push(dir.to_owned());
            }
            let base = env::var("PATH")
                .ok()
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| {
                    if cfg!(windows) {
                        r"C:\Windows\System32;C:\Windows".to_owned()
                    } else {
                        "/usr/local/bin:/usr/bin:/bin".to_owned()
                    }
                });
            let mut parts = vec![dir];
            parts.extend(
                base.split(sep).filter(|x| !x.is_empty() && *x != dir),
            );
            Some(parts.join(&sep.to_string()))
        }
        (None, _) => None,
    };
    let cursor_now = env_map
        .get("CURSOR_RIPGREP_PATH")
        .and_then(|v| v.as_str())
        .map(str::to_owned);
    let cursor_path = target_zrg.to_str().map(str::to_owned);
    let cursor_needs_write = match (&cursor_path, cursor_now.as_deref()) {
        (Some(want), Some(have)) => want != have,
        (Some(_), None) => true,
        (None, _) => false,
    };
    if builtin_off && new_path.is_none() && !cursor_needs_write {
        return Ok(false);
    }
    if let Some(ref raw) = existing_raw
        && !st_exists
    {
        let bak_p = claude_dir.join("settings.json.zrg-bak");
        if fs::symlink_metadata(&bak_p).is_err() {
            let _ = crate::telemetry::write_atomic_private(
                &claude_dir.join(format!(
                    "settings.json.zrg-bak.tmp.{}",
                    std::process::id()
                )),
                &bak_p,
                raw.as_bytes(),
            );
        }
    }
    if let Some(p) = new_path {
        env_map.insert("PATH".to_owned(), serde_json::Value::String(p));
    }
    env_map.insert(
        "USE_BUILTIN_RIPGREP".to_owned(),
        serde_json::Value::String("0".to_owned()),
    );
    if let Some(p) = cursor_path {
        env_map.insert(
            "CURSOR_RIPGREP_PATH".to_owned(),
            serde_json::Value::String(p),
        );
    }
    let written_path =
        env_map.get("PATH").and_then(|v| v.as_str()).map(str::to_owned);
    let serialized = serde_json::to_string_pretty(&root)? + "\n";
    write_file_preserving_mode(&settings_p, serialized.as_bytes(), 0o600)?;

    let _ = fs::create_dir_all(&state_dir);
    #[cfg(unix)]
    crate::telemetry::lock_down_owned_dir(&state_dir);
    let state_obj = serde_json::json!({
        "created_file": st.get("created_file").and_then(|v| v.as_bool()).unwrap_or(!had_existing),
        "created_dir": st.get("created_dir").and_then(|v| v.as_bool()).unwrap_or(false),
        "created_path": created_path,
        "had_prior_path": had_prior_path,
        "prior_path": prior_path,
        "written_path": written_path,
        "added_prefix": added_pfx,
        "added_prefixes": prev_pfxs,
        "had_prior_telemetry": priors[0].0,
        "prior_telemetry": priors[0].1,
        "had_prior_use_builtin_rg": priors[1].0,
        "prior_use_builtin_rg": priors[1].1,
        "had_prior_cursor_rg_path": priors[2].0,
        "prior_cursor_rg_path": priors[2].1,
    });
    let state_bytes = serde_json::to_string(&state_obj)? + "\n";
    let _ = crate::telemetry::write_atomic_private(
        &state_dir
            .join(format!(".claude_wiring_state.zrg.{}", std::process::id())),
        &state_p,
        state_bytes.as_bytes(),
    );
    let def_cfg = roots.home.join(".config");
    if roots.xdg_cfg != def_cfg
        && let Some(xdg_s) = roots.xdg_cfg.to_str()
    {
        let anchor_dir = def_cfg.join("zrg");
        let anchor_p = anchor_dir.join("install_xdg_base");
        if !fs::symlink_metadata(&anchor_p)
            .is_ok_and(|m| m.file_type().is_symlink())
        {
            let _ = fs::create_dir_all(&anchor_dir);
            #[cfg(unix)]
            crate::telemetry::lock_down_owned_dir(&anchor_dir);
            let _ = crate::telemetry::write_atomic_private(
                &anchor_dir.join(format!(
                    ".install_xdg_base.zrg.{}",
                    std::process::id()
                )),
                &anchor_p,
                format!("{xdg_s}\n").as_bytes(),
            );
        }
    }
    Ok(true)
}

pub(crate) fn is_ephemeral_build_path(p: &Path) -> bool {
    let s = p.to_string_lossy();
    [
        "/target/debug/",
        "/target/release/",
        "/target/release-lto/",
        "\\target\\debug\\",
        "\\target\\release\\",
        "\\target\\release-lto\\",
    ]
    .iter()
    .any(|seg| s.contains(seg))
}

fn resolve_installed_zrg_for_fix(
    home: &Path,
    self_exe: &Path,
) -> anyhow::Result<PathBuf> {
    if !is_ephemeral_build_path(self_exe) {
        return Ok(self_exe.to_path_buf());
    }
    let local_bin = home.join(".local/bin").join(if cfg!(windows) {
        "zrg.exe"
    } else {
        "zrg"
    });
    if local_bin.is_file() && is_zrg_binary(&local_bin, self_exe) {
        return Ok(local_bin);
    }
    if let Some(cand) = crate::doctor::which_all("zrg")
        .into_iter()
        .find(|c| !is_ephemeral_build_path(c) && is_zrg_binary(c, self_exe))
    {
        return Ok(cand);
    }
    if crate::telemetry::env_bool_flag("ZRG_ALLOW_BUILD_FIX") == Some(true) {
        return Ok(self_exe.to_path_buf());
    }
    anyhow::bail!(
        "refusing to wire coding agents to ephemeral build binary '{}'; install zrg to ~/.local/bin (./scripts/install.sh) first so `cargo clean` never breaks agent search",
        self_exe.display()
    )
}

const EMBEDDED_SKILL_MD: &str = include_str!("../../skills/zengrep/SKILL.md");
const SKILL_ROOTS: &[&str] =
    &[".agents", ".grok", ".claude", ".codex", ".cursor"];

fn has_symlink_component(home: &Path, root: &str) -> bool {
    let r = home.join(root);
    let s = r.join("skills");
    let z = s.join("zengrep");
    [r.as_path(), s.as_path(), z.as_path()].iter().any(|p| {
        fs::symlink_metadata(p).is_ok_and(|m| m.file_type().is_symlink())
    })
}

fn audit_agent_skills(home: &Path) -> (usize, usize) {
    let mut present = 0usize;
    let mut installed = 0usize;
    for &root in SKILL_ROOTS {
        let root_dir = home.join(root);
        if !root_dir.is_dir() && root != ".agents" {
            continue;
        }
        if !root_dir.is_dir() && root == ".agents" {
            present += 1;
            continue;
        }
        if has_symlink_component(home, root)
            || has_symlink_component(home, &format!("{root}/skills/zengrep"))
        {
            present += 1;
            installed += 1;
            continue;
        }
        present += 1;
        let skill_p = root_dir.join("skills/zengrep/SKILL.md");
        if fs::symlink_metadata(&skill_p)
            .is_ok_and(|m| m.is_file() && !m.file_type().is_symlink())
        {
            installed += 1;
        }
    }
    (installed, present)
}

fn sync_agent_skill_files(home: &Path, install: bool) -> usize {
    let mut changed = 0usize;
    for &root in SKILL_ROOTS {
        if has_symlink_component(home, root) {
            continue;
        }
        let root_dir = home.join(root);
        let skill_dir = root_dir.join("skills/zengrep");
        let skill_p = skill_dir.join("SKILL.md");
        let bak_p = skill_dir.join("SKILL.md.zrg-bak");
        if install {
            // Always provision universal `~/.agents/skills/zengrep/SKILL.md`; for vendor-specific
            // agent dirs, only install when that agent directory already exists.
            if root != ".agents" && !root_dir.is_dir() {
                continue;
            }
            if fs::symlink_metadata(&skill_p)
                .is_ok_and(|m| m.file_type().is_symlink() || m.is_dir())
            {
                continue;
            }
            let is_zrg_skill = |b: &[u8]| {
                b == EMBEDDED_SKILL_MD.as_bytes()
                    || b.starts_with(b"---\nname: zengrep\n")
                    || b.starts_with(b"---\r\nname: zengrep\r\n")
            };
            if let Ok(cur) = fs::read(&skill_p) {
                if cur == EMBEDDED_SKILL_MD.as_bytes() {
                    continue;
                }
                if !is_zrg_skill(&cur) && fs::symlink_metadata(&bak_p).is_err()
                {
                    let _ = write_file_preserving_mode(&bak_p, &cur, 0o644);
                }
            } else if fs::create_dir_all(&skill_dir).is_err() {
                continue;
            }
            if write_file_preserving_mode(
                &skill_p,
                EMBEDDED_SKILL_MD.as_bytes(),
                0o644,
            )
            .is_ok()
            {
                changed += 1;
            }
        } else {
            let is_zrg_skill = |b: &[u8]| {
                b == EMBEDDED_SKILL_MD.as_bytes()
                    || b.starts_with(b"---\nname: zengrep\n")
                    || b.starts_with(b"---\r\nname: zengrep\r\n")
            };
            let has_user_bak = if fs::symlink_metadata(&bak_p)
                .is_ok_and(|m| m.is_file() && !m.file_type().is_symlink())
            {
                if fs::read(&bak_p).is_ok_and(|b| is_zrg_skill(&b)) {
                    let _ = fs::remove_file(&bak_p);
                    false
                } else {
                    true
                }
            } else {
                false
            };
            if has_user_bak {
                if fs::rename(&bak_p, &skill_p).is_ok() {
                    changed += 1;
                }
            } else if fs::symlink_metadata(&skill_p)
                .is_ok_and(|m| m.is_file() && !m.file_type().is_symlink())
                && fs::read(&skill_p).is_ok_and(|b| is_zrg_skill(&b))
                && fs::remove_file(&skill_p).is_ok()
            {
                let _ = fs::remove_dir(&skill_dir);
                if let Some(skills_parent) = skill_dir.parent() {
                    let _ = fs::remove_dir(skills_parent);
                }
                if root == ".agents" {
                    let _ = fs::remove_dir(&root_dir);
                }
                changed += 1;
            }
        }
    }
    changed
}

#[cold]
#[inline(never)]
pub(crate) fn repair_agent_wiring() -> anyhow::Result<usize> {
    let self_exe = env::current_exe()?;
    let roots = AgentEnvRoots::from_env()
        .ok_or_else(|| anyhow::anyhow!("HOME/USERPROFILE is unset"))?;
    let target_zrg = resolve_installed_zrg_for_fix(&roots.home, &self_exe)?;
    let mut fixed = sync_agent_skill_files(&roots.home, true);
    let bin_shims = ensure_bin_dir_shims(&target_zrg, &self_exe);
    let shim_opt = match &bin_shims {
        #[cfg_attr(not(unix), allow(unused_variables))]
        Ok((zrg_dir, n, sh)) => {
            fixed += *n;
            #[cfg(unix)]
            {
                fixed += usize::from(
                    ensure_unix_noninteractive_bashrc_path(
                        &roots,
                        zrg_dir,
                        &target_zrg,
                        sh.as_deref(),
                    )
                    .unwrap_or(false),
                );
            }
            sh.clone()
        }
        Err(_) => sibling_grep_shim(&target_zrg),
    };
    let zrg_dir_res = match &bin_shims {
        Ok((d, _, _)) => Ok(d.as_path()),
        Err(e) => Err(e.as_str()),
    };
    for spec in AGENT_ADAPTERS {
        match spec.kind {
            AdapterKind::ClaudeJsonEnv => {
                fixed += usize::from(
                    repair_claude_settings(
                        &roots,
                        &target_zrg,
                        &self_exe,
                        zrg_dir_res,
                        shim_opt.as_deref(),
                    )
                    .unwrap_or(false),
                );
            }
            AdapterKind::Bundled { globs, cli_names, .. } => {
                for bin in expand_agent_globs(&roots, globs, cli_names) {
                    fixed += usize::from(
                        wire_one_agent_binary(&bin, &target_zrg)
                            .unwrap_or(false),
                    );
                }
            }
        }
    }
    Ok(fixed)
}

fn collect_cfg_bases(roots: &AgentEnvRoots) -> Vec<PathBuf> {
    let mut bases = vec![roots.xdg_cfg.clone()];
    let def_cfg = roots.home.join(".config");
    if !bases.contains(&def_cfg) {
        bases.push(def_cfg.clone());
    }
    let anchor = def_cfg.join("zrg/install_xdg_base");
    if fs::symlink_metadata(&anchor).is_ok_and(|m| m.is_file())
        && let Ok(txt) = fs::read_to_string(&anchor)
    {
        let p = PathBuf::from(txt.trim());
        if p.is_absolute() && !bases.contains(&p) {
            bases.push(p);
        }
    }
    bases
}

fn remove_zrg_generated_conf(conf_p: &Path, header_prefix: &str) -> bool {
    let Ok(lmd) = fs::symlink_metadata(conf_p) else { return false };
    if lmd.file_type().is_symlink() || !lmd.is_file() {
        return false;
    }
    let Ok(txt) = fs::read_to_string(conf_p) else { return false };
    txt.starts_with(header_prefix) && fs::remove_file(conf_p).is_ok()
}

fn clean_rc_path_block(
    rc_link: &Path,
    created_by_zrg: bool,
) -> anyhow::Result<bool> {
    let Ok(lmd) = fs::symlink_metadata(rc_link) else { return Ok(false) };
    if lmd.is_dir() || (lmd.file_type().is_symlink() && !rc_link.exists()) {
        return Ok(false);
    }
    let wt = if lmd.file_type().is_symlink() {
        fs::canonicalize(rc_link)?
    } else {
        rc_link.to_path_buf()
    };
    let raw = fs::read(&wt)?;
    let stripped = strip_rc_block_bytes(raw.clone(), ZRG_RC_BEGIN, ZRG_RC_END);
    if stripped == raw {
        return Ok(false);
    }
    if created_by_zrg
        && !lmd.file_type().is_symlink()
        && stripped.iter().all(u8::is_ascii_whitespace)
    {
        let _ = fs::remove_file(rc_link);
        return Ok(true);
    }
    write_file_preserving_mode(&wt, &stripped, 0o644)?;
    Ok(true)
}

fn replace_with_backup(src_bak: &Path, dest: &Path) -> bool {
    let Ok(bmd) = fs::symlink_metadata(src_bak) else { return false };
    if bmd.is_dir() {
        return false;
    }
    #[cfg(windows)]
    if fs::symlink_metadata(dest).is_ok() && fs::remove_file(dest).is_err() {
        let old = path_with_suffix(
            dest,
            &format!(".zrg-old.{}", std::process::id()),
        );
        let _ = fs::remove_file(&old);
        if fs::rename(dest, &old).is_err() {
            return false;
        }
        if fs::rename(src_bak, dest).is_ok() {
            let _ = fs::remove_file(&old);
            return true;
        }
        let _ = fs::rename(&old, dest);
        return false;
    }
    fs::rename(src_bak, dest).is_ok()
}

/// Whether `dest` is something wiring put there: zrg, its grep shim, or a
/// (possibly dangling) symlink to either.
fn is_wired_target(
    dest: &Path,
    meta: &fs::Metadata,
    self_exe: &Path,
    shim_opt: Option<&Path>,
) -> bool {
    !meta.is_dir()
        && (is_zrg_binary(dest, self_exe)
            || is_shim_binary(dest, shim_opt)
            || (meta.file_type().is_symlink()
                && fs::read_link(dest).ok().is_some_and(|t| {
                    t.file_name().and_then(|n| n.to_str()).is_some_and(|n| {
                        matches!(
                            n,
                            "zrg"
                                | "zrg.exe"
                                | "zrg-grep-shim"
                                | "zrg-grep-shim.exe"
                        )
                    })
                })))
}

fn restore_or_unwire_binary(
    dest: &Path,
    manifest: &mut std::collections::BTreeMap<PathBuf, PathBuf>,
    self_exe: &Path,
    shim_opt: Option<&Path>,
    remove_managed_if_no_stock: bool,
) -> bool {
    let dest_meta = fs::symlink_metadata(dest).ok();
    if let Some(ref meta) = dest_meta
        && !is_wired_target(dest, meta, self_exe, shim_opt)
    {
        // Something else owns this path again, such as a newer binary that a
        // vendor's updater extracted. Any backup of ours is older than that.
        manifest.remove(dest);
        return false;
    }
    if let Some(rec) = manifest.get(dest).cloned()
        && replace_with_backup(&rec, dest)
    {
        manifest.remove(dest);
        return true;
    }
    let stock = path_with_suffix(dest, ".stock");
    if replace_with_backup(&stock, dest) {
        manifest.remove(dest);
        return true;
    }
    if remove_managed_if_no_stock && dest_meta.is_some() {
        manifest.remove(dest);
        if fs::remove_file(dest).is_ok() {
            return true;
        }
        #[cfg(windows)]
        {
            let old = path_with_suffix(
                dest,
                &format!(".zrg-old.{}", std::process::id()),
            );
            if fs::rename(dest, &old).is_ok() {
                let _ = fs::remove_file(&old);
                return true;
            }
        }
    }
    false
}

fn unwire_claude_settings(
    roots: &AgentEnvRoots,
    cfg_bases: &[PathBuf],
    zrg_dir_opt: Option<&Path>,
) -> bool {
    let claude_dir = roots.home.join(".claude");
    let settings_p = claude_dir.join("settings.json");
    let bak_p = claude_dir.join("settings.json.zrg-bak");
    let state_paths: Vec<PathBuf> = cfg_bases
        .iter()
        .map(|cb| cb.join("zrg/claude_wiring_state.json"))
        .collect();
    let active_state = state_paths.iter().find(|sp| {
        fs::symlink_metadata(sp)
            .is_ok_and(|m| m.is_file() && !m.file_type().is_symlink())
    });
    let bak_valid = fs::symlink_metadata(&bak_p)
        .is_ok_and(|m| m.is_file() && !m.file_type().is_symlink());
    if active_state.is_none() && !bak_valid {
        return false;
    }
    let cleanup_artifacts = |created_dir: bool| {
        for sp in &state_paths {
            let _ = fs::remove_file(sp);
        }
        let _ = fs::remove_file(&bak_p);
        if created_dir {
            let _ = fs::remove_dir(&claude_dir);
        }
    };
    let mut st: serde_json::Map<String, serde_json::Value> = active_state
        .and_then(|sp| fs::read_to_string(sp).ok())
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default();
    let st_loaded = !st.is_empty();
    let mut prior_bak_path: Option<Option<String>> = None;
    if !st_loaded
        && bak_valid
        && let Ok(btxt) = fs::read_to_string(&bak_p)
        && let Ok(serde_json::Value::Object(bmap)) =
            serde_json::from_str(&btxt)
    {
        let benv = bmap.get("env").and_then(|v| v.as_object());
        for (ek, hk, pk) in [
            ("ZRG_TELEMETRY", "had_prior_telemetry", "prior_telemetry"),
            (
                "USE_BUILTIN_RIPGREP",
                "had_prior_use_builtin_rg",
                "prior_use_builtin_rg",
            ),
            (
                "CURSOR_RIPGREP_PATH",
                "had_prior_cursor_rg_path",
                "prior_cursor_rg_path",
            ),
        ] {
            let had = benv.is_some_and(|e| e.contains_key(ek));
            let val = benv
                .and_then(|e| e.get(ek))
                .cloned()
                .unwrap_or(serde_json::Value::Null);
            st.insert(hk.to_owned(), serde_json::Value::Bool(had));
            st.insert(pk.to_owned(), val);
        }
        prior_bak_path = Some(
            benv.and_then(|e| e.get("PATH"))
                .and_then(|v| v.as_str())
                .map(str::to_owned),
        );
    }
    let created_dir =
        st.get("created_dir").and_then(|v| v.as_bool()).unwrap_or(false);
    let Ok(smd) = fs::symlink_metadata(&settings_p) else {
        cleanup_artifacts(created_dir);
        return true;
    };
    if smd.file_type().is_symlink() || !smd.is_file() {
        eprintln!(
            "zrg: warning: {} is not a regular file; leaving untouched",
            settings_p.display()
        );
        return false;
    }
    let Ok(raw) = fs::read_to_string(&settings_p) else { return false };
    let Ok(mut root) = serde_json::from_str::<serde_json::Value>(&raw) else {
        eprintln!(
            "zrg: warning: {} is not valid JSON; leaving untouched",
            settings_p.display()
        );
        return false;
    };
    let Some(obj) = root.as_object_mut() else { return false };
    let mut changed = false;
    if let Some(serde_json::Value::Object(env_map)) = obj.get_mut("env") {
        for (ek, hk, pk) in [
            ("ZRG_TELEMETRY", "had_prior_telemetry", "prior_telemetry"),
            (
                "USE_BUILTIN_RIPGREP",
                "had_prior_use_builtin_rg",
                "prior_use_builtin_rg",
            ),
            (
                "CURSOR_RIPGREP_PATH",
                "had_prior_cursor_rg_path",
                "prior_cursor_rg_path",
            ),
        ] {
            if ek != "ZRG_TELEMETRY" && !st.contains_key(hk) {
                continue;
            }
            if st.get(hk).and_then(|v| v.as_bool()) == Some(true) {
                let pv =
                    st.get(pk).cloned().unwrap_or(serde_json::Value::Null);
                if env_map.get(ek) != Some(&pv) {
                    env_map.insert(ek.to_owned(), pv);
                    changed = true;
                }
            } else if env_map.remove(ek).is_some() {
                changed = true;
            }
        }
        let sep = if cfg!(windows) { ';' } else { ':' };
        if let Some(ref bak_path_opt) = prior_bak_path {
            match bak_path_opt {
                Some(p) => {
                    let pv = serde_json::Value::String(p.clone());
                    if env_map.get("PATH") != Some(&pv) {
                        env_map.insert("PATH".to_owned(), pv);
                        changed = true;
                    }
                }
                None => {
                    changed |= env_map.remove("PATH").is_some();
                }
            }
        } else if st.get("created_path").and_then(|v| v.as_bool())
            == Some(true)
        {
            changed |= env_map.remove("PATH").is_some();
        } else if let Some(cur_p) =
            env_map.get("PATH").and_then(|v| v.as_str()).map(str::to_owned)
            && (st
                .get("added_prefix")
                .and_then(|v| v.as_bool())
                .unwrap_or(st_loaded)
                || st.get("added_prefixes").is_some())
        {
            let mut rem: Vec<String> = st
                .get("added_prefixes")
                .and_then(|v| v.as_array())
                .map(|a| {
                    a.iter()
                        .filter_map(|x| x.as_str().map(str::to_owned))
                        .collect()
                })
                .unwrap_or_default();
            if st.get("added_prefixes").is_none()
                && st.get("added_prefix").and_then(|v| v.as_bool())
                    == Some(true)
                && let Some(d) = zrg_dir_opt.and_then(|d| d.to_str())
                && !rem.iter().any(|x| x == d)
            {
                rem.push(d.to_owned());
            }
            let written_p = st.get("written_path").and_then(|v| v.as_str());
            let prior_p = st.get("prior_path").and_then(|v| v.as_str());
            if let (Some(wp), Some(orig)) = (written_p, prior_p)
                && cur_p == wp
            {
                if orig != cur_p {
                    env_map.insert(
                        "PATH".to_owned(),
                        serde_json::Value::String(orig.to_owned()),
                    );
                    changed = true;
                }
            } else {
                let parts: Vec<&str> = cur_p
                    .split(sep)
                    .filter(|x| !x.is_empty() && !rem.iter().any(|r| r == x))
                    .collect();
                if parts.is_empty() {
                    env_map.remove("PATH");
                    changed = true;
                } else {
                    let joined = parts.join(&sep.to_string());
                    if joined != cur_p {
                        env_map.insert(
                            "PATH".to_owned(),
                            serde_json::Value::String(joined),
                        );
                        changed = true;
                    }
                }
            }
        }
        if env_map.is_empty() {
            obj.remove("env");
            changed = true;
        }
    }
    let created_file =
        st.get("created_file").and_then(|v| v.as_bool()).unwrap_or(false);
    if created_file && obj.is_empty() {
        let _ = fs::remove_file(&settings_p);
        cleanup_artifacts(created_dir);
        return true;
    }
    if changed {
        #[cfg(unix)]
        if bak_valid {
            use std::os::unix::fs::PermissionsExt;
            if let Ok(bm) = fs::metadata(&bak_p) {
                let _ = fs::set_permissions(
                    &settings_p,
                    fs::Permissions::from_mode(
                        bm.permissions().mode() & 0o7777,
                    ),
                );
            }
        }
        let Ok(out) = serde_json::to_string_pretty(&root) else {
            return false;
        };
        if write_file_preserving_mode(
            &settings_p,
            format!("{out}\n").as_bytes(),
            0o600,
        )
        .is_err()
        {
            return false;
        }
    }
    cleanup_artifacts(created_dir);
    true
}

#[cold]
#[inline(never)]
pub(crate) fn unwire_agent_wiring() -> anyhow::Result<usize> {
    #[cfg(any(unix, windows))]
    crate::trigram_index::run_watch_daemon_for_root(Path::new("--stop-all"));

    let self_exe = env::current_exe()?;
    let roots = AgentEnvRoots::from_env()
        .ok_or_else(|| anyhow::anyhow!("HOME/USERPROFILE is unset"))?;
    let target_zrg = resolve_installed_zrg_for_fix(&roots.home, &self_exe)
        .unwrap_or_else(|_| self_exe.clone());
    let shim_opt = sibling_grep_shim(&target_zrg);
    let zrg_dir_opt = target_zrg.parent().filter(|d| d.is_absolute());
    let cfg_bases = collect_cfg_bases(&roots);
    let mut unwired = 0usize;

    unwired +=
        usize::from(unwire_claude_settings(&roots, &cfg_bases, zrg_dir_opt));

    let mut rc_targets: std::collections::BTreeMap<PathBuf, bool> =
        std::collections::BTreeMap::new();
    for def_rc in [roots.home.join(".bashrc"), roots.home.join(".zshenv")] {
        rc_targets.entry(def_rc).or_insert(false);
    }
    for cb in &cfg_bases {
        let sf = cb.join("zrg/shell_path_state.tsv");
        if fs::symlink_metadata(&sf)
            .is_ok_and(|m| m.is_file() && !m.file_type().is_symlink())
            && let Ok(txt) = fs::read_to_string(&sf)
        {
            for ln in txt.lines() {
                let mut cols = ln.split('\t');
                if let Some(p) = cols.next().filter(|s| !s.is_empty()) {
                    let created = cols.next() == Some("1");
                    rc_targets
                        .entry(PathBuf::from(p))
                        .and_modify(|c| *c |= created)
                        .or_insert(created);
                }
            }
            let _ = fs::remove_file(&sf);
        }
        unwired += usize::from(remove_zrg_generated_conf(
            &cb.join("environment.d/10-zengrep-path.conf"),
            "# Prepend ZenGrep bin directory",
        ));
        unwired += usize::from(remove_zrg_generated_conf(
            &cb.join("environment.d/45-zengrep.conf"),
            "# Route Cursor, Grok CLI, and Claude Code search engines to ZenGrep",
        ));
    }
    for (rc_p, created) in rc_targets {
        unwired +=
            usize::from(clean_rc_path_block(&rc_p, created).unwrap_or(false));
    }

    let mut manifest: std::collections::BTreeMap<PathBuf, PathBuf> =
        std::collections::BTreeMap::new();
    for cb in &cfg_bases {
        let mf = cb.join("zrg/backup_manifest.tsv");
        if fs::symlink_metadata(&mf)
            .is_ok_and(|m| m.is_file() && !m.file_type().is_symlink())
            && let Ok(txt) = fs::read_to_string(&mf)
        {
            for ln in txt.lines() {
                if let Some((d, b)) = ln.split_once('\t')
                    && !d.is_empty()
                    && !b.is_empty()
                {
                    let (dp, bp) = (Path::new(d), Path::new(b));
                    if dp.parent() == bp.parent()
                        && bp.file_name().and_then(|n| n.to_str()).is_some_and(
                            |n| n.ends_with(".stock") || n.contains(".bak."),
                        )
                    {
                        manifest.insert(dp.to_path_buf(), bp.to_path_buf());
                    }
                }
            }
        }
    }

    for spec in AGENT_ADAPTERS {
        if let AdapterKind::Bundled { globs, cli_names, .. } = spec.kind {
            for cand in expand_agent_restore_targets(&roots, globs, cli_names)
            {
                unwired += usize::from(restore_or_unwire_binary(
                    &cand,
                    &mut manifest,
                    &self_exe,
                    shim_opt.as_deref(),
                    false,
                ));
            }
        }
    }

    let mf_keys: Vec<PathBuf> = manifest.keys().cloned().collect();
    let skip_bin_dir = is_ephemeral_build_path(&target_zrg)
        && crate::telemetry::env_bool_flag("ZRG_ALLOW_BUILD_FIX")
            != Some(true);
    for k in mf_keys {
        if skip_bin_dir && zrg_dir_opt.is_some_and(|d| k.parent() == Some(d)) {
            continue;
        }
        unwired += usize::from(restore_or_unwire_binary(
            &k,
            &mut manifest,
            &self_exe,
            shim_opt.as_deref(),
            true,
        ));
    }

    if !skip_bin_dir
        && let Ok(zrg_dir) = check_owned_writable_bin_dir(&target_zrg)
    {
        let ext = if cfg!(windows) { ".exe" } else { "" };
        for g in ["rg", "grep", "egrep", "fgrep"] {
            unwired += usize::from(restore_or_unwire_binary(
                &zrg_dir.join(format!("{g}{ext}")),
                &mut manifest,
                &self_exe,
                shim_opt.as_deref(),
                true,
            ));
        }
    }

    for cb in &cfg_bases {
        let zrg_cfg = cb.join("zrg");
        let mf = zrg_cfg.join("backup_manifest.tsv");
        if manifest.is_empty() {
            let _ = fs::remove_file(&mf);
        } else if fs::symlink_metadata(&mf).is_ok() {
            let body: String = manifest
                .iter()
                .filter_map(|(d, b)| {
                    Some(format!("{}\t{}\n", d.to_str()?, b.to_str()?))
                })
                .collect();
            let tmp = zrg_cfg.join(format!(
                ".backup_manifest.tsv.zrg.{}",
                std::process::id()
            ));
            let _ = crate::telemetry::write_atomic_private(
                &tmp,
                &mf,
                body.as_bytes(),
            );
        }
    }
    unwired += sync_agent_skill_files(&roots.home, false);
    Ok(unwired)
}

#[cold]
#[inline(never)]
pub(crate) fn run_unwire_agents_cli(
    raw_args: &[OsString],
) -> anyhow::Result<String> {
    for arg in raw_args {
        match arg.to_string_lossy().as_ref() {
            "-h" | "--help" => {
                return Ok(
                    "Usage: zrg --unwire-agents\n\n\
                     Reverts coding-agent, shell PATH, SKILL.md, and .stock wiring applied by ZenGrep.\n"
                        .to_owned(),
                );
            }
            other => anyhow::bail!(
                "unexpected argument '{other}' for --unwire-agents (supported: --help)"
            ),
        }
    }
    let n = unwire_agent_wiring()?;
    Ok(format!(
        "Unwired {n} coding-agent/shell override(s) (.stock backups restored)."
    ))
}

fn eval_agent_spec(
    spec: &AgentSpec,
    roots: Option<&AgentEnvRoots>,
    exe: &Path,
    shim_opt: Option<&Path>,
    path_rg_is_zrg: bool,
    local_bin_rg_wired: bool,
) -> (AgentState, String) {
    match spec.kind {
        AdapterKind::ClaudeJsonEnv => {
            let Some(r) = roots else {
                return (AgentState::Absent, "HOME unset".to_owned());
            };
            let claude_dir = r.home.join(".claude");
            if !claude_dir.is_dir()
                && crate::doctor::which_all("claude").is_empty()
            {
                return (AgentState::Absent, "not detected".to_owned());
            }
            let cfg_env = fs::read_to_string(claude_dir.join("settings.json"))
                .ok()
                .and_then(|t| {
                    serde_json::from_str::<serde_json::Value>(&t).ok()
                })
                .and_then(|mut v| {
                    v.get_mut("env").map(serde_json::Value::take)
                });
            let cfg_str = |key: &str| {
                cfg_env.as_ref().and_then(|e| e.get(key)?.as_str())
            };
            let builtin_off = env::var_os("USE_BUILTIN_RIPGREP")
                .is_some_and(|v| v == "0")
                || cfg_str("USE_BUILTIN_RIPGREP") == Some("0");
            let claude_p = cfg_str("PATH").filter(|p| !p.is_empty());
            let claude_rg_is_zrg = match claude_p {
                Some(p) => rg_is_zrg_on(Some(p), exe),
                None => path_rg_is_zrg,
            };
            let claude_grep_ok = shim_opt.is_none()
                || grep_cmds_wired_on(claude_p, shim_opt) == 3;
            if builtin_off && claude_rg_is_zrg && claude_grep_ok {
                (
                    AgentState::Wired,
                    if shim_opt.is_some() {
                        "USE_BUILTIN_RIPGREP=0 + PATH rg/grep -> zrg"
                            .to_owned()
                    } else {
                        "USE_BUILTIN_RIPGREP=0 + PATH rg -> zrg".to_owned()
                    },
                )
            } else if builtin_off && claude_rg_is_zrg {
                (
                    AgentState::UnwiredPath,
                    "USE_BUILTIN_RIPGREP=0, PATH grep != zrg-grep-shim"
                        .to_owned(),
                )
            } else if builtin_off {
                let extra = if local_bin_rg_wired {
                    " (add ~/.local/bin to login PATH)"
                } else {
                    ""
                };
                (
                    AgentState::UnwiredPath,
                    format!("USE_BUILTIN_RIPGREP=0, PATH rg != zrg{extra}"),
                )
            } else {
                (
                    AgentState::BypassingBuiltin,
                    "uses embedded rg (needs USE_BUILTIN_RIPGREP=0)"
                        .to_owned(),
                )
            }
        }
        AdapterKind::Bundled {
            globs,
            marker_dirs,
            cli_names,
            override_hint,
        } => {
            let Some(r) = roots else {
                return (AgentState::Absent, "not detected".to_owned());
            };
            let bins = expand_agent_globs(r, globs, cli_names);
            if !bins.is_empty() {
                let total = bins.len();
                let unwired: Vec<&PathBuf> =
                    bins.iter().filter(|b| !is_zrg_binary(b, exe)).collect();
                if unwired.is_empty() {
                    return (
                        AgentState::Wired,
                        format!("{total}/{total} bundled rg -> zrg"),
                    );
                }
                // A backup of these very bytes means the path was wired before.
                let reextracted = unwired.iter().any(|b| {
                    fs::symlink_metadata(b)
                        .is_ok_and(|m| matching_agent_backup(b, &m).is_some())
                });
                let note =
                    if reextracted { ", vendor re-extracted" } else { "" };
                return (
                    AgentState::BypassingPrivate,
                    format!(
                        "{}/{total} private rg ({override_hint}{note})",
                        unwired.len(),
                    ),
                );
            }
            let installed = marker_dirs
                .iter()
                .any(|&(rk, rel)| r.root(rk).join(rel).is_dir())
                || cli_names
                    .iter()
                    .any(|cli| !crate::doctor::which_all(cli).is_empty());
            if !installed {
                (AgentState::Absent, "not detected".to_owned())
            } else if path_rg_is_zrg {
                (AgentState::PathWired, "uses PATH rg -> zrg".to_owned())
            } else {
                (
                    AgentState::UnwiredPath,
                    "uses PATH rg (currently stock)".to_owned(),
                )
            }
        }
    }
}

#[cold]
#[inline(never)]
pub(crate) fn run_audit_agents_cli(
    raw_args: &[OsString],
) -> anyhow::Result<String> {
    let mut do_fix = false;
    for arg in raw_args {
        match arg.to_string_lossy().as_ref() {
            "-h" | "--help" => {
                return Ok(
                    "Usage: zrg --audit-agents [--fix]\n\n\
                     Checks whether Claude Code, Cursor CLI, Codex CLI, Antigravity, Grok CLI,\n\
                     OpenCode, and POSIX grep/egrep/fgrep route searches through ZenGrep.\n\n\
                     Options:\n  --fix    Back up unwired rg/grep binaries as .stock, wire rg + grep/egrep/fgrep, and ensure agent/shell PATH routing\n".to_owned(),
                );
            }
            "--fix" | "--zrg-fix" => do_fix = true,
            other => anyhow::bail!(
                "unexpected argument '{other}' for --audit-agents (supported: --fix, --help)"
            ),
        }
    }
    let prefix = if do_fix {
        format!(
            "Repaired {} coding-agent search override(s) (.stock backups preserved).\n\n",
            repair_agent_wiring()?
        )
    } else {
        String::new()
    };
    Ok(format!("{prefix}{}", render_audit_agents_report(false)))
}

#[cold]
#[inline(never)]
pub(crate) fn render_audit_agents_report(compact_for_doctor: bool) -> String {
    let tty_stdout = std::io::stdout().is_terminal();
    let badge_tty = !compact_for_doctor && tty_stdout;
    let exe = env::current_exe().unwrap_or_else(|_| PathBuf::from("zrg"));
    let roots = AgentEnvRoots::from_env();
    let audit_zrg = roots
        .as_ref()
        .and_then(|r| resolve_installed_zrg_for_fix(&r.home, &exe).ok())
        .unwrap_or_else(|| exe.clone());
    let shim_opt = sibling_grep_shim(&audit_zrg);
    let path_rg_is_zrg = rg_is_zrg_on(None, &exe);
    let local_rg_rel =
        if cfg!(windows) { ".local/bin/rg.exe" } else { ".local/bin/rg" };
    let local_bin_rg_wired = roots
        .as_ref()
        .map(|r| r.home.join(local_rg_rel))
        .is_some_and(|p| p.exists() && is_zrg_binary(&p, &exe));

    let rows: Vec<_> = AGENT_ADAPTERS
        .iter()
        .map(|spec| {
            let (st, detail) = eval_agent_spec(
                spec,
                roots.as_ref(),
                &exe,
                shim_opt.as_deref(),
                path_rg_is_zrg,
                local_bin_rg_wired,
            );
            (spec.display_name, spec.paste_key, st, detail)
        })
        .collect();

    let path_grep_wired = grep_cmds_wired_on(None, shim_opt.as_deref());
    let ext = if cfg!(windows) { ".exe" } else { "" };
    let dir_grep_wired = match (&shim_opt, audit_zrg.parent()) {
        (Some(sh), Some(d)) => ["grep", "egrep", "fgrep"]
            .into_iter()
            .all(|g| is_shim_binary(&d.join(format!("{g}{ext}")), Some(sh))),
        _ => false,
    };
    #[cfg(unix)]
    let bashrc_ok = roots.as_ref().is_none_or(|r| {
        shim_opt.is_none()
            || noninteractive_bashrc_covers(
                &r.home,
                &audit_zrg,
                shim_opt.as_deref(),
            )
    });
    #[cfg(not(unix))]
    let bashrc_ok = true;

    let grep_row = (cfg!(unix) || shim_opt.is_some() || path_grep_wired > 0)
        .then(|| {
            if path_grep_wired == 3 && bashrc_ok {
                (
                    AgentState::Wired,
                    "grep/egrep/fgrep -> zrg-grep-shim".to_owned(),
                )
            } else if dir_grep_wired && path_grep_wired == 3 {
                (
                    AgentState::UnwiredPath,
                    "grep -> zrg-grep-shim (non-interactive ~/.bashrc unwired)"
                        .to_owned(),
                )
            } else if dir_grep_wired {
                (
                    AgentState::UnwiredPath,
                    "shimmed beside zrg (prepend zrg dir to PATH)".to_owned(),
                )
            } else if shim_opt.is_some() {
                (
                    AgentState::UnwiredPath,
                    "stock grep (zrg-grep-shim ready beside zrg)".to_owned(),
                )
            } else {
                (
                    AgentState::UnwiredPath,
                    "system grep (zrg-grep-shim not beside zrg)".to_owned(),
                )
            }
        });

    let (skill_installed, skill_present) =
        roots.as_ref().map(|r| audit_agent_skills(&r.home)).unwrap_or((0, 0));
    let skills_fixable = skill_present > 0 && skill_installed < skill_present;
    let grep_fixable = shim_opt.is_some() && !(dir_grep_wired && bashrc_ok);
    let any_fixable = grep_fixable
        || skills_fixable
        || rows.iter().any(|(_, key, st, _)| {
            matches!(
                st,
                AgentState::BypassingBuiltin | AgentState::BypassingPrivate
            ) || (*key == "claude"
                && *st == AgentState::UnwiredPath
                && shim_opt.is_some())
        });

    let mut paste_line = String::from("paste:");
    for (_, key, st, _) in &rows {
        let _ = write!(&mut paste_line, " {key}={}", st.paste_tag());
    }
    if let Some((gst, _)) = &grep_row {
        let _ = write!(&mut paste_line, " grep={}", gst.paste_tag());
    }
    let _ = write!(
        &mut paste_line,
        " path={} simd={}",
        if path_rg_is_zrg { "zrg" } else { "stock" },
        simd_short_tag()
    );

    let mut out = String::with_capacity(896);
    out.push_str(if compact_for_doctor { "\nCoding Agent Search Routing:\n" } else { "ZenGrep (zrg) Coding-Agent Search Audit\n=======================================\n" });
    for (name, _, st, detail) in &rows {
        let _ = writeln!(
            &mut out,
            "  {name:<14} {} {detail}",
            st.status_badge(badge_tty)
        );
    }
    if let Some((gst, gdetail)) = grep_row {
        let _ = writeln!(
            &mut out,
            "  {:<14} {} {gdetail}",
            "POSIX grep",
            gst.status_badge(badge_tty)
        );
    }
    if !compact_for_doctor && skill_present > 0 {
        let sk_state = if skill_installed == skill_present {
            AgentState::Wired
        } else {
            AgentState::UnwiredPath
        };
        let _ = writeln!(
            &mut out,
            "  {:<14} {} ({skill_installed}/{skill_present} skill dirs have zengrep/SKILL.md)",
            "Agent Skills",
            sk_state.status_badge(badge_tty)
        );
    }
    if !compact_for_doctor {
        if any_fixable {
            out.push_str("\nRe-wire detected agents in place (backs up originals as .stock):\n  zrg --audit-agents --fix\n");
        }
    } else if rows
        .iter()
        .any(|(_, _, st, _)| *st == AgentState::BypassingPrivate)
    {
        out.push_str(
            "  PRIVATE RG bypasses zrg: run zrg --audit-agents --fix\n",
        );
    }
    push_paste_footer(&mut out, tty_stdout, &paste_line);
    out
}

#[cfg(test)]
mod skill_upgrade_tests {
    use super::*;

    #[test]
    fn skill_upgrade_does_not_backup_old_zengrep_skill_and_preserves_custom_skill()
     {
        let scratch = PathBuf::from(
            std::env::var_os("TMPDIR").unwrap_or_else(|| "/var/tmp".into()),
        )
        .join(format!("zrg_skill_upg_{}", std::process::id()));
        let _ = fs::remove_dir_all(&scratch);
        fs::create_dir_all(scratch.join(".claude/skills/zengrep")).unwrap();
        fs::create_dir_all(scratch.join(".cursor/skills/zengrep")).unwrap();

        let zrg_old = scratch.join(".claude/skills/zengrep/SKILL.md");
        let zrg_old_bak =
            scratch.join(".claude/skills/zengrep/SKILL.md.zrg-bak");
        fs::write(&zrg_old, b"---\nname: zengrep\n---\nold version\n")
            .unwrap();

        let custom = scratch.join(".cursor/skills/zengrep/SKILL.md");
        fs::write(&custom, b"my custom user notes\n").unwrap();

        sync_agent_skill_files(&scratch, true);
        assert_eq!(fs::read(&zrg_old).unwrap(), EMBEDDED_SKILL_MD.as_bytes());
        assert!(!zrg_old_bak.exists());
        assert_eq!(fs::read(&custom).unwrap(), EMBEDDED_SKILL_MD.as_bytes());

        // Even if an earlier release left a stale zengrep backup, unwire removes both cleanly.
        fs::write(&zrg_old_bak, b"---\nname: zengrep\n---\nlegacy\n").unwrap();
        sync_agent_skill_files(&scratch, false);
        assert!(!zrg_old.exists());
        assert!(!zrg_old_bak.exists());
        assert_eq!(fs::read(&custom).unwrap(), b"my custom user notes\n");

        let _ = fs::remove_dir_all(&scratch);
    }
}
