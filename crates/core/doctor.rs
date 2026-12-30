/*!
Self-contained environment, SIMD tier, live bandwidth probe, PATH/shim, and
cache health check (`zrg --doctor` / `zrg --zrg-doctor`).
*/

use std::{
    env,
    fmt::Write as _,
    path::{Path, PathBuf},
    time::Instant,
};

pub(crate) fn which_all(bin_name: &str) -> Vec<PathBuf> {
    env::var_os("PATH")
        .map_or_else(Vec::new, |path_os| which_all_in(&path_os, bin_name))
}

fn is_executable_file(p: &Path) -> bool {
    let Ok(m) = std::fs::metadata(p) else { return false };
    if !m.is_file() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        m.permissions().mode() & 0o111 != 0
    }
    #[cfg(not(unix))]
    {
        true
    }
}

/// Like [`which_all`], but searches the given `PATH`-style list.
pub(crate) fn which_all_in(
    path_os: &std::ffi::OsStr,
    bin_name: &str,
) -> Vec<PathBuf> {
    let mut out = Vec::new();
    #[cfg(windows)]
    let exts: Vec<String> = if Path::new(bin_name).extension().is_some() {
        vec![String::new()]
    } else {
        let mut v: Vec<String> = env::var("PATHEXT")
            .unwrap_or_else(|_| ".EXE;.CMD;.BAT;.COM".to_string())
            .split(';')
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
            .collect();
        v.push(String::new());
        v
    };
    for dir in env::split_paths(path_os).filter(|d| d.is_absolute()) {
        #[cfg(windows)]
        {
            for ext in &exts {
                let cand = dir.join(format!("{bin_name}{ext}"));
                if is_executable_file(&cand) {
                    out.push(cand);
                    break;
                }
            }
        }
        #[cfg(not(windows))]
        {
            let cand = dir.join(bin_name);
            if is_executable_file(&cand) {
                out.push(cand);
            }
        }
    }
    out
}

fn contains_any_marker(cand: &Path, needles: &[&[u8]]) -> bool {
    crate::proc_shared::scan_file_markers(
        cand,
        needles,
        64 << 20,
        Some(64 << 20),
        0xff,
        0,
        0,
    ) != 0
}

pub(crate) fn contains_shim_marker(cand: &Path) -> bool {
    const MASKED: [u8; 31] = [
        0x00, 0x08, 0x1d, 0x05, 0x1d, 0x08, 0x1f, 0x0a, 0x05, 0x09, 0x12,
        0x13, 0x17, 0x05, 0x18, 0x13, 0x14, 0x1b, 0x08, 0x03, 0x05, 0x17,
        0x1b, 0x08, 0x11, 0x1f, 0x08, 0x05, 0x0c, 0x6a, 0x6b,
    ]; // b"ZRG_GREP_SHIM_BINARY_MARKER_V01" ^ 0x5a
    let mut needle = [0u8; 31];
    for (dst, &b) in needle.iter_mut().zip(std::hint::black_box(&MASKED)) {
        *dst = b ^ std::hint::black_box(0x5au8);
    }
    contains_any_marker(cand, &[&needle])
}

pub(crate) fn contains_zengrep_marker(cand: &Path) -> bool {
    contains_any_marker(
        cand,
        &[
            b"ZRG_CORE_RELEASE_BINARY_MKR_V01",
            b"ZenGrep (zrg) Doctor Report",
            b"ZRG_MANAGED_WRAPPER",
        ],
    )
}

fn measure_4mib_probe_gib_s() -> f64 {
    use grep::matcher::Matcher;
    let sample_line = b"2026-12-16T00:12:44.918Z INFO  worker_pool::dispatch \
        shard=14 conn=88219 latency_us=412 status=200 path=/v1/query/items\n";
    let target_len = 4 << 20;
    let mut buf = sample_line.repeat(target_len / sample_line.len() + 1);
    buf.truncate(target_len);
    let pat = "(?:fatal_err|panic_halt|segfault_core|corrupt_hdr|\
               deadlock_wait|oom_killer|stack_ovf|bus_fault)";
    let Ok(matcher) = grep::regex::RegexMatcherBuilder::new()
        .line_terminator(Some(b'\n'))
        .dot_matches_new_line(false)
        .case_insensitive(true)
        .build(pat)
    else {
        return 0.0;
    };
    let _ = matcher.find_candidate_line(&buf);
    let t0 = Instant::now();
    for _ in 0..8u32 {
        let _ = std::hint::black_box(
            matcher.find_candidate_line(std::hint::black_box(&buf)),
        );
    }
    ((buf.len() as f64) * 8.0)
        / t0.elapsed().as_secs_f64().max(1e-9)
        / ((1u64 << 30) as f64)
}

#[cfg(unix)]
pub(crate) fn same_inode(a: &Path, b: &Path) -> bool {
    use std::os::unix::fs::MetadataExt;
    let (Ok(ma), Ok(mb)) = (std::fs::metadata(a), std::fs::metadata(b)) else {
        return false;
    };
    ma.dev() == mb.dev() && ma.ino() == mb.ino()
}

#[cfg(not(unix))]
pub(crate) fn same_inode(a: &Path, b: &Path) -> bool {
    matches!(
        (std::fs::canonicalize(a), std::fs::canonicalize(b)),
        (Ok(ca), Ok(cb)) if ca == cb
    )
}

#[cfg(test)]
mod tests {
    use super::{redact_umbrella_str, same_inode};
    use std::path::Path;

    #[test]
    fn doctor_redaction_inode_and_executable_lookup() {
        assert!(!same_inode(
            Path::new("/nonexistent/zrg_missing_a_99182"),
            Path::new("/nonexistent/zrg_missing_b_99182"),
        ));
        assert_eq!(
            redact_umbrella_str("/Users/alice/.cache/zrg"),
            "/Users/<user>/.cache/zrg"
        );
        assert_eq!(
            redact_umbrella_str(r"C:\Users\Alice\AppData\Local"),
            r"C:\Users\<user>\AppData\Local"
        );
        assert_eq!(redact_umbrella_str(r"c:\users\bob"), r"c:\users\<user>");

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let dir = crate::proc_shared::safe_scratch_parent()
                .join(format!("zrg_which_exec_{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).unwrap();
            let f = dir.join("rg");
            std::fs::write(&f, b"#!/bin/sh\n").unwrap();
            std::fs::set_permissions(
                &f,
                std::fs::Permissions::from_mode(0o644),
            )
            .unwrap();
            assert!(super::which_all_in(dir.as_os_str(), "rg").is_empty());
            std::fs::set_permissions(
                &f,
                std::fs::Permissions::from_mode(0o755),
            )
            .unwrap();
            assert_eq!(super::which_all_in(dir.as_os_str(), "rg").len(), 1);
            let _ = std::fs::remove_dir_all(&dir);
        }
    }
}

pub(crate) fn redact_home_path(p: &Path) -> String {
    redact_home_str(&p.to_string_lossy())
}

fn strip_path_prefix_os<'a>(s: &'a str, pfx: &str) -> Option<&'a str> {
    if cfg!(windows) {
        if s.len() >= pfx.len()
            && s.is_char_boundary(pfx.len())
            && s[..pfx.len()].eq_ignore_ascii_case(pfx)
        {
            return Some(&s[pfx.len()..]);
        }
        None
    } else {
        s.strip_prefix(pfx)
    }
}

fn home_redact_prefixes() -> &'static [String] {
    static PREFIXES: std::sync::OnceLock<Box<[String]>> =
        std::sync::OnceLock::new();
    PREFIXES.get_or_init(|| {
        let mut out = Vec::with_capacity(2);
        if let Some(home) = crate::telemetry::user_home_dir() {
            if let Ok(canon) = std::fs::canonicalize(&home) {
                let cs = canon
                    .to_string_lossy()
                    .trim_end_matches(['/', '\\'])
                    .to_owned();
                if !cs.is_empty() {
                    out.push(cs);
                }
            }
            let hs = home
                .to_string_lossy()
                .trim_end_matches(['/', '\\'])
                .to_owned();
            if !hs.is_empty() && !out.iter().any(|p| p == &hs) {
                out.push(hs);
            }
            out.sort_by_key(|b| std::cmp::Reverse(b.len()));
        }
        out.into_boxed_slice()
    })
}

fn redact_home_str(s: &str) -> String {
    let s_trimmed = s.trim_end_matches(['/', '\\']);
    for hs in home_redact_prefixes() {
        if (cfg!(windows) && s_trimmed.eq_ignore_ascii_case(hs))
            || s_trimmed == hs
        {
            return "~".to_owned();
        }
        if let Some(rest) =
            strip_path_prefix_os(s, hs).filter(|r| r.starts_with(['/', '\\']))
        {
            return format!(
                "~{}",
                crate::messages::sanitize_display_str(rest)
            );
        }
    }
    crate::messages::sanitize_display_str(s)
}

fn redact_umbrella_str(s: &str) -> String {
    let home_redacted = redact_home_str(s);
    for prefix in ["/run/media/", "/media/"] {
        if home_redacted.strip_prefix(prefix).is_some_and(|r| !r.is_empty()) {
            return format!("{prefix}<user>/*");
        }
    }
    let bytes = home_redacted.as_bytes();
    if bytes.len() > 9
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && matches!(bytes[2], b'\\' | b'/')
        && home_redacted.is_char_boundary(8)
        && home_redacted[3..8].eq_ignore_ascii_case("users")
        && matches!(bytes[8], b'\\' | b'/')
    {
        let pfx = &home_redacted[..9];
        let rest = &home_redacted[9..];
        if !rest.is_empty() {
            let tail = rest.find(['/', '\\']).map_or("", |idx| &rest[idx..]);
            return format!("{pfx}<user>{tail}");
        }
    }
    for prefix in ["/Users/", "/home/"] {
        if let Some(rest) =
            home_redacted.strip_prefix(prefix).filter(|r| !r.is_empty())
        {
            let tail = rest.find('/').map_or("", |idx| &rest[idx..]);
            return format!("{prefix}<user>{tail}");
        }
    }
    home_redacted
}

#[cold]
#[inline(never)]
pub(crate) fn render_doctor_report() -> anyhow::Result<String> {
    let exe = env::current_exe().unwrap_or_else(|_| PathBuf::from("zrg"));
    let cpus = ignore::types::available_parallelism();
    let simd_tier = grep::regex::active_simd_tier_label();
    let probe_gib_s = measure_4mib_probe_gib_s();

    let zrg_hits = which_all("zrg");
    let rg_hits = which_all("rg");
    let grep_hits = which_all("grep");
    let sp = redact_home_path;

    let rg_status = match rg_hits.first() {
        Some(p) if same_inode(p, &exe) => {
            format!("wired to ZenGrep ({})", sp(p))
        }
        Some(p) if contains_zengrep_marker(p) => {
            format!("wired to ZenGrep ({}, distinct build)", sp(p))
        }
        Some(p) => format!("stock/other binary ({})", sp(p)),
        None => "not found on PATH".to_owned(),
    };

    let grep_status = match grep_hits.first() {
        None => "not found on PATH".to_owned(),
        Some(first) if contains_shim_marker(first) => {
            match grep_hits
                .iter()
                .skip(1)
                .find(|p| !same_inode(p, first) && !contains_shim_marker(p))
            {
                Some(sys_grep) => format!(
                    "shim={} (distinct fallback={} -> inode+marker loop-safe)",
                    sp(first),
                    sp(sys_grep)
                ),
                None => {
                    format!(
                        "shim={} (WARNING: no non-shim system grep found on PATH)",
                        sp(first)
                    )
                }
            }
        }
        Some(first) => {
            format!("system binary ({}, shim not active on PATH)", sp(first))
        }
    };

    let telem_str = if crate::telemetry::is_telemetry_configured() {
        format!(
            "enabled (lockless local TSV: {})",
            sp(&crate::telemetry::telemetry_file_path())
        )
    } else {
        "disabled by default (opt in via ZRG_TELEMETRY=1 or ~/.config/zrg/telemetry)".to_owned()
    };

    let umbrellas = crate::safety_guard::protected_umbrella_dirs();
    let mut disp_umbrellas = Vec::with_capacity(umbrellas.len());
    for u in &umbrellas {
        let r = redact_umbrella_str(u);
        if !disp_umbrellas.contains(&r) {
            disp_umbrellas.push(r);
        }
    }

    let idx_summary = crate::trigram_index::doctor_status_report(
        env::current_dir().ok().as_deref(),
    )?;
    let pcre2_str = if cfg!(feature = "pcre2") {
        "enabled (+pcre2 compiled in)"
    } else {
        "disabled (built without pcre2 feature)"
    };
    #[cfg(unix)]
    let cache_perm_str = {
        use std::os::unix::fs::MetadataExt;
        let cdir = crate::trigram_index::cache_dir();
        let disp = sp(&cdir);
        match std::fs::symlink_metadata(&cdir) {
            Ok(md) if md.is_dir() => {
                let own = if md.uid() == unsafe { libc::geteuid() } {
                    "owner-verified"
                } else {
                    "WARNING: foreign owner"
                };
                format!("0{:03o} ({own}, {disp})", md.mode() & 0o7777)
            }
            Ok(_) => format!("WARNING: non-directory at {disp}"),
            Err(_) => format!(
                "not yet initialized (creates 0700 on first index at {disp})"
            ),
        }
    };
    #[cfg(not(any(unix, windows)))]
    let cache_perm_str = "unavailable (Unix/Windows-only catalog)".to_owned();
    #[cfg(windows)]
    let cache_perm_str = {
        let cdir = crate::trigram_index::cache_dir();
        let disp = sp(&cdir);
        if cdir.is_dir() {
            format!("active ({disp})")
        } else {
            format!("not yet initialized (creates on first index at {disp})")
        }
    };

    let mut out = String::with_capacity(1024);
    let _ = write!(
        out,
        "ZenGrep (zrg) Doctor Report\n\
         ===========================\n\
         Binary:            {}\n\
         Host logical CPUs: {cpus} ({}/{})\n\
         Active SIMD tier:  {simd_tier}\n\
         PCRE2 engine:      {pcre2_str}\n\
         Live 4 MiB probe:  {probe_gib_s:.2} GiB/s (1 core, 8-branch case-insensitive)\n\
         PATH zrg:          {}\n\
         PATH rg:           {rg_status}\n\
         PATH grep:         {grep_status}\n\
         Cache permissions: {cache_perm_str}\n\
         Telemetry:         {telem_str}\n\
         Auto-update:       {}\n\
         Safety guard:      {} protected umbrella roots ({})\n\n\
         Index Cache Status:\n\
         {idx_summary}{}",
        sp(&exe),
        env::consts::OS,
        env::consts::ARCH,
        zrg_hits.first().map_or_else(|| "not on PATH".to_owned(), |p| sp(p)),
        crate::self_update::doctor_autoupdate_summary(&exe),
        umbrellas.len(),
        disp_umbrellas.join(", "),
        crate::agent_tools::render_audit_agents_report(true),
    );
    Ok(out)
}
