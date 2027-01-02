/*!
Low-overhead lockless usage & performance telemetry for `ZenGrep` (`zrg`).
Schema (`\t`-separated, 8 columns, zero patterns, zero file contents, zero secrets):
`epoch_ms \t invoked_as \t engine_path \t wall_us \t cpu_us \t max_rss_kb \t exit_code \t project`
*/

use std::{
    borrow::Cow,
    collections::BTreeMap,
    fmt::Write as _,
    fs::{self, File},
    io::{BufRead, BufReader, IsTerminal, Read, Write},
    path::{Path, PathBuf},
    sync::atomic::{AtomicBool, AtomicU8, AtomicU64, Ordering},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

#[cfg(unix)]
pub(crate) use crate::proc_shared::lock_down_owned_dir;
pub(crate) use crate::proc_shared::{
    env_bool_flag, env_non_empty_path, is_telemetry_configured,
    is_trusted_owner_dir, parse_bool_flag, telemetry_dir, user_home_dir,
    xdg_or_home_dir,
};

#[repr(u8)]
#[allow(non_camel_case_types)]
#[cfg_attr(not(unix), allow(dead_code))]
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum EnginePath {
    PATH_UNSET = 0,
    PATH_INDEXED_FUSED = 1,
    PATH_INDEXED_SELECTIVE = 2,
    PATH_PARALLEL_FILE = 3,
    PATH_WALK_PARALLEL = 4,
    PATH_FILES_LISTING = 5,
    PATH_SINGLE_OR_SEQ = 6,
    PATH_INDEX_BUILD_BG = 7,
    PATH_FILES_INDEXED = 8,
}
pub(crate) use EnginePath::*;

const ENGINE_LABELS: [&str; 9] = [
    "meta_or_help",
    "indexed_fused",
    "indexed_selective",
    "parallel_file",
    "walk_parallel",
    "files_listing",
    "single_or_seq",
    "index_build_bg",
    "files_indexed",
];

#[repr(u8)]
#[allow(non_camel_case_types)]
#[cfg_attr(not(unix), allow(dead_code))]
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum MissReason {
    MISS_NONE = 0,
    MISS_DISABLED = 1,
    MISS_MULTI_OR_FILE = 2,
    MISS_FOLLOW = 3,
    MISS_IGNORE_FILE = 4,
    MISS_NO_IGNORE = 5,
    MISS_MAX_DEPTH = 6,
    MISS_INVERT_OR_MODE = 7,
    MISS_BINARY_OR_ZIP = 8,
    MISS_UNSELECTIVE_PLAN = 9,
    MISS_COLD_NO_ZIDX = 10,
    MISS_GLOB_SKIP_DIR = 11,
    MISS_STALE_ZIDX = 12,
    MISS_HIDDEN_DOTGIT = 13,
    MISS_NON_UTF8_FILENAME = 14,
}
pub(crate) use MissReason::*;

const MISS_LABELS: [&str; 15] = [
    "",
    "disabled",
    "multi_path",
    "follow",
    "ignore_file",
    "no_ignore",
    "max_depth",
    "invert_or_mode",
    "binary_or_zip",
    "unselective_plan",
    "cold_no_zidx",
    "glob_skip_dir",
    "stale_zidx",
    "hidden_dotgit",
    "non_utf8_filename",
];

static ENGINE_PATH: AtomicU8 = AtomicU8::new(PATH_UNSET as u8);
static MISS_REASON: AtomicU8 = AtomicU8::new(MISS_NONE as u8);
static SKIP_TELEMETRY: AtomicBool = AtomicBool::new(false);
static UPSTREAM_STDIN_WAIT_US: AtomicU64 = AtomicU64::new(0);

#[inline]
pub(crate) fn should_measure_stdin_pipe_wait() -> bool {
    if !is_enabled() {
        return false;
    }
    #[cfg(unix)]
    {
        let mut st = std::mem::MaybeUninit::<libc::stat>::uninit();
        if unsafe { libc::fstat(libc::STDIN_FILENO, st.as_mut_ptr()) } == 0 {
            let mode = unsafe { st.assume_init() }.st_mode & libc::S_IFMT;
            return mode == libc::S_IFIFO || mode == libc::S_IFSOCK;
        }
        false
    }
    #[cfg(not(unix))]
    {
        false
    }
}

#[inline]
pub(crate) fn record_upstream_stdin_wait(wait: Duration) {
    let us = wait.as_micros().min(u64::MAX as u128) as u64;
    if us > 0 {
        UPSTREAM_STDIN_WAIT_US.fetch_add(us, Ordering::Relaxed);
    }
}

#[inline]
pub(crate) fn mark_skip() {
    SKIP_TELEMETRY.store(true, Ordering::Relaxed);
}

#[inline]
pub(crate) fn record_index_miss(reason: MissReason) {
    if MISS_REASON.load(Ordering::Relaxed) == MISS_NONE as u8 {
        MISS_REASON.store(reason as u8, Ordering::Relaxed);
    }
}

#[inline]
pub(crate) fn record_engine_path(path: EnginePath) {
    let cur = ENGINE_PATH.load(Ordering::Relaxed);
    if cur == PATH_UNSET as u8
        || matches!(
            path,
            PATH_INDEXED_FUSED | PATH_INDEXED_SELECTIVE | PATH_FILES_INDEXED
        )
        || (matches!(path, PATH_PARALLEL_FILE)
            && (cur == PATH_SINGLE_OR_SEQ as u8
                || cur == PATH_WALK_PARALLEL as u8))
    {
        ENGINE_PATH.store(path as u8, Ordering::Relaxed);
    }
}

pub(crate) fn write_atomic_private(
    tmp_p: &Path,
    dest_p: &Path,
    contents: &[u8],
) -> anyhow::Result<()> {
    if fs::symlink_metadata(dest_p).is_ok_and(|m| m.file_type().is_symlink()) {
        anyhow::bail!(
            "refusing to overwrite symlink '{}'; replace it with a regular file first",
            dest_p.display()
        );
    }
    let _ = fs::remove_file(tmp_p);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        let mut f = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(tmp_p)?;
        f.write_all(contents)?;
        f.sync_all()?;
    }
    #[cfg(not(unix))]
    fs::write(tmp_p, contents)?;
    fs::rename(tmp_p, dest_p).inspect_err(|_| {
        let _ = fs::remove_file(tmp_p);
    })?;
    Ok(())
}

/// Index-format checksum: `.zidx` headers, meta blocks and postings depend on its exact output.
#[inline]
pub(crate) fn compute_bytes_checksum(seed: u64, bytes: &[u8]) -> u64 {
    let mut h = seed ^ 0x9e37_79b9_7f4a_7c15;
    let mut chunks = bytes.chunks_exact(8);
    for c in &mut chunks {
        let w = u64::from_le_bytes(c.try_into().unwrap());
        h = (h.rotate_left(13) ^ w).wrapping_mul(0x517c_c1b7_2722_0a95);
    }
    for &b in chunks.remainder() {
        h = (h.rotate_left(5) ^ (b as u64))
            .wrapping_mul(0x517c_c1b7_2722_0a95);
    }
    h ^ (h >> 32)
}

pub(crate) fn telemetry_file_path() -> PathBuf {
    telemetry_dir().join("events.tsv")
}

fn is_enabled() -> bool {
    !SKIP_TELEMETRY.load(Ordering::Relaxed)
        && !(std::env::var_os("NEXTEST_RUN_ID").is_some()
            && std::env::var_os("ZRG_TELEMETRY").is_none()
            && std::env::var_os("ZRG_TELEMETRY_DIR").is_none())
        && is_telemetry_configured()
}

fn sanitize_token(raw: &str, max_len: usize) -> String {
    let out: String = raw
        .chars()
        .take(max_len)
        .map(|ch| {
            if ch.is_ascii_alphanumeric()
                || matches!(ch, '_' | '-' | '.' | ':')
            {
                ch
            } else {
                '_'
            }
        })
        .collect();
    if out.is_empty() { "unknown".to_owned() } else { out }
}

fn detect_invoked_as() -> String {
    env_non_empty_path("ZRG_INVOKED_AS")
        .map(|ov| sanitize_token(&ov.to_string_lossy(), 24))
        .or_else(|| {
            std::env::args_os().next().and_then(|a| {
                Path::new(&a)
                    .file_name()
                    .map(|n| sanitize_token(&n.to_string_lossy(), 24))
            })
        })
        .unwrap_or_else(|| "zrg".to_owned())
}

fn is_hashed_ws_tag(raw: &str) -> bool {
    raw.split_once(":ws-")
        .map(|(_, r)| r)
        .or_else(|| raw.strip_prefix("ws-"))
        .is_some_and(|r| {
            r.len() == 8 && r.bytes().all(|b| b.is_ascii_hexdigit())
        })
}

fn redact_legacy_workspace_tag(raw: &str) -> String {
    if is_hashed_ws_tag(raw) {
        raw.to_owned()
    } else {
        format!("ws-{:08x}", crate::proc_shared::fnv1a_32(raw.as_bytes()))
    }
}

#[cfg(target_os = "linux")]
fn linux_own_vmhwm_kb() -> Option<u64> {
    let fd = unsafe {
        libc::open(
            b"/proc/self/status\0".as_ptr().cast(),
            libc::O_RDONLY | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        return None;
    }
    let mut buf = [0u8; 1536];
    let n = unsafe { libc::read(fd, buf.as_mut_ptr().cast(), buf.len()) };
    unsafe { libc::close(fd) };
    (n > 0)
        .then(|| {
            buf[..(n as usize)]
                .split(|&b| b == b'\n')
                .find_map(|l| l.strip_prefix(b"VmHWM:"))
                .map(|rest| {
                    rest.iter()
                        .skip_while(|b| !b.is_ascii_digit())
                        .take_while(|b| b.is_ascii_digit())
                        .fold(0u64, |acc, &b| {
                            acc.saturating_mul(10)
                                .saturating_add((b - b'0') as u64)
                        })
                })
        })
        .flatten()
        .filter(|&d| d > 0)
}

#[cfg(unix)]
fn self_rusage_us_and_rss_kb() -> (u64, u64) {
    let mut ru = std::mem::MaybeUninit::<libc::rusage>::uninit();
    if unsafe { libc::getrusage(libc::RUSAGE_SELF, ru.as_mut_ptr()) } != 0 {
        return (0, 0);
    }
    let ru = unsafe { ru.assume_init() };
    let tv_us = |tv: libc::timeval| {
        (tv.tv_sec.max(0) as u64) * 1_000_000 + (tv.tv_usec.max(0) as u64)
    };
    #[cfg(target_os = "linux")]
    let rss_kb =
        linux_own_vmhwm_kb().unwrap_or_else(|| ru.ru_maxrss.max(0) as u64);
    #[cfg(any(target_os = "macos", target_os = "ios"))]
    let rss_kb = (ru.ru_maxrss.max(0) as u64) / 1024;
    #[cfg(not(any(
        target_os = "linux",
        target_os = "macos",
        target_os = "ios"
    )))]
    let rss_kb = ru.ru_maxrss.max(0) as u64;
    (tv_us(ru.ru_utime).saturating_add(tv_us(ru.ru_stime)), rss_kb)
}

#[cfg(windows)]
fn self_rusage_us_and_rss_kb() -> (u64, u64) {
    #[repr(C)]
    #[derive(Copy, Clone, Default)]
    struct FileTime {
        low: u32,
        high: u32,
    }
    #[repr(C)]
    #[derive(Default)]
    struct ProcessMemoryCounters {
        cb: u32,
        page_fault_count: u32,
        peak_working_set_size: usize,
        working_set_size: usize,
        quota_peak_paged_pool_usage: usize,
        quota_paged_pool_usage: usize,
        quota_peak_non_paged_pool_usage: usize,
        quota_non_paged_pool_usage: usize,
        pagefile_usage: usize,
        peak_pagefile_usage: usize,
    }
    unsafe extern "system" {
        fn GetCurrentProcess() -> *mut core::ffi::c_void;
        fn GetProcessTimes(
            process: *mut core::ffi::c_void,
            creation: *mut FileTime,
            exit: *mut FileTime,
            kernel: *mut FileTime,
            user: *mut FileTime,
        ) -> i32;
        fn K32GetProcessMemoryInfo(
            process: *mut core::ffi::c_void,
            counters: *mut ProcessMemoryCounters,
            cb: u32,
        ) -> i32;
    }
    let proc_handle = unsafe { GetCurrentProcess() };
    let (mut c, mut e, mut k, mut u) = (
        FileTime::default(),
        FileTime::default(),
        FileTime::default(),
        FileTime::default(),
    );
    let cpu_us = if unsafe {
        GetProcessTimes(proc_handle, &mut c, &mut e, &mut k, &mut u)
    } != 0
    {
        let to_100ns =
            |ft: FileTime| ((ft.high as u64) << 32) | (ft.low as u64);
        to_100ns(k).saturating_add(to_100ns(u)) / 10
    } else {
        0
    };
    let mut pmc = ProcessMemoryCounters {
        cb: core::mem::size_of::<ProcessMemoryCounters>() as u32,
        ..ProcessMemoryCounters::default()
    };
    let rss_kb =
        if unsafe { K32GetProcessMemoryInfo(proc_handle, &mut pmc, pmc.cb) }
            != 0
        {
            (pmc.peak_working_set_size as u64) / 1024
        } else {
            0
        };
    (cpu_us, rss_kb)
}

#[cfg(not(any(unix, windows)))]
fn self_rusage_us_and_rss_kb() -> (u64, u64) {
    (0, 0)
}

#[inline]
pub(crate) fn emit_telemetry_on_exit(started: Instant, exit_code: u8) {
    if is_enabled() {
        emit_telemetry_slow(started, exit_code);
    }
}

#[cold]
#[inline(never)]
fn emit_telemetry_slow(started: Instant, exit_code: u8) {
    let raw_wall_us =
        started.elapsed().as_micros().min(u64::MAX as u128) as u64;
    let wall_us = raw_wall_us
        .saturating_sub(UPSTREAM_STDIN_WAIT_US.load(Ordering::Relaxed));
    let (cpu_us, rss_kb) = self_rusage_us_and_rss_kb();
    let epoch_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0u128, |d| d.as_millis());
    let code = ENGINE_PATH.load(Ordering::Relaxed);
    let base_eng =
        ENGINE_LABELS.get(code as usize).copied().unwrap_or("meta_or_help");
    let miss = MISS_REASON.load(Ordering::Relaxed);
    let eng_cow: Cow<'static, str> = if code == PATH_WALK_PARALLEL as u8
        || code == PATH_FILES_LISTING as u8
    {
        match MISS_LABELS.get(miss as usize).copied().filter(|s| !s.is_empty())
        {
            Some(m) => Cow::Owned(format!("{base_eng}:{m}")),
            None => Cow::Borrowed(base_eng),
        }
    } else {
        Cow::Borrowed(base_eng)
    };
    let line = format!(
        "{epoch_ms}\t{}\t{eng_cow}\t{wall_us}\t{cpu_us}\t{rss_kb}\t{exit_code}\t{}\n",
        detect_invoked_as(),
        crate::proc_shared::detect_project_tag()
    );
    crate::proc_shared::append_private_tsv(
        &telemetry_file_path(),
        line.as_bytes(),
        32 << 20,
    );
}

struct EventRow {
    epoch_ms: u64,
    invoked_as: String,
    engine: String,
    wall_us: u64,
    cpu_us: u64,
    rss_kb: u64,
    project: String,
}

#[derive(Default)]
struct LatencyRssSummary {
    total_wall_us: u64,
    p50_ms: f64,
    p90_ms: f64,
    mean_ms: f64,
    med_rss_mib: f64,
    max_rss_mib: f64,
}

#[inline]
fn effective_wall_us(r: &EventRow) -> u64 {
    // Exclude upstream piped-stdin producer idle sleep (e.g. `tail -f ... | grep` or
    // multi-minute build logs piped into `grep` that use < 1/16th CPU vs wall clock).
    if r.engine == "single_or_seq"
        && r.wall_us > 1_000_000
        && r.cpu_us > 0
        && r.wall_us > r.cpu_us.saturating_mul(16).max(50_000)
    {
        r.cpu_us.max(500)
    } else {
        r.wall_us
    }
}

impl LatencyRssSummary {
    fn compute<'a>(rows: impl Iterator<Item = &'a EventRow>) -> Self {
        let (mut walls, mut rss, mut total_wall_us) =
            (Vec::new(), Vec::new(), 0u64);
        for r in rows {
            let eff_wall = effective_wall_us(r);
            walls.push(eff_wall);
            total_wall_us = total_wall_us.saturating_add(eff_wall);
            // Exclude pre-VmHWM Linux `getrusage(RUSAGE_SELF).ru_maxrss` parent-inheritance
            // artifacts (>= 512 MiB reported RSS with < 20 ms total CPU is physically impossible
            // post-`execve`, occurring when a 40+ GiB IDE spawns a sub-millisecond `inproc` grep).
            if r.rss_kb > 0 && !(r.rss_kb >= 524_288 && r.cpu_us < 20_000) {
                rss.push(r.rss_kb);
            }
        }
        if walls.is_empty() {
            return Self::default();
        }
        walls.sort_unstable();
        rss.sort_unstable();
        let pct_ms = |p: f64| {
            let last = (walls.len() - 1) as f64;
            (walls[(last * p).round().clamp(0.0, last) as usize] as f64)
                / 1000.0
        };
        Self {
            total_wall_us,
            p50_ms: pct_ms(0.50),
            p90_ms: pct_ms(0.90),
            mean_ms: (total_wall_us as f64) / 1000.0 / (walls.len() as f64),
            med_rss_mib: rss
                .get(rss.len() / 2)
                .map_or(0.0, |&v| v as f64 / 1024.0),
            max_rss_mib: rss.last().map_or(0.0, |&v| v as f64 / 1024.0),
        }
    }
}

fn read_tsv_lines(f: File, mut on_line: impl FnMut(&[u8], &[&str])) -> bool {
    let (mut rdr, mut raw) =
        (BufReader::with_capacity(64 * 1024, f), Vec::with_capacity(256));
    loop {
        match rdr.read_until(b'\n', &mut raw) {
            Ok(0) => return true,
            Ok(_) => {
                let text = String::from_utf8_lossy(&raw);
                let cols: Vec<&str> =
                    text.trim_end_matches(['\r', '\n']).split('\t').collect();
                on_line(&raw, &cols);
                raw.clear();
            }
            Err(_) => return false,
        }
    }
}

fn load_event_rows() -> (PathBuf, Vec<EventRow>) {
    let path = telemetry_file_path();
    let rotated = path.with_extension("tsv.1");
    let mut all_rows = Vec::new();
    for seg in [&rotated, &path] {
        let Some(f) =
            crate::proc_shared::open_owned_regular(seg, Some(64 << 20))
        else {
            continue;
        };
        let _ = read_tsv_lines(f, |_, cols| {
            if cols.len() >= 8 {
                if let Ok(epoch_ms) = cols[0].parse::<u64>() {
                    all_rows.push(EventRow {
                        epoch_ms,
                        invoked_as: cols[1].to_owned(),
                        engine: cols[2].to_owned(),
                        wall_us: cols[3].parse().unwrap_or(0),
                        cpu_us: cols[4].parse().unwrap_or(0),
                        rss_kb: cols[5].parse().unwrap_or(0),
                        project: cols[7].to_owned(),
                    });
                }
            }
        });
    }
    (path, all_rows)
}

fn count_telemetry_events() -> (PathBuf, usize) {
    let path = telemetry_file_path();
    let rotated = path.with_extension("tsv.1");
    let mut total = 0usize;
    let mut buf = [0u8; 64 * 1024];
    for seg in [&rotated, &path] {
        let Some(mut f) =
            crate::proc_shared::open_owned_regular(seg, Some(64 << 20))
        else {
            continue;
        };
        let (mut saw_any, mut last_byte) = (false, b'\n');
        while let Ok(n @ 1..) = f.read(&mut buf) {
            saw_any = true;
            let chunk = &buf[..n];
            total += memchr::memchr_iter(b'\n', chunk).count();
            last_byte = chunk[n - 1];
        }
        if saw_any && last_byte != b'\n' {
            total += 1;
        }
    }
    (path, total)
}

/// One-line telemetry summary for `--zrg-status`; `zrg --gain` renders the full scorecard.
#[cold]
#[inline(never)]
pub(crate) fn render_telemetry_report() -> String {
    let (path, count) = count_telemetry_events();
    let state = if is_telemetry_configured() {
        "enabled"
    } else {
        "disabled (opt in via `zrg --telemetry on`)"
    };
    format!(
        "Telemetry: {state}; {count} event(s) in {} (run `zrg --gain` for the scorecard)\n",
        path.display()
    )
}

#[cold]
#[inline(never)]
fn scrub_legacy_plaintext_projects_in_place() -> usize {
    let main_p = telemetry_file_path();
    let prev_p = main_p.with_extension("tsv.1");
    let mut scrubbed_rows = 0usize;
    for target in [&prev_p, &main_p] {
        if fs::symlink_metadata(target)
            .is_ok_and(|m| m.file_type().is_symlink())
        {
            eprintln!(
                "zrg: refusing to scrub symlinked telemetry file: {}",
                target.display()
            );
            continue;
        }
        let Some(f) = crate::proc_shared::open_owned_regular(target, None)
        else {
            continue;
        };
        let Ok(initial_md) = f.metadata() else {
            continue;
        };
        let initial_len = initial_md.len();
        let (mut out_buf, mut changed, mut target_scrubbed) =
            (Vec::new(), false, 0usize);
        let read_ok = read_tsv_lines(f, |raw, cols| {
            if cols.len() >= 8 && !is_hashed_ws_tag(cols[7]) {
                let _ = writeln!(
                    &mut out_buf,
                    "{}\t{}",
                    cols[..7].join("\t"),
                    redact_legacy_workspace_tag(cols[7])
                );
                target_scrubbed += 1;
                changed = true;
            } else {
                out_buf.extend_from_slice(raw);
            }
        });
        if changed && read_ok {
            if crate::proc_shared::open_owned_regular(target, None)
                .and_then(|cur| cur.metadata().ok())
                .is_some_and(|m| m.len() != initial_len)
            {
                continue;
            }
            if write_atomic_private(
                &target
                    .with_extension(format!("scrub.{}", std::process::id())),
                target,
                &out_buf,
            )
            .is_ok()
            {
                scrubbed_rows += target_scrubbed;
            }
        }
    }
    scrubbed_rows
}

#[cold]
#[inline(never)]
pub(crate) fn set_telemetry_mode(mode_raw: &str) -> anyhow::Result<String> {
    let mode = mode_raw.trim().to_ascii_lowercase();
    if matches!(mode.as_str(), "-h" | "--help" | "help") {
        return Ok(
            "Usage: zrg --telemetry <on|off|status|scrub>\n\n\
             Controls opt-in local search timing (~/.config/zrg/telemetry).\n\
               on      Enable local timing\n\
               off     Disable local timing\n\
               status  Show effective status and active environment overrides\n\
               scrub   Hash any pre-existing plaintext workspace tags in events.tsv\n".to_owned(),
        );
    }
    let zrg_cfg_dir = xdg_or_home_dir("XDG_CONFIG_HOME", ".config")
        .ok_or_else(|| anyhow::anyhow!("HOME and XDG_CONFIG_HOME are unset"))?
        .join("zrg");
    let pref_file = zrg_cfg_dir.join("telemetry");
    let (disp_pref, disp_tsv) = (
        crate::doctor::redact_home_path(&pref_file),
        crate::doctor::redact_home_path(&telemetry_file_path()),
    );
    let env_ov = env_bool_flag("ZRG_TELEMETRY").map(|on| {
        if on {
            "ZRG_TELEMETRY=1 (forces telemetry ON in this shell)"
        } else {
            "ZRG_TELEMETRY=0 (forces telemetry OFF in this shell)"
        }
    });

    let toggle = parse_bool_flag(&mode).or_else(|| match mode.as_str() {
        "enable" => Some(true),
        "disable" => Some(false),
        _ => None,
    });
    if let Some(turn_on) = toggle {
        fs::create_dir_all(&zrg_cfg_dir)?;
        #[cfg(unix)]
        if turn_on {
            use std::os::unix::fs::PermissionsExt;
            if fs::symlink_metadata(&zrg_cfg_dir)
                .is_ok_and(|m| m.is_dir() && !m.file_type().is_symlink())
            {
                let _ = fs::set_permissions(
                    &zrg_cfg_dir,
                    fs::Permissions::from_mode(0o700),
                );
            }
        }
        write_atomic_private(
            &zrg_cfg_dir.join(format!("telemetry.tmp.{}", std::process::id())),
            &pref_file,
            if turn_on { b"1\n" } else { b"0\n" },
        )?;
        let mut msg = if turn_on {
            format!(
                "Local ZenGrep timing enabled ({disp_pref} -> 1).\n\
                 Events log locally to {disp_tsv} (zero patterns, zero file paths, zero repo names, zero network).\n\
                 Run `zrg --gain` anytime to view your scorecard."
            )
        } else {
            format!("Local ZenGrep timing disabled ({disp_pref} -> 0).")
        };
        if let Some(ov) = env_ov {
            let _ = write!(
                &mut msg,
                "\n{}: {ov}",
                if turn_on {
                    "Active env override"
                } else {
                    "Warning: active env override still present"
                }
            );
        }
        return Ok(msg);
    }

    match mode.as_str() {
        "scrub" => Ok(format!(
            "Scrubbed {} legacy workspace tag(s) in {disp_tsv} to anonymous ws-<hex> IDs.",
            scrub_legacy_plaintext_projects_in_place()
        )),
        "status" => {
            let cfg_state =
                match crate::proc_shared::read_telemetry_config_flag() {
                    Some(true) => "config=on",
                    Some(false) => "config=off",
                    None => "config=unset",
                };
            let eff_lbl = match (is_telemetry_configured(), env_ov.is_some()) {
                (true, true) => "enabled (by env override)",
                (true, false) => "enabled",
                (false, true) => "disabled (by env override)",
                (false, false) => "disabled (default)",
            };
            let mut msg = format!(
                "Telemetry status: {eff_lbl} ({cfg_state}, file: {disp_pref}, log: {disp_tsv})"
            );
            if let Some(ov) = env_ov {
                let _ = write!(&mut msg, "\nActive env override: {ov}");
            }
            Ok(msg)
        }
        _ => anyhow::bail!(
            "invalid --telemetry mode '{mode}' (expected: on, off, status, or scrub)"
        ),
    }
}

#[inline]
fn is_grep_invoked(invoked_as: &str) -> bool {
    matches!(
        invoked_as,
        "grep"
            | "egrep"
            | "fgrep"
            | "grep.exe"
            | "egrep.exe"
            | "fgrep.exe"
            | "zrg-grep-shim"
            | "zrg-grep-shim.exe"
    )
}

fn estimate_baseline_wall_us(r: &EventRow) -> u64 {
    let eff = effective_wall_us(r);
    let base = r.engine.split(':').next().unwrap_or(r.engine.as_str());
    match base {
        "indexed_fused" | "indexed_selective" => eff.saturating_mul(6),
        "files_indexed" => eff.saturating_mul(4),
        "parallel_file" => eff.saturating_mul(12),
        "single_or_seq" if is_grep_invoked(&r.invoked_as) && eff < 5_000 => {
            eff.saturating_add(350)
        }
        _ => eff,
    }
}

fn format_duration_us(us: u64) -> String {
    if us < 1_000 {
        format!("{us} us")
    } else if us < 1_000_000 {
        format!("{:.1} ms", (us as f64) / 1_000.0)
    } else if us < 59_995_000 {
        format!("{:.2} s", (us as f64) / 1_000_000.0)
    } else {
        let tenths = us.saturating_add(50_000) / 100_000;
        format!(
            "{}m {:02}.{}s",
            tenths / 600,
            (tenths % 600) / 10,
            tenths % 10
        )
    }
}

fn epoch_days_to_ymd(days_since_epoch: u64) -> String {
    let z = (days_since_epoch as i64) + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    format!("{:04}-{m:02}-{d:02}", if m <= 2 { y + 1 } else { y })
}

#[inline]
fn round2(v: f64) -> f64 {
    (v * 100.0).round() / 100.0
}

#[cold]
#[inline(never)]
pub(crate) fn render_gain_report(as_json: bool) -> String {
    const AGENT_KEYS: [&str; 7] = [
        "claude",
        "cursor",
        "codex",
        "antigravity",
        "grok",
        "opencode",
        "terminal",
    ];
    let tty = !as_json && std::io::stdout().is_terminal();
    let (path, raw_rows) = load_event_rows();
    let (enabled, disp_path) =
        (is_telemetry_configured(), crate::doctor::redact_home_path(&path));
    let now_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0u64, |d| d.as_millis() as u64);
    let (cut_1h, cut_24h, cut_7d, today_day) = (
        now_ms.saturating_sub(3_600_000),
        now_ms.saturating_sub(86_400_000),
        now_ms.saturating_sub(7 * 86_400_000),
        now_ms / 86_400_000,
    );
    let mut passthrough_reasons: BTreeMap<String, usize> = BTreeMap::new();
    let mut passthrough_walls_us: Vec<u64> = Vec::new();
    let mut shim_passthrough_calls = 0usize;
    let mut shim_passthrough_1h = 0usize;
    let mut index_builds_bg = 0usize;
    let mut index_build_cpu_us = 0u64;
    let mut index_build_max_rss_kb = 0u64;
    for r in &raw_rows {
        if let Some(why) = r.engine.strip_prefix("passthrough_gnu_grep:") {
            shim_passthrough_calls += 1;
            if r.epoch_ms >= cut_1h {
                shim_passthrough_1h += 1;
            }
            *passthrough_reasons.entry(why.to_owned()).or_insert(0) += 1;
            if r.wall_us > 0 {
                passthrough_walls_us.push(r.wall_us);
            }
        } else if r.engine == "index_build_bg" {
            index_builds_bg += 1;
            index_build_cpu_us = index_build_cpu_us.saturating_add(r.cpu_us);
            if !(r.rss_kb >= 524_288 && r.cpu_us < 20_000) {
                index_build_max_rss_kb = index_build_max_rss_kb.max(r.rss_kb);
            }
        }
    }
    passthrough_walls_us.sort_unstable();
    let passthrough_p50_ms = if passthrough_walls_us.is_empty() {
        0.0
    } else {
        (passthrough_walls_us[(passthrough_walls_us.len() - 1) / 2] as f64)
            / 1000.0
    };
    let rows: Vec<&EventRow> = raw_rows
        .iter()
        .filter(|r| {
            r.engine != "index_build_bg"
                && r.engine != "meta_or_help"
                && !r.engine.starts_with("passthrough_gnu_grep")
        })
        .collect();

    if rows.is_empty() && !as_json {
        let status_lbl = if enabled {
            "enabled (0 accelerated searches recorded yet)"
        } else {
            "OFF by default (0 accelerated searches recorded)"
        };
        let hdr = if tty {
            "\x1b[1;32mZenGrep (zrg) Gain Scorecard\x1b[0m"
        } else {
            "ZenGrep (zrg) Gain Scorecard"
        };
        return format!(
            "{hdr}\n============================\nStatus:   {status_lbl}\nLog TSV:  {disp_path}\n\
             Privacy:  local only; zero patterns, file paths, or repo names stored.\n\n\
             Enable local timing in one command:\n  zrg --telemetry on\n"
        );
    }

    let s = LatencyRssSummary::compute(rows.iter().copied());
    let (mut total_base_us, mut saved_24h_us, mut saved_7d_us) =
        (0u64, 0u64, 0u64);
    let (mut cnt_24h, mut cnt_7d, mut c_zrg, mut c_rg, mut c_grep) =
        (0usize, 0, 0, 0, 0);
    let mut c_grep_1h = 0usize;
    let (mut p_idx, mut p_simd_file, mut p_seq, mut p_walk) =
        (0usize, 0usize, 0usize, 0usize);
    let mut index_miss_reasons: BTreeMap<String, usize> = BTreeMap::new();
    let mut agents = [0usize; 7];
    let mut extra_agents: BTreeMap<&'static str, usize> = BTreeMap::new();
    let mut by_day: BTreeMap<u64, (usize, u64)> = BTreeMap::new();

    for r in &rows {
        let eff_wall = effective_wall_us(r);
        let base_us = estimate_baseline_wall_us(r);
        let saved_us = base_us.saturating_sub(eff_wall);
        total_base_us = total_base_us.saturating_add(base_us);
        let in_24h = r.epoch_ms >= cut_24h;
        if in_24h {
            cnt_24h += 1;
            saved_24h_us = saved_24h_us.saturating_add(saved_us);
        }
        if r.epoch_ms >= cut_7d {
            cnt_7d += 1;
            saved_7d_us = saved_7d_us.saturating_add(saved_us);
        }
        if is_grep_invoked(&r.invoked_as) {
            c_grep += 1;
            if r.epoch_ms >= cut_1h {
                c_grep_1h += 1;
            }
        } else if r.invoked_as == "rg"
            || r.invoked_as == "rg.exe"
            || r.invoked_as.starts_with("rg-")
        {
            c_rg += 1;
        } else {
            c_zrg += 1;
        }
        let ag_prefix = r.project.split_once(":ws-").map_or("", |(a, _)| a);
        if let Some(ag_idx) =
            AGENT_KEYS[..6].iter().position(|&k| k == ag_prefix)
        {
            agents[ag_idx] += 1;
        } else if let Some(&(known, _, _)) = crate::proc_shared::CALLER_AGENTS
            .iter()
            .find(|&&(k, _, _)| k == ag_prefix)
        {
            *extra_agents.entry(known).or_insert(0) += 1;
        } else {
            agents[match r.project.as_str() {
                ".claude" => 0,
                ".cursor" => 1,
                _ => 6,
            }] += 1;
        }
        match r.engine.as_str() {
            "indexed_fused" | "indexed_selective" | "files_indexed" => {
                p_idx += 1
            }
            "parallel_file" => p_simd_file += 1,
            "single_or_seq" => p_seq += 1,
            eng => {
                p_walk += 1;
                if let Some(why) = eng
                    .strip_prefix("walk_parallel:")
                    .or_else(|| eng.strip_prefix("files_listing:"))
                {
                    *index_miss_reasons.entry(why.to_owned()).or_insert(0) +=
                        1;
                }
            }
        }
        let day = r.epoch_ms / 86_400_000;
        if day + 14 > today_day && day <= today_day {
            let ent = by_day.entry(day).or_insert((0, 0));
            ent.0 += 1;
            ent.1 = ent.1.saturating_add(saved_us);
        }
    }

    let (p50_ms, p90_ms, mean_ms) = (s.p50_ms, s.p90_ms, s.mean_ms);
    let (med_rss_mib, max_rss_mib, total_wall_us) =
        (s.med_rss_mib, s.max_rss_mib, s.total_wall_us);
    let total_saved_us = total_base_us.saturating_sub(total_wall_us);
    let eff_speedup = if total_wall_us > 0 {
        (total_base_us as f64) / (total_wall_us as f64)
    } else {
        1.0
    };
    let start_day = today_day.saturating_sub(13);

    let shim_total = c_grep + shim_passthrough_calls;
    let shim_hit_rate_pct = if shim_total > 0 {
        (c_grep as f64) * 100.0 / (shim_total as f64)
    } else {
        100.0
    };
    let shim_total_1h = c_grep_1h + shim_passthrough_1h;
    let shim_1h_hit_rate_pct = if shim_total_1h > 0 {
        (c_grep_1h as f64) * 100.0 / (shim_total_1h as f64)
    } else {
        shim_hit_rate_pct
    };
    let index_build_max_rss_mib = (index_build_max_rss_kb as f64) / 1024.0;

    if as_json {
        let daily: Vec<serde_json::Value> = if rows.is_empty() {
            Vec::new()
        } else {
            (start_day..=today_day).map(|day| {
                let (cnt, sav_us) = by_day.get(&day).copied().unwrap_or((0, 0));
                serde_json::json!({ "date": epoch_days_to_ymd(day), "searches": cnt, "estimated_saved_ms": round2((sav_us as f64) / 1000.0) })
            }).collect()
        };
        let mut agents_json = serde_json::Map::new();
        for (i, &k) in AGENT_KEYS.iter().enumerate() {
            agents_json
                .insert(k.to_owned(), serde_json::Value::from(agents[i]));
        }
        for (k, v) in &extra_agents {
            agents_json.insert((*k).to_owned(), serde_json::Value::from(*v));
        }
        let mut reasons_json = serde_json::Map::new();
        for (k, v) in &passthrough_reasons {
            reasons_json.insert(k.clone(), serde_json::Value::from(*v));
        }
        let mut misses_json = serde_json::Map::new();
        for (k, v) in &index_miss_reasons {
            misses_json.insert(k.clone(), serde_json::Value::from(*v));
        }
        return serde_json::to_string(&serde_json::json!({
            "schema_version": 1, "telemetry_enabled": enabled, "total_searches": rows.len(),
            "searches_24h": cnt_24h, "searches_7d": cnt_7d,
            "callers": { "rg": c_rg, "zrg": c_zrg, "grep_shim": c_grep },
            "shim_passthroughs": shim_passthrough_calls,
            "shim_hit_rate_pct": round2(shim_hit_rate_pct),
            "shim_1h_hit_rate_pct": round2(shim_1h_hit_rate_pct),
            "measured_passthrough_p50_ms": round2(passthrough_p50_ms),
            "passthrough_reasons": reasons_json,
            "index_miss_reasons": misses_json,
            "index_builds_bg": index_builds_bg,
            "index_build_cpu_ms": round2((index_build_cpu_us as f64) / 1000.0),
            "index_build_max_rss_mib": round2(index_build_max_rss_mib),
            "agents": agents_json,
            "fast_paths": { "indexed": p_idx, "simd_large_file": p_simd_file, "stdin_or_file": p_seq, "walk": p_walk },
            "total_wall_ms": round2((total_wall_us as f64) / 1000.0),
            "estimated_saved_ms": round2((total_saved_us as f64) / 1000.0),
            "effective_speedup": round2(eff_speedup), "p50_wall_ms": round2(p50_ms), "p90_wall_ms": round2(p90_ms),
            "median_rss_mib": round2(med_rss_mib), "max_rss_mib": round2(max_rss_mib), "daily_14d": daily,
        })).unwrap_or_default();
    }

    let status_note =
        if enabled { "recording locally" } else { "recording paused" };
    let green = |s: &str| {
        if tty { format!("\x1b[1;32m{s}\x1b[0m") } else { s.to_owned() }
    };
    let hero = format!(
        "{}  (status: {status_note})",
        green("ZenGrep (zrg) Gain Scorecard")
    );
    let mut agent_parts: Vec<String> = AGENT_KEYS[..6]
        .iter()
        .enumerate()
        .filter(|&(i, _)| agents[i] > 0)
        .map(|(i, &k)| format!("{k}={}", agents[i]))
        .collect();
    agent_parts.extend(extra_agents.iter().map(|(&k, &v)| format!("{k}={v}")));
    if agents[6] > 0 {
        agent_parts.push(format!("terminal/other={}", agents[6]));
    }
    let agents_line = if agent_parts.is_empty() {
        "n/a".to_owned()
    } else {
        agent_parts.join(", ")
    };
    let rss_badge = if max_rss_mib > 0.0 {
        format!("  |  Peak RAM: {max_rss_mib:.1} MiB")
    } else {
        String::new()
    };
    let hero_line = green(&format!(
        "Searches: {}  |  Median: {p50_ms:.2} ms (p90 {p90_ms:.2} ms){rss_badge}",
        rows.len()
    ));

    let mut out = format!(
        "{hero}\n========================================================\n{hero_line}\n\
         Window activity:   {cnt_7d} last 7d, {cnt_24h} last 24h (active compute {})\n\nLast 14 days (UTC):\n",
        format_duration_us(total_wall_us),
    );
    let max_cnt = by_day.values().map(|v| v.0).max().unwrap_or(1).max(1);
    for day in start_day..=today_day {
        let (cnt, _) = by_day.get(&day).copied().unwrap_or((0, 0));
        let bar = if cnt == 0 {
            ".".to_owned()
        } else {
            "#".repeat(((cnt * 24 + max_cnt - 1) / max_cnt).clamp(1, 24))
        };
        let _ = writeln!(
            &mut out,
            "  {} | {:<24} {:>6} searches",
            epoch_days_to_ymd(day),
            bar,
            cnt
        );
    }
    let _ = write!(
        &mut out,
        "\n--------------------------------------------------------\n\
         Caller mix (est.): {agents_line}\nBinaries routed:   rg={c_rg}, zrg={c_zrg}, grep-shim={c_grep}\n\
         Fast paths hit:    repo index={p_idx}, large-file SIMD={p_simd_file}, stdin/file={p_seq}, dir walk={p_walk}\n"
    );
    if !index_miss_reasons.is_empty() {
        let mut top_misses: Vec<(&String, &usize)> =
            index_miss_reasons.iter().collect();
        top_misses.sort_by(|a, b| b.1.cmp(a.1).then_with(|| a.0.cmp(b.0)));
        let summary = top_misses
            .into_iter()
            .take(5)
            .map(|(k, v)| format!("{k}={v}"))
            .collect::<Vec<_>>()
            .join(", ");
        let _ = writeln!(&mut out, "Index miss mix:    {summary}");
    }
    if index_builds_bg > 0 {
        let rss_note = if index_build_max_rss_mib > 0.0 {
            format!(", peak {index_build_max_rss_mib:.1} MiB RSS")
        } else {
            String::new()
        };
        let _ = writeln!(
            &mut out,
            "Index builds (bg): {index_builds_bg} runs ({} CPU{rss_note})",
            format_duration_us(index_build_cpu_us)
        );
    }
    if shim_total > 0 {
        let p50_note = if !passthrough_walls_us.is_empty() {
            format!(", handoff p50 {passthrough_p50_ms:.2} ms")
        } else {
            String::new()
        };
        let recent_note = if shim_total_1h > 0 {
            format!("; {shim_1h_hit_rate_pct:.2}% last 1h")
        } else {
            String::new()
        };
        let _ = writeln!(
            &mut out,
            "Shim coverage:     {shim_hit_rate_pct:.2}% accelerated{recent_note} ({c_grep} native / {shim_passthrough_calls} handoffs{p50_note})"
        );
        if !passthrough_reasons.is_empty() {
            let mut top: Vec<(&String, &usize)> =
                passthrough_reasons.iter().collect();
            top.sort_by(|a, b| b.1.cmp(a.1).then_with(|| a.0.cmp(b.0)));
            let summary = top
                .into_iter()
                .take(5)
                .map(|(k, v)| format!("{k}={v}"))
                .collect::<Vec<_>>()
                .join(", ");
            let _ = writeln!(&mut out, "Top handoffs:      {summary}");
        }
    }
    if max_rss_mib > 0.0 {
        let _ = writeln!(
            &mut out,
            "Memory footprint:  median {med_rss_mib:.1} MiB RSS, peak {max_rss_mib:.1} MiB RSS (mean {mean_ms:.2} ms)"
        );
    }
    let _ = write!(
        &mut out,
        "Est. wait saved*:  ~{} all-time (~{} 7d, ~{} 24h)\n\
         *Upper-bound estimate (6x repo index, 4x file index, 12x >=4MiB log scan, +0.35ms zero-spawn grep).\n\
         Privacy: local TSV only; zero patterns, file paths, or repo names stored.\n",
        format_duration_us(total_saved_us),
        format_duration_us(saved_7d_us),
        format_duration_us(saved_24h_us),
    );
    out
}
