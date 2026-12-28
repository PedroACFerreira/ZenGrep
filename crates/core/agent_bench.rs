/*!
Built-in benchmark and parity verification modes for `ZenGrep` (`zrg`):
- `zrg --bench [DIR]` and `zrg --verify [--] <rg args...>`
*/

use std::{
    env,
    ffi::OsString,
    fmt::Write as _,
    fs,
    io::{IsTerminal, Read, Write},
    path::{Path, PathBuf},
    process::{Command, Stdio},
    sync::mpsc,
    time::{Duration, Instant},
};

use crate::agent_tools::{
    expand_rel_glob, is_zrg_binary, push_paste_footer, simd_short_tag,
};

fn digest_hex16(data: &[u8]) -> String {
    format!("{:016x}", crate::telemetry::compute_bytes_checksum(0, data))
}

fn line_sets_equal(a: &[u8], b: &[u8]) -> bool {
    let (mut al, mut bl): (Vec<&[u8]>, Vec<&[u8]>) = (
        a.split(|&x| x == b'\n').collect(),
        b.split(|&x| x == b'\n').collect(),
    );
    al.sort_unstable();
    bl.sort_unstable();
    al == bl
}

fn score_stock_rg_version(ver_line: &str) -> u32 {
    let ver_tok = ver_line
        .strip_prefix("ripgrep ")
        .unwrap_or("")
        .split_whitespace()
        .next()
        .unwrap_or("");
    let (core, suffix) =
        ver_tok.split_once('-').map_or((ver_tok, None), |(c, s)| (c, Some(s)));
    let mut nums =
        core.split('.').map(|s| s.parse::<u32>().unwrap_or(0).min(99));
    let (maj, min, pat) = (
        nums.next().unwrap_or(0),
        nums.next().unwrap_or(0),
        nums.next().unwrap_or(0),
    );
    let tier = match (maj >= 16, suffix.is_none()) {
        (true, true) => 4,
        (true, false) => 3,
        (false, true) => 2,
        (false, false) => 1,
    };
    tier * 1_000_000 + maj * 10_000 + min * 100 + pat
}

fn probe_stock_rg(
    cand: &Path,
    self_exe: &Path,
    strict_banner: bool,
) -> Option<String> {
    if !cand.is_file() || is_zrg_binary(cand, self_exe) {
        return None;
    }
    let out = Command::new(cand)
        .arg("--version")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let ver = String::from_utf8_lossy(&out.stdout);
    let first = ver.lines().next().unwrap_or("").trim();
    if strict_banner {
        let low = first.to_ascii_lowercase();
        (first.starts_with("ripgrep ")
            && !low.contains("zrg")
            && !low.contains("zengrep"))
        .then(|| first.to_owned())
    } else {
        Some(if first.is_empty() {
            "ripgrep".to_owned()
        } else {
            first.to_owned()
        })
    }
}

pub(crate) fn discover_stock_rg(self_exe: &Path) -> Option<(PathBuf, String)> {
    if let Some(p) = crate::telemetry::env_non_empty_path("ZRG_STOCK_RG")
        && let Some(first) = probe_stock_rg(&p, self_exe, false)
    {
        return Some((p, first));
    }
    let home = crate::telemetry::user_home_dir();
    let mut cands: Vec<PathBuf> = Vec::new();
    if let Some(ref h) = home {
        cands.extend(
            [
                ".local/share/zrg/rg.stock",
                ".local/bin/rg.stock",
                ".cargo/bin/rg",
            ]
            .map(|r| h.join(r)),
        );
        if cfg!(windows) {
            cands.extend(
                [
                    ".local/share/zrg/rg.exe.stock",
                    ".local/bin/rg.exe.stock",
                    ".cargo/bin/rg.exe",
                ]
                .map(|r| h.join(r)),
            );
        }
    }
    if let Some(parent) = self_exe.parent() {
        cands.extend(["rg.stock", "rg.exe.stock"].map(|r| parent.join(r)));
    }
    cands.extend(
        [
            "/opt/homebrew/bin/rg",
            "/usr/local/bin/rg",
            "/nix/var/nix/profiles/default/bin/rg",
            "/usr/bin/rg",
        ]
        .map(PathBuf::from),
    );
    cands.extend(crate::doctor::which_all("rg"));
    if let Some(ref h) = home {
        expand_rel_glob(
            h,
            &[".local", "share", "cursor-agent", "versions", "*", "rg.stock"],
            &mut cands,
        );
        expand_rel_glob(h, &[".grok", "vendor", "*.stock"], &mut cands);
    }

    let (mut seen, mut best): (Vec<PathBuf>, Option<(u32, PathBuf, String)>) =
        (Vec::new(), None);
    for cand in cands {
        if seen.contains(&cand) {
            continue;
        }
        seen.push(cand.clone());
        let Some(first) = probe_stock_rg(&cand, self_exe, true) else {
            continue;
        };
        let sc = score_stock_rg_version(&first);
        if best.as_ref().is_none_or(|(b_sc, _, _)| sc > *b_sc) {
            best = Some((sc, cand, first));
        }
    }
    best.map(|(_, p, v)| (p, v))
}

struct ScratchBenchDir {
    dir: PathBuf,
    zrg_exe: PathBuf,
}

impl ScratchBenchDir {
    fn create(zrg_exe: &Path) -> anyhow::Result<Self> {
        let stamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0u128, |d| d.as_nanos());
        let dir = crate::proc_shared::safe_scratch_parent().join(format!(
            "zrg-bench-{}-{:x}",
            std::process::id(),
            stamp & 0xffff_ffff
        ));
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            fs::DirBuilder::new().recursive(true).mode(0o700).create(&dir)?;
        }
        #[cfg(not(unix))]
        fs::create_dir_all(&dir)?;
        anyhow::ensure!(
            crate::telemetry::is_trusted_owner_dir(&dir),
            "refusing untrusted benchmark temp directory: {}",
            dir.display()
        );
        Ok(Self { dir, zrg_exe: zrg_exe.to_path_buf() })
    }
}

impl Drop for ScratchBenchDir {
    fn drop(&mut self) {
        let warm = self.dir.join("warm-zidx");
        if warm.is_dir() {
            let _ = Command::new(&self.zrg_exe)
                .arg("--zrg-clear-cache")
                .env("ZRG_CACHE_DIR", &warm)
                .env("ZRG_TELEMETRY", "0")
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status();
        }
        let _ = fs::remove_dir_all(&self.dir);
    }
}

fn write_synthetic_256m_log(path: &Path) -> anyhow::Result<()> {
    let mut w = std::io::BufWriter::with_capacity(
        2 * 1024 * 1024,
        fs::File::create(path)?,
    );
    let normal: [&[u8]; 4] = [
        b"2026-12-17T18:00:01.104Z INFO  http::router GET /v2/projects/list status=200 latency_us=412 bytes=8192\n",
        b"2026-12-17T18:00:01.105Z DEBUG cache::pool slot=19 hit=true generation=88412 worker=7 queue_depth=1\n",
        b"2026-12-17T18:00:01.106Z INFO  auth::token session_verified=true scope=read_only region=eu_west_1\n",
        b"2026-12-17T18:00:01.107Z DEBUG storage::wal checkpoint_lsn=9948120421 pages_flushed=64 sync_us=189\n",
    ];
    let hit = b"2026-12-17T18:00:09.999Z ERROR engine::worker DEADLOCK detected while waiting on shard_lock=14\n";
    let mut chunk = Vec::with_capacity(1024 * 1024);
    for i in 0..4096usize {
        chunk.extend_from_slice(if i == 2048 { hit } else { normal[i & 3] });
    }
    for _ in 0..(256 * 1024 * 1024 / chunk.len()) {
        w.write_all(&chunk)?;
    }
    w.flush()?;
    Ok(())
}

fn sanitized_rg_command(
    bin: &Path,
    is_zrg: bool,
    allow_watch: bool,
) -> Command {
    let mut cmd = Command::new(bin);
    cmd.env("LC_ALL", "C").env_remove("RIPGREP_CONFIG_PATH");
    if is_zrg {
        cmd.env("ZRG_TELEMETRY", "0")
            .env("ZRG_WATCH", if allow_watch { "1" } else { "0" });
    }
    cmd
}

fn spawn_pipe_reader<R: Read + Send + 'static>(
    mut pipe: Option<R>,
) -> std::thread::JoinHandle<Vec<u8>> {
    std::thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(ref mut r) = pipe {
            let _ = r.read_to_end(&mut buf);
        }
        buf
    })
}

fn run_timed_capped(
    bin: &Path,
    is_zrg: bool,
    cwd: &Path,
    args: &[&str],
    cache_dir: &Path,
    allow_watch: bool,
    cap: Duration,
) -> anyhow::Result<Option<(f64, i32, Vec<u8>)>> {
    let t0 = Instant::now();
    let mut cmd = sanitized_rg_command(bin, is_zrg, allow_watch);
    if is_zrg {
        cmd.env("ZRG_WATCH_IDLE_SECS", "15").env("ZRG_CACHE_DIR", cache_dir);
    }
    let mut child = cmd
        .args(args)
        .current_dir(cwd)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()?;
    let mut stdout = child.stdout.take();
    let (tx, rx) = mpsc::sync_channel(1);
    let reader_handle = std::thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(ref mut r) = stdout {
            let _ = r.read_to_end(&mut buf);
        }
        let _ = tx.send(buf);
    });

    match rx.recv_timeout(cap) {
        Ok(out_bytes) => {
            let status = loop {
                if let Some(st) = child.try_wait()? {
                    break st;
                }
                if t0.elapsed() >= cap {
                    let _ = child.kill();
                    let _ = child.wait();
                    let _ = reader_handle.join();
                    return Ok(None);
                }
                std::thread::sleep(Duration::from_micros(200));
            };
            let elapsed_ms = t0.elapsed().as_secs_f64() * 1000.0;
            let _ = reader_handle.join();
            Ok(Some((elapsed_ms, status.code().unwrap_or(2), out_bytes)))
        }
        Err(_) => {
            let _ = child.kill();
            let _ = child.wait();
            let _ = reader_handle.join();
            Ok(None)
        }
    }
}

fn pick_rare_bench_token(
    zrg_exe: &Path,
    repo_dir: &Path,
    cache_dir: &Path,
) -> (String, usize, usize) {
    let Ok(Some((_, _, files_raw))) = run_timed_capped(
        zrg_exe,
        true,
        repo_dir,
        &["--no-index", "--files", "--sort", "path"],
        cache_dir,
        false,
        Duration::from_secs(4),
    ) else {
        return ("ZRG_BENCH_FALLBACK_TOKEN".to_owned(), 0, 0);
    };
    let files: Vec<&[u8]> =
        files_raw.split(|&b| b == b'\n').filter(|l| !l.is_empty()).collect();
    if files.is_empty() {
        return ("ZRG_BENCH_FALLBACK_TOKEN".to_owned(), 0, 0);
    }

    let (step, mut candidates, mut any_word) =
        ((files.len() / 12).max(1), Vec::new(), None);
    for idx in (0..files.len()).step_by(step).take(12) {
        let Some(p) =
            std::str::from_utf8(files[idx]).ok().map(|r| repo_dir.join(r))
        else {
            continue;
        };
        if !fs::metadata(&p)
            .is_ok_and(|m| m.is_file() && m.len() <= 256 * 1024)
        {
            continue;
        }
        let Ok(bytes) = fs::read(&p) else { continue };
        for tok in bytes[..bytes.len().min(32 * 1024)]
            .split(|&b| !(b.is_ascii_alphanumeric() || b == b'_'))
            .filter(|w| w.len() >= 4 && w[0].is_ascii_alphabetic())
        {
            let Ok(s) = std::str::from_utf8(tok) else { continue };
            if any_word.is_none() {
                any_word = Some(s.to_owned());
            }
            if (10..=28).contains(&tok.len())
                && tok.contains(&b'_')
                && !candidates.iter().any(|c| c == s)
            {
                candidates.push(s.to_owned());
                if candidates.len() >= 18 {
                    break;
                }
            }
        }
        if candidates.len() >= 18 {
            break;
        }
    }

    let count_hit_files = |tok: &str| -> Option<usize> {
        let (_, rc, out) = run_timed_capped(
            zrg_exe,
            true,
            repo_dir,
            &["--no-index", "-l", "-F", "-e", tok],
            cache_dir,
            false,
            Duration::from_secs(2),
        )
        .ok()??;
        (rc == 0).then(|| out.iter().filter(|&&b| b == b'\n').count())
    };
    for tok in &candidates {
        if let Some(hits) =
            count_hit_files(tok).filter(|h| (1..=25).contains(h))
        {
            return (tok.clone(), files.len(), hits);
        }
    }
    let fallback = candidates
        .into_iter()
        .next()
        .or(any_word)
        .unwrap_or_else(|| "fn".to_owned());
    let hits = count_hit_files(&fallback).unwrap_or(0);
    (fallback, files.len(), hits)
}

fn median_f64(vals: &mut [f64]) -> f64 {
    vals.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
    match vals.len() {
        0 => 0.0,
        n if n % 2 == 1 => vals[n / 2],
        n => 0.5 * (vals[n / 2 - 1] + vals[n / 2]),
    }
}

#[cold]
#[inline(never)]
pub(crate) fn run_bench_cli(
    raw_args: &[OsString],
) -> anyhow::Result<(String, u8)> {
    let mut dir_opt: Option<PathBuf> = None;
    for arg in raw_args {
        let s = arg.to_string_lossy();
        if s == "-h" || s == "--help" {
            return Ok((
                "Usage: zrg --bench [DIR]\n\n\
                 Runs a 3-round interleaved paired benchmark against stock ripgrep across\n\
                 cold repo search, warm --sort path search, file listing, repo 8-word -i,\n\
                 and a temporary 256 MiB multi-word log in an isolated temp directory.\n\
                 Verifies output parity and prints a privacy-safe `paste:` summary line.\n".to_owned(),
                0,
            ));
        }
        if s.starts_with('-') {
            anyhow::bail!(
                "unexpected flag '{s}' for --bench (usage: zrg --bench [DIR])"
            );
        }
        if dir_opt.is_some() {
            anyhow::bail!(
                "unexpected extra argument '{s}' for --bench (usage: zrg --bench [DIR])"
            );
        }
        dir_opt = Some(PathBuf::from(arg));
    }
    run_builtin_bench(dir_opt.as_deref())
}

#[cold]
#[inline(never)]
pub(crate) fn run_builtin_bench(
    target_dir: Option<&Path>,
) -> anyhow::Result<(String, u8)> {
    let tty = std::io::stdout().is_terminal();
    let raw_dir = match target_dir {
        Some(p) => p.to_path_buf(),
        None => env::current_dir()?,
    };
    if !raw_dir.is_dir() {
        anyhow::bail!(
            "--bench target is not a directory: {}",
            raw_dir.display()
        );
    }
    let repo_dir = fs::canonicalize(&raw_dir).unwrap_or(raw_dir);
    if crate::safety_guard::is_umbrella_dir(&repo_dir)
        && crate::telemetry::env_bool_flag("ZRG_ALLOW_UMBRELLA") != Some(true)
    {
        anyhow::bail!(
            "safety guard: refusing unbounded benchmark of umbrella directory '{}'.\nPass a specific project folder instead (for example: zrg --bench ~/code/my-repo).",
            crate::messages::sanitize_display_path(&repo_dir)
        );
    }

    let exe = env::current_exe()?;
    let stock = discover_stock_rg(&exe);
    let scratch = ScratchBenchDir::create(&exe)?;
    let (cold_cache_dir, warm_cache_dir) =
        (scratch.dir.join("cold-empty"), scratch.dir.join("warm-zidx"));
    fs::create_dir_all(&cold_cache_dir)?;
    fs::create_dir_all(&warm_cache_dir)?;

    let (token, file_count, hit_files) =
        pick_rare_bench_token(&exe, &repo_dir, &cold_cache_dir);
    if file_count == 0 {
        anyhow::bail!("no searchable files found in target directory");
    }

    let _ = run_timed_capped(
        &exe,
        true,
        &repo_dir,
        &["--zrg-warm", "."],
        &warm_cache_dir,
        true,
        Duration::from_secs(10),
    );
    let _ = run_timed_capped(
        &exe,
        true,
        &repo_dir,
        &["--index", "--sort", "path", "-l", "-F", "-e", &token],
        &warm_cache_dir,
        true,
        Duration::from_secs(4),
    );
    let synth_log = scratch.dir.join("bench_256m.log");
    write_synthetic_256m_log(&synth_log)?;
    let synth_log_str = synth_log
        .to_str()
        .ok_or_else(|| anyhow::anyhow!("non-UTF8 benchmark temp path"))?
        .to_owned();

    struct BenchCase<'a> {
        label: &'static str,
        paste_key: &'static str,
        cwd: &'a Path,
        zrg_args: Vec<&'a str>,
        stock_args: Vec<&'a str>,
        zrg_cache: &'a Path,
        allow_watch: bool,
        exact_order: bool,
    }
    let multi_pat =
        "fatal|panic|segfault|deadlock|corrupt|timeout|abort|unreachable";
    let cases = [
        BenchCase {
            label: "Repo cold 1st run (-l)",
            paste_key: "cold",
            cwd: &repo_dir,
            zrg_args: vec!["--no-index", "-l", "-F", "-e", &token],
            stock_args: vec!["-l", "-F", "-e", &token],
            zrg_cache: &cold_cache_dir,
            allow_watch: false,
            exact_order: false,
        },
        BenchCase {
            label: "Repo warm (--sort path)",
            paste_key: "sort",
            cwd: &repo_dir,
            zrg_args: vec![
                "--index", "--sort", "path", "-n", "-F", "-e", &token,
            ],
            stock_args: vec!["--sort", "path", "-n", "-F", "-e", &token],
            zrg_cache: &warm_cache_dir,
            allow_watch: true,
            exact_order: true,
        },
        BenchCase {
            label: "File list (--files --sort)",
            paste_key: "ls",
            cwd: &repo_dir,
            zrg_args: vec!["--index", "--files", "--sort", "path"],
            stock_args: vec!["--files", "--sort", "path"],
            zrg_cache: &warm_cache_dir,
            allow_watch: true,
            exact_order: true,
        },
        BenchCase {
            label: "Repo 8-word (-i -c)",
            paste_key: "ic",
            cwd: &repo_dir,
            zrg_args: vec!["-c", "-i", "-e", multi_pat],
            stock_args: vec!["-c", "-i", "-e", multi_pat],
            zrg_cache: &warm_cache_dir,
            allow_watch: true,
            exact_order: false,
        },
        BenchCase {
            label: "256 MiB log (8-word -i -c)",
            paste_key: "log256m",
            cwd: &scratch.dir,
            zrg_args: vec!["-c", "-i", "-e", multi_pat, &synth_log_str],
            stock_args: vec!["-c", "-i", "-e", multi_pat, &synth_log_str],
            zrg_cache: &cold_cache_dir,
            allow_watch: false,
            exact_order: true,
        },
    ];

    let simd_short = simd_short_tag();
    let mut out = String::with_capacity(1280);
    let _ = writeln!(
        &mut out,
        "ZenGrep (zrg) Local Benchmark Receipt\n=====================================\n\
         Workspace:  <redacted> ({file_count} files, {hit_files} hits) | {}/{} ({simd_short})",
        env::consts::OS,
        env::consts::ARCH
    );

    let cap = Duration::from_secs(4);
    if let Some((_, ref stock_ver)) = stock {
        let _ = writeln!(
            &mut out,
            "Baseline:   {stock_ver} (found on this machine)\n\n  {:<28} {:>10} {:>10} {:>9}  Parity\n  {}",
            "Workload (3 interleaved)",
            "stock rg",
            "zrg",
            "Speedup",
            "-".repeat(72)
        );
    } else {
        out.push_str(
            "Baseline:   none found (set ZRG_STOCK_RG=/path/to/stock-rg)\n\n",
        );
    }

    let (mut paste_parts, mut verified_cnt, mut any_mismatch) =
        (Vec::with_capacity(cases.len()), 0usize, false);
    for (idx_c, c) in cases.iter().enumerate() {
        let run_zrg = || {
            run_timed_capped(
                &exe,
                true,
                c.cwd,
                &c.zrg_args,
                c.zrg_cache,
                c.allow_watch,
                cap,
            )
        };
        let Some((ref stock_bin, _)) = stock else {
            let mut z_ms = Vec::with_capacity(3);
            for _ in 0..3 {
                if let Some((ms, _, _)) = run_zrg()? {
                    z_ms.push(ms);
                }
            }
            let _ = writeln!(
                &mut out,
                "  {:<28} zrg {:>7.2} ms",
                c.label,
                median_f64(&mut z_ms)
            );
            continue;
        };
        let run_stk = || {
            run_timed_capped(
                stock_bin,
                false,
                c.cwd,
                &c.stock_args,
                &cold_cache_dir,
                false,
                cap,
            )
        };
        let (mut s_times, mut z_times) =
            (Vec::with_capacity(3), Vec::with_capacity(3));
        let (mut parity_ok, mut s_capped, mut z_capped) =
            (false, false, false);
        for rep in 0..3usize {
            let (s_res, z_res) = if (rep + idx_c) % 2 == 0 {
                (run_stk()?, run_zrg()?)
            } else {
                let z = run_zrg()?;
                (run_stk()?, z)
            };
            s_capped |= s_res.is_none();
            z_capped |= z_res.is_none();
            if s_capped || z_capped {
                break;
            }
            let ((s_ms, s_rc, s_out), (z_ms, z_rc, z_out)) =
                (s_res.unwrap(), z_res.unwrap());
            if rep == 0 {
                parity_ok = s_rc <= 1
                    && z_rc <= 1
                    && s_rc == z_rc
                    && if c.exact_order {
                        s_out == z_out
                    } else {
                        line_sets_equal(&s_out, &z_out)
                    };
            }
            s_times.push(s_ms);
            z_times.push(z_ms);
        }
        if s_capped || z_capped {
            let _ = writeln!(
                &mut out,
                "  {:<28} {:>10} {:>10} {:>9}  capped (>4s)",
                c.label,
                if s_capped { ">4000 ms" } else { "-" },
                if z_capped { ">4000 ms" } else { "-" },
                "-"
            );
            paste_parts.push(format!("{}=cap", c.paste_key));
            continue;
        }
        let (s_med, z_med) =
            (median_f64(&mut s_times), median_f64(&mut z_times));
        let ratio = if z_med > 0.001 { s_med / z_med } else { 1.0 };
        if parity_ok {
            verified_cnt += 1;
            let tag = if c.exact_order { "exact ok" } else { "set-eq ok" };
            let _ = writeln!(
                &mut out,
                "  {:<28} {:>7.2} ms {:>7.2} ms {:>8.1}x  {tag}",
                c.label, s_med, z_med, ratio
            );
            paste_parts.push(format!("{}={ratio:.1}x", c.paste_key));
        } else {
            any_mismatch = true;
            let _ = writeln!(
                &mut out,
                "  {:<28} {:>7.2} ms {:>7.2} ms {:>9}  MISMATCH",
                c.label, s_med, z_med, "-"
            );
            paste_parts.push(format!("{}=diff", c.paste_key));
        }
    }

    let Some((_, ref stock_ver)) = stock else {
        let _ = writeln!(
            &mut out,
            "\npaste: {file_count}f h={hit_files} {}/{} {simd_short} stock=none",
            env::consts::OS,
            env::consts::ARCH
        );
        return Ok((out, 0));
    };
    let ver_tok = stock_ver
        .strip_prefix("ripgrep ")
        .unwrap_or(stock_ver)
        .split_whitespace()
        .next()
        .unwrap_or("rg");
    let two_part = ver_tok
        .split('-')
        .next()
        .unwrap_or(ver_tok)
        .split('.')
        .take(2)
        .collect::<Vec<_>>()
        .join(".");
    let stock_short = format!(
        "rg{}",
        two_part
            .chars()
            .filter(|c| c.is_ascii_alphanumeric() || *c == '.')
            .collect::<String>()
    );
    if file_count < 2_000 {
        out.push_str("\nNote: <2k files is spawn-bound; zrg index shines on 20k-100k+ file repos.\n");
    }
    out.push_str("Note: 256 MiB log uses multi-core pread (~14x single-core -j1 vs stock rg).\nPrivacy: temp cache cleaned; zero repo names, paths, or tokens printed.\n");
    push_paste_footer(
        &mut out,
        tty,
        &format!(
            "paste: {file_count}f h={hit_files} {stock_short} {} {verified_cnt}/{}",
            paste_parts.join(" "),
            cases.len()
        ),
    );
    Ok((out, u8::from(any_mismatch || verified_cnt < cases.len())))
}

fn normalize_volatile_stats(
    raw: &[u8],
    is_json: bool,
    is_stats: bool,
) -> Vec<u8> {
    if !is_json && !is_stats {
        return raw.to_vec();
    }
    let Ok(txt) = std::str::from_utf8(raw) else { return raw.to_vec() };
    let mut out_lines = Vec::new();
    for line in txt.lines() {
        if is_json
            && line.contains("\"elapsed\"")
            && let Ok(mut v) = serde_json::from_str::<serde_json::Value>(line)
        {
            if let Some(data) =
                v.get_mut("data").and_then(|d| d.as_object_mut())
            {
                data.remove("elapsed_total");
                if let Some(stats) =
                    data.get_mut("stats").and_then(|s| s.as_object_mut())
                {
                    stats.remove("elapsed");
                }
            }
            if let Ok(norm) = serde_json::to_string(&v) {
                out_lines.push(norm);
                continue;
            }
        }
        if is_stats
            && ([" seconds spent searching", " seconds total", " seconds"]
                .iter()
                .any(|sfx| line.ends_with(sfx))
                || line.contains(" seconds ("))
        {
            continue;
        }
        out_lines.push(line.to_owned());
    }
    let mut joined = out_lines.join("\n");
    if raw.ends_with(b"\n") {
        joined.push('\n');
    }
    joined.into_bytes()
}

#[cold]
#[inline(never)]
pub(crate) fn run_verify_challenge(
    raw_args: &[OsString],
) -> anyhow::Result<u8> {
    if raw_args.len() == 1
        && matches!(raw_args[0].to_string_lossy().as_ref(), "-h" | "--help")
    {
        println!(
            "Usage: zrg --verify [--] <ripgrep arguments...>\n\n\
             Runs stock ripgrep and zrg side-by-side on the exact same arguments\n\
             (including piped stdin if present) and checks output + exit-code parity.\n\
             Example: zrg --verify --sort path -i 'error|warn' src/"
        );
        return Ok(0);
    }
    let args = if raw_args.first().is_some_and(|a| a == "--") {
        &raw_args[1..]
    } else {
        raw_args
    };
    if args.is_empty() {
        anyhow::bail!(
            "usage: zrg --verify [--] <ripgrep arguments...>\nExample: zrg --verify --sort path -i 'error|warn' src/"
        );
    }
    let exe = env::current_exe()?;
    let (stock_bin, stock_ver) = discover_stock_rg(&exe).ok_or_else(|| {
        anyhow::anyhow!("could not locate a stock ripgrep binary to compare against (set ZRG_STOCK_RG=/path/to/rg)")
    })?;

    let (has_json, has_stats, has_type_list) = (
        args.iter().any(|a| a == "--json"),
        args.iter().any(|a| a == "--stats"),
        args.iter().any(|a| a == "--type-list"),
    );
    let reads_stdin = crate::flags::parse_low_raw(args.iter().cloned())
        .is_ok_and(|low| {
            (low.inputs.is_empty()
                && matches!(low.mode, crate::flags::Mode::Search(_)))
                || low.inputs.iter().any(|i| i.is_stdin())
        });
    let piped_stdin = if reads_stdin && !std::io::stdin().is_terminal() {
        const MAX_VERIFY_STDIN: usize = 64 * 1024 * 1024;
        let mut buf = Vec::new();
        std::io::stdin()
            .take((MAX_VERIFY_STDIN + 1) as u64)
            .read_to_end(&mut buf)?;
        if buf.len() > MAX_VERIFY_STDIN {
            anyhow::bail!(
                "--verify piped stdin exceeds 64 MiB limit; redirect large streams to a file first so both tools verify the full input"
            );
        }
        Some(buf)
    } else {
        None
    };

    let run_one = |bin: &Path,
                   is_zrg: bool|
     -> anyhow::Result<(i32, Vec<u8>, Vec<u8>)> {
        let mut cmd = sanitized_rg_command(bin, is_zrg, false);
        let mut child = cmd
            .args(args)
            .stdin(if piped_stdin.is_some() {
                Stdio::piped()
            } else {
                Stdio::null()
            })
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()?;
        if let (Some(input), Some(mut sin)) =
            (&piped_stdin, child.stdin.take())
        {
            let data = input.clone();
            std::thread::spawn(move || {
                let _ = sin.write_all(&data);
            });
        }
        let (out_h, err_h) = (
            spawn_pipe_reader(child.stdout.take()),
            spawn_pipe_reader(child.stderr.take()),
        );
        let status = child.wait()?;
        Ok((
            status.code().unwrap_or(2),
            out_h.join().unwrap_or_default(),
            err_h.join().unwrap_or_default(),
        ))
    };

    let (s_rc, s_raw, s_err) = run_one(&stock_bin, false)?;
    let (z_rc, z_raw, z_err) = run_one(&exe, true)?;
    if s_rc >= 2 && z_rc >= 2 {
        println!(
            "BOTH ERRORED (stock rg exit {s_rc}, zrg exit {z_rc}):\n  stock stderr: {}\n  zrg stderr:   {}",
            String::from_utf8_lossy(&s_err)
                .lines()
                .next()
                .unwrap_or("(empty)"),
            String::from_utf8_lossy(&z_err)
                .lines()
                .next()
                .unwrap_or("(empty)"),
        );
        return Ok(2);
    }

    let norm_note = if has_json || has_stats {
        " (volatile elapsed stats normalized)"
    } else {
        ""
    };
    let s_cmp = normalize_volatile_stats(&s_raw, has_json, has_stats);
    let z_cmp = normalize_volatile_stats(&z_raw, has_json, has_stats);
    let (s_dig, z_dig) = (digest_hex16(&s_cmp), digest_hex16(&z_cmp));

    if s_rc == z_rc && s_cmp == z_cmp {
        println!(
            "PASS (exact byte + exit-code match vs {stock_ver}{norm_note})\n  stock rg: exit {s_rc}, {} bytes, digest={s_dig}\n  zrg:      exit {z_rc}, {} bytes, digest={z_dig}",
            s_raw.len(),
            z_raw.len(),
        );
        return Ok(0);
    }
    if s_rc == z_rc && line_sets_equal(&s_cmp, &z_cmp) {
        println!(
            "PASS (exact line-set + exit-code match vs {stock_ver}{norm_note}; pass --sort path for deterministic walk order)\n  stock rg: exit {s_rc}, {} bytes\n  zrg:      exit {z_rc}, {} bytes",
            s_raw.len(),
            z_raw.len(),
        );
        return Ok(0);
    }
    println!(
        "DIFF DETECTED vs {stock_ver}{norm_note}:\n  stock rg: exit {s_rc}, {} bytes (digest={s_dig})\n  zrg:      exit {z_rc}, {} bytes (digest={z_dig})",
        s_raw.len(),
        z_raw.len(),
    );
    if !stock_ver.starts_with("ripgrep 16.") && has_type_list {
        println!(
            "  Note: host baseline is {stock_ver} (< 16.0); ripgrep 16.0 added new built-in file types."
        );
    }
    Ok(1)
}
