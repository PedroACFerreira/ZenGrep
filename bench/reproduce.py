#!/usr/bin/env python3
"""ZenGrep Reproducible Paired Benchmark & Offline Verification Kit (--audit | --quick | --full | --repo)."""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import platform
import random
import re
import shutil
import statistics
import subprocess
import sys
import time
from contextlib import suppress
from pathlib import Path

BENCH_DIR = Path(__file__).resolve().parent
REPO_ROOT = BENCH_DIR.parent
ARCHIVED_JSON, ECOSYSTEM_JSON = BENCH_DIR / "ARCHIVED_RESULTS.json", BENCH_DIR / "ECOSYSTEM_COMPARISON.json"
IS_DARWIN, IS_WINDOWS = sys.platform == "darwin", sys.platform == "win32"


def _is_volatile_tmp_dir(raw: str) -> bool:
    for c in (os.path.abspath(raw), os.path.realpath(raw)):
        p = Path(c).parts
        if (
            p == ("/",)
            or p[:2] == ("/", "tmp")
            or p[:3] == ("/", "private", "tmp")
            or p[:3] == ("/", "dev", "shm")
            or p[:3] == ("/", "run", "user")
        ):
            return True
    return False


def default_scratch_root() -> Path:
    if IS_WINDOWS:
        return Path(os.environ.get("TEMP", os.path.expanduser("~"))) / "zrg-repro-bench"
    for key, sub in (("TMPDIR", ("zrg-repro-bench",)), ("XDG_CACHE_HOME", ("zrg", "repro-bench"))):
        raw = os.environ.get(key, "").strip()
        if not raw:
            continue
        expanded = os.path.expanduser(raw)
        if Path(expanded).is_absolute() and not _is_volatile_tmp_dir(expanded):
            return Path(os.path.abspath(expanded)).joinpath(*sub)
    home = Path.home()
    if str(home) not in ("", "/") and not _is_volatile_tmp_dir(str(home)):
        return home / ".cache/zrg/repro-bench"
    return Path(f"/var/tmp/zrg-repro-bench-{os.getuid() if hasattr(os, 'getuid') else 0}")


def discover_zrg_binary() -> Path:
    exe = ".exe" if IS_WINDOWS else ""
    cands = [REPO_ROOT / "target" / p / f"zrg{exe}" for p in ("release-lto", "release", "debug")]
    if (target_root := REPO_ROOT / "target").is_dir():
        for prof in ("release-lto", "release"):
            cands.extend(sorted(target_root.glob(f"*/{prof}/zrg{exe}")))
    if w := shutil.which("zrg"):
        cands.append(Path(w))
    return next((c for c in cands if c.is_file() and os.access(c, os.X_OK)), cands[0])


def probe_binary_version_line(bin_path: Path) -> str:
    with suppress(OSError, subprocess.SubprocessError):
        out = subprocess.run([str(bin_path), "--version"], check=False, capture_output=True, text=True, timeout=5).stdout
        return out.splitlines()[0].strip() if out.strip() else ""
    return ""


def discover_stock_rg_binary(zrg_bin: Path) -> Path:
    exe, home = (".exe" if IS_WINDOWS else ""), Path.home()
    cands = [Path(v) for k in ("ZRG_STOCK_RG", "STOCK_RG") if (v := os.environ.get(k))] + [
        home / f".local/share/zrg/rg{exe}.stock", home / f".local/bin/rg{exe}.stock",
        Path("/usr/bin/rg"), Path("/opt/homebrew/bin/rg"), Path("/usr/local/bin/rg"), home / f".cargo/bin/rg{exe}",
        *home.glob(".local/share/cursor-agent/versions/*/rg.stock"), *home.glob(".grok/vendor/*.stock"),
    ]
    if w := shutil.which("rg"):
        cands.append(Path(w))
    zrg_real = zrg_bin.resolve() if zrg_bin.exists() else None
    fallback: Path | None = None
    for cand in cands:
        if not (cand.is_file() and os.access(cand, os.X_OK)) or (zrg_real and cand.resolve() == zrg_real):
            continue
        if (ver := probe_binary_version_line(cand)) and "ZenGrep" not in ver:
            if ver.startswith("ripgrep 16."):
                return cand
            fallback = fallback or cand
    return fallback or Path("/usr/bin/rg")


def audit_archive() -> int:
    print("Auditing ZenGrep benchmark artifacts ...")
    assertions = 0

    def require_check(cond: bool, msg: str) -> None:
        nonlocal assertions
        if not cond:
            raise RuntimeError(f"FAIL: {msg}")
        assertions += 1

    for path in (ARCHIVED_JSON, ECOSYSTEM_JSON):
        if not path.is_file():
            print(f"FAIL: missing {path}", file=sys.stderr)
            return 1
        require_check(True, f"exists {path}")

    archived, eco = json.loads(ARCHIVED_JSON.read_text("utf-8")), json.loads(ECOSYSTEM_JSON.read_text("utf-8"))

    def check_runs_genuine(runs: list[float], label: str) -> None:
        require_check(len(runs) >= 5, f"expected >=5 samples in {label}, got {len(runs)}")
        require_check(len(set(runs)) > 1, f"synthetic constant sample array detected in {label}: {runs}")
        require_check(all(isinstance(x, (int, float)) and x > 0 for x in runs), f"non-positive sample in {label}")

    def check_tool_stats(stats: dict, label: str, tol: float = 0.03) -> None:
        runs = stats.get("runs", [])
        check_runs_genuine(runs, label)
        require_check(abs(statistics.median(runs) - stats["wall_ms"]) <= tol, f"median drift in {label}")
        require_check(stats.get("cpu_ms", 0) > 0 and stats.get("rss_mb", 0) > 0, f"missing CPU/RSS in {label}")

    def check_paired_series(ref_runs: list[float], cand_runs: list[float], cand_med: float, speedup: float, label: str) -> None:
        check_runs_genuine(cand_runs, label)
        require_check(len(cand_runs) == len(ref_runs), f"sample count mismatch in {label}")
        require_check(abs(statistics.median(cand_runs) - cand_med) <= 0.02, f"cand median mismatch in {label}")
        require_check(abs(statistics.median([r / c for r, c in zip(ref_runs, cand_runs)]) - speedup) <= 0.02, f"paired_speedup mismatch in {label}")

    def check_paired_runs(ref_runs: list[float], ref_med: float, cand_runs: list[float], cand_med: float, speedup: float, label: str) -> None:
        check_runs_genuine(ref_runs, f"{label}.ref")
        require_check(abs(statistics.median(ref_runs) - ref_med) <= 0.02, f"ref median mismatch in {label}")
        check_paired_series(ref_runs, cand_runs, cand_med, speedup, f"{label}.cand")

    def check_paired_row(row: dict, label: str) -> None:
        raw_ref, raw_cand = row["raw_ref_wall_ms"], row["raw_cand_wall_ms"]
        check_paired_runs(raw_ref, row["ref_wall_ms"], raw_cand, row["cand_wall_ms"], row["paired_speedup"], label)
        require_check(row.get("reps") == len(raw_ref), f"reps mismatch in {label}")
        require_check(row.get("wins") == sum(1 for r, c in zip(raw_ref, raw_cand) if c < r), f"wins mismatch in {label}")
        require_check(row.get("ref_rss_mib", 0) > 0 and row.get("cand_rss_mib", 0) > 0, f"missing/invalid RSS in {label}")
        if "ref_cpu_ms" in row or "cand_cpu_ms" in row:
            require_check(row.get("ref_cpu_ms", 0) > 0 and row.get("cand_cpu_ms", 0) > 0, f"invalid CPU ms in {label}")
            if "paired_cpu_ratio" in row:
                approx_cpu = row["ref_cpu_ms"] / row["cand_cpu_ms"]
                require_check(abs(approx_cpu - row["paired_cpu_ratio"]) <= max(0.35, approx_cpu * 0.08), f"paired_cpu_ratio out of bounds in {label}")

    def check_scale_curve(
        curve_key: str, axis_key: str, grid: list[int], pairs: tuple[tuple[str, str], ...],
        arch_by_axis: dict[int, dict], arch_links: tuple[tuple[str, str], ...], eco_table_key: str,
    ) -> None:
        curve = eco.get(curve_key, [])
        require_check([r.get(axis_key) for r in curve] == grid, f"unexpected eco {curve_key} grid")
        for row in curve:
            ax = row[axis_key]
            for tk, _ in pairs:
                require_check(isinstance(row.get(tk), (int, float)) and row[tk] > 0, f"invalid {curve_key}[{ax}].{tk}")
            for tk, ak in arch_links:
                require_check(row[tk] == arch_by_axis[ax][ak], f"{curve_key}[{ax}].{tk} != ARCHIVED_RESULTS")
        top = next(r for r in curve if r[axis_key] == grid[-1])
        for tk, tool_name in pairs:
            require_check(top[tk] == eco[eco_table_key][tool_name]["wall_ms"], f"{curve_key} vs {eco_table_key} {tk} drift")

    require_check("16.0.0" in archived.get("environment", {}).get("stock_rg_version", ""), "expected stock_rg_version 16.0.0")
    require_check("16.0.0" in eco.get("stock_rg_version", ""), "missing stock_rg_version 16.0.0 in ECOSYSTEM_COMPARISON.json")

    size_rows, repo_rows = archived.get("size_crossover", []), archived.get("repo_file_crossover", [])
    require_check([r.get("size_mib") for r in size_rows] == [1, 4, 16, 64, 256, 1024], "unexpected size_crossover grid")
    require_check([r.get("files") for r in repo_rows] == [200, 1000, 5000, 20000, 50000, 100000], "unexpected repo_file_crossover grid")

    size_by_mib = {row["size_mib"]: row for row in size_rows}
    for mib, row in size_by_mib.items():
        check_paired_row(row, f"size_{mib}m")
        check_paired_series(row["raw_ref_wall_ms"], row.get("raw_avx2_cand_wall_ms", []), row["avx2_cand_wall_ms"], row["avx2_paired_speedup"], f"size_{mib}m.avx2")
        require_check(row.get("avx2_cand_cpu_ms", 0) > 0, f"missing avx2_cand_cpu_ms in size_{mib}m")

    repo_by_files = {row["files"]: row for row in repo_rows}
    for nf, row in repo_by_files.items():
        check_paired_row(row, f"repo_{nf}")
        require_check(row.get("zidx_size_mib", 0) > 0, f"missing zidx_size_mib in repo_{nf}")
        check_paired_runs(row.get("raw_cold_ref_wall_ms", []), row["cold_ref_wall_ms"], row.get("raw_cold_cand_wall_ms", []), row["cold_cand_wall_ms"], row["cold_paired_speedup"], f"repo_{nf}.cold")
        require_check(all(row.get(k, 0) > 0 for k in ("cold_cand_cpu_ms", "cold_ref_cpu_ms", "cold_cand_rss_mib", "cold_ref_rss_mib")), f"missing cold CPU/RSS in repo_{nf}")

    roofline = archived.get("roofline", [])
    require_check([r.get("threads") for r in roofline] == [1, 2, 4, 8, 16, 32], "unexpected roofline thread list")
    for r in roofline:
        t, min_mult = r["threads"], (18.0 if r["threads"] >= 4 else 6.0)
        for raw_k, med_k, gib_k in (("raw_stock_wall_ms", "stock_wall_ms", "stock_gib_s"), ("raw_avx512_wall_ms", "avx512_wall_ms", "avx512_gib_s"), ("raw_avx2_wall_ms", "avx2_wall_ms", "avx2_gib_s")):
            check_runs_genuine(r.get(raw_k, []), f"roofline_{t}t.{raw_k}")
            require_check(abs(statistics.median(r[raw_k]) - r[med_k]) <= 0.02, f"median drift in roofline_{t}t.{med_k}")
            require_check(abs((250.0 / r[med_k]) - r[gib_k]) <= 0.05, f"GiB/s drift in roofline_{t}t.{gib_k}")
        require_check(r["avx512_gib_s"] > r["stock_gib_s"] * min_mult, f"unexpected roofline row: {r}")
        require_check(r["avx2_gib_s"] > r["stock_gib_s"] * (min_mult - 1.0), f"unexpected avx2 roofline row: {r}")
        require_check(all(r.get(k, 0) > 0 for k in ("stock_cpu_ms", "avx512_cpu_ms", "stock_rss_mib", "avx512_rss_mib")), f"missing CPU/RSS in roofline_{t}t")

    subdir_50k, supp = archived.get("subdir_reuse_50k", {}), archived.get("supplementary_workloads", {})
    check_paired_row(subdir_50k, "subdir_reuse_50k")
    require_check(subdir_50k["paired_speedup"] > 4.0, "expected >4x subdir catalog reuse speedup")
    for supp_key in ("multiline_binary_packs", "files_sort_path_50k", "files_sortr_modified_50k", "hidden_search_50k", "files_hidden_50k", "pcre2_lookaround_50k", "worktree_seed_20k", "grep_shim_rl_50k"):
        require_check(supp_key in supp, f"missing supplementary workload {supp_key}")
        check_paired_row(supp[supp_key], f"supp.{supp_key}")
    check_tool_stats(supp.get("gnu_grep_1024m", {}), "supp.gnu_grep_1024m", tol=0.02)

    exactness = archived.get("exactness_checks", [])
    require_check(len(exactness) >= 18, f"expected >=18 exactness_checks, got {len(exactness)}")
    for item in exactness:
        require_check(item.get("matched") is True, f"SHA-256 parity mismatch: {item}")
        parts = dict(kv.split("=") for kv in item.get("detail", "").split() if "=" in kv)
        h_ref, h_zrg = parts.get("sha256_ref", ""), parts.get("sha256_zrg", "")
        require_check(len(h_ref) == 64 and len(h_zrg) == 64, f"truncated SHA-256 digest in {item}")
        require_check(h_ref == h_zrg, f"digest mismatch: {item}")

    for key in ("log_256m", "repo_50k"):
        table = eco.get(key, {})
        require_check(len(table) >= 10, f"too few entries in {key}")
        for tool_name, stats in table.items():
            check_tool_stats(stats, f"{key}/{tool_name}")

    check_scale_curve(
        "size_curve", "mib", [1, 4, 16, 64, 256],
        (("zrg", "ZenGrep (zrg)"), ("ugrep", "ugrep 7.5 (+AVX-512)"), ("grep", "GNU grep 3.12"), ("ag", "The Silver Searcher (ag)"), ("rg", "ripgrep (rg)"), ("git_grep", "git grep 2.56")),
        size_by_mib, (("zrg", "cand_wall_ms"), ("rg", "ref_wall_ms")), "log_256m",
    )
    check_scale_curve(
        "repo_curve", "files", [200, 1000, 5000, 20000, 50000],
        (("zrg_warm", "ZenGrep (warm catalog, sorted)"), ("zrg_cold", "ZenGrep (first run, no catalog)"), ("rg_unsorted", "ripgrep (rg, unsorted)"), ("rg_sorted", "ripgrep (rg, sorted A-Z)"), ("ugrep", "ugrep 7.5 (unsorted)"), ("ag", "The Silver Searcher (ag)"), ("grep", "GNU grep 3.12 (-rl)")),
        repo_by_files, (("zrg_warm", "cand_wall_ms"), ("zrg_cold", "cold_cand_wall_ms"), ("rg_unsorted", "cold_ref_wall_ms"), ("rg_sorted", "ref_wall_ms")), "repo_50k",
    )

    print(
        f"OK: {assertions} artifact assertions passed across {len(size_rows) + len(repo_rows) + 1 + len(supp) - 1} paired A/B tables, "
        f"{len(roofline)} roofline thread points, {len(exactness)} SHA-256 parity digests, and ecosystem matrices."
    )
    return 0


def run_timed_child(cmd: list[str], env: dict[str, str], sort_lines: bool = False) -> tuple[float, str, int]:
    """Run `cmd` once with isolated wall-clock timing and full 64-char SHA-256 output digest."""
    t0 = time.perf_counter()
    res = subprocess.run(cmd, env=env, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, check=False)
    dt_ms = (time.perf_counter() - t0) * 1000.0
    out = b"\n".join(sorted(res.stdout.splitlines())) if sort_lines else res.stdout
    return dt_ms, hashlib.sha256(out).hexdigest(), res.returncode


def measure_standalone_rss_mib(cmd: list[str], env: dict[str, str]) -> float:
    gnu_time = Path("/usr/bin/time")
    if not IS_WINDOWS and gnu_time.is_file():
        err = subprocess.run([str(gnu_time), *(["-l"] if IS_DARWIN else ["-f", "%M"]), *cmd], env=env, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True, check=False).stderr
        if IS_DARWIN:
            for ln in err.splitlines():
                if "maximum resident set size" in ln and (toks := ln.strip().split()) and toks[0].isdigit():
                    return int(toks[0]) / (1024.0 * 1024.0)
        elif nums := [int(ln.strip()) for ln in err.splitlines() if ln.strip().isdigit()]:
            return nums[-1] / 1024.0
    if not hasattr(os, "wait4"):
        p = subprocess.Popen(cmd, env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        p.wait()
        if IS_WINDOWS:
            with suppress(Exception):
                import ctypes
                pmc = (ctypes.c_size_t * 10)(ctypes.sizeof(ctypes.c_size_t * 10))
                if ctypes.windll.psapi.GetProcessMemoryInfo(int(p._handle), ctypes.byref(pmc), ctypes.sizeof(pmc)):  # type: ignore[attr-defined]
                    return float(pmc[1]) / (1024.0 * 1024.0)
        return 0.0
    helper = "import os,subprocess,sys;p=subprocess.Popen(sys.argv[1:],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL);_,_,ru=os.wait4(p.pid,0);print(int(ru.ru_maxrss))"
    out = subprocess.run([sys.executable, "-S", "-c", helper, *cmd], env=env, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True, check=False).stdout.strip()
    return (int(out) / (1024.0 * 1024.0 if IS_DARWIN else 1024.0)) if out.isdigit() else 0.0


def stop_watchers(zrg: str, env: dict[str, str]) -> None:
    subprocess.run([zrg, "--zrg-watch-internal", "--stop-all"], env=env, check=False, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def _file_sha256_hex(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as pf:
        while blk := pf.read(1024 * 1024):
            h.update(blk)
    return h.hexdigest()


def _repo_tree_sha256_hex(repo_dir: Path) -> tuple[int, str]:
    h, all_entries = hashlib.sha256(), []
    for root, dirs, files in os.walk(repo_dir, followlinks=False):
        dirs[:] = sorted(d for d in dirs if d != ".git")
        root_p = Path(root)
        all_entries.extend(root_p / fn for fn in sorted(files) if not (root_p == repo_dir and fn == ".generated_ok"))
    all_entries.sort()
    for fp in all_entries:
        rel = fp.relative_to(repo_dir).as_posix().encode()
        data = os.readlink(fp).encode("utf-8", errors="surrogateescape") if fp.is_symlink() else fp.read_bytes()
        h.update((b"L:" if fp.is_symlink() else b"F:") + rel + b"\x00" + str(len(data)).encode("ascii") + b"\x00" + data)
    return len(all_entries), h.hexdigest()


def generate_synthetic_log(path: Path, size_mib: int) -> None:
    target, marker = size_mib * 1024 * 1024, path.with_suffix(path.suffix + ".generated_ok")
    if path.is_file() and marker.is_file() and path.stat().st_size >= target:
        parts = marker.read_text("utf-8", errors="ignore").strip().split(":", 1)
        if len(parts) == 2 and parts[0] == str(size_mib) and len(parts[1]) == 64 and _file_sha256_hex(path) == parts[1]:
            return
    print(f"Generating {size_mib} MiB synthetic server log at {path} ...")
    rng = random.Random(42)
    chunk = "".join(
        f"2026-12-16T00:14:{i % 60:02d}.{i % 1000:03d}Z INFO  api::gateway req_id={100000 + i} latency_ms={rng.randint(1, 95)} status=200 route=/v1/items/{i % 500}\n"
        for i in range(2048)
    ).encode()
    needle = b"2026-12-16T00:59:59.999Z ERROR shard::consensus fatal_err quorum_timeout shard=7\n"
    written, step, h = 0, 0, hashlib.sha256()
    with path.open("wb") as f:
        while written < target:
            f.write(chunk); h.update(chunk); written += len(chunk); step += 1
            if step == 1 or step % 64 == 0:
                f.write(needle); h.update(needle); written += len(needle)
        f.flush()
    marker.write_text(f"{size_mib}:{h.hexdigest()}", encoding="utf-8")


def generate_synthetic_repo(repo_dir: Path, num_files: int) -> None:
    marker = repo_dir / ".generated_ok"
    if marker.is_file():
        parts = marker.read_text("utf-8", errors="ignore").strip().split(":", 1)
        if len(parts) == 2 and parts[0] == str(num_files) and len(parts[1]) == 64 and _repo_tree_sha256_hex(repo_dir) == (num_files, parts[1]):
            return
    if repo_dir.exists():
        shutil.rmtree(repo_dir)
    print(f"Generating {num_files:,}-file synthetic codebase at {repo_dir} ...")
    repo_dir.mkdir(parents=True, exist_ok=True)
    subprocess.run(["git", "init", "-q", str(repo_dir)], check=False)
    h, rare_idxs = hashlib.sha256(), {17, num_files // 2, num_files - 3}
    for pkg in range(25):
        for mod in range(20):
            base = pkg + 25 * mod
            if base >= num_files:
                continue
            sub_rel = f"pkg_{pkg:02d}/mod_{mod:02d}"
            (repo_dir / sub_rel).mkdir(parents=True, exist_ok=True)
            for idx in sorted(range(base, num_files, 500), key=lambda i: f"{i:05d}"):
                rel = f"{sub_rel}/unit_{idx:05d}.rs"
                rare = "\npub fn zrg_rare_sentinel_token_9941() -> usize { 42 }\n" if idx in rare_idxs else ""
                data = (
                    f"// Synthetic module {idx}\npub struct Handler{idx} {{ pub id: u64 }}\n"
                    f"impl Handler{idx} {{ pub fn process(&self) -> u64 {{ self.id.wrapping_add({idx}) }} }}{rare}\n"
                ).encode()
                (repo_dir / rel).write_bytes(data)
                h.update(f"F:{rel}\x00{len(data)}\x00".encode() + data)
    marker.write_text(f"{num_files}:{h.hexdigest()}", encoding="utf-8")


def generate_synthetic_binary_pack_repo(pack_dir: Path, pack_mib: int) -> None:
    marker, expected_tag = pack_dir / ".zrg_pack_complete", f"200:{pack_mib}"
    if marker.is_file() and marker.read_text("utf-8").strip() == expected_tag:
        return
    print(f"Generating 200 source files + {pack_mib} MiB binary pack fixture at {pack_dir} ...")
    if pack_dir.exists():
        shutil.rmtree(pack_dir)
    src_sub = pack_dir / "src"
    src_sub.mkdir(parents=True, exist_ok=True)
    for idx in range(200):
        hit = "\nfn multiline_target_alpha(\n    multiline_target_beta: u64,\n) {}\n" if idx in (17, 143) else ""
        (src_sub / f"mod_{idx:03d}.rs").write_text(f"pub const ID_{idx}: u64 = {idx};{hit}\n", encoding="utf-8")
    block = bytearray(b"\x00\x7fBINPK\x00" + b"X" * 56) * (1024 * 1024 // 64)
    with (pack_dir / "weights_pack.bin").open("wb") as bf:
        for _ in range(pack_mib):
            bf.write(block)
    marker.write_text(expected_tag, encoding="utf-8")


def run_paired_case(label: str, stock_cmd: list[str], zrg_cmd: list[str], env: dict[str, str], runs: int, sort_lines: bool = False) -> dict:
    for _ in range(2):
        subprocess.run(stock_cmd, check=False, env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        subprocess.run(zrg_cmd, check=False, env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    stock_times, zrg_times = [], []
    # Counterbalanced ABBA blocks (stock -> zrg -> zrg -> stock, alternating BAAB on odd blocks)
    # cancel linear thermal/boost/cache drift while preserving exact `runs` paired observations.
    done = 0
    block_idx = 0
    while done < runs:
        if done + 2 <= runs:
            if block_idx % 2 == 0:
                a1, b1 = run_timed_child(stock_cmd, env, sort_lines), run_timed_child(zrg_cmd, env, sort_lines)
                b2, a2 = run_timed_child(zrg_cmd, env, sort_lines), run_timed_child(stock_cmd, env, sort_lines)
            else:
                b1, a1 = run_timed_child(zrg_cmd, env, sort_lines), run_timed_child(stock_cmd, env, sort_lines)
                a2, b2 = run_timed_child(stock_cmd, env, sort_lines), run_timed_child(zrg_cmd, env, sort_lines)
            pairs = [(a1, b1), (a2, b2)]
        else:
            first, second = (stock_cmd, zrg_cmd) if block_idx % 2 == 0 else (zrg_cmd, stock_cmd)
            r1, r2 = run_timed_child(first, env, sort_lines), run_timed_child(second, env, sort_lines)
            pairs = [(r1, r2) if block_idx % 2 == 0 else (r2, r1)]
        for (sm, sh, src), (zm, zh, zrc) in pairs:
            if sh != zh or src != zrc or src == 2 or zrc == 2:
                raise RuntimeError(f"Output parity or error status on '{label}': stock=({src}, {sh}) vs zrg=({zrc}, {zh})")
            stock_times.append(sm); zrg_times.append(zm)
            done += 1
        block_idx += 1

    s_med, z_med = statistics.median(stock_times), statistics.median(zrg_times)
    rss_trials = min(3, max(1, runs))
    s_rss = statistics.median([measure_standalone_rss_mib(stock_cmd, env) for _ in range(rss_trials)])
    z_rss = statistics.median([measure_standalone_rss_mib(zrg_cmd, env) for _ in range(rss_trials)])
    sp = statistics.median([s / max(z, 0.001) for s, z in zip(stock_times, zrg_times)])
    print(
        f"  {label:<44} stock={s_med:7.2f} ms ({s_rss:6.1f} MiB) | "
        f"zrg={z_med:7.2f} ms ({z_rss:6.1f} MiB) -> {sp:5.2f}x  [ABBA {'line-set match' if sort_lines else 'SHA-256 match'}]"
    )
    return {
        "label": label, "stock_median_ms": round(s_med, 3), "zrg_median_ms": round(z_med, 3),
        "paired_speedup_x": round(sp, 2), "stock_rss_mib": round(s_rss, 2), "zrg_rss_mib": round(z_rss, 2),
        "interleaving": "ABBA", "parity_verified": True,
    }


def positive_int(raw: str) -> int:
    try:
        val = int(raw)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(f"expected positive integer, got {raw!r}") from exc
    if val < 1:
        raise argparse.ArgumentTypeError(f"--runs must be >= 1, got {val}")
    return val


def discover_repo_sample_token(files: list[Path]) -> str:
    ident_re = re.compile(r"\b[A-Za-z_][A-Za-z0-9_]{9,28}\b")
    stop = {"return", "function", "interface", "implementation", "configuration", "description", "background", "foreground", "undefined", "localhost"}
    for cand in files[::max(1, len(files) // 40)][:40]:
        with suppress(OSError):
            if cand.is_file() and cand.stat().st_size <= 256_000:
                for m in ident_re.finditer(cand.read_text("utf-8", errors="ignore")):
                    if (tok := m.group(0)).lower() not in stop and any(c.islower() for c in tok):
                        return tok
    return "ZenGrep"


def run_user_repo_benchmark(
    repo_dir: Path, pattern: str | None, zrg_bin: Path, stock_bin: Path, zrg_ver: str, stock_ver: str, work: Path, runs: int,
) -> int:
    repo_dir = repo_dir.resolve()
    if not repo_dir.is_dir():
        print(f"error: --repo {repo_dir} is not an existing directory", file=sys.stderr)
        return 2
    cache_dir = work / "zidx-user-repo-cache"
    cache_dir.mkdir(parents=True, exist_ok=True)
    env = {**os.environ, "ZRG_CACHE_DIR": str(cache_dir), "ZRG_TELEMETRY": "0"}

    listed = subprocess.run([str(zrg_bin), "--no-config", "--no-index", "--files", str(repo_dir)], check=False, env=env, capture_output=True, text=True)
    if listed.returncode == 2:
        print(listed.stderr.strip() or f"error: cannot scan {repo_dir}", file=sys.stderr)
        return 2
    if not (files := [Path(ln) for ln in map(str.strip, listed.stdout.splitlines()) if ln]):
        print(f"error: no searchable files found in {repo_dir}", file=sys.stderr)
        return 2
    tok = pattern or discover_repo_sample_token(files)

    t0 = time.perf_counter()
    warm_proc = subprocess.run([str(zrg_bin), "--index", "--zrg-warm", str(repo_dir)], check=False, env=env, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True)
    if warm_proc.returncode != 0:
        print(warm_proc.stderr.strip() or "error: failed to warm .zidx", file=sys.stderr)
        return 2
    warm_ms = (time.perf_counter() - t0) * 1000.0

    stock, zrg, repo_s = str(stock_bin), str(zrg_bin), str(repo_dir)
    alt_err = "(?:fatal_error|panic_abort|segfault|deadlock|oom_killer|corrupt_header|stack_overflow|quorum_timeout)"
    print(f"\nZenGrep Self-Benchmark (<redacted-repo>, {len(files):,} searchable files, {runs} interleaved runs)")
    print("=" * 88 + f"\n  Baseline : {stock_ver}\n  Candidate: {zrg_ver} (initial .zidx build: {warm_ms:.1f} ms)\n" + "-" * 88)

    specs = [
        ("1. Literal symbol (--sort path)", ["--sort", "path", "-F", "-e", tok], False),
        ("2. Literal symbol (unsorted -l)", ["-l", "-F", "-e", tok], True),
        ("3. 8-branch case-insensitive (-i -c)", ["-c", "-i", "-e", alt_err], True),
        ("4. Repository file list (--files --sort path)", ["--files", "--sort", "path"], False),
    ]
    cases = [run_paired_case(lbl, [stock, "--no-config", *fl, repo_s], [zrg, "--no-config", "--index", *fl, repo_s], env, runs, s) for lbl, fl, s in specs]
    stop_watchers(zrg, env)
    stock_short = " ".join(stock_ver.split()[:2])
    print("-" * 88 + f"\nShareable summary (all outputs parity-verified against {stock_short}; repo name redacted):")
    print(
        f"  repo=({len(files):,} files, {platform.machine()}, vs {stock_short}): "
        + " | ".join(f"{c['label'].split('. ', 1)[1]}: {c['stock_median_ms']:.2f}ms -> {c['zrg_median_ms']:.2f}ms ({c['paired_speedup_x']:.1f}x)" for c in cases)
    )
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(description="ZenGrep Reproducible Paired Benchmark & Audit Kit")
    ap.add_argument("--audit", action="store_true", help="Verify archived JSON benchmark artifacts offline (<1s)")
    ap.add_argument("--quick", action="store_true", help="Run quick 64 MiB + 5k-file paired synthetic benchmark (~20s)")
    ap.add_argument("--full", "--rerun", dest="full", action="store_true", help="Run full 1 GiB + 50k-file paired benchmark")
    ap.add_argument("--repo", type=Path, default=None, help="Benchmark any local repository in ~10s with SHA-256 parity checks")
    ap.add_argument("--pattern", type=str, default=None, help="Optional literal token to query with --repo")
    ap.add_argument("--zrg", type=Path, default=None, help="Path to zrg binary (auto-discovered if omitted)")
    ap.add_argument("--stock-rg", type=Path, default=None, help="Path to stock rg binary (auto-discovered if omitted)")
    ap.add_argument("--work-dir", "--scratch", dest="work_dir", type=Path, default=default_scratch_root())
    ap.add_argument("--runs", type=positive_int, default=5, help="Paired iterations per workload (>= 1)")
    ap.add_argument("--allow-version-mismatch", action="store_true", help="Allow paired comparison when --stock-rg is not ripgrep 16.x")
    args = ap.parse_args()

    if args.audit or (not args.quick and not args.full and args.repo is None):
        rc = audit_archive()
        if rc != 0 or (not args.quick and not args.full and args.repo is None):
            return rc

    zrg_bin = args.zrg if args.zrg is not None else discover_zrg_binary()
    stock_bin = args.stock_rg if args.stock_rg is not None else discover_stock_rg_binary(zrg_bin)

    for label, b in (("zrg", zrg_bin), ("stock-rg", stock_bin)):
        if not (b.is_file() and os.access(b, os.X_OK)):
            print(f"error: {label} binary not found or not executable at {b}", file=sys.stderr)
            return 2
        if hasattr(os, "posix_fadvise") and hasattr(os, "POSIX_FADV_DONTNEED"):
            with suppress(OSError):
                _fd = os.open(str(b.resolve()), os.O_RDONLY)
                try:
                    with suppress(OSError):
                        os.fsync(_fd)
                    os.posix_fadvise(_fd, 0, 0, os.POSIX_FADV_DONTNEED)
                finally:
                    os.close(_fd)

    zrg_ver, stock_ver = probe_binary_version_line(zrg_bin), probe_binary_version_line(stock_bin)
    if "ZenGrep" in stock_ver or zrg_bin.resolve() == stock_bin.resolve():
        print(f"error: --stock-rg ({stock_bin}) points to ZenGrep ({stock_ver!r}); pass a stock ripgrep binary", file=sys.stderr)
        return 2
    if args.repo is None and not stock_ver.startswith("ripgrep 16.") and not args.allow_version_mismatch:
        print(f"error: stock-rg at {stock_bin} reported {stock_ver!r} (expected 'ripgrep 16.x'; pass --stock-rg or --allow-version-mismatch)", file=sys.stderr)
        return 2

    work = args.work_dir.resolve()
    if work.exists() and not work.is_dir():
        print(f"error: --work-dir {work} exists and is not a directory", file=sys.stderr)
        return 2
    work.mkdir(parents=True, exist_ok=True)
    if args.repo is not None:
        return run_user_repo_benchmark(args.repo, args.pattern, zrg_bin, stock_bin, zrg_ver, stock_ver, work, args.runs)

    cache_dir = work / "zidx-cache"
    if sys.platform.startswith("linux") and shutil.which("chattr"):
        subprocess.run(["chattr", "+C", str(work)], check=False, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    cache_dir.mkdir(parents=True, exist_ok=True)

    log_mib, pack_mib, num_files = (1024, 1024, 50_000) if args.full else (64, 256, 5_000)
    log_path, repo_dir, pack_dir = work / f"server_{log_mib}m.log", work / f"repo_{num_files}", work / f"pack_{pack_mib}m"
    generate_synthetic_log(log_path, log_mib)
    generate_synthetic_repo(repo_dir, num_files)
    generate_synthetic_binary_pack_repo(pack_dir, pack_mib)

    env = {**os.environ, "ZRG_CACHE_DIR": str(cache_dir), "ZRG_TELEMETRY": "0"}
    subprocess.run([str(zrg_bin), "--zrg-warm", str(repo_dir)], env=env, check=True, stdout=subprocess.DEVNULL)

    stock, zrg = str(stock_bin), str(zrg_bin)
    print(f"\nRunning paired interleaved benchmark ({args.runs} runs/case, platform={platform.machine()}) ...")
    alt_8 = "(?:fatal_err|panic_halt|segfault_core|corrupt_hdr|deadlock_wait|oom_killer|stack_ovf|bus_fault)"
    case_specs = [
        (f"1. {log_mib} MiB log: 8-branch icase alternation", ["-c", "-i", alt_8, str(log_path)], False),
        (f"2. {log_mib} MiB log: rare literal (-c)", ["-c", "quorum_timeout shard=7", str(log_path)], False),
        (f"3. {num_files:,}-file repo: rare token", ["zrg_rare_sentinel_token_9941", str(repo_dir)], True),
        (f"4. {num_files:,}-file repo: --sort path", ["--sort", "path", "zrg_rare_sentinel_token_9941", str(repo_dir)], False),
        (f"5. {num_files:,}-file repo: --files --hidden", ["--files", "--hidden", str(repo_dir)], True),
        (f"6. 200 files + {pack_mib} MiB binary pack (-U multiline)", ["-U", "-c", r"multiline_target_alpha\(\n\s+multiline_target_beta", str(pack_dir)], True),
    ]
    results = [run_paired_case(lbl, [stock, "--no-config", *fl], [zrg, "--no-config", *fl], env, args.runs, s) for lbl, fl, s in case_specs]

    if args.full and not IS_WINDOWS and shutil.which("git"):
        mut_file = repo_dir / "pkg_00/mod_00/unit_00000.rs"
        if "incremental_refresh_probe" not in (orig_mut := mut_file.read_text("utf-8")):
            mut_file.write_text(orig_mut + "\n// incremental_refresh_probe\n", encoding="utf-8")
        t_inc0 = time.perf_counter()
        subprocess.run([zrg, "--zrg-warm", str(repo_dir)], env=env, check=True, stdout=subprocess.DEVNULL)
        inc_ms = (time.perf_counter() - t_inc0) * 1000.0
        _, inc_sh, inc_src = run_timed_child([stock, "--no-config", "incremental_refresh_probe", str(repo_dir)], env, True)
        _, inc_zh, inc_zrc = run_timed_child([zrg, "--no-config", "incremental_refresh_probe", str(repo_dir)], env, True)
        if inc_sh != inc_zh or inc_src != inc_zrc or inc_src != 0:
            raise RuntimeError(f"Incremental refresh parity mismatch: stock=({inc_src}, {inc_sh}) vs zrg=({inc_zrc}, {inc_zh})")
        print(f"  7. {num_files:,}-file incremental .zidx refresh: {inc_ms:7.2f} ms  [SHA-256 match]")

        wt_dir = work / f"repo_{num_files}_wt"
        if not wt_dir.exists():
            if not (repo_dir / ".git").exists():
                subprocess.run(["git", "init", "-q", str(repo_dir)], check=True)
            subprocess.run(["git", "-C", str(repo_dir), "add", "-A"], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            if subprocess.run(["git", "-C", str(repo_dir), "rev-parse", "--verify", "HEAD"], check=False, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL).returncode != 0:
                subprocess.run(["git", "-C", str(repo_dir), "-c", "user.name=bench", "-c", "user.email=bench@example.invalid", "commit", "-qm", "init"], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            subprocess.run(["git", "-C", str(repo_dir), "worktree", "add", "-q", "--detach", str(wt_dir)], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        if not wt_dir.is_dir():
            raise RuntimeError(f"Failed to materialize linked Git worktree at {wt_dir}")
        results.append(run_paired_case(f"7. {num_files:,}-file linked worktree: rare token", [stock, "--no-config", "zrg_rare_sentinel_token_9941", str(wt_dir)], [zrg, "--no-config", "--index", "zrg_rare_sentinel_token_9941", str(wt_dir)], env, args.runs, True))

    gnu_grep_ver = probe_binary_version_line(Path("/usr/bin/grep")) if Path("/usr/bin/grep").is_file() else ""
    out_report = work / "reproduction_report.json"
    out_report.write_text(json.dumps({
        "generated_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "mode": "full" if args.full else "quick", "runs_per_case": args.runs,
        "host": {"system": platform.system(), "release": platform.release(), "machine": platform.machine(), "python": platform.python_version()},
        "binaries": {"zrg_path": str(zrg_bin), "zrg_version": zrg_ver, "stock_rg_path": str(stock_bin), "stock_rg_version": stock_ver, "gnu_grep_version": gnu_grep_ver},
        "results": results,
    }, indent=2) + "\n", encoding="utf-8")
    stop_watchers(zrg, env)
    print(f"\nSaved verified paired report to {out_report}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
