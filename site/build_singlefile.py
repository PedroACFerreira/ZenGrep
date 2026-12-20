"""
Bundle modular ZenGrep site sources + real staged repository files into a
100% standalone offline `site/index.html`, derive all benchmark charts/tables
directly from `bench/ARCHIVED_RESULTS.json` & `bench/ECOSYSTEM_COMPARISON.json`
(zero drift by construction), enforce zero copy/typography tells, and support
`--check` mode for CI verification.
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

SITE_DIR = Path(__file__).resolve().parent
REPO_ROOT = SITE_DIR.parent
SRC = SITE_DIR / "src"

COPY_TELL_RE = re.compile(r"[\u2014\u2013\u00b7]|&mdash;|&ndash;|&middot;|Fig\. ?0")
FORBIDDEN_TOKENS = ("#b8f23a", "#c795d6", 'font-size="10"', 'font-size="10.5"', 'font-size="11"', 'font-size="11.5"')

LOG256_TOOLS = (
    ("ZenGrep (laptop AVX2 mode)", "ZenGrep (laptop chip mode)", "tool-zrg-laptop", "alt"),
    ("ZenGrep (zrg)", "ZenGrep (zrg)", "tool-zrg", "win"),
    ("ugrep 7.5 (+AVX-512)", "ugrep 7.5", "tool-ugrep", "mid"),
    ("GNU grep 3.12", "GNU grep 3.12", "tool-grep", ""),
    ("The Silver Searcher (ag)", "The Silver Searcher (ag)", "tool-ag", ""),
    ("GNU awk 5.3", "GNU awk 5.3", "tool-awk", ""),
    ("ripgrep (rg)", "ripgrep 16.0.0 (rg)", "tool-rg", ""),
    ("git grep 2.56", "git grep 2.56", "tool-gitgrep", ""),
    ("ack 3.10 (Perl)", "ack 3.10", "tool-ack", ""),
)
REPO50K_TOOLS = (
    ("ZenGrep (warm catalog, sorted)", "ZenGrep (live-watched, sorted A-Z)", "tool-zrg", "win"),
    ("Google Code Search (csearch)*", "Google Code Search (csearch)*", "tool-csearch", "caveat"),
    ("ZenGrep (first run, no catalog)", "ZenGrep (brand-new folder, 1st run)", "tool-zrg", "alt"),
    ("ripgrep (rg, unsorted)", "ripgrep 16.0.0 (rg, unsorted)", "tool-rg", ""),
    ("ugrep 7.5 (unsorted)", "ugrep 7.5 (unsorted)", "tool-ugrep", "mid"),
    ("ugrep 7.5 (sorted A-Z)", "ugrep 7.5 (sorted A-Z)", "tool-ugrep", "mid"),
    ("GNU grep 3.12 (-rl)", "GNU grep 3.12 (-rl)", "tool-grep", ""),
    ("ripgrep (rg, sorted A-Z)", "ripgrep 16.0.0 (rg, sorted A-Z)", "kpi-repo", ""),
    ("The Silver Searcher (ag)", "The Silver Searcher (ag)", "tool-ag", ""),
    ("git grep 2.56 (tracked files)", "git grep 2.56", "tool-gitgrep", ""),
    ("ack 3.10 (Perl)", "ack 3.10", "tool-ack", ""),
)
SUPP_SPECS = (
    ("multiline_binary_packs", "200 files + 1 GB binary packs (-U multiline)"),
    ("pcre2_lookaround_50k", "50k repo: -P lookaround (?<=pub const )..."),
    ("hidden_search_50k", "50k repo: --hidden search (.zidx + .git)"),
    ("files_sortr_modified_50k", "50k repo: --files --sortr modified (IDE Glob)"),
    ("grep_shim_rl_50k", "50k repo: zrg-grep-shim vs GNU grep -rl"),
    ("files_sort_path_50k", "50k repo: --files --sort path (fzf / Telescope)"),
    ("files_hidden_50k", "50k repo: --files --hidden"),
    ("worktree_seed_20k", "20k Git linked worktree: .zidx seed vs cold"),
)
ECOSYSTEM_META = (
    ("ZenGrep (zrg)", "tool-zrg", True, "ZenGrep (zrg)", "ZenGrep (warm catalog, sorted)", "Yes (live OS watch)", False, "Yes", "Yes (built-in)", "Yes (built-in)"),
    ("Google Code Search*", "tool-csearch", False, None, "Google Code Search (csearch)*", "NO (goes stale!)", True, "Manual", "No", "No"),
    ("ugrep 7.5", "tool-ugrep", False, "ugrep 7.5 (+AVX-512)", "ugrep 7.5 (sorted A-Z)", "Yes", False, "Optional flag", "No", "No"),
    ("ripgrep 16.0.0 (rg)", "tool-rg", False, "ripgrep (rg)", "ripgrep (rg, sorted A-Z)", "Yes", False, "Yes", "No", "No"),
    ("The Silver Searcher", "tool-ag", False, "The Silver Searcher (ag)", "The Silver Searcher (ag)", "Yes", False, "Yes", "No", "No"),
    ("GNU grep 3.12", "tool-grep", False, "GNU grep 3.12", "GNU grep 3.12 (-rl)", "Yes", False, "No", "Old default", "No"),
    ("GNU awk 5.3", "tool-awk", False, "GNU awk 5.3", None, "Yes", False, "No", "No", "No"),
    ("git grep 2.56", "tool-gitgrep", False, "git grep 2.56", "git grep 2.56 (tracked files)", "Tracked files", False, "Git repos only", "No", "Git root"),
    ("ack 3.10", "tool-ack", False, "ack 3.10 (Perl)", "ack 3.10 (Perl)", "Yes", False, "Yes", "No", "No"),
    ("Python 3.14 script", "tool-python", False, "Python 3.14 re", None, "Yes", False, "No", "No", "No"),
)


def _row(name: str, hk: str, val: float, role: str, tag: str) -> dict:
    r: dict = {"name": name, "help": hk, "val": round(val, 2), "tag": tag}
    if role:
        r[role] = True
    return r


def derive_bench_data() -> dict:
    arch = json.loads((REPO_ROOT / "bench/ARCHIVED_RESULTS.json").read_text("utf-8"))
    eco = json.loads((REPO_ROOT / "bench/ECOSYSTEM_COMPARISON.json").read_text("utf-8"))
    by_mib = {r["size_mib"]: r for r in arch["size_crossover"]}
    by_files = {r["files"]: r for r in arch["repo_file_crossover"]}
    sc256, sc1024, rc50 = by_mib[256], by_mib[1024], by_files[50000]
    roof1 = next(r for r in arch["roofline"] if r["threads"] == 1)
    sub, supp, l256, r50 = arch["subdir_reuse_50k"], arch["supplementary_workloads"], eco["log_256m"], eco["repo_50k"]
    g1g, z256, py256, rg256 = supp["gnu_grep_1024m"], l256["ZenGrep (zrg)"], l256["Python 3.14 re"], l256["ripgrep (rg)"]
    z50, cs50, rgu50 = r50["ZenGrep (warm catalog, sorted)"], r50["Google Code Search (csearch)*"], r50["ripgrep (rg, unsorted)"]

    def l256_wtag(ek: str, v: float) -> str:
        if "AVX2" in ek:
            return f"{sc256['avx2_paired_speedup']:.2f}x faster than ripgrep"
        if ek == "ZenGrep (zrg)":
            return f"{sc256['paired_speedup']:.2f}x faster than ripgrep ({z256['rss_mb']:.2f} MiB RAM)"
        rt = v / z256["wall_ms"]
        sfx = f" ({v / 1000:.2f} sec)" if v >= 1000 else (" than ZenGrep" if "ugrep" in ek else "")
        return f"{rt:.0f}x slower{sfx}" if rt >= 100 else f"{rt:.1f}x slower{sfx}"

    def r50_wtag(ek: str, v: float) -> str:
        if "warm" in ek:
            return f"#1 Fastest overall - live, sorted & {z50['rss_mb']:.2f} MiB!"
        if "csearch" in ek:
            return f"{v:.2f} ms *GOES STALE ON EDITS!"
        if "first run" in ek:
            return f"Faster & leaner ({r50[ek]['rss_mb']:.2f} MiB) than cold rg"
        if "unsorted)" in ek and "ripgrep" in ek:
            return f"{v / z50['wall_ms']:.1f}x slower & {rgu50['rss_mb']:.2f} MiB RAM"
        if "sorted A-Z)" in ek and "ripgrep" in ek:
            return f"{rc50['paired_speedup']:.2f}x slower when sorted!"
        rt = v / z50["wall_ms"]
        return f"{rt:.0f}x slower" if rt >= 80 else f"{rt:.1f}x slower"

    def r50_ctag(ek: str, v: float) -> str:
        if "warm" in ek:
            return f"#1 Lowest CPU effort ({v:.2f} ms!)"
        if "csearch" in ek:
            return "*Manual stale index"
        if "first run" in ek:
            return f"{round((1 - v / rgu50['cpu_ms']) * 100)}% less CPU than unsorted rg"
        rt = round(v / z50["cpu_ms"])
        return f"{rt:,}x more CPU" + (" than warm ZenGrep" if ek == "ripgrep (rg, unsorted)" else ("!" if rt >= 1000 else ""))

    l256_rss = sorted([
        _row("GNU grep 3.12", "tool-grep", l256["GNU grep 3.12"]["rss_mb"], "alt", f"1-core stream ({l256['GNU grep 3.12']['wall_ms']:.0f} ms wait)"),
        _row("GNU awk 5.3", "tool-awk", l256["GNU awk 5.3"]["rss_mb"], "", f"1-core stream ({l256['GNU awk 5.3']['wall_ms']:.0f} ms wait)"),
        _row("ugrep 7.5", "tool-ugrep", l256["ugrep 7.5 (+AVX-512)"]["rss_mb"], "alt", f"1-core stream ({l256['ugrep 7.5 (+AVX-512)']['wall_ms']:.0f} ms wait)"),
        _row("ZenGrep (zrg, L2 pread)", "tool-zrg", z256["rss_mb"], "win", f"Fastest ({z256['wall_ms']:.2f} ms) at {rg256['rss_mb'] / z256['rss_mb']:.1f}x lower RAM vs rg!"),
        _row("ZenGrep (laptop chip mode)", "tool-zrg-laptop", l256["ZenGrep (laptop AVX2 mode)"]["rss_mb"], "alt", f"{l256['ZenGrep (laptop AVX2 mode)']['wall_ms']:.2f} ms in AVX2 laptop mode"),
        _row("ack 3.10", "tool-ack", l256["ack 3.10 (Perl)"]["rss_mb"], "", f"Perl line reader ({l256['ack 3.10 (Perl)']['wall_ms']:,.0f} ms wait)"),
        _row("The Silver Searcher (ag)", "tool-ag", l256["The Silver Searcher (ag)"]["rss_mb"], "", "Maps entire 256 MB file"),
        _row("git grep 2.56", "tool-gitgrep", l256["git grep 2.56"]["rss_mb"], "", "Loads entire 256 MB file"),
        _row("ripgrep 16.0.0 (rg)", "tool-rg", rg256["rss_mb"], "", "Maps entire 256 MB file"),
        _row("Python 3.14 script", "tool-python", py256["rss_mb"], "", f"Reads entire file ({py256['wall_ms']:,.0f} ms wait)"),
    ], key=lambda x: x["val"])

    r50_rss = sorted([
        _row(
            lbl, "tool-rg" if hk == "kpi-repo" else hk, r50[ek]["rss_mb"],
            "alt" if ek == "GNU grep 3.12 (-rl)" else ("" if rl == "mid" else rl),
            f"{r50[ek]['wall_ms']:.2f} ms sorted (#1 fastest & beats rg RAM!)" if "warm" in ek
            else (f"{r50[ek]['wall_ms']:.1f} ms cold walk (leaner than rg too!)" if "first run" in ek
                  else (f"{r50[ek]['wall_ms']:.2f} ms *stale after edits" if "csearch" in ek
                        else (f"1-core walk ({r50[ek]['wall_ms']:.1f} ms wait)" if "GNU grep" in ek else f"{r50[ek]['wall_ms']:.1f} ms wait"))),
        )
        for ek, lbl, hk, rl in REPO50K_TOOLS
    ], key=lambda x: x["val"])

    paired_bars = {
        "log256m": {
            "label": "Searching a 256 MB Log File for 8 Error Words (8 Tools + Laptop Mode)",
            "note": f"Every tool searched the exact same 256 MB log file ignoring capitalization across 5 runs. (Python 3.14 re also ran and took {py256['wall_ms']:,.2f} ms - {round(py256['wall_ms'] / z256['wall_ms'])}x slower than ZenGrep, omitted from Wait/CPU bars so faster tools stay readable; full 64-char SHA-256 parity verified between ZenGrep, ripgrep 16.0.0, and GNU grep 3.12.)",
            "wall": {"unit": "Wait time in milliseconds (shorter bar = faster)", "rows": sorted([_row(lb, hk, l256[ek]["wall_ms"], rl, l256_wtag(ek, l256[ek]["wall_ms"])) for ek, lb, hk, rl in LOG256_TOOLS], key=lambda x: x["val"])},
            "cpu": {"unit": "Total processor effort in ms across cores (shorter = cooler & less battery)", "rows": sorted([_row(lb, hk, l256[ek]["cpu_ms"], rl, f"{l256[ek]['cpu_ms']:.2f} ms CPU" if "AVX2" in ek else (f"{rg256['cpu_ms'] / z256['cpu_ms']:.1f}x less CPU than ripgrep" if ek == "ZenGrep (zrg)" else f"{l256[ek]['cpu_ms'] / z256['cpu_ms']:.1f}x more CPU")) for ek, lb, hk, rl in LOG256_TOOLS], key=lambda x: x["val"])},
            "rss": {"unit": "Standalone peak memory (RAM) used in MiB via /usr/bin/time (shorter = lighter)", "rows": l256_rss},
        },
        "repo50k": {
            "label": "Finding 1 Rare Name Across 50,000 Project Files (8 Tools, 11 Configurations)",
            "note": f"*ZenGrep ({z50['wall_ms']:.2f} ms, {z50['rss_mb']:.2f} MiB RSS) beats Google Code Search speed ({cs50['wall_ms']:.2f} ms, amber bar) AND beats ripgrep on both speed and memory while staying live after edits! Google Code Search queries a manual offline index that returns stale answers after edits, whereas ZenGrep's lightweight OS watcher updates automatically and exits after 15 idle minutes.",
            "wall": {"unit": "Wait time in milliseconds (shorter bar = faster)", "rows": sorted([_row(lb, hk, r50[ek]["wall_ms"], rl, r50_wtag(ek, r50[ek]["wall_ms"])) for ek, lb, hk, rl in REPO50K_TOOLS], key=lambda x: x["val"])},
            "cpu": {"unit": "Total processor effort in ms across all cores (shorter = less battery/heat)", "rows": sorted([_row(lb, hk, r50[ek]["cpu_ms"], rl, r50_ctag(ek, r50[ek]["cpu_ms"])) for ek, lb, hk, rl in REPO50K_TOOLS], key=lambda x: x["val"])},
            "rss": {"unit": "Standalone peak memory on 50,000-file search in MiB via /usr/bin/time", "rows": r50_rss},
        },
        "log1g": {
            "label": "Extreme Test: Giant 1 Gigabyte Log File (500,000 Pages of Text)",
            "note": f"Shows why L2-resident pread buffers matter on huge files: ripgrep 16.0.0 maps the entire {sc1024['ref_rss_mib']:,.2f} MiB file into memory, while ZenGrep finishes {sc1024['paired_speedup']:.2f}x-{sc1024['avx2_paired_speedup']:.2f}x faster in just {sc1024['cand_rss_mib']:.2f} MiB.",
            "wall": {"unit": "Wait time in milliseconds (shorter bar = faster)", "rows": [
                _row("ZenGrep (standard laptop mode)", "tool-zrg-laptop", sc1024["avx2_cand_wall_ms"], "alt", f"{sc1024['avx2_paired_speedup']:.2f}x faster than ripgrep"),
                _row("ZenGrep (modern desktop chip)", "tool-zrg", sc1024["cand_wall_ms"], "win", f"{sc1024['paired_speedup']:.2f}x faster than ripgrep"),
                _row("GNU grep 3.12", "tool-grep", g1g["wall_ms"], "", f"{g1g['wall_ms'] / sc1024['cand_wall_ms']:.1f}x slower than ZenGrep"),
                _row("ripgrep 16.0.0 (rg)", "tool-rg", sc1024["ref_wall_ms"], "", f"{sc1024['ref_wall_ms'] / 1000:.2f} seconds wait"),
            ]},
            "cpu": {"unit": "Total processor effort in milliseconds (shorter = less power)", "rows": [
                _row("ZenGrep (laptop AVX2)", "tool-zrg-laptop", sc1024["avx2_cand_cpu_ms"], "alt", f"{sc1024['ref_cpu_ms'] / sc1024['avx2_cand_cpu_ms']:.1f}x less CPU than ripgrep"),
                _row("ZenGrep (desktop AVX-512)", "tool-zrg", sc1024["cand_cpu_ms"], "win", f"{sc1024['ref_cpu_ms'] / sc1024['cand_cpu_ms']:.1f}x less CPU than ripgrep"),
                _row("GNU grep 3.12", "tool-grep", g1g["cpu_ms"], "", f"{g1g['cpu_ms'] / sc1024['cand_cpu_ms']:.1f}x more CPU"),
                _row("ripgrep 16.0.0 (rg)", "tool-rg", sc1024["ref_cpu_ms"], "", f"{sc1024['ref_cpu_ms'] / sc1024['cand_cpu_ms']:.1f}x more CPU"),
            ]},
            "rss": {"unit": "Standalone peak memory (RAM) used in MiB (shorter = saves gigabytes of RAM)", "rows": [
                _row("GNU grep 3.12", "tool-grep", g1g["rss_mb"], "alt", f"Small buffer, {g1g['wall_ms'] / sc1024['cand_wall_ms']:.1f}x slower"),
                _row("ZenGrep (256 KiB L2 pread buffers)", "tool-zrg", sc1024["cand_rss_mib"], "win", f"Saves {sc1024['ref_rss_mib'] - sc1024['cand_rss_mib']:,.1f} MiB of RAM vs ripgrep ({round(sc1024['ref_rss_mib'] / sc1024['cand_rss_mib'])}x less)!"),
                _row("ripgrep 16.0.0 (rg)", "tool-rg", sc1024["ref_rss_mib"], "", f"{sc1024['ref_rss_mib'] / 1000:.2f} GiB RAM spike"),
            ]},
        },
        "subdir50k": {
            "label": "AI Assistant Habit: Searching 12 Subfolders Inside a 50,000-File Project",
            "note": "AI bots frequently scope searches to selected subfolders with --sort path --max-filesize 1M. ZenGrep slices the parent project's live catalog once instead of re-walking.",
            "wall": {"unit": "Wait time in milliseconds (shorter bar = faster)", "rows": [_row("ZenGrep (reuses parent catalog)", "ch-03", sub["cand_wall_ms"], "win", f"{sub['paired_speedup']:.2f}x faster than ripgrep"), _row("ripgrep 16.0.0 (rg)", "tool-rg", sub["ref_wall_ms"], "", "Walks subfolders every time")]},
            "cpu": {"unit": "Total processor effort in ms (shorter = lighter)", "rows": [_row("ZenGrep (parent catalog slice)", "ch-03", sub["cand_cpu_ms"], "win", f"{sub['paired_cpu_ratio']:.1f}x less CPU effort"), _row("ripgrep 16.0.0 (rg)", "tool-rg", sub["ref_cpu_ms"], "", "Repeated folder crawl")]},
            "rss": {"unit": "Standalone peak memory used in MiB", "rows": [_row("ZenGrep", "tool-zrg", sub["cand_rss_mib"], "win", f"{sub['cand_wall_ms']:.2f} ms ({sub['paired_speedup']:.2f}x faster & leaner!)"), _row("ripgrep 16.0.0 (rg)", "tool-rg", sub["ref_rss_mib"], "alt", f"{sub['ref_wall_ms']:.2f} ms wait")]},
        },
    }

    rc, sc = eco["repo_curve"], eco["size_curve"]
    scale_curves = {
        "files": {
            "title": "Wait Time as Project Size Grows (200 to 50,000 Files, lower line = faster)",
            "xLabels": ["200 files", "1k files", "5k files", "20k files", "50k files"], "maxY": 180, "yTicks": [0, 40, 80, 120, 170],
            "series": [
                {"key": "zrg", "name": "ZenGrep (sorted A-Z)", "color": "var(--accent)", "width": 3.0, "vals": [r["zrg_warm"] for r in rc]},
                {"key": "rg_u", "name": "ripgrep 16.0.0 (unsorted)", "color": "var(--series-5)", "width": 2.0, "vals": [r["rg_unsorted"] for r in rc]},
                {"key": "ugrep", "name": "ugrep 7.5", "color": "var(--series-2)", "width": 2.0, "vals": [r["ugrep"] for r in rc]},
                {"key": "grep", "name": "GNU grep (-rl)", "color": "var(--series-4)", "width": 2.0, "vals": [r["grep"] for r in rc]},
                {"key": "rg_s", "name": "ripgrep 16.0.0 (sorted A-Z)", "color": "var(--series-3)", "width": 2.0, "vals": [r["rg_sorted"] for r in rc]},
                {"key": "ag", "name": "Silver Searcher (ag)", "color": "var(--series-6)", "width": 1.9, "vals": [r["ag"] for r in rc]},
            ],
        },
        "mib": {
            "title": "Wait Time as Log File Grows (1 MB to 256 MB, lower line = faster)",
            "xLabels": [f"{r['mib']} MB" for r in sc], "maxY": 335, "yTicks": [0, 50, 100, 200, 325],
            "series": [
                {"key": "zrg", "name": "ZenGrep (zrg)", "color": "var(--accent)", "width": 3.0, "vals": [r["zrg"] for r in sc]},
                {"key": "ugrep", "name": "ugrep 7.5", "color": "var(--series-2)", "width": 2.2, "vals": [r["ugrep"] for r in sc]},
                {"key": "grep", "name": "GNU grep 3.12", "color": "var(--series-5)", "width": 2.0, "vals": [r["grep"] for r in sc]},
                {"key": "ag", "name": "Silver Searcher (ag)", "color": "var(--series-6)", "width": 1.9, "vals": [r["ag"] for r in sc]},
                {"key": "rg", "name": "ripgrep 16.0.0 (rg)", "color": "var(--series-4)", "width": 2.2, "vals": [r["rg"] for r in sc]},
            ],
        },
    }

    l256_avx2 = l256["ZenGrep (laptop AVX2 mode)"]
    return {
        "pairedBars": paired_bars,
        "scaleCurves": scale_curves,
        "roofline": [
            {"threads": "1 core" if r["threads"] == 1 else ("4 cores*" if r["threads"] == 4 else f"{r['threads']} cores"), "stock": r["stock_gib_s"], "avx2": r["avx2_gib_s"], "avx512": r["avx512_gib_s"], "zrgRss": r["avx512_rss_mib"], "stockRss": r["stock_rss_mib"]}
            for r in arch["roofline"]
        ],
        "ecosystemMatrix": [
            {
                "tool": t, "help": hk, "win": w,
                "log": ("Manual index" if "Google" in t else "N/A") if lk is None else f"{l256[lk]['wall_ms']:,.2f} ms",
                "repo": ("Single-file tool" if "awk" in t else "Slow custom") if rk is None else f"{r50[rk]['wall_ms']:,.2f} ms" + ("*" if rk.endswith("*") else ""),
                "fresh": fr, "warnFresh": wf, "junk": jk, "ai": ai, "disk": dk,
            }
            for t, hk, w, lk, rk, fr, wf, jk, ai, dk in ECOSYSTEM_META
        ],
        "ablations": [
            {"arm": "256 MiB log: Stock ripgrep 16.0.0", "wallMs": sc256["ref_wall_ms"], "cpuMs": sc256["ref_cpu_ms"], "rssMib": sc256["ref_rss_mib"]},
            {"arm": "256 MiB log: ZenGrep 1-core AVX-512 (-j1)", "wallMs": roof1["avx512_wall_ms"], "cpuMs": roof1["avx512_cpu_ms"], "rssMib": roof1["avx512_rss_mib"]},
            {"arm": "256 MiB log: ZenGrep laptop AVX2 + Chunk-0", "wallMs": l256_avx2["wall_ms"], "cpuMs": l256_avx2["cpu_ms"], "rssMib": l256_avx2["rss_mb"]},
            {"arm": "256 MiB log: ZenGrep AVX-512 + Chunk-0", "wallMs": sc256["cand_wall_ms"], "cpuMs": sc256["cand_cpu_ms"], "rssMib": sc256["cand_rss_mib"]},
            {"arm": "1 GiB log: Stock ripgrep 16.0.0", "wallMs": sc1024["ref_wall_ms"], "cpuMs": sc1024["ref_cpu_ms"], "rssMib": sc1024["ref_rss_mib"]},
            {"arm": "1 GiB log: ZenGrep AVX-512 + Chunk-0 pread", "wallMs": sc1024["cand_wall_ms"], "cpuMs": sc1024["cand_cpu_ms"], "rssMib": sc1024["cand_rss_mib"]},
        ],
        "supplementary": [
            {"name": lbl, "refMs": supp[k]["ref_wall_ms"], "zrgMs": supp[k]["cand_wall_ms"], "speedup": f"{supp[k]['paired_speedup']:.2f}x", "ramNote": f"{supp[k]['ref_rss_mib']:,.1f} -> {supp[k]['cand_rss_mib']:,.1f} MiB"}
            for k, lbl in SUPP_SPECS
        ],
        "idxFootprint": [
            _row(
                f"ZenGrep ZRGIDX08 catalog ({nf:,} files)", "", by_files[nf]["zidx_size_mib"], "win" if nf >= 50000 else "alt",
                f"{by_files[nf]['cand_wall_ms']:.2f} ms sorted ({by_files[nf]['paired_speedup']:.2f}x faster, {by_files[nf]['cand_rss_mib']:.2f} MiB RAM)" if nf >= 50000
                else f"{by_files[nf]['cand_wall_ms']:.2f} ms sorted search ({by_files[nf]['paired_speedup']:.2f}x faster)",
            )
            for nf in (5000, 20000, 50000, 100000)
        ],
    }


def normalize_embedded_repo_file(text: str) -> str:
    return text.replace("\u2014", "-").replace("\u2013", "-").replace("\u00b7", "/").replace("&mdash;", "-").replace("&ndash;", "-").replace("&middot;", "/")


def build_repo_entry(rel_path: str, tag: str, max_lines: int | None = None) -> dict:
    lines = (REPO_ROOT / rel_path).read_text("utf-8", errors="replace").splitlines()
    truncated = max_lines is not None and len(lines) > max_lines
    return {"path": rel_path, "tag": tag, "content": normalize_embedded_repo_file("\n".join(lines[:max_lines] if truncated else lines)), "truncated": truncated, "total_lines": len(lines)}


def build_outputs() -> tuple[str, int]:
    raw_src: dict[str, str] = {}
    for name in ("styles.css", "data_bench.js", "data_chapters.js", "app.js", "part_head.html", "part_tail.html"):
        txt = (SRC / name).read_text("utf-8")
        if bad_src := COPY_TELL_RE.findall(txt):
            raise SystemExit(f"Copy-tell check failed directly in site/src/{name}: {bad_src[:5]}")
        raw_src[name] = txt

    combined_js = raw_src["data_bench.js"] + "\n" + raw_src["data_chapters.js"] + "\n" + raw_src["app.js"]
    for forbidden in FORBIDDEN_TOKENS:
        if forbidden in combined_js:
            raise SystemExit(f"Theme/accessibility violation in site/src/*: found forbidden hardcoded token {forbidden!r}")

    readme_raw = (REPO_ROOT / "README.md").read_text("utf-8")
    if bad_readme := COPY_TELL_RE.findall(readme_raw):
        raise SystemExit(f"Copy-tell check failed in README.md: {bad_readme[:5]}")
    if re.search(r"\b[0-9,]+\s+passing,\s+0\s+failed\b", readme_raw):
        raise SystemExit("Unexpected test-count brag found in README.md")

    staged_files = [
        build_repo_entry("README.md", "Root Doc"),
        build_repo_entry("docs/ARCHITECTURE.md", "Deep Dive"),
        build_repo_entry("docs/BENCHMARKS.md", "Paired Data"),
        build_repo_entry("docs/ADAPTERS.md", "Setup"),
        build_repo_entry("scripts/install.sh", "Installer"),
        build_repo_entry("bench/reproduce.py", "Replay Kit", 200),
        build_repo_entry("bench/ECOSYSTEM_COMPARISON.json", "10 Tools"),
        build_repo_entry("bench/ARCHIVED_RESULTS.json", "Raw JSON", 140),
        build_repo_entry("flake.nix", "Nix Flake"),
        build_repo_entry("HomebrewFormula/zengrep.rb", "Homebrew"),
        build_repo_entry("crates/core/doctor.rs", "Rust CLI", 160),
        build_repo_entry("crates/core/index_build.rs", "Inc Builder", 150),
        build_repo_entry("crates/core/files_index.rs", "File Catalog", 150),
        build_repo_entry("crates/regex/src/simd_accel.rs", "SIMD Engine", 145),
        build_repo_entry("crates/grep-shim/src/main.rs", "POSIX Shim", 145),
    ]

    data_js = (
        raw_src["data_bench.js"] + "\nObject.assign(window.ZRG_BENCH, " + json.dumps(derive_bench_data(), ensure_ascii=True) + ");\n"
        + raw_src["data_chapters.js"] + "\nwindow.ZRG_REPO_FILES = " + json.dumps(staged_files, ensure_ascii=True) + ";\n"
    )
    full = (raw_src["part_head.html"] + "\n" + raw_src["part_tail.html"]).replace("/*__INLINE_CSS__*/", raw_src["styles.css"]).replace("/*__INLINE_DATA__*/", data_js).replace("/*__INLINE_APP__*/", raw_src["app.js"])
    if bad := COPY_TELL_RE.findall(full):
        raise SystemExit(f"Copy-tell check failed in bundled output: {bad[:5]}")
    return full, len(staged_files)


def main() -> int:
    ap = argparse.ArgumentParser(description="Build or check standalone site/index.html")
    ap.add_argument("--check", action="store_true", help="Verify site/index.html is up-to-date")
    args = ap.parse_args()
    full, num_files = build_outputs()
    out = SITE_DIR / "index.html"
    if args.check:
        if not out.is_file() or out.read_text("utf-8") != full:
            print("FAIL: site/index.html is out of sync with site/src/* or embedded repo files; run `python3 site/build_singlefile.py`", file=sys.stderr)
            return 1
        print(f"OK: {out} is up-to-date and benchmark-synced ({len(full):,} bytes, 0 copy tells)")
        return 0
    out.write_text(full, encoding="utf-8")
    print(f"Built standalone {out} ({out.stat().st_size:,} bytes, {num_files} real repo files embedded, 0 copy tells)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
