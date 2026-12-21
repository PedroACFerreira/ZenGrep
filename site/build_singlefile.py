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
    ("ZenGrep (laptop AVX2 mode)", "zrg (AVX2 laptop)", "tool-zrg-laptop", "alt"),
    ("ZenGrep (zrg)", "zrg (ZenGrep)", "tool-zrg", "win"),
    ("ugrep 7.5 (+AVX-512)", "ugrep 7.5", "tool-ugrep", "mid"),
    ("GNU grep 3.12", "GNU grep 3.12", "tool-grep", ""),
    ("The Silver Searcher (ag)", "ag (Silver Searcher)", "tool-ag", ""),
    ("GNU awk 5.3", "GNU awk 5.3", "tool-awk", ""),
    ("ripgrep (rg)", "ripgrep 16.0.0", "tool-rg", ""),
    ("git grep 2.56", "git grep 2.56", "tool-gitgrep", ""),
    ("ack 3.10 (Perl)", "ack 3.10", "tool-ack", ""),
)
REPO50K_TOOLS = (
    ("ZenGrep (warm catalog, sorted)", "zrg (repeat, sorted)", "tool-zrg", "win"),
    ("Google Code Search (csearch)*", "csearch* (manual)", "tool-csearch", "caveat"),
    ("ZenGrep (first run, no catalog)", "zrg (1st run, cold)", "tool-zrg", "alt"),
    ("ripgrep (rg, unsorted)", "ripgrep 16.0 (unsorted)", "tool-rg", ""),
    ("ugrep 7.5 (unsorted)", "ugrep 7.5", "tool-ugrep", "mid"),
    ("GNU grep 3.12 (-rl)", "GNU grep 3.12", "tool-grep", ""),
    ("ripgrep (rg, sorted A-Z)", "ripgrep 16.0 (sorted)", "kpi-repo", ""),
    ("The Silver Searcher (ag)", "ag (Silver Searcher)", "tool-ag", ""),
    ("git grep 2.56 (tracked files)", "git grep 2.56", "tool-gitgrep", ""),
    ("ack 3.10 (Perl)", "ack 3.10", "tool-ack", ""),
)
SUPP_SPECS = (
    ("multiline_binary_packs", "1 GB binary packs (-U)"),
    ("pcre2_lookaround_50k", "50k: -P lookaround"),
    ("hidden_search_50k", "50k: --hidden search"),
    ("files_sortr_modified_50k", "50k: --files --sortr modified"),
    ("grep_shim_rl_50k", "50k: grep -rl via shim"),
    ("files_sort_path_50k", "50k: --files --sort path"),
    ("files_hidden_50k", "50k: --files --hidden"),
    ("worktree_seed_20k", "20k linked worktree seed"),
)
ECOSYSTEM_META = (
    ("zrg (ZenGrep)", "tool-zrg", True, "ZenGrep (zrg)", "ZenGrep (warm catalog, sorted)", "Live", False, "Yes", "Yes", "Yes"),
    ("csearch*", "tool-csearch", False, None, "Google Code Search (csearch)*", "Stale*", True, "Manual", "No", "No"),
    ("ugrep 7.5", "tool-ugrep", False, "ugrep 7.5 (+AVX-512)", "ugrep 7.5 (sorted A-Z)", "Yes", False, "Flag", "No", "No"),
    ("ripgrep 16.0", "tool-rg", False, "ripgrep (rg)", "ripgrep (rg, sorted A-Z)", "Yes", False, "Yes", "No", "No"),
    ("ag", "tool-ag", False, "The Silver Searcher (ag)", "The Silver Searcher (ag)", "Yes", False, "Yes", "No", "No"),
    ("GNU grep 3.12", "tool-grep", False, "GNU grep 3.12", "GNU grep 3.12 (-rl)", "Yes", False, "No", "Base", "No"),
    ("git grep 2.56", "tool-gitgrep", False, "git grep 2.56", "git grep 2.56 (tracked files)", "Tracked", False, "Git", "No", "Repo"),
    ("ack 3.10", "tool-ack", False, "ack 3.10 (Perl)", "ack 3.10 (Perl)", "Yes", False, "Yes", "No", "No"),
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
    sub, supp, l256, r50 = arch["subdir_reuse_50k"], arch["supplementary_workloads"], eco["log_256m"], eco["repo_50k"]
    g1g, z256, rg256 = supp["gnu_grep_1024m"], l256["ZenGrep (zrg)"], l256["ripgrep (rg)"]
    z50, rgu50 = r50["ZenGrep (warm catalog, sorted)"], r50["ripgrep (rg, unsorted)"]

    def l256_wtag(ek: str, v: float) -> str:
        if "AVX2" in ek:
            return f"{sc256['avx2_paired_speedup']:.0f}x vs rg"
        if ek == "ZenGrep (zrg)":
            return f"{sc256['paired_speedup']:.0f}x vs rg"
        rt = v / z256["wall_ms"]
        return f"{rt:.0f}x slower" if rt >= 20 else f"{rt:.1f}x slower"

    def r50_wtag(ek: str, v: float) -> str:
        if "warm" in ek:
            return "live + sorted"
        if "csearch" in ek:
            return "stale on edit*"
        if "first run" in ek:
            return "cold 1st run"
        if "sorted A-Z)" in ek and "ripgrep" in ek:
            return f"{rc50['paired_speedup']:.0f}x slower"
        rt = v / z50["wall_ms"]
        return f"{rt:.0f}x slower" if rt >= 15 else f"{rt:.1f}x slower"

    def r50_ctag(ek: str, v: float) -> str:
        if "warm" in ek:
            return "lowest CPU"
        if "csearch" in ek:
            return "stale*"
        if "first run" in ek:
            return f"-{round((1 - v / rgu50['cpu_ms']) * 100)}% vs rg"
        return f"{round(v / z50['cpu_ms']):,}x CPU"

    l256_rss = sorted([
        _row("GNU grep 3.12", "tool-grep", l256["GNU grep 3.12"]["rss_mb"], "alt", "1-core"),
        _row("GNU awk 5.3", "tool-awk", l256["GNU awk 5.3"]["rss_mb"], "", "1-core"),
        _row("ugrep 7.5", "tool-ugrep", l256["ugrep 7.5 (+AVX-512)"]["rss_mb"], "alt", "1-core"),
        _row("zrg (ZenGrep)", "tool-zrg", z256["rss_mb"], "win", f"{rg256['rss_mb'] / z256['rss_mb']:.0f}x less vs rg"),
        _row("zrg (AVX2 laptop)", "tool-zrg-laptop", l256["ZenGrep (laptop AVX2 mode)"]["rss_mb"], "alt", "256 KiB pread"),
        _row("ack 3.10", "tool-ack", l256["ack 3.10 (Perl)"]["rss_mb"], "", "Perl"),
        _row("ag (Silver Searcher)", "tool-ag", l256["The Silver Searcher (ag)"]["rss_mb"], "", "full mmap"),
        _row("git grep 2.56", "tool-gitgrep", l256["git grep 2.56"]["rss_mb"], "", "full load"),
        _row("ripgrep 16.0.0", "tool-rg", rg256["rss_mb"], "", "full mmap"),
    ], key=lambda x: x["val"])

    r50_rss = sorted([
        _row(
            lbl, "tool-rg" if hk == "kpi-repo" else hk, r50[ek]["rss_mb"],
            "alt" if ek == "GNU grep 3.12 (-rl)" else ("" if rl == "mid" else rl),
            f"{r50[ek]['wall_ms']:.2f} ms" if "warm" in ek else ("stale*" if "csearch" in ek else f"{r50[ek]['wall_ms']:.1f} ms"),
        )
        for ek, lbl, hk, rl in REPO50K_TOOLS
    ], key=lambda x: x["val"])

    paired_bars = {
        "repo50k": {
            "label": "50,000-file repo search",
            "note": "*csearch uses a manual offline index; zrg stays live on edits.",
            "wall": {"unit": "ms (shorter wins)", "rows": sorted([_row(lb, hk, r50[ek]["wall_ms"], rl, r50_wtag(ek, r50[ek]["wall_ms"])) for ek, lb, hk, rl in REPO50K_TOOLS], key=lambda x: x["val"])},
            "cpu": {"unit": "CPU ms (shorter wins)", "rows": sorted([_row(lb, hk, r50[ek]["cpu_ms"], rl, r50_ctag(ek, r50[ek]["cpu_ms"])) for ek, lb, hk, rl in REPO50K_TOOLS], key=lambda x: x["val"])},
            "rss": {"unit": "Peak MiB RAM (shorter wins)", "rows": r50_rss},
        },
        "log256m": {
            "label": "256 MB log (8 case-insensitive words)",
            "note": "5 interleaved runs, SHA-256 identical output.",
            "wall": {"unit": "ms (shorter wins)", "rows": sorted([_row(lb, hk, l256[ek]["wall_ms"], rl, l256_wtag(ek, l256[ek]["wall_ms"])) for ek, lb, hk, rl in LOG256_TOOLS], key=lambda x: x["val"])},
            "cpu": {"unit": "CPU ms (shorter wins)", "rows": sorted([_row(lb, hk, l256[ek]["cpu_ms"], rl, "AVX2" if "AVX2" in ek else (f"{rg256['cpu_ms'] / z256['cpu_ms']:.1f}x less vs rg" if ek == "ZenGrep (zrg)" else f"{l256[ek]['cpu_ms'] / z256['cpu_ms']:.0f}x CPU")) for ek, lb, hk, rl in LOG256_TOOLS], key=lambda x: x["val"])},
            "rss": {"unit": "Peak MiB RAM (shorter wins)", "rows": l256_rss},
        },
        "log1g": {
            "label": "1 GiB log (8 case-insensitive words)",
            "note": "256 KiB L2 pread buffers vs whole-file mmap.",
            "wall": {"unit": "ms (shorter wins)", "rows": [
                _row("zrg (AVX2 laptop)", "tool-zrg-laptop", sc1024["avx2_cand_wall_ms"], "alt", f"{sc1024['avx2_paired_speedup']:.0f}x vs rg"),
                _row("zrg (AVX-512)", "tool-zrg", sc1024["cand_wall_ms"], "win", f"{sc1024['paired_speedup']:.0f}x vs rg"),
                _row("GNU grep 3.12", "tool-grep", g1g["wall_ms"], "", f"{g1g['wall_ms'] / sc1024['cand_wall_ms']:.0f}x slower"),
                _row("ripgrep 16.0.0", "tool-rg", sc1024["ref_wall_ms"], "", f"{sc1024['ref_wall_ms'] / 1000:.2f} s"),
            ]},
            "cpu": {"unit": "CPU ms (shorter wins)", "rows": [
                _row("zrg (AVX2 laptop)", "tool-zrg-laptop", sc1024["avx2_cand_cpu_ms"], "alt", f"{sc1024['ref_cpu_ms'] / sc1024['avx2_cand_cpu_ms']:.1f}x less"),
                _row("zrg (AVX-512)", "tool-zrg", sc1024["cand_cpu_ms"], "win", f"{sc1024['ref_cpu_ms'] / sc1024['cand_cpu_ms']:.1f}x less"),
                _row("GNU grep 3.12", "tool-grep", g1g["cpu_ms"], "", f"{g1g['cpu_ms'] / sc1024['cand_cpu_ms']:.1f}x CPU"),
                _row("ripgrep 16.0.0", "tool-rg", sc1024["ref_cpu_ms"], "", f"{sc1024['ref_cpu_ms'] / sc1024['cand_cpu_ms']:.1f}x CPU"),
            ]},
            "rss": {"unit": "Peak MiB RAM (shorter wins)", "rows": [
                _row("GNU grep 3.12", "tool-grep", g1g["rss_mb"], "alt", f"{g1g['wall_ms']:.0f} ms"),
                _row("zrg (ZenGrep)", "tool-zrg", sc1024["cand_rss_mib"], "win", f"{round(sc1024['ref_rss_mib'] / sc1024['cand_rss_mib'])}x less vs rg"),
                _row("ripgrep 16.0.0", "tool-rg", sc1024["ref_rss_mib"], "", "1.03 GiB mmap"),
            ]},
        },
        "subdir50k": {
            "label": "12 subfolders in 50k repo (--sort path)",
            "note": "Reuses parent repo catalog without re-walking.",
            "wall": {"unit": "ms (shorter wins)", "rows": [_row("zrg (ZenGrep)", "ch-03", sub["cand_wall_ms"], "win", f"{sub['paired_speedup']:.1f}x vs rg"), _row("ripgrep 16.0.0", "tool-rg", sub["ref_wall_ms"], "", "re-walks")]},
            "cpu": {"unit": "CPU ms (shorter wins)", "rows": [_row("zrg (ZenGrep)", "ch-03", sub["cand_cpu_ms"], "win", f"{sub['paired_cpu_ratio']:.0f}x less"), _row("ripgrep 16.0.0", "tool-rg", sub["ref_cpu_ms"], "", "re-walks")]},
            "rss": {"unit": "Peak MiB RAM (shorter wins)", "rows": [_row("zrg (ZenGrep)", "tool-zrg", sub["cand_rss_mib"], "win", f"{sub['cand_wall_ms']:.2f} ms"), _row("ripgrep 16.0.0", "tool-rg", sub["ref_rss_mib"], "alt", f"{sub['ref_wall_ms']:.2f} ms")]},
        },
    }

    rc, sc = eco["repo_curve"], eco["size_curve"]
    scale_curves = {
        "files": {
            "title": "Wait time by repo size (ms, lower wins)",
            "xLabels": ["200", "1k", "5k", "20k", "50k"], "maxY": 180, "yTicks": [0, 40, 80, 120, 170],
            "series": [
                {"key": "zrg", "name": "zrg (sorted)", "color": "var(--accent)", "width": 3.0, "vals": [r["zrg_warm"] for r in rc]},
                {"key": "rg_u", "name": "rg (unsorted)", "color": "var(--series-5)", "width": 2.0, "vals": [r["rg_unsorted"] for r in rc]},
                {"key": "ugrep", "name": "ugrep 7.5", "color": "var(--series-2)", "width": 2.0, "vals": [r["ugrep"] for r in rc]},
                {"key": "grep", "name": "GNU grep", "color": "var(--series-4)", "width": 2.0, "vals": [r["grep"] for r in rc]},
                {"key": "rg_s", "name": "rg (sorted)", "color": "var(--series-3)", "width": 2.0, "vals": [r["rg_sorted"] for r in rc]},
                {"key": "ag", "name": "ag", "color": "var(--series-6)", "width": 1.9, "vals": [r["ag"] for r in rc]},
            ],
        },
        "mib": {
            "title": "Wait time by log size (ms, lower wins)",
            "xLabels": [f"{r['mib']}M" for r in sc], "maxY": 335, "yTicks": [0, 50, 100, 200, 325],
            "series": [
                {"key": "zrg", "name": "zrg", "color": "var(--accent)", "width": 3.0, "vals": [r["zrg"] for r in sc]},
                {"key": "ugrep", "name": "ugrep 7.5", "color": "var(--series-2)", "width": 2.2, "vals": [r["ugrep"] for r in sc]},
                {"key": "grep", "name": "GNU grep", "color": "var(--series-5)", "width": 2.0, "vals": [r["grep"] for r in sc]},
                {"key": "ag", "name": "ag", "color": "var(--series-6)", "width": 1.9, "vals": [r["ag"] for r in sc]},
                {"key": "rg", "name": "ripgrep 16.0", "color": "var(--series-4)", "width": 2.2, "vals": [r["rg"] for r in sc]},
            ],
        },
    }

    return {
        "pairedBars": paired_bars,
        "scaleCurves": scale_curves,
        "roofline": [
            {"threads": "1c" if r["threads"] == 1 else f"{r['threads']}c", "stock": r["stock_gib_s"], "avx2": r["avx2_gib_s"], "avx512": r["avx512_gib_s"], "zrgRss": r["avx512_rss_mib"], "stockRss": r["stock_rss_mib"]}
            for r in arch["roofline"]
        ],
        "ecosystemMatrix": [
            {
                "tool": t, "help": hk, "win": w,
                "log": "Index" if lk is None else f"{l256[lk]['wall_ms']:,.1f} ms",
                "repo": f"{r50[rk]['wall_ms']:,.2f} ms" + ("*" if rk and rk.endswith("*") else ""),
                "fresh": fr, "warnFresh": wf, "junk": jk, "ai": ai, "disk": dk,
            }
            for t, hk, w, lk, rk, fr, wf, jk, ai, dk in ECOSYSTEM_META
        ],
        "supplementary": [
            {"name": lbl, "refMs": supp[k]["ref_wall_ms"], "zrgMs": supp[k]["cand_wall_ms"], "speedup": f"{supp[k]['paired_speedup']:.1f}x", "ramNote": f"{supp[k]['ref_rss_mib']:,.0f} -> {supp[k]['cand_rss_mib']:,.1f} MiB"}
            for k, lbl in SUPP_SPECS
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
        build_repo_entry("README.md", "README"),
        build_repo_entry("docs/ARCHITECTURE.md", "Arch"),
        build_repo_entry("docs/BENCHMARKS.md", "Bench"),
        build_repo_entry("docs/ADAPTERS.md", "Agents"),
        build_repo_entry("scripts/install.sh", "Install"),
        build_repo_entry("bench/reproduce.py", "Replay", 200),
        build_repo_entry("bench/ECOSYSTEM_COMPARISON.json", "10 Tools"),
        build_repo_entry("bench/ARCHIVED_RESULTS.json", "Raw JSON", 140),
        build_repo_entry("flake.nix", "Nix"),
        build_repo_entry("HomebrewFormula/zengrep.rb", "Brew"),
        build_repo_entry("crates/core/doctor.rs", "Doctor", 160),
        build_repo_entry("crates/core/index_build.rs", "Index", 150),
        build_repo_entry("crates/core/files_index.rs", "Catalog", 150),
        build_repo_entry("crates/regex/src/simd_accel.rs", "SIMD", 145),
        build_repo_entry("crates/grep-shim/src/main.rs", "Shim", 145),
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
