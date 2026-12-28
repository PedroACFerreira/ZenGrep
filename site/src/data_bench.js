/* Short 1-line '?' tooltips. Benchmark data comes from bench/*.json via site/build_singlefile.py. */
window.ZRG_HELP = {
  "kpi-repo": { title: "Up to 18x faster repeat repo search", body: "3.7 MiB trigram index in ~/.cache/zrg paired with an OS file watcher that auto-exits after 15m idle (1.38 ms vs 24.7 ms on 50k files).", term: "ZRGIDX10 + inotify/FSEvents" },
  "kpi-log": { title: "Up to 50x faster multi-word logs", body: "AVX-512, AVX2, and ARM64 NEON check up to 16 case-insensitive words in one pass across sliced pread buffers (26.3 ms vs 1,291 ms on 1 GiB).", term: "Multi-tier SIMD nibble LUT" },
  "kpi-ram": { title: "Up to 123x less log RAM", body: "Reuses 256 KiB L2-resident pread64 buffers (8.4 MiB RSS) instead of mapping whole 1 GiB files (1,030 MiB).", term: "Chunk-0 probe + 256 KiB pread" },
  "kpi-live": { title: "Up to 85x faster on binary packs", body: "64 KiB early NUL check skips 1 GiB binary blobs before multiline heap allocation (6.7 MiB vs 1,030 MiB).", term: "Early 64 KiB NUL cutoff" },
  "tool-zrg": { title: "ZenGrep (zrg)", body: "Drop-in ripgrep 16.0.0 with live trigram index, SIMD multi-word prefilter, L2 streaming, and agent wiring.", term: "MIT OR Unlicense" },
  "tool-zrg-laptop": { title: "zrg (AVX2 laptop mode)", body: "256-bit AVX2 hits the same ~33-35 GiB/s memory bandwidth ceiling as AVX-512 by 8 cores.", term: "ZRG_SIMD_TIER=avx2" },
  "tool-rg": { title: "ripgrep 16.0.0", body: "Upstream baseline ZenGrep builds upon with 100% flag and output compatibility.", term: "BurntSushi/ripgrep 16.0.0" },
  "tool-ugrep": { title: "ugrep 7.5", body: "C++ search tool with SIMD acceleration; re-walks files on every query.", term: "Genivia/ugrep 7.5" },
  "tool-grep": { title: "GNU grep 3.12", body: "Single-core system grep; skips neither .gitignore nor hidden folders by default.", term: "GNU grep 3.12" },
  "tool-gitgrep": { title: "git grep 2.56", body: "Searches Git-tracked files only; slow on multi-branch case-insensitive patterns.", term: "git grep 2.56" },
  "tool-ag": { title: "The Silver Searcher (ag)", body: "Classic C code searcher using pthreads and whole-file mmap.", term: "ag 2.2" },
  "tool-csearch": { title: "Google Code Search (csearch)", body: "Queries a manual offline index: fast (1.44 ms), but returns stale answers as soon as you edit a file.", term: "Manual offline cindex" },
  "tool-awk": { title: "GNU awk 5.3", body: "Single-core stream scanner.", term: "GNU Awk 5.3" },
  "tool-ack": { title: "ack 3.10", body: "Perl 5 code searcher.", term: "ack 3.10" },
  "ch-03": { title: "Parent catalog reuse", body: "Subfolder searches slice the parent repo's live catalog instead of re-crawling.", term: "Subtree bitmap slice" },
  "col-fresh": { title: "Live after edits", body: "Reflects saved file edits immediately without manual re-indexing.", term: "inotify/FSEvents + mtime/inode check" },
  "col-junk": { title: "Skips ignored files", body: "Honors .gitignore, .ignore, worktrees, and hidden rules automatically.", term: "Gitignore filtering" },
  "col-ai": { title: "Upgrades grep & pipelines", body: "Loop-safe zrg-grep-shim routes grep -rn, file grep, and non-TTY stdin pipelines to zrg with GNU parity.", term: "zrg-grep-shim" },
  "col-disk": { title: "Blocks root crawls", body: "Stops accidental recursive scans of /, ~, /Users, or /Volumes in <1 ms.", term: "Umbrella path guard" }
};

window.ZRG_BENCH = {};
