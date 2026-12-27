# ZenGrep (`zrg`) Systems Architecture

This document explains both **why** each subsystem exists in plain terms and **how** it is implemented at the register, syscall, and binary-format level.

---

## 1. Multi-Tier Case-Folded SIMD Prefilters (`crates/regex/src/simd_accel.rs`)

### Plain English
When an engineer or AI agent searches logs case-insensitively for multiple keywords at once (`fatal|panic|segfault|deadlock|oom|corrupt`), standard `ripgrep` falls back to an Aho-Corasick state machine over the case-folded variants of those words rather than a single SIMD pass. `ZenGrep` packs small "lookup cards" directly inside the CPU's wide vector registers so a single pass checks up to 16 case-insensitive words across 16, 32, or 64 characters simultaneously, skipping 99.9% of non-matching lines at memory speed.

### Systems Deep Dive
- **AST Tournament Extraction:** `MultiAltCaseFoldPrefilter::from_hir` walks the `regex_syntax::hir::Hir` tree and scores candidate 3-byte ASCII/UTF-8 anchors per alternation branch (`2..=16` branches), normalizing uppercase/lowercase bit masks into two 16-entry nibble lookup tables (`lo = byte & 0x0F`, `hi = byte >> 4`) per byte position (`pos 0, 1, 2`) across two 8-branch bitplane banks (`Bank A`, `Bank B`).
- **Three Hardware Tiers (`detect_simd_tier()`, overridable via `ZRG_SIMD_TIER`):**
  - **`AVX-512 F+BW` (`find_avx512_teddy`, 64 B/iter):** Uses `_mm512_shuffle_epi8` across `v0`, `v1`, and `v2`, intersecting `m0 & m1 & m2` via `_mm512_test_epi8_mask`. Single-core DRAM (`256 MiB` log): `7.9-12.3 GiB/s` at `6.57 MiB` RSS.
  - **`AVX2` (`find_avx2_teddy`, 32 B/iter):** Uses `_mm256_shuffle_epi8`. Critically, `_mm256_movemask_epi8` only inspects bit 7 of each lane; testing `!(lane == 0)` via `_mm256_cmpeq_epi8(acc, zero)` + `~movemask` preserves all 8 branch bitplanes (`0..=7`) without losing branch 0. Single-core DRAM: `9.1-10.8 GiB/s`.
  - **`ARM64 NEON` (`find_neon_teddy`, 16 B/iter):** Uses `vqtbl1q_u8` hardware table lookups + `vmaxvq_u8` fast zero-skip across 16-byte lanes on Apple M-series and AWS Graviton.
- **Zero-NFA Single-Literal Fast Path (`crates/regex/src/matcher.rs`):** Plain single literals bypass `regex_automata::meta::Regex` / `thompson::NFA` / `PikeVM` construction completely and execute directly over `memchr::memmem::Finder<'static>`, eliminating ~600 KiB of NFA `.text` page faults and heap allocations on both warm and cold searches.
- **Unicode Kelvin/Long-S Safety Guard:** ASCII `'s'`/`'S'` (`U+017F` `ſ`) and `'k'`/`'K'` (`U+212A` `K`) have multi-byte UTF-8 case folds under default Unicode mode. `ZenGrep` folds continuation byte `0x80..=0xBF` masks into affected nibble slots so Unicode matches are never missed.

---

## 2. `Chunk-0` Throughput Probe & L2-Resident `pread` Slicer (`crates/core/parallel_file.rs`)

### Plain English
Throwing 32 CPU threads at a fast memory scan is counterproductive: 4-12 threads already saturate DDR5 memory bandwidth (`~33-37 GiB/s`), while whole-file memory maps fault in `262,144` `4 KiB` pages (`1,029.6 MiB` RSS) resident. `ZenGrep` streams sub-2 MiB files directly on the calling thread through a `256 KiB` `pread` buffer (`6.6 MiB` RSS vs `7.4-10.5 MiB`), and on larger files probes the first `2 MiB` slice, measures real `GiB/s`, and streams through reusable `256 KiB` L2-cache-resident `pread` buffers across only the cores the pattern actually needs.

### Systems Deep Dive
- **Thresholds & Live Regime Classification:** Activates on standalone regular files `>= 512 KiB` (`>= 16 MiB` inside parallel directory walks; `MmapMode::Auto` never maps: named files `<= 128 KiB` are copied to the heap first, so a file truncated mid-search cannot raise `SIGBUS` and single-threaded scans stay at `6.6 MiB` RSS):
  - `>= 4.5 GiB/s/core` (memory-bound SIMD prefilter): caps threads (`6-12`) to match dual-CCD memory bandwidth with reusable `256 KiB` (`+ 32 KiB` overlap) L2-resident `pread64` (`File::read_at`) worker buffers, zero-allocation `-c` newline counting (`count_lines_only`), and a `4 MiB` dense-match output backpressure guard (`8.0-8.4 MiB` peak RSS vs `1,029.6 MiB` on `1 GiB` logs).
  - `1.5 - 4.5 GiB/s/core` (mixed structured regex): scales to `8-16` threads.
  - `< 1.5 GiB/s/core` (compute-heavy DFA / PCRE2): scales up to `16` physical cores.
- **Deterministic Line-Ordered Output:** Worker slices split strictly on `\n` boundaries; byte offsets and line numbers accumulate deterministically across slices with zero output reordering.

---

## 3. Zero-Copy `ZRGIDX10` Catalog, Ephemeral `inotify` Watcher & Symlink-Safe `openat2` Traversal (`crates/core/trigram_index.rs`, `crates/core/watch_daemon.rs`)

### Plain English
Instead of crawling 100,000+ files on every search or littering repositories with index files, `ZenGrep` keeps a compact catalog in `~/.cache/zrg/v2` (`3.70 MiB` on 50,000 files, `7.37 MiB` on 100,000 files) paired with a lightweight OS file-change watcher (`inotify`) that stays alive only while you are working (`15` minutes idle auto-exit). While the watcher is warm, `zrg` evaluates trigram plans directly over a peer-verified Unix socket in `< 25 us` (`~1.0-1.4 ms` total CLI wall time on 50k-100k files at `5.6-5.8 MiB` RSS) without even opening or mapping `.zidx` in the client process, while immediately tracking edits, creates, deletes, and `.gitignore` updates.

### Systems Deep Dive
- **Ephemeral `inotify` Watcher (`crates/core/watch_daemon.rs`):** Enabled by default (`--no-watch` / `ZRG_WATCH=0` to disable; `ZRG_WATCH_IDLE_SECS=900` idle timeout). Avoids watch-arming races by arming recursive `inotify` watches across all indexed directories, `<root>/.git`, ancestor chains, and `~/.cache/zrg/v2` *before* verifying `(mtime, ctime, size, ino)` baselines via `fstatat` (any edit during startup either lands in the baseline `stat` or queues an `inotify` event). Authenticates clients with `SO_PEERCRED` UID + `(HOME, XDG_CONFIG_HOME, GIT_CONFIG_GLOBAL, GIT_CONFIG_SYSTEM, GIT_CONFIG_NOSYSTEM)` fingerprint checks, uses length-framed streaming replies and per-request read deadlines, coalesces rapid write storms, drops old watch memory before reload, and answers `TrigramPlan` queries over `EvalSet::Sparse` directly in memory.
- **Bounded Cache Pruning & Polite Background Builds (`crates/core/zidx_vfs.rs`, `crates/core/main.rs`):** Background index builds run at `nice 10` + `SCHED_BATCH` (Linux) capped at 4 threads (`ZRG_BUILD_THREADS` override). Each publication prunes superseded index formats, stale temp/socket files (>1 day), dead scratch indexes (>1 day or deleted root), idle indexes (>14 days), and enforces a `4 GiB` cache cap oldest-first.
- **Mapped Metadata & On-Demand 64 KiB Merkle Verification (`ZRGIDX10`):** Maps the header and metadata tables read-only and borrows every table straight from the mapping, so a watcher holds almost no private memory (`0.8 MiB` instead of `11.7 MiB` on a 132k-file repository). Each 64 KiB block is checked against its checksum the first time it is read. Files are split into 64 KiB chunks, and up to 4 small files (up to 32 KiB) of one folder share a chunk. A file with more than 40,000 distinct trigrams in one chunk (minified bundles, encoded data) is scanned on every search instead of indexed. `PostingStreamEncoder` compresses delta streams via byte-aligned `+1` run-length (`0x00 + varint`) and `(4-bit, 4-bit)` nibble pairs, while ubiquitous stop-trigrams (`doc_freq >= total_chunks / 2` when `total_chunks >= 512`) keep their table entry but store no posting list (`post_len = u32::MAX`, read as "any chunk may match"). Incremental builds keep them that way until the next full build.
- **Hard Links, Ancestor Swaps, & Network Filesystems (`crates/core/trigram_index.rs`, `crates/core/watch_daemon.rs`, `crates/core/safety_guard.rs`):** Watched queries track all in-tree changes: files with multiple links at index time are flagged and up to 256 of them are re-checked with `fstatat` on every watched search (above that the watcher stays off), newly created or moved-in in-repo entries are `fstatat(..., AT_SYMLINK_NOFOLLOW)`-checked on `IN_CREATE`/`IN_MOVED_TO` so new in-tree hard links (`st_nlink > 1`) immediately invalidate the watcher, and the watched root's `(st_dev, st_ino)` is verified before answering `Q`/`E`/`F` so swapped ancestor directories cannot serve a stale tree. Known Linux `inotify` boundaries: external out-of-tree hard links added *after* indexing and post-close `MAP_SHARED` writes bypass `inotify` until another event or `--no-watch` refreshes the index. The watcher also refuses NFS, SMB, FUSE, 9P, Ceph, Lustre, AFS, OCFS2 and GFS2, where changes made by other machines raise no events.
- **Symlink-Safe Fused `dir_fd` Verification (`crates/core/zidx_vfs.rs`, `crates/core/zidx_scope.rs`):** Opens every cached directory and candidate path with `SYS_openat2` + `RESOLVE_NO_SYMLINKS | RESOLVE_BENEATH` on Linux (falling back to component-by-component `O_NOFOLLOW` `openat` traversal on macOS/BSD) whenever `-L/--follow` is disabled, completely blocking post-warm directory-to-symlink TOCTOU escapes outside the repository root.
- **Streaming Git `DIRC` v2/v3/v4 Linked-Worktree Seeding, PCRE2 (`-P`) Lookaround Pruning, & `--hidden` `.git` Supplement:** `resolve_linked_worktree` + `visit_git_dirc_entries` stream 160-bit Git blob SHA-1 + `(mtime_sec, mtime_nsec, size, ino)` across `<main>/.git/index` and `<wt_gitdir>/index` (`12.4-12.7 MiB` build RSS). `extract_pcre2_trigram_plan` extracts conservative `<= 64 B` literal runs across PCRE2 lookarounds (`19.5x` faster `-P` on 50k files at `6.0 MiB` RSS), while `collect_dot_git_supplement_paths` walks only `<root>/.git` on `--hidden` (`12.7x` faster search at `5.7 MiB` RSS, `2.0x` faster `--files --hidden` at `5.4 MiB` RSS).
- **Exact `-g` vs `-t`/`-T` Precedence & Lazy Type Compilation:** `glob_or_type_allows_file` enforces upstream `ignore`'s override-before-types precedence, while `TypesBuilder::add_defaults()` is skipped entirely when no `-t`/`-T`/`--type-list` flag is passed (`~600 KiB` saved per invocation).

---

## 4. Kernel `procfs` Elimination & Loop-Safe `zrg-grep-shim`

- **Cold-Walk `same_file_stdin` Cache (`crates/ignore`):** Caches stdin/stdout `(st_dev, st_ino)` once per walk instead of repeating VFS metadata lookups across worker threads (`1.07x` faster 100k-file cold walks at `5.7 MiB` RSS vs `7.1 MiB`). Under `ZRG_GNU_GREP_COMPAT=1` + `-R`, `Walk` also tracks `(dev, ino)` across the active ancestor chain for both symlinked and real directories so symlink-to-ancestor loops emit GNU `grep`'s exact `warning: recursive directory loop` without hanging.
- **`crates/grep-shim/src/main.rs`:** Translates POSIX/GNU `grep -rn` (`5.6x` faster on 50k files at `6.7 MiB` RSS), `-E`, `-F`, `-P`, `-i` (including UTF-8 locale Turkish/Kelvin case-folding parity), `-w`, `-x`, `-b`, `-c` (`--include-zero`), `-l`, `-o`, `-q`, `-v`, `-m`, `-A/-B/-C` (including `--` context separators after suppressed binary matches), `-Z/-z`, `--include`, `--exclude`, and `--exclude-dir` into `zrg`. Stdin pipelines (`cmd | grep foo`), `/proc` or `/sys` virtual files, C-locale non-ASCII regexes, non-UTF8/Turkic locales, and GNU-specific regex edge cases `execvp` directly into the first `PATH` `grep` binary that neither shares `(st_dev, st_ino)` nor embeds `ZRG_GREP_SHIM_BINARY_MARKER_V01`.

---

## 5. Catalog-Backed `--files` Sorting & Bounded-RSS Searcher Buffers (`crates/core/files_index.rs`, `crates/searcher`)

- **Verified `.zidx` & Multi-Core `--files` (`crates/core/files_index.rs`):** `HDR_FLAG_INCLUDES_BINARY_FILES` records NUL-containing binary files (`FILE_FLAG_BINARY_NUL`) in `.zidx` so content searches skip them in `O(1)` while `--files` includes them with bit-exact parity. `ParentDirFdStatCache` replaces full-path `fs::metadata(cwd.join(p))` allocations with per-directory `openat` + single-hop `fstatat` (`9.8x` faster `--files --sortr modified` on 50k files at `7.6 MiB` RSS vs `20.0 MiB`).
- **Early `64 KiB` Multiline Binary Cutoff, Zero-Waste Large-File Seek, & `1 MiB` Buffer Cap (`crates/searcher`):** `fill_multi_line_buffer_from_file` and `fill_multi_line_buffer_from_reader` inspect the first `64 KiB` (`DEFAULT_BUFFER_CAPACITY`) for `BinaryDetection::Quit(0)` before calling `fstat`/`reserve` or `read_to_end`, aborting `256+ MiB` binary blobs in `< 10 us` (`84.8x` faster and `6.7 MiB` RSS vs `1,030.0 MiB`), while regular files `> 64 KiB` stream the already-read prefix via `Chain` instead of re-reading from offset `0`.
- **True Child `VmHWM` Telemetry (`crates/core/telemetry.rs`):** Reads `VmHWM:` from `/proc/self/status` on Linux rather than `getrusage(RUSAGE_SELF).ru_maxrss`, writing via `openat` + `O_NOFOLLOW` inside an ownership-verified `0700` telemetry directory only when opted in (`ZRG_TELEMETRY=1`).
