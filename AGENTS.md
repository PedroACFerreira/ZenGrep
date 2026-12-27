# ZenGrep (`zrg`) — Contributor & Coding-Agent Instructions

`ZenGrep` (`zrg`) is a SIMD-accelerated, bounded-RAM, zero-copy trigram-indexed evolution of `ripgrep 16.0.0`, paired with a loop-safe POSIX `grep` / `egrep` / `fgrep` shim (`crates/grep-shim`).

## Architecture & Key Modules

1. **Multi-Tier Case-Folded SIMD Prefilters (`crates/regex/src/simd_accel.rs`):**
   - Runtime-dispatched `AVX-512 BW+VL` (`64 B/iter`), `AVX2` (`32 B/iter`), and `ARM64 NEON` (`16 B/iter`) nibble lookup prefilters for `2..=16` case-insensitive alternation branches, plus conservative UTF-8 byte-trigram algebra (`TrigramPlan`, including file-level `FileAnd` conjunctions across chunks).
2. **`Chunk-0` Bandwidth-Probed Parallel File Slicer (`crates/core/parallel_file.rs`):**
   - Benchmarks single-core `GiB/s` on the first `2 MiB` of large files (`>= 512 KiB` on standalone files, `>= 16 MiB` inside parallel directory walks on Unix) and caps worker concurrency at the memory-bandwidth roof using reusable `256 KiB` / `1 MiB` (`+ 32 KiB` overlap) chunked `pread` worker buffers.
3. **Self-Verifying `ZRGIDX10` Superchunk Trigram Catalog (`crates/core/trigram_index.rs`, `crates/core/zidx_codec.rs`, `crates/core/index_build.rs`, `crates/core/index_exec.rs`, `crates/core/files_index.rs`):**
   - Out-of-repo `.zidx` indexes live under `${XDG_CACHE_HOME:-$HOME/.cache}/zrg/v2` (override via `ZRG_CACHE_DIR`; never inside target repositories and never in `/tmp`).
   - Validates header + 64 KiB Merkle metadata block checksums + per-trigram posting checksums, external/global ignore-file hashes, and nanosecond `(mtime, ctime, size, ino)` stamps via fused `openat` + `fstatat` before trusting any cached entry.
   - Non-Unix targets (`Windows`, `wasm32-wasip1`) compile cleanly through `crates/core/non_unix_stubs.rs` using standard SIMD-accelerated search.
4. **Umbrella Safety Guard & Opt-In Local Telemetry (`crates/core/safety_guard.rs`, `crates/core/telemetry.rs`, `crates/core/doctor.rs`):**
   - Blocks accidental unbounded recursive crawls on filesystem umbrella roots (`~`, `/`, `/home`, `/Users`, `/Volumes`, `/mnt`, `/media`, `/run`, `~/.cache`, `~/.local/share`, `~/Library`, `~/AppData`, plus custom `ZRG_EXTRA_UMBRELLA_DIRS`) across both `zrg`/`rg` and `zrg`-accelerated recursive `grep -rn` unless `--max-depth <= 2` or `ZRG_ALLOW_UMBRELLA=1`.
   - Local-only TSV latency telemetry is disabled by default and only active when opted in via `ZRG_TELEMETRY=1` or `~/.config/zrg/telemetry`.
5. **Loop-Safe `grep` / `egrep` / `fgrep` Shim (`crates/grep-shim/src/main.rs`):**
   - Routes recursive directory `grep -rn` searches to `zrg` while delegating `stdin` pipes and unsupported GNU-only edge cases to the first system `grep` on `PATH` that neither shares `(st_dev, st_ino)` nor embeds `ZRG_GREP_SHIM_BINARY_MARKER_V01`.

## Build, Test, & Verification Commands

- **Build optimized binaries (`zrg` + `zrg-grep-shim`):**
  ```bash
  cargo build --profile release-lto --features pcre2
  cargo build --profile release-lto -p zrg-grep-shim
  ```
- **Run full workspace test suite (PCRE2 & no-PCRE2):**
  ```bash
  cargo test --workspace --features pcre2
  cargo test --workspace --no-default-features
  ```
- **Verify zsh completions, rustdoc, benchmark audit, & standalone HTML guide:**
  ```bash
  zsh ci/test-complete
  RUSTDOCFLAGS="-D warnings" cargo doc --no-deps --document-private-items --workspace --features pcre2
  python3 bench/reproduce.py --audit
  python3 site/build_singlefile.py --check
  ./scripts/set-repo-url.sh --check
  ```

## Engineering Guardrails

- Preserve 100% `ripgrep 16.0.0` CLI flag, `.gitignore`, exit-code, binary-detection, and stdout byte parity across both `--index` and `--no-index`.
- Keep new Rust source and integration test files under `120 KB`, and do not grow legacy files already above that cap (`crates/core/flags/defs.rs`, `crates/printer/src/standard.rs`, `crates/core/watch_daemon.rs`).
- Never write build artifacts, benchmark corpora, or test scratch directories to `/tmp` on RAM-backed `tmpfs` hosts when `$TMPDIR` or `$XDG_CACHE_HOME` is available.
