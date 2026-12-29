# Benchmarks

Every number here was measured on one machine: an AMD Ryzen 9 9950X3D (16 cores, 32 threads, DDR5-5600) running Fedora Linux. The raw timings for every run are in [`bench/ARCHIVED_RESULTS.json`](../bench/ARCHIVED_RESULTS.json) and [`bench/ECOSYSTEM_COMPARISON.json`](../bench/ECOSYSTEM_COMPARISON.json). To measure your own machine and repo, run `zrg --bench .`.

## At a glance

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="../assets/brand/bench-repo-tools-dark.svg">
    <img alt="Finding which files mention a symbol in a 50,000-file repository: zrg after its first search 1.38 ms (5.7 MiB), Google Code Search 1.44 ms (manual index), zrg on its first search 22.9 ms (5.7 MiB), ripgrep 16.0 24.7 ms (7.4 MiB), ugrep 7.5 42.2 ms, GNU grep 3.12 135.6 ms, The Silver Searcher 161.3 ms, git grep 2.56 174.4 ms, and ack 3.10 833.8 ms." src="../assets/brand/bench-repo-tools-light.svg" width="760">
  </picture>
</p>

<p align="center"><i>Finding which files mention a rare symbol in a 50,000-file repository.</i></p>

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="../assets/brand/bench-log-tools-dark.svg">
    <img alt="Searching a 256 MiB log for eight words, ignoring case: zrg 8.06 ms (7.47 ms in AVX2 laptop mode, 7.8 MiB RSS), ugrep 7.5 58.1 ms, GNU grep 3.12 148.0 ms, The Silver Searcher 167.7 ms, GNU awk 5.3 292.3 ms, ripgrep 16.0 323.4 ms (262.0 MiB RSS), git grep 2.56 1,040 ms, and ack 3.10 1,387 ms." src="../assets/brand/bench-log-tools-light.svg" width="760">
  </picture>
</p>

<p align="center"><i>Searching a 256 MiB log for eight words, ignoring case.</i></p>

How to read these:

- **Repo searches.** zrg's first search in a repo runs slightly faster and leaner than ripgrep (22.9 ms at 5.7 MiB RSS vs 24.7 ms at 7.4 MiB RSS) while building its index in the background. Every search after that answers in ~1 ms at 5.7 MiB RSS. `csearch` (Google Code Search) is similarly fast (1.44 ms), but its index is built by hand and goes stale as soon as you edit a file; zrg's stays current.
- **Lower memory than ripgrep everywhere.** Across every benchmark below, from 1 MiB logs and 200-file folders up to 1 GiB files and 100,000-file monorepos, zrg uses less resident memory (RSS) than ripgrep 16.0.0. (Note that on single-file log scans, ripgrep's 262–1,030 MiB RSS comes from file-backed `mmap` pages that the kernel can reclaim under memory pressure, whereas `-U` multiline over binary blobs is anonymous heap; on Linux (`inotify`) and macOS (`FSEvents`), zrg's optional per-repo file watcher holds ~6–8 MiB RSS while active and exits automatically after 15 idle minutes.)
- **Fair baselines.** The charts above and the README compare against each tool's default mode. ripgrep's `--sort path` mode is slower (155.4 ms at 50,000 files, 289.0 ms at 100,000) because it walks and sorts every file before finishing. Section 3 includes those sorted timings for completeness, since zrg's warm index returns sorted results too, though comparing an index against a full sorted walk overstates the everyday gap.
- **Big logs.** Most of the log speedup comes from splitting one large file across several cores through small reusable `pread` buffers, which ripgrep doesn't do. On a single core, zrg is still over 10x faster on this search at 40x lower memory (section 2). Logs where most lines match gain much less, about 4x in our runs, because printing dominates. A cold disk cache brings the 1 GiB case down to about 10x.
- **Laptops without AVX-512.** In AVX2 mode, zrg takes 7.47 ms on the 256 MiB log and 25.3 ms on the 1 GiB log at 7.8–8.4 MiB RSS. Memory bandwidth, rather than vector width, sets the ceiling once several cores are active.

## Method

1. **Interleaved runs.** Each pairing alternates baseline and zrg (`A, B`, then `B, A`) across five runs. Reported speedups are the median of per-pair ratios rather than ratios of separate averages.
2. **Standalone memory measurement.** Peak resident memory (RSS) is recorded with `/usr/bin/time -f "%M"` so the Python harness's own memory never inflates small readings.
3. **Output parity.** Every benchmark checks exit code `0` and full SHA-256 output equality against ripgrep 16.0.0 (or GNU grep 3.12 for the `grep` compatibility shim).
4. **Offline audit.** Run `python3 bench/reproduce.py --audit` to re-verify all 834 archived medians, ratios, and SHA-256 digests in under a second.

## 1. Log size scaling (8 words, case-insensitive)

| File size | ripgrep 16.0 | zrg (AVX2) | zrg (AVX-512) | AVX2 speedup | AVX-512 speedup | Peak RSS (ripgrep -> zrg) |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 1 MiB | 3.63 ms | 1.22 ms | 1.58 ms | 3.1x | 2.3x | 7.4 -> 6.6 MiB |
| 4 MiB | 7.46 ms | 1.63 ms | 1.64 ms | 4.6x | 4.4x | 10.5 -> 6.6 MiB |
| 16 MiB | 22.9 ms | 1.95 ms | 2.61 ms | 11.6x | 8.8x | 22.3 -> 7.6 MiB |
| 64 MiB | 84.0 ms | 3.61 ms | 4.12 ms | 23.1x | 20.4x | 70.3 -> 7.8 MiB |
| 256 MiB | 323.4 ms | 7.47 ms | 8.06 ms | 44.3x | 41.2x | 262.0 -> 7.8 MiB |
| 1,024 MiB | 1,291.0 ms | 25.3 ms | 26.3 ms | 50.9x | 49.5x | 1,029.6 -> 8.4 MiB |

## 2. Thread scaling on a single 256 MiB log

ripgrep searches a single file on one thread regardless of `-j`. zrg splits large files across threads using small reusable `pread` buffers instead of mapping the entire file into memory.

| Threads (`-j`) | ripgrep 16.0 | zrg (AVX2) | zrg (AVX-512) | ripgrep RSS | zrg RSS |
| ---: | ---: | ---: | ---: | ---: | ---: |
| 1 | 0.78 GiB/s | 9.1 GiB/s | 7.9 GiB/s | 261.9 MiB | 6.6 MiB |
| 2 | 0.78 GiB/s | 16.5 GiB/s | 16.4 GiB/s | 262.0 MiB | 6.5 MiB |
| 4 | 0.78 GiB/s | 25.1 GiB/s | 26.7 GiB/s | 262.0 MiB | 7.1 MiB |
| 8 | 0.78 GiB/s | 34.9 GiB/s | 33.1 GiB/s | 262.3 MiB | 7.7 MiB |
| 16 | 0.77 GiB/s | 30.6 GiB/s | 33.1 GiB/s | 262.1 MiB | 8.2 MiB |
| 32 | 0.75 GiB/s | 28.1 GiB/s | 28.2 GiB/s | 261.8 MiB | 8.0 MiB |

## 3. Repository size scaling (warm index and cold first search)

| Files in repo | ripgrep (default) | ripgrep (`--sort path`) | zrg (first search) | zrg (warm index) | Default speedup | Peak RSS (ripgrep -> zrg) | Index disk size |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 200 | 4.09 ms | 5.86 ms | 2.97 ms | 1.17 ms | 3.5x | 7.5 -> 5.6 MiB | 0.06 MiB |
| 1,000 | 4.43 ms | 6.52 ms | 3.97 ms | 0.89 ms | 5.0x | 7.2 -> 5.6 MiB | 0.13 MiB |
| 5,000 | 6.91 ms | 18.4 ms | 5.55 ms | 1.06 ms | 6.5x | 7.4 -> 5.8 MiB | 0.42 MiB |
| 20,000 | 12.1 ms | 55.6 ms | 11.3 ms | 1.25 ms | 9.6x | 7.2 -> 5.7 MiB | 1.53 MiB |
| 50,000 | 24.7 ms | 155.4 ms | 22.9 ms | 1.38 ms | 17.9x | 7.4 -> 5.7 MiB | 3.70 MiB |
| 100,000 | 45.3 ms | 289.0 ms | 42.5 ms | 1.28 ms | 35.4x | 7.1 -> 5.7 MiB | 7.37 MiB |

*(Sorted `ripgrep --sort path` uses 6.1–6.6 MiB RSS vs zrg's 5.6–5.8 MiB warm and 5.7–5.8 MiB cold.)*

## 4. Other search shapes and tools

| Workload | Baseline | zrg | Speedup | Peak RSS (baseline -> zrg) |
| :--- | ---: | ---: | ---: | ---: |
| 200 source files + 1 GiB binary packs (`-U` multiline, vs ripgrep) | 175.4 ms | 2.10 ms | 84.8x | 1,030.0 -> 6.7 MiB |
| 50k files, 12 subdirectories (`--max-filesize 1M`, vs ripgrep) | 87.6 ms | 3.01 ms | 31.0x | 6.3 -> 5.8 MiB |
| 50k files, `-P` PCRE2 lookaround (vs ripgrep) | 24.2 ms | 1.30 ms | 19.5x | 7.8 -> 6.0 MiB |
| 50k files, `--hidden` search (vs ripgrep) | 24.7 ms | 2.02 ms | 12.7x | 7.3 -> 5.7 MiB |
| 50k files, `--files --sortr modified` (vs ripgrep) | 74.5 ms | 7.60 ms | 9.8x | 20.0 -> 7.6 MiB |
| 50k files, `--files --sort path` (vs ripgrep) | 21.0 ms | 7.35 ms | 3.1x | 6.0 -> 5.7 MiB |
| 50k files, `--files --hidden` (vs ripgrep) | 8.59 ms | 4.35 ms | 2.0x | 12.2 -> 5.4 MiB |
| 50k files, `grep -rl` via shim (vs single-thread GNU grep 3.12) | 131.5 ms | 23.2 ms | 5.6x | 2.5 -> 6.7 MiB |
| 20k-file linked Git worktree (zrg cold build -> main-seeded build) | 46.6 ms | 42.6 ms | 1.09x | 12.4 -> 12.7 MiB |

### Ten tools compared

| Tool | 256 MiB log, 8 words `-i` | 50,000-file repo, rare symbol |
| :--- | ---: | ---: |
| zrg (ZenGrep) | 8.06 ms (7.8 MiB) | 1.38 ms warm (5.7 MiB) / 22.9 ms first search (5.7 MiB) |
| Google Code Search (`csearch`) * | — (offline repo index only) | 1.44 ms (3.5 MiB; manual index, stale after edits) |
| zrg (AVX2 laptop mode) | 7.47 ms (8.1 MiB) | — |
| ugrep 7.5 (`+AVX-512`) | 58.1 ms (6.6 MiB) | 42.2 ms unsorted (8.2 MiB) / 44.7 ms sorted |
| GNU grep 3.12 | 148.0 ms (2.7 MiB) | 135.6 ms (2.7 MiB) |
| The Silver Searcher (`ag 2.2`) | 167.7 ms (258.2 MiB) | 161.3 ms (5.4 MiB) |
| GNU awk 5.3 | 292.3 ms (4.8 MiB) | — |
| ripgrep 16.0.0 (`rg`) | 323.4 ms (262.0 MiB) | 24.7 ms unsorted (7.4 MiB) / 155.4 ms sorted (6.4 MiB) |
| git grep 2.56 | 1,040.3 ms (261.2 MiB) | 174.4 ms (15.1 MiB) |
| ack 3.10 | 1,387.0 ms (20.7 MiB) | 833.8 ms (11.0 MiB) |
| Python 3.14 `re` | 6,767.2 ms (266.3 MiB) | — |

## 5. Approaches we tried and dropped

- **Whole-file and sliding `mmap` windows on large logs.** Mapping a 1 GiB file brought RSS above 1 GiB, and even 12 MiB `mmap` windows bottlenecked on kernel page-table locks at around 24 GiB/s. Small 256 KiB `pread` buffers raised multi-thread throughput to 33–35 GiB/s at 6.6–8.4 MiB RSS.
- **A permanent background daemon.** Always-on daemons linger when you aren't working. zrg's watcher on Linux (`inotify`) and macOS (`FSEvents`) starts on demand and exits after 15 idle minutes.
- **Building the index synchronously on the first search.** Blocking search #1 hurt one-off searches; building the index in the background keeps the first search faster and leaner than ripgrep.
- **Using the trigram index when a regex has no selective literals.** Checking thousands of candidate files through the index was slower than ripgrep's parallel directory walk, so broad patterns fall straight back to the parallel walk.
- **Spawning a second process on small `grep` calls.** Double-execing `zrg` on small inputs (`< 256–512 KiB` across `1..=8` files or seekable `< 256 KiB` `stdin`) costs more than searching them in place, so `zrg-grep-shim` accelerates recursive `-rn`, `> 8`-file, `>= 256–512 KiB` file, and non-TTY `stdin` pipeline searches on `zrg` while `execvp`ing small file sets, seekable `< 256 KiB` `stdin`, and interactive TTY calls directly into system `grep`.
