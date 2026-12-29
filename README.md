<div align="center">

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/brand/logo-lockup-dark.svg">
  <img alt="zengrep" src="assets/brand/logo-lockup-light.svg" height="52">
</picture>

**A drop-in ripgrep that remembers your repo.**

[![ci](https://github.com/PedroACFerreira/ZenGrep/actions/workflows/ci.yml/badge.svg)](https://github.com/PedroACFerreira/ZenGrep/actions/workflows/ci.yml)
[![release](https://img.shields.io/github/v/release/PedroACFerreira/ZenGrep)](https://github.com/PedroACFerreira/ZenGrep/releases)
[![license](https://img.shields.io/badge/license-MIT%20%2F%20Unlicense-blue)](#credits-and-license)

</div>

<br>

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/brand/bench-hero-dark.svg">
    <img alt="Finding which files mention a symbol in a 50,000-file repository across eight search tools: zrg after its first search 1.38 ms (5.7 MiB), Google Code Search 1.44 ms (manual index), zrg on its first search 22.9 ms (5.7 MiB), ripgrep 16.0 24.7 ms (7.4 MiB), ugrep 7.5 42.2 ms, GNU grep 3.12 135.6 ms, The Silver Searcher 161.3 ms, git grep 2.56 174.4 ms, and ack 3.10 833.8 ms." src="assets/brand/bench-hero-light.svg" width="760">
  </picture>
</p>

<p align="center">
  <i>Finding which files mention a symbol in a 50,000-file repository, default search mode across eight tools.</i>
</p>

zrg (ZenGrep) is [ripgrep](https://github.com/BurntSushi/ripgrep) 16 with a memory. It takes the same flags and prints the same output, so anything that calls `rg` today can call `zrg` instead.

- **Repeat searches take about a millisecond.** The first search in a repo runs at ripgrep speed and builds a small index. Every search after that uses it, and the index stays current as you edit.
- **Big files are fast and lean.** A 1 GiB log searched for eight words takes 26 ms instead of 1.3 seconds, using 8.4 MiB of memory instead of 1,030 MiB (and less memory than ripgrep across every benchmark size).
- **Your coding agents actually use it.** Claude Code, Codex, Cursor's agent, Antigravity, Grok CLI and OpenCode all lean heavily on ripgrep and grep, and most ship a private copy that ignores your `PATH`. One command wires them all to zrg.

## Install

```sh
curl -fsSL https://raw.githubusercontent.com/PedroACFerreira/ZenGrep/main/scripts/install.sh | bash
```

This installs `zrg` and `zrg-grep-shim` into `~/.local/bin` (along with the man page and shell completions under `~/.local/share`), wires `rg`, `grep`, `egrep` and `fgrep` with `.stock` backups, configures your installed coding agents, and prepends `~/.local/bin` for non-interactive shells and SSH pipelines. Pass `--mode side-by-side --agents none` if you only want `zrg` installed without touching `rg`, `grep` or agent configs, and `--uninstall` to undo everything cleanly.

On Windows (x86_64 or ARM64), run this in PowerShell:

```powershell
irm https://raw.githubusercontent.com/PedroACFerreira/ZenGrep/main/scripts/install.ps1 | iex
```

It installs `zrg.exe`, `rg.exe` and the `grep.exe` / `egrep.exe` / `fgrep.exe` shims into `%USERPROFILE%\.local\bin`, adds that folder to your user `PATH`, wires detected coding agents, and sets up tab completion. Pass `-Mode side-by-side` to leave `rg` and `grep` untouched, or `-Uninstall` to undo everything.

Other ways to get it:

```sh
cargo install --locked --features pcre2 --git https://github.com/PedroACFerreira/ZenGrep zengrep
nix profile install github:PedroACFerreira/ZenGrep
brew tap pedroacferreira/zengrep https://github.com/PedroACFerreira/ZenGrep
brew install --HEAD pedroacferreira/zengrep/zengrep
```

Prebuilt binaries for Linux, macOS and Windows are attached to each [release](https://github.com/PedroACFerreira/ZenGrep/releases).

## Point your coding agents at it

Most coding agents carry a private ripgrep binary or ignore shell aliases, so a faster `rg` on your `PATH` isn't always enough on its own. zrg checks every installed agent and wires them up:

```sh
zrg --audit-agents         # check Claude Code, Cursor, Codex, Antigravity, Grok CLI and OpenCode
zrg --audit-agents --fix   # route unwired agents to zrg
```

For Claude Code, `--fix` sets `USE_BUILTIN_RIPGREP=0` in `~/.claude/settings.json` once `rg` resolves to `zrg`, links `<zrg-dir>/rg -> zrg` and `<zrg-dir>/{grep,egrep,fgrep} -> zrg-grep-shim` (preserving any prior binary as `.stock`), prepends `<zrg-dir>` to `env.PATH` (and non-interactive `~/.bashrc` on Unix when needed), and keeps a backup as `settings.json.zrg-bak`. For Codex, Cursor's agent, Grok CLI and OpenCode (across Linux, macOS and Windows), it swaps each bundled `rg` for `zrg` and keeps the original next to it as `rg.stock` (and does the same if a user-local Antigravity install carries a bundled copy). Antigravity (`agy`) also picks up the `rg` and `grep` links in `~/.local/bin`. If an agent update brings its own binary back, run `--fix` again.

Running the installer (with or without `--auto`) does all of this in one step:

```sh
curl -fsSL https://raw.githubusercontent.com/PedroACFerreira/ZenGrep/main/scripts/install.sh | bash
```

Running the installer again with `--uninstall` removes the shims and puts every original back.

## Benchmarks

| Search | ripgrep 16 | zrg | Speedup | Peak RSS (ripgrep -> zrg) |
| :--- | ---: | ---: | ---: | ---: |
| A symbol in a 50,000-file repo, after the first search | 24.7 ms | 1.38 ms | 18× | 7.4 -> 5.7 MiB |
| The same symbol, first search (zrg builds its index) | 24.7 ms | 22.9 ms | 1.1× | 7.4 -> 5.7 MiB |
| Eight words in a 1 GiB log, ignoring case | 1,291 ms | 26.3 ms | 50× | 1,030 -> 8.4 MiB |
| The same words in a 256 MiB log, on a single core | 320 ms | 31.5 ms | 10× | 262 -> 6.6 MiB |
| Multiline search over 200 source files + 1 GiB binary packs | 175 ms | 2.10 ms | 85× | 1,030 -> 6.7 MiB |

Ryzen 9 9950X3D on Linux, median of five interleaved runs (speedups are the median of per-run ratios), every output checked byte for byte against ripgrep's. (On single-file logs, ripgrep's 1,030 MiB RSS reflects file-backed `mmap` pages that the OS can reclaim under pressure, whereas multiline `-U` allocates on the heap; on Linux and macOS, zrg's optional idle-exiting file watcher holds ~6-8 MiB while active.) [docs/BENCHMARKS.md](docs/BENCHMARKS.md) has the method, the multi-tool log comparison and the raw timings. To measure your own repo, run `zrg --bench .` inside it.

## When zrg won't help

- **One-off searches.** The index pays off from the second search in a repo. The first one runs at ripgrep speed.
- **Small repos.** If ripgrep already answers in a few milliseconds, there isn't much left to win.
- **Logs where most lines match.** Printing the results takes most of the time, so expect about 4× rather than 50×.
- **Windows file watcher.** Native Windows builds include the SIMD multi-word prefilter, the multi-core `seek_read` file slicer, and the `ZRGIDX10` repo index (`%LOCALAPPDATA%\zrg\v2` with `FILE_SHARE_DELETE` lock-free refreshes). Linux (`inotify`) and macOS (`FSEvents`) also run an idle-exiting background watcher; on Windows, zrg re-checks directory and file timestamps in parallel on each search instead.
- **Searching everything.** zrg refuses recursive searches of `/`, your home folder and similar top-level folders, so a runaway agent can't crawl your whole disk. Pass `--max-depth 2` or set `ZRG_ALLOW_UMBRELLA=1` if you really mean it. This guard is the main place where zrg deliberately differs from ripgrep; the [FAQ](FAQ.md#zengrep-compat) lists the small ones.

## How it works

1. **An index outside your repo.** zrg keeps a trigram index in `~/.cache/zrg` (`%LOCALAPPDATA%\zrg` on Windows; about 4 MB for 50,000 files) and checks file timestamps before trusting it.
2. **A watcher that leaves when you do.** On Linux (`inotify`) and macOS (`FSEvents`), a file watcher keeps the index current while you work and exits after 15 idle minutes.
3. **Big files on several cores, lean startup on small inputs.** Pipelines (`stdin`) and single-file searches skip repository and index setup on a lean startup path, while large files split across as many threads as memory bandwidth can feed through small reusable buffers instead of being mapped whole into memory.
4. **Many words in one pass.** Hardware SIMD prefilters check up to 16 words at once before the regex engine looks at a line, pairing AVX-512/AVX2 exact (case-sensitive) Teddy with AVX-512, AVX2 and NEON case-insensitive matching.

[docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) goes deeper. Every flag is ripgrep's, so the [user guide](GUIDE.md) and [FAQ](FAQ.md) apply as written.

## Credits and license

ZenGrep is built on [ripgrep](https://github.com/BurntSushi/ripgrep) by Andrew Gallant. The regex engine, the gitignore handling, the output formatting and nearly every flag are his work and the work of ripgrep's contributors. zrg adds an index, a big-file engine and agent setup on top of that foundation. Thank you, Andrew.

ripgrep is copyright (c) 2015 Andrew Gallant, and ZenGrep's additions are copyright (c) 2026 ZenGrep Contributors. Both are dual-licensed under the [MIT license](LICENSE-MIT) or the [Unlicense](UNLICENSE), at your option, the same as ripgrep.
