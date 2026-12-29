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

`zrg` (ZenGrep) is [ripgrep](https://github.com/BurntSushi/ripgrep) 16 with a memory. It accepts the same flags and prints the same output, so anything that calls `rg` or `grep` today can use `zrg` right away.

- **Repeat searches take about a millisecond.** The first search in a repository runs at ripgrep speed and saves a small index outside your repo. Every search after that uses it, and the index stays up to date as you edit.
- **Big log files are fast and light on memory.** Searching a 1 GiB log for eight words takes 26 ms instead of 1.3 seconds and uses 8.4 MiB of memory instead of 1,030 MiB.
- **Coding agents use it automatically, even when they forget.** Claude Code, Codex, Cursor, Grok Build, Antigravity, and OpenCode lean heavily on `rg` and `grep`, and most bundle a private `rg` copy that ignores your `PATH`. Installing ZenGrep adds skill files, swaps in `zrg` for those bundled binaries (keeping backups), and routes `rg` and `grep` underneath, so agents still use ZenGrep even when they forget `zrg` exists and run plain `rg` or `grep`.

## Install

On **Linux** or **macOS**:

```sh
curl -fsSL https://raw.githubusercontent.com/PedroACFerreira/ZenGrep/main/scripts/install.sh | bash
```

On **Windows** (PowerShell):

```powershell
irm https://raw.githubusercontent.com/PedroACFerreira/ZenGrep/main/scripts/install.ps1 | iex
```

The installer places `zrg` and the `grep` compatibility shim in `~/.local/bin` (`%USERPROFILE%\.local\bin` on Windows), links `rg`, `grep`, `egrep`, and `fgrep` while saving any existing copies, wires your installed coding agents (both their bundled binaries and skill files) so they keep using ZenGrep even when they forget and call standard `rg` or `grep`, sets up tab completions, and keeps your install up to date automatically as new GitHub Releases ship (verifying SHA-256 checksums before replacing anything). Run `zrg --update` anytime to update right away, pass `--no-auto-update` (`-NoAutoUpdate` on Windows) or `zrg --auto-update off` to opt out of automatic updates, `--mode side-by-side --agents none` (`-Mode side-by-side` on Windows) to install `zrg` without touching `rg`, `grep`, or agent configs, `zrg --audit-agents --fix` anytime an agent update restores its bundled binary, and `--uninstall` (`-Uninstall`) to put everything back. Prebuilt binaries for Linux, macOS, and Windows are on the [Releases](https://github.com/PedroACFerreira/ZenGrep/releases) page, alongside Cargo, Nix, and Homebrew installs.

## Benchmarks

| Search | ripgrep 16 | zrg | Speedup | Memory (ripgrep -> zrg) |
| :--- | ---: | ---: | ---: | ---: |
| A symbol in a 50,000-file repo, after the first search | 24.7 ms | 1.38 ms | 18x | 7.4 -> 5.7 MiB |
| The same symbol, first search (builds the index) | 24.7 ms | 22.9 ms | 1.1x | 7.4 -> 5.7 MiB |
| Eight words in a 1 GiB log, ignoring case | 1,291 ms | 26.3 ms | 50x | 1,030 -> 8.4 MiB |
| The same words in a 256 MiB log, on a single core | 320 ms | 31.5 ms | 10x | 262 -> 6.6 MiB |
| Multiline search over 200 source files + 1 GiB binary packs | 175 ms | 2.10 ms | 85x | 1,030 -> 6.7 MiB |

Measured on Linux (AMD Ryzen 9 9950X3D), median of five interleaved runs, with every output checked byte for byte against ripgrep. Full methodology and multi-tool comparisons are in [docs/BENCHMARKS.md](docs/BENCHMARKS.md), or run `zrg --bench .` inside your own repository.

## Good to Know

- **One-off searches and tiny repos.** The index pays off from the second search onward, and if ripgrep already finishes in 2 ms there is little left to save.
- **Logs where almost every line matches.** Formatting output dominates runtime there, so expect around 4x rather than 50x.
- **Background file watching by OS.** Linux and macOS keep a lightweight watcher running while you work (~6 to 8 MiB, exiting automatically after 15 idle minutes); Windows keeps the persistent repo index current by checking folder and file timestamps in parallel on each search.
- **Whole-disk safety guard.** Recursive searches of `/`, your home directory, and similar top-level folders are refused by default so a runaway agent cannot crawl your entire machine. Pass `--max-depth 2` if you want a shallow top-level scan; see the [FAQ](FAQ.md#zengrep-compat) for minor differences from stock ripgrep.

## How It Works

ZenGrep stores a compact index in your user cache (`~/.cache/zrg` on Unix, `%LOCALAPPDATA%\zrg` on Windows, around 4 MB for 50,000 files) so repeat searches skip files that cannot match, and linked Git worktrees can seed directly from a warm sibling checkout. Standard-input pipes and single-file searches bypass repo setup completely, while large logs split across CPU cores through small reusable buffers and multi-word hardware prefilters. Deep-dive design notes are in [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md), and ripgrep's [user guide](GUIDE.md) and [FAQ](FAQ.md) apply directly.

## Credits and License

ZenGrep is built on [ripgrep](https://github.com/BurntSushi/ripgrep) by Andrew Gallant. The regex engine, ignore handling, output formatting, and flag surface are his work and the work of ripgrep's contributors; ZenGrep adds the persistent repo index, the multi-core large-file engine, and coding-agent wiring on top. Thank you, Andrew.

ripgrep is copyright (c) 2015 Andrew Gallant, and ZenGrep's additions are copyright (c) 2026 ZenGrep Contributors. Dual-licensed under the [MIT license](LICENSE-MIT) or the [Unlicense](UNLICENSE), at your option, the same as ripgrep.
