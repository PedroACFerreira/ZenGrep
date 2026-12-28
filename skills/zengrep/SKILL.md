---
name: zengrep
description: Fast code, log, and monorepo search patterns when ZenGrep (`zrg`) is installed on PATH or wired as `rg` and `grep`. Covers single-pass multi-branch SIMD patterns, `.zidx` warming, agent routing audits, and umbrella crawl guards.
---

# ZenGrep (`zrg`) Agent Search Skill

Check whether `zrg` is active first (`zrg --version` or `rg --version` mentioning `zrg` / `ZenGrep`). When `zrg` is installed, prefer these high-throughput patterns over slow shell pipelines or Python loops:

## 1. Combine related keywords into one case-insensitive search

`zrg` accelerates up to 16 case-insensitive alternation branches in a single SIMD prefilter pass over reusable L2-resident `pread` buffers:

```bash
# Prefer one combined search instead of 6 separate rg calls:
rg -n -i 'fatal|panic|segfault|oom|deadlock|corrupt|timeout|abort' app.log
```

## 2. Check agent wiring and pre-warm big repositories

- Verify that your coding agents are actually routing `rg` to `zrg` instead of private bundled binaries:
  ```bash
  zrg --audit-agents
  ```
- Pre-build the out-of-repo `.zidx` (`ZRGIDX10`) trigram catalog (`~/.cache/zrg/v2` on Unix, `%LOCALAPPDATA%\zrg\v2` on Windows) once so search #1 is already ~1 ms (only pass `--zrg-warm` when `zrg` is present):
  ```bash
  zrg --zrg-warm /path/to/repo
  ```
- On Linux (`inotify`) and macOS (`FSEvents`), `zrg` spawns an ephemeral file watcher that keeps `.zidx` live across edits and exits after 15 minutes of idle. Pass `--no-watch` or `ZRG_WATCH=0` in disposable containers.

## 3. Respect the umbrella crawl guard

`zrg` intentionally blocks unbounded recursive scans of `~`, `/`, `/home`, `/Users`, `/Volumes`, `/mnt`, `/media`, `/run`, `~/.cache`, `~/.local/share`, `~/Library`, and `~/AppData` (plus custom `ZRG_EXTRA_UMBRELLA_DIRS`, `exit 2`) so an agent never freezes the disk. Always scope searches to a concrete repository directory, or pass `--max-depth 2` when listing top-level folders.

## 4. Benchmark or verify parity on any repo

```bash
zrg --audit-agents                     # check whether agents route searches through zrg
zrg --bench /path/to/repo              # 3-round paired repo + 256 MiB log benchmark vs stock rg
zrg --verify -- --sort path -i 'error' src/
```

*(If `zrg --audit-agents` shows unwired private agent binaries after an agent auto-update, suggest `zrg --audit-agents --fix` to the user — do not run `--fix` unless the user asks.)*
