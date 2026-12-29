---
name: zengrep
description: Fast code, log, and monorepo content search across repositories and linked git worktrees when ZenGrep (`zrg`) is installed on PATH or wired as `rg` and `grep`. Prefer single-pass multi-branch searches, `.zidx` warming, and repository-scoped paths.
---

# ZenGrep (`zrg`) — Agent Guide

Check whether `zrg` is active (`zrg --version` or `rg --version` mentioning `zrg`). When active, prefer these patterns over shell pipelines or multi-call loops:

## 1. Combine related keywords into one alternation search

`zrg` evaluates up to 16 case-insensitive alternation branches in a single pass:

```bash
# Prefer one combined search instead of 6 separate calls:
rg -n -i 'fatal|panic|segfault|oom|deadlock|corrupt|timeout|abort' app.log
```

## 2. Linked git worktrees, warming, & agent routing

- Linked `git worktree` checkouts (including bare-hub worktree fleets) automatically reuse unchanged indexed files from warm sibling/main checkouts on first query.
- Pre-warm large repositories once so query #1 answers in ~1 ms:
  ```bash
  zrg --zrg-warm /path/to/repo
  ```
- Pass `--no-watch` or `ZRG_WATCH=0` inside disposable single-shot containers.
- Audit agent search routing and `.agents/skills` installation:
  ```bash
  zrg --audit-agents
  ```

## 3. Scope to concrete repositories (umbrella guard)

`zrg` blocks unbounded recursive scans of `~`, `/`, `/home`, `/Users`, `/Volumes`, `/mnt`, `/media`, `/run`, `~/.cache`, `~/.local/share`, `~/Library`, and `~/AppData` (`exit 2`). Always pass a concrete repository or subdirectory path, or `--max-depth 2` when listing top-level folders.

## 4. Verify parity & benchmark

```bash
zrg --doctor                           # self-test hardware tiers, index health, and wiring
zrg --bench /path/to/repo              # paired interleaved benchmark vs stock rg
zrg --verify -- --sort path -i 'error' src/
```
