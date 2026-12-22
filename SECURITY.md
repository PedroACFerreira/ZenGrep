# Security Policy

## Supported Versions

Security fixes apply to the latest `ZenGrep` (`16.0.0` / `main`) release line.

| Version | Supported |
| :--- | :--- |
| `16.0.x` (`main`) | Yes |
| `< 16.0.0` | No |

## Reporting a Vulnerability

Please report security vulnerabilities privately via [GitHub Private Vulnerability Reporting](https://github.com/PedroACFerreira/ZenGrep/security/advisories/new) rather than opening a public issue.

Include:
1. A minimal reproduction command, input file, regex pattern, or `.zidx` artifact.
2. Affected OS, CPU architecture, and `zrg --version` / `zrg --doctor` output.
3. Expected vs. observed impact (memory safety, privilege boundary, symlink traversal, DoS/OOM, or silent search bypass).

## Threat Model & Hardening Boundaries

- **Untrusted Haystacks & Regexes:** `ZenGrep` inherits Rust's memory safety and `regex-automata` linear-time execution guarantees for default patterns, bounds `-U` multiline binary peeks (`64 KiB`), and releases oversized worker buffers back to the OS. When `-P` (`PCRE2`) is explicitly requested, backtracking limits are governed by `libpcre2`.
- **On-Disk `.zidx` Catalog Integrity (`ZRGIDX09`):** Index files live outside repositories under `0700` user-owned cache directories (`0600` `O_NOFOLLOW` index/lock/watcher socket files), refuse relative `ZRG_CACHE_DIR` / `XDG_CACHE_HOME` overrides, validate the 136-byte header (128-byte hashed prefix + 64-bit checksum), structural bucket/trigram/chunk invariants, 64 KiB Merkle metadata block checksums, per-trigram posting checksums, and allocation caps, automatically discard + fall back to live filesystem walks on any corruption or truncation, and bound cache growth via idle/scratch eviction and a `4 GiB` ceiling. Watcher sockets authenticate peers via `SO_PEERCRED` UID, engine fingerprint, and full ignore-env fingerprint (`HOME`, `XDG_CONFIG_HOME`, `GIT_CONFIG_GLOBAL`, `GIT_CONFIG_SYSTEM`, `GIT_CONFIG_NOSYSTEM`), with total per-request deadlines and length-framed stream responses.
- **`zrg-grep-shim` & PATH Safety:** The POSIX `grep` / `egrep` / `fgrep` adapter skips relative `PATH` entries, verifies both `(st_dev, st_ino)` and embedded binary markers to prevent shim recursion, refuses `O_NOFOLLOW` symlink telemetry targets, and enforces the umbrella-directory guard (`~`, `/`, `/home`, `/Users`, `/Volumes`, `/mnt`, `/media`, `/run`, `~/.cache`, `~/.local/share`, `~/Library`, `~/AppData`, plus custom `ZRG_EXTRA_UMBRELLA_DIRS`) on `zrg`-accelerated recursive searches unless `--max-depth <= 2` or `ZRG_ALLOW_UMBRELLA=1`.
