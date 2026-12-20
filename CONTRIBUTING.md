# Contributing to ZenGrep (`zrg`)

Thank you for your interest in contributing to `ZenGrep`!

## Core Invariants

1. **100% `ripgrep 16.0.0` Drop-In Parity:** Every CLI flag, exit code (`0` match, `1` no match, `2` error), `.gitignore` precedence rule, binary heuristic, encoding behavior, and output byte must match upstream `ripgrep 16.0.0` identically (both with `--index` and `--no-index`), with intentional Git-fidelity and multi-user safety extensions documented explicitly (Git submodule `info/exclude`, global gitconfig `[include]`/`[includeIf "gitdir:..."]`, and foreign-owner checks in sticky/shared directories).
2. **Measured Systems Wins Only:** Performance changes must include paired interleaved A/B measurements (`bench/reproduce.py`) showing median wall time, CPU time, peak RSS, and verified SHA-256 output parity.
3. **Cross-Platform Cleanliness:** Changes must compile cleanly with `--features pcre2`, `--no-default-features`, on Linux (`x86_64`, `aarch64`), macOS (`aarch64`, `x86_64`), Windows (`x86_64-pc-windows-msvc`), and `wasm32-wasip1`.

## Local Pre-PR Checklist

```bash
cargo test --workspace --features pcre2
cargo test --workspace --no-default-features
cargo clippy -p zrg-grep-shim --all-targets -- -D warnings
RUSTDOCFLAGS="-D warnings" cargo doc --no-deps --document-private-items --workspace --features pcre2
python3 bench/reproduce.py --audit
python3 site/build_singlefile.py
```

If you add or modify CLI flags in `crates/core/flags/`, update `crates/core/flags/complete/rg.zsh` and verify `zsh ci/test-complete` prints `OK`.

## Use of AI Tools

Using AI coding assistants to explore, implement, and test changes is welcome, as long as a person stays accountable for the result:

1. **You own what you submit.** You are responsible for every line of code, test, and benchmark in your pull request. Never submit code you haven't run or numbers you haven't measured.
2. **Write in your own words.** Issues, pull request descriptions, and review replies should be written and understood by you, not pasted from an unreviewed model response.
3. **Back claims with something reproducible.** Performance changes need a run of `python3 bench/reproduce.py`, and bug fixes need a regression test in `tests/`.

## License

Unless you explicitly state otherwise, any contribution intentionally submitted for inclusion in `ZenGrep` shall be dual-licensed under the [MIT License](LICENSE-MIT) and the [UNLICENSE](UNLICENSE), without additional terms or conditions.
