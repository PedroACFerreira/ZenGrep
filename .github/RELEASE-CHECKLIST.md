# Release Runbook (`v16.2.1`)

All repository URLs, crates, docs, benchmarks, and standalone site artifacts are already synced to `PedroACFerreira/ZenGrep` (`./scripts/set-repo-url.sh --check`).

## 1. Local Pre-Flight Check (Already Verified)

```bash
./scripts/set-repo-url.sh --check
python3 -B bench/reproduce.py --audit
python3 -B site/build_singlefile.py --check
cargo fmt -p zrg-grep-shim -- --check
PCRE2_SYS_STATIC=1 cargo test --locked --workspace --features pcre2
```

## 2. Create Public GitHub Repository & Push `main` Only

> **Important:** Create the repository as **public** so GitHub's free ARM64 runners (`ubuntu-24.04-arm` and `windows-11-arm`) schedule immediately, and push **only `main`** first — never run `git push --tags` (which would also push upstream ripgrep historical tags).

```bash
gh repo create PedroACFerreira/ZenGrep --public \
  --description "A drop-in ripgrep that remembers your repo (~1 ms warm search, 50x faster multi-word log scans, coding-agent auto-wiring)" \
  --source=. --remote=origin

git push -u origin main
```

In GitHub repository settings (or via `gh api`):
1. Enable **Private Vulnerability Reporting** (`Settings -> Code security -> Private vulnerability reporting`) so the link in `SECURITY.md` accepts private reports.
2. Enable **Discussions** (`Settings -> General -> Features -> Discussions`).

## 3. Cut & Push `v16.2.1` Release Tag

Wait for `ci.yml` on `main` to turn green, then tag and push `v16.2.1`:

```bash
git tag -a v16.2.1 -m "ZenGrep 16.2.1"
git push origin v16.2.1
```

`.github/workflows/release.yml` will automatically:
1. Re-verify tag-vs-`Cargo.toml` version match, slug sync, site parity, benchmark audit, and the full test suite.
2. Build 8 self-contained LTO archives (`x86_64-unknown-linux-musl`, `aarch64-unknown-linux-musl`, `x86_64-unknown-linux-gnu`, `aarch64-unknown-linux-gnu`, `aarch64-apple-darwin`, `x86_64-apple-darwin`, `x86_64-pc-windows-msvc`, `aarch64-pc-windows-msvc`) with static PCRE2 (`PCRE2_SYS_STATIC=1`; JIT enabled on 7 targets and interpreter fallback on `aarch64-unknown-linux-musl`), ad-hoc Apple Silicon codesigning, man pages, completions, and `install.sh` (plus `install.ps1` in the Windows archives). (You can also dry-run the full 8-target build matrix before tagging via **Actions -> release -> Run workflow**.)
3. Verify zero `libpcre2` dynamic dependencies (`otool -L` / `ldd`) and static `musl` linkage.
4. Generate normalized `SHA256SUMS`, extract the `16.2.1` notes from `CHANGELOG.md`, and publish the GitHub Release.

## 4. Stamp `HomebrewFormula/zengrep.rb` Stable Tarball SHA-256 & Sync Site

Once the `v16.2.1` GitHub Release is published, compute the source tarball SHA-256, uncomment `url` / `sha256` / `version` in `HomebrewFormula/zengrep.rb` so `brew install pedroacferreira/zengrep/zengrep` works without `--HEAD`, and rebuild `site/index.html` so `ci.yml`'s site-sync gate stays green on `main`:

```bash
curl -fsSL https://github.com/PedroACFerreira/ZenGrep/archive/refs/tags/v16.2.1.tar.gz | sha256sum
# Update HomebrewFormula/zengrep.rb, then sync embedded site artifact:
python3 -B site/build_singlefile.py
python3 -B site/build_singlefile.py --check
```

## 5. Smoke-Test One-Line Public Installer

```bash
# Side-by-side install (zrg only):
curl -fsSL https://raw.githubusercontent.com/PedroACFerreira/ZenGrep/main/scripts/install.sh | bash
# Full install (zrg + rg + grep shim + coding agents):
curl -fsSL https://raw.githubusercontent.com/PedroACFerreira/ZenGrep/main/scripts/install.sh | bash -s -- --auto
zrg --version && zrg --doctor
```

On Windows, in PowerShell:

```powershell
irm https://raw.githubusercontent.com/PedroACFerreira/ZenGrep/main/scripts/install.ps1 | iex
zrg --version
```
