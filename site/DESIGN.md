# ZenGrep (`zrg`) Showcase & Repository Design System (`DESIGN.md`)

## 1. Visual & Editorial Concept
`ZenGrep`'s standalone HTML showcase (`site/index.html`) is a high-density, low-word-count systems dashboard (~620 rendered words across 3 compact bands, ~2.1 desktop viewports):
1. **Band 1 (`#sec-cover`):** Above-the-fold Hero pairing a 7-word headline, 1-click Quick Install switcher (`--auto`, `zrg`, `brew`, `nix`), and 4 KPI cards on the left with interactive Head-to-Head Benchmark bars (`50k Repo`, `256M Log`, `1G Log`, `Subdirs` across `Time`, `RAM`, `CPU`) on the right, followed by 4 compact visual architecture cards (`Live Trigram Catalog`, `16-Word SIMD Stencil`, `L2-Cache Streaming`, `Agent & Grep Wiring`).
2. **Band 2 (`#sec-scale`):** Unified Scaling & Bandwidth SVG line chart (`Repo Size`, `Log Size`, `CPU Cores` roofline) beside the 8-Tool Ecosystem Matrix and AI/Editor supplementary workloads.
3. **Band 3 (`#sec-setup`) & `Source (15)`:** Custom Install Builder (method, replacement scope, and per-agent toggles for Claude Code, Cursor, Codex, Antigravity, Grok CLI, and OpenCode) beside local `--doctor` / `--audit` verification commands, plus a 15-file interactive repository source explorer.

## 2. Color & Typography Tokens (`site/src/styles.css`)
- **Lab Dark:** `--bg: #111214`, `--bg-elev: #17191D`, `--bg-card: #1C1F24`, `--bg-code: #0D0E11`, `--border: #2A2E36`, `--accent: #B8F23A` (warm secondary series `#E5B567`, `#D98A54`, `#DE6B58`, `#9EC97F`, `#C9A87C`; zero neon blue/cyan, purple, or rainbow gradients).
- **Paper Light:** `--bg: #F5F4EE`, `--bg-elev: #FFFFFF`, `--bg-card: #FAF9F5`, `--bg-code: #EEECE3`, `--border: #D8D5C8`, `--accent: #246317` (theme-aware CSS custom properties meeting WCAG AA contrast on both surfaces).
- **Typography:** System/Inter sans for labels and plain-English tooltips; JetBrains Mono / SFMono for metrics, commands, paths, and code. Minimum text size `12px` at all breakpoints; minimum touch target `44x44px` on `<= 640px` viewports.

## 3. Honesty & Anti-Slop Rules
- Every benchmark bar, crossover curve, roofline point, and ecosystem comparison cell is derived directly from `bench/ARCHIVED_RESULTS.json` and `bench/ECOSYSTEM_COMPARISON.json` (`python3 bench/reproduce.py --audit`: 834 offline assertions).
- Separate mechanisms (multi-branch SIMD + `Chunk-0` log scanning vs `ZRGIDX08` repository pruning) are explicitly separated and never multiplied together.
- Zero external CDN/font/script requests; 100% self-contained offline HTML.
- Zero copy tells (`0` em-dashes, en-dashes, middle-dot chains, or `"Fig. 01"` labels in `site/src/*`, enforced by `python3 site/build_singlefile.py --check`).

## 4. Build & Verification Commands
```bash
python3 site/build_singlefile.py
python3 site/build_singlefile.py --check
python3 bench/reproduce.py --audit
```
