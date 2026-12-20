# ZenGrep (`zrg`) Showcase & Repository Design System (`DESIGN.md`)

## 1. Visual & Editorial Concept
`ZenGrep`'s standalone HTML showcase (`site/index.html`) combines two design lineages:
1. **Systems-Lab Technical Publication Aesthetic:** Matte charcoal lab surface (`#111214`), single semantic winner accent (`#B8F23A` chartreuse in Lab Dark; `#246317` forest ink in Paper Light), five numbered story cards with chapter-specific warm data series (`#B8F23A`, `#E5B567`, `#D98A54`, `#DE6B58`, `#9EC97F`, `#C9A87C` - zero neon blue/cyan, purple, or rainbow gradients), paired within-repetition ratio tables, multi-tool scale crossover curves, multi-arm ablations, falsified/rejected hypothesis logs, two-mode reproduction recipes (`--audit` vs `--full`), and an annotated primary systems bibliography.
2. **Modern Systems Open-Source Showcases (`Astral uv & ty`, `Charm`, `OpenCode`, `DuckDB`, `Ghostty`, `Atuin`):** Quiet centered README lockup with three flat-square badges, linear-scale horizontal bars, multi-axis interactive setup/adapter studio, before-paint Dark/Light theme switcher, Plain-English vs Engineer-Notes layer switch, and a 15-file interactive browsable local repository explorer.

## 2. Color & Typography Tokens (`site/src/styles.css`)
- **Lab Dark:** `--bg: #111214`, `--bg-elev: #17191D`, `--bg-card: #1C1F24`, `--bg-code: #0D0E11`, `--border: #2A2E36`, `--accent: #B8F23A`.
- **Paper Light:** `--bg: #F5F4EE`, `--bg-elev: #FFFFFF`, `--bg-card: #FAF9F5`, `--bg-code: #EEECE3`, `--border: #D8D5C8`, `--accent: #246317` (all SVG strokes and text use theme-aware CSS custom properties meeting WCAG AA contrast on both surfaces).
- **Typography:** System/Inter sans for narrative and plain-English explainers; JetBrains Mono / SFMono for real metrics, commands, paths, and code. Minimum text size `12px` at all breakpoints (including SVG axis and diagram labels); minimum touch target `44x44px` on `<= 640px` viewports.

## 3. Honesty & Anti-Slop Rules
- Every benchmark bar, crossover curve, roofline point, and ecosystem comparison cell is derived directly from `bench/ARCHIVED_RESULTS.json` and `bench/ECOSYSTEM_COMPARISON.json` (`python3 bench/reproduce.py --audit`: 834 offline statistical, median, curve, and SHA-256 parity assertions across 21 paired A/B tables, 6 roofline thread points, 20 full 64-char SHA-256 parity digests, and 10-tool ecosystem matrices).
- Separate mechanisms (multi-branch SIMD + `Chunk-0` log scanning vs `ZRGIDX08` repository pruning) are explicitly separated and never multiplied together.
- Zero external CDN/font/script requests; 100% self-contained offline HTML.
- Zero copy tells (`0` em-dashes, en-dashes, middle-dot chains, or `"Fig. 01"` labels in `site/src/*`, enforced without silent masking by `python3 site/build_singlefile.py --check`).

## 4. Build & Verification Commands
```bash
python3 site/build_singlefile.py
python3 site/build_singlefile.py --check
python3 bench/reproduce.py --audit
```
