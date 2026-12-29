window.ZRG_PILLARS = [
  {
    stat: "1.38 ms",
    title: "Live Trigram Catalog",
    desc: "3.7 MiB ZRGIDX10 cache (Unix + Windows); Linux inotify and macOS FSEvents watcher exits after 15m idle.",
    svg: `<svg viewBox="0 0 320 116" role="img" font-family="sans-serif" font-size="12" aria-label="Live trigram catalog">
      <rect x="8" y="14" width="122" height="88" rx="6" fill="var(--accent-fill)" stroke="var(--accent)"/>
      <text x="18" y="38" fill="var(--accent)" font-weight="bold">~/.cache/zrg</text>
      <text x="18" y="59" fill="currentColor">50k files: 3.7 MiB</text>
      <text x="18" y="80" fill="currentColor">5.7 MiB RAM</text>
      <line x1="130" y1="58" x2="158" y2="58" stroke="var(--accent)" stroke-width="2"/>
      <rect x="158" y="14" width="154" height="40" rx="6" fill="none" stroke="currentColor" opacity="0.38"/>
      <text x="168" y="39" fill="currentColor">Unchanged -&gt; 1.38 ms</text>
      <rect x="158" y="62" width="154" height="40" rx="6" fill="none" stroke="var(--series-2)"/>
      <text x="168" y="87" fill="var(--series-2)" font-weight="bold">Edited -&gt; scanned live</text>
    </svg>`
  },
  {
    stat: "Up to 50x",
    title: "16-Word SIMD Stencil",
    desc: "AVX-512, AVX2, and NEON scan up to 16 case-folded words plus AVX-512/AVX2 exact Teddy in one pass.",
    svg: `<svg viewBox="0 0 320 116" role="img" font-family="sans-serif" font-size="12" aria-label="SIMD multi-word stencil">
      <rect x="8" y="12" width="304" height="32" rx="6" fill="none" stroke="currentColor" opacity="0.35"/>
      <text x="18" y="33" fill="currentColor">64 bytes/step -&gt; 16 words checked at once</text>
      <rect x="8" y="56" width="96" height="48" rx="6" fill="var(--accent-fill)" stroke="var(--accent)"/>
      <text x="20" y="85" fill="var(--accent)" font-weight="bold">Byte 0 LUT</text>
      <rect x="112" y="56" width="96" height="48" rx="6" fill="var(--accent-fill)" stroke="var(--accent)"/>
      <text x="124" y="85" fill="var(--accent)" font-weight="bold">Byte 1 LUT</text>
      <rect x="216" y="56" width="96" height="48" rx="6" fill="var(--accent-fill)" stroke="var(--accent)"/>
      <text x="228" y="85" fill="var(--accent)" font-weight="bold">99.9% skip</text>
    </svg>`
  },
  {
    stat: "8.4 MiB",
    title: "L2-Cache Streaming",
    desc: "Lean stdin and single-file startup; 256 KiB chunk-0 probe feeds reusable pread buffers instead of 1 GiB mmap.",
    svg: `<svg viewBox="0 0 320 116" role="img" font-family="sans-serif" font-size="12" aria-label="256 KiB L2 streaming vs 1 GiB mmap">
      <text x="10" y="28" fill="currentColor">ripgrep 1 GiB mmap: 1,030 MiB RAM</text>
      <rect x="10" y="36" width="296" height="14" rx="3" fill="var(--baseline)"/>
      <text x="10" y="74" fill="var(--accent)" font-weight="bold">zrg 256 KiB pread: 8.4 MiB RAM (35 GiB/s)</text>
      <rect x="10" y="82" width="12" height="14" rx="3" fill="var(--accent)"/>
    </svg>`
  },
  {
    stat: "6 Agents",
    title: "Agent & Grep Wiring",
    desc: "Backs up bundled agent rg, accelerates grep -rn, files, and pipes on zrg, blocks / crawls.",
    svg: `<svg viewBox="0 0 320 116" role="img" font-family="sans-serif" font-size="12" aria-label="Agent and grep routing">
      <rect x="8" y="34" width="102" height="48" rx="6" fill="none" stroke="currentColor" opacity="0.4"/>
      <text x="16" y="55" fill="currentColor" font-weight="bold">Agents + grep</text>
      <text x="16" y="73" fill="currentColor">rg, -rn, pipes</text>
      <line x1="110" y1="50" x2="138" y2="34" stroke="var(--accent)" stroke-width="2"/>
      <line x1="110" y1="66" x2="138" y2="84" stroke="currentColor" opacity="0.45" stroke-width="1.6"/>
      <rect x="138" y="12" width="174" height="42" rx="6" fill="var(--accent-fill)" stroke="var(--accent)"/>
      <text x="147" y="38" fill="var(--accent)" font-weight="bold">-rn, files, pipes -&gt; zrg</text>
      <rect x="138" y="62" width="174" height="42" rx="6" fill="none" stroke="currentColor" opacity="0.38"/>
      <text x="147" y="88" fill="currentColor">TTY / &lt;256K -&gt; sys grep</text>
    </svg>`
  }
];
