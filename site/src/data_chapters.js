window.ZRG_CHAPTERS = [
  {
    num: "01",
    helpKey: "ch-01",
    color: "var(--accent)",
    kicker: "STORY 01 / CHECKING MANY WORDS AT ONCE",
    headline: "Why searching for 8 error words at once became 50x faster",
    stat: "50.9x faster",
    statSub: "0.025 sec vs 1.29 sec on 1 GB",
    plain: "Searching for a single exact word is already pretty quick in most modern tools. Trouble starts when you or an AI assistant search for a whole list of words at once while ignoring uppercase and lowercase letters (like 'error', 'fatal', 'panic', 'deadlock', 'corrupt', or 'crash'). Most tools drop out of their express lane and read almost letter by letter. ZenGrep turns 3-letter clues from up to 16 words into one wide stencil inside your computer chip, checking up to 64 letters in a single step and skipping 99.9% of harmless lines.",
    tech: "MultiAltCaseFoldPrefilter::from_hir runs an AST anchor tournament across 2..=16 alternation branches, folding ASCII case pairs (plus UTF-8 continuation masks for U+017F Long-S and U+212A Kelvin) into three pairs of 16-byte nibble lookup tables. Runtime dispatch selects 512-bit AVX-512 (64 B/iter), 256-bit AVX2 (32 B/iter), or 128-bit ARM64 NEON (16 B/iter), while single plain literals execute directly over memchr::memmem::Finder without NFA table construction.",
    boundaryTitle: "WHEN THIS HELPS MOST (AND WHEN IT STEPS ASIDE)",
    boundaryText: "Works automatically on desktops, Intel/AMD laptops, and Apple Silicon Macs whenever your search words contain at least 3 normal letters. If you search purely for wild number patterns with no fixed letters (like 'any 4 digits'), ZenGrep cleanly skips this stencil and uses multi-core file slicing instead.",
    svg: `<svg viewBox="0 0 460 214" role="img" font-family="sans-serif" font-size="12" aria-label="Wide stencil checking up to 16 words at once">
      <rect x="10" y="12" width="440" height="36" rx="6" fill="none" stroke="currentColor" opacity="0.32"/>
      <text x="20" y="35" fill="currentColor" font-weight="600">64 letters of log text enter the processor lane at once</text>
      <rect x="12" y="64" width="136" height="58" rx="6" fill="var(--accent-fill)" stroke="var(--accent)"/>
      <text x="20" y="87" fill="var(--accent)" font-weight="bold">1st Letter Check</text>
      <text x="20" y="108" fill="currentColor">All 16 words</text>
      <rect x="162" y="64" width="136" height="58" rx="6" fill="var(--accent-fill)" stroke="var(--accent)"/>
      <text x="170" y="87" fill="var(--accent)" font-weight="bold">2nd Letter Check</text>
      <text x="170" y="108" fill="currentColor">All 16 words</text>
      <rect x="312" y="64" width="136" height="58" rx="6" fill="var(--accent-fill)" stroke="var(--accent)"/>
      <text x="320" y="87" fill="var(--accent)" font-weight="bold">3rd Letter Check</text>
      <text x="320" y="108" fill="currentColor">All 16 words</text>
      <rect x="24" y="140" width="412" height="58" rx="6" fill="none" stroke="currentColor" opacity="0.42"/>
      <text x="38" y="163" fill="currentColor" font-weight="bold">All 3 letters match? Only 0.1% of lines need checking!</text>
      <text x="38" y="184" fill="var(--accent)" font-weight="700">99.9% skipped instantly -&gt; up to 50.9x faster</text>
    </svg>`
  },
  {
    num: "02",
    helpKey: "ch-02",
    color: "var(--series-2)",
    kicker: "STORY 02 / SAVING 99.2% OF COMPUTER MEMORY",
    headline: "Why tiny L2-cache buffers beat giant memory maps at every size",
    stat: "123x less RAM",
    statSub: "8.36 MiB instead of 1,029.6 MiB",
    plain: "Mapping an entire gigabyte log file into memory forces the operating system to fault in 262,144 memory pages (1,029.6 MiB resident) while multi-threaded mmap windows contend on page locks. ZenGrep streams small 1-4 MiB logs directly through a 256 KiB buffer (6.6 MiB RAM vs ripgrep's 7.4-10.5 MiB), and on larger files tests 1 core on the first 2 MiB before streaming into reusable 256 KiB chip-cache buffers: boosting throughput to 33-35 GiB/sec at just 8.36 MiB of RAM total.",
    tech: "parallel_file::try_search_parallel streams 512 KiB..2 MiB files directly on the calling thread via 256 KiB pread slices (MmapMode::Auto capped to <= 128 KiB) and runs a 2 MiB warmup probe on larger standalone files to measure single-core GiB/s. Memory-bound scans stream through reusable 256 KiB (+ 32 KiB overlap) L2-resident pread64 buffers with zero-allocation count_lines_only for -c and a 4 MiB dense-match backpressure cap (8.36 MiB RSS vs 1,029.57 MiB).",
    boundaryTitle: "LEANER THAN RIPGREP AT 1 MIB AND 1 GIB ALIKE",
    boundaryText: "Even on a 1 MiB log file, streaming 256 KiB slices uses 6.6 MiB of RAM vs ripgrep's 7.4 MiB while running 2.3x-3.1x faster.",
    svg: `<svg viewBox="0 0 460 214" role="img" font-family="sans-serif" font-size="12" aria-label="2 MiB speed test chooses the right number of cores and L2 buffers">
      <rect x="122" y="10" width="216" height="46" rx="6" fill="var(--series-2-fill)" stroke="var(--series-2)"/>
      <text x="138" y="30" fill="var(--series-2)" font-weight="bold">Quick Test on First 2 MiB</text>
      <text x="138" y="48" fill="currentColor">Reusable 256 KiB L2 buffers</text>
      <line x1="230" y1="56" x2="86" y2="96" stroke="var(--accent)" stroke-width="1.9"/>
      <line x1="230" y1="56" x2="230" y2="96" stroke="currentColor" opacity="0.45" stroke-width="1.5"/>
      <line x1="230" y1="56" x2="374" y2="96" stroke="currentColor" opacity="0.45" stroke-width="1.5"/>
      <rect x="10" y="96" width="148" height="102" rx="6" fill="var(--accent-fill)" stroke="var(--accent)"/>
      <text x="18" y="118" fill="var(--accent)" font-weight="bold">Fast Scan (Logs)</text>
      <text x="18" y="139" fill="currentColor">35 GiB/s pread</text>
      <text x="18" y="159" fill="currentColor">Paced threads</text>
      <text x="18" y="180" fill="var(--accent)" font-weight="bold">8.36 MiB RAM!</text>
      <rect x="166" y="96" width="128" height="102" rx="6" fill="none" stroke="currentColor" opacity="0.38"/>
      <text x="175" y="118" fill="currentColor" font-weight="bold">Medium Pattern</text>
      <text x="175" y="139" fill="currentColor">Balanced work</text>
      <text x="175" y="159" fill="currentColor">Use 8-12 cores</text>
      <text x="175" y="180" fill="currentColor">256 KiB pread</text>
      <rect x="302" y="96" width="148" height="102" rx="6" fill="none" stroke="currentColor" opacity="0.38"/>
      <text x="311" y="118" fill="currentColor" font-weight="bold">Heavy Pattern</text>
      <text x="311" y="139" fill="currentColor">CPU works hard</text>
      <text x="311" y="159" fill="currentColor">Wake 16 cores</text>
      <text x="311" y="180" fill="currentColor">Full compute</text>
    </svg>`
  },
  {
    num: "03",
    helpKey: "ch-03",
    color: "var(--series-3)",
    kicker: "STORY 03 / BEATING GOOGLE CODE SEARCH WITHOUT STALE ANSWERS",
    headline: "1.38 ms across 50,000 files at 5.67 MiB RAM, always live right after you save",
    stat: "18x faster",
    statSub: "1.38 ms on 50k (113x sorted; 224x at 100k)",
    plain: "Offline index tools like Google Code Search take 1.44 ms, yet they suffer from a dealbreaker flaw: the moment you edit or create a file, their manual index is out of date and silently misses your new work! ZenGrep matches Google Code Search speed (1.38 ms at 5.67 MiB RAM, leaner than ripgrep too) while staying 100% live. A lightweight OS file-change watcher keeps the private catalog fresh while you work and automatically turns itself off after 15 minutes of idle so nothing lingers in the background.",
    tech: "ZRGIDX08 + crates/core/watch_daemon.rs packs directory and ignore strings into an ~8 KiB front core_pool, evaluates trigram buckets via stack pread slices (< 70 KiB heap), and arms Linux inotify watches before fstatat baseline verification so concurrent edits are never missed, answering TrigramPlan queries over a peer-verified Unix socket in < 25 us (1.38 ms vs 24.7 ms default and 155.41 ms sorted on 50k files; --no-watch / ZRG_WATCH=0 opt-out).",
    boundaryTitle: "ZERO WAIT & ZERO PERMANENT DAEMONS",
    boundaryText: "Your first search runs a normal fast scan right away (22.9 ms at 5.73 MiB RAM vs ripgrep's 24.7 ms at 7.35 MiB), and the lightweight watcher exits automatically after 15 idle minutes.",
    svg: `<svg viewBox="0 0 460 214" role="img" font-family="sans-serif" font-size="12" aria-label="Live-watched card catalog answers in 1.38 ms while catching edited files immediately">
      <rect x="12" y="14" width="144" height="184" rx="6" fill="none" stroke="currentColor" opacity="0.38"/>
      <text x="20" y="38" fill="currentColor" font-weight="bold">Live Catalog</text>
      <text x="20" y="59" fill="currentColor">100k project files</text>
      <text x="20" y="79" fill="currentColor">7.37 MiB on disk</text>
      <text x="20" y="106" fill="var(--series-3)" font-weight="600">+ OS file watcher</text>
      <text x="20" y="126" fill="var(--series-3)" font-weight="600">+ 15m idle exit</text>
      <text x="20" y="146" fill="var(--series-3)" font-weight="600">+ 5.7 MiB RAM</text>
      <text x="20" y="176" fill="var(--accent)" font-weight="bold">-&gt; 1.28 ms answer</text>
      <line x1="156" y1="106" x2="182" y2="106" stroke="var(--series-3)" stroke-width="1.9"/>
      <rect x="182" y="22" width="266" height="80" rx="6" fill="var(--series-3-fill)" stroke="var(--series-3)"/>
      <text x="194" y="45" fill="var(--series-3)" font-weight="bold">Unchanged Files (99.9%)</text>
      <text x="194" y="66" fill="currentColor">Direct in-memory trigram answer</text>
      <text x="194" y="86" fill="currentColor">Faster than Google Code Search!</text>
      <rect x="182" y="116" width="266" height="80" rx="6" fill="none" stroke="currentColor" opacity="0.38"/>
      <text x="194" y="139" fill="currentColor" font-weight="bold">File You Just Edited</text>
      <text x="194" y="160" fill="currentColor">Kernel event marks dirty -&gt; scans fresh</text>
      <text x="194" y="180" fill="var(--accent)" font-weight="700">100% accurate right after saving!</text>
    </svg>`
  },
  {
    num: "04",
    helpKey: "ch-04",
    color: "var(--series-4)",
    kicker: "STORY 04 / BINARY-PACK GUARD & FAST COLD WALKS",
    headline: "84.8x faster & 99.3% less RAM when repos contain giant binary blobs",
    stat: "84.8x faster",
    statSub: "6.73 MiB vs 1,030.0 MiB on binary packs",
    plain: "Real repositories often hold large binary packs, archives, or model checkpoints alongside source code. During multi-line searches, standard tools allocate heap space for the entire file before discovering a NUL byte inside it. ZenGrep peeks at just the first 64 kilobytes before reserving large buffers (finishing in 2.10 ms at 6.73 MiB RAM instead of 175.4 ms at 1,030.0 MiB) and caches stdin/stdout identity checks once per cold walk.",
    tech: "fill_multi_line_buffer_from_file inspects the initial 64 KiB read for BinaryDetection::Quit(0) before fstat/reserve, and releases any temporary > 1 MiB worker buffer back to the OS immediately after scanning. Meanwhile, OnceLock stdin/stdout inode caching + zero-NFA literal matching speeds up 100k-file cold --no-index walks to 42.46 ms (5.72 MiB RSS) vs 45.26 ms (7.12 MiB RSS).",
    boundaryTitle: "NO INDEX REQUIRED",
    boundaryText: "Both the 64 KB binary cutoff and the cold-walk kernel fix run automatically even when --no-index is passed.",
    svg: `<svg viewBox="0 0 460 214" role="img" font-family="sans-serif" font-size="12" aria-label="64 KB peek avoids loading 1 GB binary packs into memory">
      <text x="16" y="28" fill="currentColor" font-weight="bold">Multi-Line Search: 200 Files + 1 GiB Binary Packs</text>
      <rect x="16" y="46" width="428" height="62" rx="6" fill="none" stroke="currentColor" opacity="0.36"/>
      <text x="26" y="69" fill="currentColor">ripgrep 16.0.0: whole-file heap reserve (175.4 ms, 1,030.0 MiB)</text>
      <rect x="26" y="82" width="396" height="14" rx="3" fill="var(--baseline)"/>
      <rect x="16" y="120" width="428" height="72" rx="6" fill="var(--accent-fill)" stroke="var(--accent)"/>
      <text x="26" y="143" fill="var(--accent)" font-weight="bold">ZenGrep: 64 KiB NUL peek skips binary packs immediately</text>
      <rect x="26" y="156" width="12" height="14" rx="3" fill="var(--accent)"/>
      <text x="48" y="168" fill="var(--accent)" font-weight="bold">2.10 ms vs 175.4 ms (84.8x faster, 6.7 MiB RAM)</text>
    </svg>`
  },
  {
    num: "05",
    helpKey: "ch-05",
    color: "var(--series-5)",
    kicker: "STORY 05 / BUILT FOR AI ASSISTANTS & HUMANS",
    headline: "Accelerating legacy 'grep -rn' folder searches 5.6x with zero loops",
    stat: "5.60x faster",
    statSub: "23.2 ms vs 131.5 ms on 50k files / 0 loops",
    plain: "Even on computers with ripgrep installed, AI coding assistants and build scripts still type the classic 1990s 'grep -rn' command out of habit! Worse, an AI occasionally searches your whole Home, cache, or drive-mount folder (~, /, /home, /Users, /Volumes, /mnt, /media, /run, ~/.cache, ~/.local/share, ~/Library, ~/AppData) by mistake. ZenGrep includes a smart 'grep' adapter that upgrades recursive folder searches to ZenGrep (5.60x faster on 50,000 files at 6.67 MiB RAM), passes data pipes and GNU-only regex edge cases straight to your computer's original grep, and politely stops accidental whole-drive scans.",
    tech: "crates/grep-shim translates recursive POSIX/GNU grep invocations (-r/-R, -E, -F, -P, -i, -w, -x, -b, -c, -l, -o, -m, -A/-B/-C, -z/-Z, --include/--exclude/--exclude-dir) with GNU locale, UTF-8 binary detection, context-separator, and operand-order fidelity. Stdin pipes, C-locale non-ASCII regexes, and GNU-specific edge cases execvp into the first PATH grep whose (st_dev, st_ino) != self and lacks ZRG_GREP_SHIM_BINARY_MARKER_V01.",
    boundaryTitle: "100% REVERSIBLE SAFETY",
    boundaryText: "Your original system grep is never modified or deleted, and you can still intentionally scan your whole home folder anytime by setting ZRG_ALLOW_UMBRELLA=1.",
    svg: `<svg viewBox="0 0 460 214" role="img" font-family="sans-serif" font-size="12" aria-label="Smart translator upgrades folder searches and passes pipes to system grep">
      <rect x="12" y="68" width="128" height="72" rx="6" fill="none" stroke="currentColor" opacity="0.42"/>
      <text x="22" y="96" fill="currentColor" font-weight="bold">'grep' command</text>
      <text x="22" y="118" fill="currentColor">AI bot or script</text>
      <line x1="140" y1="90" x2="184" y2="54" stroke="var(--accent)" stroke-width="1.9"/>
      <line x1="140" y1="114" x2="184" y2="154" stroke="currentColor" opacity="0.45" stroke-width="1.6"/>
      <rect x="184" y="14" width="264" height="80" rx="6" fill="var(--accent-fill)" stroke="var(--accent)"/>
      <text x="196" y="37" fill="var(--accent)" font-weight="bold">Folder or Big File Search</text>
      <text x="196" y="58" fill="currentColor">Upgraded to ZenGrep (5.60x faster)</text>
      <text x="196" y="78" fill="currentColor">+ Stops accidental whole-disk crawls</text>
      <rect x="184" y="114" width="264" height="82" rx="6" fill="none" stroke="currentColor" opacity="0.38"/>
      <text x="196" y="137" fill="currentColor" font-weight="bold">Small Pipe or GNU Edge Case</text>
      <text x="196" y="158" fill="currentColor">Handed straight to system grep</text>
      <text x="196" y="178" fill="var(--series-5)" font-weight="700">Inode + marker check: 0 loops</text>
    </svg>`
  }
];

window.ZRG_READING_LIST = [
  {
    idx: "01", cite: "Andrew Gallant (BurntSushi) - ripgrep 16.0.0",
    note: "The open-source Rust search tool that ZenGrep builds upon, keeping 100% identical results and options.",
    url: "https://github.com/BurntSushi/ripgrep"
  },
  {
    idx: "02", cite: "Wang et al. - Hyperscan Multi-Pattern Matching (USENIX 2019)",
    note: "Explains the wide-lane lookup stencil idea that ZenGrep adapts for case-insensitive multi-word searches.",
    url: "https://www.usenix.org/conference/nsdi19/presentation/wang-xiang"
  },
  {
    idx: "03", cite: "Russ Cox - Trigram Indexing & Google Code Search (2012)",
    note: "Shows how 3-letter clues narrow down matching files; ZenGrep adds live timestamp checks so edited files are never stale.",
    url: "https://swtch.com/~rsc/regexp/regexp4.html"
  },
  {
    idx: "04", cite: "Genivia - ugrep High-Performance Search",
    note: "Fast C++ search competitor included in our head-to-head graphs above.",
    url: "https://github.com/Genivia/ugrep"
  },
  {
    idx: "05", cite: "Williams, Waterman & Patterson - The Roofline Speed Limit Model",
    note: "Explains why 4-8 processor cores already max out memory-chip speed, inspiring ZenGrep's 2 MB speed test.",
    url: "https://doi.org/10.1145/1498765.1498785"
  },
  {
    idx: "06", cite: "Geoff Greer - The Silver Searcher (ag) & Andy Lester - ack",
    note: "Two classic developer search tools benchmarked alongside ZenGrep, ripgrep, ugrep, git grep, and GNU grep.",
    url: "https://github.com/ggreer/the_silver_searcher"
  }
];
