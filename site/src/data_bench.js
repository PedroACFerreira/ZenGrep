/* Contextual '?' explainer entries and static narrative metadata.
 * All benchmark charts, scaling curves, roofline points, ablations,
 * supplementary workloads, and ZRGIDX08 footprints are derived at build time
 * by `site/build_singlefile.py` directly from `bench/ARCHIVED_RESULTS.json`
 * and `bench/ECOSYSTEM_COMPARISON.json`.
 */
window.ZRG_HELP = {
  "what-is-zengrep": {
    title: "What is ZenGrep in one sentence?",
    body: "Every computer has small search programs that read through files to find a word or phrase. ZenGrep is a free, faster upgrade for those search programs that finds the exact same lines in a fraction of the time and memory.",
    analogy: "Think of replacing a regular flashlight with a stadium floodlight when looking for lost keys, without changing how the switch works.",
    term: "Developer name: zrg (built on ripgrep 16.0.0)"
  },
  "layer-toggle": {
    title: "Plain English vs + Engineer Notes",
    body: "By default, this whole page speaks everyday English with zero programming jargon. Click '+ Engineer Notes' only if you also want the low-level computer-science details shown underneath each story.",
    analogy: "Like turning on director commentary tracks on a movie only when you want behind-the-scenes details.",
    term: "Reading mode switch"
  },
  "kpi-log": {
    title: "50x faster on a huge 1 GB log file",
    body: "A 1 gigabyte text file is roughly 500,000 printed pages of server activity logs. When searching for 8 error words regardless of uppercase or lowercase letters, ripgrep 16.0.0 takes 1.29 seconds while ZenGrep finishes in 0.026 seconds (25.33-26.25 milliseconds).",
    analogy: "Instead of waiting well over a full second per search, nearly 40 searches finish inside one second.",
    term: "Developer term: 8-branch case-insensitive alternation (-i)"
  },
  "kpi-ram": {
    title: "123x less resident memory (RSS), beating ripgrep everywhere",
    body: "RAM is your computer's short-term working desk. While scanning that 1 GiB file, ripgrep maps 1,029.6 MiB of file pages into its resident set (and allocates 1,030.0 MiB on the heap for -U multiline). ZenGrep reuses compact 256 KiB chip-cache buffers so it only needs 8.36 MiB total, and uses less memory than ripgrep across every single repo and log size.",
    analogy: "Reading a giant encyclopedia one page at a time instead of photocopying all 30 volumes onto your kitchen table.",
    term: "Developer term: Peak Resident Set Size (RSS) via 256 KiB L2-resident pread64 buffers"
  },
  "kpi-repo": {
    title: "18x faster repeat search on 50,000 files (113x sorted; 224x at 100k)",
    body: "After the first search builds a small 3.70 MiB catalog outside your repo, default repeat searches finish in 1.38 ms instead of 24.7 ms at 5.67 MiB RAM (and ~6-8 MiB for the optional Linux watcher while active). When an editor or AI assistant asks for results sorted alphabetically (--sort path), ZenGrep stays at ~1.3 ms instead of slowing to 155.4 ms (50k) or 289.0 ms (100k).",
    analogy: "Using a live index card at the front desk instead of flipping through all 50,000 files from page 1.",
    term: "Developer term: Live-watched ZRGIDX08 trigram index"
  },
  "kpi-live": {
    title: "85x faster & 99.3% less RAM on binary-heavy repos",
    body: "Real repositories often mix source files with multi-hundred-megabyte binary packs or model weights. On multi-line searches across 200 files plus 1 GiB of binary packs, ripgrep allocates 1,030.0 MiB of heap in 175.4 ms, while ZenGrep finishes in 2.10 ms using just 6.73 MiB.",
    analogy: "Peeking at the cover of a heavy locked crate instead of lifting the entire crate onto your desk.",
    term: "Developer term: Early 64 KiB multiline binary NUL cutoff"
  },
  "ai-bots": {
    title: "Why do AI assistants run so many searches?",
    body: "Modern AI coding helpers (like Claude Code, Cursor, Codex, Antigravity, Grok CLI, and OpenCode) do not memorize your private files. Instead, they run dozens of text and file-picker searches every minute to locate the right file before making an edit.",
    analogy: "When an assistant checks the filing cabinet hundreds of times an hour, making the cabinet 5x to 50x faster speeds up everything they do.",
    term: "Developer term: Agentic CLI tool-call workload"
  },
  "pipe-1": {
    title: "Step 1: Catching old and new search commands safely",
    body: "People and AI bots type different search commands out of habit ('rg', 'grep', or 'zrg'). ZenGrep catches folder searches from all of them automatically, while stopping accidental 'search my entire hard drive' typos before they freeze your laptop.",
    analogy: "A smart receptionist who understands every nickname and politely stops someone from photocopying the phone book by mistake.",
    term: "Developer term: Loop-safe POSIX grep-shim + umbrella path guard"
  },
  "pipe-2": {
    title: "Step 2: Answering in ~1 ms using a live-watched card catalog",
    body: "If you search for the word 'InvoiceTotal', a file that never contains 'Inv', 'nvo', or 'voi' cannot possibly match. ZenGrep keeps a tiny 7.37 MB private catalog outside your project paired with a lightweight OS file watcher (auto-exiting after 15 idle minutes) so edited files are caught immediately while unchanged files are skipped in microseconds.",
    analogy: "Checking library index cards first so you walk to 1 shelf instead of all 500 aisles.",
    term: "Developer term: Live-watched ZRGIDX08 trigram index (.zidx) + pre-stat watch arming"
  },
  "pipe-3": {
    title: "Step 3: Streaming through tiny L2-cache buffers",
    body: "Your computer's memory chips have a maximum speed limit. ZenGrep times the first 2 MiB of a big file, wakes only the cores memory bandwidth can feed, and reuses 256 KiB chip-cache buffers so it uses 99.2% less resident memory (8.36 MiB instead of 1,029.6 MiB).",
    analogy: "Opening just enough checkout lanes to empty the store at full speed without crowding the floor.",
    term: "Developer term: Chunk-0 bandwidth probe + 256 KiB L2-resident pread64"
  },
  "pipe-4": {
    title: "Step 4: Checking up to 16 words at once in wide chip lanes",
    body: "Modern computer chips (PCs, laptops, and Apple M-series Macs) have wide lanes that can inspect 16, 32, or 64 letters in a single step. ZenGrep packs up to 16 uppercase/lowercase search words into those wide lanes at once so 99.9% of non-matching text flies past instantly.",
    analogy: "Scanning an entire line of a page with a ruler-sized stencil instead of reading one letter at a time with a magnifying glass.",
    term: "Developer term: Multi-tier SIMD case-folded nibble prefilter (AVX-512 / AVX2 / NEON)"
  },
  "tool-zrg": {
    title: "ZenGrep (zrg) - Our upgraded search engine",
    body: "Built on top of ripgrep 16.0.0 as a drop-in CLI replacement (with an intentional safety guard against root-disk crawls), while adding wide multi-word chip scanning, L2-resident pread buffers, zero-NFA literal matching, a live-watched private file catalog, and an automatic adapter for old grep commands.",
    analogy: "Same steering wheel and pedals as ripgrep, with a much faster and lighter engine under the hood.",
    term: "Open-source Rust binary (MIT / Unlicense)"
  },
  "tool-zrg-laptop": {
    title: "ZenGrep (256-bit AVX2 Mode)",
    body: "Some desktop workstations have 512-bit vector lanes (AVX-512), while most x86 laptops and desktops have 256-bit lanes (AVX2). Tested on the same machine with ZRG_SIMD_TIER=avx2, ZenGrep finishes in 7.47 ms on 256 MB (44.2x faster) and 25.33 ms on 1 GB (50.9x faster) at 7.8-8.4 MiB RAM because multi-core scanning is bound by memory bandwidth rather than vector width.",
    analogy: "Once enough lanes are open to saturate the highway, 32-wide and 64-wide lanes reach the same speed limit.",
    term: "Developer term: AVX2 256-bit SIMD tier (ZRG_SIMD_TIER=avx2)"
  },
  "tool-rg": {
    title: "What is ripgrep (rg)?",
    body: "Created in 2016 in Rust, ripgrep is today's most popular fast search tool for programmers and powers Find-in-Files inside VS Code, Cursor, and Claude Code. ZenGrep is built directly on ripgrep 16.0.0 to fix the specific cases where ripgrep slows down or uses heavy memory.",
    analogy: "The reigning champion sports car that ZenGrep tunes and upgrades.",
    term: "BurntSushi/ripgrep 16.0.0 (Rust)"
  },
  "tool-ugrep": {
    title: "What is ugrep?",
    body: "A modern, heavily optimized C++ search tool known for strong raw file scanning speed and wide processor support. On our 256 MB multi-word log test, ugrep came in 2nd place behind ZenGrep (58.1 ms vs ZenGrep's 7.5-8.1 ms), and took 42.2 ms (44.7 ms sorted) vs ZenGrep's 1.38 ms on 50,000 files.",
    analogy: "The fastest rival outside the ripgrep family, still 7.2x to 32x behind ZenGrep here.",
    term: "Genivia ugrep 7.5 (+AVX-512)"
  },
  "tool-grep": {
    title: "What is GNU grep?",
    body: "The classic built-in search command pre-installed on every Linux computer since 1992. It is rock-solid on single streams, uses only 1 processor core, and does not know how to skip junk folders (like hidden Git data or downloaded libraries) unless told manually.",
    analogy: "The trusty 1990s pickup truck that comes pre-installed on every machine.",
    term: "GNU grep 3.12 (C)"
  },
  "tool-gitgrep": {
    title: "What is git grep?",
    body: "The search command built directly inside Git (the version-history tool developers use). It neatly searches only tracked project files, but falls behind on multi-word case-insensitive searches (1,040.3 ms vs ZenGrep's 8.1 ms) and large 50,000-file trees (174.4 ms).",
    analogy: "Convenient because Git is already installed, but 126x to 129x slower on tough searches.",
    term: "git grep 2.56 (C)"
  },
  "tool-ag": {
    title: "What is The Silver Searcher (ag)?",
    body: "Released in 2012 in C, 'ag' popularized automatically skipping ignored build folders before ripgrep arrived. On 50,000 files it took 161.3 ms and burned over 1,065 ms of total processor effort across threads.",
    analogy: "The popular 2012 trailblazer that paved the way for modern code searchers.",
    term: "ggreer/the_silver_searcher 2.2 (C + Pthreads)"
  },
  "tool-csearch": {
    title: "What is Google Code Search (csearch) - and how does ZenGrep stay live?",
    body: "Built at Google in 2012, csearch looks up a manually pre-built index in 1.44 ms, returning results from its last manual index so edits made after indexing are not reflected until you re-run cindex. ZenGrep's lightweight OS file watcher answers in 1.38 ms while keeping every file edit 100% live.",
    analogy: "Like beating yesterday's printed index on speed while already reflecting edits from one second ago.",
    term: "google/codesearch v1.2 (manual offline cindex)"
  },
  "tool-awk": {
    title: "What is GNU awk?",
    body: "A classic Unix text-processing tool from the 1970s (updated in GNU awk 5.3) used in shell scripts to scan lines and columns. Great for column math, but 36x slower than ZenGrep when scanning big log files.",
    analogy: "A Swiss Army pocketknife being asked to saw a giant log.",
    term: "GNU Awk 5.3"
  },
  "tool-ack": {
    title: "What is ack?",
    body: "Created in 2005 in the Perl language, 'ack' was the original programmer-friendly alternative to grep that skipped version-control folders. Because Perl interprets text much more slowly than compiled Rust or C, ack took 1,387.0 ms on the log and 833.8 ms on 50,000 files.",
    analogy: "The friendly grandfather of modern code-search tools.",
    term: "beyondgrep/ack v3.10 (Perl 5)"
  },
  "tool-python": {
    title: "Why include a Python script?",
    body: "Non-specialists sometimes ask: 'Why not just write a 3-line Python script to search the file?' On the exact same 256 MB log file, Python 3.14's built-in regex engine took 6,767.2 milliseconds (6.8 full seconds!) vs ZenGrep's 8.1 milliseconds - over 839x slower.",
    analogy: "Walking across town on foot vs taking an express train.",
    term: "Python 3.14 standard library re module"
  },
  "chart-1": {
    title: "How to read Graph 1 (All Tools Side-by-Side)",
    body: "Every bar shows a 5-run hardware measurement on the exact same files on this computer, where we verified every tool found the exact same matches. Shorter bars are always better: less time waiting, less processor battery used, or less memory occupied.",
    analogy: "Like golf scores or race finish times: the shortest bar wins.",
    term: "5-run verified median + /usr/bin/time standalone RSS"
  },
  "metric-wall": {
    title: "What is 'Wait Time'?",
    body: "Wait Time (measured in milliseconds, where 1,000 ms = 1 second) is real stopwatch time from pressing Enter until the full answer finishes coming back.",
    analogy: "How long you actually wait in line for your coffee.",
    term: "Developer term: Wall-clock latency (ms)"
  },
  "metric-cpu": {
    title: "What is 'Processor Effort'?",
    body: "If a program uses 10 processor cores for 100 milliseconds each, you waited 100 ms, but your computer burned 1,000 ms of total processor work (heat, fan noise, and laptop battery). Lower processor effort keeps your machine quiet and leaves power for other apps.",
    analogy: "Paying 1 mover for 10 minutes vs paying 10 movers for 10 minutes.",
    term: "Developer term: Total user + kernel CPU time (ru_utime + ru_stime)"
  },
  "metric-rss": {
    title: "What is 'Memory Used'?",
    body: "The peak amount of your computer's working memory (RAM, in megabytes) that the tool held at one time while running the search, measured directly via /usr/bin/time.",
    analogy: "How much counter space a chef hogs while cooking one dish.",
    term: "Developer term: Standalone Peak Resident Set Size (MiB)"
  },
  "chart-2": {
    title: "How All Tools Scale from Small to Huge",
    body: "On tiny folders (200 files) or tiny 1 MB files, almost every tool finishes in a few milliseconds. As projects grow to 20,000-50,000 files or logs grow to hundreds of megabytes, other tools climb steeply while ZenGrep stays nearly flat.",
    analogy: "Anyone can jog 50 feet at the same pace; the gap opens up over 10 miles.",
    term: "Multi-tool scaling curve across corpus size"
  },
  "chart-3": {
    title: "What is the 'Memory Highway Limit'?",
    body: "Computer RAM chips can send about 33-35 gigabytes per second into the processor across L2-resident pread buffers. By 8 processor cores, ZenGrep is already reading at 33.1-34.9 GiB/sec at under 8 MiB RAM. Waking all 32 cores with whole-file memory maps cannot read meaningfully faster and wastes 250+ MiB of RAM.",
    analogy: "Adding 24 extra water pumps to a pipe that is already full of water just wastes electricity.",
    term: "Developer term: Dual-channel DDR5-5600 memory-bandwidth roofline"
  },
  "chart-4": {
    title: "10-Tool Everyday Feature Scorecard",
    body: "Raw speed isn't the only thing that matters. A great daily-driver tool must also stay accurate the instant you edit a file, automatically ignore junk folders, and protect AI bots from freezing your machine.",
    analogy: "Comparing cars not just on top speed, but also on brakes, seatbelts, and fuel economy.",
    term: "Ecosystem capability matrix"
  },
  "col-fresh": {
    title: "Always Accurate Right After File Edits?",
    body: "If you save a change to a file and search 1 second later, do you get the updated answer? Pre-built index tools like Google Code Search say NO until you manually re-index. ZenGrep tracks live OS file events and timestamps automatically, so it is 100% fresh every single time.",
    analogy: "Never showing yesterday's balance after you just deposited a check.",
    term: "Zero-stale inotify watcher + nanosecond mtime/inode verification"
  },
  "col-junk": {
    title: "Skips Junk & Hidden Folders Automatically?",
    body: "Code projects often contain gigabytes of downloaded third-party packages or hidden version-history blobs that you don't want cluttering search results. Modern code searchers skip those automatically; classic grep and awk scan everything unless you type long exclusion rules.",
    analogy: "Searching your letters without digging through the recycling bin.",
    term: "Automatic .gitignore and hidden-dir filtering"
  },
  "col-ai": {
    title: "Upgrades Old 'grep' Habits Automatically?",
    body: "Even when fast tools are installed, AI bots and old scripts still type 'grep -rn' out of habit. Only ZenGrep includes a safe built-in translator that speeds up those folder searches 5.6x automatically without breaking standard system scripts.",
    analogy: "Automatically routing old street addresses to the new expressway.",
    term: "Loop-safe zrg-grep-shim binary"
  },
  "col-disk": {
    title: "Blocks Accidental Whole-Computer Scans?",
    body: "If an AI assistant or tired human accidentally runs a search in your main Home, cache, or drive-mount folder (~, /, /home, /Users, /Volumes, /mnt, /media, /run, ~/.cache, ~/.local/share, ~/Library, ~/AppData, plus custom ZRG_EXTRA_UMBRELLA_DIRS), most tools will spin your hard drive through millions of files. ZenGrep spots broad 'umbrella' folders in under 1 millisecond and stops safely with a friendly tip.",
    analogy: "A circuit breaker that trips before the toaster sets off the smoke alarm.",
    term: "Built-in umbrella directory guard"
  },
  "chart-5": {
    title: "8 Reproducible AI-Agent & Editor Workloads",
    body: "Every row in Graph 5 comes directly from bench/ARCHIVED_RESULTS.json (5 paired runs each with 64-char SHA-256 verification): multiline binary-pack protection, editor file pickers (--files --sortr modified), hidden-folder supplements, PCRE2 lookarounds, legacy grep-shim folder scans, and Git worktree catalog seeding.",
    analogy: "Testing the exact everyday tasks editors and AI coding tools run all day.",
    term: "Archived supplementary_workloads suite"
  },
  "chart-6": {
    title: "Iterative Engineering Steps + 4 Ideas We Threw Away",
    body: "Good engineering means testing ideas honestly and throwing away the ones that hurt real users. We show every major architectural upgrade alongside four ideas that looked clever on paper but failed our speed or memory rules.",
    analogy: "Showing both the winning recipe and the four burnt batches that taught us what not to do.",
    term: "Iterative ablation & negative-result log"
  },
  "setup-os": {
    title: "Picking your computer type",
    body: "ZenGrep runs on Linux PCs, Macs (both Apple M1-M4 and Intel), Windows WSL2, and compiles natively on Windows using SIMD search. It automatically detects your processor's fastest lane width at startup, so you never have to configure hardware flags.",
    analogy: "One universal plug that adapts to your wall outlet automatically.",
    term: "Runtime CPU feature dispatch (AVX-512 / AVX2 / NEON)"
  },
  "setup-mode": {
    title: "How much should ZenGrep replace?",
    body: "'Everything' speeds up zrg, ripgrep (rg), and recursive grep folder searches all at once while saving backups of your originals so you can undo in one click. Or pick 'zrg only' to test it side-by-side without touching anything else.",
    analogy: "Try it in one room first, or upgrade every light switch in the house with a 1-second undo button.",
    term: "Installation scope (--mode full | rg-alias | side-by-side)"
  },
  "ch-01": {
    title: "Story 1: Checking 16 words in a single pass",
    body: "Searching for one word is easy; searching for a whole list of words regardless of uppercase/lowercase ('error' or 'ERROR' or 'Fatal' or 'Panic') normally forces search tools onto a slow letter-by-letter path. ZenGrep encodes 3-letter fingerprints for up to 16 words into wide processor lanes at once.",
    analogy: "Checking 16 VIP guest lists simultaneously at one wide gate.",
    term: "Multi-tier Teddy case-folded nibble prefilter"
  },
  "ch-02": {
    title: "Story 2: Tiny L2-cache buffers instead of giant memory maps",
    body: "Mapping a 1 GiB file across threads faults in over a gigabyte of resident pages. Timing the first 2 MiB and streaming into 256 KiB chip-cache buffers hits 33-35 GiB/sec while using just 8.36 MiB of RAM.",
    analogy: "Testing how fast the faucet flows before carrying 32 buckets up the stairs.",
    term: "Chunk-0 bandwidth probe + 256 KiB L2-resident pread64"
  },
  "ch-03": {
    title: "Story 3: A live-watched catalog that beats Google Code Search",
    body: "ZenGrep saves a 7.37 MB lookup file in your user cache folder paired with a lightweight OS file watcher (auto-exiting after 15 idle minutes) so repeat searches finish in ~1 ms at 5.7 MiB RAM while catching every edited file immediately.",
    analogy: "A live sticky-note index that automatically updates the instant fresh ink dries.",
    term: "Zero-copy ZRGIDX08 + inotify watcher + symlink-safe openat2"
  },
  "ch-04": {
    title: "Story 4: Bounded memory on binary-heavy repos & cold walks",
    body: "Multi-line searches across folders containing huge binary packs used to pull entire gigabyte files onto the heap before realizing they were binary. ZenGrep peeks at the first 64 KB first (cutting RAM by 99.3% to 6.73 MiB) and skips NFA construction on plain literals.",
    analogy: "Checking the label on a shipping container before carrying it upstairs.",
    term: "Early 64 KiB multiline binary cutoff + zero-NFA literal fast path"
  },
  "ch-05": {
    title: "Story 5: Speeding up AI assistants safely",
    body: "AI coding assistants and legacy scripts frequently run 'grep -rn' out of training habit. Our lightweight adapter speeds up recursive folder searches 5.6x via ZenGrep, hands data pipes and GNU edge cases straight to the original system grep, and cannot ever get stuck in a loop.",
    analogy: "A bilingual translator who knows exactly which requests belong in the express lane.",
    term: "Inode-verified loop-safe POSIX grep shim"
  },
  "replay-audit": {
    title: "Double-checking our math in 0.2 seconds",
    body: "This check reads the saved raw 5-run timing receipts inside the project and verifies that every speedup ratio, median, curve point, and 64-character SHA-256 match digest adds up with zero discrepancies.",
    analogy: "Auditing the cash register tape against every receipt.",
    term: "bench/reproduce.py --audit"
  },
  "replay-rerun": {
    title: "Running a fresh live race on your own computer",
    body: "Generates fresh test log files and multi-thousand-file folders on your own drive, runs the tools head-to-head, verifies their answers match byte-for-byte via SHA-256, and prints your computer's own speedup numbers.",
    analogy: "Taking both cars out on your own neighborhood road with your own stopwatch.",
    term: "bench/reproduce.py --quick / --full"
  }
};

window.ZRG_BENCH = {
  pipelineStages: [
    {
      id: "entry", num: "Step 1", helpKey: "pipe-1",
      name: "Catch the search & block whole-disk accidents", metric: "Under 0.0001 sec",
      short: "Works automatically whether you or an AI assistant runs ZenGrep, ripgrep, or classic grep.",
      detail: "If you or an AI bot searches a project folder using 'zrg', 'rg', or 'grep -rn', ZenGrep handles it automatically. If a command is just filtering a tiny text stream or accidentally tries to scan your entire Home folder, ZenGrep either hands it cleanly to the built-in system grep or stops the accidental whole-disk scan in under 1 millisecond."
    },
    {
      id: "index", num: "Step 2", helpKey: "pipe-2",
      name: "Answer in ~1 ms from a live-watched catalog", metric: "Tiny 7.4 MB catalog",
      short: "Checks a private live-watched catalog outside your project so edited files are never stale.",
      detail: "For large projects, ZenGrep keeps a compact 3-letter card catalog in your computer's private cache folder paired with a lightweight OS file watcher (auto-exiting after 15 idle minutes). Unchanged files without your word are skipped in microseconds at 5.7 MiB RAM, and any newly edited file is scanned fresh immediately."
    },
    {
      id: "probe", num: "Step 3", helpKey: "pipe-3",
      name: "Stream through tiny L2-cache buffers", metric: "Uses 99.2% less RAM",
      short: "Times the first 2 MiB slice and streams into reusable 256 KiB chip-cache buffers.",
      detail: "Instead of mapping an entire gigabyte file (1,029.6 MiB RSS), ZenGrep times 1 core on the first 2 MiB and streams through reusable 256 KiB L2-resident pread buffers (8.36 MiB RAM total), while compute-heavy patterns automatically wake up to 16 cores."
    },
    {
      id: "simd", num: "Step 4", helpKey: "pipe-4",
      name: "Scan up to 16 words at once in wide chip lanes", metric: "Up to 64 letters/step",
      short: "Checks uppercase and lowercase word lists simultaneously on desktops, laptops, and Macs.",
      detail: "Modern processors have wide built-in lanes that inspect 16, 32, or 64 characters in one instruction. ZenGrep packs 3-letter fingerprints for up to 16 search words (ignoring uppercase vs lowercase) into those lanes at once, skipping 99.9% of non-matching text before checking exact matches."
    }
  ],
  rounds: [
    { r: "Pillar 1", title: "Multi-tier 16-word SIMD nibble prefilters (AVX-512, AVX2, ARM64 NEON)", metric: "1,291.0 -> 26.3 ms", delta: "49.51x AVX-512 / 50.86x AVX2" },
    { r: "Pillar 2", title: "Chunk-0 memory-bandwidth probe + 256 KiB L2-resident pread buffers", metric: "1,029.6 -> 8.4 MiB", delta: "-99.2% RAM (beats rg at 1 MiB+)" },
    { r: "Pillar 3", title: "ZRGIDX08 core_pool + zero-heap pread + zero-NFA literal fast path", metric: "289.0 -> 1.28 ms", delta: "224.15x sorted at 5.7 MiB RAM" },
    { r: "Pillar 4", title: "Early 64 KiB multiline binary NUL cutoff + 1 MiB buffer release", metric: "1,030.0 -> 6.7 MiB", delta: "84.76x / -99.3% RAM" },
    { r: "Pillar 5", title: "Cold-walk procfs elimination + multi-core --files stat cache", metric: "74.5 -> 7.60 ms", delta: "9.81x --sortr at 7.6 MiB" },
    { r: "Pillar 6", title: "Loop-safe POSIX grep-shim + umbrella crawl guard", metric: "131.5 -> 23.2 ms", delta: "5.60x grep -rl" }
  ],
  rejected: [
    {
      idea: "Mapping entire gigabyte log files or multi-MB mmap windows across threads",
      result: "Whole-file mmap mapped 1,029.6 MiB of a 1 GiB log and 12 MiB mmap windows hit page-lock contention (~24 GiB/s)",
      verdict: "Replaced with reusable 256 KiB L2-resident pread buffers (33-35 GiB/s at just 6.6-8.4 MiB RAM)."
    },
    {
      idea: "Running a permanent always-on background indexing daemon",
      result: "Permanent daemons waste idle laptop RAM after you close your project",
      verdict: "Our lightweight OS file watcher runs only while active and auto-exits after 15 idle minutes."
    },
    {
      idea: "Using the 3-letter catalog on 2-letter patterns with no selective trigrams",
      result: "Statting thousands of candidate files was slower than a direct 16-core walk",
      verdict: "Kept short clue-free patterns on the lean multi-core walker."
    },
    {
      idea: "Forcing tiny piped commands (like 'list | grep word') through ZenGrep",
      result: "Saved zero noticeable time on tiny text streams and risked subtle old-script quirks",
      verdict: "Our adapter hands data pipes straight to your computer's original built-in grep."
    }
  ]
};
