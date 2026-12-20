(function () {
  "use strict";

  const B = window.ZRG_BENCH;
  const HELP = window.ZRG_HELP || {};
  const CHAPTERS = window.ZRG_CHAPTERS || [];
  const READING = window.ZRG_READING_LIST || [];
  const FILES = window.ZRG_REPO_FILES || [];

  const INSTALL_SCRIPT_URL = "https://raw.githubusercontent.com/PedroACFerreira/ZenGrep/main/scripts/install.sh";
  const REPO_SLUG = "PedroACFerreira/ZenGrep";

  const state = {
    theme: document.documentElement.getAttribute("data-theme") || "dark",
    layer: document.documentElement.getAttribute("data-layer") || "plain",
    view: "guide",
    pipeIdx: 0,
    corpus: "log256m",
    metric: "wall",
    crossoverAxis: "files",
    panel4Tab: "matrix",
    os: "linux-avx512",
    method: "script",
    shell: "bash",
    mode: "full",
    agents: {
      claude: true,
      cursor: true,
      codex: true,
      antigravity: true,
      opencode: false,
      grok: false,
      aider: false
    },
    editor: "none",
    telemetry: false,
    activeFileIdx: 0,
    activeHelpBtn: null
  };

  const SHELL_PROFILES = {
    bash: {
      rc: "~/.zshrc or ~/.bashrc",
      pathLine: 'export PATH="$HOME/.local/bin:$PATH"',
      optLine: (on) => on
        ? "# Opt in to local-only TSV latency stats (~/.cache/zrg/telemetry)\nexport ZRG_TELEMETRY=1"
        : "# Local timing stats are off by default (set 1 to opt in)\nexport ZRG_TELEMETRY=0",
      alias: (k, v) => `alias ${k}='${v}'`
    },
    fish: {
      rc: "~/.config/fish/conf.d/zengrep.fish",
      pathLine: "fish_add_path --prepend ~/.local/bin",
      optLine: (on) => on
        ? "# Opt in to local-only TSV latency stats (~/.cache/zrg/telemetry)\nset -gx ZRG_TELEMETRY 1"
        : "# Local timing stats are off by default (set 1 to opt in)\nset -gx ZRG_TELEMETRY 0",
      alias: (k, v) => `alias ${k} '${v}'`
    },
    nu: {
      rc: "~/.config/nushell/env.nu",
      pathLine: '$env.PATH = ($env.PATH | split row (char esep) | prepend ($nu.home-path | path join ".local" "bin"))',
      optLine: (on) => on
        ? '# Opt in to local-only TSV latency stats (~/.cache/zrg/telemetry)\n$env.ZRG_TELEMETRY = "1"'
        : '# Local timing stats are off by default (set 1 to opt in)\n$env.ZRG_TELEMETRY = "0"',
      alias: (k, v) => `alias ${k} = ${v}`
    }
  };

  function esc(str) {
    return String(str)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;");
  }

  function helpBtn(key, customLabel) {
    if (!key || !HELP[key]) return "";
    const label = customLabel || `Plain-English explanation: ${HELP[key].title}`;
    return `<button type="button" class="help-btn" data-help="${esc(key)}" aria-expanded="false" aria-controls="help-popover" aria-label="${esc(label)}"><span class="help-dot" aria-hidden="true">?</span></button>`;
  }

  function copyText(text, btn) {
    const prev = btn.textContent;
    const done = () => {
      btn.textContent = "Copied!";
      setTimeout(() => { btn.textContent = prev; }, 1400);
    };
    if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(text).then(done).catch(() => fallbackCopy(text, done));
    } else {
      fallbackCopy(text, done);
    }
  }

  function fallbackCopy(text, cb) {
    const ta = document.createElement("textarea");
    ta.value = text;
    ta.style.position = "fixed";
    ta.style.opacity = "0";
    document.body.appendChild(ta);
    ta.select();
    try { document.execCommand("copy"); } catch (_) {}
    document.body.removeChild(ta);
    cb();
  }

  function tableHtml(headers, bodyRowsHtml, wrapScroll) {
    const tbl = `<table class="data-tbl"><thead><tr>${headers.join("")}</tr></thead><tbody>${bodyRowsHtml}</tbody></table>`;
    return wrapScroll ? `<div class="table-scroll" tabindex="0">${tbl}</div>` : tbl;
  }

  function barRowsHtml(rows, unitSuffix, minPct) {
    const maxVal = Math.max(...rows.map((r) => r.val), 0.001);
    return rows.map((r) => {
      const pct = Math.max(minPct, (r.val / maxVal) * 100).toFixed(2);
      const cls = r.win ? "win" : (r.caveat ? "caveat" : (r.alt ? "alt" : (r.mid ? "mid" : "")));
      const valCls = r.win ? "win" : (r.caveat ? "caveat" : "");
      return `<div class="bar-row">
        <div class="bar-meta">
          <span class="bar-name">${esc(r.name)}${r.help ? helpBtn(r.help) : ""}</span>
          <span class="bar-val ${valCls}"><strong>${r.val.toLocaleString()} ${unitSuffix}</strong> (${esc(r.tag)})</span>
        </div>
        <div class="bar-track"><div class="bar-fill ${cls}" style="width:${pct}%"></div></div>
      </div>`;
    }).join("");
  }

  function svgLineChart(opts) {
    const W = 560, H = 228, padL = 52, padR = 66, padT = 18, padB = 34;
    const plotW = W - padL - padR, plotH = H - padT - padB;
    const n = opts.xLabels.length;
    const xAt = (i) => padL + (i / (n - 1)) * plotW;
    const yAt = (v) => padT + plotH - Math.min(1, v / opts.maxY) * plotH;

    const grid = opts.yTicks.map((yv) => {
      const y = yAt(yv).toFixed(1);
      return `<line x1="${padL}" y1="${y}" x2="${W - padR}" y2="${y}" stroke="currentColor" opacity="0.13"/>
        <text x="${padL - 7}" y="${Number(y) + 4}" text-anchor="end" fill="currentColor" opacity="0.72">${yv}${opts.yUnit}</text>`;
    }).join("");

    const xTicks = opts.xLabels.map((lbl, i) =>
      `<text x="${xAt(i).toFixed(1)}" y="${H - 9}" text-anchor="middle" fill="currentColor" opacity="0.80">${esc(lbl)}</text>`
    ).join("");

    const extra = opts.refLine
      ? `<line x1="${padL}" y1="${yAt(opts.refLine.val).toFixed(1)}" x2="${W - padR}" y2="${yAt(opts.refLine.val).toFixed(1)}" stroke="var(--series-3)" stroke-dasharray="5 4" opacity="0.72"/>
         <text x="${padL + 6}" y="${(yAt(opts.refLine.val) - 5).toFixed(1)}" fill="var(--series-3)">${esc(opts.refLine.label)}</text>`
      : "";

    const paths = opts.series.map((s) => {
      const pts = s.vals.map((v, i) => `${xAt(i).toFixed(1)},${yAt(v).toFixed(1)}`).join(" ");
      const dots = s.vals.map((v, i) => `<circle cx="${xAt(i).toFixed(1)}" cy="${yAt(v).toFixed(1)}" r="${s.dotR || 3.3}" fill="${s.color}"/>`).join("");
      const endLabel = s.endFmt
        ? `<text x="${(xAt(n - 1) + 6).toFixed(1)}" y="${(yAt(s.vals[n - 1]) + (s.endDy || 4)).toFixed(1)}" fill="${s.color}" font-weight="bold">${esc(s.endFmt(s.vals[n - 1]))}</text>`
        : "";
      return `<polyline fill="none" stroke="${s.color}" stroke-width="${s.width}" ${s.dash ? `stroke-dasharray="${s.dash}"` : ""} points="${pts}"/>${dots}${endLabel}`;
    }).join("");

    return `<svg viewBox="0 0 ${W} ${H}" role="img" font-family="sans-serif" font-size="12" aria-label="${esc(opts.ariaLabel)}">${grid}${xTicks}${extra}${paths}</svg>`;
  }

  function legendHtml(series) {
    return series.map((s) =>
      `<span class="legend-item"><span class="legend-swatch" style="background:${s.color}"></span>${esc(s.name)}</span>`
    ).join("");
  }

  function closeHelpPopover() {
    const pop = document.getElementById("help-popover");
    if (pop) pop.hidden = true;
    if (state.activeHelpBtn) {
      state.activeHelpBtn.setAttribute("aria-expanded", "false");
      state.activeHelpBtn = null;
    }
  }

  function openHelpPopover(key, btn) {
    const item = HELP[key];
    const pop = document.getElementById("help-popover");
    if (!item || !pop) return;
    if (state.activeHelpBtn === btn && !pop.hidden) {
      closeHelpPopover();
      return;
    }
    if (state.activeHelpBtn) state.activeHelpBtn.setAttribute("aria-expanded", "false");
    state.activeHelpBtn = btn;
    btn.setAttribute("aria-expanded", "true");

    document.getElementById("help-pop-title").textContent = item.title;
    document.getElementById("help-pop-body").textContent = item.body;
    const analogyEl = document.getElementById("help-pop-analogy");
    analogyEl.textContent = item.analogy ? `Everyday picture: ${item.analogy}` : "";
    analogyEl.style.display = item.analogy ? "block" : "none";
    document.getElementById("help-pop-term").textContent = item.term || "";

    pop.hidden = false;
    const rect = btn.getBoundingClientRect();
    const popW = Math.min(350, window.innerWidth - 24);
    let left = rect.left + rect.width / 2 - popW / 2;
    left = Math.max(12, Math.min(window.innerWidth - popW - 12, left));
    const popH = pop.offsetHeight || 190;
    let top = rect.bottom + 9;
    if (top + popH > window.innerHeight - 12) top = Math.max(12, rect.top - popH - 9);
    pop.style.left = `${left}px`;
    pop.style.top = `${top}px`;
  }

  function applyTheme(t) {
    state.theme = t;
    document.documentElement.setAttribute("data-theme", t);
    try { localStorage.setItem("zrg_theme", t); } catch (_) {}
    const btn = document.getElementById("theme-toggle");
    if (btn) btn.textContent = t === "dark" ? "Paper Light" : "Dark Mode";
  }

  function applyLayer(layer) {
    state.layer = layer;
    document.documentElement.setAttribute("data-layer", layer);
    try { localStorage.setItem("zrg_layer_v2", layer); } catch (_) {}
    document.querySelectorAll("[data-layer-btn]").forEach((b) => {
      const on = b.getAttribute("data-layer-btn") === layer;
      b.classList.toggle("active", on);
      b.setAttribute("aria-pressed", String(on));
    });
  }

  function applyView(v) {
    state.view = v;
    closeHelpPopover();
    const guideEl = document.getElementById("view-guide");
    const ghEl = document.getElementById("view-github");
    if (guideEl) guideEl.classList.toggle("hidden-view", v !== "guide");
    if (ghEl) ghEl.classList.toggle("hidden-view", v !== "github");
    document.querySelectorAll("[data-view-btn]").forEach((b) => {
      const on = b.getAttribute("data-view-btn") === v;
      b.classList.toggle("active", on);
      b.setAttribute("aria-pressed", String(on));
    });
    window.scrollTo({ top: 0, behavior: "smooth" });
  }

  function renderPipeline() {
    const wrap = document.getElementById("pipe-stage-list");
    const detail = document.getElementById("pipe-stage-detail");
    if (!wrap || !detail) return;
    wrap.innerHTML = B.pipelineStages.map((s, i) => `
      <div class="pipe-stage-row">
        <button type="button" class="pipe-stage ${i === state.pipeIdx ? "active" : ""}" aria-pressed="${i === state.pipeIdx}" data-pipe-idx="${i}">
          <div class="pipe-stage-top">
            <span class="pipe-stage-name">${esc(s.num)}: ${esc(s.name)}</span>
            <span class="pipe-stage-metric">${esc(s.metric)}</span>
          </div>
          <div class="pipe-stage-desc">${esc(s.short)}</div>
        </button>
        ${helpBtn(s.helpKey)}
      </div>`).join("");
    const cur = B.pipelineStages[state.pipeIdx];
    detail.innerHTML = `<strong style="color:var(--text);">${esc(cur.num)} - ${esc(cur.name)}:</strong> ${esc(cur.detail)}`;
  }

  function renderFindingStrip() {
    const strip = document.getElementById("finding-strip");
    if (!strip || !CHAPTERS.length) return;
    strip.innerHTML = CHAPTERS.map((c) => `
      <button type="button" class="finding-card" data-ch-jump="${esc(c.num)}">
        <div>
          <div class="finding-top" style="color:${c.color};">
            <span class="finding-num">STORY ${esc(c.num)}</span>
            <span class="finding-stat">${esc(c.stat)}</span>
          </div>
          <div class="finding-title" style="margin-top:6px;">${esc(c.headline)}</div>
        </div>
        <div class="finding-copy">${esc(c.statSub)} -&gt; Read story</div>
      </button>`).join("");
  }

  function renderPairedBars() {
    const container = document.getElementById("paired-bar-container");
    const noteEl = document.getElementById("bar-chart-note");
    const mHelp = document.getElementById("metric-help-btn");
    if (!container) return;

    const cData = B.pairedBars[state.corpus];
    const mData = cData[state.metric];
    if (noteEl) noteEl.textContent = `${cData.label} - ${mData.unit}. ${cData.note || ""}`;
    if (mHelp) mHelp.setAttribute("data-help", `metric-${state.metric}`);
    container.innerHTML = barRowsHtml(mData.rows, state.metric === "rss" ? "MiB" : "ms", 1.8);

    document.querySelectorAll("[data-corpus]").forEach((b) => {
      const on = b.getAttribute("data-corpus") === state.corpus;
      b.classList.toggle("active", on);
      b.setAttribute("aria-pressed", String(on));
    });
    document.querySelectorAll("[data-metric]").forEach((b) => {
      const on = b.getAttribute("data-metric") === state.metric;
      b.classList.toggle("active", on);
      b.setAttribute("aria-pressed", String(on));
    });
  }

  function renderCrossover() {
    const wrap = document.getElementById("crossover-svg-wrap");
    const sub = document.getElementById("crossover-sub");
    const leg = document.getElementById("crossover-legend");
    const tblWrap = document.getElementById("crossover-table-wrap");
    if (!wrap) return;

    const cfg = B.scaleCurves[state.crossoverAxis];
    if (sub) sub.textContent = cfg.title;
    const series = cfg.series.map((s) => ({
      name: s.name,
      color: s.color,
      width: s.width,
      vals: s.vals,
      endFmt: s.key === "zrg" || s.key === "rg" || s.key === "rg_s" ? (v) => `${v}ms` : null
    }));
    if (leg) leg.innerHTML = legendHtml(series);
    wrap.innerHTML = svgLineChart({
      ariaLabel: cfg.title,
      xLabels: cfg.xLabels,
      maxY: cfg.maxY,
      yTicks: cfg.yTicks,
      yUnit: " ms",
      series: series
    });
    if (tblWrap) {
      const hdrs = ["<th>Tool</th>"].concat(cfg.xLabels.map((l) => `<th class="num">${esc(l)}</th>`));
      const rows = cfg.series.map((s) => `<tr class="${s.key === "zrg" ? "highlight" : ""}">
        <td>${esc(s.name)}</td>
        ${s.vals.map((v) => `<td class="num">${v.toFixed(2)} ms</td>`).join("")}
      </tr>`).join("");
      tblWrap.innerHTML = tableHtml(hdrs, rows, false);
    }
    document.querySelectorAll("[data-cross]").forEach((b) => {
      const on = b.getAttribute("data-cross") === state.crossoverAxis;
      b.classList.toggle("active", on);
      b.setAttribute("aria-pressed", String(on));
    });
  }

  function renderRoofline() {
    const wrap = document.getElementById("roofline-svg-wrap");
    const tblWrap = document.getElementById("roofline-table-wrap");
    if (!wrap) return;
    const data = B.roofline;
    const series = [
      { name: "ZenGrep (Desktop AVX-512)", color: "var(--accent)", width: 2.9, dotR: 3.5, vals: data.map((d) => d.avx512), endFmt: (v) => `${v} GiB/s`, endDy: 10 },
      { name: "ZenGrep (Laptop AVX2)", color: "var(--series-2)", width: 2.3, dash: "5 3", dotR: 3.5, vals: data.map((d) => d.avx2), endFmt: (v) => `${v} GiB/s`, endDy: -4 },
      { name: "ripgrep 16.0.0 (rg)", color: "var(--series-4)", width: 2.2, dotR: 3.5, vals: data.map((d) => d.stock), endFmt: (v) => `${v} GiB/s`, endDy: 4 }
    ];
    wrap.innerHTML = svgLineChart({
      ariaLabel: "Reading speed in GiB per second across processor cores",
      xLabels: data.map((d) => d.threads),
      maxY: 38,
      yTicks: [0, 10, 20, 30, 35],
      yUnit: " GiB/s",
      refLine: { val: 34.9, label: "DDR5 Memory Bandwidth Ceiling (~33-35 GiB/s)" },
      series: series
    }) + `<div class="legend-row" style="margin-top:8px;">${legendHtml(series)}</div>`;

    if (tblWrap) {
      tblWrap.innerHTML = tableHtml(
        ["<th>Cores Used</th>", "<th class=\"num\">ripgrep 16.0</th>", "<th class=\"num\">ZenGrep (AVX2)</th>", "<th class=\"num\">ZenGrep (AVX-512)</th>", "<th class=\"num\">RAM (zrg vs rg)</th>"],
        data.map((d) => `<tr class="${d.threads.includes("8") || d.threads.includes("*") ? "highlight" : ""}">
          <td>${esc(d.threads)}</td>
          <td class="num">${d.stock.toFixed(2)} GiB/s</td>
          <td class="num">${d.avx2.toFixed(2)} GiB/s</td>
          <td class="num">${d.avx512.toFixed(2)} GiB/s</td>
          <td class="num">${d.zrgRss.toFixed(1)} vs ${d.stockRss.toFixed(1)} MiB</td>
        </tr>`).join(""),
        false
      );
    }
  }

  function renderPanel4() {
    const body = document.getElementById("panel4-body");
    if (!body) return;
    document.querySelectorAll("[data-p4]").forEach((b) => {
      const on = b.getAttribute("data-p4") === state.panel4Tab;
      b.classList.toggle("active", on);
      b.setAttribute("aria-pressed", String(on));
    });

    if (state.panel4Tab === "matrix") {
      body.innerHTML = tableHtml(
        [
          "<th>Search Tool</th>",
          "<th class=\"num\">256 MiB Log</th>",
          "<th class=\"num\">50k Files</th>",
          `<th>Live After Edits? ${helpBtn("col-fresh")}</th>`,
          `<th>Skips Junk? ${helpBtn("col-junk")}</th>`,
          `<th>Upgrades 'grep'? ${helpBtn("col-ai")}</th>`,
          `<th>Disk Safety? ${helpBtn("col-disk")}</th>`
        ],
        B.ecosystemMatrix.map((r) => `<tr class="${r.win ? "highlight" : ""}">
          <td>${esc(r.tool)}${r.help ? helpBtn(r.help) : ""}</td>
          <td class="num">${esc(r.log)}</td>
          <td class="num">${esc(r.repo)}</td>
          <td><span class="${r.warnFresh ? "badge-warn" : (r.win ? "badge-yes" : "")}">${esc(r.fresh)}</span></td>
          <td>${esc(r.junk)}</td>
          <td><span class="${r.win ? "badge-yes" : "badge-no"}">${esc(r.ai)}</span></td>
          <td><span class="${r.win ? "badge-yes" : "badge-no"}">${esc(r.disk)}</span></td>
        </tr>`).join(""),
        true
      );
    } else {
      body.innerHTML = tableHtml(
        ["<th>Step-by-Step Upgrade (256 MiB &amp; 1 GiB Logs)</th>", "<th class=\"num\">Wait Time</th>", "<th class=\"num\">CPU Effort</th>", "<th class=\"num\">Peak RSS</th>"],
        B.ablations.map((r, i) => `<tr class="${i === 3 || i === 5 ? "highlight" : ""}">
          <td>${esc(r.arm)}</td>
          <td class="num">${r.wallMs.toFixed(2)} ms</td>
          <td class="num">${r.cpuMs.toFixed(2)} ms</td>
          <td class="num">${r.rssMib.toFixed(2)} MiB</td>
        </tr>`).join(""),
        true
      );
    }
  }

  function renderPanels5And6AndChapters() {
    const suppWrap = document.getElementById("telemetry-svg-wrap");
    if (suppWrap) {
      suppWrap.innerHTML = tableHtml(
        ["<th>Archived AI-Agent &amp; Editor Workload</th>", "<th class=\"num\">Baseline</th>", "<th class=\"num\">ZenGrep</th>", "<th class=\"num\">Speedup</th>", "<th class=\"num\">RSS (ref -&gt; zrg)</th>"],
        B.supplementary.map((r) => `<tr class="highlight">
          <td>${esc(r.name)}</td>
          <td class="num">${r.refMs.toFixed(2)} ms</td>
          <td class="num">${r.zrgMs.toFixed(2)} ms</td>
          <td class="num" style="color:var(--accent);font-weight:700;">${esc(r.speedup)}</td>
          <td class="num">${esc(r.ramNote)}</td>
        </tr>`).join(""),
        true
      );
    }

    const roundsWrap = document.getElementById("rounds-table-wrap");
    if (roundsWrap) {
      roundsWrap.innerHTML = tableHtml(
        ["<th>Pillar</th>", "<th>Architectural Mechanism</th>", "<th class=\"num\">Before -&gt; After</th>", "<th class=\"num\">Measured Gain</th>"],
        B.rounds.map((r) => `<tr>
          <td><strong>${esc(r.r)}</strong></td>
          <td>${esc(r.title)}</td>
          <td class="num">${esc(r.metric)}</td>
          <td class="num" style="color:var(--accent);font-weight:700;">${esc(r.delta)}</td>
        </tr>`).join(""),
        false
      );
    }

    const rejEl = document.getElementById("rejected-list");
    if (rejEl) {
      rejEl.innerHTML = B.rejected.map((x) =>
        `<div style="font-size:13px;color:var(--text-soft);"><strong style="color:var(--text);">${esc(x.idea)}:</strong> ${esc(x.result)} -&gt; <em>${esc(x.verdict)}</em></div>`
      ).join("");
    }

    const stack = document.getElementById("chapters-container");
    if (stack) {
      stack.innerHTML = CHAPTERS.map((c) => `<article class="chapter-card" id="chapter-${esc(c.num)}">
        <div>
          <div class="chapter-tag" style="color:${c.color};">${esc(c.kicker)} / ${esc(c.stat)} (${esc(c.statSub)}) ${helpBtn(c.helpKey)}</div>
          <h3 class="chapter-title">${esc(c.headline)}</h3>
          <div class="layer-block">
            <span class="layer-badge">PLAIN ENGLISH</span>
            <p>${esc(c.plain)}</p>
          </div>
          <div class="layer-block layer-tech">
            <span class="layer-badge">ENGINEER NOTE</span>
            <p>${esc(c.tech)}</p>
          </div>
          <div class="layer-block" style="margin-bottom:0;">
            <span class="layer-badge" style="color:var(--series-2);">${esc(c.boundaryTitle)}</span>
            <p>${esc(c.boundaryText)}</p>
          </div>
        </div>
        <div class="svg-wrap">${c.svg}</div>
      </article>`).join("");
    }
  }

  function renderSetupStudio() {
    const outInstall = document.getElementById("setup-cmd-out");
    const outCfg = document.getElementById("setup-doctor-out");
    const outEditorCard = document.getElementById("setup-editor-card");
    const outEditorCmd = document.getElementById("setup-editor-out");
    if (!outInstall || !outCfg) return;

    const agentOrder = ["claude", "cursor", "codex", "antigravity", "opencode", "grok", "aider"];
    const selectedAgents = agentOrder.filter((k) => state.agents[k]);
    const allSelected = selectedAgents.length === agentOrder.length;
    const telemFlag = state.telemetry ? " --telemetry on" : "";

    const cliMode = state.mode === "rg-only" ? "rg-alias" : (state.mode === "standalone" ? "side-by-side" : state.mode);
    const repoDir = REPO_SLUG.split("/")[1];

    let installCmd;
    if (state.method === "script") {
      if (state.mode === "standalone" && selectedAgents.length === 0 && !state.telemetry) {
        installCmd = `curl -fsSL ${INSTALL_SCRIPT_URL} | bash`;
      } else if (state.mode === "full" && allSelected && !state.telemetry) {
        installCmd = `curl -fsSL ${INSTALL_SCRIPT_URL} | bash -s -- --auto`;
      } else {
        const flags = [];
        if (state.mode === "full") flags.push("--auto");
        else flags.push(`--mode ${cliMode}`);
        if (selectedAgents.length === 0) flags.push("--agents none");
        else if (allSelected && state.mode !== "full") flags.push("--agents all");
        else if (!allSelected) flags.push(`--agents ${selectedAgents.join(",")}`);
        if (telemFlag) flags.push("--telemetry on");
        installCmd = `curl -fsSL ${INSTALL_SCRIPT_URL} | bash -s -- ${flags.join(" ")}`;
      }
      installCmd += `\n\n# 1-line undo (restores any *.stock backups untouched):\ncurl -fsSL ${INSTALL_SCRIPT_URL} | bash -s -- --uninstall`;
    } else if (state.method === "brew") {
      installCmd = `brew tap pedroacferreira/zengrep https://github.com/${REPO_SLUG}\nbrew install --HEAD pedroacferreira/zengrep/zengrep`;
      if (selectedAgents.length > 0) installCmd += `\n# Wire installed coding agents to zrg:\nzrg --audit-agents --fix`;
    } else if (state.method === "nix") {
      installCmd = `nix profile install github:${REPO_SLUG}\n# Or try immediately without installing:\nnix run github:${REPO_SLUG} -- --version`;
    } else {
      const flags = state.mode === "full" ? ["--auto"] : [`--mode ${cliMode}`];
      if (selectedAgents.length === 0) flags.push("--agents none");
      else if (allSelected && state.mode !== "full") flags.push("--agents all");
      else if (!allSelected) flags.push(`--agents ${selectedAgents.join(",")}`);
      if (state.telemetry) flags.push("--telemetry on");
      installCmd = `git clone https://github.com/${REPO_SLUG}.git && cd ${repoDir}\n./scripts/install.sh ${flags.join(" ")}\n\n# 1-line undo:\n./scripts/install.sh --uninstall`;
    }
    outInstall.textContent = installCmd;

    const sp = SHELL_PROFILES[state.shell];
    const lines = [`# Ensure ~/.local/bin precedes /usr/bin (${sp.rc})`, sp.pathLine, sp.optLine(state.telemetry)];
    if (state.mode === "standalone") {
      lines.push("# Optional alias if installing zrg side-by-side:", sp.alias("rg", "zrg"));
    }
    lines.push("# Verify SIMD tier, index cache, and agent routing:", "zrg --doctor && zrg --audit-agents");
    outCfg.textContent = lines.join("\n");

    if (outEditorCard && outEditorCmd) {
      if (state.editor === "none") {
        outEditorCard.hidden = true;
      } else {
        outEditorCard.hidden = false;
        const headSpan = outEditorCard.querySelector(".code-head span");
        if (headSpan) {
          headSpan.textContent = state.editor === "nvim" ? "NEOVIM TELESCOPE CONFIG (INIT.LUA)" : "FZF SHELL PICKER CONFIG";
        }
        outEditorCmd.textContent = state.editor === "nvim"
          ? `-- ~/.config/nvim/lua/plugins/telescope.lua\nrequire("telescope").setup({\n  defaults = {\n    vimgrep_arguments = {\n      "zrg", "--color=never", "--no-heading",\n      "--with-filename", "--line-number", "--column", "--smart-case"\n    }\n  }\n})`
          : `# Fast catalog-backed file picker powered by ZenGrep\nexport FZF_DEFAULT_COMMAND='zrg --files --hidden --glob "!.git"'\nexport FZF_CTRL_T_COMMAND="$FZF_DEFAULT_COMMAND"`;
      }
    }
  }

  function renderBib() {
    const grid = document.getElementById("bib-container");
    if (!grid) return;
    grid.innerHTML = READING.map((b) => `<div class="bib-item">
      <div class="bib-idx">[${esc(b.idx)}]</div>
      <div>
        <div class="bib-cite">${esc(b.cite)}</div>
        <div class="bib-note">${esc(b.note)}</div>
        <div class="bib-url"><a href="${esc(b.url)}" target="_blank" rel="noopener noreferrer">${esc(b.url)}</a></div>
      </div>
    </div>`).join("");
  }

  function renderRepoExplorer() {
    const tree = document.getElementById("gh-file-list");
    if (!tree || !FILES.length) return;
    tree.innerHTML = FILES.map((f, idx) => `<button type="button" class="gh-file-btn ${idx === state.activeFileIdx ? "active" : ""}" data-gh-file="${idx}">
      <span>${esc(f.path)}</span>
      <span class="tag-pill">${esc(f.tag)}</span>
    </button>`).join("");
    renderActiveRepoFile();
  }

  function renderActiveRepoFile() {
    const f = FILES[state.activeFileIdx];
    const pathEl = document.getElementById("gh-current-path");
    const bodyEl = document.getElementById("gh-viewer-body");
    if (!f || !pathEl || !bodyEl) return;
    const meta = f.truncated
      ? `${f.path} (first ${f.content.split("\n").length} of ${f.total_lines} lines - ${f.tag})`
      : `${f.path} (${f.total_lines} lines - ${f.tag})`;
    pathEl.textContent = meta;
    bodyEl.innerHTML = `<pre class="code-pre" tabindex="0">${esc(f.content)}</pre>`;
  }

  function handleDocumentClick(e) {
    const t = e.target;

    const hBtn = t.closest("[data-help]");
    if (hBtn) {
      e.stopPropagation();
      openHelpPopover(hBtn.getAttribute("data-help"), hBtn);
      return;
    }
    if (t.closest("#help-pop-close")) {
      closeHelpPopover();
      return;
    }
    const pop = document.getElementById("help-popover");
    if (pop && !pop.hidden && !pop.contains(t)) closeHelpPopover();

    if (t.closest("#theme-toggle")) {
      applyTheme(state.theme === "dark" ? "light" : "dark");
    } else if (t.closest("[data-layer-btn]")) {
      applyLayer(t.closest("[data-layer-btn]").getAttribute("data-layer-btn"));
    } else if (t.closest("[data-view-btn]")) {
      applyView(t.closest("[data-view-btn]").getAttribute("data-view-btn"));
    } else if (t.closest("[data-jump]")) {
      const raw = t.closest("[data-jump]").getAttribute("data-jump");
      const id = raw.replace(/^#/, "");
      if (state.view !== "guide") applyView("guide");
      setTimeout(() => {
        const sec = document.getElementById(id);
        if (sec) sec.scrollIntoView({ behavior: "smooth" });
      }, 20);
    } else if (t.closest("[data-ch-jump]")) {
      const num = t.closest("[data-ch-jump]").getAttribute("data-ch-jump");
      if (state.view !== "guide") applyView("guide");
      setTimeout(() => {
        const card = document.getElementById(`chapter-${num}`);
        if (card) card.scrollIntoView({ behavior: "smooth", block: "center" });
      }, 30);
    } else if (t.closest("[data-open-gh]")) {
      const wantPath = t.closest("[data-open-gh]").getAttribute("data-open-gh");
      const idx = FILES.findIndex((f) => f.path === wantPath);
      if (idx >= 0) state.activeFileIdx = idx;
      renderRepoExplorer();
      applyView("github");
    } else if (t.closest("[data-pipe-idx]")) {
      state.pipeIdx = Number(t.closest("[data-pipe-idx]").getAttribute("data-pipe-idx"));
      renderPipeline();
    } else if (t.closest("[data-corpus]")) {
      state.corpus = t.closest("[data-corpus]").getAttribute("data-corpus");
      renderPairedBars();
    } else if (t.closest("[data-metric]")) {
      state.metric = t.closest("[data-metric]").getAttribute("data-metric");
      renderPairedBars();
    } else if (t.closest("[data-cross]")) {
      state.crossoverAxis = t.closest("[data-cross]").getAttribute("data-cross");
      renderCrossover();
    } else if (t.closest("[data-p4]")) {
      state.panel4Tab = t.closest("[data-p4]").getAttribute("data-p4");
      renderPanel4();
    } else if (t.closest("[data-cfg-group] .chip")) {
      const btn = t.closest(".chip");
      const key = btn.closest("[data-cfg-group]").getAttribute("data-cfg-group");
      state[key] = btn.getAttribute("data-val");
      btn.parentElement.querySelectorAll(".chip").forEach((c) => {
        const on = c === btn;
        c.classList.toggle("active", on);
        c.setAttribute("aria-pressed", String(on));
      });
      renderSetupStudio();
    } else if (t.closest("#cfg-agents [data-agent]")) {
      const btn = t.closest("[data-agent]");
      const ag = btn.getAttribute("data-agent");
      state.agents[ag] = !state.agents[ag];
      btn.classList.toggle("active", state.agents[ag]);
      btn.setAttribute("aria-pressed", String(state.agents[ag]));
      renderSetupStudio();
    } else if (t.closest("[data-editor]")) {
      const btn = t.closest("[data-editor]");
      state.editor = btn.getAttribute("data-editor");
      document.querySelectorAll("[data-editor]").forEach((c) => {
        const on = c === btn;
        c.classList.toggle("active", on);
        c.setAttribute("aria-pressed", String(on));
      });
      renderSetupStudio();
    } else if (t.closest("#toggle-telem-chip")) {
      const btn = t.closest("#toggle-telem-chip");
      state.telemetry = !state.telemetry;
      btn.classList.toggle("active", state.telemetry);
      btn.setAttribute("aria-pressed", String(state.telemetry));
      btn.textContent = state.telemetry ? "Local Speed Log: On" : "Local Speed Log: Off";
      renderSetupStudio();
    } else if (t.closest("[data-copy-target]")) {
      const btn = t.closest("[data-copy-target]");
      const src = document.getElementById(btn.getAttribute("data-copy-target"));
      if (src) copyText(src.textContent, btn);
    } else if (t.closest("#gh-copy-file-btn")) {
      const f = FILES[state.activeFileIdx];
      if (f) copyText(f.content, t.closest("#gh-copy-file-btn"));
    } else if (t.closest("[data-gh-file]")) {
      state.activeFileIdx = Number(t.closest("[data-gh-file]").getAttribute("data-gh-file"));
      renderRepoExplorer();
    }
  }

  function injectStaticHelpButtons() {
    document.querySelectorAll("[data-help-slot]").forEach((slot) => {
      const key = slot.getAttribute("data-help-slot");
      const label = slot.getAttribute("data-help-label");
      slot.outerHTML = helpBtn(key, label);
    });
  }

  function init() {
    injectStaticHelpButtons();
    applyTheme(state.theme);
    applyLayer(state.layer);

    document.addEventListener("click", handleDocumentClick);
    document.addEventListener("keydown", (e) => {
      if (e.key === "Escape") closeHelpPopover();
    });
    window.addEventListener("scroll", () => {
      if (state.activeHelpBtn) closeHelpPopover();
    }, { passive: true });

    renderPipeline();
    renderFindingStrip();
    renderPairedBars();
    renderCrossover();
    renderRoofline();
    renderPanel4();
    renderPanels5And6AndChapters();
    renderSetupStudio();
    renderBib();
    renderRepoExplorer();
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", init);
  } else {
    init();
  }
})();
