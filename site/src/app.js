(function () {
  "use strict";

  const B = window.ZRG_BENCH;
  const HELP = window.ZRG_HELP || {};
  const PILLARS = window.ZRG_PILLARS || [];
  const FILES = window.ZRG_REPO_FILES || [];

  const INSTALL_SCRIPT_URL = "https://raw.githubusercontent.com/PedroACFerreira/ZenGrep/main/scripts/install.sh";
  const INSTALL_PS1_URL = "https://raw.githubusercontent.com/PedroACFerreira/ZenGrep/main/scripts/install.ps1";
  const REPO_SLUG = "PedroACFerreira/ZenGrep";

  const state = {
    theme: document.documentElement.getAttribute("data-theme") || "dark",
    view: "guide",
    qinst: "auto",
    corpus: "repo50k",
    metric: "wall",
    crossoverAxis: "files",
    panel4Tab: "matrix",
    method: "script",
    mode: "full",
    agents: {
      claude: true,
      cursor: true,
      codex: true,
      antigravity: true,
      grok: true,
      opencode: true
    },
    activeFileIdx: 0,
    activeHelpBtn: null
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
    const label = customLabel || HELP[key].title;
    return `<button type="button" class="help-btn" data-help="${esc(key)}" aria-expanded="false" aria-controls="help-popover" aria-label="${esc(label)}"><span class="help-dot" aria-hidden="true">?</span></button>`;
  }

  function copyText(text, btn) {
    const prev = btn.textContent;
    const done = () => {
      btn.textContent = "Copied";
      setTimeout(() => { btn.textContent = prev; }, 1200);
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

  function tableHtml(headers, bodyRowsHtml) {
    return `<div class="table-scroll" tabindex="0"><table class="data-tbl"><thead><tr>${headers.join("")}</tr></thead><tbody>${bodyRowsHtml}</tbody></table></div>`;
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
          <span class="bar-val ${valCls}"><strong>${r.val.toLocaleString()} ${unitSuffix}</strong> <span class="bar-tag">${esc(r.tag)}</span></span>
        </div>
        <div class="bar-track"><div class="bar-fill ${cls}" style="width:${pct}%"></div></div>
      </div>`;
    }).join("");
  }

  function svgLineChart(opts) {
    const W = 560, H = 228, padL = 52, padR = 68, padT = 18, padB = 34;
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
      `<text x="${xAt(i).toFixed(1)}" y="${H - 9}" text-anchor="middle" fill="currentColor" opacity="0.82">${esc(lbl)}</text>`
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
    document.getElementById("help-pop-term").textContent = item.term || "";

    pop.hidden = false;
    const rect = btn.getBoundingClientRect();
    const popW = Math.min(320, window.innerWidth - 24);
    let left = rect.left + rect.width / 2 - popW / 2;
    left = Math.max(12, Math.min(window.innerWidth - popW - 12, left));
    const popH = pop.offsetHeight || 130;
    let top = rect.bottom + 8;
    if (top + popH > window.innerHeight - 12) top = Math.max(12, rect.top - popH - 8);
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

  function renderQuickInstall() {
    const pre = document.getElementById("quick-install-pre");
    if (!pre) return;
    const map = {
      auto: `curl -fsSL ${INSTALL_SCRIPT_URL} | bash\n# Wires zrg, rg, grep & coding agents so agents use it even if they forget (1-line --uninstall)`,
      windows: `irm ${INSTALL_PS1_URL} | iex\n# Installs zrg.exe, rg.exe & grep shims into %USERPROFILE%\\.local\\bin (-Uninstall undoes)`,
      zrg: `curl -fsSL ${INSTALL_SCRIPT_URL} | bash -s -- --mode side-by-side --agents none\n# Installs zrg side-by-side (leaves rg, grep & coding agents untouched)`,
      brew: `brew tap pedroacferreira/zengrep https://github.com/${REPO_SLUG}\nbrew install --HEAD pedroacferreira/zengrep/zengrep`,
      nix: `nix profile install github:${REPO_SLUG}`
    };
    pre.textContent = map[state.qinst] || map.auto;
    document.querySelectorAll("[data-qinst]").forEach((b) => {
      const on = b.getAttribute("data-qinst") === state.qinst;
      b.classList.toggle("active", on);
      b.setAttribute("aria-pressed", String(on));
    });
  }

  function renderPillars() {
    const wrap = document.getElementById("pillars-container");
    if (!wrap || !PILLARS.length) return;
    wrap.innerHTML = PILLARS.map((p) => `<article class="pillar-card">
      <div class="pillar-head">
        <h3 class="pillar-title">${esc(p.title)}</h3>
        <span class="pillar-stat">${esc(p.stat)}</span>
      </div>
      <p class="pillar-desc">${esc(p.desc)}</p>
      <div class="svg-wrap">${p.svg}</div>
    </article>`).join("");
  }

  function renderPairedBars() {
    const container = document.getElementById("paired-bar-container");
    const noteEl = document.getElementById("bar-chart-note");
    if (!container) return;

    const cData = B.pairedBars[state.corpus];
    const mData = cData[state.metric];
    if (noteEl) noteEl.textContent = `${cData.label} / ${mData.unit}. ${cData.note || ""}`;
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
    if (!wrap) return;

    document.querySelectorAll("[data-cross]").forEach((b) => {
      const on = b.getAttribute("data-cross") === state.crossoverAxis;
      b.classList.toggle("active", on);
      b.setAttribute("aria-pressed", String(on));
    });

    if (state.crossoverAxis === "roof") {
      const data = B.roofline;
      const series = [
        { name: "zrg (AVX-512)", color: "var(--accent)", width: 2.9, dotR: 3.5, vals: data.map((d) => d.avx512), endFmt: (v) => `${v}G/s`, endDy: 10 },
        { name: "zrg (AVX2)", color: "var(--series-2)", width: 2.3, dash: "5 3", dotR: 3.5, vals: data.map((d) => d.avx2), endFmt: (v) => `${v}G/s`, endDy: -4 },
        { name: "ripgrep 16.0", color: "var(--series-4)", width: 2.2, dotR: 3.5, vals: data.map((d) => d.stock), endFmt: (v) => `${v}G/s`, endDy: 4 }
      ];
      if (sub) sub.textContent = "Throughput across CPU cores (GiB/s, higher wins)";
      if (leg) leg.innerHTML = legendHtml(series);
      wrap.innerHTML = svgLineChart({
        ariaLabel: "Throughput in GiB/s across CPU cores",
        xLabels: data.map((d) => d.threads),
        maxY: 38,
        yTicks: [0, 10, 20, 30, 35],
        yUnit: "G",
        refLine: { val: 34.9, label: "DDR5 RAM Ceiling (~35 GiB/s)" },
        series: series
      });
      return;
    }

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
      yUnit: "ms",
      series: series
    });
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
          "<th>Tool</th>",
          "<th class=\"num\">256M Log</th>",
          "<th class=\"num\">50k Repo</th>",
          `<th>Fresh ${helpBtn("col-fresh")}</th>`,
          `<th>Ignores ${helpBtn("col-junk")}</th>`,
          `<th>grep ${helpBtn("col-ai")}</th>`,
          `<th>Guard ${helpBtn("col-disk")}</th>`
        ],
        B.ecosystemMatrix.map((r) => `<tr class="${r.win ? "highlight" : ""}">
          <td>${esc(r.tool)}${r.help ? helpBtn(r.help) : ""}</td>
          <td class="num">${esc(r.log)}</td>
          <td class="num">${esc(r.repo)}</td>
          <td><span class="${r.warnFresh ? "badge-warn" : (r.win ? "badge-yes" : "")}">${esc(r.fresh)}</span></td>
          <td>${esc(r.junk)}</td>
          <td><span class="${r.win ? "badge-yes" : "badge-no"}">${esc(r.ai)}</span></td>
          <td><span class="${r.win ? "badge-yes" : "badge-no"}">${esc(r.disk)}</span></td>
        </tr>`).join("")
      );
    } else {
      body.innerHTML = tableHtml(
        ["<th>Workload</th>", "<th class=\"num\">Baseline</th>", "<th class=\"num\">zrg</th>", "<th class=\"num\">Gain</th>", "<th class=\"num\">RAM</th>"],
        B.supplementary.map((r) => `<tr class="highlight">
          <td>${esc(r.name)}</td>
          <td class="num">${r.refMs.toFixed(2)} ms</td>
          <td class="num">${r.zrgMs.toFixed(2)} ms</td>
          <td class="num" style="color:var(--accent);font-weight:700;">${esc(r.speedup)}</td>
          <td class="num">${esc(r.ramNote)}</td>
        </tr>`).join("")
      );
    }
  }

  function renderSetupStudio() {
    const outInstall = document.getElementById("setup-cmd-out");
    if (!outInstall) return;

    const agentOrder = ["claude", "cursor", "codex", "antigravity", "grok", "opencode"];
    const selectedAgents = agentOrder.filter((k) => state.agents[k]);
    const allSelected = selectedAgents.length === agentOrder.length;
    const cliMode = state.mode === "rg-only" ? "rg-alias" : (state.mode === "standalone" ? "side-by-side" : state.mode);
    const repoDir = REPO_SLUG.split("/")[1];

    let installCmd;
    if (state.method === "script") {
      if (state.mode === "full" && allSelected) {
        installCmd = `curl -fsSL ${INSTALL_SCRIPT_URL} | bash`;
      } else {
        const flags = [`--mode ${cliMode}`];
        if (selectedAgents.length === 0) flags.push("--agents none");
        else if (allSelected) flags.push("--agents all");
        else flags.push(`--agents ${selectedAgents.join(",")}`);
        installCmd = `curl -fsSL ${INSTALL_SCRIPT_URL} | bash -s -- ${flags.join(" ")}`;
      }
      installCmd += `\n\n# Auto-updates every 24h (zrg --update anytime; zrg --auto-update off to opt out)\n# Undo anytime:\ncurl -fsSL ${INSTALL_SCRIPT_URL} | bash -s -- --uninstall`;
    } else if (state.method === "brew") {
      installCmd = `brew tap pedroacferreira/zengrep https://github.com/${REPO_SLUG}\nbrew install --HEAD pedroacferreira/zengrep/zengrep`;
      if (selectedAgents.length > 0) installCmd += `\nzrg --audit-agents --fix`;
    } else if (state.method === "nix") {
      installCmd = `nix profile install github:${REPO_SLUG}`;
      if (selectedAgents.length > 0) installCmd += `\nzrg --audit-agents --fix`;
    } else {
      if (state.mode === "full" && allSelected) {
        installCmd = `git clone https://github.com/${REPO_SLUG}.git && cd ${repoDir}\n./scripts/install.sh\n\n# Undo:\n./scripts/install.sh --uninstall`;
      } else {
        const flags = [`--mode ${cliMode}`];
        if (selectedAgents.length === 0) flags.push("--agents none");
        else if (allSelected) flags.push("--agents all");
        else flags.push(`--agents ${selectedAgents.join(",")}`);
        installCmd = `git clone https://github.com/${REPO_SLUG}.git && cd ${repoDir}\n./scripts/install.sh ${flags.join(" ")}\n\n# Undo:\n./scripts/install.sh --uninstall`;
      }
    }
    outInstall.textContent = installCmd;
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
    pathEl.textContent = f.truncated
      ? `${f.path} (${f.content.split("\n").length}/${f.total_lines} lines)`
      : `${f.path} (${f.total_lines} lines)`;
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
    } else if (t.closest("[data-view-btn]")) {
      applyView(t.closest("[data-view-btn]").getAttribute("data-view-btn"));
    } else if (t.closest("[data-jump]")) {
      const id = t.closest("[data-jump]").getAttribute("data-jump").replace(/^#/, "");
      if (state.view !== "guide") applyView("guide");
      setTimeout(() => {
        const sec = document.getElementById(id);
        if (sec) sec.scrollIntoView({ behavior: "smooth" });
      }, 20);
    } else if (t.closest("[data-open-gh]")) {
      const wantPath = t.closest("[data-open-gh]").getAttribute("data-open-gh");
      const idx = FILES.findIndex((f) => f.path === wantPath);
      if (idx >= 0) state.activeFileIdx = idx;
      renderRepoExplorer();
      applyView("github");
    } else if (t.closest("[data-qinst]")) {
      state.qinst = t.closest("[data-qinst]").getAttribute("data-qinst");
      renderQuickInstall();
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
      slot.outerHTML = helpBtn(slot.getAttribute("data-help-slot"), slot.getAttribute("data-help-label"));
    });
  }

  function init() {
    injectStaticHelpButtons();
    applyTheme(state.theme);

    document.addEventListener("click", handleDocumentClick);
    document.addEventListener("keydown", (e) => {
      if (e.key === "Escape") closeHelpPopover();
    });
    window.addEventListener("scroll", () => {
      if (state.activeHelpBtn) closeHelpPopover();
    }, { passive: true });

    renderQuickInstall();
    renderPairedBars();
    renderPillars();
    renderCrossover();
    renderPanel4();
    renderSetupStudio();
    renderRepoExplorer();
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", init);
  } else {
    init();
  }
})();
