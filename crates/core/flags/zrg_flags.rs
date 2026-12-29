/*!
ZenGrep (`zrg`) CLI extension flags (`--index`, `--watch`, `--zrg-status`,
`--zrg-warm`, `--zrg-clear-cache`, `--doctor`, `--gain`, `--audit-agents`,
`--bench`, `--telemetry`, `--verify`).
*/

use crate::flags::{
    Category, Flag, FlagValue,
    lowargs::{
        AutoUpdateToggle, IndexMode, LowArgs, Mode, SpecialMode,
        TelemetryToggle,
    },
};

impl TelemetryToggle {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::On => "on",
            Self::Off => "off",
            Self::Status => "status",
            Self::Scrub => "scrub",
        }
    }
}

#[derive(Clone, Copy, Debug)]
enum ZrgAction {
    Index,
    Watch,
    Fix,
    Mode(Mode),
    Special(SpecialMode),
    Telemetry,
    AutoUpdate,
}

#[derive(Debug)]
struct ZrgFlagSpec {
    long: &'static str,
    negated: Option<&'static str>,
    aliases: &'static [&'static str],
    var: Option<&'static str>,
    choices: &'static [&'static str],
    short_doc: &'static str,
    long_doc: &'static str,
    action: ZrgAction,
}

impl ZrgFlagSpec {
    const fn switch(
        long: &'static str,
        negated: Option<&'static str>,
        aliases: &'static [&'static str],
        action: ZrgAction,
        short_doc: &'static str,
        long_doc: &'static str,
    ) -> Self {
        Self {
            long,
            negated,
            aliases,
            var: None,
            choices: &[],
            short_doc,
            long_doc,
            action,
        }
    }
}

impl Flag for ZrgFlagSpec {
    fn is_switch(&self) -> bool {
        self.var.is_none()
    }
    fn name_long(&self) -> &'static str {
        self.long
    }
    fn name_negated(&self) -> Option<&'static str> {
        self.negated
    }
    fn aliases(&self) -> &'static [&'static str] {
        self.aliases
    }
    fn doc_variable(&self) -> Option<&'static str> {
        self.var
    }
    fn doc_choices(&self) -> &'static [&'static str] {
        self.choices
    }
    fn doc_category(&self) -> Category {
        Category::Search
    }
    fn doc_short(&self) -> &'static str {
        self.short_doc
    }
    fn doc_long(&self) -> &'static str {
        self.long_doc
    }

    fn update(&self, v: FlagValue, args: &mut LowArgs) -> anyhow::Result<()> {
        match self.action {
            ZrgAction::Index => {
                args.index = if v.unwrap_switch() {
                    IndexMode::Force
                } else {
                    IndexMode::Disabled
                };
            }
            ZrgAction::Watch => args.watch = Some(v.unwrap_switch()),
            ZrgAction::Fix => args.fix = v.unwrap_switch(),
            ZrgAction::Mode(m) => {
                assert!(v.unwrap_switch(), "--{} has no negation", self.long);
                args.mode.update(m);
            }
            ZrgAction::Special(s) => {
                assert!(v.unwrap_switch(), "--{} has no negation", self.long);
                args.special = Some(s);
            }
            ZrgAction::Telemetry => {
                let raw =
                    String::from_utf8(v.unwrap_value().into_encoded_bytes())
                        .map_err(|_| {
                        anyhow::anyhow!("--telemetry mode must be UTF-8")
                    })?;
                let low = raw.trim().to_ascii_lowercase();
                let toggle = match crate::telemetry::parse_bool_flag(&low) {
                    Some(true) => TelemetryToggle::On,
                    Some(false) => TelemetryToggle::Off,
                    None => match low.as_str() {
                        "enable" => TelemetryToggle::On,
                        "disable" => TelemetryToggle::Off,
                        "status" => TelemetryToggle::Status,
                        "scrub" => TelemetryToggle::Scrub,
                        other => anyhow::bail!(
                            "invalid --telemetry mode '{other}' (expected: on, off, status, or scrub)"
                        ),
                    },
                };
                args.special = Some(SpecialMode::ZrgTelemetry(toggle));
            }
            ZrgAction::AutoUpdate => {
                let raw =
                    String::from_utf8(v.unwrap_value().into_encoded_bytes())
                        .map_err(|_| {
                        anyhow::anyhow!("--auto-update mode must be UTF-8")
                    })?;
                let low = raw.trim().to_ascii_lowercase();
                let toggle = match crate::proc_shared::parse_bool_flag(&low) {
                    Some(true) => AutoUpdateToggle::On,
                    Some(false) => AutoUpdateToggle::Off,
                    None => match low.as_str() {
                        "enable" => AutoUpdateToggle::On,
                        "disable" => AutoUpdateToggle::Off,
                        "status" => AutoUpdateToggle::Status,
                        other => anyhow::bail!(
                            "invalid --auto-update mode '{other}' (expected: on, off, or status)"
                        ),
                    },
                };
                args.special = Some(SpecialMode::ZrgAutoUpdate(toggle));
            }
        }
        Ok(())
    }
}

const SPECS: &[ZrgFlagSpec] = &[
    ZrgFlagSpec::switch(
        "index",
        Some("no-index"),
        &["zrg-index"],
        ZrgAction::Index,
        "Force or disable ZenGrep's self-verifying trigram index cache.",
        "\nForce synchronous creation and use of ZenGrep's self-verifying 64 KiB\nsuperchunked ZRGIDX10 trigram catalog in \\fB$XDG_CACHE_HOME/zrg/v2\\fP or\n\\fB$HOME/.cache/zrg/v2\\fP (or \\fB$ZRG_CACHE_DIR\\fP; alias: \\fB\\-\\-zrg\\-index\\fP).\nBy default, ZenGrep maintains this cache automatically for eligible repositories\nand verifies nanosecond file/directory metadata on every query so results stay\nfresh (watched queries track all watched-directory changes, while hardlinks\ncreated solely in out-of-tree or ignored/unwatched directories after indexing\nand post-close MAP_SHARED writes bypass Linux inotify). Pass \\fB\\-\\-no\\-index\\fP to\nbypass the index cache.\n",
    ),
    ZrgFlagSpec::switch(
        "watch",
        Some("no-watch"),
        &["zrg-watch"],
        ZrgAction::Watch,
        "Enable or disable ZenGrep's ephemeral OS file-change watcher.",
        "\nEnable or disable ZenGrep's ephemeral kernel file-change watcher for indexed\nrepositories (default: enabled; set \\fBZRG_WATCH=0\\fP or pass \\fB\\-\\-no\\-watch\\fP\nto force per-query metadata stat checks instead; alias: \\fB\\-\\-zrg\\-watch\\fP).\nEach watcher monitors only an actively queried repository via kernel directory\nevents, tracking watched-directory changes (including newly created hardlinks,\ntransient link+unlink edits, and swapped ancestor directories), while hardlinks\ncreated solely in out-of-tree or ignored/unwatched directories after indexing\nand post-close MAP_SHARED writes bypass Linux inotify. Watchers exit\nautomatically after 15 minutes of inactivity (\\fBZRG_WATCH_IDLE_SECS\\fP) or when\ncaches are cleared.\n",
    ),
    ZrgFlagSpec::switch(
        "zrg-clear-cache",
        None,
        &[],
        ZrgAction::Special(SpecialMode::ZrgClearCache),
        "Clear all cached trigram indexes in ZenGrep's cache directory.",
        "\nRemove all cached \\fB.zidx\\fP trigram index files stored under\n\\fB$XDG_CACHE_HOME/zrg/v2\\fP or \\fB$HOME/.cache/zrg/v2\\fP (or \\fB$ZRG_CACHE_DIR\\fP).\n",
    ),
    ZrgFlagSpec::switch(
        "zrg-status",
        None,
        &[],
        ZrgAction::Mode(Mode::ZrgStatus),
        "Print ZenGrep's persistent index cache and local telemetry status.",
        "\nPrint the status, disk footprint, and indexed file/trigram counts of ZenGrep's\npersistent cache under \\fB$XDG_CACHE_HOME/zrg/v2\\fP or \\fB$HOME/.cache/zrg/v2\\fP\n(or \\fB$ZRG_CACHE_DIR\\fP) for the target directory, along with a summary of\nrecorded local latency telemetry if any opt-in events exist.\n",
    ),
    ZrgFlagSpec::switch(
        "zrg-warm",
        None,
        &["warm-index"],
        ZrgAction::Mode(Mode::ZrgWarm),
        "Pre-warm or refresh ZenGrep's .zidx catalog for one or more folders.",
        "\nSynchronously build or refresh ZenGrep's persistent \\fB.zidx\\fP catalog for the\ngiven directory targets (or the current directory if none are given) without\nrequiring a search pattern (alias: \\fB\\-\\-warm\\-index\\fP).\n",
    ),
    ZrgFlagSpec::switch(
        "zrg-doctor",
        None,
        &["doctor"],
        ZrgAction::Special(SpecialMode::ZrgDoctor),
        "Run ZenGrep hardware, SIMD, PATH shim, and cache diagnostics.",
        "\nInspect active CPU SIMD tier, live single-core memory probe throughput, PATH\nresolution for zrg / rg / grep-shim, inode loop safety, cached .zidx indexes,\numbrella safety boundaries, and telemetry settings (alias: \\fB\\-\\-doctor\\fP).\n",
    ),
    ZrgFlagSpec::switch(
        "zrg-gain",
        None,
        &["gain"],
        ZrgAction::Special(SpecialMode::ZrgGain),
        "Show local search latency and memory savings across terminals and agents.",
        "\nPrint ZenGrep's local latency and peak-RAM scorecard across terminal and coding\nagent searches recorded in \\fB~/.cache/zrg/telemetry/events.tsv\\fP when opt-in\nlocal telemetry is enabled (alias: \\fB\\-\\-gain\\fP). Stores zero search patterns,\nzero file contents, and makes zero network requests.\n",
    ),
    ZrgFlagSpec::switch(
        "zrg-gain-json",
        None,
        &["gain-json"],
        ZrgAction::Special(SpecialMode::ZrgGainJson),
        "Emit ZenGrep's local search savings scorecard as JSON.",
        "\nEmit ZenGrep's local search latency and peak-RAM savings summary as structured\nJSON for statuslines, dashboards, and scripts (alias: \\fB\\-\\-gain\\-json\\fP).\n",
    ),
    ZrgFlagSpec::switch(
        "zrg-audit-agents",
        None,
        &["audit-agents"],
        ZrgAction::Special(SpecialMode::ZrgAuditAgents),
        "Audit whether coding agents route rg to zrg or bypass PATH.",
        "\nInspect Claude Code, Cursor Agent, Codex CLI, Antigravity, Grok CLI, and\nOpenCode on this machine to check whether each tool routes searches to \\fBzrg\\fP\nor invokes a private/embedded \\fBrg\\fP binary that ignores \\fBPATH\\fP, ending\nwith a privacy-safe one-line summary (alias: \\fB\\-\\-audit\\-agents\\fP).\n",
    ),
    ZrgFlagSpec::switch(
        "fix",
        None,
        &["zrg-fix"],
        ZrgAction::Fix,
        "With --audit-agents, back up unwired agent rg binaries and route them to zrg.",
        "\nWhen combined with \\fB\\-\\-audit\\-agents\\fP, back up unwired private agent \\fBrg\\fP\nbinaries as \\fB.stock\\fP and route them to \\fBzrg\\fP (alias: \\fB\\-\\-zrg\\-fix\\fP).\n",
    ),
    ZrgFlagSpec::switch(
        "zrg-unwire-agents",
        None,
        &["unwire-agents"],
        ZrgAction::Special(SpecialMode::ZrgUnwireAgents),
        "Revert coding-agent, shell, and .stock wiring applied by ZenGrep.",
        "\nCleanly reverse \\fBzrg \\-\\-audit\\-agents \\-\\-fix\\fP and installer wiring in pure\nRust: restore \\fB~/.claude/settings.json\\fP, remove ZenGrep \\fBPATH\\fP blocks\nfrom \\fB~/.bashrc\\fP and \\fB~/.zshenv\\fP, remove \\fB10\\-zengrep\\-path.conf\\fP,\nand restore \\fB.stock\\fP backups across coding-agent and shim directories\n(alias: \\fB\\-\\-unwire\\-agents\\fP).\n",
    ),
    ZrgFlagSpec::switch(
        "zrg-bench",
        None,
        &["bench"],
        ZrgAction::Special(SpecialMode::ZrgBench),
        "Benchmark zrg against stock ripgrep on a local repository.",
        "\nRun a fast 3-round interleaved benchmark on the target directory (or current\ndirectory) comparing \\fBzrg\\fP against the host's stock \\fBripgrep\\fP across\nsorted, unsorted, case-insensitive alternation, file-listing, and 256 MiB log\nworkloads, checking output parity and emitting a privacy-safe receipt (alias:\n\\fB\\-\\-bench\\fP).\n",
    ),
    ZrgFlagSpec {
        long: "zrg-telemetry",
        negated: None,
        aliases: &["telemetry"],
        var: Some("MODE"),
        choices: &["on", "off", "status", "scrub"],
        short_doc: "Toggle, inspect, or scrub opt-in local search timing (on, off, status, scrub).",
        long_doc: "\nConfigure opt-in local timing in \\fB~/.config/zrg/telemetry\\fP without network\ncalls (\\fBon\\fP, \\fBoff\\fP, \\fBstatus\\fP, or \\fBscrub\\fP; alias: \\fB\\-\\-telemetry\\fP).\n",
        action: ZrgAction::Telemetry,
    },
    ZrgFlagSpec::switch(
        "zrg-update",
        None,
        &["update", "self-update"],
        ZrgAction::Special(SpecialMode::ZrgUpdate),
        "Download, verify (SHA-256), and install the latest ZenGrep GitHub Release.",
        "\nDownload the latest ZenGrep GitHub Release archive for this platform, verify its\nSHA-256 checksum against \\fBSHA256SUMS\\fP, and atomically replace installed\nbinaries in place (aliases: \\fB\\-\\-update\\fP, \\fB\\-\\-self\\-update\\fP). Pass\n\\fBzrg \\-\\-update \\-\\-check\\fP to inspect availability without installing.\n",
    ),
    ZrgFlagSpec {
        long: "zrg-auto-update",
        negated: None,
        aliases: &["auto-update"],
        var: Some("MODE"),
        choices: &["on", "off", "status"],
        short_doc: "Enable, disable, or inspect 24h background GitHub Release auto-updates.",
        long_doc: "\nConfigure 24h background GitHub Release checks in \\fB~/.config/zrg/autoupdate\\fP\n(\\fBon\\fP, \\fBoff\\fP, or \\fBstatus\\fP; alias: \\fB\\-\\-auto\\-update\\fP).\n",
        action: ZrgAction::AutoUpdate,
    },
    ZrgFlagSpec::switch(
        "zrg-verify",
        None,
        &["verify"],
        ZrgAction::Special(SpecialMode::ZrgVerify),
        "Verify output and exit-code parity against stock ripgrep.",
        "\nRun \\fBzrg\\fP and stock \\fBripgrep\\fP side-by-side on the trailing search\narguments (\\fBzrg \\-\\-verify \\-\\- <args...>\\fP) and verify exit-code and output\nparity (alias: \\fB\\-\\-verify\\fP).\n",
    ),
];

pub(super) fn all_flags() -> impl Iterator<Item = &'static dyn Flag> {
    crate::flags::defs::FLAGS
        .iter()
        .copied()
        .chain(SPECS.iter().map(|s| s as &'static dyn Flag))
}
