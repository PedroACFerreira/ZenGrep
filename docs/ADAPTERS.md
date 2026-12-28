# Adapting ZenGrep (`zrg`) to Any Machine, Shell, Editor, or AI Agent

`ZenGrep` has zero hardcoded user paths. Every safety guard, index cache, and binary lookup resolves dynamically from `$HOME`, `$XDG_CACHE_HOME`, and `$PATH`.

---

## 1. Shells (`bash`, `zsh`, `fish`, `nushell`)

### `bash` & `zsh` (`~/.bashrc` / `~/.zshrc`)
```bash
export PATH="$HOME/.local/bin:$PATH"
```

### `fish` (`~/.config/fish/config.fish`)
```fish
fish_add_path --prepend ~/.local/bin
```

### `nushell` (`~/.config/nushell/env.nu`)
```nu
$env.PATH = ($env.PATH | split row (char esep) | prepend ($nu.home-path | path join ".local" "bin"))
```

---

## 2. AI Coding Agents

### Claude Code (`~/.claude/settings.json` + `~/.claude/CLAUDE.md`)
`./scripts/install.sh` (default `--mode full --agents auto`) and `zrg --audit-agents --fix` update `~/.claude/settings.json` atomically (placing `~/.local/bin` first in `env.PATH`, setting `env.USE_BUILTIN_RIPGREP=0` and `env.CURSOR_RIPGREP_PATH`, and configuring `env.ZRG_TELEMETRY`), wire `~/.local/bin/{rg,grep,egrep,fgrep}`, and ensure `~/.local/bin` precedes any non-interactive guard in `~/.bashrc`, `~/.zshenv` (when zsh is present), and `~/.config/environment.d/10-zengrep-path.conf` (reversibly removed on `--uninstall`), so Claude Code's built-in `Grep` tool, `Bash` pipelines (`cmd | grep ...`), and remote SSH commands automatically hit `zrg`.

### Cursor & Cursor Agent (`cursor-agent` / `CURSOR_RIPGREP_PATH`)
Ensure `~/.local/bin` precedes `/usr/bin` in your login profile (`~/.zprofile` on macOS, `~/.profile` on Linux). In `rg-alias` and `full` modes, `./scripts/install.sh` also backs up bundled `cursor-agent` private `rg` binaries (`~/.local/share/cursor-agent/versions/*/rg`) to `rg.stock`, links them to `zrg`, and writes `~/.config/environment.d/45-zengrep.conf` on Linux (`CURSOR_RIPGREP_PATH` + `USE_BUILTIN_RIPGREP=0`). Running `--uninstall` restores every `.stock` binary cleanly.

### Antigravity CLI (`agy` / `~/.gemini/antigravity*`, `~/.antigravity`, & `~/.config/Antigravity/`)
Antigravity installs its `agy` CLI binary into `~/.local/bin/agy` and resolves `rg` and `grep` from `$PATH` (and user-local IDE installs may also bundle `@vscode/ripgrep` under `~/.local/opt/antigravity*/resources/{app,app.asar.unpacked}/node_modules/@vscode/ripgrep/bin/rg`). Running `./scripts/install.sh --auto` (or `./scripts/install.sh --mode full --agents antigravity`) auto-detects `agy` and Antigravity config/bundled paths, wiring any user-local bundled `rg` (with `.stock` backup) and placing `zrg`, `rg`, and the loop-safe `grep` shim right alongside `agy` in `~/.local/bin`.

### Codex CLI, Grok CLI, OpenCode, Raptor, & Aider
Codex CLI (`~/.codex/bin/rg` and `~/.codex/packages/*/releases/*/codex-path/rg`), Grok CLI (`~/.grok/vendor/rg-*override*` and `~/.grok/vendor/rg`), and OpenCode (`~/.local/share/opencode/bin/rg`) ship or cache private `rg` binaries alongside `$PATH` lookups, while Raptor and Aider resolve `rg` and `grep` from `$PATH`. Running `./scripts/install.sh --auto` (or `--mode full --agents codex,grok,opencode,raptor,aider`) backs up any bundled private `rg` binaries to `.stock`, wires them and `<prefix>/rg` + `<prefix>/grep` to `zrg` and `zrg-grep-shim`, and restores every `.stock` binary on `--uninstall`.

---

## 3. Editors & Terminal Pickers

### Neovim (`telescope.nvim` & `fzf-lua`)
```lua
-- init.lua: point Telescope and fzf-lua straight at zrg
require("telescope").setup({
  defaults = {
    vimgrep_arguments = {
      "zrg", "--color=never", "--no-heading", "--with-filename",
      "--line-number", "--column", "--smart-case", "--max-filesize=2M",
    },
  },
})

require("fzf-lua").setup({
  files = { cmd = "zrg --files --hidden -g '!.git'" },
  grep = {
    cmd = "zrg --column --line-number --no-heading --color=always --smart-case --max-filesize=2M",
  },
})
```

### Homebrew (macOS & Linuxbrew)
```bash
brew tap pedroacferreira/zengrep https://github.com/PedroACFerreira/ZenGrep
brew install --HEAD pedroacferreira/zengrep/zengrep
# Or from a local checkout: brew install --HEAD --formula ./HomebrewFormula/zengrep.rb
# Optional drop-in rg alias in ~/.local/bin:
mkdir -p ~/.local/bin && ln -sfn "$(brew --prefix)/bin/zrg" ~/.local/bin/rg
```

### `fzf` Live Interactive Ripgrep
```bash
FZF_DEFAULT_COMMAND='zrg --files' \
fzf --ansi --disabled --bind "change:reload:zrg --column --line-number --no-heading --color=always --smart-case {q} || true"
```

---

## 4. Environment Variables & Privacy Controls

| Variable | Default | Purpose |
| :--- | :--- | :--- |
| `ZRG_CACHE_DIR` | `~/.cache/zrg/v2` | Location of out-of-repo `.zidx` trigram indexes (never `/tmp`). |
| `ZRG_WATCH` | `1` (default on; set `0` or pass `--no-watch` to opt out) | Ephemeral 15-minute idle OS file-change watcher keeping `.zidx` catalogs live in `~1.0-1.4 ms`. |
| `ZRG_WATCH_IDLE_SECS` | `900` (`15` min) | Idle timeout before the per-directory OS file watcher exits automatically. |
| `ZRG_TELEMETRY` | `0` (opt-in via `ZRG_TELEMETRY=1` or `./scripts/install.sh --telemetry on`) | Enable or disable lockless local latency/RSS TSV logging (`off` by default). |
| `ZRG_SIMD_TIER` | Auto (`avx512` / `avx2` / `neon`) | Force `avx2` or `scalar` for A/B benchmarking and CI parity checks. |
| `ZRG_EXTRA_UMBRELLA_DIRS` | unset | Colon-separated extra parent folders to protect against accidental recursive crawls. |
| `ZRG_ALLOW_UMBRELLA` | `0` | Set to `1` to bypass the umbrella directory guard for an intentional broad scan. |
