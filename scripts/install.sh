#!/usr/bin/env bash
# ZenGrep (zrg) Safe, Reversible Installer & Agent Adapter (Bash 3.2+, never writes to /tmp)
set -euo pipefail

MODE="side-by-side"; AGENTS="none"; TELEMETRY="off"; AUTO_UPDATE="on"; PCRE2="auto"
AUTO_DETECT=0; MODE_EXPLICIT=0; AGENTS_EXPLICIT=0; TELEMETRY_EXPLICIT=0
NATIVE_CPU=0; DO_UNINSTALL=0; DRY_RUN=0; REPO_SLUG="PedroACFerreira/ZenGrep"
PREFIX="${ZRG_INSTALL_PREFIX-__ZRG_DEFAULT_PREFIX__}"
die1() { echo "error: $*" >&2; exit 1; }
die2() { echo "error: $*" >&2; exit 2; }
require_opt_val() { [[ $# -ge 2 && "$2" != --* ]] || die2 "option '$1' requires a value (try --help)"; }

usage() {
  cat <<'EOF'
ZenGrep (zrg) Safe, Reversible Installer & AI-Agent Wiring
Usage: curl -fsSL https://raw.githubusercontent.com/PedroACFerreira/ZenGrep/main/scripts/install.sh | bash
       curl -fsSL https://raw.githubusercontent.com/PedroACFerreira/ZenGrep/main/scripts/install.sh | bash -s -- --auto
       ./scripts/install.sh [OPTIONS]
Modes:
  --auto                Auto-detect OS, CPU SIMD, shells, and coding CLIs (default with no flags: --mode full --agents auto)
  --mode full           Install `zrg` + `zrg-grep-shim` and wire `<prefix>/{rg,grep,egrep,fgrep}` (inode + marker loop-safe)
  --mode rg-alias       Install `zrg` (+ `zrg-grep-shim`) and point `<prefix>/rg` -> `zrg` (backs up foreign `rg` as `rg.stock`)
  --mode side-by-side   Install `zrg` (+ `zrg-grep-shim`) without wiring `rg`, `grep`, or coding agents (clean opt-out)
Options:
  --prefix <DIR>        Target bin directory (default: ~/.local/bin)
  --agents <LIST>       Configure AI coding CLIs: none | auto | all | claude,codex,cursor,antigravity,opencode,grok,raptor,aider
  --telemetry <on|off>  Opt in (`on`) or keep disabled (`off`, default) for local-only TSV latency stats
  --auto-update <on|off> Automatic 24h GitHub Release updates (`on`, default) or opt out (`off` / `--no-auto-update`)
  --pcre2 <auto|on|off> Build with PCRE2 `-P` support when compiling from source (default: auto)
  --native              Compile with `-C target-cpu=native` for maximum single-host performance
  --uninstall           Cleanly remove ZenGrep shims and restore any `.stock` backups
  --dry-run             Print planned actions without modifying the filesystem
  -h, --help            Show this help
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in --mode=*|--prefix=*|--agents=*|--telemetry=*|--auto-update=*|--pcre2=*) set -- "${1%%=*}" "${1#*=}" "${@:2}" ;; esac
  case "$1" in
    --auto) AUTO_DETECT=1; shift ;; --native) NATIVE_CPU=1; shift ;; --no-auto-update) AUTO_UPDATE="off"; shift ;; --uninstall) DO_UNINSTALL=1; shift ;; --dry-run) DRY_RUN=1; shift ;; -h|--help) usage; exit 0 ;;
    --mode)      require_opt_val "$@"; MODE="$2"; MODE_EXPLICIT=1; shift 2 ;;
    --prefix)    require_opt_val "$@"; PREFIX="$2"; shift 2 ;;
    --agents)    require_opt_val "$@"; AGENTS="$2"; AGENTS_EXPLICIT=1; shift 2 ;;
    --telemetry) require_opt_val "$@"; TELEMETRY="$2"; TELEMETRY_EXPLICIT=1; shift 2 ;;
    --auto-update) require_opt_val "$@"; AUTO_UPDATE="$2"; shift 2 ;;
    --pcre2)     require_opt_val "$@"; PCRE2="$2"; shift 2 ;;
    *)           die2 "unknown option '$1' (try --help)" ;;
  esac
done
[[ -n "${HOME:-}" && "$HOME" == /* && "$HOME" != "/" && "$HOME" != *$'\n'* ]] || die2 "HOME must be set to a valid absolute user directory"
[[ "$PREFIX" != "__ZRG_DEFAULT_PREFIX__" ]] || PREFIX="$HOME/.local/bin"
_SCRIPT_SRC="${BASH_SOURCE[0]:-}"
if [[ "$DO_UNINSTALL" -eq 0 && ( "$AUTO_DETECT" -eq 1 || ( "$MODE_EXPLICIT" -eq 0 && "$AGENTS_EXPLICIT" -eq 0 ) ) ]]; then
  AUTO_DETECT=1; [[ "$MODE_EXPLICIT" -eq 1 ]] || MODE="full"; [[ "$AGENTS_EXPLICIT" -eq 1 ]] || AGENTS="auto"
fi
case "$MODE" in standalone) MODE="side-by-side" ;; rg-only) MODE="rg-alias" ;; esac
case "$MODE" in side-by-side|rg-alias|full) ;; *) die2 "invalid --mode '$MODE' (expected side-by-side/standalone, rg-alias/rg-only, or full)" ;; esac
case "$TELEMETRY" in on|off) ;; *) die2 "invalid --telemetry '$TELEMETRY' (expected on or off)" ;; esac
case "$AUTO_UPDATE" in on|off) ;; *) die2 "invalid --auto-update '$AUTO_UPDATE' (expected on or off)" ;; esac
case "$PCRE2" in auto|on|off) ;; *) die2 "invalid --pcre2 '$PCRE2' (expected auto, on, or off)" ;; esac
_AGENT_LIST="claude,codex,cursor,antigravity,opencode,grok,raptor,aider"
[[ -n "$AGENTS" && "$AGENTS" != *, && "$AGENTS" != ,* && "$AGENTS" != *,,* ]] || die2 "invalid --agents '$AGENTS' (expected auto, none, all, or comma-separated $_AGENT_LIST)"
if [[ "$AGENTS" == "all" ]]; then AGENTS="$_AGENT_LIST"
elif [[ "$AGENTS" != "auto" && "$AGENTS" != "none" ]]; then
  IFS=',' read -r -a _zrg_agent_toks <<< "$AGENTS"; _norm_agents=()
  for _ag in "${_zrg_agent_toks[@]}"; do
    case "$_ag" in
      agy) _norm_agents+=("antigravity") ;;
      claude|codex|cursor|antigravity|opencode|grok|raptor|aider) _norm_agents+=("$_ag") ;;
      *) die2 "invalid --agents token '$_ag' (expected auto, none, all, or comma-separated $_AGENT_LIST)" ;;
    esac
  done
  AGENTS="$(IFS=','; echo "${_norm_agents[*]}")"
fi

normalize_abs_path() {
  local tok joined=""; local -a raw_tokens=() parts=()
  IFS='/' read -r -a raw_tokens <<< "$1"
  for tok in "${raw_tokens[@]+"${raw_tokens[@]}"}"; do
    case "$tok" in ""|".") ;; "..") [[ ${#parts[@]} -eq 0 ]] || unset 'parts[${#parts[@]}-1]' ;; *) parts+=("$tok") ;; esac
  done
  if [[ ${#parts[@]} -eq 0 ]]; then printf '/'; else for tok in "${parts[@]}"; do joined="${joined}/${tok}"; done; printf '%s' "$joined"; fi
}
has_usable_python3() {
  command -v python3 >/dev/null 2>&1 || return 1
  [[ "$(uname -s 2>/dev/null || true)" != "Darwin" || "$(command -v python3 2>/dev/null || true)" != "/usr/bin/python3" ]] || xcode-select -p >/dev/null 2>&1
}
_SAFE_DIR=""
resolve_safe_abs_dir() {
  local strict_mode="$1" label="$2" raw_dir="$3" forbid_colon="${4:-0}" norm_dir resolved_dir _chk
  if [[ -z "$raw_dir" || "$raw_dir" != /* || "$raw_dir" == *$'\n'* || "$raw_dir" == *$'\t'* || ( "$forbid_colon" -eq 1 && "$raw_dir" == *:* ) ]]; then
    [[ "$strict_mode" == "soft" ]] && return 1
    die2 "invalid $label '$raw_dir' (must be an absolute directory path without tabs or newlines)"
  fi
  norm_dir="$(normalize_abs_path "$raw_dir")"
  if resolved_dir="$(realpath -m "$norm_dir" 2>/dev/null)"; then :
  elif has_usable_python3; then
    resolved_dir="$(python3 -c 'import os,sys;print(os.path.realpath(sys.argv[1]))' "$norm_dir" 2>/dev/null || printf '%s' "$norm_dir")"
  elif command -v perl >/dev/null 2>&1; then
    resolved_dir="$(perl -MCwd=realpath -e 'my $r = realpath($ARGV[0]); print defined($r) ? $r : $ARGV[0]' "$norm_dir" 2>/dev/null || printf '%s' "$norm_dir")"
  else resolved_dir="$norm_dir"; fi
  for _chk in "$norm_dir" "$resolved_dir"; do
    case "$_chk" in
      /) [[ "$strict_mode" == "soft" ]] && return 1; die2 "refusing $label '$raw_dir' (resolves to filesystem root '/')" ;;
      /tmp|/tmp/*|/private/tmp|/private/tmp/*) [[ "$strict_mode" == "soft" ]] && return 1; die2 "refusing $label '$raw_dir' (resolves to '$_chk' under volatile /tmp)" ;;
    esac
  done
  _SAFE_DIR="$norm_dir"
}
resolve_safe_abs_dir strict "--prefix" "$PREFIX" 1; PREFIX="$_SAFE_DIR"
for _xdg_var in XDG_CONFIG_HOME XDG_DATA_HOME XDG_CACHE_HOME; do [[ -z "${!_xdg_var:-}" ]] || resolve_safe_abs_dir strict "$_xdg_var" "${!_xdg_var}" 0; done

SYS_GREP="/usr/bin/grep"; [[ -x "$SYS_GREP" ]] || SYS_GREP="/bin/grep"; [[ -x "$SYS_GREP" ]] || SYS_GREP="grep"
HOST_OS="$(uname -s 2>/dev/null || echo unknown)"
is_zengrep_cargo_toml() { [[ -f "$1" ]] && "$SYS_GREP" -q 'name = "zengrep"' "$1" 2>/dev/null; }
EXE_EXT=""; REMOTE_BOOTSTRAP=0; SCRIPT_DIR=""; ROOT_DIR=""
if [[ -z "$_SCRIPT_SRC" || ! -f "$_SCRIPT_SRC" ]]; then
  REMOTE_BOOTSTRAP=1
else
  SCRIPT_DIR="$(cd "$(dirname "$_SCRIPT_SRC")" && pwd)"; ROOT_DIR="$SCRIPT_DIR"
  if [[ "$(basename "$SCRIPT_DIR")" == "scripts" ]] && is_zengrep_cargo_toml "$SCRIPT_DIR/../Cargo.toml"; then
    ROOT_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
  elif ! is_zengrep_cargo_toml "$SCRIPT_DIR/Cargo.toml"; then
    if [[ -f "$SCRIPT_DIR/zrg.exe" ]]; then EXE_EXT=".exe"
    elif [[ ! -x "$SCRIPT_DIR/zrg" && ! -d "$SCRIPT_DIR/bin" ]]; then REMOTE_BOOTSTRAP=1; fi
  fi
fi
[[ -n "$EXE_EXT" ]] || case "$HOST_OS" in MINGW*|MSYS*|CYGWIN*) EXE_EXT=".exe" ;; esac

if resolve_safe_abs_dir soft "TMPDIR" "${TMPDIR:-}" 0; then SCRATCH_DIR="$_SAFE_DIR"; else SCRATCH_DIR="${XDG_CACHE_HOME:-$HOME/.cache}/zrg/build-tmp"; fi
XDG_CFG="${XDG_CONFIG_HOME:-$HOME/.config}"; XDG_DAT="${XDG_DATA_HOME:-$HOME/.local/share}"
CONFIG_DIR="$XDG_CFG/zrg"; TELEMETRY_PREF_FILE="$CONFIG_DIR/telemetry"; AUTOUPDATE_PREF_FILE="$CONFIG_DIR/autoupdate"
HOME_ANCHOR_STATE="$HOME/.config/zrg/install_xdg_base"; HOME_DATA_ANCHOR_STATE="$HOME/.config/zrg/install_xdg_data_base"
RECORDED_XDG_CFG=""; RECORDED_XDG_DATA=""
[[ "$(basename "$PREFIX")" == "bin" ]] && SHARE_DIR="$(dirname "$PREFIX")/share" || SHARE_DIR="$PREFIX/share"

DOC_SPECS=(
  'man;share:man/man1/zrg.1;^\.TH (ZRG|RG) 1'
  'complete-bash;share:bash-completion/completions/zrg,xdg_data:bash-completion/completions/zrg;^_(zrg|rg)\(\)'
  'complete-zsh;share:zsh/site-functions/_zrg;^# zsh completion function for (ZenGrep|ripgrep)'
  'complete-fish;share:fish/vendor_completions.d/zrg.fish,xdg_cfg:fish/completions/zrg.fish;^function __(zrg|rg)_contains_opt'
  'complete-nushell;xdg_cfg:nushell/autoload/zrg.nu;^def "nu-complete (zrg|rg) '
)
FISH_RG_WRAP_SIG='^# ZenGrep \(zrg\) fish completion wrapper'

_UNIQ_DIRS=()
emit_unique_dirs() {
  _UNIQ_DIRS=(); local d seen=":"
  for d in "$@"; do [[ -n "$d" && "$seen" != *":$d:"* ]] || continue; seen="${seen}${d}:"; _UNIQ_DIRS+=("$d"); done
}
cfg_bases()  { emit_unique_dirs "$XDG_CFG" "$HOME/.config" "$RECORDED_XDG_CFG"; }
data_bases() { emit_unique_dirs "$XDG_DAT" "$HOME/.local/share" "$RECORDED_XDG_DATA"; }

is_compiled_executable_magic() {
  local hex; hex="$(od -An -tx1 -N4 "$1" 2>/dev/null)" || return 1
  case "${hex//[[:space:]]/}" in 7f454c46|cffaedfe|feedfacf|cafebabe|bebafeca|cefaedfe|feedface|4d5a*) return 0 ;; *) return 1 ;; esac
}
run() { if [[ "$DRY_RUN" -eq 1 ]]; then printf '[dry-run]'; printf ' %q' "$@"; printf '\n'; else "$@"; fi; }

is_zrg_managed_binary() {
  local p="$1"
  if [[ -L "$p" && "$p" != "$PREFIX/zrg" && "$p" != "$PREFIX/zrg-grep-shim" ]]; then
    case "$(readlink "$p" || true)" in
      zrg|./zrg|zrg.exe|./zrg.exe|*/zrg|*/zrg.exe|zrg-grep-shim|./zrg-grep-shim|zrg-grep-shim.exe|./zrg-grep-shim.exe|*/zrg-grep-shim|*/zrg-grep-shim.exe|grep-shim|./grep-shim|"$PREFIX/grep-shim") return 0 ;;
    esac
  fi
  [[ -f "$p" ]] && is_compiled_executable_magic "$p" || return 1
  local shim_mkr="ZRG_GREP_SHIM_""BINARY_MARKER_V01" core_mkr="ZRG_CORE_RELEASE_""BINARY_MKR_V01"
  LC_ALL=C "$SYS_GREP" -Faq "$shim_mkr" "$p" 2>/dev/null || LC_ALL=C "$SYS_GREP" -Faq "$core_mkr" "$p" 2>/dev/null || \
    { LC_ALL=C "$SYS_GREP" -Faq 'zrg-grep-shim' "$p" 2>/dev/null && LC_ALL=C "$SYS_GREP" -Faq 'ZRG_TELEMETRY_DIR' "$p" 2>/dev/null; } || \
    { LC_ALL=C "$SYS_GREP" -Faq -- '--zrg-warm' "$p" 2>/dev/null && LC_ALL=C "$SYS_GREP" -Faq 'ZRGIDX' "$p" 2>/dev/null; }
}

ensure_not_directory() {
  [[ ! -d "$1" ]] || die1 "destination '$1' is an existing directory (or symlink to directory); refusing to overwrite"
  [[ ! -e "$1" || -L "$1" || -f "$1" ]] || die1 "destination '$1' is a non-regular special file (FIFO/socket/device); refusing to overwrite"
}
write_safe_file() {
  local mode="$1" dest="$2" tmp_f
  if [[ -L "$dest" || -d "$dest" || ( -e "$dest" && ! -f "$dest" ) ]]; then
    echo "  -> warn: skipping unsafe output path '$dest' (symlink, directory, or special file)" >&2; cat >/dev/null || true; return 1
  fi
  tmp_f="$(mktemp "$(dirname "$dest")/.${dest##*/}.zrg.XXXXXX" 2>/dev/null)" || { cat >/dev/null || true; return 1; }
  if cat > "$tmp_f" 2>/dev/null; then chmod "$mode" "$tmp_f" 2>/dev/null || true; mv -f "$tmp_f" "$dest" 2>/dev/null && return 0; fi
  rm -f "$tmp_f" 2>/dev/null || true; return 1
}
remove_if_zrg_generated_doc() {
  [[ -f "$1" && ! -L "$1" ]] || return 0
  if "$SYS_GREP" -Eq "$2" "$1" 2>/dev/null; then run rm -f "$1"; else echo "  -> note: leaving custom non-generated file $1 untouched"; fi
}
is_valid_backup_for_dest() {
  [[ -n "$2" && "$2" == /* && "$2" != *$'\n'* && "$2" != *$'\t'* && "$(dirname "$2")" == "$(dirname "$1")" ]] || return 1
  case "${2##*/}" in "${1##*/}.stock"|"${1##*/}.bak."[0-9]*) return 0 ;; *) return 1 ;; esac
}

manifest_op() {
  local op="$1" dest="$2" btarget="${3:-}" cb mf tmp_mf hit
  [[ "$op" == "drop" && "$DRY_RUN" -eq 1 ]] && return 0
  [[ "$op" == "record" ]] && emit_unique_dirs "$XDG_CFG" "$HOME/.config" || cfg_bases
  for cb in "${_UNIQ_DIRS[@]}"; do
    mf="$cb/zrg/backup_manifest.tsv"
    if [[ "$op" == "peek" ]]; then
      [[ -f "$mf" && ! -L "$mf" ]] || continue
      hit="$(ZRG_DEST="$dest" awk -F'\t' 'BEGIN{d=ENVIRON["ZRG_DEST"]} $1==d{v=$2} END{if(v!="")print v}' "$mf" 2>/dev/null || true)"
      [[ -z "$hit" ]] || { printf '%s' "$hit"; return 0; }
      continue
    fi
    if [[ "$op" == "record" ]]; then
      mkdir -p -m 0700 "$cb/zrg"
      [[ ! -L "$mf" && ! -d "$mf" && ( ! -e "$mf" || -f "$mf" ) ]] || { echo "  -> warn: skipping unsafe manifest path '$mf'" >&2; continue; }
    elif [[ ! -f "$mf" || -L "$mf" ]]; then continue; fi
    tmp_mf="$(mktemp "${mf}.tmp.XXXXXX")"
    [[ ! -f "$mf" ]] || ZRG_DEST="$dest" awk -F'\t' 'BEGIN{d=ENVIRON["ZRG_DEST"]} $1!=d' "$mf" > "$tmp_mf" 2>/dev/null || true
    [[ "$op" != "record" ]] || printf '%s\t%s\n' "$dest" "$btarget" >> "$tmp_mf"
    if [[ "$op" == "record" || -s "$tmp_mf" ]]; then chmod 0600 "$tmp_mf" 2>/dev/null || true; mv -f "$tmp_mf" "$mf"; else rm -f "$tmp_mf" "$mf"; fi
  done
}

same_file_or_link() {
  if [[ -L "$1" || -L "$2" ]]; then [[ -L "$1" && -L "$2" && "$(readlink "$1")" == "$(readlink "$2")" ]]
  else [[ -f "$1" && -f "$2" ]] && cmp -s "$1" "$2"; fi
}

backup_if_foreign() {
  local dest="$1" btarget suffix=1 ts
  [[ -L "$dest" || -f "$dest" ]] && ! is_zrg_managed_binary "$dest" || return 0
  # A vendor re-extracting what is already backed up must not add another copy.
  for btarget in "${dest}.stock" "${dest}.bak."[0-9]*; do
    same_file_or_link "$dest" "$btarget" || continue
    echo "  -> existing $dest matches $btarget; reusing that backup"
    if [[ "$DRY_RUN" -eq 1 ]]; then echo "[dry-run] rm -f $dest"; else rm -f "$dest"; manifest_op record "$dest" "$btarget"; fi
    return 0
  done
  btarget="${dest}.stock"
  if [[ -e "$btarget" || -L "$btarget" ]]; then
    ts="$(date +%Y%m%d%H%M%S)"; btarget="${dest}.bak.${ts}"
    while [[ -e "$btarget" || -L "$btarget" ]]; do btarget="${dest}.bak.${ts}.${suffix}"; suffix=$((suffix + 1)); done
  fi
  echo "  -> backing up existing $dest to $btarget"
  if [[ "$DRY_RUN" -eq 1 ]]; then echo "[dry-run] mv $dest $btarget"; else mv "$dest" "$btarget"; manifest_op record "$dest" "$btarget"; fi
}

restore_or_remove() {
  local dest="$1" recorded_bak
  # Below here $dest is missing or ours, so a backup never replaces a newer binary that a vendor's updater extracted.
  if [[ -e "$dest" || -L "$dest" ]] && ! is_zrg_managed_binary "$dest"; then echo "  -> note: leaving non-ZenGrep file $dest untouched"; manifest_op drop "$dest"; return 0; fi
  recorded_bak="$(manifest_op peek "$dest")"
  if [[ -n "$recorded_bak" ]] && ! is_valid_backup_for_dest "$dest" "$recorded_bak"; then
    echo "  -> warn: ignoring untrusted backup manifest path '$recorded_bak' for $dest" >&2; recorded_bak=""
  elif [[ -n "$recorded_bak" && -d "$recorded_bak" && ! -L "$recorded_bak" ]]; then
    echo "  -> warn: recorded backup '$recorded_bak' is a directory; skipping restore for $dest" >&2; recorded_bak=""
  fi
  if [[ -n "$recorded_bak" && ( -f "$recorded_bak" || -L "$recorded_bak" ) ]]; then
    echo "  -> restoring $recorded_bak -> $dest"; run mv -f "$recorded_bak" "$dest"; manifest_op drop "$dest"
  elif [[ ( -f "${dest}.stock" || -L "${dest}.stock" ) && ! -d "${dest}.stock" ]]; then
    echo "  -> restoring ${dest}.stock -> $dest"; run mv -f "${dest}.stock" "$dest"; manifest_op drop "$dest"
  elif is_zrg_managed_binary "$dest"; then
    [[ ! -e "$dest" && ! -L "$dest" ]] || { echo "  -> removing ZenGrep binary/shim $dest"; run rm -f "$dest"; }
    manifest_op drop "$dest"
  fi
}

link_or_copy_shim() {
  local src="$1" dest="$2" only_existing="${3:-0}"
  [[ "$only_existing" -eq 0 ]] || { [[ ( -f "$dest" || -L "$dest" ) && ! -d "$dest" ]] || return 0; }
  backup_if_foreign "$dest"
  if [[ -n "$EXE_EXT" ]]; then run cp -f "$src" "$dest"; else run ln -sfn "$src" "$dest"; fi
}
install_root_bin_copy() {
  local src="$1" dest="$2"
  backup_if_foreign "$dest"
  [[ ! -L "$dest" ]] || run rm -f "$dest"
  if [[ "${EUID:-$(id -u)}" -eq 0 ]]; then
    run install -o 0 -g 0 -m 0755 "$src" "$dest"
  else
    run install -m 0755 "$src" "$dest"
  fi
}
sync_shim_set() {
  local action="$1" dir="$2" ext="$3" only_existing="$4" gname
  for gname in rg grep egrep fgrep; do
    if [[ "$action" == "install" && ( "$MODE" == "full" || ( "$gname" == "rg" && "$MODE" == "rg-alias" ) ) ]]; then
      link_or_copy_shim "$dir/$([[ "$gname" == "rg" ]] && echo zrg || echo zrg-grep-shim)${EXE_EXT}" "$dir/${gname}${ext}" "$only_existing"
    elif [[ "$only_existing" -eq 0 || -e "$dir/${gname}${ext}" || -L "$dir/${gname}${ext}" || -e "$dir/${gname}${ext}.stock" ]]; then
      restore_or_remove "$dir/${gname}${ext}"
    fi
  done
}

claude_json_sync() {
  local op="$1" arg2="${2:-}" settings="$HOME/.claude/settings.json" state_file backup_file created_claude_dir=0
  backup_file="${settings}.zrg-bak"
  if [[ "$op" == "clean" ]]; then
    state_file="$arg2"
    [[ -f "$state_file" || -f "$backup_file" ]] && has_usable_python3 || return 0
    [[ "$DRY_RUN" -eq 0 ]] || { echo "[dry-run] clean ZenGrep PATH/telemetry keys from $settings"; return 0; }
  else
    local claude_dir="$HOME/.claude"; state_file="$CONFIG_DIR/claude_wiring_state.json"
    [[ ! -e "$claude_dir" && ! -L "$claude_dir" || -d "$claude_dir" ]] || { echo "  -> warn: $claude_dir exists and is not a directory; skipping Claude Code wiring" >&2; return 0; }
    if [[ ! -d "$claude_dir" ]]; then
      [[ "$arg2" -eq 1 ]] || return 0
      if [[ "$DRY_RUN" -eq 1 ]]; then echo "[dry-run] mkdir -p -m 0700 $claude_dir"; else mkdir -p -m 0700 "$claude_dir"; created_claude_dir=1; fi
    fi
    has_usable_python3 || { echo "  -> warn: python3 not found on PATH; skipping $settings update" >&2; return 0; }
    [[ "$DRY_RUN" -eq 0 ]] || { echo "  -> [dry-run] wire ZenGrep PATH & ZRG_TELEMETRY in $settings"; return 0; }
  fi
  ZRG_PREFIX="$PREFIX" ZRG_EXE_EXT="$EXE_EXT" ZRG_MODE="$MODE" ZRG_TELEM="$TELEMETRY" \
    ZRG_TELEM_EXPLICIT="$TELEMETRY_EXPLICIT" ZRG_CREATED_DIR="$created_claude_dir" \
    python3 - "$op" "$settings" "$state_file" "$backup_file" <<'PY'
from contextlib import suppress
import json, os, shutil, stat, sys, tempfile
op, p, state_p, backup_p = sys.argv[1:5]
prefix, claude_dir = os.environ["ZRG_PREFIX"], os.path.dirname(os.path.abspath(p))
ENV_KEYS = (("ZRG_TELEMETRY", "had_prior_telemetry", "prior_telemetry"),
            ("USE_BUILTIN_RIPGREP", "had_prior_use_builtin_rg", "prior_use_builtin_rg"),
            ("CURSOR_RIPGREP_PATH", "had_prior_cursor_rg_path", "prior_cursor_rg_path"))
def warn_exit(msg): print(f"  -> warn: {msg}", file=sys.stderr); sys.exit(0)
def is_reg(ps):
    try: lst = os.lstat(ps)
    except OSError: return True
    try: return stat.S_ISREG(os.stat(ps).st_mode if stat.S_ISLNK(lst.st_mode) else lst.st_mode)
    except OSError: return False
def cleanup(st_obj=None):
    for fp in (state_p, backup_p):
        if os.path.isfile(fp) or os.path.islink(fp):
            with suppress(OSError): os.unlink(fp)
    if st_obj and st_obj.get("created_dir"):
        with suppress(OSError): os.rmdir(claude_dir)
def write_atomic(target_p, obj):
    wt = os.path.realpath(target_p) if os.path.islink(target_p) else target_p
    est = os.stat(wt) if os.path.exists(wt) else None
    if est is not None and est.st_nlink > 1:
        with open(wt, "w", encoding="utf-8") as f: json.dump(obj, f, indent=2); f.write("\n")
        return
    fd, tmp_p = tempfile.mkstemp(prefix=".settings.zrg.", dir=os.path.dirname(os.path.abspath(wt)))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f: json.dump(obj, f, indent=2); f.write("\n")
        os.chmod(tmp_p, stat.S_IMODE(est.st_mode) if est else 0o600); os.replace(tmp_p, wt)
    except BaseException:
        with suppress(OSError): os.unlink(tmp_p)
        raise
st, st_exists = {}, os.path.isfile(state_p) and not os.path.islink(state_p)
if st_exists and os.path.getsize(state_p) > 0:
    with suppress(Exception), open(state_p, encoding="utf-8") as sf: st = json.load(sf)
elif op == "clean" and os.path.isfile(backup_p) and not os.path.islink(backup_p):
    with suppress(Exception), open(backup_p, encoding="utf-8") as bf:
        if isinstance(be := (json.load(bf) or {}).get("env"), dict):
            st = {k: v for ek, hk, pk in ENV_KEYS for k, v in ((hk, ek in be), (pk, be.get(ek)))}
if op == "clean" and not os.path.exists(p) and not os.path.islink(p): cleanup(st); sys.exit(0)
if os.path.islink(p) and not os.path.exists(p): warn_exit(f"{p} is a dangling symlink; leaving untouched")
had_existing, data = os.path.exists(p), {}
if had_existing:
    if not is_reg(p): warn_exit(f"{p} is not a regular file; leaving untouched")
    try:
        with open(p, encoding="utf-8") as f: data = json.load(f)
    except Exception: warn_exit(f"{p} is not valid JSON; leaving untouched")
    if not isinstance(data, dict): warn_exit(f"{p} root is not a JSON object; leaving untouched")
if op == "clean":
    env, changed, sep = data.get("env"), False, os.pathsep
    if isinstance(env, dict):
        for ek, hk, pk in ENV_KEYS:
            if ek != "ZRG_TELEMETRY" and hk not in st: continue
            if st.get(hk):
                if env.get(ek) != st.get(pk): env[ek] = st.get(pk); changed = True
            elif ek in env: del env[ek]; changed = True
        if st.get("created_path") and "PATH" in env:
            del env["PATH"]; changed = True
        elif isinstance(env.get("PATH"), str) and (st.get("added_prefix", st_exists) or st.get("added_prefixes")):
            rem = {prefix} | {rp for rp in (st.get("added_prefixes") or []) if isinstance(rp, str) and rp}
            parts = [x for x in env["PATH"].split(sep) if x and x not in rem]
            if not parts: del env["PATH"]; changed = True
            elif sep.join(parts) != env["PATH"]: env["PATH"] = sep.join(parts); changed = True
        if not env and "env" in data: del data["env"]; changed = True
    if st.get("created_file") and not data and not os.path.islink(p):
        with suppress(OSError): os.unlink(p)
        cleanup(st); sys.exit(0)
    if changed:
        try: write_atomic(p, data)
        except Exception as exc: warn_exit(f"failed to clean {p}: {exc}; preserving backup/state")
    cleanup()
else:
    env = data.setdefault("env", {}) if data.get("env") is None else data.get("env")
    if not isinstance(env, dict): warn_exit(f"{p} 'env' is not a JSON object; leaving file untouched")
    priors = {ek: (st[hk] if hk in st else (ek in env), st.get(pk) if hk in st else env.get(ek)) for ek, hk, pk in ENV_KEYS}
    if had_existing and not st_exists and not os.path.exists(backup_p):
        with suppress(OSError): shutil.copy2(p, backup_p)
    prev_pfxs = [x for x in st.get("added_prefixes", []) if isinstance(x, str) and x]
    added_pfx = bool(st.get("added_prefix", False))
    created_path = bool(st.get("created_path", False))
    sep, exe_ext = os.pathsep, os.environ.get("ZRG_EXE_EXT", "")
    want_rg_wire = os.environ.get("ZRG_MODE", "side-by-side") in ("rg-alias", "full")
    want_full = os.environ.get("ZRG_MODE", "side-by-side") == "full"
    if isinstance(env.get("PATH"), str) and env["PATH"].strip():
        parts = [x for x in env["PATH"].split(sep) if x and x != prefix and x not in prev_pfxs]
        parts.insert(0, prefix); added_pfx = True
        if prefix not in prev_pfxs: prev_pfxs.append(prefix)
        env["PATH"] = sep.join(parts)
    elif want_rg_wire:
        zrg_real = os.path.realpath(os.path.join(prefix, f"zrg{exe_ext}"))
        shim_real = os.path.realpath(os.path.join(prefix, f"zrg-grep-shim{exe_ext}"))
        rg_hit, grep_hit = shutil.which("rg"), shutil.which("grep")
        rg_ok = bool(rg_hit and os.path.realpath(rg_hit) == zrg_real)
        grep_ok = (not want_full) or bool(grep_hit and os.path.realpath(grep_hit) == shim_real)
        if not (rg_ok and grep_ok):
            base_path = os.environ.get("PATH") or (r"C:\Windows\System32;C:\Windows" if os.name == "nt" else "/usr/local/bin:/usr/bin:/bin")
            parts = [prefix] + [x for x in base_path.split(sep) if x and x != prefix]
            env["PATH"] = sep.join(parts); added_pfx = True; created_path = True
            if prefix not in prev_pfxs: prev_pfxs.append(prefix)
    if os.environ.get("ZRG_TELEM_EXPLICIT") == "1": env["ZRG_TELEMETRY"] = "1" if os.environ["ZRG_TELEM"] == "on" else "0"
    elif not priors["ZRG_TELEMETRY"][0]: env.pop("ZRG_TELEMETRY", None)
    if want_rg_wire:
        env["USE_BUILTIN_RIPGREP"], env["CURSOR_RIPGREP_PATH"] = "0", f"{prefix}/zrg{exe_ext}"
    else:
        for ek, hk, _ in ENV_KEYS[1:]:
            if priors[ek][0]: env[ek] = priors[ek][1]
            elif hk in st: env.pop(ek, None)
    try:
        write_atomic(p, data); os.makedirs(os.path.dirname(state_p), mode=0o700, exist_ok=True)
        if not os.path.islink(state_p) and is_reg(state_p):
            so = {"created_file": st.get("created_file", not had_existing), "created_dir": st.get("created_dir", os.environ.get("ZRG_CREATED_DIR") == "1"),
                  "created_path": created_path, "added_prefix": added_pfx, "added_prefixes": prev_pfxs,
                  **{k: v for ek, hk, pk in ENV_KEYS for k, v in zip((hk, pk), priors[ek])}}
            with open(state_p, "w", encoding="utf-8") as sf: json.dump(so, sf); sf.write("\n")
        print(f"  -> wired ZenGrep PATH & ZRG_TELEMETRY in {p}")
    except Exception as exc: print(f"  -> warn: failed to update {p}: {exc}", file=sys.stderr)
PY
}

# Appends to the caller's `cands` the private `rg` of every npm-installed Codex CLI: for each `codex` on PATH,
# whatever sits in a `node_modules` above its real location.
add_npm_codex_rgs() {
  local cli link dir _hops
  while IFS= read -r cli; do
    [[ "$cli" == /* ]] || continue
    _hops=0
    while [[ -L "$cli" && "$_hops" -lt 40 ]]; do
      link="$(readlink "$cli")" || break
      [[ "$link" == /* ]] || link="$(dirname "$cli")/$link"
      cli="$link"
      _hops=$((_hops + 1))
    done
    [[ ! -L "$cli" ]] || continue
    dir="$(cd "$(dirname "$cli")" 2>/dev/null && pwd -P)" || continue
    while [[ "$dir" == /?* ]]; do
      cands+=("$dir/node_modules/@openai"/codex-*/vendor/*/codex-path/"rg${EXE_EXT}"); dir="${dir%/*}"
    done
  done < <(type -aP codex 2>/dev/null || true)
}

sync_agent_rgs() {
  local action="$1" target_agent="$2" _seen=":" cand db cb _base; local -a cands=()
  if [[ "$target_agent" == "codex" || "$target_agent" == "all" ]]; then
    cands+=("$HOME/.codex/bin/rg${EXE_EXT}" "$HOME/.codex/packages"/*/releases/*/codex-path/"rg${EXE_EXT}")
    cands+=("$HOME/.local/lib/node_modules/@openai/codex/node_modules/@openai"/codex-*/vendor/*/codex-path/"rg${EXE_EXT}")
    add_npm_codex_rgs
  fi
  if [[ "$target_agent" == "cursor" || "$target_agent" == "all" ]]; then
    data_bases; for db in "${_UNIQ_DIRS[@]}"; do cands+=("$db/cursor-agent/versions"/*/"rg${EXE_EXT}"); done
    cfg_bases;  for cb in "${_UNIQ_DIRS[@]}"; do cands+=("$cb/Cursor/User/globalStorage/anysphere.cursor-agent-worker/agent-cli/.local/share/cursor-agent/versions"/*/"rg${EXE_EXT}"); done
    cands+=("$HOME/Library/Application Support/Cursor/User/globalStorage/anysphere.cursor-agent-worker/agent-cli/.local/share/cursor-agent/versions"/*/"rg${EXE_EXT}")
    cands+=("$HOME/AppData/Roaming/Cursor/User/globalStorage/anysphere.cursor-agent-worker/agent-cli/.local/share/cursor-agent/versions"/*/"rg${EXE_EXT}")
    if [[ -n "${LOCALAPPDATA:-}" ]]; then
      cands+=("$LOCALAPPDATA/cursor-agent/versions"/*/"rg${EXE_EXT}")
      cands+=("$LOCALAPPDATA/Programs/cursor/resources/app/node_modules/@vscode/ripgrep/bin/rg${EXE_EXT}")
      cands+=("$LOCALAPPDATA/Programs/cursor/resources/app/node_modules.asar.unpacked/@vscode/ripgrep/bin/rg${EXE_EXT}")
    fi
  fi
  if [[ "$target_agent" == "antigravity" || "$target_agent" == "all" ]]; then
    cands+=("$HOME/.local/opt/"[Aa]ntigravity*/resources/{app,app.asar.unpacked}/node_modules/@vscode/ripgrep/bin/"rg${EXE_EXT}")
  fi
  [[ "$target_agent" != "grok" && "$target_agent" != "all" ]] || cands+=("$HOME/.grok/vendor"/rg-* "$HOME/.grok/vendor/rg${EXE_EXT}")
  if [[ "$target_agent" == "opencode" || "$target_agent" == "all" ]]; then
    data_bases; for db in "${_UNIQ_DIRS[@]}"; do cands+=("$db/opencode/bin/rg${EXE_EXT}"); done
  fi
  for cand in "${cands[@]+"${cands[@]}"}"; do
    _base="${cand##*/}"
    case "$_base" in *.sha256|*.SHA256|*.sha512|*.SHA512|*.sig|*.asc|*.json|*.JSON|*.txt|*.TXT|*.md|*.MD|*.toml|*.yaml|*.yml|*.tar|*.gz|*.tgz|*.xz|*.zst|*.zip|*.ZIP|*.bz2|*.old|*.orig|*.pdb|*.PDB|*.dwp) continue ;; esac
    [[ -n "$cand" && "$_base" != *.stock && "$_base" != *.bak.* && "$_base" != *.zrg-link.* && "$_base" != *.zrg-bin.* && "$_base" != *.tmp.* && "$cand" != *'*'* && "$_seen" != *":$cand:"* ]] || continue
    _seen="${_seen}${cand}:"
    if [[ ! -w "${cand%/*}" ]]; then
      # A system-wide npm install belongs to root: skip it rather than abort halfway through.
      [[ "$action" != "wire" || ! -e "$cand" ]] || echo "  -> note: ${cand%/*} is not writable; leaving $cand untouched"
      continue
    fi
    if [[ "$action" == "wire" ]]; then
      [[ ( -f "$cand" || -L "$cand" ) && ! -d "$cand" ]] || continue
      link_or_copy_shim "$PREFIX/zrg${EXE_EXT}" "$cand" 0
      echo "  -> wired bundled $target_agent rg override ($cand -> $PREFIX/zrg${EXE_EXT})"
    elif [[ -e "$cand" || -L "$cand" || -e "${cand}.stock" || -L "${cand}.stock" ]]; then restore_or_remove "$cand"; fi
  done
}
stop_managed_watchers() {
  [[ "$DRY_RUN" -eq 0 && -x "$PREFIX/zrg${EXE_EXT}" ]] && is_zrg_managed_binary "$PREFIX/zrg${EXE_EXT}" || return 0
  "$PREFIX/zrg${EXE_EXT}" --zrg-watch-internal --stop-all >/dev/null 2>&1 || true
}

ZRG_RC_BEGIN="# >>> ZenGrep (zrg) PATH >>>"
ZRG_RC_END="# <<< ZenGrep (zrg) PATH <<<"
SYS_LOCAL_BIN="${ZRG_SYS_LOCAL_BIN:-/usr/local/bin}"
is_root_install() { [[ "${EUID:-$(id -u)}" -eq 0 || "${ZRG_ASSUME_ROOT:-0}" == "1" ]]; }

noninteractive_rc_covers_prefix() {
  local sh_bin="$1" rc_file="$2" out_p="" first_rg="" first_grep="" d
  [[ "$DRY_RUN" -eq 0 ]] || return 1
  command -v "$sh_bin" >/dev/null 2>&1 || return 1
  mkdir -p -m 0700 "$SCRATCH_DIR" 2>/dev/null || return 1
  local _rc_probe _rc_out _cpid _ticks=0; local -a _sh_args=()
  _rc_probe="$(mktemp "$SCRATCH_DIR/.zrg-rc-probe.XXXXXX" 2>/dev/null)" || return 1
  _rc_out="$(mktemp "$SCRATCH_DIR/.zrg-rc-out.XXXXXX" 2>/dev/null)" || { rm -f "$_rc_probe"; return 1; }
  if [[ -f "$rc_file" ]]; then
    LC_ALL=C awk '
      /^# >>> (zenfind-path|ZenFind \(zf\) PATH) >>>\r?$/ { skip = 1; next }
      /^# <<< (zenfind-path|ZenFind \(zf\) PATH) <<<\r?$/ { skip = 0; next }
      !skip { print }
    ' "$rc_file" > "$_rc_probe" 2>/dev/null || cp -f "$rc_file" "$_rc_probe" 2>/dev/null || true
  else
    rm -f "$_rc_probe"
  fi
  if [[ "$sh_bin" == "bash" ]]; then _sh_args=(--noprofile --norc -c); else _sh_args=(-f -c); fi
  if command -v timeout >/dev/null 2>&1; then
    local _t_rc=0
    timeout -k 0.2 1.5s env -i HOME="$HOME" PATH="/usr/local/bin:/usr/bin:/bin" "$sh_bin" "${_sh_args[@]}" \
      '[ ! -f "$1" ] || . "$1" >/dev/null 2>&1 || true; printf "%s" "$PATH" > "$2"' \
      _ "$_rc_probe" "$_rc_out" </dev/null >/dev/null 2>&1 || _t_rc=$?
    if [[ "$_t_rc" -ne 0 ]]; then
      rm -f "$_rc_probe" "$_rc_out"
      if [[ "$_t_rc" -eq 124 || "$_t_rc" -eq 137 ]]; then
        echo "  -> warn: $rc_file probe timed out after 1.5s" >&2
      fi
      return 1
    fi
  else
    env -i HOME="$HOME" PATH="/usr/local/bin:/usr/bin:/bin" "$sh_bin" "${_sh_args[@]}" \
      '[ ! -f "$1" ] || . "$1" >/dev/null 2>&1 || true; printf "%s" "$PATH" > "$2"' \
      _ "$_rc_probe" "$_rc_out" </dev/null >/dev/null 2>&1 &
    _cpid=$!
    while kill -0 "$_cpid" 2>/dev/null; do
      if [[ "$_ticks" -ge 15 ]]; then
        pkill -KILL -P "$_cpid" 2>/dev/null || true
        kill -TERM "$_cpid" 2>/dev/null || true
        kill -KILL "$_cpid" 2>/dev/null || true
        wait "$_cpid" 2>/dev/null || true
        rm -f "$_rc_probe" "$_rc_out"
        echo "  -> warn: $rc_file probe timed out after 1.5s" >&2
        return 1
      fi
      sleep 0.1 2>/dev/null || { sleep 1; _ticks=$((_ticks + 9)); }
      _ticks=$((_ticks + 1))
    done
    wait "$_cpid" 2>/dev/null || true
  fi
  out_p="$(cat "$_rc_out" 2>/dev/null || true)"
  rm -f "$_rc_probe" "$_rc_out"
  case "$out_p" in "$PREFIX"|"$PREFIX:"*) return 0 ;; esac
  IFS=':' read -r -a _pdirs <<< "$out_p"
  for d in "${_pdirs[@]+"${_pdirs[@]}"}"; do
    [[ -n "$d" ]] || continue
    [[ -n "$first_rg" || ! -x "$d/rg" ]] || first_rg="$d/rg"
    [[ -n "$first_grep" || ! -x "$d/grep" ]] || first_grep="$d/grep"
  done
  [[ -n "$first_rg" ]] && is_zrg_managed_binary "$first_rg" || return 1
  [[ "$MODE" != "full" ]] || { [[ -n "$first_grep" ]] && is_zrg_managed_binary "$first_grep"; }
}

sync_rc_path_block() {
  local op="$1" rc_file="$2" state_file="$3"
  [[ "$PREFIX" != *'"'* && "$PREFIX" != *'$'* && "$PREFIX" != *'`'* && "$PREFIX" != *'\'* ]] || return 0
  if [[ "$op" == "clean" ]]; then
    [[ -f "$rc_file" || -L "$rc_file" ]] || return 0
  fi
  [[ ! -d "$rc_file" ]] || return 0
  [[ ! -L "$rc_file" || -e "$rc_file" ]] || return 0
  if [[ "$DRY_RUN" -eq 1 ]]; then
    echo "  -> [dry-run] $op ZenGrep PATH block in $rc_file"
    return 0
  fi
  if has_usable_python3; then
    ZRG_PFX="$PREFIX" ZRG_B="$ZRG_RC_BEGIN" ZRG_E="$ZRG_RC_END" \
      python3 - "$op" "$rc_file" "$state_file" <<'PY'
import os, stat, sys, tempfile
op, rc_p, st_p = sys.argv[1:4]
pfx, b_mkr, e_mkr = os.environ["ZRG_PFX"], os.environ["ZRG_B"], os.environ["ZRG_E"]
had = os.path.exists(rc_p)
if op == "clean" and not had: sys.exit(0)
wt = os.path.realpath(rc_p) if os.path.islink(rc_p) else rc_p
raw = open(wt, encoding="utf-8", errors="surrogateescape").read() if had else ""
if had and op == "wire":
    try: raw.encode("utf-8")
    except UnicodeEncodeError: print(f"  -> warn: {rc_p} contains non-UTF-8 bytes; preserving raw bytes", file=sys.stderr)
stripped = raw
bi, ei = raw.find(b_mkr), raw.find(e_mkr)
if 0 <= bi < ei:
    after = ei + len(e_mkr)
    if raw[after:].startswith("\r\n"): after += 2
    elif raw[after:].startswith("\n"): after += 1
    stripped = raw[:bi] + raw[after:]
created_Map = {}
if st_p and os.path.isfile(st_p) and not os.path.islink(st_p):
    for ln in open(st_p, encoding="utf-8", errors="replace"):
        ps = ln.rstrip("\r\n").split("\t")
        if len(ps) >= 2: created_Map[ps[0]] = ps[1]
if op == "clean":
    if stripped == raw: sys.exit(0)
    if not stripped.strip() and created_Map.get(rc_p) == "1" and not os.path.islink(rc_p):
        try: os.unlink(rc_p)
        except OSError: pass
        sys.exit(0)
    new_txt = stripped
else:
    blk = f'{b_mkr}\ncase "${{PATH:-}}" in "{pfx}"|"{pfx}:"*) ;; *) export PATH="{pfx}${{PATH:+:$PATH}}" ;; esac\n{e_mkr}\n'
    if stripped.startswith("#!") and "\n" in stripped:
        nl = stripped.index("\n")
        new_txt = stripped[:nl + 1] + blk + stripped[nl + 1:]
    else:
        new_txt = blk + stripped
    if new_txt == raw: sys.exit(0)
est = os.stat(wt) if had else None
if est is not None and est.st_nlink > 1:
    with open(wt, "w", encoding="utf-8", errors="surrogateescape") as f: f.write(new_txt)
else:
    fd, tp = tempfile.mkstemp(prefix=".rc.zrg.", dir=os.path.dirname(os.path.abspath(wt)))
    try:
        with os.fdopen(fd, "w", encoding="utf-8", errors="surrogateescape") as f: f.write(new_txt)
        os.chmod(tp, stat.S_IMODE(est.st_mode) if est else 0o644); os.replace(tp, wt)
    except BaseException:
        try: os.unlink(tp)
        except OSError: pass
        raise
if op == "wire" and st_p and rc_p not in created_Map:
    os.makedirs(os.path.dirname(st_p), mode=0o700, exist_ok=True)
    with open(st_p, "a", encoding="utf-8") as sf: sf.write(f"{rc_p}\t{'0' if had else '1'}\n")
print(f"  -> {'wired' if op == 'wire' else 'cleaned'} non-interactive PATH in {rc_p}")
PY
    return 0
  fi
  local _had=0 _wt="$rc_file" _tmp
  [[ ! -e "$rc_file" ]] || _had=1
  if [[ "$op" == "clean" && "$_had" -eq 0 ]]; then return 0; fi
  [[ ! -L "$rc_file" ]] || _wt="$(realpath "$rc_file" 2>/dev/null || printf '%s' "$rc_file")"
  if [[ "$op" == "wire" && "$_had" -eq 1 ]] && command -v iconv >/dev/null 2>&1; then
    iconv -f UTF-8 -t UTF-8 "$_wt" >/dev/null 2>&1 || echo "  -> warn: $rc_file contains non-UTF-8 bytes; preserving raw bytes" >&2
  fi
  _tmp="$(mktemp "$(dirname "$_wt")/.${_wt##*/}.zrg.XXXXXX" 2>/dev/null)" || return 0
  if [[ "$op" == "clean" ]]; then
    LC_ALL=C ZRG_B="$ZRG_RC_BEGIN" ZRG_E="$ZRG_RC_END" awk '
      $0 == ENVIRON["ZRG_B"] { skip = 1; next }
      $0 == ENVIRON["ZRG_E"] { skip = 0; next }
      !skip { print }
    ' "$_wt" > "$_tmp" 2>/dev/null || { rm -f "$_tmp"; return 0; }
    if cmp -s "$_tmp" "$_wt" 2>/dev/null; then rm -f "$_tmp"; return 0; fi
  else
    {
      printf '%s\ncase "${PATH:-}" in "%s"|"%s:"*) ;; *) export PATH="%s${PATH:+:$PATH}" ;; esac\n%s\n' "$ZRG_RC_BEGIN" "$PREFIX" "$PREFIX" "$PREFIX" "$ZRG_RC_END"
      if [[ "$_had" -eq 1 ]]; then
        LC_ALL=C ZRG_B="$ZRG_RC_BEGIN" ZRG_E="$ZRG_RC_END" awk '
          $0 == ENVIRON["ZRG_B"] { skip = 1; next }
          $0 == ENVIRON["ZRG_E"] { skip = 0; next }
          !skip { print }
        ' "$_wt"
      fi
    } > "$_tmp" 2>/dev/null || { rm -f "$_tmp"; return 0; }
    if [[ "$_had" -eq 1 ]] && cmp -s "$_tmp" "$_wt" 2>/dev/null; then rm -f "$_tmp"; return 0; fi
  fi
  if [[ "$_had" -eq 1 ]]; then
    local _orig_mode=""
    _orig_mode="$(stat -c '%a' "$_wt" 2>/dev/null || stat -f '%Lp' "$_wt" 2>/dev/null || true)"
    if [[ "$_orig_mode" =~ ^[0-7]{3,4}$ ]]; then chmod "$_orig_mode" "$_tmp" 2>/dev/null || true
    else chmod 0644 "$_tmp" 2>/dev/null || true; fi
  else
    chmod 0644 "$_tmp" 2>/dev/null || true
  fi
  mv -f "$_tmp" "$_wt" 2>/dev/null || rm -f "$_tmp"
}

sync_shell_and_sys_paths() {
  local action="$1" st_f="$CONFIG_DIR/shell_path_state.tsv" slb_f="$CONFIG_DIR/sys_local_bin_wired"
  local path_env_f="$XDG_CFG/environment.d/10-zengrep-path.conf"
  local path_env_sig='^# Prepend ZenGrep bin directory'
  local path_env_val="PATH=${PREFIX}:\${PATH:-/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin}"
  if [[ "$action" == "wire" && -z "$EXE_EXT" ]]; then
    if is_root_install && [[ -d "$SYS_LOCAL_BIN" && -w "$SYS_LOCAL_BIN" && "$SYS_LOCAL_BIN" != "$PREFIX" ]] && [[ "$MODE" == "full" || "$MODE" == "rg-alias" ]]; then
      install_root_bin_copy "$PREFIX/zrg" "$SYS_LOCAL_BIN/zrg"
      [[ ! -x "$PREFIX/zrg-grep-shim" && "$DRY_RUN" -eq 0 ]] || install_root_bin_copy "$PREFIX/zrg-grep-shim" "$SYS_LOCAL_BIN/zrg-grep-shim"
      sync_shim_set install "$SYS_LOCAL_BIN" "" 0
      [[ "$DRY_RUN" -eq 1 ]] || { mkdir -p -m 0700 "$CONFIG_DIR"; printf '%s\n' "$SYS_LOCAL_BIN" | write_safe_file 0600 "$slb_f" || true; }
      echo "  -> wired system SSH PATH shims in $SYS_LOCAL_BIN"
    elif [[ -f "$slb_f" ]]; then
      local old_slb; old_slb="$(cat "$slb_f" 2>/dev/null || true)"
      if [[ -n "$old_slb" && -d "$old_slb" && "$old_slb" != "$PREFIX" ]]; then
        sync_shim_set restore "$old_slb" "" 0; restore_or_remove "$old_slb/zrg-grep-shim"; restore_or_remove "$old_slb/zrg"
      fi
      [[ "$DRY_RUN" -eq 1 ]] || rm -f "$slb_f"
    fi
    if [[ "$MODE" == "full" || "$AGENTS" != "none" ]]; then
      if [[ "$PREFIX" != "/usr/bin" && "$PREFIX" != "/bin" ]]; then
        if [[ "$DRY_RUN" -eq 1 ]]; then echo "  -> [dry-run] write $path_env_val -> $path_env_f"
        elif [[ ! -e "$path_env_f" && ! -L "$path_env_f" ]] || { [[ -f "$path_env_f" && ! -L "$path_env_f" ]] && "$SYS_GREP" -Eq "$path_env_sig" "$path_env_f" 2>/dev/null; }; then
          mkdir -p "$(dirname "$path_env_f")" 2>/dev/null && printf '# Prepend ZenGrep bin directory for non-interactive user services and agents\n%s\n' "$path_env_val" | write_safe_file 0644 "$path_env_f" || true
        fi
      fi
      noninteractive_rc_covers_prefix bash "$HOME/.bashrc" || sync_rc_path_block wire "$HOME/.bashrc" "$st_f"
      if command -v zsh >/dev/null 2>&1 || [[ -f "$HOME/.zshenv" || -f "$HOME/.zshrc" ]]; then
        noninteractive_rc_covers_prefix zsh "$HOME/.zshenv" || sync_rc_path_block wire "$HOME/.zshenv" "$st_f"
      fi
    else
      remove_if_zrg_generated_doc "$path_env_f" "$path_env_sig"
      sync_rc_path_block clean "$HOME/.bashrc" "$st_f"
      sync_rc_path_block clean "$HOME/.zshenv" "$st_f"
      [[ "$DRY_RUN" -eq 1 ]] || rm -f "$st_f"
    fi
  fi
}

if [[ "$DO_UNINSTALL" -eq 1 ]]; then
  echo "Uninstalling ZenGrep from $PREFIX ..."; stop_managed_watchers
  if [[ "$DRY_RUN" -eq 1 ]]; then
    echo "[dry-run] $PREFIX/zrg${EXE_EXT} --unwire-agents"
  elif [[ -x "$PREFIX/zrg${EXE_EXT}" ]] && is_zrg_managed_binary "$PREFIX/zrg${EXE_EXT}"; then
    "$PREFIX/zrg${EXE_EXT}" --unwire-agents </dev/null >/dev/null 2>&1 || true
  fi
  [[ ! -f "$HOME_ANCHOR_STATE" ]] || { RECORDED_XDG_CFG="$(cat "$HOME_ANCHOR_STATE" 2>/dev/null || true)"; run rm -f "$HOME_ANCHOR_STATE"; }
  [[ ! -f "$HOME_DATA_ANCHOR_STATE" ]] || { RECORDED_XDG_DATA="$(cat "$HOME_DATA_ANCHOR_STATE" 2>/dev/null || true)"; run rm -f "$HOME_DATA_ANCHOR_STATE"; }
  sync_agent_rgs restore all
  cfg_bases
  for _cb in "${_UNIQ_DIRS[@]}"; do
    _mf="$_cb/zrg/backup_manifest.tsv"; [[ -f "$_mf" && ! -L "$_mf" ]] || continue
    while IFS=$'\t' read -r _mf_dest _mf_bak; do [[ -z "$_mf_dest" || "$_mf_dest" == "$PREFIX/"* ]] || restore_or_remove "$_mf_dest"; done < "$_mf"
  done
  sync_shim_set restore "$PREFIX" "" 0; [[ -z "$EXE_EXT" ]] || sync_shim_set restore "$PREFIX" "$EXE_EXT" 0
  for name in zrg zrg-grep-shim; do restore_or_remove "$PREFIX/$name"; [[ -z "$EXE_EXT" ]] || restore_or_remove "$PREFIX/${name}${EXE_EXT}"; done
  [[ ! -e "$PREFIX/grep-shim" || -d "$PREFIX/grep-shim" ]] || ! is_zrg_managed_binary "$PREFIX/grep-shim" || run rm -f "$PREFIX/grep-shim"
  for _spec in "${DOC_SPECS[@]}"; do
    IFS=';' read -r _sub _targets _sig <<< "$_spec"; IFS=',' read -r -a _tlist <<< "$_targets"
    for _tgt in "${_tlist[@]}"; do
      _scope="${_tgt%%:*}"; _rel="${_tgt#*:}"
      case "$_scope" in
        share) remove_if_zrg_generated_doc "$SHARE_DIR/$_rel" "$_sig" ;;
        xdg_cfg) cfg_bases; for _cb in "${_UNIQ_DIRS[@]}"; do remove_if_zrg_generated_doc "$_cb/$_rel" "$_sig"; done ;;
        xdg_data) data_bases; for _db in "$SHARE_DIR" "${_UNIQ_DIRS[@]}"; do remove_if_zrg_generated_doc "$_db/$_rel" "$_sig"; done ;;
      esac
    done
  done
  [[ ! -L "$SHARE_DIR/man/man1/rg.1" || "$(readlink "$SHARE_DIR/man/man1/rg.1" || true)" != "zrg.1" ]] || run rm -f "$SHARE_DIR/man/man1/rg.1"
  [[ ! -L "$SHARE_DIR/zsh/site-functions/_rg" || "$(readlink "$SHARE_DIR/zsh/site-functions/_rg" || true)" != "_zrg" ]] || run rm -f "$SHARE_DIR/zsh/site-functions/_rg"
  remove_if_zrg_generated_doc "$SHARE_DIR/fish/vendor_completions.d/rg.fish" "$FISH_RG_WRAP_SIG"
  data_bases
  for _db in "$SHARE_DIR" "${_UNIQ_DIRS[@]}"; do
    [[ ! -L "$_db/bash-completion/completions/rg" || "$(readlink "$_db/bash-completion/completions/rg" || true)" != "zrg" ]] || run rm -f "$_db/bash-completion/completions/rg"
  done
  if [[ -d "$HOME/Library/Application Support/nushell" ]]; then
    remove_if_zrg_generated_doc "$HOME/Library/Application Support/nushell/autoload/zrg.nu" '^def "nu-complete (zrg|rg) '
    remove_if_zrg_generated_doc "$HOME/Library/Application Support/nushell/completions-zrg.nu" '^def "nu-complete (zrg|rg) '
    [[ "$DRY_RUN" -eq 1 ]] || rmdir "$HOME/Library/Application Support/nushell/autoload" 2>/dev/null || true
  fi
  for _sroot in .agents .grok .claude .codex .cursor; do
    _sdir="$HOME/$_sroot/skills/zengrep"
    if [[ -f "$_sdir/SKILL.md.zrg-bak" && ! -L "$_sdir/SKILL.md.zrg-bak" && ! -L "$_sdir" ]]; then
      run mv -f "$_sdir/SKILL.md.zrg-bak" "$_sdir/SKILL.md"
    else
      remove_if_zrg_generated_doc "$_sdir/SKILL.md" '^name: zengrep$'
      rmdir "$_sdir" "$HOME/$_sroot/skills" 2>/dev/null || true
      [[ "$_sroot" != ".agents" ]] || rmdir "$HOME/.agents" 2>/dev/null || true
    fi
  done
  cfg_bases
  for cfg_base in "${_UNIQ_DIRS[@]}"; do
    if [[ -f "$cfg_base/zrg/sys_local_bin_wired" ]]; then
      _slb="$(cat "$cfg_base/zrg/sys_local_bin_wired" 2>/dev/null || true)"
      if [[ -n "$_slb" && -d "$_slb" && "$_slb" != "$PREFIX" ]]; then
        sync_shim_set restore "$_slb" "" 0; restore_or_remove "$_slb/zrg-grep-shim"; restore_or_remove "$_slb/zrg"
      fi
      run rm -f "$cfg_base/zrg/sys_local_bin_wired"
    fi
    sync_rc_path_block clean "$HOME/.bashrc" "$cfg_base/zrg/shell_path_state.tsv"
    sync_rc_path_block clean "$HOME/.zshenv" "$cfg_base/zrg/shell_path_state.tsv"
    if [[ -f "$cfg_base/zrg/shell_path_state.tsv" && ! -L "$cfg_base/zrg/shell_path_state.tsv" ]]; then
      while IFS=$'\t' read -r _rc_p _rc_c; do [[ -z "$_rc_p" ]] || sync_rc_path_block clean "$_rc_p" "$cfg_base/zrg/shell_path_state.tsv"; done < "$cfg_base/zrg/shell_path_state.tsv"
      run rm -f "$cfg_base/zrg/shell_path_state.tsv"
    fi
    remove_if_zrg_generated_doc "$cfg_base/fish/completions/rg.fish" "$FISH_RG_WRAP_SIG"
    remove_if_zrg_generated_doc "$cfg_base/nushell/completions-zrg.nu" '^def "nu-complete (zrg|rg) '
    for zrg_state_f in "$cfg_base/zrg/telemetry" "$cfg_base/zrg/autoupdate" "$cfg_base/zrg/install_xdg_base" "$cfg_base/zrg/install_xdg_data_base"; do [[ ! -f "$zrg_state_f" ]] || run rm -f "$zrg_state_f"; done
    [[ ! -f "$cfg_base/zrg/backup_manifest.tsv" || -s "$cfg_base/zrg/backup_manifest.tsv" ]] || run rm -f "$cfg_base/zrg/backup_manifest.tsv"
    remove_if_zrg_generated_doc "$cfg_base/environment.d/10-zengrep-path.conf" '^# Prepend ZenGrep bin directory'
    remove_if_zrg_generated_doc "$cfg_base/environment.d/45-zengrep.conf" '^# Route Cursor, Grok CLI, and Claude Code search engines to ZenGrep'
    claude_json_sync clean "$cfg_base/zrg/claude_wiring_state.json"
    [[ "$DRY_RUN" -eq 1 ]] || rmdir "$cfg_base/zrg" "$cfg_base/fish/completions" "$cfg_base/fish" "$cfg_base/nushell/autoload" "$cfg_base/nushell" 2>/dev/null || true
  done
  data_bases
  for _db in "${_UNIQ_DIRS[@]}"; do
    for _stk in "$_db/zrg/rg.stock" "$_db/zrg/rg.exe.stock"; do
      [[ ! -f "$_stk" && ! -L "$_stk" ]] || run rm -f "$_stk"
    done
  done
  if [[ "$DRY_RUN" -eq 0 ]]; then
    rmdir "$SHARE_DIR/man/man1" "$SHARE_DIR/man" "$SHARE_DIR/bash-completion/completions" "$SHARE_DIR/bash-completion" \
      "$SHARE_DIR/zsh/site-functions" "$SHARE_DIR/zsh" "$SHARE_DIR/fish/vendor_completions.d" "$SHARE_DIR/fish" 2>/dev/null || true
    data_bases; for _db in "${_UNIQ_DIRS[@]}"; do rmdir "$_db/zrg" "$_db/bash-completion/completions" "$_db/bash-completion" 2>/dev/null || true; done
  fi
  echo "Uninstall complete."; exit 0
fi

run mkdir -p "$PREFIX"
HOST_ARCH="$(uname -m 2>/dev/null || echo unknown)"; HOST_SIMD="baseline"
case "$HOST_ARCH" in
  x86_64|amd64)
    if { [[ -r /proc/cpuinfo ]] && "$SYS_GREP" -qi 'avx512bw' /proc/cpuinfo 2>/dev/null; } || { command -v sysctl >/dev/null 2>&1 && sysctl -n hw.optional.avx512bw 2>/dev/null | "$SYS_GREP" -q '^1$'; }; then HOST_SIMD="AVX-512"
    elif { [[ -r /proc/cpuinfo ]] && "$SYS_GREP" -qi 'avx2' /proc/cpuinfo 2>/dev/null; } || { command -v sysctl >/dev/null 2>&1 && sysctl -n hw.optional.avx2_0 2>/dev/null | "$SYS_GREP" -q '^1$'; }; then HOST_SIMD="AVX2"
    else HOST_SIMD="SSE2"; fi ;;
  aarch64|arm64) HOST_SIMD="ARM64 NEON" ;;
esac
if [[ "$AUTO_DETECT" -eq 1 ]]; then
  _det_shells=(); for _sh in bash zsh fish nu pwsh; do ! command -v "$_sh" >/dev/null 2>&1 || _det_shells+=("$_sh"); done
  echo "[0/4] Auto-detected host: ${HOST_OS}/${HOST_ARCH} (${HOST_SIMD}), shells=[${_det_shells[*]:-sh}], mode=${MODE}, agents=${AGENTS}"
fi

BOOTSTRAP_CLEANUP_DIR=""
trap '[[ -z "$BOOTSTRAP_CLEANUP_DIR" || ! -d "$BOOTSTRAP_CLEANUP_DIR" ]] || rm -rf "$BOOTSTRAP_CLEANUP_DIR" 2>/dev/null || true' EXIT
_HOST_BUNDLE_KEY="$(printf '%s-%s' "$HOST_OS" "$HOST_ARCH" | tr '[:upper:]' '[:lower:]')"
if [[ "$REMOTE_BOOTSTRAP" -eq 0 && -n "$ROOT_DIR" && -f "$ROOT_DIR/bin/$_HOST_BUNDLE_KEY/zrg" && "${ZRG_BUILD_FROM_SOURCE:-0}" != "1" ]] && is_compiled_executable_magic "$ROOT_DIR/bin/$_HOST_BUNDLE_KEY/zrg"; then
  chmod 0755 "$ROOT_DIR/bin/$_HOST_BUNDLE_KEY/zrg" "$ROOT_DIR/bin/$_HOST_BUNDLE_KEY/zrg-grep-shim" 2>/dev/null || true; ROOT_DIR="$ROOT_DIR/bin/$_HOST_BUNDLE_KEY"
fi

detect_release_target() {
  local os="$1" arch="$2" glibc_v=""
  case "$os" in
    MINGW*|MSYS*|CYGWIN*)
      case "$arch" in
        x86_64|amd64) printf '%s\n' "x86_64-pc-windows-msvc" ;;
        aarch64|arm64) printf '%s\n' "aarch64-pc-windows-msvc" ;;
      esac ;;
    Linux)
      case "$arch" in
        x86_64|amd64) printf '%s\n' "x86_64-unknown-linux-musl" "x86_64-unknown-linux-gnu" ;;
        aarch64|arm64)
          glibc_v="$(getconf GNU_LIBC_VERSION 2>/dev/null | awk '{print $2}' || true)"
          if [[ -n "$glibc_v" ]] && awk -v v="$glibc_v" 'BEGIN{exit !(v+0 >= 2.39)}' 2>/dev/null; then
            printf '%s\n' "aarch64-unknown-linux-gnu" "aarch64-unknown-linux-musl"
          else
            printf '%s\n' "aarch64-unknown-linux-musl" "aarch64-unknown-linux-gnu"
          fi ;;
      esac ;;
    Darwin)
      case "$arch" in
        arm64|aarch64) printf '%s\n' "aarch64-apple-darwin" ;;
        x86_64)
          if [[ "$(sysctl -n hw.optional.arm64 2>/dev/null || true)" == "1" ]]; then
            printf '%s\n' "aarch64-apple-darwin" "x86_64-apple-darwin"
          else
            printf '%s\n' "x86_64-apple-darwin"
          fi ;;
      esac ;;
  esac
}
select_release_archive() {
  local sums="$1" tgt="" name=""
  shift
  for tgt in "$@"; do
    [[ -n "$tgt" ]] || continue
    name="$(awk -v tgt="$tgt" '
      { n = $2; sub(/\r$/, "", n); sub(/^\*/, "", n); if (n ~ ("^zengrep-[0-9A-Za-z.+-]+-" tgt "\\.(tar\\.gz|zip)$")) { print n; exit } }
    ' "$sums" 2>/dev/null || true)"
    [[ -z "$name" ]] || { printf '%s' "$name"; return 0; }
  done
}
sha256_line_for() {
  awk -v f="$2" '{ n = $2; sub(/\r$/, "", n); sub(/^\*/, "", n); if (n == f) { print $1 "  " f; exit } }' "$1"
}

if [[ "$REMOTE_BOOTSTRAP" -eq 1 ]]; then
  _REL_TARGETS=()
  while IFS= read -r _rel_tgt; do
    [[ -n "$_rel_tgt" ]] || continue
    _REL_TARGETS+=("$_rel_tgt")
  done < <(detect_release_target "$HOST_OS" "$HOST_ARCH")
  if [[ "$DRY_RUN" -eq 1 ]]; then
    echo "[dry-run] bootstrap ZenGrep ($REPO_SLUG) for ${_REL_TARGETS[0]:-source} into $SCRATCH_DIR and install to $PREFIX"
    ZRG_SRC_BIN="$SCRATCH_DIR/zrg"; SHIM_SRC_BIN="$SCRATCH_DIR/zrg-grep-shim"
  else
    mkdir -p -m 0700 "$SCRATCH_DIR"; BOOTSTRAP_CLEANUP_DIR="$(mktemp -d "$SCRATCH_DIR/zrg-bootstrap.XXXXXX")"; _FETCHED_PREBUILT=0
    if [[ ${#_REL_TARGETS[@]} -gt 0 && "${ZRG_BUILD_FROM_SOURCE:-0}" != "1" ]] && command -v curl >/dev/null 2>&1 && { command -v tar >/dev/null 2>&1 || command -v unzip >/dev/null 2>&1; }; then
      _REL_URL="https://github.com/${REPO_SLUG}/releases/latest/download"
      if curl -fsSL --proto '=https' --tlsv1.2 "${_REL_URL}/SHA256SUMS" -o "$BOOTSTRAP_CLEANUP_DIR/SHA256SUMS" 2>/dev/null; then
        _ARCH_NAME="$(select_release_archive "$BOOTSTRAP_CLEANUP_DIR/SHA256SUMS" "${_REL_TARGETS[@]}")"
        if [[ -n "$_ARCH_NAME" ]] && curl -fsSL --proto '=https' --tlsv1.2 "${_REL_URL}/${_ARCH_NAME}" -o "$BOOTSTRAP_CLEANUP_DIR/${_ARCH_NAME}" 2>/dev/null; then
          if command -v sha256sum >/dev/null 2>&1; then _SHA_CMD=(sha256sum -c -); elif command -v shasum >/dev/null 2>&1; then _SHA_CMD=(shasum -a 256 -c -); elif command -v sha256 >/dev/null 2>&1; then _SHA_CMD=(sha256 -c); else die1 "neither sha256sum, shasum, nor sha256 found to verify release archive"; fi
          _SHA_LINE="$(sha256_line_for "$BOOTSTRAP_CLEANUP_DIR/SHA256SUMS" "$_ARCH_NAME")"
          [[ -n "$_SHA_LINE" ]] || die1 "SHA256SUMS has no entry for ${_ARCH_NAME}"
          printf '%s\n' "$_SHA_LINE" | (cd "$BOOTSTRAP_CLEANUP_DIR" && "${_SHA_CMD[@]}" >/dev/null) || die1 "SHA-256 verification failed for ${_ARCH_NAME}"
          _ARCHIVE_VERBOSE=""
          if [[ "$_ARCH_NAME" == *.zip ]]; then
            if command -v unzip >/dev/null 2>&1; then
              _ARCHIVE_ENTRIES="$(unzip -Z -1 "$BOOTSTRAP_CLEANUP_DIR/${_ARCH_NAME}")" || die1 "corrupt release archive: ${_ARCH_NAME}"
            else
              _ARCHIVE_ENTRIES="$(tar -tf "$BOOTSTRAP_CLEANUP_DIR/${_ARCH_NAME}")" || die1 "corrupt release archive: ${_ARCH_NAME}"
            fi
          else
            _ARCHIVE_ENTRIES="$(tar -tzf "$BOOTSTRAP_CLEANUP_DIR/${_ARCH_NAME}")" || die1 "corrupt release archive: ${_ARCH_NAME}"
            _ARCHIVE_VERBOSE="$(tar -tvzf "$BOOTSTRAP_CLEANUP_DIR/${_ARCH_NAME}")" || die1 "corrupt release archive: ${_ARCH_NAME}"
          fi
          if [[ -z "$_ARCHIVE_ENTRIES" ]] \
            || printf '%s\n' "$_ARCHIVE_ENTRIES" | "$SYS_GREP" -Eq '(^/|\\|:|(^|/)\.\.(/|$))' \
            || { [[ -n "$_ARCHIVE_VERBOSE" ]] && printf '%s\n' "$_ARCHIVE_VERBOSE" | "$SYS_GREP" -Eq '^[^-d]'; }; then
            die1 "refusing archive with unsafe path or link entries: ${_ARCH_NAME}"
          fi
          if [[ "$_ARCH_NAME" == *.zip ]]; then
            if command -v unzip >/dev/null 2>&1; then
              unzip -q "$BOOTSTRAP_CLEANUP_DIR/${_ARCH_NAME}" -d "$BOOTSTRAP_CLEANUP_DIR" || die1 "corrupt release archive: ${_ARCH_NAME}"
            else
              tar -xf "$BOOTSTRAP_CLEANUP_DIR/${_ARCH_NAME}" -C "$BOOTSTRAP_CLEANUP_DIR" || die1 "corrupt release archive: ${_ARCH_NAME}"
            fi
          else
            tar -xzf "$BOOTSTRAP_CLEANUP_DIR/${_ARCH_NAME}" -C "$BOOTSTRAP_CLEANUP_DIR" || die1 "corrupt release archive: ${_ARCH_NAME}"
          fi
          _UNPACKED_ZRG=""; _UNPACKED_SHIM=""
          while IFS= read -r _hit; do
            case "${_hit##*/}" in
              zrg|zrg.exe) [[ -n "$_UNPACKED_ZRG" ]] || _UNPACKED_ZRG="$_hit" ;;
              zrg-grep-shim|zrg-grep-shim.exe) [[ -n "$_UNPACKED_SHIM" ]] || _UNPACKED_SHIM="$_hit" ;;
            esac
          done < <(find "$BOOTSTRAP_CLEANUP_DIR" -maxdepth 2 -type f \( -name zrg -o -name 'zrg.exe' -o -name zrg-grep-shim -o -name 'zrg-grep-shim.exe' \) 2>/dev/null || true)
          if [[ -n "$_UNPACKED_ZRG" ]]; then
            chmod 0755 "$_UNPACKED_ZRG" 2>/dev/null || true
            [[ -z "$_UNPACKED_SHIM" ]] || chmod 0755 "$_UNPACKED_SHIM" 2>/dev/null || true
            ROOT_DIR="$(dirname "$_UNPACKED_ZRG")"; _FETCHED_PREBUILT=1
            case "$_UNPACKED_ZRG" in *.exe) EXE_EXT=".exe" ;; esac
          fi
        fi
      fi
    fi
    if [[ "$_FETCHED_PREBUILT" -eq 0 ]]; then
      command -v git >/dev/null 2>&1 || die1 "git is required to bootstrap ZenGrep from source"
      echo "[0/4] Cloning https://github.com/${REPO_SLUG}.git into scratch workspace ..."
      git clone --depth 1 "https://github.com/${REPO_SLUG}.git" "$BOOTSTRAP_CLEANUP_DIR/src" </dev/null; ROOT_DIR="$BOOTSTRAP_CLEANUP_DIR/src"
    fi
  fi
fi

ZRG_SRC_BIN="${ZRG_SRC_BIN:-}"; SHIM_SRC_BIN="${SHIM_SRC_BIN:-}"
if [[ -n "$ZRG_SRC_BIN" && "$DRY_RUN" -eq 1 ]]; then :
elif [[ -n "$ROOT_DIR" ]] && is_zengrep_cargo_toml "$ROOT_DIR/Cargo.toml"; then
  command -v cargo >/dev/null 2>&1 || die1 "cargo not found on PATH (install Rust 1.96+ via https://rustup.rs or use a prebuilt release archive)"
  run mkdir -p "$SCRATCH_DIR"; FEATURES_ARGS=(); SHIM_FEATURES_ARGS=(--no-default-features)
  if [[ "$PCRE2" == "on" ]] || { [[ "$PCRE2" == "auto" ]] && { { command -v pkg-config >/dev/null 2>&1 && pkg-config --exists libpcre2-8 2>/dev/null; } || command -v cc >/dev/null 2>&1 || command -v clang >/dev/null 2>&1 || command -v gcc >/dev/null 2>&1; }; }; then
    FEATURES_ARGS=(--features pcre2); SHIM_FEATURES_ARGS=()
  fi
  LOCKED_ARGS=(); [[ ! -f "$ROOT_DIR/Cargo.lock" ]] || LOCKED_ARGS=(--locked)
  EXTRA_RUSTFLAGS="${RUSTFLAGS:-}"; [[ "$NATIVE_CPU" -eq 0 ]] || EXTRA_RUSTFLAGS="${EXTRA_RUSTFLAGS:+$EXTRA_RUSTFLAGS }-C target-cpu=native"
  BUILD_TARGET_DIR="${CARGO_TARGET_DIR:-${CARGO_BUILD_TARGET_DIR:-$ROOT_DIR/target}}"
  BUILD_PROFILE_DIR="$BUILD_TARGET_DIR${CARGO_BUILD_TARGET:+/$CARGO_BUILD_TARGET}/release-lto"
  echo "[1/4] Building ZenGrep (mode=$MODE) with LTO ..."
  if [[ "$DRY_RUN" -eq 1 ]]; then
    echo "[dry-run] (cd $ROOT_DIR && TMPDIR=$SCRATCH_DIR PCRE2_SYS_STATIC=1 RUSTFLAGS='$EXTRA_RUSTFLAGS' cargo build --target-dir $BUILD_TARGET_DIR ${LOCKED_ARGS[*]+"${LOCKED_ARGS[*]}"} --profile release-lto --bin zrg ${FEATURES_ARGS[*]+"${FEATURES_ARGS[*]}"})"
    echo "[dry-run] (cd $ROOT_DIR && TMPDIR=$SCRATCH_DIR PCRE2_SYS_STATIC=1 RUSTFLAGS='$EXTRA_RUSTFLAGS' cargo build --target-dir $BUILD_TARGET_DIR ${LOCKED_ARGS[*]+"${LOCKED_ARGS[*]}"} --profile release-lto -p zrg-grep-shim --bin zrg-grep-shim ${SHIM_FEATURES_ARGS[*]+"${SHIM_FEATURES_ARGS[*]}"})"
    ZRG_SRC_BIN="$BUILD_PROFILE_DIR/zrg${EXE_EXT}"; SHIM_SRC_BIN="$BUILD_PROFILE_DIR/zrg-grep-shim${EXE_EXT}"
  else
    _CARGO_MSG_LOG="$SCRATCH_DIR/cargo-build-artifacts.$$.jsonl"
    (cd "$ROOT_DIR" && TMPDIR="$SCRATCH_DIR" PCRE2_SYS_STATIC="${PCRE2_SYS_STATIC:-1}" RUSTFLAGS="$EXTRA_RUSTFLAGS" cargo build --target-dir "$BUILD_TARGET_DIR" --message-format=json-render-diagnostics ${LOCKED_ARGS[@]+"${LOCKED_ARGS[@]}"} --profile release-lto --bin zrg ${FEATURES_ARGS[@]+"${FEATURES_ARGS[@]}"} >"$_CARGO_MSG_LOG" && \
      TMPDIR="$SCRATCH_DIR" PCRE2_SYS_STATIC="${PCRE2_SYS_STATIC:-1}" RUSTFLAGS="$EXTRA_RUSTFLAGS" cargo build --target-dir "$BUILD_TARGET_DIR" --message-format=json-render-diagnostics ${LOCKED_ARGS[@]+"${LOCKED_ARGS[@]}"} --profile release-lto -p zrg-grep-shim --bin zrg-grep-shim ${SHIM_FEATURES_ARGS[@]+"${SHIM_FEATURES_ARGS[@]}"} >>"$_CARGO_MSG_LOG")
    ZRG_SRC_BIN="$("$SYS_GREP" '"reason":"compiler-artifact"' "$_CARGO_MSG_LOG" 2>/dev/null | "$SYS_GREP" '"kind":\["bin"\]' | "$SYS_GREP" '"name":"zrg"' | sed -n 's/.*"executable":"\([^"]*\)".*/\1/p' | tail -n 1 || true)"
    SHIM_SRC_BIN="$("$SYS_GREP" '"reason":"compiler-artifact"' "$_CARGO_MSG_LOG" 2>/dev/null | "$SYS_GREP" '"kind":\["bin"\]' | "$SYS_GREP" '"name":"zrg-grep-shim"' | sed -n 's/.*"executable":"\([^"]*\)".*/\1/p' | tail -n 1 || true)"
    rm -f "$_CARGO_MSG_LOG"
    [[ -n "$ZRG_SRC_BIN" ]] || ZRG_SRC_BIN="$BUILD_PROFILE_DIR/zrg${EXE_EXT}"
    [[ -n "$SHIM_SRC_BIN" ]] || SHIM_SRC_BIN="$BUILD_PROFILE_DIR/zrg-grep-shim${EXE_EXT}"
  fi
elif [[ -f "$ROOT_DIR/zrg.exe" ]]; then
  echo "[1/4] Using prebuilt Windows release binaries in $ROOT_DIR ..."
  EXE_EXT=".exe"; ZRG_SRC_BIN="$ROOT_DIR/zrg.exe"; [[ ! -f "$ROOT_DIR/zrg-grep-shim.exe" ]] || SHIM_SRC_BIN="$ROOT_DIR/zrg-grep-shim.exe"
elif [[ -x "$ROOT_DIR/zrg" ]]; then
  echo "[1/4] Using prebuilt release binaries in $ROOT_DIR ..."
  ZRG_SRC_BIN="$ROOT_DIR/zrg"; [[ ! -x "$ROOT_DIR/zrg-grep-shim" ]] || SHIM_SRC_BIN="$ROOT_DIR/zrg-grep-shim"
else die1 "neither Cargo.toml nor prebuilt './zrg' (or './zrg.exe') binary found in $ROOT_DIR"; fi

echo "[2/4] Installing binaries to $PREFIX (mode=$MODE) ..."
[[ "$MODE" != "full" || ( -n "${SHIM_SRC_BIN:-}" && ( -f "$SHIM_SRC_BIN" || "$DRY_RUN" -eq 1 ) ) ]] || die1 "zrg-grep-shim is required for --mode full"
ensure_not_directory "$PREFIX/zrg${EXE_EXT}"; [[ "$MODE" != "rg-alias" && "$MODE" != "full" ]] || ensure_not_directory "$PREFIX/rg${EXE_EXT}"
[[ -z "${SHIM_SRC_BIN:-}" ]] || ensure_not_directory "$PREFIX/zrg-grep-shim${EXE_EXT}"
if [[ "$MODE" == "full" ]]; then for _n in grep egrep fgrep; do ensure_not_directory "$PREFIX/${_n}${EXE_EXT}"; done; fi

stop_managed_watchers
if [[ "$DRY_RUN" -eq 0 && ! -f "$XDG_DAT/zrg/rg.stock" ]]; then
  for _pre_rg in "$PREFIX/rg${EXE_EXT}" "$(command -v rg 2>/dev/null || true)" "/usr/bin/rg" "/opt/homebrew/bin/rg" "/usr/local/bin/rg" "$HOME/.cargo/bin/rg"; do
    if [[ -n "$_pre_rg" && -f "$_pre_rg" && -x "$_pre_rg" ]] && ! is_zrg_managed_binary "$_pre_rg"; then
      mkdir -p -m 0700 "$XDG_DAT/zrg" 2>/dev/null && cp -f "$_pre_rg" "$XDG_DAT/zrg/rg.stock" 2>/dev/null && chmod 0755 "$XDG_DAT/zrg/rg.stock" 2>/dev/null || true; break
    fi
  done
fi

install_managed_bin() { backup_if_foreign "$2"; [[ ! -L "$2" ]] || run rm -f "$2"; run install -m 0755 "$1" "$2"; }
install_managed_bin "$ZRG_SRC_BIN" "$PREFIX/zrg${EXE_EXT}"
if [[ -n "${SHIM_SRC_BIN:-}" && ( -f "$SHIM_SRC_BIN" || "$DRY_RUN" -eq 1 ) ]]; then
  install_managed_bin "$SHIM_SRC_BIN" "$PREFIX/zrg-grep-shim${EXE_EXT}"
elif [[ "$MODE" != "full" ]]; then
  restore_or_remove "$PREFIX/zrg-grep-shim${EXE_EXT}"
fi
if [[ "$DRY_RUN" -eq 0 ]] && has_usable_python3; then
  python3 -c 'import os,sys
for p in [x for x in sys.argv[1:] if os.path.isfile(x)]:
  fd = os.open(p, os.O_RDONLY); os.fsync(fd); hasattr(os,"posix_fadvise") and os.posix_fadvise(fd,0,0,getattr(os,"POSIX_FADV_DONTNEED",4)); os.close(fd)' \
    "$PREFIX/zrg${EXE_EXT}" "$PREFIX/zrg-grep-shim${EXE_EXT}" 2>/dev/null || true
fi

sync_shim_set install "$PREFIX" "$EXE_EXT" 0
if [[ "$MODE" != "rg-alias" && "$MODE" != "full" ]]; then
  [[ ! -L "$SHARE_DIR/man/man1/rg.1" || "$(readlink "$SHARE_DIR/man/man1/rg.1" || true)" != "zrg.1" ]] || run rm -f "$SHARE_DIR/man/man1/rg.1"
  [[ ! -L "$SHARE_DIR/zsh/site-functions/_rg" || "$(readlink "$SHARE_DIR/zsh/site-functions/_rg" || true)" != "_zrg" ]] || run rm -f "$SHARE_DIR/zsh/site-functions/_rg"
  remove_if_zrg_generated_doc "$SHARE_DIR/fish/vendor_completions.d/rg.fish" "$FISH_RG_WRAP_SIG"
  remove_if_zrg_generated_doc "$XDG_CFG/fish/completions/rg.fish" "$FISH_RG_WRAP_SIG"
  for _cbd in "$SHARE_DIR" "$XDG_DAT"; do
    [[ ! -L "$_cbd/bash-completion/completions/rg" || "$(readlink "$_cbd/bash-completion/completions/rg" || true)" != "zrg" ]] || run rm -f "$_cbd/bash-completion/completions/rg"
  done
fi
[[ "$MODE" != "full" || ! -e "$PREFIX/grep-shim" || -d "$PREFIX/grep-shim" ]] || ! is_zrg_managed_binary "$PREFIX/grep-shim" || run rm -f "$PREFIX/grep-shim"

if [[ "$DRY_RUN" -eq 1 ]]; then
  echo "[dry-run] generate man page ($SHARE_DIR/man/man1/zrg.1) and shell completions (bash, zsh, fish, nushell)"
else
  _allow_user_docs=0; [[ "${EUID:-$(id -u)}" -eq 0 && -z "${XDG_CONFIG_HOME:-}" ]] || _allow_user_docs=1
  for _spec in "${DOC_SPECS[@]}"; do
    IFS=';' read -r _sub _targets _sig <<< "$_spec"; IFS=',' read -r -a _tlist <<< "$_targets"; _dests=()
    for _tgt in "${_tlist[@]}"; do
      _scope="${_tgt%%:*}"; _rel="${_tgt#*:}"; _dest=""
      case "$_scope" in
        share) _dest="$SHARE_DIR/$_rel" ;;
        xdg_cfg)
          if [[ "$_allow_user_docs" -eq 1 ]]; then
            if [[ "$_sub" == "complete-nushell" && "$HOST_OS" == "Darwin" && -z "${XDG_CONFIG_HOME:-}" && -d "$HOME/Library/Application Support/nushell" ]]; then
              _dest="$HOME/Library/Application Support/nushell/autoload/zrg.nu"
            else
              _dest="$XDG_CFG/$_rel"
            fi
          fi ;;
        xdg_data) [[ "$_allow_user_docs" -eq 0 || "$XDG_DAT/$_rel" == "$SHARE_DIR/$_rel" ]] || _dest="$XDG_DAT/$_rel" ;;
      esac
      [[ -z "$_dest" ]] || _dests+=("$_dest")
    done
    [[ ${#_dests[@]} -gt 0 ]] || continue
    if _doc_out="$("$PREFIX/zrg${EXE_EXT}" --generate "$_sub" 2>/dev/null)" && [[ -n "$_doc_out" ]]; then
      for _dest in "${_dests[@]}"; do
        mkdir -p "$(dirname "$_dest")" 2>/dev/null && printf '%s\n' "$_doc_out" | write_safe_file 0644 "$_dest" || echo "  -> warn: failed to write $_sub ($_dest)" >&2
      done
    else echo "  -> warn: failed to generate $_sub" >&2; fi
  done
  if [[ "$MODE" == "rg-alias" || "$MODE" == "full" ]]; then
    [[ ! -f "$SHARE_DIR/man/man1/zrg.1" || -e "$SHARE_DIR/man/man1/rg.1" || -L "$SHARE_DIR/man/man1/rg.1" ]] || ln -sfn zrg.1 "$SHARE_DIR/man/man1/rg.1" 2>/dev/null || true
    [[ ! -f "$SHARE_DIR/zsh/site-functions/_zrg" || -e "$SHARE_DIR/zsh/site-functions/_rg" || -L "$SHARE_DIR/zsh/site-functions/_rg" ]] || ln -sfn _zrg "$SHARE_DIR/zsh/site-functions/_rg" 2>/dev/null || true
    for _cbd in "$SHARE_DIR" "$XDG_DAT"; do
      [[ ! -f "$_cbd/bash-completion/completions/zrg" || -e "$_cbd/bash-completion/completions/rg" || -L "$_cbd/bash-completion/completions/rg" ]] || ln -sfn zrg "$_cbd/bash-completion/completions/rg" 2>/dev/null || true
    done
    _fish_rg_dirs=("$SHARE_DIR/fish/vendor_completions.d")
    [[ "$_allow_user_docs" -eq 0 ]] || _fish_rg_dirs+=("$XDG_CFG/fish/completions")
    for _fdir in "${_fish_rg_dirs[@]}"; do
      [[ -f "$_fdir/zrg.fish" ]] || continue
      if [[ ! -e "$_fdir/rg.fish" && ! -L "$_fdir/rg.fish" ]] || { [[ -f "$_fdir/rg.fish" && ! -L "$_fdir/rg.fish" ]] && "$SYS_GREP" -Eq "$FISH_RG_WRAP_SIG" "$_fdir/rg.fish" 2>/dev/null; }; then
        printf '# ZenGrep (zrg) fish completion wrapper for rg\ncomplete -c rg -w zrg\n' | write_safe_file 0644 "$_fdir/rg.fish" || true
      fi
    done
  fi
fi

echo "[3/4] Configuring local preferences (telemetry=$TELEMETRY, auto-update=$AUTO_UPDATE) & agent adapters ($AGENTS) ..."
if [[ "$DRY_RUN" -eq 1 ]]; then
  echo "[dry-run] write $([[ "$TELEMETRY" == "on" ]] && echo 1 || echo 0) -> $TELEMETRY_PREF_FILE"
  echo "[dry-run] write $AUTO_UPDATE -> $AUTOUPDATE_PREF_FILE"
else
  mkdir -p -m 0700 "$CONFIG_DIR"; chmod 0700 "$CONFIG_DIR" 2>/dev/null || true
  printf '%s\n' "$([[ "$TELEMETRY" == "on" ]] && echo 1 || echo 0)" | write_safe_file 0600 "$TELEMETRY_PREF_FILE" || true
  printf '%s\n' "$AUTO_UPDATE" | write_safe_file 0600 "$AUTOUPDATE_PREF_FILE" || true
  [[ "$XDG_CFG" == "$HOME/.config" ]] || { mkdir -p -m 0700 "$HOME/.config/zrg"; printf '%s\n' "$XDG_CFG" | write_safe_file 0600 "$HOME_ANCHOR_STATE" || true; }
  [[ "$XDG_DAT" == "$HOME/.local/share" ]] || { mkdir -p -m 0700 "$HOME/.config/zrg"; printf '%s\n' "$XDG_DAT" | write_safe_file 0600 "$HOME_DATA_ANCHOR_STATE" || true; }
fi
if [[ "$AGENTS" == "auto" ]]; then claude_json_sync wire 0
elif [[ ",$AGENTS," == *",claude,"* ]]; then claude_json_sync wire 1
else
  [[ ! -f "$HOME_ANCHOR_STATE" ]] || RECORDED_XDG_CFG="$(cat "$HOME_ANCHOR_STATE" 2>/dev/null || true)"
  cfg_bases; for _cb in "${_UNIQ_DIRS[@]}"; do claude_json_sync clean "$_cb/zrg/claude_wiring_state.json"; done
fi

agent_is_selected() { [[ "$AGENTS" == "auto" || ",$AGENTS," == *",$1,"* ]]; }
[[ ! -f "$HOME_DATA_ANCHOR_STATE" ]] || RECORDED_XDG_DATA="$(cat "$HOME_DATA_ANCHOR_STATE" 2>/dev/null || true)"
for _b_ag in codex cursor antigravity grok opencode; do
  if [[ "$AGENTS" != "none" && ( "$MODE" == "rg-alias" || "$MODE" == "full" ) ]] && agent_is_selected "$_b_ag"; then sync_agent_rgs wire "$_b_ag"
  else sync_agent_rgs restore "$_b_ag"; fi
done
stop_managed_watchers

_env_d_dir="$XDG_CFG/environment.d"; _env_d_file="$_env_d_dir/45-zengrep.conf"
_env_d_sig='^# Route Cursor, Grok CLI, and Claude Code search engines to ZenGrep'
if [[ "$HOST_OS" == "Linux" && "$AGENTS" != "none" && ( "$MODE" == "rg-alias" || "$MODE" == "full" ) ]]; then
  if [[ "$DRY_RUN" -eq 1 ]]; then echo "  -> [dry-run] write CURSOR_RIPGREP_PATH & USE_BUILTIN_RIPGREP=0 -> $_env_d_file"
  elif [[ ! -e "$_env_d_file" && ! -L "$_env_d_file" ]] || { [[ -f "$_env_d_file" && ! -L "$_env_d_file" ]] && "$SYS_GREP" -Eq "$_env_d_sig" "$_env_d_file" 2>/dev/null; }; then
    mkdir -p "$_env_d_dir" 2>/dev/null && printf '# Route Cursor, Grok CLI, and Claude Code search engines to ZenGrep (zrg)\nCURSOR_RIPGREP_PATH=%s/zrg\nUSE_BUILTIN_RIPGREP=0\n' "$PREFIX" | write_safe_file 0644 "$_env_d_file" || true
  fi
else remove_if_zrg_generated_doc "$_env_d_file" "$_env_d_sig"; fi
sync_shell_and_sys_paths wire
if [[ "$AGENTS" != "none" && ( "$MODE" == "rg-alias" || "$MODE" == "full" ) && -n "${ROOT_DIR:-}" && -f "$ROOT_DIR/skills/zengrep/SKILL.md" ]]; then
  for _sroot in .agents .grok .claude .codex .cursor; do
    [[ "$_sroot" == ".agents" || -d "$HOME/$_sroot" ]] || continue
    [[ ! -L "$HOME/$_sroot" && ! -L "$HOME/$_sroot/skills" && ! -L "$HOME/$_sroot/skills/zengrep" ]] || continue
    _sdir="$HOME/$_sroot/skills/zengrep"
    if [[ "$DRY_RUN" -eq 1 ]]; then
      echo "  -> [dry-run] install $_sdir/SKILL.md"
    else
      mkdir -p "$_sdir" 2>/dev/null || true
      if [[ -f "$_sdir/SKILL.md" && ! -L "$_sdir/SKILL.md" && ! -e "$_sdir/SKILL.md.zrg-bak" ]] && ! cmp -s "$_sdir/SKILL.md" "$ROOT_DIR/skills/zengrep/SKILL.md"; then
        cp -p "$_sdir/SKILL.md" "$_sdir/SKILL.md.zrg-bak" 2>/dev/null || true
      fi
      write_safe_file 0644 "$_sdir/SKILL.md" < "$ROOT_DIR/skills/zengrep/SKILL.md" || true
    fi
  done
fi

if [[ "$AGENTS" != "none" ]]; then
  case "$MODE" in side-by-side) _agent_bins="zrg" ;; rg-alias) _agent_bins="zrg/rg" ;; *) _agent_bins="zrg/rg/grep" ;; esac
  for _pair in "codex:$HOME/.codex" "cursor:$HOME/.cursor" "opencode:$HOME/.config/opencode" "grok:$HOME/.grok" "raptor:$HOME/.raptor" "aider:$HOME/.aider" "antigravity:$HOME/.gemini/antigravity-cli"; do
    _aname="${_pair%%:*}"; _def_dir="${_pair#*:}"; _found_loc=""
    if [[ "$_aname" == "antigravity" ]]; then
      for _d in "$HOME/.antigravity" "$XDG_CFG/Antigravity" "$HOME/.config/Antigravity" "$HOME/Library/Application Support/Antigravity" "$HOME/.gemini/antigravity" "$HOME/.gemini/antigravity-cli" "$HOME/.gemini/antigravity-ide"; do [[ ! -d "$_d" ]] || { _found_loc="$_d"; break; }; done
      [[ -n "$_found_loc" ]] || { if [[ -x "$HOME/.local/bin/agy" ]]; then _found_loc="$HOME/.local/bin/agy"; elif command -v agy >/dev/null 2>&1; then _found_loc="$(command -v agy)"; elif command -v antigravity >/dev/null 2>&1; then _found_loc="$(command -v antigravity)"; fi; }
    elif [[ -d "$_def_dir" ]]; then _found_loc="$_def_dir"
    elif [[ "$AGENTS" == "auto" ]] && command -v "$_aname" >/dev/null 2>&1; then _found_loc="$(command -v "$_aname")"
    fi
    if [[ -n "$_found_loc" ]] && agent_is_selected "$_aname"; then echo "  -> detected $_aname ($_found_loc): resolves $_agent_bins from PATH ($PREFIX)"
    elif [[ "$AGENTS" != "auto" && ",$AGENTS," == *",$_aname,"* ]]; then echo "  -> configured $_aname ($_def_dir not yet created): will resolve $_agent_bins from PATH ($PREFIX)"; fi
  done
fi

case ":${PATH:-}:" in *":$PREFIX:"*) ;; *)
  printf 'note: %s is not currently in your PATH. Prepend it in your shell profile:\n      bash/zsh: export PATH="%s:$PATH"\n' "$PREFIX" "$PREFIX"
  ! command -v fish >/dev/null 2>&1 || printf '      fish:     fish_add_path --prepend "%s"\n' "$PREFIX"
  ! command -v nu >/dev/null 2>&1 || printf '      nushell:  $env.PATH = ($env.PATH | prepend "%s")\n' "$PREFIX"
;; esac
printf 'note: for zsh tab-completion, ensure '\''%s/zsh/site-functions'\'' is in fpath before compinit:\n      fpath=("%s/zsh/site-functions" $fpath)\n' "$SHARE_DIR" "$SHARE_DIR"
if [[ "$SHARE_DIR" != "$HOME/.local/share" && "$SHARE_DIR" != "/usr/local/share" && "$SHARE_DIR" != "/usr/share" ]]; then
  printf 'note: for man pages under custom --prefix, prepend '\''%s/man'\'' to MANPATH:\n      export MANPATH="%s/man:${MANPATH:-}"\n' "$SHARE_DIR" "$SHARE_DIR"
fi
if [[ "$MODE" == "side-by-side" && "$AGENTS" == "none" ]]; then
  echo "[4/4] Installed 'zrg' side-by-side (left rg, grep, and coding-agent settings untouched)."
  echo "      tip: run 'zrg --audit-agents --fix' (or re-run install.sh with '--auto') to also wire rg, grep, and coding agents."
else
  echo "[4/4] Auditing coding-agent search routing (run 'zrg --doctor' for full hardware diagnostics) ..."
  [[ "$DRY_RUN" -eq 1 ]] || PATH="$PREFIX:$PATH" "$PREFIX/zrg${EXE_EXT}" --audit-agents </dev/null
fi
