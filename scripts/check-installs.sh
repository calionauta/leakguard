#!/bin/sh
# check-installs.sh — verify every surface where leakguard has to be live.
#
# WHY THIS EXISTS
#
# Two surfaces, and each one failed silently at least once:
#
#   git hook          a copy, installed separately from the repo, and FAIL-CLOSED:
#                     if the engine is missing it exits 1 and no commit succeeds.
#                     A missing hook is silent; a broken one is a wall.
#   detection engine  a versioned binary whose rules are compiled in, plus a
#                     policy file (config/betterleaks.toml) installed out of this
#                     repo. A stale copy means the reviewed rules are not the
#                     running rules, and nothing reports it.
#
# There used to be four more: the pi extension checkout and the OpenCode plugin
# files and runtime. Those measured their own drift problems for weeks and are
# gone as of 1.0.0 — see CHANGELOG. What replaces them is nothing: this project
# no longer runs inside an agent session, so there is no loaded module to be
# stale and no plugin cache to restart.
#
# Usage:
#   scripts/check-installs.sh            check this machine
#   scripts/check-installs.sh --remote   also check the second host over ssh
#
# The remote target has NO default on purpose: this repo is public, and a
# hardcoded host would publish one person's infrastructure as if it were the
# tool's. Set LEAKGUARD_REMOTE (and optionally LEAKGUARD_REMOTE_DIR) to opt in;
# --remote without it reports that and checks this machine only.
#
# Exit: 0 all good, 1 something needs fixing (each fix is printed).

set -eu

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
REMOTE_HOST="${LEAKGUARD_REMOTE:-}"
REMOTE_DIR="${LEAKGUARD_REMOTE_DIR:-~/repos/leakguard}"

problems=0
warn() { printf '  \033[33m%s\033[0m\n' "$*"; problems=$((problems + 1)); }
bad()  { printf '  \033[31m%s\033[0m\n' "$*"; problems=$((problems + 1)); }
# Annotates a problem already counted; does not add to the total.
hint() { printf '  \033[33m%s\033[0m\n' "$*"; }
good() { printf '  \033[32m%s\033[0m\n' "$*"; }
head_() { printf '\n\033[1m%s\033[0m\n' "$*"; }

# ---------------------------------------------------------------------------
# 1. git hook
# ---------------------------------------------------------------------------
check_hook() {
  head_ "git commit hook"
  home="${1:-$HOME}"
  hooks_path="$(git config --global core.hooksPath 2>/dev/null || true)"

  if [ -z "$hooks_path" ]; then
    warn "core.hooksPath is not set; no commit gate is active"
    hint "  fix: git config --global core.hooksPath ~/.git-hooks"
    return
  fi
  case "$hooks_path" in
    "~/"*) hooks_path="$home/${hooks_path#\~/}" ;;
  esac

  if [ ! -x "$hooks_path/pre-commit" ]; then
    bad "core.hooksPath=$hooks_path but pre-commit is missing or not executable"
    hint "  fix: cp hooks/pre-commit $hooks_path/pre-commit && chmod +x $hooks_path/pre-commit"
    return
  fi
  # The installed hook is allowed to carry host-local additions, and on this
  # workstation it does: `gga install` appends a review block that must sit
  # BEFORE the `exec "$LOCAL_HOOK"` line, because exec replaces the process.
  # Comparing byte-for-byte therefore reported a diff on every run and taught
  # the operator to ignore the check. Compare the gate's own body instead: strip
  # any block delimited by "# ==== ... START/END ====" and compare what remains.
  strip_local_blocks() {
    awk '/^# =+ .* START =+ *$/{skip=1; next} /^# =+ .* END =+ *$/{skip=0; next} !skip' "$1" \
      | grep -v '^[[:space:]]*$'
  }
  if cmp -s "$ROOT/hooks/pre-commit" "$hooks_path/pre-commit"; then
    good "installed hook matches the repo"
  elif [ "$(strip_local_blocks "$ROOT/hooks/pre-commit")" = \
         "$(strip_local_blocks "$hooks_path/pre-commit")" ]; then
    good "installed hook matches the repo (plus host-local blocks)"
  else
    bad "installed hook DIFFERS from the repo"
    hint "  fix: cp $ROOT/hooks/pre-commit $hooks_path/pre-commit"
    hint "  (host-local blocks are ignored by this check; only the gate body is compared)"
  fi
}

# ---------------------------------------------------------------------------
# 2. detection engine + policy
# ---------------------------------------------------------------------------
check_engine() {
  head_ "detection engine (betterleaks)"
  home="${1:-$HOME}"
  found=""
  # Two layouts exist in practice: ~/.bin on macOS, ~/bin on the Linux server.
  for c in "$home/.bin/betterleaks" "$home/bin/betterleaks"; do
    [ -x "$c" ] && found="$c" && break
  done
  if [ -z "$found" ]; then
    # Fail-closed: the hook exits 1 without it, so this is not "degraded", it is
    # "no commit succeeds on this machine until this is installed".
    bad "not found in ~/.bin or ~/bin — the commit gate now BLOCKS every commit"
    hint "  fix: ~/.bin/betterleaks-update (or ~/bin on Linux)"
    return
  fi
  good "found at $found ($("$found" --version 2>/dev/null | head -1 || echo 'version unknown'))"

  # The config is the detection POLICY and it lives in this repo, so a stale or
  # missing install means the reviewed rules are not the running rules. This is
  # the same class of failure as a stale checkout: correct on disk somewhere,
  # wrong where it executes.
  if [ -x "$ROOT/scripts/install-engine-config.sh" ]; then
    if sh "$ROOT/scripts/install-engine-config.sh" --check >/dev/null 2>&1; then
      good "config in sync with the repo"
    else
      bad "config is missing or differs from the repo"
      sh "$ROOT/scripts/install-engine-config.sh" --check 2>&1 | sed -n '1,6p' | sed 's/^/  /' || true
      hint "fix: scripts/install-engine-config.sh"
    fi
  fi
}

REMOTE=0
for arg in "$@"; do
  [ "$arg" = "--remote" ] && REMOTE=1
done
[ "${LEAKGUARD_CHECK_REMOTE:-}" = "1" ] && REMOTE=1

check_hook
check_engine

if [ "$REMOTE" = "1" ]; then
  if [ -z "$REMOTE_HOST" ]; then
    warn "--remote needs LEAKGUARD_REMOTE=user@host (no default: this repo is public)"
    hint "  example: LEAKGUARD_REMOTE=me@box scripts/check-installs.sh --remote"
  else
    printf '\n\033[1m=== %s ===\033[0m\n' "$REMOTE_HOST"
    if ssh -o ConnectTimeout=20 -o BatchMode=yes "$REMOTE_HOST" \
        "cd $REMOTE_DIR && sh scripts/check-installs.sh 2>&1" 2>/dev/null; then
      :
    else
      bad "remote check failed or host unreachable"
    fi
  fi
fi

printf '\n'
if [ "$problems" -eq 0 ]; then
  printf '\033[32mAll surfaces OK.\033[0m\n'
  exit 0
fi
printf '\033[31m%d problem(s) — fix lines above.\033[0m\n' "$problems"
exit 1
