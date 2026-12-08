#!/bin/sh
# Install the repo's betterleaks config to where the engine reads it.
#
# WHY THIS EXISTS
#
# The config used to live ONLY at ~/.config/betterleaks/betterleaks.toml: in no
# repository, on one machine, unreviewable and untestable. A rule could not be
# diffed, a fresh host silently ran the engine's bare defaults, and there was no
# way to tell whether a rule was still needed after an engine upgrade.
#
# The config now lives in `config/betterleaks.toml` and this script copies it to
# the path every consumer already agrees on (the pi/OpenCode client, the git
# pre-commit hook, and scripts/verify-engine.py).
#
# ONE WAY ONLY: the repo is the source, this installs. Editing the installed
# copy is the trap `check-installs` exists to catch, because the edit is lost on
# the next install and no other host ever sees it.
#
# Usage:
#   scripts/install-engine-config.sh            install (backs up any existing)
#   scripts/install-engine-config.sh --check    report drift, change nothing
#   scripts/install-engine-config.sh --dry-run  show what would happen

set -eu

repo_root="$(cd "$(dirname "$0")/.." && pwd)"
SRC="${repo_root}/config/betterleaks.toml"
DEST_DIR="${HOME}/.config/betterleaks"
DEST="${DEST_DIR}/betterleaks.toml"

mode="install"
case "${1:-}" in
  --check)   mode="check" ;;
  --dry-run) mode="dry-run" ;;
  -h|--help) sed -n '2,26p' "$0"; exit 0 ;;
  "") ;;
  *) echo "unknown argument: $1" >&2; exit 2 ;;
esac

if [ ! -f "$SRC" ]; then
  echo "install-engine-config: no config at $SRC" >&2
  exit 1
fi

if [ ! -f "$DEST" ]; then
  if [ "$mode" = "check" ]; then
    echo "install-engine-config: NOT INSTALLED (no $DEST)"
    echo "  run: scripts/install-engine-config.sh"
    exit 1
  fi
  echo "install-engine-config: installing (no previous config)"
elif cmp -s "$SRC" "$DEST"; then
  echo "install-engine-config: up to date ($DEST)"
  exit 0
else
  if [ "$mode" = "check" ]; then
    echo "install-engine-config: DRIFT (installed copy differs from the repo)" >&2
    echo "  repo:      $SRC" >&2
    echo "  installed: $DEST" >&2
    diff -u "$DEST" "$SRC" | sed -n '1,40p' >&2 || true
    echo "  the repo is the source of truth: run scripts/install-engine-config.sh" >&2
    exit 1
  fi
  echo "install-engine-config: updating (installed copy differs)"
fi

if [ "$mode" = "dry-run" ]; then
  echo "  would copy $SRC -> $DEST"
  exit 0
fi

# Back up before replacing. The old config sat here with no history at all, so a
# copy is the only record of what was running before this change.
if [ -f "$DEST" ]; then
  backup="${DEST}.bak-$(date +%Y%m%d-%H%M%S)"
  cp "$DEST" "$backup"
  echo "  backed up previous config to $backup"
fi

mkdir -p "$DEST_DIR"
cp "$SRC" "$DEST"
echo "  installed $DEST"

# Validate with the engine itself when it is present. A config that does not
# parse makes every gate fail closed, so this is checked here rather than
# discovered at the first commit.
BIN=""
for candidate in "${HOME}/.bin/betterleaks" "${HOME}/bin/betterleaks"; do
  if [ -x "$candidate" ]; then BIN="$candidate"; break; fi
done
if [ -n "$BIN" ]; then
  if out="$("$BIN" config check --config "$DEST" 2>&1)"; then
    echo "  $out"
  else
    echo "install-engine-config: the installed config does not validate:" >&2
    echo "$out" | sed -n '1,20p' >&2
    exit 1
  fi
else
  echo "  engine not installed yet; config written unvalidated" >&2
  echo "  run ~/.bin/betterleaks-update, then scripts/verify-engine.py" >&2
fi
