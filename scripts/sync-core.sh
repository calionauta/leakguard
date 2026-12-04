#!/bin/sh
# sync-core.sh — copy core/ into the packages that ship it.
#
# Why this exists: pi resolves a git package from the REPOSITORY ROOT (it reads
# the root package.json and identifies git packages by repo URL, with no
# subdirectory support), while OpenCode installs an npm-shaped package that must
# be self-contained. So the repo keeps ONE source of truth in core/, and each
# package gets a copy at publish/install time.
#
# The copy is a build artifact, not a fork: this script overwrites it every time,
# so an edit made directly to packages/oc-leakguard/core/ is lost. That is
# intentional — two editable copies is exactly the drift this refactor removed.
#
# Usage: scripts/sync-core.sh          copy
#        scripts/sync-core.sh --check  fail if a copy is stale (use in CI)

set -eu

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
SRC="$ROOT/core"
MODE="${1:-}"

[ -d "$SRC" ] || { echo "missing $SRC" >&2; exit 1; }

stale=0
for pkg in oc-leakguard; do
  DST="$ROOT/packages/$pkg/core"
  if [ "$MODE" = "--check" ]; then
    if ! diff -r "$SRC" "$DST" >/dev/null 2>&1; then
      echo "  STALE  packages/$pkg/core differs from core/ — run scripts/sync-core.sh" >&2
      stale=$((stale + 1))
    fi
  else
    rm -rf "$DST"
    mkdir -p "$DST"
    cp "$SRC"/*.ts "$DST"/
    echo "synced core/ -> packages/$pkg/core/"
  fi
done

if [ "$MODE" = "--check" ]; then
  # Versions drift the same way the core/ copies did: nothing compared them, so
  # packages/pi-leakguard sat at 0.13.2 through two releases while the root went
  # to 0.13.4. The sub-packages are name reservations, not published artifacts,
  # but a stale version is still a lie in the same way a stale copy is.
  ROOTVER=$(sed -n 's/^  *"version": *"\([^"]*\)".*/\1/p' "$ROOT/package.json" | head -1)
  for pkg in pi-leakguard oc-leakguard; do
    PKGVER=$(sed -n 's/^  *"version": *"\([^"]*\)".*/\1/p' "$ROOT/packages/$pkg/package.json" | head -1)
    if [ "$PKGVER" != "$ROOTVER" ]; then
      echo "  STALE  packages/$pkg/package.json is $PKGVER, root is $ROOTVER" >&2
      stale=$((stale + 1))
    fi
  done

  if [ "$stale" -eq 0 ]; then
    echo "core/ copies are in sync; package versions match $ROOTVER"
    exit 0
  fi
  exit 1
fi
