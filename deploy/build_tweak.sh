#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT/guest/AnisetteRemote.tweak"
make clean all
# The Makefile does NOT codesign. An unsigned ad-hoc dylib is silently skipped
# by ElleKit's libinjector / amfi and never injects into akd/accountsd (no
# crash, no log — just "no tweak"). Sign ad-hoc here, host-side.
if command -v ldid >/dev/null 2>&1; then
  ldid -S AnisetteRemote.dylib
  echo "signed: ldid -S AnisetteRemote.dylib"
else
  echo "WARNING: ldid not found on host — AnisetteRemote.dylib is UNSIGNED and will NOT inject. Install it: brew install ldid" >&2
fi
echo "OK: $ROOT/guest/AnisetteRemote.tweak/AnisetteRemote.dylib"
