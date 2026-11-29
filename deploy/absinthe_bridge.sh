#!/usr/bin/env bash
# Build + run the Absinthe bridge (guest Preferences <-> real phone signer).
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
PY="${PYTHON:-/Library/Frameworks/Python.framework/Versions/3.13/bin/python3}"
SRC="$ROOT/deploy/agent-src"; OUT="$ROOT/deploy/_absinthe_guest.js"
if [[ ! -f "$OUT" || "$SRC/absinthe_guest.js" -nt "$OUT" ]]; then
  echo "[absinthe] building guest agent…"
  ( cd "$SRC" && npx frida-compile absinthe_guest.js -o ../_absinthe_guest.js )
fi
exec "$PY" -u "$ROOT/deploy/absinthe_bridge.py" "$@"
