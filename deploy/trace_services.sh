#!/usr/bin/env bash
# Build + run the read-only iCloud-service-layer tracer on the guest.
#   ./deploy/trace_services.sh [--procs accountsd,cloudd] [--host IP:PORT]
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
PY="${PYTHON:-/Library/Frameworks/Python.framework/Versions/3.13/bin/python3}"
SRC="$ROOT/deploy/agent-src"; OUT="$ROOT/deploy/_trace.js"
if [[ ! -f "$OUT" || "$SRC/trace.js" -nt "$OUT" ]]; then
  echo "[trace] building agent…"
  ( cd "$SRC" && npx frida-compile trace.js -o ../_trace.js )
fi
exec "$PY" -u "$ROOT/deploy/trace_services.py" "$@"
