#!/usr/bin/env bash
# Run the resident AnisetteRemote Frida agent against the guest akd.
# Rebuilds the bundled agent if sources changed. Keep this running during sign-in.
#   ./deploy/run_agent.sh [frida-host] [bridge-url]
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
HOST="${1:-192.168.64.10:27042}"
BRIDGE="${2:-http://127.0.0.1:6972}"
PHONE="${3:-${PHONE_FRIDA:-192.168.0.216:27042}}"
PY="${PYTHON:-/Library/Frameworks/Python.framework/Versions/3.13/bin/python3}"

SRC="$ROOT/deploy/agent-src"
OUT="$ROOT/deploy/_agent.js"
if [[ ! -f "$OUT" || "$SRC/agent.js" -nt "$OUT" ]]; then
  echo "[run_agent] (re)building agent bundle…"
  ( cd "$SRC" && [[ -d node_modules ]] || npm install >/dev/null 2>&1; npm run build )
fi

echo "[run_agent] host=$HOST bridge=$BRIDGE phone=$PHONE  (Ctrl-C to stop)"
exec "$PY" -u "$ROOT/deploy/anisette_frida_agent.py" --host "$HOST" --bridge "$BRIDGE" --phone "$PHONE"
