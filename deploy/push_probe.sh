#!/usr/bin/env bash
# Build + run the read-only push-token probe. Args are passed to push_probe.py.
#   ./deploy/push_probe.sh --host 192.168.64.10:27042   # guest
#   ./deploy/push_probe.sh --usb                        # real iPhone
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
PY="${PYTHON:-/Library/Frameworks/Python.framework/Versions/3.13/bin/python3}"
( cd "$ROOT/deploy/agent-src" && npx frida-compile push_probe.js -o ../_push_probe.js )
exec "$PY" -u "$ROOT/deploy/push_probe.py" "$@"
