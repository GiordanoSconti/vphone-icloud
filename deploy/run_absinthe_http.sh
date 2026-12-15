#!/usr/bin/env bash
# Run the Absinthe/NAC-over-HTTP bridge (Frida-less guest path).
# The guest tweak POSTs each AAAbsintheContext NAC op here; this process relays
# it to the real phone over Frida and returns the phone-computed answer.
#
#   ./deploy/run_absinthe_http.sh [--phone 192.168.0.216:27042] [--port 6973]
#
# Needs the phone reachable by frida (as the anisette mint already does). The
# guest needs no Frida. If the guest reaches the host over the reverse tunnel,
# forward this port too:  ssh -R 6973:127.0.0.1:6973 root@<guest-ip>
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
PY="${PYTHON:-/Library/Frameworks/Python.framework/Versions/3.13/bin/python3}"
exec "$PY" -u "$ROOT/deploy/absinthe_http_bridge.py" "$@"
