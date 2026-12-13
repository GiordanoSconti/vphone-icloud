#!/usr/bin/env bash
# Run the BAA-sign bridge (strong attestationMode). The guest tweak POSTs each
# attestation hash here; the real phone's SEP signs it and returns the BAA
# signature + cert. Needs the phone reachable by frida (as the mint already is);
# the guest needs no Frida. Over the reverse tunnel, forward this port too:
#   ssh -R 6974:127.0.0.1:6974 root@<guest-ip>
#   ./deploy/run_baa_sign.sh [--phone 192.168.0.216:27042] [--port 6974]
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
PY="${PYTHON:-/Library/Frameworks/Python.framework/Versions/3.13/bin/python3}"
exec "$PY" -u "$ROOT/deploy/baa_sign_bridge.py" "$@"
