#!/usr/bin/env bash
# Run the Mescal/FairPlay-SAP-over-HTTP bridge (Frida-less guest path).
# The guest tweak POSTs each AMSMescalFairPlay op (open/exchange/sign/prime/
# verify/verifyPrime/complete/teardown) here; this process relays it to the real
# phone over Frida and returns the phone-computed answer, so the App Store
# "Get"/buyProduct SAP session is signed by the phone's FairPlay SEP.
#
#   ./deploy/run_mescal_http.sh [--phone 192.168.0.216:27042] [--port 6975]
#
# Needs the phone reachable by frida (as the anisette mint already is) AND an App
# Store FairPlay identity on it (open the App Store on the phone once). The guest
# needs no Frida. Over the reverse tunnel, forward this port too:
#   ssh -R 6975:127.0.0.1:6975 root@<guest-ip>
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
PY="${PYTHON:-/Library/Frameworks/Python.framework/Versions/3.13/bin/python3}"
exec "$PY" -u "$ROOT/deploy/mescal_http_bridge.py" "$@"
