#!/usr/bin/env bash
# Run the BAA *identity* bridge (User BAA via DeviceIdentity on the phone's SEP)
# on the same port the guest expects for strong attestationMode (6974).
# Drop-in for run_baa_sign.sh: POST /v1/baa/sign returns {ok,sig,cert}; it
# auto-mints a User-BAA leaf (sign-oid, default 8.7) and signs with digest256
# for 32-byte AuthKit hashes. GET /v1/baa/issue?oids=...&acprot=...&acflags=...
# mints arbitrary-OID User BAA (e.g. commerce 8.6 + AccessControls).
#   ./deploy/run_baa_identity.sh [--phone 192.168.0.216:27042] [--port 6974] [--sign-oid 1.2.840.113635.100.8.7]
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
PY="${PYTHON:-/Library/Frameworks/Python.framework/Versions/3.13/bin/python3}"
exec "$PY" -u "$ROOT/deploy/baa_identity_bridge.py" "$@"
