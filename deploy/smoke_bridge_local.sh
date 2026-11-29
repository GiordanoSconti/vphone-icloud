#!/usr/bin/env bash
# Local bridge smoke without Frida / guest VM.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
PY=python3
UP_PORT=19711
BR_PORT=19712

"$PY" - <<PY &
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
PAYLOAD = {
    "X-Apple-I-MD": "bW9ja01E",
    "X-Apple-I-MD-M": "bW9ja01ETQ",
    "X-Apple-I-MD-LU": "a" * 64,
    "X-Apple-I-MD-RINFO": "17106176",
    "X-MMe-Client-Info": "<iPhone10,4> <iPhone OS;16.7;20H19> <com.apple.AuthKit/1 (com.apple.akd/1.0)>",
    "X-Mme-Device-Id": "00112233445566778899AABBCCDDEEFF",
    "X-Apple-I-Client-Time": "2026-11-24T01:00:00Z",
    "serialNumber": "0",
    "clientProductType": "iPhone10,4",
    "locale": "en_US",
    "timeZone": "Europe/Rome",
    "countryCode": "US",
}
class H(BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def do_GET(self):
        body = json.dumps({"ok": True, "backend": "mock"} if self.path.startswith("/health") else PAYLOAD).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)
HTTPServer(("127.0.0.1", $UP_PORT), H).serve_forever()
PY
UP_PID=$!

cleanup() {
  kill "$UP_PID" "$BR_PID" 2>/dev/null || true
  wait "$UP_PID" "$BR_PID" 2>/dev/null || true
}
trap cleanup EXIT

for i in $(seq 1 50); do
  if curl -sf -m 1 "http://127.0.0.1:${UP_PORT}/health" >/dev/null; then
    break
  fi
  sleep 0.2
done
curl -sf -m 3 "http://127.0.0.1:${UP_PORT}/health" >/dev/null

"$PY" "$ROOT/host/anisette-vsock-bridge/bridge.py" \
  --upstream "http://127.0.0.1:${UP_PORT}" \
  --bind 127.0.0.1 \
  --port "$BR_PORT" &
BR_PID=$!

for i in $(seq 1 50); do
  if curl -sf -m 1 "http://127.0.0.1:${BR_PORT}/health" >/dev/null; then
    break
  fi
  sleep 0.2
done

echo "== bridge health =="
curl -sf -m 5 "http://127.0.0.1:${BR_PORT}/health"
echo
echo "== mint =="
curl -sf -m 5 "http://127.0.0.1:${BR_PORT}/v1/get_headers?fresh=1" | tee /tmp/vphonecliakd_mint.json
echo
"$PY" - <<'PY'
import json
d=json.load(open("/tmp/vphonecliakd_mint.json"))
assert d["X-Mme-Device-Id"] == "00112233445566778899AABBCCDDEEFF"
assert "com.apple.akd" in d["X-MMe-Client-Info"]
assert d["X-Apple-I-MD"] and d["X-Apple-I-MD-M"]
print("OK: local bridge mint proxy works")
PY
