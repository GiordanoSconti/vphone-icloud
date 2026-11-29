#!/usr/bin/env bash
# From guest (via SSH): hit the host bridge and print Device-Id / Client-Info.
# Usage: ./deploy/smoke_mint.sh <guest-ip> [ssh-port] [bridge-url]
set -euo pipefail

GUEST_IP="${1:-}"
SSH_PORT="${2:-22}"
BRIDGE_URL="${3:-http://192.168.64.1:6972}"

if [[ -z "$GUEST_IP" ]]; then
  echo "usage: $0 <guest-ip> [ssh-port=22] [bridge-url]" >&2
  exit 1
fi

SSH=(sshpass -p alpine ssh -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -p "$SSH_PORT")

echo "[smoke] probing bridge from guest via $BRIDGE_URL"
"${SSH[@]}" "root@$GUEST_IP" "bash -s" <<EOF
set -e
URL="$BRIDGE_URL"
echo "== health =="
curl -sS --max-time 15 "\$URL/health" | head -c 800; echo
echo "== get_headers =="
curl -sS --max-time 90 "\$URL/v1/get_headers?fresh=1" -o /tmp/anisette_mint.json
python3 - <<'PY' || plutil -p /tmp/anisette_mint.json 2>/dev/null || cat /tmp/anisette_mint.json
import json
d=json.load(open("/tmp/anisette_mint.json"))
keys=["X-Mme-Device-Id","X-MMe-Client-Info","X-Apple-I-MD-M","X-Apple-I-MD","X-Apple-I-MD-LU","X-Apple-I-Client-Time"]
for k in keys:
    v=d.get(k,"")
    if isinstance(v,str) and len(v)>64: v=v[:64]+"…"
    print(f"{k}: {v}")
bad = d.get("X-Mme-Device-Id","")
if bad.startswith("0000FE01"):
    print("FAIL: Device-Id still looks like vphone UDID")
    raise SystemExit(2)
if "vphone" in str(d.get("X-MMe-Client-Info","")).lower():
    print("FAIL: Client-Info looks like guest spoof")
    raise SystemExit(3)
print("OK: identity does not look like guest vphone defaults")
PY
echo "== tweak log (tail) =="
tail -n 40 /tmp/anisette_remote.log 2>/dev/null || echo "(no tweak log yet — open Settings → Apple ID once)"
EOF
