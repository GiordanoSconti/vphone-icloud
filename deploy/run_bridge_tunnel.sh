#!/usr/bin/env bash
# Work around broken guest→vmnet-gateway TCP (accept returns ENOTCONN/EINVAL):
# reverse-forward guest localhost:6972 → host bridge :6972.
# Usage: ./deploy/run_bridge_tunnel.sh [guest-ip=192.168.64.10] [ssh-port=22]
set -euo pipefail

GUEST_IP="${1:-192.168.64.10}"
SSH_PORT="${2:-22}"
ROOT="$(cd "$(dirname "$0")/.." && pwd)"

if ! curl -sf -m 2 "http://127.0.0.1:6972/health" >/dev/null; then
  echo "[tunnel] starting host bridge..."
  nohup python3 "$ROOT/host/anisette-vsock-bridge/bridge.py" >>/tmp/anisette-bridge.log 2>&1 &
  disown || true
  for _ in $(seq 1 30); do
    curl -sf -m 1 "http://127.0.0.1:6972/health" >/dev/null && break
    sleep 0.2
  done
fi

pkill -f "ssh.*-R 6972:127.0.0.1:6972.*${GUEST_IP}" 2>/dev/null || true
sleep 0.2

sshpass -p alpine ssh \
  -o StrictHostKeyChecking=no \
  -o UserKnownHostsFile=/dev/null \
  -o ExitOnForwardFailure=yes \
  -o ServerAliveInterval=15 \
  -f -N -R 6972:127.0.0.1:6972 \
  -p "$SSH_PORT" "root@${GUEST_IP}"

# Point tweak at the tunnel endpoint.
sshpass -p alpine ssh \
  -o StrictHostKeyChecking=no \
  -o UserKnownHostsFile=/dev/null \
  -p "$SSH_PORT" "root@${GUEST_IP}" 'cat > /Library/Preferences/com.vphone.anisette-remote.plist <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>bridgeURL</key>
	<string>http://127.0.0.1:6972</string>
</dict>
</plist>
EOF
killall akd 2>/dev/null || true
killall accountsd 2>/dev/null || true
curl -sf -m 5 http://127.0.0.1:6972/health >/dev/null && echo "[tunnel] guest → 127.0.0.1:6972 OK"'

echo "[tunnel] ready (guest localhost:6972 → host bridge)"
