#!/usr/bin/env bash
# Work around broken guest→vmnet-gateway TCP (the NAT gateway at 192.168.64.1
# hands the host an invalid accepted socket: ENOTCONN/EINVAL). Reverse-forward
# guest localhost → host bridges, and point the tweak's config there.
#   6972  anisette mint   (host/anisette-vsock-bridge/bridge.py)
#   6974  BAA sign        (deploy/baa_sign_bridge.py — only for attestationMode=strong)
#   6973  Absinthe/NAC    (deploy/absinthe_http_bridge.py — start it separately
#                          with --phone; forwarding the port here is harmless
#                          even before it is up)
# Usage: ./deploy/run_bridge_tunnel.sh [guest-ip=192.168.64.11] [ssh-port=22]
set -euo pipefail

GUEST_IP="${1:-192.168.64.11}"
SSH_PORT="${2:-22}"
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
SSHPASS_PW="${SSHPASS_PW:-alpine}"

SSH=(sshpass -p "$SSHPASS_PW" ssh -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null)

# 1) Host anisette bridge up?
if ! curl -sf -m 2 "http://127.0.0.1:6972/health" >/dev/null; then
  echo "[tunnel] starting host bridge..."
  nohup python3 "$ROOT/host/anisette-vsock-bridge/bridge.py" >>/tmp/anisette-bridge.log 2>&1 &
  disown || true
  for _ in $(seq 1 30); do
    curl -sf -m 1 "http://127.0.0.1:6972/health" >/dev/null && break
    sleep 0.2
  done
fi

# 2) (Re)open the reverse tunnel: both ports in one connection.
pkill -f "ssh.*-R 6972:127.0.0.1:6972.*${GUEST_IP}" 2>/dev/null || true
sleep 0.2
"${SSH[@]}" \
  -o ExitOnForwardFailure=yes \
  -o ServerAliveInterval=15 \
  -f -N \
  -R 6972:127.0.0.1:6972 \
  -R 6973:127.0.0.1:6973 \
  -R 6974:127.0.0.1:6974 \
  -p "$SSH_PORT" "root@${GUEST_IP}"

# 3) Point the tweak at the tunnel endpoints. The tweak reads CONFIG_PATH
#    (/Library/Preferences/...) first, then the Caches fallback — but akd and
#    Preferences run in RootHide's REAL view, where a plain `cat >` from this
#    jailbroken shell (the bootstrap copy) is NOT visible. Write the real view
#    via /rootfs (both primary and fallback), plus the bootstrap copy for any
#    bootstrap-view process. bridgeURL -> 6972, nacBridgeURL -> 6973.
MODE="${ATTEST_MODE:-legacy}"
"${SSH[@]}" -p "$SSH_PORT" "root@${GUEST_IP}" 'bash -s' "$MODE" <<'REMOTE'
set -e
MODE="${1:-legacy}"
PLIST_CONTENT="<?xml version=\"1.0\" encoding=\"UTF-8\"?>
<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">
<plist version=\"1.0\">
<dict>
	<key>bridgeURL</key>
	<string>http://127.0.0.1:6972</string>
	<key>nacBridgeURL</key>
	<string>http://127.0.0.1:6973</string>
	<key>baaBridgeURL</key>
	<string>http://127.0.0.1:6974</string>
	<key>attestationMode</key>
	<string>${MODE}</string>
</dict>
</plist>"
# Targets akd / Preferences actually read (real view via /rootfs), plus the
# bootstrap copy. mkdir + write are best-effort per target.
for d in /rootfs/Library/Preferences /rootfs/var/mobile/Library/Caches /Library/Preferences /var/mobile/Library/Caches; do
  mkdir -p "$d" 2>/dev/null || true
  printf '%s\n' "$PLIST_CONTENT" > "$d/com.vphone.anisette-remote.plist" 2>/dev/null || true
done
echo "[tunnel] plist written (real view + bootstrap)"
# Bounce the daemons so they re-read the config and re-inject (akd early-boot
# with a passcode needs this after unlock anyway). Settings/Preferences reloads
# when the user reopens it, so it is not force-killed here.
launchctl kickstart -k system/com.apple.akd 2>/dev/null || killall akd 2>/dev/null || true
launchctl kickstart -k system/com.apple.accountsd 2>/dev/null || killall accountsd 2>/dev/null || true
REMOTE

# 4) Verify the tunnel path end to end from the guest.
"${SSH[@]}" -p "$SSH_PORT" "root@${GUEST_IP}" \
  'curl -sf -m 5 http://127.0.0.1:6972/health >/dev/null && echo "[tunnel] guest → 127.0.0.1:6972 (anisette) OK"; \
   curl -sf -m 5 http://127.0.0.1:6973/health >/dev/null && echo "[tunnel] guest → 127.0.0.1:6973 (nac) OK" || echo "[tunnel] 6973 (nac) not answering yet — start deploy/run_absinthe_http.sh --phone <ip>"'

echo "[tunnel] ready (guest localhost:6972/6973 → host bridges; config written to akd's real view)"
