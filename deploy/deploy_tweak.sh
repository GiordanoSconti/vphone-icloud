#!/usr/bin/env bash
# Deploy AnisetteRemote into a running vphone guest (RootHide + ElleKit).
# Usage: ./deploy/deploy_tweak.sh <guest-ip> [ssh-port]
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
GUEST_IP="${1:-}"
SSH_PORT="${2:-22}"
TWEAK_DIR="$ROOT/guest/AnisetteRemote.tweak"
# RootHide/ElleKit: MobileSubstrate → /usr/lib/TweakInject
REMOTE_DL="/usr/lib/TweakInject"
REMOTE_PREF="/Library/Preferences"

if [[ -z "$GUEST_IP" ]]; then
  echo "usage: $0 <guest-ip> [ssh-port=22]" >&2
  exit 1
fi

if [[ ! -f "$TWEAK_DIR/AnisetteRemote.dylib" ]]; then
  "$ROOT/deploy/build_tweak.sh"
fi

# Sign the dylib on the HOST before shipping it. The Makefile does not sign, and
# the guest usually has no ldid, so an unsigned ad-hoc dylib would be silently
# skipped by libinjector/amfi and never inject into akd/accountsd. This host-side
# sign is the safety net (build_tweak.sh also signs); without it the tweak "loads
# nowhere" with no error. Needs ldid on the Mac (brew install ldid).
if command -v ldid >/dev/null 2>&1; then
  ldid -S "$TWEAK_DIR/AnisetteRemote.dylib"
  echo "[deploy] signed host-side (ldid -S)"
else
  echo "[deploy] WARNING: ldid not on host — dylib UNSIGNED, will NOT inject into daemons. Run: brew install ldid" >&2
fi

SSH=(sshpass -p alpine ssh -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -p "$SSH_PORT")
SCP=(sshpass -p alpine scp -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -P "$SSH_PORT")

echo "[deploy] target root@$GUEST_IP:$SSH_PORT"

"${SSH[@]}" "root@$GUEST_IP" "mkdir -p '$REMOTE_DL' '$REMOTE_PREF'"

"${SCP[@]}" \
  "$TWEAK_DIR/AnisetteRemote.dylib" \
  "$TWEAK_DIR/AnisetteRemote.plist" \
  "root@$GUEST_IP:$REMOTE_DL/"

# Config goes to a temp path, then into akd's REAL view (see the bash block).
"${SCP[@]}" \
  "$TWEAK_DIR/com.vphone.anisette-remote.plist" \
  "root@$GUEST_IP:/tmp/com.vphone.anisette-remote.plist"

# ldid ad-hoc if available on guest; else rely on JB amfi patches.
"${SSH[@]}" "root@$GUEST_IP" "bash -s" <<'EOF'
set -e
DL=/usr/lib/TweakInject
if command -v ldid >/dev/null 2>&1; then
  ldid -S "$DL/AnisetteRemote.dylib" || true
fi
chmod 755 "$DL/AnisetteRemote.dylib"
chmod 644 "$DL/AnisetteRemote.plist"
# akd / Preferences run in RootHide's REAL view, where the bootstrap copy of
# /Library/Preferences is invisible. The config lives in the real view via
# /rootfs (CONFIG_PATH primary + Caches fallback) plus the bootstrap copy.
#
# PRESERVE an existing config: run_bridge_tunnel.sh writes the live flags
# (bridgeURL, mescalRelay, paymentSheetFix, logBuyProduct, attestationMode). If we
# overwrote it here with the repo defaults, every redeploy would silently turn
# those features back off. So only SEED the defaults when no config exists yet;
# otherwise keep what the tunnel wrote. (Delete the file, or re-run the tunnel, to
# change flags.)
PRIMARY=/rootfs/var/mobile/Library/Caches/com.vphone.anisette-remote.plist
if [ -f "$PRIMARY" ]; then
  echo "[deploy] existing config preserved ($PRIMARY) — run run_bridge_tunnel.sh to change flags"
else
  echo "[deploy] no config yet; seeding repo defaults"
  for d in /rootfs/Library/Preferences /rootfs/var/mobile/Library/Caches /Library/Preferences /var/mobile/Library/Caches; do
    mkdir -p "$d" 2>/dev/null || true
    cp /tmp/com.vphone.anisette-remote.plist "$d/com.vphone.anisette-remote.plist" 2>/dev/null || true
    chmod 644 "$d/com.vphone.anisette-remote.plist" 2>/dev/null || true
  done
fi
rm -f /tmp/com.vphone.anisette-remote.plist 2>/dev/null || true
# Bounce akd/accountsd so hooks load and the config is re-read.
launchctl kickstart -k system/com.apple.akd 2>/dev/null || killall akd 2>/dev/null || true
launchctl kickstart -k system/com.apple.accountsd 2>/dev/null || killall accountsd 2>/dev/null || true
echo "[deploy] installed; akd/accountsd bounced (config seeded or preserved per above)"
ls -la "$DL"/AnisetteRemote*
EOF

echo "[deploy] done. Check guest log: /rootfs/var/mobile/Library/Caches/anisette_remote.log"
echo "[deploy] Ensure host bridge is up: ./deploy/run_bridge.sh"