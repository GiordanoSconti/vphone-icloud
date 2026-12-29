#!/usr/bin/env bash
# Deploy AnisetteRemote into a running vphone guest (RootHide + ElleKit).
# Usage: ./deploy/deploy_tweak.sh <guest-ip> [ssh-port]
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
GUEST_IP="${1:-}"
SSH_PORT="${2:-22}"
TWEAK_DIR="$ROOT/guest/AnisetteRemote.tweak"
REMOTE_DL="/usr/lib/TweakInject"
REMOTE_PREF="/Library/Preferences"

if [[ -z "$GUEST_IP" ]]; then
  echo "usage: $0 <guest-ip> [ssh-port=22]" >&2
  exit 1
fi

if [[ ! -f "$TWEAK_DIR/AnisetteRemote.dylib" ]]; then
  "$ROOT/deploy/build_tweak.sh"
fi

# Sign host-side (guest usually has no ldid; unsigned dylib is silently skipped).
if command -v ldid >/dev/null 2>&1; then
  ldid -S "$TWEAK_DIR/AnisetteRemote.dylib"
  echo "[deploy] signed host-side (ldid -S)"
else
  echo "[deploy] WARNING: ldid not on host — dylib UNSIGNED, will NOT inject. Run: brew install ldid" >&2
fi

SSH=(sshpass -p alpine ssh -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o ConnectTimeout=12 -p "$SSH_PORT")
SCP=(sshpass -p alpine scp -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o ConnectTimeout=12 -P "$SSH_PORT")

# Rapid reconnects to the guest sometimes exceed dropbear MaxAuthTries
# ("Too many authentication failures"); retry each op with a pause.
rssh()    { local n=0; until "${SSH[@]}" "$@"; do n=$((n+1)); [ "$n" -ge 6 ] && { echo "[deploy] ssh FAILED after retries" >&2; return 1; }; echo "  (ssh retry $n...)" >&2; sleep 3; done; }
rscp()    { local n=0; until "${SCP[@]}" "$@"; do n=$((n+1)); [ "$n" -ge 6 ] && { echo "[deploy] scp FAILED after retries" >&2; return 1; }; echo "  (scp retry $n...)" >&2; sleep 3; done; }
# stdin-fed ssh (re-feeds input each attempt so retries are not truncated)
rsshin()  { local dst="$1" cmd="$2" input="$3" n=0; until "${SSH[@]}" "$dst" "$cmd" <<<"$input"; do n=$((n+1)); [ "$n" -ge 6 ] && { echo "[deploy] ssh(block) FAILED after retries" >&2; return 1; }; echo "  (ssh retry $n...)" >&2; sleep 3; done; }

echo "[deploy] target root@$GUEST_IP:$SSH_PORT"

rssh "root@$GUEST_IP" "mkdir -p '$REMOTE_DL' '$REMOTE_PREF'"
rscp "$TWEAK_DIR/AnisetteRemote.dylib" "$TWEAK_DIR/AnisetteRemote.plist" "root@$GUEST_IP:$REMOTE_DL/"
rscp "$TWEAK_DIR/com.vphone.anisette-remote.plist" "root@$GUEST_IP:/tmp/com.vphone.anisette-remote.plist"

REMOTE_SCRIPT=$(cat <<'EOF'
set -e
DL=/usr/lib/TweakInject
mkdir -p "$DL" /Library/Preferences 2>/dev/null || true
if command -v ldid >/dev/null 2>&1; then ldid -S "$DL/AnisetteRemote.dylib" || true; fi
chmod 755 "$DL/AnisetteRemote.dylib"
chmod 644 "$DL/AnisetteRemote.plist"
# PRESERVE an existing config (run_bridge_tunnel.sh writes the live flags); only SEED
# the repo defaults when no config exists yet.
PRIMARY=/rootfs/var/mobile/Library/Caches/com.vphone.anisette-remote.plist
if [ -f "$PRIMARY" ]; then
  echo "[deploy] existing config preserved ($PRIMARY)"
else
  echo "[deploy] no config yet; seeding repo defaults"
  for d in /rootfs/Library/Preferences /rootfs/var/mobile/Library/Caches /Library/Preferences /var/mobile/Library/Caches; do
    mkdir -p "$d" 2>/dev/null || true
    cp /tmp/com.vphone.anisette-remote.plist "$d/com.vphone.anisette-remote.plist" 2>/dev/null || true
    chmod 644 "$d/com.vphone.anisette-remote.plist" 2>/dev/null || true
  done
fi
rm -f /tmp/com.vphone.anisette-remote.plist 2>/dev/null || true
launchctl kickstart -k system/com.apple.akd 2>/dev/null || killall akd 2>/dev/null || true
launchctl kickstart -k system/com.apple.accountsd 2>/dev/null || killall accountsd 2>/dev/null || true
echo "[deploy] installed; akd/accountsd bounced"
ls -la "$DL"/AnisetteRemote*
EOF
)
rsshin "root@$GUEST_IP" "bash -s" "$REMOTE_SCRIPT"

echo "[deploy] done. Log: /rootfs/var/mobile/Library/Caches/anisette_remote.log"
echo "[deploy] Ensure host bridge is up: ./deploy/run_bridge.sh"
