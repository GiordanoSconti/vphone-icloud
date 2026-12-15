#!/usr/bin/env bash
# Install the boot-time tweak activation daemon on a vphone guest.
# It re-arms AnisetteRemote injection (global env + <jbroot>/.tweak-daemons +
# kickstart akd/accountsd) at every boot, after the data volume unlocks, so the
# guest comes up with the tweak live without the manual steps.
# Usage: ./deploy/install_tweak_activate.sh <guest-ip> [ssh-port=22]
set -euo pipefail
GUEST_IP="${1:?usage: $0 <guest-ip> [ssh-port=22]}"
SSH_PORT="${2:-22}"
ROOT="$(cd "$(dirname "$0")/.." && pwd)"

SSH=(sshpass -p alpine ssh -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -p "$SSH_PORT")
SCP=(sshpass -p alpine scp -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -P "$SSH_PORT")

echo "[activate] target root@$GUEST_IP:$SSH_PORT"
"${SSH[@]}" "root@$GUEST_IP" "mkdir -p /var/jb/usr/local/bin /var/jb/Library/LaunchDaemons"

"${SCP[@]}" "$ROOT/deploy/tweak-activate.sh" \
  "root@$GUEST_IP:/var/jb/usr/local/bin/vphone-tweak-activate.sh"
"${SCP[@]}" "$ROOT/deploy/com.vphone.tweak-activate.plist" \
  "root@$GUEST_IP:/var/jb/Library/LaunchDaemons/com.vphone.tweak-activate.plist"

"${SSH[@]}" "root@$GUEST_IP" 'bash -s' <<'EOF'
set -e
chmod 755 /var/jb/usr/local/bin/vphone-tweak-activate.sh
chmod 644 /var/jb/Library/LaunchDaemons/com.vphone.tweak-activate.plist
launchctl bootout system/com.vphone.tweak-activate 2>/dev/null || true
launchctl bootstrap system /var/jb/Library/LaunchDaemons/com.vphone.tweak-activate.plist 2>/dev/null \
  || launchctl load -w /var/jb/Library/LaunchDaemons/com.vphone.tweak-activate.plist
echo "[activate] installed and loaded; running once now"
/bin/sh /var/jb/usr/local/bin/vphone-tweak-activate.sh &
sleep 6
echo "--- log ---"; tail -3 /var/mobile/Library/Caches/vphone-tweak-activate.log 2>/dev/null || true
EOF

echo "[activate] done. It runs at every boot; verify after a reboot with:"
echo "  tail /var/mobile/Library/Caches/vphone-tweak-activate.log   (on the guest)"
