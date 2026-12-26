#!/usr/bin/env bash
# Work around broken guest→vmnet-gateway TCP (the NAT gateway at 192.168.64.1
# hands the host an invalid accepted socket: ENOTCONN/EINVAL). Reverse-forward
# guest localhost → host bridges, and point the tweak's config there.
#   6972  anisette mint   (host/anisette-vsock-bridge/bridge.py)
#   6974  BAA sign        (deploy/baa_sign_bridge.py — only for attestationMode=strong)
#   6973  Absinthe/NAC    (deploy/absinthe_http_bridge.py — start it separately
#                          with --phone; forwarding the port here is harmless
#                          even before it is up)
#   6975  Mescal/FairPlay-SAP (deploy/mescal_http_bridge.py — only for MESCAL=on,
#                          the App Store "Get"/buyProduct path; start it separately
#                          with --phone; forwarding the port is harmless if down)
# Usage: ./deploy/run_bridge_tunnel.sh [guest-ip=192.168.64.11] [ssh-port=22]
# Env:   ATTEST_MODE=legacy|strong  SHEET_FIX=off|legacy  MESCAL=off|on
#        AUTHDLG=off|on  (present the authorization password sheet in the App Store
#                         UI app; defaults to follow MESCAL. When on, the App Store
#                         app is killed so it relaunches with the presenter.)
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
  -R 6975:127.0.0.1:6975 \
  -p "$SSH_PORT" "root@${GUEST_IP}"
# push bridge (6978) in its OWN best-effort connection: ExitOnForwardFailure=no
# so a stale 6978 listener (e.g. a leftover manual push tunnel) never brings
# down the core tunnel above.
pkill -f "ssh.*-R 6978:127.0.0.1:6978.*${GUEST_IP}" 2>/dev/null || true
sleep 0.5
"${SSH[@]}" \
  -o ExitOnForwardFailure=no \
  -o ServerAliveInterval=15 \
  -f -N \
  -R 6978:127.0.0.1:6978 \
  -p "$SSH_PORT" "root@${GUEST_IP}" 2>/dev/null || echo "[tunnel] 6978 (push) busy — skipped (non-fatal)"

# 3) Point the tweak at the tunnel endpoints. The tweak reads CONFIG_PATH
#    (/Library/Preferences/...) first, then the Caches fallback — but akd and
#    Preferences run in RootHide's REAL view, where a plain `cat >` from this
#    jailbroken shell (the bootstrap copy) is NOT visible. Write the real view
#    via /rootfs (both primary and fallback), plus the bootstrap copy for any
#    bootstrap-view process. bridgeURL -> 6972, nacBridgeURL -> 6973.
MODE="${ATTEST_MODE:-legacy}"
SHEET="${SHEET_FIX:-off}"
MESCAL="${MESCAL:-off}"
AUTHDLG="${AUTHDLG:-$MESCAL}"
IDSPOOF="${IDSPOOF:-on}"
"${SSH[@]}" -p "$SSH_PORT" "root@${GUEST_IP}" 'bash -s' "$MODE" "$SHEET" "$MESCAL" "$AUTHDLG" "$IDSPOOF" <<'REMOTE'
set -e
MODE="${1:-legacy}"
SHEET="${2:-off}"
MESCAL="${3:-off}"
AUTHDLG="${4:-off}"
IDSPOOF="${5:-on}"
MREL="<false/>"; [ "$MESCAL" = on ] && MREL="<true/>"
# Identity spoof (serial/guid -> phone). Default on; off makes the purchase
# identity consistent with the VM account for diagnosing the buyProduct gate.
ISPF="<true/>"; [ "$IDSPOOF" = off ] && ISPF="<false/>"
# Turn on the buyProduct observer whenever the Mescal relay is on (store verdict).
LBUY="<false/>"; [ "$MESCAL" = on ] && LBUY="<true/>"
# Present the authorization password sheet in the App Store UI app.
ADLG="<false/>"; [ "$AUTHDLG" = on ] && ADLG="<true/>"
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
	<key>mescalBridgeURL</key>
	<string>http://127.0.0.1:6975</string>
	<key>attestationMode</key>
	<string>${MODE}</string>
	<key>paymentSheetFix</key>
	<string>${SHEET}</string>
	<key>mescalRelay</key>
	${MREL}
	<key>logBuyProduct</key>
	${LBUY}
	<key>authDialog</key>
	${ADLG}
	<key>pushRelay</key>
	<true/>
	<key>idSpoofMG</key>
	${ISPF}
</dict>
</plist>"
# Targets akd / Preferences actually read (real view via /rootfs), plus the
# bootstrap copy. mkdir + write are best-effort per target.
for d in /rootfs/Library/Preferences /rootfs/var/mobile/Library/Caches /Library/Preferences /var/mobile/Library/Caches; do
  mkdir -p "$d" 2>/dev/null || true
  printf '%s\n' "$PLIST_CONTENT" > "$d/com.vphone.anisette-remote.plist" 2>/dev/null || true
done
echo "[tunnel] plist written (real view + bootstrap; mescalRelay=$MESCAL idSpoofMG=$IDSPOOF)"
# Bounce the daemons so they re-read the config and re-inject (akd early-boot
# with a passcode needs this after unlock anyway). Settings/Preferences reloads
# when the user reopens it, so it is not force-killed here.
launchctl kickstart -k system/com.apple.akd 2>/dev/null || killall akd 2>/dev/null || true
launchctl kickstart -k system/com.apple.accountsd 2>/dev/null || killall accountsd 2>/dev/null || true
# appstored drives the purchase sheet (SHEET) and the buyProduct SAP (MESCAL);
# bounce it when either is on so the relay/fix loads in it.
if [ "$SHEET" != off ] || [ "$MESCAL" = on ]; then
  launchctl kickstart -k system/com.apple.appstored 2>/dev/null || killall appstored 2>/dev/null || true
fi
# The App Store UI app only loads the authorization-dialog presenter on a fresh
# launch, so kill it (the user reopens it) when AUTHDLG is on.
if [ "$AUTHDLG" = on ]; then
  killall AppStore 2>/dev/null || true
  echo "[tunnel] App Store app killed — reopen it on the guest to load the auth-dialog presenter"
fi
REMOTE

# 4) Verify the tunnel path end to end from the guest.
"${SSH[@]}" -p "$SSH_PORT" "root@${GUEST_IP}" \
  'curl -sf -m 5 http://127.0.0.1:6972/health >/dev/null && echo "[tunnel] guest → 127.0.0.1:6972 (anisette) OK"; \
   curl -sf -m 5 http://127.0.0.1:6973/health >/dev/null && echo "[tunnel] guest → 127.0.0.1:6973 (nac) OK" || echo "[tunnel] 6973 (nac) not answering yet — start deploy/run_absinthe_http.sh --phone <ip>"; \
   curl -sf -m 5 http://127.0.0.1:6975/health >/dev/null && echo "[tunnel] guest → 127.0.0.1:6975 (mescal) OK" || echo "[tunnel] 6975 (mescal) not answering yet — start deploy/run_mescal_http.sh --phone <ip> (only needed for the App Store Get path)"'

echo "[tunnel] ready (guest localhost:6972/6973/6974/6975 → host bridges; config written to akd's real view)"
