# AnisetteRemote tweak — operational runbook

Stop and (re)start the in-guest tweak and its host-side bridges, in **legacy** or
**strong** device-identity mode. For the design behind it see
[TXM-UPDATE.md](TXM-UPDATE.md) (injection, NAC, BAA) and
[FAIRPLAY-DEVICE.md](FAIRPLAY-DEVICE.md) (why strong is unproven for sign-in).

## What runs where

| Piece | Where | Purpose |
|---|---|---|
| `AnisetteRemote.dylib` | **guest** (`/usr/lib/TweakInject`, in akd + Preferences via ElleKit) | the tweak: anisette overlay, NAC/BAA hooks |
| `bridge.py` (anisette) | host, **:6972** | the mint / anisette headers |
| `absinthe_http_bridge.py` (NAC) | host, **:6973** | AppleAccount `AAAbsintheContext` NAC ops, relayed to the real phone |
| `baa_sign_bridge.py` (BAA) | host, **:6974** | phone-SEP BAA signature + cert (**strong only**) |
| reverse SSH tunnel | host→guest | works around the broken guest→vmnet-gateway TCP; forwards 6972/6973/6974 to the guest's `127.0.0.1` |

The guest is **Frida-free**; the host keeps the Frida link to the phone (as the
mint already does). Both modes need anisette (6972) and NAC (6973); **strong**
adds BAA (6974).

## Prerequisites

- `GUEST_IP` — the vphone guest, e.g. `192.168.64.11` (ssh root / `alpine`).
- `PHONE` — the real iPhone's Frida address, e.g. `192.168.0.216:27042`
  (reachable from the host; substitute your own).

```bash
cd /Volumes/Untitled/Workspace/Mixed/VPhoneCliAKD
GUEST_IP=192.168.64.11
PHONE=192.168.0.216:27042
```

## 1. Stop everything

```bash
# host: reverse tunnel (covers 6972/6973/6974) + the three bridges
pkill -f "ssh.*-R 6972:127.0.0.1:6972" 2>/dev/null
pkill -f "anisette-vsock-bridge/bridge.py" 2>/dev/null
pkill -f "absinthe_http_bridge.py"        2>/dev/null
pkill -f "baa_sign_bridge.py"             2>/dev/null

# guest: quiesce the tweak (with the bridges down it is inert)
sshpass -p alpine ssh root@"$GUEST_IP" \
  'launchctl kickstart -k system/com.apple.akd; launchctl kickstart -k system/com.apple.accountsd'
```

Confirm nothing is left:

```bash
pgrep -fl "ssh.*-R 6972|anisette-vsock-bridge/bridge.py|absinthe_http_bridge|baa_sign_bridge" \
  || echo "all stopped"
```

**Hard-detach the tweak** (optional — akd with no dylib at all; the next deploy
re-attaches it):

```bash
sshpass -p alpine ssh root@"$GUEST_IP" '
  mv /usr/lib/TweakInject/AnisetteRemote.dylib /usr/lib/TweakInject/AnisetteRemote.dylib.off 2>/dev/null
  launchctl kickstart -k system/com.apple.akd; launchctl kickstart -k system/com.apple.accountsd'
```

## 2. Start — legacy (classic anisette/Absinthe)

```bash
# (re)build + deploy the tweak
./deploy/build_tweak.sh
ldid -S guest/AnisetteRemote.tweak/AnisetteRemote.dylib
./deploy/deploy_tweak.sh "$GUEST_IP"

# NAC relay — needed in legacy too (AppleAccount sign-in in Preferences)
./deploy/run_absinthe_http.sh --phone "$PHONE" --port 6973 >/tmp/nac.log 2>&1 &

# anisette bridge + reverse tunnel; writes attestationMode=legacy to akd's real
# view and bounces akd. Run this LAST.
./deploy/run_bridge_tunnel.sh "$GUEST_IP"
```

## 3. Start — strong (phone-SEP BAA)

Same as legacy, plus the BAA bridge and `ATTEST_MODE=strong`:

```bash
./deploy/build_tweak.sh
ldid -S guest/AnisetteRemote.tweak/AnisetteRemote.dylib
./deploy/deploy_tweak.sh "$GUEST_IP"

./deploy/run_absinthe_http.sh --phone "$PHONE" --port 6973 >/tmp/nac.log 2>&1 &
./deploy/run_baa_sign.sh      --phone "$PHONE" --port 6974 >/tmp/baa.log 2>&1 &

ATTEST_MODE=strong ./deploy/run_bridge_tunnel.sh "$GUEST_IP"
```

> Strong presents a genuine SEP-backed BAA (signed by the real phone). Apple's
> sign-in server has been seen to **refuse** strong attestation for sign-in while
> accepting it for the App Store (see FAIRPLAY-DEVICE.md), so legacy is the safe
> default and strong is experimental.

## 4. Switch modes without rebuilding

The mode is whatever the **tunnel** last wrote to the plist, so just re-run it:

```bash
# -> strong
./deploy/run_baa_sign.sh --phone "$PHONE" --port 6974 >/tmp/baa.log 2>&1 &
ATTEST_MODE=strong ./deploy/run_bridge_tunnel.sh "$GUEST_IP"

# -> legacy (BAA bridge no longer needed)
pkill -f "baa_sign_bridge.py" 2>/dev/null
./deploy/run_bridge_tunnel.sh "$GUEST_IP"
```

## 5. Verify

```bash
# ports reachable from the guest (6974 only matters in strong)
sshpass -p alpine ssh root@"$GUEST_IP" \
  'for p in 6972 6973 6974; do curl -sf -m3 http://127.0.0.1:$p/health >/dev/null && echo "$p OK" || echo "$p —"; done'

# the config akd actually reads (real RootHide view), then the live log
sshpass -p alpine ssh root@"$GUEST_IP" 'cat /rootfs/var/mobile/Library/Caches/com.vphone.anisette-remote.plist'
sshpass -p alpine ssh root@"$GUEST_IP" 'tail -f /rootfs/var/mobile/Library/Caches/anisette_remote.log'
```

Expected in the log at Settings launch / sign-in:
- `AKNativeAnisetteService hooks installed`, `NAC proxied -[AAAbsintheContext …]`
- legacy: `isStrongDeviceIdentitySupported → NO (legacy)`, `mint OK …`
- strong: `isStrongDeviceIdentitySupported → … (attestationMode=strong)` and
  `BAA inject: set baaSignature(..)+baaCert(..) from phone SEP`

## Notes

- **Order matters only at the end**: start the bridges first, then the tunnel —
  it writes the plist and bounces akd last, so akd comes up with the bridges ready.
- **RootHide dual view**: the scripts write the config through `/rootfs` (akd's
  real view), not the jailbroken shell's bootstrap copy, or akd would read a stale
  fallback. See TXM-UPDATE.md.
- **Transport**: the reverse tunnel exists only because the direct guest→vmnet
  gateway (`192.168.64.1`) TCP is broken here; over the tunnel the guest talks to
  its own `127.0.0.1:6972/6973/6974`. If direct ever works, set `bridgeURL`/
  `nacBridgeURL`/`baaBridgeURL` to `192.168.64.1:…` and skip the tunnel.
- The background bridges log to `/tmp/nac.log` and `/tmp/baa.log`; open them in
  separate windows (no `>`/`&`) to watch live.
