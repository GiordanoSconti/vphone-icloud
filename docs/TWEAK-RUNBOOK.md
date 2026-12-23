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
| `mescal_http_bridge.py` (SAP) | host, **:6975** | phone-SEP FairPlay SAP (Mescal) ops, relayed to the real phone (**App Store "Get"/buyProduct only**) |
| reverse SSH tunnel | host→guest | works around the broken guest→vmnet-gateway TCP; forwards 6972/6973/6974/6975 to the guest's `127.0.0.1` |

The guest is **Frida-free**; the host keeps the Frida link to the phone (as the
mint already does). Both modes need anisette (6972) and NAC (6973); **strong**
adds BAA (6974); the App Store **download** path adds Mescal/SAP (6975).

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
pkill -f "mescal_http_bridge.py"          2>/dev/null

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

## 3b. App Store authorization sheet (the "Angel" dialog)

If the App Store authorization/payment sheet never appears, enable the opt-in fix:
`AMSPaymentSheetTask` is steered off the SPK/`ServicesPaymentAngel` path (which never
launches the Angel on this guest) onto the AuthKit sheet that the working iCloud dialogs
use, and its nil presenting-scene getters are filled with the App Store scene. The tweak
installs this in `appstored` (lazy class, so it also watches image loads).

```bash
# with the bridges + tunnel already up, add the sheet fix and bounce appstored:
SHEET_FIX=legacy ./deploy/run_bridge_tunnel.sh "$GUEST_IP"
```

Or set `paymentSheetFix` = `legacy` in the plist by hand and bounce appstored. Watch for
`payment sheet fix: legacy — pinned N SPK getter(s)` in the log, then retry the download.
Turn it off with `SHEET_FIX=off` (default) and bounce appstored.

## 3c. App Store download (Mescal / FairPlay SAP)

The payment-sheet fix (3b) only makes the dialog **appear**. Completing the download
still needs a FairPlay SAP (Mescal) session the store accepts, which the SEP-less guest
cannot build — its `fairplayd` `signSapSetup` answers `Error`. The **Mescal relay** forwards
each `-[AMSMescalFairPlay …]` op (open/exchange/sign/prime/verify/complete) to the real
phone's FairPlay SEP over HTTP (`mescal_http_bridge.py`), the in-guest equivalent of what
`fp_sap_bridge.py` did over Frida. One phone SAP session is opened per guest
`AMSMescalFairPlay` instance; the tweak installs the hooks in `accountsd`/`appstored`
(lazy class, so it also watches image loads).

The phone process must have an **App Store FairPlay identity** — open the App Store on the
real phone once so its SEP has a cached SAP certificate. Needs the sheet fix (3b) too.

```bash
# start the Mescal relay against the phone…
./deploy/run_mescal_http.sh --phone "$PHONE" --port 6975 >/tmp/mescal.log 2>&1 &

# …then bring the sheet fix + relay up together and bounce appstored/accountsd:
SHEET_FIX=legacy MESCAL=on ./deploy/run_bridge_tunnel.sh "$GUEST_IP"
```

Watch for `mescal relay installed: N method(s) on AMSMescalFairPlay` at appstored launch,
then `mescal open type=… -> phone session N` and `mescal exchange/sign … -> out=… B` as the
download proceeds. Turn it off with `MESCAL=off` (default) and bounce appstored.

`MESCAL=on` also enables the **buyProduct observer** (`logBuyProduct`), installed in the
store clients only (appstored/itunesstored). After the SAP handshake it logs the server's
verdict: `BUY request -> …/buyProduct…` then `BUY [...] AMSURLResponse status=NNN … body=…`
with the telltale keys (`dialog`, `failureType`, `customerMessage`, `songList`,
`download-queue-item-count`). That line is how you tell whether the store accepted the
SAP+BAA or is asking for more (password auth / `afds` / the redfin volume path). It's
observe-only; set `logBuyProduct` false to silence it.

> Strong vs legacy attestation (3/4) and the Mescal relay are independent: the relay is
> about the **FairPlay SAP** key, not the AuthKit BAA. The store accepted a phone-SEP BAA
> for purchases before (FAIRPLAY-DEVICE.md); the SAP session is the remaining phone-only
> piece of the buyProduct request.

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
# ports reachable from the guest (6974 only matters in strong, 6975 only for the Get path)
sshpass -p alpine ssh root@"$GUEST_IP" \
  'for p in 6972 6973 6974 6975; do curl -sf -m3 http://127.0.0.1:$p/health >/dev/null && echo "$p OK" || echo "$p —"; done'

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
  its own `127.0.0.1:6972/6973/6974/6975`. The plist defaults are `127.0.0.1` for
  this reason, so `deploy_tweak.sh` no longer clobbers a working config.
- The background bridges log to `/tmp/nac.log`, `/tmp/baa.log` and `/tmp/mescal.log`;
  open them in separate windows (no `>`/`&`) to watch live.


## 6. Native payment sheet — sandbox entitlement fix (+ persistence)

**What it fixes:** on the fused guest, appstored's sandbox DENIED the mach-lookup of
`com.apple.ServicesPaymentAngel` (kr=1100 BOOTSTRAP_NOT_PRIVILEGED) → the daemon logged
"Failed to create BSService connection" (PaymentSheetXPCClient -1) and the native
payment/authorization sheet never presented. Real devices allow it; the VM's sandbox
PROFILE was stricter than stock. Adding the mach names as an entitlement exception
overrides the profile (kr 1100→1102); the sheet then presents AND authorizes
("Payment authorized with PET from AuthKit").

**Patched binary (persistent, on the data volume):**
- `/var/mobile/appstored` — stock appstored re-signed ad-hoc (`ldid -S`) with
  `com.apple.security.exception.mach-lookup.global-name` extended to add:
  `com.apple.ServicesPaymentAngel`, `com.apple.frontboard.workspace-service`,
  `com.apple.frontboard.launchservices`.
- `/var/mobile/com.apple.appstored.patched.plist` — copy of the stock appstored
  LaunchDaemon with Program/ProgramArguments repointed to `/var/mobile/appstored`.

Re-sign (on the Mac; ldid = /opt/homebrew/bin/ldid):
```
ldid -S appstored.ent.plist appstored      # ent.plist = stock ents + the 3 names
grep -a -o -m1 ServicesPaymentAngel /var/mobile/appstored   # -> prints the name (ENT-OK)
```

**Auto-persistence at boot** (RootHide bootstraps all of `/var/jb/Library/LaunchDaemons`):
- `/var/jb/Library/LaunchDaemons/com.vphone.appstored-patch.plist` — RunAtLoad daemon,
  modeled on `com.vphone.tweak-activate` (`__Patched=true`, jbroot-absolute `/bin/sh`).
- `/var/jb/usr/local/bin/vphone-appstored-patch.sh` — `sleep 8`, then
  `launchctl bootout system/com.apple.appstored` + `bootstrap` the patched plist.
- logs: `/var/mobile/Library/Caches/vphone-appstored-patch.{out,err}`

**Manual fallback / re-apply:** `sh /var/mobile/apply_appstored_patch.sh`

**Verify (any time):**
```
launchctl print system/com.apple.appstored | grep -E 'program =|state ='
# program must be  .../var/mobile/appstored   (the entitled binary)
```

**Emergency restore to stock appstored:**
```
launchctl bootout system/com.apple.appstored
launchctl bootstrap system /rootfs/System/Library/LaunchDaemons/com.apple.appstored.plist
```

**Scope / limits:** this presents + authorizes the native sheet only. The *purchase
completion* (free-app Get) still needs the buyProduct credential: the tweak already
injects `afds` into the buyProduct body (`hooked_fdsRunTask`; server accepts afds=ready),
so the residual blocker is the 32-char `serverResponse.passwordToken` — the native sheet
yields a PET (523 char), not that token. See §7 / completion notes.


## 7. Strong attestation (phone-SEP BAA): the WORKING primitive + completion state

**Key correction (2026-12-23):** `AMSBAAKeychainItems.BAACert` / `IntermediateRootCert`
are ALWAYS null on this phone — they are NOT the BAA source. The real BAA material is
the **locationd** keychain, signed by the phone SEP:
- private key: `com.apple.locationd.BAA.key` → sign with `SecKeyCreateSignature`
  (ECDSA `kSecKeyAlgorithmECDSASignatureDigestX962SHA256`, DER over the 32-byte hash)
- certs: `com.apple.locationd.BAA.leafCert` (leaf, valid to ~2027-10), `...intCert`
- read/sign from the phone's **akd** process.

Verify the phone primitive (self-test, writes deploy/diag/baa_material.json):
```
deploy/fp_sap_bridge.py --phone <ip>:27042 --baa-seckey-sign
# -> [sk] digest: SIGNED ... ; pubkey BFXd...; cert[0..1] com.apple.locationd.BAA.{int,leaf}Cert
```

**baa_sign_bridge.py was rewritten** to use this SecKey primitive (it previously used
`-[AKAttestationSigner _baaSignatureForData:]` + `AMSBAAKeychainItems.BAACert` → always
nil, which made strong silently fail). Default `--phone-process` is now `akd`. Its
`POST /v1/baa/sign` returns `{ok, sig:<DER ECDSA b64>, cert:<leaf b64>}` — what the
tweak's `ARInjectPhoneBAA` expects.

**Tweak strong-mode fixes (AnisetteRemote.m):**
- `hooked_isStrongDeviceIdentitySupported`: in `attestationMode=strong`, force → YES
  (the guest has no native SEP strong-DI; we inject a real phone BAA, so claim support).
- `hooked_shouldExcludeBAA`: in strong mode, never exclude (keep the injected phone BAA);
  it previously excluded whenever `disableStrongDeviceIdentity` defaulted YES.

**End-to-end result (strong + fixed bridge + tweak rebuild):**
- `isStrongDeviceIdentitySupported → 1 (attestationMode=strong, forced)`
- `BAA inject: set baaSignature(96)+baaCert(1080) from phone SEP`  (akd/accountsd/appstored)
- native authenticate now yields a VERIFIED account: `_finishWithVerifiedAccount
  account=ACAccount`, and the ADI `-45061` / `AKAnisetteError -8004` error is GONE.

**Remaining for free-app completion:** buyProduct still returns the authorization dialog
(`code=6`, `customerMessage="Sign in with Apple Account"`) because the 32-char
`serverResponse.passwordToken` is not yet captured/injected — the `AUTHZ` capture is gated
on `authDialog=on`. Next step: bring up with `AUTHDLG=on`, enter the password in the
in-app dialog on the guest → the tweak caches the passwordToken and injects it into
buyProduct (SAP via Mescal + afds are already accepted). SAP + afds + pwtok = completion.

**Build/deploy of the tweak:** `deploy/build_tweak.sh` (make clean all + ldid -S), then
`deploy/deploy_tweak.sh <guest-ip>` (scp + bounce akd/accountsd; preserves the live
config). Also `gc "launchctl kickstart -k system/com.apple.appstored"` to load the new
tweak into appstored (the entitled override service — safe).


### 7.1 Completion status (2026-12-23 ~04:00) — one step from a native free download

With the BAA bridge fixed + the strong-mode tweak fixes, the native flow now reaches:
- `isStrongDeviceIdentitySupported → 1 (attestationMode=strong, forced)`
- `BAA inject: set baaSignature(96)+baaCert(1080) from phone SEP`
- `_finishWithVerifiedAccount account=ACAccount` (verified; ADI -45061 gone)
- `AMSAuthenticateResult.serverResponse` carries the real 32-char `passwordToken`
  (+ `altDsid`). A new tweak hook on `-[AMSAuthenticateResult serverResponse]` caches it:
  `AUTHZ passwordToken cached from serverResponse getter (len=32)`.

**Remaining gap (the last step): cross-process token relay.** `gAuthToken` is a
per-process global. The authenticate (and the serverResponse getter that yields the
token) runs in the **App Store app**, but `buyProduct` runs in **appstored** — a
different process — so appstored's `gAuthToken` is still empty and its buyProduct
injection has nothing to attach ("Sign in with Apple Account" returns).

The project already has the cross-process mechanism (the authDialog relay: publish the
credential to the bridge `/v1/authdialog/answer`, appstored fetches + caches it, then
injects X-Token/body passwordToken + X-Apple-TID-Action on the next SAP-signed
buyProduct). Next step: wire the regular-flow capture (App Store app) to publish the
token the same way, so appstored picks it up — or capture it directly in appstored if
its own authenticate reaches serverResponse. Then SAP (Mescal, working) + afds (working)
+ passwordToken = completion.
