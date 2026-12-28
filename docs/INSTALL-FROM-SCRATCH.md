# Install from scratch — a new VM with the host iPhone 8 Plus identity

End-to-end runbook to build a fresh vphone-cli guest (cloudOS 26.4 / iOS 27.2,
`iPhone17,3` board) that **presents the identity of the host iPhone 8 Plus**
(`iPhone10,5`, serial `F2MX5BCNJWLM`, store guid `00008015-0015699930F9A02E`) and
can sign in to an Apple Account and download a free App Store app.

This consolidates `QUICKSTART-TWEAK.md` (tweak bring-up), `PASSCODE.md` (SEP) and
the configurable-identity work into one ordered procedure for a VM created *from
nothing*. Where this file is terse, the linked docs carry the "why".

Legend: `[host]` = the Mac, `[guest]` = the VM over SSH
(`sshpass -p alpine ssh root@<guest-ip>`), `[vm]` = the VM window.

---

## 0. Prerequisites

- **Source**: patched vphone-cli at `/Volumes/Untitled/vphone-cli-main` (see §1 for
  the patch list — they are already applied in this tree).
- **Repo**: this repo at `/Volumes/Untitled/Workspace/Mixed/VPhoneCliAKD`.
- **IPSWs** in `/Volumes/vphone-lib/vphone-data/ipsws/` (confirmed present):
    - iOS restore: `iPhone17_3_27.2_24B119_Restore-8fdab001a9d5.ipsw` (iPhone17,3, iOS 27.2, 24B119)
    - cloudOS: `c0ecdb4b310cf5239ab2b248dd3098eec297dc5aa3bbe6ad-b80d96a0b616.ipsw` (cloudOS 26.4, 23E5207q)
- **Host iPhone 8 Plus** jailbroken and reachable by Frida at `192.168.0.216:27042`
  (it supplies the real SEP/FairPlay/anisette/BAA over the bridges).
- Host tools: Xcode, `sshpass`, `ldid` (`brew install ldid`), `nc`.

The identity we present:

| Surface | Value | How it is set |
|---|---|---|
| Serial number | `F2MX5BCNJWLM` | `VPHONE_DT_SERIAL` (device tree) — **safe** |
| Product type / model | `iPhone10,5` | `VPHONE_DT_PRODUCT_TYPE` (device tree) — **safe** |
| Chip id | `0x8015` (reported) | fixed at `0xFE01` by the vresearch101 platform (host-side); the `0x8015` half is presented by the tweak (idSpoofMG), not configurable here |
| ECID | `0x0015699930F9A02E` | `VPHONE_ECID` (machine identifier) — **experimental** |
| Store guid | `00008015-0015699930F9A02E` | = `<chip-id>-<ECID>` |

The guid is also forced at the MobileGestalt layer by the `AnisetteRemote` tweak
(`idSpoofMG`), so it reaches Apple even if the two experimental device-tree knobs
are left out — see the warning in §3.

---

## 1. Patch inventory (already applied in the source)

Build-time patches to vphone-cli, all present in `/Volumes/Untitled/vphone-cli-main`:

| Patch (`host/`) | Purpose |
|---|---|
| `vphone-cli-configurable-device-identity.patch` | serial / product-type / ECID via env vars |
| `vphone-cli-update-txm.patch` | TXM force-admit (`txm-exp-precheck_admission`) |
| `vphone-cli-systemhook-daemons.patch` | system-wide daemon injection of `SystemHook-vphone.dylib` |
| `vphone-cli-tweak-daemons-inject.patch` | inject SystemHook into `akd` + `accountsd` at `cfw install` |
| `vphone-cli-mig-filter.patch` | MIG message filtering |
| `vphone-cli-exc-guard-ios27.patch` | exception-guard kernel patch usable on the iOS 27 base |
| `vphone-cli-fairplay-device.patch` | ask for the paravirtual FairPlay/ADI device |
| `vphone-cli-notices-sigttou.patch` | SIGTTOU fix for headless notices |

To re-verify after a source refresh, from the source root:

```bash
cd /Volumes/Untitled/vphone-cli-main
for p in /Volumes/Untitled/Workspace/Mixed/VPhoneCliAKD/host/*.patch; do
  if git apply -p1 --reverse --check "$p" 2>/dev/null; then echo "APPLIED   $(basename "$p")"
  elif git apply -p1 --check "$p" 2>/dev/null; then echo "MISSING   $(basename "$p")"
  else echo "CHECK     $(basename "$p")  (context drift — grep a marker by hand)"; fi
done
```

`exc-guard` reports `CHECK` even when applied (adjacent context drifted); confirm by
marker instead: `grep -rn VPHONE_EXC_GUARD_27 VPhoneExecutable/.../FirmwareKernelBasePatchSet.swift`.

> The **SEP passcode** modification is *not* in this list. It is a per-VM,
> post-restore patch to the guest's own `sep-firmware.img4` and must be redone on
> every fresh VM — see §7.

---

## 2. Build the patched bundle  `[host]`

```bash
cd /Volumes/Untitled/vphone-cli-main
xcodebuild -workspace VPhone.xcworkspace -scheme VPhone -configuration Debug \
  -destination 'platform=macOS,arch=arm64' -derivedDataPath .build/XcodeBundle build

bundle=$PWD/.build/XcodeBundle/Build/Products/Debug/VPhone.bundle
sudo "$bundle/Contents/MacOS/vphone-escalator" allow "$bundle/Contents/MacOS/vphone-vm"
cli="$bundle/Contents/MacOS/vphone-cli"

"$cli" host preflight          # -> Host preflight passed
"$cli" cfw update-txm --help   # command exists -> TXM patch is in this build
```

Re-run `vphone-escalator allow` after **every** rebuild: the cdhash changes and the
old grant no longer matches.

---

## 3. Identity environment variables  `[host]`

Export these in the **same shell**, **before** `vm new`, and keep them for the whole
of §4:

```bash
export VPHONE_LIBRARY_ROOT=/Volumes/vphone-lib/vphone-data/machines
export VPHONE_DT_SERIAL=F2MX5BCNJWLM        # safe
export VPHONE_DT_PRODUCT_TYPE=iPhone10,5    # safe
export VPHONE_ECID=0x0015699930F9A02E       # EXPERIMENTAL (boot/SEP critical)
# chip-id is NOT configurable here: it is fixed at 0xFE01 by the vresearch101 virtual
# platform (host-side); the guid chip half 0x8015 is presented by the tweak (idSpoofMG).
```

Where each is consumed: `VPHONE_ECID` at `vm new` (inside the `VZMacMachineIdentifier`
blob); `VPHONE_DT_SERIAL` at `fw patch` (device tree); `VPHONE_DT_PRODUCT_TYPE`
at `fw patch` **and** at `cfw install` (post-restore `model`).

> ⚠️ **Experimental knob — `VPHONE_ECID`.** (chip-id is not configurable — see §0: fixed
> at 0xFE01 by the platform, 0x8015 presented by the tweak.)
> - `VPHONE_ECID` feeds the machine identifier / SEP personalisation and **must** be set from
>   the very first `vm new`; changing it on an already-restored VM breaks SEP boot. The patch
>   rebuilds the identifier and **aborts the boot if `_ECID` does not match** the requested
>   value, so it never runs a wrong identity.
>
> If `vm launch` panics or aborts with `VPHONE_ECID` set, unset it too and redo from
> `vm new` keeping `SERIAL` + `PRODUCT_TYPE` (both safe): the guid is still presented to
> Apple by the tweak's MobileGestalt hook, and attestation still comes from the phone via
> the bridges — you only lose device-tree-level alignment.

---

## 4. Create the VM from scratch  `[host]`

The staged flow below (`vm new` → `fw prepare` → `fw patch` → `restore` → `cfw install`)
is inherently a full standalone restore with unique keys — exactly what multi-device Apple
sign-in needs; no template is involved. `--no-template` is a flag of the one-shot
`vm create` only; do **not** pass it to `fw prepare` (it errors
`Unknown option '--no-template'`).

```bash
"$cli" vm new labphone-id
"$cli" fw set-patches labphone-id --preset standard \
       --allow txm-exp-precheck_admission \
       --allow system-akd-exp-systemhook \
       --allow system-accountsd-exp-systemhook
"$cli" fw prepare labphone-id \
       --iphone-source  /Volumes/vphone-lib/vphone-data/ipsws/iPhone17_3_27.2_24B119_Restore-8fdab001a9d5.ipsw \
       --cloudos-source /Volumes/vphone-lib/vphone-data/ipsws/c0ecdb4b310cf5239ab2b248dd3098eec297dc5aa3bbe6ad-b80d96a0b616.ipsw
"$cli" fw patch  labphone-id           # TXM log must show txm-exp-precheck_admission
"$cli" vm launch labphone-id --dfu &
"$cli" restore   labphone-id           # needs network for the ticket
"$cli" vm stop   labphone-id
sudo -E "$cli" cfw install labphone-id -l "$VPHONE_LIBRARY_ROOT"
"$cli" vm launch labphone-id
"$cli" fw patches labphone-id          # expect: precheck_admission, system-akd/accountsd-exp-systemhook
```

- `sudo -E` on `cfw install` is **mandatory**: plain `sudo` strips the environment and
  the post-restore `model` rewrite would not see `VPHONE_DT_PRODUCT_TYPE`.
- The guest starts at Setup Assistant (no bootstrap, no Apple Account, no passcode).
- A fresh VM gets its **own NAT IP**. Find it on the host:
  `cat /var/db/dhcpd_leases` and match the VM's MAC. Use that IP as `<guest-ip>` below.

---

## 5. Guest environment  `[guest]` / `[vm]`

1. `[vm]` **Apps › Install Bootstrap… → roothide** (OwnGoal Packages →
   `owngoal-bootstrap-vphone` → Bootstrap Install).
2. `[guest]` install **ElleKit** and (optional) the `frida-server` 17.31.0 deb.
3. `[guest]` point the TweakLoader at ElleKit's injector (once per guest):

   ```bash
   cd /usr/lib
   grep -a -c DynamicLibraries TweakLoader.dylib   # >0 = wrong (old repo) loader
   mv TweakLoader.dylib TweakLoader.dylib.vphone-custom
   ln -s ellekit/libinjector.dylib TweakLoader.dylib
   ```

---

## 6. Boot activation daemon + tweak  `[host]`

```bash
cd /Volumes/Untitled/Workspace/Mixed/VPhoneCliAKD
./deploy/install_tweak_activate.sh <guest-ip>   # re-arms injection on every boot
./deploy/build_tweak.sh                          # builds AND signs (ldid -S)
./deploy/deploy_tweak.sh <guest-ip>              # signs host-side, copies, restarts akd
```

Never ship an unsigned dylib — ElleKit silently skips it (no crash, no log).

Verify injection without signing in:

```bash
# [guest]
grep -a 'akd' /var/mobile/Library/Caches/vphone-systemhook.log | tail   # ... result=loaded
tail /var/mobile/Library/Caches/anisette_remote.log                     # ...[akd] installing hooks
```

---

## 7. (Optional) SEP passcode modification  `[host]` + `[guest]`

Only if you need to set a device passcode in the guest. Not required for Apple Account
sign-in or free-app download. Build-locked to cloudOS 26.4 (23E5207q); after a passcode
is set, SSH and frida no longer auto-start (see `PASSCODE.md` → "After every reboot").

```bash
# back up the VM (shut down) first
ssh root@<guest-ip> "find /rootfs/private/preboot -name sep-firmware.img4"   # -> $FW
mkdir -p deploy/diag/sep
scp root@<guest-ip>:$FW/sep-firmware.img4 deploy/diag/sep/sep-firmware.guest.img4
python3 deploy/sep_patch_sks.py deploy/diag/sep/sep-firmware.guest.img4 \
    deploy/diag/sep/sep-firmware.guest.FIXED-sks.img4
# fixed payload SHA-256 must be bd4987574d294f643286873022b2640c4c4ae86c85f562ef031aae6b5bff1f2f
scp deploy/diag/sep/sep-firmware.guest.FIXED-sks.img4 root@<guest-ip>:$FW/sep-firmware.img4.new
ssh root@<guest-ip> "cd $FW && cp -p sep-firmware.img4 sep-firmware.img4.orig && mv sep-firmware.img4.new sep-firmware.img4 && sync"
# reboot the VM, then set the passcode in Settings
```

Full procedure, verification and rollback: `PASSCODE.md`.

---

## 8. Session: bridges, tunnel, sign-in  `[host]`

Phone reachable by Frida at `192.168.0.216:27042`.

```bash
cd /Volumes/Untitled/Workspace/Mixed/VPhoneCliAKD
nohup ./deploy/run_bridge.sh >/tmp/anisette-6972.log 2>&1 &                                      # 6972 anisette mint
nohup ./deploy/run_absinthe_http.sh --phone 192.168.0.216:27042 --port 6973 >/tmp/nac.log 2>&1 & # 6973 NAC (login)
nohup ./deploy/run_baa_sign.sh      --phone 192.168.0.216:27042 --port 6974 >/tmp/baa.log 2>&1 & # 6974 BAA
nohup ./deploy/run_mescal_http.sh   --phone 192.168.0.216:27042 --port 6975 >/tmp/mescal.log 2>&1 & # 6975 Mescal (App Store Get)

# reverse tunnel + write the guest config (attestation strong, mescal on)
ATTEST_MODE=strong MESCAL=on AUTHDLG=off ./deploy/run_bridge_tunnel.sh <guest-ip>

# health
for p in 6972 6973 6974 6975; do curl -sf -m2 "http://127.0.0.1:$p/health" >/dev/null && echo "host $p OK" || echo "host $p DOWN"; done
```

Then on the guest open **Settings → Sign in** and watch:

```bash
# [guest]
tail -f /var/mobile/Library/Caches/anisette_remote.log   # expect: installing hooks / mint OK ... ClientInfo=<iPhone10,5>
```

---

## 9. If the sign-in sheet closes on its own

**Symptom.** On a clean guest with **zero Apple accounts**, opening Settings → Sign in
(or the iCloud sign-in) shows a blank white sheet that closes by itself while it loads.

**Root cause — it is NOT account state.** The blank-then-closing sheet is caused by the
guest component `libsigninfix`, which by design suppresses the Apple-ID / iCloud sign-in
sheet on an account-less research guest, and whose `viewWillAppear:` swizzle additionally
recurses on iOS 27.2 (`OBWelcomeController` ↔ `OBTableWelcomeController`, OnBoardingKit),
overflowing the stack and crashing Preferences. It happens with **no accounts present**, so
wiping accounts, the keychain or `Accounts3.sqlite` does **not** help — the blocker is the
component, not the data. (The App Store "Media & Purchases" AMS store-auth path is separate
and is left allowed by `signinfix_allow_store_auth`.)

**Permanent fix (preferred) — the opt-in gate.** `host/vphone-cli-signinfix-allow-gate.patch`
adds a gate to `libsigninfix.m`: when `VPHONE_ALLOW_SIGNIN` is in the environment, or a
`.vphone-allow-signin` marker exists, `vpInstall()` skips the three sign-in-sheet
suppressors (present, present-funnel and the recursing `viewWillAppear`) entirely, so the
sheet presents and cannot recurse. The AMS store-auth chain is kept. Apply it, rebuild the
guest components, and redeploy `/usr/lib/libsigninfix.dylib` (fresh VM: at `cfw install`;
existing guest: `sudo -E "$cli" cfw update-environment <vm> -l "$VPHONE_LIBRARY_ROOT"`),
then enable it on the guest:

```bash
# [guest] — either (both persist the choice; env re-armed at boot, marker survives reboot):
launchctl setenv VPHONE_ALLOW_SIGNIN 1      # add to install_tweak_activate.sh to re-arm at boot
touch /var/jb/.vphone-allow-signin          # marker file
```

Log confirms `VPSignInFix sign-in suppression disabled (VPHONE_ALLOW_SIGNIN / marker)`,
then the sheet opens natively — no runtime script needed.

**Runtime fallback (no rebuild).** If you have not rebuilt the guest components yet,
neutralise `libsigninfix` in-memory on the live process, **before** tapping "Sign in":

```bash
# [host] — relaunch the target app fresh first, then:
python3 deploy/signinfix_off.py --proc Preferences   # Settings Apple-ID sign-in
python3 deploy/signinfix_off.py --proc AppStore      # App Store "Media & Purchases"
```

It restores the swizzled IMPs (`presentViewController:`, the present funnel,
`SignInOptionsViewController viewWillAppear:`) and sets the install flags so `vpImageAdded`
does not re-swizzle. Per-process and per-launch: re-run on each fresh process. The AMS
store-auth hook is left intact. Superseded by the permanent gate above.

---

## 10. Troubleshooting (fast map)

| Symptom | Cause | Fix |
|---|---|---|
| restore/first boot panics/aborts with `VPHONE_ECID` set | SEP personalisation rejects the ECID (or `_ECID` mismatch abort) | unset `VPHONE_ECID`, redo from `vm new` (§3 warning) |
| post-restore `model` still `iPhone17,3` | `sudo` stripped the env | use `sudo -E` on `cfw install` |
| `mint`/sign-in → "Verification Failed", no `[akd]` lines | tweak not injected | QUICKSTART-TWEAK troubleshooting table |
| `result=loaded` but no `anisette_remote.log` | dylib unsigned | `ldid -S` + redeploy (§6) |
| akd crash-loops, CODESIGNING/Invalid Page | TXM force-admit missing | `fw set-patches ... txm-exp-precheck_admission` / `cfw update-txm` |
| `kickstart -k system/com.apple.akd` → "switch to user/foreground" | akd is in user/501 | `-k user/foreground/com.apple.akd` |
| sign-in sheet opens white then closes | `libsigninfix` suppression + recursion | §9 `signinfix_off.py` |
| after passcode set: SSH/frida ports closed | data volume locked until unlock | unlock, load daemons via `vphone.sock` (`PASSCODE.md`) |
