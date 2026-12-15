# Quick Setup — Tweak (AnisetteRemote) from a fresh VM to working sign-in

End-to-end, ordered steps to go from **nothing** to the in-guest `AnisetteRemote`
tweak live in `akd`/`accountsd` and a working Apple ID sign-in, on a
cloudOS 26.4 / iOS 27 vphone guest.

`[host]` = the Mac, `[guest]` = the VM over SSH (`sshpass -p alpine ssh root@<guest-ip>`).
Full background and rationale: [`TXM-UPDATE.md`](TXM-UPDATE.md). This file is the
checklist; that one is the "why".

Three things cost us a long night — they are called out inline, but up front:
1. **The Makefile does not codesign the dylib.** An unsigned ad-hoc dylib is
   silently skipped by ElleKit's libinjector/amfi and never injects — no crash,
   no log. Always `ldid -S` (now done by `build_tweak.sh`/`deploy_tweak.sh`).
2. **The runtime switches are lost at every reboot** (global env +
   `<jbroot>/.tweak-daemons`). The boot daemon in Part 4 re-arms them.
3. **akd runs in the `user/foreground` (user/501) launchd domain**, so restart it
   with `launchctl kickstart -k user/foreground/com.apple.akd`, not `system/…`.

---

## Part 0 — One time on the host: build the patched vphone-cli

Stock vphone-cli 2.19.0 ships the TXM force-admit patch, but the SystemHook
daemon-injection patches are local (in `host/`). Build vphone-cli with all three
so one bundle does everything.

```bash
cd <vphone-cli 2.19.0 sources>
patch -p1 < <repo>/host/vphone-cli-update-txm.patch
patch -p1 < <repo>/host/vphone-cli-systemhook-daemons.patch
patch -p1 < <repo>/host/vphone-cli-tweak-daemons-inject.patch
xcodebuild -workspace VPhone.xcworkspace -scheme VPhone -configuration Debug \
  -destination 'platform=macOS,arch=arm64' -derivedDataPath .build/XcodeBundle build
bundle=$PWD/.build/XcodeBundle/Build/Products/Debug/VPhone.bundle
sudo "$bundle/Contents/MacOS/vphone-escalator" allow "$bundle/Contents/MacOS/vphone-vm"
cli="$bundle/Contents/MacOS/vphone-cli"
"$cli" host preflight            # Host preflight passed
"$cli" cfw update-txm --help     # the command exists → patches are in this build
```

The `VPhone` scheme also rebuilds `SystemHook-vphone.dylib` (with the daemon
marker logic) and stages it into the bundle.

---

## Part 1 — One time per VM: create it with the injection patches

A fresh restore writes the TXM, so no `cfw update-txm` is needed here; the guest
load-command patches are applied by `cfw install` from the VM's patch selection.

```bash
export VPHONE_LIBRARY_ROOT=/Volumes/vphone-lib/vphone-data/machines

"$cli" vm new labphone-txm
"$cli" fw set-patches labphone-txm --preset standard \
       --allow txm-exp-precheck_admission \
       --allow system-akd-exp-systemhook \
       --allow system-accountsd-exp-systemhook
"$cli" fw prepare labphone-txm --iphone-source <iPhone.ipsw> --cloudos-source <cloudOS.ipsw>
"$cli" fw patch  labphone-txm           # TXM log must show txm-exp-precheck_admission
"$cli" vm launch labphone-txm --dfu &
"$cli" restore   labphone-txm           # needs network for the ticket
"$cli" vm stop   labphone-txm
sudo "$cli" cfw install labphone-txm -l "$VPHONE_LIBRARY_ROOT"
"$cli" vm launch labphone-txm
"$cli" fw patches labphone-txm          # expect: precheck_admission, system-akd/accountsd-exp-systemhook
```

The guest starts at Setup Assistant (no bootstrap, no Apple ID, no passcode yet).
Find its IP (NAT): `cat /var/db/dhcpd_leases` on the host, match the VM's MAC.

### 1a. Guest environment (bootstrap + ElleKit)

1. In the VM window: **Apps › Install Bootstrap… → roothide** (OwnGoal Packages →
   `owngoal-bootstrap-vphone` → Bootstrap Install).
2. Over SSH: install **ElleKit** and (optional) the `frida-server` 17.31.0 deb.

### 1b. ElleKit TweakLoader symlink — once per guest  `[guest]`

ElleKit's loader must be `libinjector`, not this repo's old `guest/TweakLoader`
(which scans a folder daemons don't have and loads nothing).

```bash
cd /usr/lib
grep -a -c DynamicLibraries TweakLoader.dylib   # >0 means the WRONG loader:
mv TweakLoader.dylib TweakLoader.dylib.vphone-custom
ln -s ellekit/libinjector.dylib TweakLoader.dylib
```

---

## Part 2 — One time per VM: install the boot activation daemon  `[host]`

Re-arms injection automatically after every boot (env + marker + kickstart),
once the data volume unlocks.

```bash
./deploy/install_tweak_activate.sh <guest-ip>
```

Verify (now and after a reboot), on the guest:
`tail /var/mobile/Library/Caches/vphone-tweak-activate.log` → `armed JB=…`.

---

## Part 3 — Every tweak build  `[host]`

```bash
./deploy/build_tweak.sh                 # builds AND signs (ldid -S); needs: brew install ldid
./deploy/deploy_tweak.sh <guest-ip>     # signs host-side as a safety net, copies, restarts akd
```

Never ship an unsigned dylib — it will not inject.

---

## Part 4 — Every session: bridges, tunnel, sign-in  `[host]`

The phone must be reachable by Frida (`192.168.0.216:27042`).

```bash
# host bridges
nohup ./deploy/run_bridge.sh >/tmp/anisette-6972.log 2>&1 &                               # 6972 anisette mint
nohup ./deploy/run_absinthe_http.sh --phone 192.168.0.216:27042 --port 6973 >/tmp/nac.log 2>&1 &  # 6973 NAC (login)
# optional, only for App Store "Get":
# nohup ./deploy/run_mescal_http.sh --phone 192.168.0.216:27042 --port 6975 >/tmp/mescal.log 2>&1 &

# reverse tunnel + write the guest config
./deploy/run_bridge_tunnel.sh <guest-ip>
```

If the boot daemon (Part 2) is not installed, re-arm injection by hand after each
boot, device unlocked:

```bash
# [guest]
launchctl setenv DYLD_INSERT_LIBRARIES /usr/lib/SystemHook-vphone.dylib
launchctl setenv VPHONE_JB_ROOT /private/var/containers/Bundle/Application/.jbroot-000114514191980C
touch /rootfs/private/var/containers/Bundle/Application/.jbroot-000114514191980C/.tweak-daemons
launchctl kickstart -k user/foreground/com.apple.akd
launchctl kickstart -k user/foreground/com.apple.accountsd
```

Then on the guest: open **Settings → Sign in**. Watch it:

```bash
# [guest]
tail -f /var/mobile/Library/Caches/anisette_remote.log
```

Expected: `installing hooks`, `mint OK MD-M=… DeviceId=… ClientInfo=<iPhone10,5> …`,
in Preferences `AAAbsintheContext NAC … proxied to phone`, and the sign-in
completing without "Verification Failed".

---

## Verify injection without signing in

```bash
# [guest] loader loaded the tweak into akd?
grep -a 'akd' /var/mobile/Library/Caches/vphone-systemhook.log | tail
#   … path=…/akd … tweakloader=…/TweakLoader.dylib result=loaded
# [guest] the tweak itself ran?
tail /var/mobile/Library/Caches/anisette_remote.log
#   …[akd] installing hooks … / mint OK …
```

With Frida up on the guest, `python3 deploy/tweak_loaded_probe.py --host
<guest-ip>:27042 --process akd --match AnisetteRemote` prints `LOADED`, and
`deploy/akd_view_probe.py` lists SystemHook + libinjector + AnisetteRemote in akd.

## Troubleshooting (fast map)

| Symptom | Cause | Fix |
|---|---|---|
| `mint`/sign-in → "Verification Failed", no `[akd]` lines today | tweak not injected | work down this table |
| systemhook.log: `…/akd …` but **no** `tweakloader=… result=loaded` | marker/env not seen by akd | Part 4 re-arm (env + marker + kickstart `user/foreground`) |
| `result=loaded` but no `anisette_remote.log` from akd | **dylib unsigned** | `ldid -S` + redeploy (Part 3) |
| akd crash-loops, CODESIGNING/Invalid Page in AnisetteRemote | force-admit TXM missing | Part 1 `txm-exp-precheck_admission` / `cfw update-txm` |
| `result=loaded` points at a loader with `DynamicLibraries` | wrong TweakLoader | Part 1b symlink to `ellekit/libinjector.dylib` |
| works, then breaks after reboot | runtime switches lost | Part 2 boot daemon (or re-arm by hand) |
| `kickstart -k system/com.apple.akd` → "switch to user/foreground" | akd is in user/501 | use `-k user/foreground/com.apple.akd` |
