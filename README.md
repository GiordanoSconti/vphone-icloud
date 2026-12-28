# VPhoneCliAKD

In-guest Apple ID / iCloud sign-in for [vphone-cli](https://github.com/Lakr233/vphone-cli).
The device-bound parts of the sign-in (ADI/Anisette, APNs push token, AppleAccount
Absinthe/NAC) are computed by a **real jailbroken iPhone** and served to the guest
through Frida agents. The guest only needs `frida-server`: no tweak, no fake SEP.

- How to start the stack, sign in and run diagnostics: [docs/RUNBOOK.md](docs/RUNBOOK.md)
- What works and what does not: [docs/STATUS.md](docs/STATUS.md)
- Design and why it is built on Frida agents: [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)

## How it works

```
guest Settings ──► guest akd ◄── Frida agent (run_agent.sh)
                                   │  anisette headers, push token
                                   ▼
                           host mint bridge :6972
                                   ▼
                          AnisetteMiddleware :6971
                                   ▼
                           Frida ► real iPhone akd

guest Preferences ◄── Absinthe bridge (absinthe_bridge.sh) ──► real iPhone Settings
                      proxies the three AAAbsintheContext (NAC) operations
```

## Prerequisites

This project does not create or jailbreak anything. Before you start you must
already have **both** of these, each **jailbroken** and each running **`frida-server`**:

1. **A vphone-cli VM** (`jb` or `exp` variant) on an Apple Silicon Mac — the guest
   where you sign in. `frida-server` must be reachable from the Mac
   (default `192.168.64.10:27042`).
2. **A real iPhone** — the device that computes the Anisette data, the push token
   and the Absinthe/NAC signatures. `frida-server` must be reachable from the Mac
   (default `192.168.0.216:27042`). During sign-in it has to stay connected,
   unlocked and with the screen on.

Without either one, or without the jailbreak and `frida-server` on either one,
nothing here works.

> **Research build in use.** This research is carried out on cloudOS 26.4 (23E5207q)
> and iOS 27.2 (24B119, `iPhone17,3`), from two IPSWs kept under
> `/Volumes/vphone-lib/vphone-data/ipsws/`:
> `iPhone17_3_27.2_24B119_Restore-8fdab001a9d5.ipsw` (the iOS restore image) and
> `c0ecdb4b310cf5239ab2b248dd3098eec297dc5aa3bbe6ad-b80d96a0b616.ipsw` (the cloudOS
> image). The SEP passcode patch and the device-identity pipeline are pinned to this
> cloudOS build. No firmware is distributed in this repository.

Also needed on the Mac:

- AnisetteMiddleware (separate repo: iCloudKitExtractor) and .NET to run it
- Python 3 with the `frida` package
- Node.js/npm (the agents are built with `frida-compile` on first run)

## Quick start

Addresses are the lab defaults; see the runbook for the table and the overrides
(`PHONE_FRIDA`, `PYTHON`). Each step has a check in the runbook: do not go on until it passes.

If the phone's address differs from the default, it must be changed in three places
(the middleware's own `middleware.json`, `run_agent.sh`, `absinthe_bridge.sh --phone`):
see [RUNBOOK.md §1.0](docs/RUNBOOK.md#10-if-the-phones-or-the-guests-address-changed).

```bash
# 1. Real iPhone: connected, unlocked, screen on, frida-server running
nc -z -w3 192.168.0.216 27042 && echo "phone frida OK"

# 2. AnisetteMiddleware (from the iCloudKitExtractor build output)
dotnet ./AnisetteMiddleware.dll --headless

# 3. Host mint bridge (:6972 -> middleware :6971) — leave running
./deploy/run_bridge.sh

# 4. Guest frida-server (guest, over SSH; does not survive a VM reboot otherwise).
#    Its plist must pass `-l 0.0.0.0`, or the Mac cannot reach it: runbook 1.4
launchctl load -w /var/jb/Library/LaunchDaemons/re.frida.server.plist

# 5. akd agent: anisette + push token — leave running
./deploy/run_agent.sh 2>&1 | tee -i deploy/diag/signin.log

# 6. Absinthe bridge — open Settings in the guest first, leave running
./deploy/absinthe_bridge.sh 2>&1 | tee -i deploy/diag/absinthe.log
```

Then in the guest: **Settings → Sign in** with an Apple ID and password. What a good
run looks like in the two logs is in [RUNBOOK.md §2](docs/RUNBOOK.md#2-sign-in).

## Passcode

A stock vphone-cli guest cannot set a passcode (`change-secret failed e00002ce`).
One changed instruction in the guest's SEP firmware makes it work:
`deploy/sep_patch_sks.py` patches your own copy of the firmware, and
[docs/PASSCODE.md](docs/PASSCODE.md) has the steps, the way back and the warnings.
No firmware is distributed here, and the passcode is weaker than on a real iPhone.

## Tweaks in the guest, without Frida

The tweak route: `AnisetteRemote.dylib` hooks `akd` by itself at every start, through
ElleKit, with no `frida-server` and no agent (the mint still comes from the host bridge
and the real iPhone). It needs three local patches to vphone-cli 2.19.0 and a clone of
the guest; why each step exists, what to look for and the way back are in
[docs/TXM-UPDATE.md](docs/TXM-UPDATE.md). Status (2026-12-12): system-wide injection
verified — SystemHook and the TweakLoader load in `akd` (through the load command) and in
ordinary daemons (`backupd`, `aonsensed`, `watchdogd`). The loader then loaded nothing, and
the reason is found: the `TweakLoader.dylib` in the guest was this repository's own
`guest/TweakLoader` build, which scans a folder that does not exist, not ElleKit's; step 4
below puts ElleKit's back (a symlink). Done on the lab clone the same evening: the next
`akd` (pid 978) took the tweak through ElleKit, no Frida — `anisette_remote.log` has its
`BAA hooks: disableStrongDI=1` line and a first mint attempt. One tweak bug surfaced and is
fixed: `AROverlayBAAAttestation` re-invoked the hooked `updateFromAnisetteData:` through
`performSelector:`, re-entering its own hook without bound — `akd` took a `SIGILL` on the
stack guard (recursion depth 2740); the overlay now calls Apple's original IMP directly.
The mint then succeeded through the tweak (2026-12-12, akd pid 1314): with the reverse
tunnel up and the recursion fixed, the log shows `mint OK MD-M=… DeviceId=… ClientInfo=
<iPhone10,5> <iPhone OS;16.7.16;…>` and `overlaid remote anisette into AKBAAAttestationData`
once, akd steady — the remote anisette from the host bridge and the real iPhone reaches akd
with no Frida. A second crash then surfaced on the sign-in path and is fixed: the
completion wrappers for the asynchronous AuthKit methods (`attestationDataForRequestData:
completion:` and siblings) were stack blocks, which the caller retains with `objc_retain`
— a no-op on a stack block — so they dangled once the hook returned and the XPC reply
jumped into a dead stack frame (`akd` and `Preferences` killed with a code-signing Invalid
Page). Each wrapper is now heap-promoted with `[… copy]`. That stopped the dangling, but
then the wrapper's own call to the original completion (an NSXPC reply block, invoked via
`ARBlockInvoke`) jumped to PC=0 and the code-signing monitor killed `akd` again — the same
reason the XPC *service* hooks are off on iOS 27.2. So the asynchronous attestation/signing
completion hooks on the controller are now off by default too (pref `hookAsyncCompletions`);
the synchronous `attestationDataForRequestData:error:` hook and the BAA/anisette overlay
carry the mint without them. To match what the resident Frida agent does (which does reach
sign-in), the tweak now also hooks `AKNativeAnisetteService` — the engine akd actually uses,
behind the controller facade — short-circuiting `_tq_anisetteData…`, the fetch/legacy
completions and `_isProcessExemptedFromVMBAA → YES`, so the local ADI (which fails -45017)
is never consulted. Entering the password then returned "Verification Failed": the AppleAccount sign-in needs
the three `AAAbsintheContext` NAC operations (per-call challenge/response bound to the
device keys), which the guest cannot compute. The resident Frida agent proxies them to the
real phone (`deploy/absinthe_bridge.py` + `absinthe_guest.js`); the tweak now does the same
over plain HTTP: `deploy/absinthe_http_bridge.py` keeps the phone link and exposes
`/v1/nac/new` and `/v1/nac/call`, and the tweak hooks the obfuscated NAC selectors on
`AAAbsintheContext` in Preferences, POSTing each call to the bridge. The guest stays
Frida-free; the host keeps the phone link, as the anisette mint already does. Also added:
GSA request header injection at the `NSURLSession` boundary and `AKBAAAttestationData
encodeWithCoder:` fill. Run the NAC bridge alongside the anisette bridge (below). A later SIGSEGV in akd during sign-in was a hook-signature bug: `allHeadersWithOptions:` takes a scalar options bitmask, not an object, but the hook typed it as `id`, so ARC retained the argument — harmless at 0, a fault at `objc_retain(0x7)` when akd passed 7. Fixed by typing it `NSUInteger`.

**Legacy vs strong attestation (config `attestationMode`).** `legacy` (default) is the
classic anisette/Absinthe path above: `isStrongDeviceIdentitySupported` forced to NO, no
BAA. `strong` presents a genuine SEP-backed Basic Attestation: the tweak hooks
`attestationDataForRequestData:error:`, reads the live `_signingDataHash`, has the real
phone's SEP sign it via `deploy/baa_sign_bridge.py` (`POST /v1/baa/sign`, port 6974,
`-[AKAttestationSigner _baaSignatureForData:completion:]` + `AMSBAAKeychainItems.BAACert`),
and sets `baaSignature`/`baaCert` on the returned `AKBAAAttestationData` — the same
injection `deploy/fp_sap_bridge.py` uses for the App Store buyProduct path. Whether the
sign-in server accepts a strong BAA is unproven (`docs/FAIRPLAY-DEVICE.md` saw it refused
for sign-in, accepted for the store), so `strong` is opt-in. Enable with
`ATTEST_MODE=strong ./deploy/run_bridge_tunnel.sh <guest-ip>` and run the BAA bridge:
`./deploy/run_baa_sign.sh --phone <phone-ip>:27042`.

```bash
# 1. vphone-cli 2.19.0 sources: the three patches, one build, the allowlist
cd <vphone-cli 2.19.0 sources>
P=<this repository>/host
patch -p1 < $P/vphone-cli-update-txm.patch
patch -p1 < $P/vphone-cli-systemhook-daemons.patch
patch -p1 < $P/vphone-cli-tweak-daemons-inject.patch
xcodebuild -workspace VPhone.xcworkspace -scheme VPhone -configuration Debug \
  -destination 'platform=macOS,arch=arm64' -derivedDataPath .build/XcodeBundle build
bundle=$PWD/.build/XcodeBundle/Build/Products/Debug/VPhone.bundle
sudo "$bundle/Contents/MacOS/vphone-escalator" allow "$bundle/Contents/MacOS/vphone-vm"
cli="$bundle/Contents/MacOS/vphone-cli"
"$cli" host preflight

# 2. a clone of the guest, the TXM in place, SystemHook as a load command of akd/accountsd
export VPHONE_LIBRARY_ROOT=/Volumes/vphone-lib/vphone-data/machines   # the folder that holds the VM folders
"$cli" vm clone labphone-guards labphone-txm --new-identity
"$cli" fw set-patches labphone-txm --allow txm-exp-precheck_admission \
       --allow system-akd-exp-systemhook --allow system-accountsd-exp-systemhook
sudo "$cli" cfw update-txm labphone-txm -l "$VPHONE_LIBRARY_ROOT"
sudo mkdir -p /Volumes/vphone-lib/vphone-cfw-work && sudo chown root:wheel /Volumes/vphone-lib/vphone-cfw-work && sudo chmod 700 /Volumes/vphone-lib/vphone-cfw-work
sudo "$cli" cfw update-environment labphone-txm -l "$VPHONE_LIBRARY_ROOT" --work-parent /Volumes/vphone-lib/vphone-cfw-work
"$cli" fw patches labphone-txm            # TXM: precheck_admission; guest: the two systemhook patches

# 3. launch from THIS bundle (it syncs the hook dylibs into the guest), then turn the tweaks on
"$cli" vm launch labphone-txm
sshpass -p alpine ssh root@<guest-ip> '
  launchctl setenv DYLD_INSERT_LIBRARIES /usr/lib/SystemHook-vphone.dylib
  launchctl setenv VPHONE_JB_ROOT /private/var/containers/Bundle/Application/.jbroot-000114514191980C
  touch /rootfs/private/var/containers/Bundle/Application/.jbroot-000114514191980C/.tweak-daemons   # the switch, at the real jbroot (/var/jb in this shell is another folder)
  launchctl kickstart -k system/com.apple.akd; launchctl kickstart -k system/com.apple.accountsd'
python3 deploy/akd_view_probe.py --host <guest-ip>:27042   # SystemHook patched build: True; TweakLoader in akd

# 4. once per guest: ElleKit's own loader at the jbroot's /usr/lib/TweakLoader.dylib (in the
#    jailbroken shell /usr/lib IS the jbroot's). Look first: ElleKit's twin link, libinjector
#    intact (>0), DynamicLibraries a symlink (ElleKit aborts apps otherwise), ours in place (>0)
sshpass -p alpine ssh root@<guest-ip> 'cd /usr/lib
  ls -la TweakLoader.dylib TweakInject.dylib ellekit/ /Library/MobileSubstrate/DynamicLibraries
  grep -a -c TweakInject ellekit/libinjector.dylib
  grep -a -c DynamicLibraries TweakLoader.dylib'
#    then the swap (relative link: resolves in both views) and the respawns
sshpass -p alpine ssh root@<guest-ip> 'cd /usr/lib
  mv TweakLoader.dylib TweakLoader.dylib.vphone-custom
  ln -s ellekit/libinjector.dylib TweakLoader.dylib
  launchctl kickstart -k system/com.apple.akd; launchctl kickstart -k system/com.apple.accountsd'
python3 deploy/akd_view_probe.py --host <guest-ip>:27042   # TweakLoader on disk: ElleKit libinjector

# 5. the tweak (Frida agent stopped, bridge up)
./deploy/run_bridge.sh &
./deploy/build_tweak.sh && ldid -S guest/AnisetteRemote.tweak/AnisetteRemote.dylib
./deploy/deploy_tweak.sh <guest-ip>
python3 deploy/tweak_loaded_probe.py --host <guest-ip>:27042 --process akd --match AnisetteRemote
```

**After every boot, by hand (for now).** Two things do not take care of themselves:

- The two `launchctl setenv` do not survive a reboot; the marker and the load command in
  `akd` do. A bootstrap LaunchDaemon for the `setenv` is next.
- **With a passcode, the first `akd` of the boot carries no tweak.** `akd` starts early
  (pid ≈ 200), while the user data volume — where the jbroot, the marker and the
  TweakLoader live — is still locked: SystemHook finds no marker there and keeps the gate
  closed, and so does every other daemon that starts before the unlock. Daemons started
  after the unlock (`backupd`, `aonsensed`, …) get the loader. So after the unlock, the
  hooks in the early daemons have to be put back by hand: `launchctl kickstart -k
  system/com.apple.akd` (and `accountsd`), as [docs/PASSCODE.md](docs/PASSCODE.md) already
  does for the package environment's own daemons. A guest without a passcode is not
  affected the same way, but a kickstart after boot costs nothing.

```bash
# guest, root, after the unlock — the whole post-boot step in one go
sshpass -p alpine ssh root@<guest-ip> '
  launchctl setenv DYLD_INSERT_LIBRARIES /usr/lib/SystemHook-vphone.dylib
  launchctl setenv VPHONE_JB_ROOT /private/var/containers/Bundle/Application/.jbroot-000114514191980C
  launchctl kickstart -k system/com.apple.akd; launchctl kickstart -k system/com.apple.accountsd'
```

Two things seen on the way, both in the doc: `cfw update-environment` cannot replace a
`SystemHook-vphone.dylib` that carries the `uchg` flag (it fails with "Operation not
permitted" and keeps the old one) — `chflags nouchg /rootfs/usr/lib/SystemHook-vphone.dylib`
in the guest, then run it again; and `accountsd`'s Mach-O header has no room for the load
command, so `accountsd` relies on the global environment.

### Checking without Frida

The probes above (`akd_view_probe.py`, `tweak_loaded_probe.py`, `svc_completion_probe.py`,
`ab_dlopen_test.py`) attach to `akd` with Frida because that is the one way to see the
filesystem and the loaded images *as `akd` sees them*. They are diagnostics: the chain runs
without Frida, and it can be checked from inside the guest too (SSH, root).

RootHide's dual view first: in a jailbroken shell, `/usr/lib` and `/var/mobile/Library/Caches`
are the bootstrap's copies (that is where `TweakInject` lives), while the system daemons
read and write the real ones. The real root is at **`/rootfs`**, so every system path below
carries that prefix; without it the shell answers `No such file or directory`.

```bash
# the SystemHook on disk is the patched build (gate with the marker); the date tells
# which build it is (the one installed with the VM, or the one the last launch synced)
ls -la /rootfs/usr/lib/SystemHook-vphone.dylib
grep -c tweak-daemons /rootfs/usr/lib/SystemHook-vphone.dylib     # >0 = yes

# which loader the jbroot's /usr/lib/TweakLoader.dylib is (no /rootfs: the bootstrap's
# copy is the one SystemHook loads). ElleKit's is a symlink to ellekit/libinjector.dylib
# and contains "TweakInject"; a 199312-byte regular file is this repository's
# guest/TweakLoader build, which scans a folder that does not exist and loads nothing
ls -la /usr/lib/TweakLoader.dylib /usr/lib/TweakInject.dylib
grep -a -c TweakInject /usr/lib/TweakLoader.dylib                  # >0 = ElleKit's

# akd's pid, and the images it carries (SystemHook, TweakLoader, libinjector, libellekit,
# the tweak); launchctl reports real paths and does not depend on the shell's view
pid=$(launchctl print system/com.apple.akd | awk '/pid =/ {print $3}')
launchctl procinfo $pid | grep -E "SystemHook|TweakLoader|injector|ellekit|TweakInject"

# what SystemHook logged for akd: its own line, then tweakloader=… result=loaded
grep -E "akd" /rootfs/var/mobile/Library/Caches/vphone-systemhook.log | tail -5

# what the tweak logged: "installing hooks (bridge=http://192.168.64.1:6972 …)"
tail -3 /rootfs/var/mobile/Library/Caches/anisette_remote.log
```

The same applies the other way round: a file copied over SSH to `/Library/Preferences/` or
`/var/mobile/Library/Caches/` lands in the bootstrap's copy, which `akd` never sees — write
it under `/rootfs/…` instead. When a check from the shell still looks off, Frida
(`akd_view_probe.py`) reads `akd`'s own view; that is the reason to keep `frida-server` in
the guest even though nothing needs it to run.

## Layout

| Path | Role |
|------|------|
| `deploy/run_agent.sh`, `anisette_frida_agent.py`, `agent-src/agent.js` | Frida agent in guest `akd`: anisette and push token |
| `deploy/absinthe_bridge.sh`, `absinthe_bridge.py`, `agent-src/absinthe_guest.js` | Absinthe/NAC bridge between guest Preferences and the phone |
| `deploy/run_bridge.sh`, `host/anisette-vsock-bridge/` | Host mint bridge in front of AnisetteMiddleware |
| `deploy/trace_services.sh`, `objc_map.py`, `push_probe.sh`, `phone_push_token.py`, `catch_spawn.py` | Read-only diagnostics (runbook §3) |
| `deploy/ams_anisette_trace.py` | Read-only trace of the App Store's Anisette path in guest `accountsd` (needs a guest where Frida can enter it, see `docs/STATUS.md`) |
| `deploy/run_all.sh` | One launcher: starts mint bridge, akd agent and the store bridge in sequence, one Ctrl-C stops all. Never sets `SPOOF_*`/`POC_*`. See its header for `COMPONENTS` |
| `deploy/bridge_ui.py` | Local web control panel (127.0.0.1): start/stop each bridge, status light (stopped/starting/ready/exited) and live log. Stdlib only; never sets `SPOOF_*`/`POC_*` |
| `deploy/fp_sap_bridge.py`, `fp_sap_engine.py` | Mescal (FairPlay SAP) session bridge: forwards `AMSMescalFairPlay` from guest `accountsd` to the phone so store requests are signed by a real device. `fp_sap_engine.py` is the phone side and its self-tests (see `docs/STATUS.md`) |
| `deploy/adi2_engine.py` | Read-only probe: the phone yields the store type 2 Anisette (`X-Apple-AMD`/`-AMD-M`); the bridge borrows these so the guest need not provision its own machine (see `docs/STATUS.md`) |
| `deploy/fairplayd_activity.py` | Read-only: when guest `fairplayd` receives Mach messages or calls a driver (numbers and sizes only) |
| `deploy/sep_patch_sks.py` | Patches the guest's SEP firmware so a passcode can be set (see `docs/PASSCODE.md`) |
| `deploy/sep_split.py`, `sep_disasm.py`, `aks_sel15_probe.py` | Passcode investigation: split and disassemble the SEP firmware, probe `keybagd` (see `docs/SEP-PASSCODE-NOTES.md`) |
| `deploy/diag/` | Captured logs, git-ignored |
| `host/vphone-cli-fairplay-device.patch`, `docs/FAIRPLAY-DEVICE.md` | Research: asking Virtualization for its FairPlay/ADI device (opt-in vphone-cli change; builds, not yet run) |
| `host/vphone-cli-notices-sigttou.patch` | Fix for a vphone-cli 2.19.0 build that never ends when started from Terminal (see `docs/FAIRPLAY-DEVICE.md`) |
| `host/vphone-cli-exc-guard-ios27.patch` | Experiment: make hardened guest processes survive EXC_GUARD on an iOS 27 base / cloudOS 26.4 kernel (`VPHONE_EXC_GUARD_27=1`, then `cfw update-kernel`). The kernel change works; it was not what kept Frida out of `adid` (see `docs/STATUS.md`) |
| `deploy/patch_frida_agent.py` | Stopgap: patches the guest's `frida-agent.dylib` (17.31.0) so Frida survives in daemons whose sandbox denies `mach_vm_remap` (`adid`, `fairplayd.H2`). Not a general fix: `accountsd` still cannot be entered (see `docs/STATUS.md`) |
| `host/vphone-cli-mig-filter.patch` | Experiment: switch off the sandbox filter on kernel MIG routines in a test VM's kernel (`VPHONE_MIG_FILTER_OFF=1` together with `VPHONE_EXC_GUARD_27=1`, then `cfw update-kernel`), so Frida can enter daemons such as `accountsd`. Run once: the guest boots and Frida attaches to `accountsd` (see `docs/STATUS.md`) |
| `host/vphone-cli-update-txm.patch`, `host/vphone-cli-systemhook-daemons.patch`, `host/vphone-cli-tweak-daemons-inject.patch`, `docs/TXM-UPDATE.md` | Tweaks in guest `akd`. Three local additions to vphone-cli 2.19.0: `cfw update-txm`, which replaces an installed guest's Preboot TXM in place (as `cfw update-kernel` does for the kernelcache) so `txm-exp-precheck_admission` — the TXM patch that lets injected ad-hoc dylibs reach RX — reaches a clone without the erasing restore (run: a `dlopen` of the tweak inside `akd` succeeds and its hooks fire); two opt-in guest patches that make SystemHook a load command of `akd` and `accountsd`, as vphone-cli does for `keybagd`, because `DYLD_INSERT_LIBRARIES` does not reach daemons; and a SystemHook change that makes tweak injection system-wide — ElleKit's TweakLoader into every daemon, as on Dopamine — while `<jbroot>/.tweak-daemons` exists (verified: `akd`, `backupd`, `aonsensed`, `watchdogd` carry the loader). `deploy/akd_view_probe.py` checks all of it from inside `akd`, including which loader `TweakLoader.dylib` is. The doc also has the new-VM route and the loader swap |
| `docs/` | Runbook, status, architecture notes |
| `guest/AnisetteRemote.tweak/` | The tweak: `AnisetteRemote.dylib` + its ElleKit filter plist (`Executables`: akd, accountsd, Preferences), deployed with `deploy/deploy_tweak.sh` |
| `guest/TweakLoader/` | History: an older loader of this repository. Superseded by ElleKit's `libinjector`, and it must not sit at `/usr/lib/TweakLoader.dylib` again — it scans `/var/jb/Library/MobileSubstrate/DynamicLibraries`, which no process has, so it loads nothing (that is what kept the tweak out of `akd` until 2026-12-12) |

## Logs

Files in `deploy/diag/` contain session tokens, the phone's push token and account
identifiers in clear text. They are git-ignored: do not commit or share them.

## Credits

This project builds on [vphone-cli](https://github.com/Lakr233/vphone-cli) by
[Lakr233](https://github.com/Lakr233) — the Virtualization.framework guest that
hosts the in-VM Apple ID / iCloud sign-in flow.

## License

Released under the [MIT License](LICENSE). Copyright (c) 2026 Giordano Sconti.
