# TXM pre-check admission: a new VM, or an installed guest (`cfw update-txm`)

Status (2026-12-12): the new-VM route (A) uses stock vphone-cli 2.19.0. The in-place
route (B), `host/vphone-cli-update-txm.patch`, built and run on the clone `labphone-txm`:
the guest boots, and a `dlopen` of the tweak from inside `akd` (`deploy/ab_dlopen_test.py`)
returns a handle with the page `r-x`, `akd` alive, where before the initializer faulted.
Injection without Frida, with the two further patches
(see [Injection into akd](#injection-into-akd-systemhooks-app-gate-and-systemhook-itself)),
is verified: SystemHook and the TweakLoader load in `akd` (load command) and in the
daemons started after the unlock (`backupd`, `aonsensed`, `watchdogd`). Why the loader then
loaded nothing is found as well: the `TweakLoader.dylib` on disk was not ElleKit's but this
repository's own `guest/TweakLoader` build, which scans a folder that does not exist
([reason 3](#injection-into-akd-systemhooks-app-gate-and-systemhook-itself)); putting
ElleKit's `libinjector` back is a symlink, no rebuild — done, and the next `akd` (pid 978)
loaded the tweak through ElleKit with no Frida. One crash in the tweak itself was then
found and fixed (`AROverlayBAAAttestation` recursed into its own
`updateFromAnisetteData:` hook via `performSelector:`, stack-overflowing `akd`; it now
calls the original IMP directly). The mint then succeeded through the tweak (akd pid 1314):
`mint OK MD-M=… DeviceId=… ClientInfo=<iPhone10,5> <iPhone OS;16.7.16;…>`, the overlay once,
akd steady — remote anisette reaching akd with no Frida. A second crash then surfaced on
the sign-in path: the completion wrappers for the asynchronous AuthKit methods were stack
blocks, which dangled once the hook returned (the caller's `objc_retain` is a no-op on a
stack block), so the XPC reply jumped into a dead stack frame and `akd`/`Preferences` were
killed for a code-signing Invalid Page. Fixed by heap-promoting each wrapper with
`[… copy]`. The wrapper then stopped dangling, but its own call to the original completion
(an NSXPC reply block invoked via `ARBlockInvoke`) jumped to PC=0 and the code-signing
monitor killed `akd` — the same reason the XPC *service* hooks are off on iOS 27.2. The
asynchronous attestation/signing completion hooks on the controller are therefore off by
default now (pref `hookAsyncCompletions`); the synchronous
`attestationDataForRequestData:error:` hook and the BAA/anisette overlay carry the mint. To
match the resident Frida agent, the tweak now also hooks `AKNativeAnisetteService` (the
engine akd actually uses behind the controller facade): `_tq_anisetteData…`, the fetch and
legacy completions (short-circuited), and `_isProcessExemptedFromVMBAA → YES`, so the local
ADI that fails with -45017 is never consulted. Entering the password then returned "Verification Failed": AppleAccount sign-in needs the
three `AAAbsintheContext` NAC operations, which are per-call challenge/response bound to the
device keys and which the guest cannot compute. The resident Frida agent proxies them to the
real phone; the tweak now does the same over HTTP via `deploy/absinthe_http_bridge.py`
(`/v1/nac/new`, `/v1/nac/call`), hooking the obfuscated NAC selectors on `AAAbsintheContext`
in Preferences. The guest stays Frida-free; the host keeps the phone link. Also added GSA
header injection at the `NSURLSession` boundary and `AKBAAAttestationData encodeWithCoder:`
fill. A SIGSEGV then hit akd during sign-in: `hooked_baaAllHeadersOpts` typed `allHeadersWithOptions:`'s scalar options bitmask as `id`, so ARC objc_retain()'d it — fine at 0, a fault at `objc_retain(0x7)` when akd passed 7. Fixed by typing the argument `NSUInteger`. A `strong` attestation mode was then added (config `attestationMode`, default `legacy`): it injects a real phone-SEP BAA (`deploy/baa_sign_bridge.py`, `/v1/baa/sign`, port 6974) into `attestationDataForRequestData:error:` instead of disabling strong DI — the same primitive `fp_sap_bridge.py` uses for the store, opt-in because the sign-in server's acceptance is unproven. Remaining: run the NAC bridge and retry the sign-in end to end.

## Why

On the cloudOS 26.4 / iOS 27 guest, code-signing admission — which pages may become
executable — is decided by the TXM (Trusted Execution Monitor), not by the kernel. The
kernel side is already open in the `standard` preset (`kernel-boot-amfi_trustcache`,
`kernel-boot-amfi_execve`, `kernel-boot-vm_fault_enter_prepare`, …), so a kernel
"cs_enforcement off" patch would change nothing.

The default TXM selection, `txm-cfw-executable_remap` (native classification), never
gives RX to a CS_ADHOC dylib injected into one of Apple's ad-hoc binaries such as `akd`:
the process dies with `CODESIGNING / Invalid Page` in the dylib's initializer. That is
why the tweak under `guest/` never ran (see `docs/ARCHITECTURE.md`). vphone-cli ships
the fix as an opt-in TXM patch, `txm-exp-precheck_admission` (iOS 27 only), made for
exactly this case (ellekit/roothide injection), but the TXM is written only by a
restore, which erases the guest.

`host/vphone-cli-update-txm.patch` adds a `cfw update-txm` command that replaces an
installed guest's Preboot TXM in place: the IM4P is swapped under the original
personalized IM4M, exactly as `cfw update-kernel` does for the kernelcache, and as the
installer already does for the TXM of an OTA guest (`replacePayload(…, fourcc: "trxm")`
in `VPhoneCustomFirmwareInstaller.swift`). Data, bootstrap, `frida-server`, passcode
and SEP stay as they are: one file in Preboot changes.

What the patch touches:

| File | Change |
|------|--------|
| `FirmwarePatcher/Pipeline/FirmwarePipeline.swift` | `patchTXMFile(at:iOSBase:cloudOS:)`, the TXM twin of `patchKernelcacheFile` |
| `VPhoneCommand/Firmware/VPhoneCustomFirmwareInstaller.swift` | mode `.txmUpdate`, `runTXMUpdate()`, `patchedTXMForUpdate()`, `firmwareOriginalsTXM()` |
| `VPhoneCommand/Restore/VPhoneRestoreCommand.swift` | the `cfw update-txm` subcommand |

## Two routes

- **A. A new VM** restored with the patch selected. Stock vphone-cli 2.19.0 is enough,
  because the restore writes the TXM. Costs a restore: the guest starts empty (no
  bootstrap, no `frida-server`, no Apple ID, no passcode).
- **B. An installed guest (a clone)** switched in place with `cfw update-txm`. Keeps
  everything the guest has; needs the local patch, built once.

## A. A new VM restored with the patch

`VPHONE_LIBRARY_ROOT` is the folder that directly contains the VM folders
(`…/machines`). Use the same iPhone and cloudOS IPSWs as the existing guest (they are in
`~/.vphone/ipsws` or `$VPHONE_ROOT/ipsws`); `cli` is the `vphone-cli` of the build you
use. `fw set-patches` on a VM that is not installed yet is read by the steps that build
it, so it goes right after `vm new`. The manual flow has no template and starts the
guest at Setup Assistant.

```bash
export VPHONE_LIBRARY_ROOT=/Volumes/vphone-lib/vphone-data/machines
cli=<VPhone.bundle>/Contents/MacOS/vphone-cli

"$cli" vm new labphone-txm
"$cli" fw set-patches labphone-txm --preset standard --allow txm-exp-precheck_admission
"$cli" fw prepare labphone-txm --iphone-source <iPhone.ipsw> --cloudos-source <cloudOS.ipsw>
"$cli" fw patch labphone-txm            # the TXM log must show txm-exp-precheck_admission
"$cli" vm launch labphone-txm --dfu &
"$cli" restore labphone-txm             # needs network for the ticket
"$cli" vm stop labphone-txm
sudo "$cli" cfw install labphone-txm -l "$VPHONE_LIBRARY_ROOT"
"$cli" vm launch labphone-txm
"$cli" fw patches labphone-txm          # TXM: precheck_admission, writer "restore"
```

With Launchpad the same is one command, which also installs the package environment:

```bash
vphone-launchpad-cli vm create labphone-txm --no-template --allow txm-exp-precheck_admission --bootstrap
```

Then the guest environment, as for the existing guest:

1. VM window: **Apps › Install Bootstrap…** → `roothide`; in Irisin, repository OwnGoal
   Packages → `owngoal-bootstrap-vphone` → *Bootstrap Install* (`--bootstrap roothide`
   on `vm create`, or `--bootstrap` on the Launchpad CLI, does this).
2. Over SSH: ElleKit and the `frida-server` 17.31.0 deb; add `-l` and `0.0.0.0` to
   `ProgramArguments` in `/var/jb/Library/LaunchDaemons/re.frida.server.plist`, then
   `launchctl load -w` (runbook §1.4). The new guest's address may differ from
   `192.168.64.10`: check `nc -z -w3 <guest-ip> 27042`.
3. Optional, only if Frida must enter `adid`/`accountsd` there too:
   `VPHONE_EXC_GUARD_27=1 VPHONE_MIG_FILTER_OFF=1 sudo -E "$cli" cfw update-kernel labphone-txm -l "$VPHONE_LIBRARY_ROOT"`.
   Passcode: `docs/PASSCODE.md`, unchanged.

Then [the tweak](#then-the-tweak).

## B. An installed guest, without a restore: `cfw update-txm`

### B.1 Build vphone-cli with the patch

In the vphone-cli 2.19.0 sources (the other local patches in `host/` touch different
files and can stay applied):

```bash
cd <vphone-cli 2.19.0 sources>
patch -p1 < <this repository>/host/vphone-cli-update-txm.patch   # "patching file" × 3
xcodebuild -workspace VPhone.xcworkspace -scheme VPhone \
  -configuration Debug -destination 'platform=macOS,arch=arm64' \
  -derivedDataPath .build/XcodeBundle build                       # ** BUILD SUCCEEDED **
```

Allowlist the new build (after every build; `host-setup.md` in vphone-cli):

```bash
bundle=$PWD/.build/XcodeBundle/Build/Products/Debug/VPhone.bundle
sudo "$bundle/Contents/MacOS/vphone-escalator" allow "$bundle/Contents/MacOS/vphone-vm"
"$bundle/Contents/MacOS/vphone-cli" host preflight        # Host preflight passed
"$bundle/Contents/MacOS/vphone-cli" cfw update-txm --help  # the command exists
```

If `cfw --help` does not list `update-txm`, the binary being run is an older build
(another bundle, or the sources were built before the patch was applied).

### B.2 Clone the guest and switch its TXM

`VPHONE_LIBRARY_ROOT` is the folder that directly contains the VM folders
(`…/machines`). The VM must be off. Work on a clone: a TXM that does not boot leaves
the VM unbootable until it is restored.

```bash
export VPHONE_LIBRARY_ROOT=/Volumes/vphone-lib/vphone-data/machines
cli="$bundle/Contents/MacOS/vphone-cli"

"$cli" vm clone labphone-guards labphone-txm --new-identity
ls "$VPHONE_LIBRARY_ROOT/labphone-txm/FirmwareOriginals/"*/Firmware/txm*   # pristine TXM must exist
"$cli" fw set-patches labphone-txm --allow txm-exp-precheck_admission
"$cli" fw patches labphone-txm                 # TXM: precheck_admission pending
sudo "$cli" cfw update-txm labphone-txm -l "$VPHONE_LIBRARY_ROOT"
"$cli" fw patches labphone-txm                 # TXM: precheck_admission, writer "cfw update-txm"
"$cli" vm launch labphone-txm
```

In the `update-txm` output look for `[*] TXM re-patched from FirmwareOriginals`, the
TXMDevPatcher lines for the pre-check admission, and
`[+] Preboot TXM replaced (… -> … bytes), manifest kept`. `already matches … no change`
means the selection does not contain the patch: check `fw set-patches`. Without a
`FirmwareOriginals` copy of the TXM (a VM patched by an older build) the command falls
back to the restore tree; with neither it refuses.

The TXM is re-patched from the pristine copy with the clone's whole selection, so
`txm-cfw-executable_remap` is left out (pre-check admission supersedes it): apps that
remap their own `__TEXT` (anti-tamper) stop working on that guest. `akd`, Settings and
the daemons do not care.

## Injection into akd: SystemHook's app gate, and SystemHook itself

With the TXM fixed, `deploy_tweak.sh` + `tweak_loaded_probe.py --process akd` still
reports *nothing injected*: no `libellekit`, no `libinjector`. Three reasons — two in
vphone-cli's own injection chain (`VPhoneGuestComponents/README.md`), one of this
repository's making — found with `deploy/akd_view_probe.py` (read-only; asks `akd` what it
sees, since a jailbroken shell and a system daemon see different copies of some paths):

1. **SystemHook is not in `akd` at all.** `launchdhook` and SystemHook's spawn hooks
   insert `/usr/lib/SystemHook-vphone.dylib` through `DYLD_INSERT_LIBRARIES`; apps
   (SpringBoard, DeviceOMatic, Settings) load it, daemons such as `akd` do not
   (`hook modules loaded in akd: none`). vphone-cli hit the same wall with `keybagd`
   and solves it the other way: the dylib becomes a weak `LC_LOAD_DYLIB` of the
   daemon's Mach-O, re-signed ad hoc with its entitlements kept
   (`machO(keybag, path: "usr/libexec/keybagd", preserveEntitlements: true,
   injectedDylibPath: …)`).
2. **SystemHook's constructor loads the bootstrap's `TweakLoader.dylib` (ElleKit's)
   only in `.app/` and bootstrap processes:**

   ```c
   if (!vpInBootstrap && !vpIsAppPath(path))
       return;
   ```

3. **The `TweakLoader.dylib` the gate then loads is not ElleKit's.** Found once the
   first two were fixed: `akd` and Settings both carried `TweakLoader.dylib` and still no
   tweak, no `libinjector`, no log line anywhere. The file at
   `<jbroot>/usr/lib/TweakLoader.dylib` is this repository's own
   `guest/TweakLoader/TweakLoader.dylib` (same 199312 bytes, same strings, install name
   `/tmp/TweakLoader-safe.dylib`, written on Nov 28 at 16:01 — ElleKit's `.jbroot` link
   in `TweakInject/` is from 07:39 the same day, so ours went in over it). That loader
   (`guest/TweakLoader/TweakLoader.m`) scans one fixed folder:

   ```objc
   static NSString *const kTweakDir = @"/var/jb/Library/MobileSubstrate/DynamicLibraries";
   …
   files = [fm contentsOfDirectoryAtPath:kTweakDir error:nil];
   if (!files.count) return;      // no log, no look at TweakInject
   ```

   No process has that folder: a daemon has no `/var/jb` at all, and in the jailbroken
   shell `/var/jb` is the empty folder `jbroot/var/jb`. So it returns at once, in every
   process, and never opens `TweakInject`. ElleKit (1.2-3, RootHide fork) installs the
   loader as a symlink, `usr/lib/TweakLoader.dylib -> usr/lib/ellekit/libinjector.dylib`
   (and a twin `usr/lib/TweakInject.dylib`); `libinjector` scans
   `jbroot("/usr/lib/TweakInject/")` and matches `Filter.Executables` against the last
   component of `_NSGetExecutablePath` — `akd` matches. (It knows `Bundles`, `Classes`,
   `Executables` and `CoreFoundationVersion`; the `Frameworks` key in our plist is not an
   ElleKit key and is ignored, which is fine because `Executables` is there. Inside an
   `.app/` process it aborts if `<jbroot>/Library/MobileSubstrate/DynamicLibraries` is
   not a symlink — check that before putting it back under SpringBoard.)

Two local patches for the first two reasons:

- `host/vphone-cli-tweak-daemons-inject.patch` (Swift, three files) declares two
  opt-in guest patches, `system-akd-exp-systemhook` and
  `system-accountsd-exp-systemhook`, which add `/usr/lib/SystemHook-vphone.dylib`
  as a weak load command of `akd` and `accountsd` exactly as `keybagd` gets it.
  Applied by `cfw install` / `cfw update-environment` from the VM's selection
  (`fw set-patches --allow …`); turning them off restores the `.bak`.
- `host/vphone-cli-systemhook-daemons.patch` (one C file) makes the injection
  system-wide, as Dopamine's systemhook does it: when the marker file
  `<jbroot>/.tweak-daemons` exists, every process that reaches the gate takes the
  loader, launchd daemons included, and ElleKit's plist filters decide which tweak
  loads where. Without the marker the guest behaves as upstream. The exclusions
  above the gate stay (xpcproxy, PID 1, `vphoned`, `logd`, `notifyd`,
  `usermanagerd`, `DISABLE_TWEAKS`, safe mode), and the app-only hooks below it
  (sign-in suppressor, attitude, camera) still ask `vpIsAppPath` themselves. The
  marker is also the way back: a tweak that crashes a daemon crash-loops a launchd
  service, and `rm` of the marker plus a restart of the daemon puts the gate back
  without a rebuild.

For the third reason there is no patch, only a symlink, once per guest. In the jailbroken
shell `/usr/lib` *is* the jbroot's `usr/lib`, so no `/rootfs` here:

```bash
# guest, root. 1) look before touching: ElleKit's twin link, libinjector intact,
#    DynamicLibraries a symlink (ElleKit aborts apps otherwise), ours in place
cd /usr/lib
ls -la TweakLoader.dylib TweakInject.dylib ellekit/ /Library/MobileSubstrate/DynamicLibraries
grep -a -c TweakInject ellekit/libinjector.dylib       # >0: libinjector intact
grep -a -c DynamicLibraries TweakLoader.dylib          # >0: the repository loader
# 2) ElleKit's loader back (a relative link resolves in both views), daemons respawned
mv TweakLoader.dylib TweakLoader.dylib.vphone-custom
ln -s ellekit/libinjector.dylib TweakLoader.dylib
launchctl kickstart -k system/com.apple.akd
launchctl kickstart -k system/com.apple.accountsd
```

If `ellekit/libinjector.dylib` is missing or the first `grep` prints 0 (an `scp` through
the old symlink would have written our loader into it), reinstall the package
(`apt-get install --reinstall ellekit`, or Reinstall in Sileo) and run the kickstarts
again. `deploy/akd_view_probe.py` now prints which loader the file is (`TweakLoader on
disk: …`); `guest/TweakLoader` stays in the repository as history and must not be
installed over `/usr/lib/TweakLoader.dylib` again.

Measured (2026-12-12, 19:53): the check printed the expected picture (`DynamicLibraries`
a symlink, `libinjector.dylib` 137008 bytes with `TweakInject` in it, ours at 199312 with
`DynamicLibraries` in it), and within the same second of the kickstart the new `akd` (pid
978) wrote the tweak's first lines to `anisette_remote.log`: `BAA hooks: disableStrongDI=1`,
`AKAnisetteProvisioningService hooks off (hookXPCService not set)`, then `mint HTTP fail …
Could not connect to the server … http://127.0.0.1:6972` — the tweak is in, through
ElleKit, with no Frida; what was missing at that moment was the bridge path (next
section).

**Measured on 2026-12-12 (`akd_view_probe.py`):** `akd` has no `__RESTRICT` segment and
its dyld policy is `0x17f` (every `DYLD_` variable allowed), so dyld is not the one
refusing. `akd` and `accountsd` start through xpcproxy, and in the boots where the
patched SystemHook was on disk the constructor did run in both (and in `amsaccountsd`).
The running `akd`, though, is a **respawn** (`akd` exits once early in the boot) and that
respawn takes a path neither hook sees: no xpcproxy line for its pid, no
`DYLD_INSERT_LIBRARIES` at its exec. launchd's **global environment** covers that path:
after `launchctl setenv DYLD_INSERT_LIBRARIES /usr/lib/SystemHook-vphone.dylib` (root,
system domain) a `launchctl kickstart -k system/com.apple.akd` gives an `akd` with
SystemHook loaded. That is the route for every daemon, with no Mach-O touched; it does
not survive a reboot yet (a bootstrap LaunchDaemon that runs the `setenv` at load is the
plan). The same respawn has no `VPHONE_JB_ROOT` either, and under RootHide `/var/jb` exists
only in a jailbroken process's view, so SystemHook would look for the marker and the
TweakLoader in a folder a daemon cannot see: set `VPHONE_JB_ROOT` globally as well, and the
SystemHook patch now falls back to the one name vphoned installs RootHide under
(`vpBootstrapRoot()`: the variable, then `/var/jb`, then `.jbroot-000114514191980C`). The
load-command patch stays as the targeted alternative. Paths: `accountsd` is
`/System/Library/Frameworks/Accounts.framework/accountsd`, not `/usr/libexec/accountsd`
(the patch was corrected).

Also measured: `vphone-vm` syncs the guest's hook dylibs with the bundle that **launches**
the VM, so a launch from the old bundle puts the old SystemHook back
(`SystemHook on disk is the patched build: False`); launch from the new one.

The jbroot in this guest is `/private/var/containers/Bundle/Application/.jbroot-…`
(SystemHook reads it from `VPHONE_JB_ROOT`; `/var/jb` is only its fallback and does
not exist in a daemon's view). In the jailbroken shell `/var/jb` is only a folder inside the
bootstrap (`jbroot/var/jb`), so a marker put there is not seen; the real root is at `/rootfs`:
`touch /rootfs/private/var/containers/Bundle/Application/.jbroot-000114514191980C/.tweak-daemons`.
The force-admit TXM must
already be in place: under native classification the tweak's pages never become
executable in these hosts.

Build and deploy (the `VPhone` scheme runs `make -C VPhoneGuestComponents` and stages
the new SystemHook into the bundle; `cfw update-environment` redeploys the hook dylibs
and applies the guest patches to an installed guest, VM off):

```bash
cd <vphone-cli 2.19.0 sources>
patch -p1 < <this repository>/host/vphone-cli-systemhook-daemons.patch
patch -p1 < <this repository>/host/vphone-cli-tweak-daemons-inject.patch
xcodebuild -workspace VPhone.xcworkspace -scheme VPhone \
  -configuration Debug -destination 'platform=macOS,arch=arm64' \
  -derivedDataPath .build/XcodeBundle build
bundle=$PWD/.build/XcodeBundle/Build/Products/Debug/VPhone.bundle
sudo "$bundle/Contents/MacOS/vphone-escalator" allow "$bundle/Contents/MacOS/vphone-vm"
cli="$bundle/Contents/MacOS/vphone-cli"

"$cli" vm stop labphone-txm
"$cli" fw set-patches labphone-txm --allow txm-exp-precheck_admission \
       --allow system-akd-exp-systemhook --allow system-accountsd-exp-systemhook
# cfw update-environment works on an APFS clone of Disk.img made in its work
# folder. The default, /private/var/tmp, is on the Mac's boot volume; the VM is
# on /Volumes/vphone-lib, and a clone cannot cross volumes, so the update refuses
# ("GPU compiler cache versioning needs a private APFS disk clone"). Give it a
# root-owned private folder on the VM's own (APFS) volume:
sudo mkdir -p /Volumes/vphone-lib/vphone-cfw-work
sudo chown root:wheel /Volumes/vphone-lib/vphone-cfw-work
sudo chmod 700 /Volumes/vphone-lib/vphone-cfw-work
sudo "$cli" cfw update-environment labphone-txm -l "$VPHONE_LIBRARY_ROOT" \
     --work-parent /Volumes/vphone-lib/vphone-cfw-work
# in its output: "system-akd-exp-systemhook" and "system-accountsd-exp-systemhook"
# applied, and no error at the end
```

What the first real run of `cfw update-environment` (2026-12-12) said, and what it means:

- `system-launchdaemons-boot-environment: patch step failed … usr/lib/SystemHook-vphone.dylib:
  Operation not permitted` — the guest's `SystemHook-vphone.dylib` carried the `uchg`
  (UF_IMMUTABLE) flag (not set by vphone-cli; most likely copied with the file's attributes
  by an earlier sync), so the installer's `rename` over it failed and the old build stayed,
  run after run. `chflags nouchg /rootfs/usr/lib/SystemHook-vphone.dylib` in the guest
  (root), then the update replaced it. `akd_view_probe.py` prints the BSD flags of both
  hook dylibs.
- `LC_LOAD_WEAK_DYLIB /usr/lib/SystemHook-vphone.dylib -> akd` — the load command is in;
  from then on `akd` carries SystemHook at every start, with no `setenv`.
- `system-accountsd-exp-systemhook: … load-command padding at 0xa40 is not empty` —
  `accountsd`'s header has no room for another load command (the limit upstream met with
  SpringBoard). `accountsd` relies on the global environment instead; the declaration can
  stay off.

Then [start the guest and turn the tweaks on](#starting-the-guest-with-tweaks-on).
The check that covers both patches at once, from the Mac:

```bash
python3 deploy/akd_view_probe.py --host <guest-ip>:27042
#   hook modules loaded in akd: [/usr/lib/SystemHook-vphone.dylib, <jbroot>/usr/lib/ellekit/libinjector.dylib, <jbroot>/usr/lib/TweakInject/AnisetteRemote.dylib]
#   TweakLoader on disk: ElleKit libinjector (scans <jbroot>/usr/lib/TweakInject)  (symlink -> ellekit/libinjector.dylib)
#   SystemHook on disk is the patched build (has '.tweak-daemons'): True
#   present  <jbroot>/.tweak-daemons
```

(dyld lists the loader under its resolved name, `ellekit/libinjector.dylib`, not as
`TweakLoader.dylib`; and `libellekit.dylib` is absent because this tweak swizzles with the
Objective-C runtime — `method_setImplementation` — and links no hooking library, so only
the loader comes from ElleKit) and SystemHook's own log, which the probe prints as well:
`pid=… path=/System/Library/PrivateFrameworks/AuthKit.framework/akd …` followed by
`pid=… tweakloader=<jbroot>/usr/lib/TweakLoader.dylib result=loaded`. `access_errno=`
or `skipped=incompatible-signature` on the `tweakloader=` line names the next problem.
A daemon that dies right after the tweak loads is the tweak's own doing:
`deploy/crash_log_collector.sh`.

## Starting the guest with tweaks on

Day to day, once the clone has the force-admit TXM (B.2) and the patched SystemHook
(above). `<guest-ip>` is the clone's address (`192.168.64.11` in the lab; it can differ
from `labphone-guards`' `.10`).

```bash
# Mac
export VPHONE_LIBRARY_ROOT=/Volumes/vphone-lib/vphone-data/machines
"$cli" vm launch labphone-txm
nc -z -w3 <guest-ip> 22 && nc -z -w3 <guest-ip> 27042 && echo "ssh+frida OK"
```

A guest with a passcode starts no daemon from the package environment until it is
unlocked: unlock it, then load them through the control socket as in
[PASSCODE.md](PASSCODE.md#after-every-reboot) (runbook §1.4 has the same lines).

```bash
# guest, over SSH (sshpass -p alpine ssh root@<guest-ip>)
launchctl setenv DYLD_INSERT_LIBRARIES /usr/lib/SystemHook-vphone.dylib   # reaches the respawns the hooks miss; lost at reboot
launchctl setenv VPHONE_JB_ROOT /private/var/containers/Bundle/Application/.jbroot-000114514191980C
touch /rootfs/private/var/containers/Bundle/Application/.jbroot-000114514191980C/.tweak-daemons   # the switch; the real jbroot, via /rootfs
launchctl kickstart -k system/com.apple.akd         # respawn with the loader
launchctl kickstart -k system/com.apple.accountsd
grep -E "akd|accountsd" /var/mobile/Library/Caches/vphone-systemhook.log | tail -4
```

**With a passcode, the first `akd` of the boot has no tweak.** `akd` starts early (pid
≈ 200) while the user data volume — jbroot, marker, TweakLoader — is still locked, so
SystemHook finds no marker and keeps the gate closed; the same holds for every daemon
started before the unlock. Daemons started afterwards get the loader. So the kickstarts
above are not optional on a passcode guest: after the unlock they put the hooks back in the
early daemons, the way [PASSCODE.md](PASSCODE.md#after-every-reboot) reloads the package
environment's own daemons. (Measured: `akd` pid 198 had SystemHook alone; after
`launchctl kickstart -k system/com.apple.akd`, pid 748 had SystemHook and
`TweakLoader.dylib`, `result=loaded`.)

The marker survives reboots; `rm /rootfs/private/var/containers/Bundle/Application/.jbroot-000114514191980C/.tweak-daemons` and a restart of the daemon
(or a reboot) puts upstream's app-only gate back. `DISABLE_TWEAKS=1` in a process's
environment and ElleKit's safe mode still skip injection as before.

```bash
# Mac: the tweak itself, with the Frida agent (run_agent.sh / run_all.sh) stopped
./deploy/run_bridge.sh &                                  # mint bridge, :6972
./deploy/build_tweak.sh && ldid -S guest/AnisetteRemote.tweak/AnisetteRemote.dylib
./deploy/deploy_tweak.sh <guest-ip>                       # copies, restarts akd
python3 deploy/tweak_loaded_probe.py --host <guest-ip>:27042 --process akd --match AnisetteRemote
```

`LOADED`, `akd` alive, and lines in the tweak's own log, read from `akd`'s view of the
filesystem (the copy a jailbroken shell sees can be another, see below):

```bash
frida -H <guest-ip>:27042 -n akd -q \
  -e "console.log(File.readAllText('/var/mobile/Library/Caches/anisette_remote.log'))" | tail
#   … installing hooks (bridge=http://192.168.64.1:6972 heavy=0)
```

`bridge=http://127.0.0.1:6972` means the tweak took its fallback plist,
`/var/mobile/Library/Caches/com.vphone.anisette-remote.plist`, which an earlier run of
`deploy/frida_install_anisette.py` wrote from inside `akd` with that URL;
`/Library/Preferences/com.vphone.anisette-remote.plist`, the one `deploy_tweak.sh`
copies over SSH, is not in `akd`'s view (RootHide's dual view). Fix the URL in
`frida_install_anisette.py` (`192.168.64.1`) and run it once, or delete the fallback
and write the plist from inside `akd` another way; then restart `akd`.

Then Settings → Sign in, with `pgrep akd` in the guest staying on the same pid.

## Then the tweak

With the Frida agent (`deploy/run_agent.sh`) **stopped** — it hooks the same AuthKit
methods in `akd`:

```bash
./deploy/run_bridge.sh &                 # the tweak reads http://192.168.64.1:6972
./deploy/build_tweak.sh
ldid -S guest/AnisetteRemote.tweak/AnisetteRemote.dylib   # the Makefile does not sign
./deploy/deploy_tweak.sh <guest-ip>      # copies to /usr/lib/TweakInject, restarts akd (ElleKit's loader must be in place: reason 3)
python3 deploy/tweak_loaded_probe.py --host <guest-ip>:27042 --process akd --match AnisetteRemote
```

Good: `--match 'AnisetteRemote': LOADED`, `akd` stays up, and the tweak's log fills
(`/var/mobile/Library/Caches/anisette_remote.log` as `akd` writes it, which is
`/rootfs/var/mobile/Library/Caches/anisette_remote.log` from the jailbroken shell). If
`TweakLoader.dylib` is in `akd` but neither `libinjector` nor the tweak, the file is the
wrong loader (reason 3 above); if not even `TweakLoader.dylib`, it is SystemHook's gate or
the respawn path (reasons 1 and 2), no longer the TXM.

The bridge address the tweak uses comes from the plist `akd` can read,
`/var/mobile/Library/Caches/com.vphone.anisette-remote.plist` (XML; `/rootfs/…` from the
shell), not from the copy `deploy_tweak.sh` puts under the jbroot's `/Library/Preferences`.
It says `http://127.0.0.1:6972`, and that is the address to keep: it is the guest end of
the reverse tunnel `deploy/run_bridge_tunnel.sh <guest-ip>` opens (`ssh -R 6972:127.0.0.1:6972`,
starting the host bridge first if it is not up; it ends with a `killall akd`, and the
respawn carries the tweak). The direct route to the host, `http://192.168.64.1:6972`, was
tried the same evening and fails after the handshake: `akd` pid 1023 got
`NSURLErrorNetworkConnectionLost (-1005)` with the peer already resolved to
`192.168.64.1:6972` — the broken guest→vmnet-gateway TCP the tunnel script was written for
(its header: `accept` returns `ENOTCONN`/`EINVAL` on the host). With the tunnel up, the
tweak's log shows `mint OK MD-M=… DeviceId=… ClientInfo=…` instead of `mint HTTP fail`.
If the plist was pointed at `192.168.64.1` meanwhile:
`sed -i 's#192.168.64.1:6972#127.0.0.1:6972#' /rootfs/var/mobile/Library/Caches/com.vphone.anisette-remote.plist`
before running the tunnel script.

## Going back

Delete the clone. `labphone-guards` was not touched. To revert the clone's own TXM
instead: `fw set-patches labphone-txm --block txm-exp-precheck_admission`, then
`cfw update-txm` again (the pristine copy is re-patched with the default selection).
