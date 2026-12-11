# TXM pre-check admission on an installed guest (`cfw update-txm`)

Status (2026-12-11): patch written against vphone-cli 2.19.0 and checked to apply
cleanly; first build and first run on a clone pending.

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

## 1. Build vphone-cli with the patch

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

## 2. Clone the guest and switch its TXM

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

## 3. Then the tweak

With the Frida agent (`deploy/run_agent.sh`) **stopped** — it hooks the same AuthKit
methods in `akd`:

```bash
./deploy/run_bridge.sh &                 # the tweak reads http://192.168.64.1:6972
./deploy/build_tweak.sh
ldid -S guest/AnisetteRemote.tweak/AnisetteRemote.dylib   # the Makefile does not sign
./deploy/deploy_tweak.sh <guest-ip>      # copies to /usr/lib/TweakInject, restarts akd
python3 deploy/tweak_loaded_probe.py --host <guest-ip>:27042 --process akd --match AnisetteRemote
```

Good: `--match 'AnisetteRemote': LOADED`, `akd` stays up, `/tmp/anisette_remote.log` in
the guest fills. If no injector (`libellekit`, `libinjector`, `roothideinit`) shows up
in `akd`, the problem is ElleKit's injection, no longer the TXM.

## Going back

Delete the clone. `labphone-guards` was not touched. To revert the clone's own TXM
instead: `fw set-patches labphone-txm --block txm-exp-precheck_admission`, then
`cfw update-txm` again (the pristine copy is re-patched with the default selection).
