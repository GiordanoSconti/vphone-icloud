# The host's FairPlay device (research note, 2026-12-05)

Apple's Virtualization framework has a paravirtual FairPlay device that forwards
FairPlay **and ADI** requests from a guest to the Mac. The guest kernel used by
vphone-cli already contains the driver for it. vphone-cli does not ask for the device,
so in the guest the driver has nothing to attach to. This note records what was found
and a small, opt-in change to vphone-cli that asks for it.

**Status (2026-12-06): the device works as a transport, and Apple's server does not
accept the result.** With the change, and with `adid` turned back on in the guest,
`adid` opens the device and `akd` builds requests with locally produced Anisette
headers, without the iPhone bridge. The server answers the sign-in request with
`hsc 440` / `ec -3000076` and no description, both on a guest that still held an
account and on a clean first sign-in. The bridged flow of this project remains the one
that signs in. Everything under "What was found" was read or measured; everything
under "What is not known" is open.

## Why it matters here

This project signs in from the guest by borrowing the device-bound computations of a
real iPhone (see [ARCHITECTURE.md](ARCHITECTURE.md)). ADI is what produces the Anisette
values, and FairPlay is what Media & Purchases and the App Store depend on. If the Mac
can serve both to the guest through Apple's own device, part of that bridge may not be
needed, and `fairplayd`, which cannot be instrumented in this guest, may get the
counterpart it is missing.

Apple documents the same idea for macOS guests: from macOS 15, a macOS VM gets an
identity derived from the host's Secure Enclave, which is what lets it use iCloud
([Using iCloud with macOS virtual machines](https://developer.apple.com/documentation/virtualization/using-icloud-with-macos-virtual-machines)).
Nothing of the kind is documented for the research platform this guest runs on.

## What was found

### In the guest kernel

`com.apple.driver.AvpFairPlayDriver` is in the vphone600 kernelcache (fileset entry,
`__TEXT_EXEC` 0x2880 bytes). From its strings and tables:

- It matches a VirtIO device with id `0x1a08106b` (see also vphone-cli's
  `Research/Kernel/kernel_fairplay_kexts.md`).
- Its user client, `AvpFairPlayUserClient`, has three external methods, all with
  variable-size structure input and output. Two are named in the driver's own log
  strings: `sendMessage` and `sendADIMessage`. The third was not identified.
- It is a transport: it maps the caller's buffers, puts the request on a VirtIO queue
  and returns the reply. It also takes requests from the host
  (`request_header.target == kRequestTargetCommonOperation`,
  `kHostToGuestRequestMessageMaxSize`) and hands them to `com_apple_driver_FairPlayIOKit`.

In the running guest the driver is not attached to anything:
`ioreg -l -w0 | grep -i AvpFairPlay` prints nothing.

### On the Mac

- The program that runs VMs
  (`Virtualization.framework/…/XPCServices/com.apple.Virtualization.VirtualMachine.xpc`)
  contains the host side: the class `VzCore::Hardware::AvpFairPlayDevice`, save/restore
  fields (`avp_fairplay_device_queue_count`, `…_read_message_size`,
  `…_write_message_size`, `…_pending_queue_enabled`), a setting named
  `fairplay_enabled`, and the device name `com.apple.virtualization.avp.fairplay-device`,
  which sits in a list with the other paravirtual devices (USB controller, neural
  engine, VideoToolbox, scaler). It is a device name, not an entitlement: the
  program's entitlements do not mention it.
- The framework exposes the switch as a private property of the platform
  configuration: `-[VZMacPlatformConfiguration _setFairPlayEnabled:]` and
  `_isFairPlayEnabled`. No configuration class has FairPlay, ADI or Avp in its name.

### In vphone-cli

`VPhoneVirtualMachine.swift` builds the `VZMacPlatformConfiguration` and sets private
options for other devices (accelerators, touch, battery, SEP), but never calls
`_setFairPlayEnabled:`. That is consistent with the unattached driver in the guest.

## How to check the same things

```bash
# guest: is the driver attached?
ssh root@192.168.64.10 "ioreg -l -w0 | grep -i -B2 -A6 AvpFairPlay"

# Mac: host side of the device
VMX=/System/Library/Frameworks/Virtualization.framework/Versions/A/XPCServices/com.apple.Virtualization.VirtualMachine.xpc/Contents/MacOS/com.apple.Virtualization.VirtualMachine
strings -a "$VMX" | grep -i -E 'fairplay'
```

The framework property was found by listing the Objective-C methods of the `VZ` classes
at run time and keeping the selectors that contain "fairplay".

## The change

[`host/vphone-cli-fairplay-device.patch`](../host/vphone-cli-fairplay-device.patch),
against vphone-cli 2.19.0. It adds eight lines after the hardware model is set: when
`VPHONE_FAIRPLAY=1` is in the environment, it calls `_setFairPlayEnabled(true)` on the
platform configuration and prints `[vphone] FairPlay device requested`. Without the
variable vphone-cli behaves as before.

```bash
cd <vphone-cli 2.19.0 sources>
patch -p1 < <this repository>/host/vphone-cli-fairplay-device.patch
```

Build and authorise the build as vphone-cli's own guide says
(`Documents/en/get-started/host-setup.md`, "Build from source"; the allowlist step has
to be repeated after every build). If the build never ends, see the next section.

```bash
bundle=.build/XcodeBundle/Build/Products/Debug/VPhone.bundle
sudo "$bundle/Contents/MacOS/vphone-escalator" allow "$bundle/Contents/MacOS/vphone-vm"
"$bundle/Contents/MacOS/vphone-cli" host preflight
```

`host preflight` must answer `Host preflight passed: vphone-vm can launch`.

Then, **after backing up the VM with the VM shut down**, start it from Terminal so the
variable reaches the VM process:

```bash
VPHONE_FAIRPLAY=1 "$bundle/Contents/MacOS/vphone-cli" vm launch <vm>
```

If the VMs are not in the default place (`~/.vphone/machines`), add
`VPHONE_LIBRARY_ROOT`. It must be the folder that directly contains the VM folders
(`…/machines`), not its parent; otherwise the command answers `VM '<vm>' not found`.

What to look at:

1. the line `[vphone] FairPlay device requested` in the launch output;
2. whether the VM starts at all;
3. in the guest, whether `ioreg` now shows `AvpFairPlayDriver` attached;
4. with the iPhone bridge **not** running, whether `akd` still reports that ADI is not
   provisioned (`AKUnderlyingADIErrors -45017`), and whether `fairplayd` stays up.

## First run (2026-12-06)

VM `labphone-jb` (vphone-cli 2.19.0 with both patches), started with
`VPHONE_FAIRPLAY=1`. The VM booted to the lock screen as usual. In the guest,
`ioreg -l -w0 | grep -i -B2 -A12 fairplay` now shows:

- a new PCI function with an `AppleVirtIOPCITransport` whose personality comes from
  `com.apple.driver.AvpFairPlayDriver`;
- under it, `AvpFairPlayDriver` — `registered, matched, active`,
  `IOVirtIOPrimaryMatch = 0x1a08106b`, `IOUserClientClass = AvpFairPlayUserClient`;
- in `IOKitDiagnostics`: `AvpFairPlayDriver = 1`, `AvpFairPlayTransaction = 3`,
  `AvpFairPlayUserClient = 0`.

So Virtualization accepts the device on `vresearch101` and the guest driver binds to
it. The user-client count of 0 means nothing in the guest had opened the driver at
that moment (guest still locked, just booted): no request had gone to the Mac yet.

## Why nothing used the device at first: vphone-cli's service profile

After the first run `AvpFairPlayUserClient` stayed at 0 and `akd` kept failing with
`AKUnderlyingADIErrors -45017` half a millisecond after opening its connection to
`com.apple.adid`. `adid` logged nothing and `launchctl print system/com.apple.adid`
answered `Could not find service`.

- Six guest programs contain the user-client name and the entitlement
  `AvpFairPlayUserClient.access`: `adid`, `absd`, `fairplayd.H2`,
  `fairplaydeviceidentityd`, `appleaccountd`, `lskdd`. They also read
  `kern.hv_vmm_present`, which is 1 in this guest (vphone-cli's concealment of that
  value is off in the `standard` preset).
- `adid` and `absd` were not loaded because vphone-cli's `trimmed` **service profile**
  disables them, with about 135 other launchd jobs
  (`VPhoneDaemon/Daemon/GuestServiceProfile.swift`,
  `Research/Guest/service_trimming.md`). The same list has `cdpd`,
  `identityservicesd`, `imagent`, `appstored`, `itunesstored`, `itunescloudd`,
  the Find My daemons, `familycircled`, `syncdefaultsd`, `followupd` and
  `appleidsetupd`: relevant to the iCloud items listed as open in
  [STATUS.md](STATUS.md), and not yet re-tested with them on.

Read the profile (read-only), then turn the two jobs back on and reboot:

```bash
printf '%s\n' '{"t":"rpc","method":"services.profile","params":{}}' | nc -U "$SOCK"
ssh root@192.168.64.10 "launchctl enable system/com.apple.adid; launchctl enable system/com.apple.absd"
```

`launchctl disable` on the same labels undoes it.

## Second run, `adid` enabled (2026-12-06)

Same VM, `VPHONE_FAIRPLAY=1`, iPhone bridge and agents **not** running, guest already
holding an account from an earlier bridged sign-in. After a sign-in attempt in Settings:

- `adid`: `state = running`, `runs = 1`, never exited.
- `AvpFairPlayUserClient = 2`: two guest processes have the device open.
- `-45017` no longer appears in the guest log. `akd` logs
  `Remote Anisette service returned Attestation data`, `Has proxied anisette data: NO`
  and `Successfully generated authentication parameters... generating SRP context!`.
- The server refuses: `SRP authentication with server failed`
  (`com.apple.AppleIDAuthSupport Code=2`), `Passwordless auth failed` with
  `AKAuthenticationServerError Code=-3000076`, and `HTTP status code: 440` on other
  requests. The status text is `<private>` in the log.
- Also logged: `Invalid state found, sending no BAA headers`.

Not seen in this capture: a provisioning exchange (it may have happened before the
capture started), and the Anisette values themselves (redacted).

## What the server answers (2026-12-06)

Traced in `akd` with `deploy/trace_services.sh --procs akd` (no bridge):

- `GET https://gsa.apple.com/grandslam/GsService2/fetchAuthMode` → **440**. This
  request comes before any password or token, so the refusal is not about the account.
- `POST …/GsService2` → 200 with a status dictionary `hsc 440`, `ec -3000076`,
  `em "Error Description not available"`.
- The Anisette headers are produced and set on the request: `X-Apple-I-MD` (40
  characters), `X-Apple-I-MD-M` (80), `X-Apple-I-MD-RINFO` (8). They are added after
  the task is created; the tracer logs them as `set <name> len=<n>`, never the values.
- No `MidService` (provisioning) request was seen from `akd` in these captures.

So the values exist and the server declines requests that carry them. It gives no
reason. This note stops here on that question: the guest is not made to present
itself as anything other than what it is.

## Clean first sign-in: same refusal (2026-12-06)

The run above was not clean: the guest still held an account from a bridged sign-in,
and its requests carried `X-Apple-I-AppleID`, `X-Apple-HB-Token` and
`X-Apple-I-ReAuth`. It was repeated on a copy of the VM after signing out of the
account in the guest (through the bridge), setting the guest's `adi.pb` aside, with
only `adid` and `absd` re-enabled, the device on, and no bridge or agent:

- `GET …/GsService2/lookup/v2/…` → 200.
- `POST …/GsService2` with `X-Apple-I-MD` (40), `X-Apple-I-MD-M` (80),
  `X-Apple-I-MD-RINFO` (8), `X-Mme-Device-Id`, `X-MMe-Client-Info`, and none of the
  three left-over headers → 200 with `hsc 440`, `ec -3000076`,
  `em "Error Description not available"`.
- No `MidService` request.

So the refusal does not depend on the earlier session. One factor was not removed:
the guest's device identifier and serial were the same as in the bridged sign-ins.
Only a VM that never signed in would rule that out.

## Warning: SEP keystore timeouts with the device on (2026-12-06)

After more guest daemons were turned back on (the App Store daemons, `cdpd`,
`followupd`, `appleidsetupd`, the identity, Find My, Home and sync daemons) and the
removed system apps were restored, a boot **with** `VPHONE_FAIRPLAY=1` printed
`"AppleSEPKeyStore": sks timeout strike 0…6`, the passcode could not be entered, and
after about eight minutes the guest kernel panicked (backtrace: `AKSAnalytics` →
`AppleSEPKeyStore` → `AppleSEPManager`). The next boot of the same VM **without** the
variable was normal and the passcode worked.

The earlier boots with the device on and only `adid`/`absd` re-enabled did not show
this. Which daemon, together with the device, stalls the SEP keystore is not known.
Since Apple's server refuses the result of this path anyway, the device is best left
off (do not set `VPHONE_FAIRPLAY`).

## If the build from Terminal never ends

Seen with vphone-cli 2.19.0 built with `xcodebuild` from a Terminal window: the build
prints its nested `** BUILD SUCCEEDED **` lines and then sits for hours. The bundle is
left incomplete: `Contents/Resources/Licenses/packages/manifest.tsv` is empty,
`libswiftCompatibilitySpan.vphone.dylib` is missing and nothing is signed, so
`host preflight` says that `vphone-vm` "is missing required virtualization
entitlements".

Cause: `scripts/stage-package-notices.zsh`, run near the end of bundle staging, reads
file lists with `read -d ''`. For that form of `read`, zsh changes the terminal modes
of `/dev/tty` even though it is reading from a pipe. Under `xcodebuild` the script is a
background job of the terminal, so that call stops it with `SIGTTOU` and nothing
resumes it. `ps` shows the script and one child in state `T` with 0% CPU; `sample`
shows it in `bin_read` → `settyinfo` → `tcsetattr`. Run by hand, the script is in the
foreground and finishes normally.

Fix: [`host/vphone-cli-notices-sigttou.patch`](../host/vphone-cli-notices-sigttou.patch)
makes the script ignore that signal (one line, `trap '' TTOU TTIN`). With it the build
completed and `host preflight` passed. It is independent of the FairPlay change.

```bash
cd <vphone-cli 2.19.0 sources>
patch -p1 < <this repository>/host/vphone-cli-notices-sigttou.patch
pkill -KILL -f stage-package-notices
```

The `pkill` removes the stopped copies left by earlier attempts.

Not tried: building from the Xcode app, where there is no terminal to be stopped by.

## What is not known

- Which guest process opens the driver and when (`fairplayd`, `akd`, or neither on
  this platform).
- Why the server refuses (no description in its answer), and whether the identity
  `adid` gets through the device is the Mac's VM identity or something else.
- Whether `fairplayd` behaves differently for Media & Purchases with the device
  present; only the sign-in path was traced.
- Whether the bridged sign-in still works with `adid` enabled in the guest.
- What the third user-client method is.

## Out of scope

Tools exist that use a virtual iPhone to strip FairPlay encryption from App Store
apps. That is a different thing from this note and is not something this project does.
