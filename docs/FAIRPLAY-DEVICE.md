# The host's FairPlay device (research note, 2026-12-05)

Apple's Virtualization framework has a paravirtual FairPlay device that forwards
FairPlay **and ADI** requests from a guest to the Mac. The guest kernel used by
vphone-cli already contains the driver for it. vphone-cli does not ask for the device,
so in the guest the driver has nothing to attach to. This note records what was found
and a small, opt-in change to vphone-cli that asks for it.

**Status (2026-12-06): with the change, the VM starts and the guest driver attaches
to the device.** No guest process has opened it yet, so what the Mac answers is still
unknown. Everything under "What was found" was read or measured; everything under
"What is not known" is open.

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
- What the Mac answers. The host device passes requests on to a service that was not
  looked at; it may not answer an iOS guest.
- What identity results. It would be whatever the Mac gives to one of its own VMs, not
  an iPhone's, and Apple's servers may not accept it from an iOS guest. If they refuse,
  that is the answer; this project does not try to make a guest pass for a device it
  is not.
- What the third user-client method is.

## Out of scope

Tools exist that use a virtual iPhone to strip FairPlay encryption from App Store
apps. That is a different thing from this note and is not something this project does.
