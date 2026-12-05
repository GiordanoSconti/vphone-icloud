# The host's FairPlay device (research note, 2026-12-05)

Apple's Virtualization framework has a paravirtual FairPlay device that forwards
FairPlay **and ADI** requests from a guest to the Mac. The guest kernel used by
vphone-cli already contains the driver for it. vphone-cli does not ask for the device,
so in the guest the driver has nothing to attach to. This note records what was found
and a small, opt-in change to vphone-cli that asks for it.

**Status: the change is written and not yet built or run.** Everything under
"What was found" was read or measured; everything under "What is not known" is open.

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
to be repeated after every build). Then, **after backing up the VM with the VM shut
down**, start it from Terminal so the variable reaches the VM process:

```bash
VPHONE_FAIRPLAY=1 <bundle>/Contents/MacOS/vphone-cli vm launch <vm>
```

What to look at:

1. the line `[vphone] FairPlay device requested` in the launch output;
2. whether the VM starts at all;
3. in the guest, whether `ioreg` now shows `AvpFairPlayDriver` attached;
4. with the iPhone bridge **not** running, whether `akd` still reports that ADI is not
   provisioned (`AKUnderlyingADIErrors -45017`), and whether `fairplayd` stays up.

## What is not known

- Whether the VM process accepts the device on this platform (`vresearch101`), or wants
  something else with it.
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
