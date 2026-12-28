# Guest chip-id (ApChipID) — why it is not changeable, and what to do instead

Working note (2026-12-28). Conclusion up front: the guest's **chip-id / ApChipID
cannot be changed** to the host iPhone 8 Plus value (`0x8015`) on this platform.
The store guid is `<chip-id>-<ECID>`; present the **chip half** in userland via the
`AnisetteRemote` tweak (`idSpoofMG`), and set the **ECID half** natively with
`VPHONE_ECID` (that one works). The experimental `host/vphone-cli-force-chipid-iboot.patch`
is kept only as a documented negative result — **do not use it**.

## Where chip-id comes from (layers)

- **Host platform** — Virtualization.framework instantiates the `vresearch101`
  virtual SoC (`platformVersion=3, boardID=0x90, ISA=2`); its ApChipID is fixed at
  **`0xFE01`**, produced host-side. `VPhoneHardware.udidChipID = 0xFE01` is only the
  label vphone-cli keeps to build a matching manifest/prediction. Not changeable by a
  guest/firmware patch (it would mean patching Apple's closed, SIP/SSV-sealed
  framework — see SECURITY notes).
- **Device-tree root `chip-id`** — `0x00000000` in the template; **not** the reported
  source. LLB fills `IODeviceTree:/chosen/chip-id` at boot from the chip register.
- **Cryptex1** — the OS cryptex (which carries the dyld shared cache and `/usr/lib`,
  incl. `libSystem.B.dylib`) is **personalized for ApChipID `0xFE01`**
  (`VPhoneGuestControlCryptex`: `--CHIP=0xfe01`, guard `chip == 0xFE01`).
- **SEP** — its ApChipID and key material are host-emulated at `0xFE01` too; the SEP
  booter is Virtualization.framework's `AVPSEPBooter` (closed, unpatchable).

## B1 experiment — forcing chip-id in LLB (negative result)

`host/vphone-cli-force-chipid-iboot.patch` adds `IBootPatchChipID`, which rewrites the
instruction LLB uses to store `/chosen/chip-id` (`mov xN, x0` -> `movz wN, #value`),
gated by `VPHONE_DT_CHIP_ID`. It is found by disassembly, no hardcoded offsets.

- **The patch applied correctly.** In the restored LLB of a test VM the writer reads
  `0x00B428  mov w23, #0x8015` (was `mov x23, x0`), so `/chosen/chip-id = 0x8015`.
- **The guest then panics at boot:**
  ```
  libignition: cryptex1 sniff: ignition failed: 8
  dyld[1]: ignite() returned 8 / ignition disabled
  dyld[1]: Library not loaded: /usr/lib/libSystem.B.dylib (no dyld cache)
  panic: initproc failed to start -- libSystem.B.dylib
  ```
  The cryptex1 ignition (in **dyld**) reads chip-id from `/chosen` and compares it to
  the cryptex's `0xFE01` personalization; with `0x8015` it refuses to ignite -> no dyld
  shared cache -> `launchd` (pid 1) cannot load `libSystem` -> panic.

So `/chosen/chip-id` is load-bearing for cryptex ignition (and the SEP pairing below
it) and must stay `0xFE01`. Going lower would mean patching **dyld** (a closed Apple
binary in the sealed system image) to skip the cryptex chip-id check, with more walls
after it (SEP data-protection keys, attestation) and no benefit over the tweak.

## Why the tweak works where LLB does not

The `AnisetteRemote` MobileGestalt hook (`idSpoofMG`) changes the chip-id that software
**reads in userland, after** cryptex ignition has already mounted the OS with `0xFE01`.
The LLB patch changes `/chosen` **before** ignition, for *every* reader including dyld,
so it breaks the boot. Userland is the only viable layer for the chip half.

## ECID — the half that IS changeable

`VPHONE_ECID` (in `host/vphone-cli-configurable-device-identity.patch`) rewrites the
ECID inside the `VZMacMachineIdentifier`. Verified working: with
`VPHONE_ECID=0x0015699930F9A02E` the SEP bootstrap completed in DFU and Apple's **TSS
signed the restore** for that ECID (`Received SHSH blobs`, `ECID: 6027081183502382`).

- **Caveat (ECID collision):** do **not** keep the real iPhone 8 Plus connected over
  USB during the restore. It has the same ECID we spoof, so `idevicerestore`/
  `libirecovery` (which track devices by ECID) confuse the two at the iBEC
  disconnect/reconnect step (`Device did not disconnect. Possibly invalid iBEC`).
  Disconnect the phone for the restore; the bridges reach it over frida on the network
  anyway.

## Bottom line

- chip half `0x8015` -> tweak (`idSpoofMG`), userland, post-ignition. Works.
- ECID half `0x0015699930F9A02E` -> `VPHONE_ECID`, native. Works (phone off USB during restore).
- Build the identity VM with `VPHONE_DT_SERIAL` + `VPHONE_DT_PRODUCT_TYPE` + `VPHONE_ECID`,
  **without** `VPHONE_DT_CHIP_ID`.
