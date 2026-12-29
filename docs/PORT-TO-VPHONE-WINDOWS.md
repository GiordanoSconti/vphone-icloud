# Porting the iCloud / identity patches to vphone-windows (QEMU)

Handoff for a new chat (run from Windows) working the `vphone-windows` branch.
Target project: https://github.com/atomsprout/vphone-windows

## Platform delta (same guest, different host)
- **vphone-cli** (this repo's base): Apple Virtualization.framework on Apple Silicon
  macOS. Host-fixed virtual SoC vresearch101 (ApChipID `0xFE01`).
- **vphone-windows**: `qemu-vphone` fork (TCG JIT arm64→x86-64) on Windows; graphics
  apple-gfx → reims-vgpu → metal2vulkan → Vulkan. Restore + kernel patching run in
  **vphone-linux `create-vm.sh`** under WSL2; the phone folder (`ecid`, `nvram.bin`,
  `config.plist`, `SEPStorage`, boot ROMs) is copied to Windows. Guest control via the
  `vphoned` daemon on a local TCP port. No tweak-injection stack is described.
- **Same iOS guest** (iPhone17,3, iOS 27.x) ⇒ GUEST-side work ports directly; HOST-side
  patches (Swift diffs to vphone-cli's FirmwarePatcher / Virtualization.framework)
  must be re-implemented in the QEMU / vphone-linux equivalents.

## The big win: the identity spoof ports as-is
`deploy/mg_cacheextra_spoof.py` edits `com.apple.MobileGestalt.plist` **inside iOS**
(CacheExtra override, obf = base64(md5("MGCopyAnswer"+key))). It is host-agnostic and
**injection-independent**, so it works unchanged on the QEMU guest. Only the
**transport** changes: reach the guest over vphone-windows' channel (SSH on the
QEMU-forwarded port, or via `vphoned`) instead of `sshpass ... root@192.168.64.11`.
`deploy/mg_spoof_apply.sh` just needs its `SSH=`/`HOST=` pointed at the QEMU guest.
Persistence: same story (helper regenerates the cache at boot) → re-apply at boot;
whatever vphone-windows uses for boot scripts replaces `tweak-activate.sh`.

## Patch-by-patch map
| Patch (host/) | Nature | On vphone-windows |
|---|---|---|
| `mg_cacheextra_spoof.py` + `mg_spoof_apply.sh` | guest-side (iOS) | **port directly**, adapt transport only |
| `signinfix-allow-gate` | guest component `libsigninfix.dylib` | port the dylib; needs a load path (jailbreak/injection) inside the guest, or the runtime fallback `signinfix_off.py`. Only matters for interactive sign-in. |
| `systemhook-daemons`, `tweak-daemons-inject` | injection stack (SystemHook/ElleKit) | not described in vphone-windows. The CacheExtra path removes the need for it for identity. If tweak hooks are still wanted, set up jailbreak+injection in the Windows-booted guest (same iOS). |
| `exc-guard-ios27`, `mig-filter` | iOS **kernelcache** byte patches (currently Swift diffs to vphone-cli FirmwarePatcher) | re-implement the **same binary patches** in vphone-linux `create-vm.sh` kernel-patching step. The byte-level intent + disassembly heuristics in the patch doc-comments are the portable part. |
| `fairplay-device` | Virtualization.framework paravirtual FairPlay/ADI device | QEMU-specific; check whether `qemu-vphone` exposes an ADI/FairPlay device. Not a file port. |
| `update-txm` (TXM force-admit) | vphone-cli restore pipeline (Swift) | re-implement in vphone-linux restore/kernel patching. |
| `notices-sigttou` | macOS packaging zsh script | N/A on Windows. |

## Identity on QEMU — a possible simplification (verify in the new chat)
QEMU **emulates** the SoC, so ApChipID / ECID / serial may be settable at the emulation
level (`config.plist` / `nvram.bin` / the `ecid` file) — unlike Virtualization.framework's
fixed `0xFE01`. If so, the store guid could be made correct **at the source**, possibly
avoiding the MobileGestalt spoof entirely. Caveat (same as on vphone-cli): the cryptex /
SEP are personalised to the chip-id used **at restore** (vphone-linux), so changing
chip-id likely needs matching restore personalisation — confirm before relying on it.
The MG CacheExtra spoof stays the safe, boot-independent fallback.

## Suggested first steps in the new chat
1. Attach both repos (this VPhoneCliAKD + atomsprout/vphone-windows) and, if used, the
   WSL2 vphone-linux tree.
2. Get `deploy/mg_cacheextra_spoof.py` running against the QEMU guest (adapt transport),
   verify the guid in `auth/v1/native` → `00008015-0015699930F9A02E`.
3. Port the two kernel patches (`exc-guard-ios27`, `mig-filter`) into vphone-linux's
   kernelcache patcher; keep exc-guard before mig-filter (same file).
4. Decide identity strategy: QEMU-level SoC identity (if settable) vs MG CacheExtra spoof.

## Scope / ethics (unchanged)
Presenting the user's OWN iPhone 8 Plus identity (serial `F2MX5BCNJWLM`, guid
`00008015-0015699930F9A02E`) on their OWN account/VM. No multi/third-party identities.
