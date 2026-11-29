> Working notes on why a passcode cannot be set in the guest. They were written in
> three passes on the same day and are kept in order: the first section is partly
> superseded by the CORRECTION below it. Addresses refer to the vphone600 release
> kernelcache and SEP firmware; neither is in this repository. To reproduce:
> `deploy/sep_split.py <sep-firmware.im4p> apps/` then
> `deploy/sep_disasm.py apps/sks.macho sks.dis`. The runtime tests that are still
> missing are in `deploy/aks_sel15_probe.py`.

# e00002ce on change-secret — static analysis notes (2026-11-29)

Inputs: kernelcache.release.vphone600 (decompressed -> kernelcache.raw),
sep-firmware.vphone600.RELEASE.im4p (cleartext, split with deploy/sep_split.py).
Caveat: the VM boots the patched VRESEARCH1 kernel, not this release one.

## Kext (com.apple.driver.AppleSEPKeyStore, fileset entry @ fileoff 0x241ac0)

- `0xe00002ce` is built at exactly one place: 0xfffffe0007eab4bc,
  inside the function at 0xfffffe0007eab334 (this, handle, flags, deadline).
- That function post-processes the notify flags of a successful sks reply:
  0x01 arm timer, 0x04/0x40 post events, 0x80 analytics, 0x100 panic;
  return value: 0x20 -> e007c01e, else 0x10 -> e00002ce, else 0x08 -> e007c014, else 0.
- 13 callers, each = one sks command wrapper (transport callback 0xfffffe0007eab2a0):
  sks cmds 0x2f, 0x18, 0x24, 0x04, 0x21, 0x46, 0x1b, 0x26, 0x25, 0x4a, 0x4b, 0x50
  (+ one wrapper at 0xfffffe0007ed6908 whose command was not resolved).
- externalMethod switch: function 0xfffffe0007eb5af4, 0xa3 selectors,
  jump table at 0xfffffe0007ebdec8 (base 0xfffffe0007eb5be4). Selector -> sks cmd
  mapping for change-secret NOT resolved.

## sks (apps/sks.macho, vm base 0xec000)

- Command table in __const: 102 entries of 0x50 bytes, first handler ptr at 0x177cd8;
  entry = {u32 cmd, u32, u64, decode fn, handler, encode fn, ...}. Max cmd 0x71.
- Keybag object = 0x530 bytes: state u32 @+0x3f8, flags u64 @+0x3a0,
  counter u32 @+0x408, deadline u64 @+0x410, timeout(s) u32 @+0x1b4.
- State machine: 0x128a8c (ctx, handle, op, flags, secret, len, ...), 11 ops,
  jump table 0x1294b0. Public entry 0x13288c only lets ops {0,1,5,6,7,10} through.
- cmd 0x18 handler (0xfdecc) tail-calls 0x13288c with the op from the request;
  the kext uses it with op 0 (+secret), 1, 5, 6, 10.
- Reply flag 0x10 is set at 0x129210 only (op 0, case for state 5 @0x1291dc):
    state == 5  &&  deadline(+0x410) <= now  &&  secret empty
    -> 0x132764: state = 2, deadline = now+10, flags |= 0x5 ; flags |= 0x10 ; rc = 0
  If the deadline has not passed, the same op with an empty secret succeeds (state -> 0).
- State 5 is entered at 0x129150..0x1291a4: needs timeout(+0x1b4) != 0;
  deadline = now + timeout, reply flag 0x01.
- Other `orr ..., #0x10` sites touch other fields (bag flags +0x3a0 at 0x128d44 via
  cmd 0x25/op 9, state blobs, unrelated structs) — not the reply flags.

## Open

- Which kext selector keybagd's change-secret uses, and that it issues cmd 0x18 op 0.
- Meaning of state 5 / field +0x1b4 (looks like a grace-period window; unproven).

---

# CORRECTION (same day, after the kernel-log capture)

The section above is wrong about the origin of the error in the passcode flow.
`0xe00002ce` has a SECOND origin in the kext that the first pass missed: a literal
table, not a movz/movk pair.

## What the guest log shows (deploy/diag/passcode_kernel.log)

    kernel(AppleSEPKeyStore): operation failed (sel: 15 ret: e00002ce)   <- pid 48 = keybagd

## Kext path for selector 15

- externalMethod switch index = selector - 1 (w28 = w1 - 1 at 0xfffffe0007eb5b4c).
  Selector 15 -> case 0xfffffe0007eb8070: 11 or 12 scalars in, 1 out
  (handle, 2 scalars, four (ptr,len) pairs, optional options word).
- -> 0xfffffe0007ead714 -> libaks stub 0xfffffe0007edc740, which sends sks cmd 7.
- The result goes through 0xfffffe0007ec0194 only: rc in [-38..0] is translated with the
  u32 table at 0xfffffe000724ae60 (index = rc + 38). Entry 33 = 0xe00002ce, so
  **sks rc -5 -> e00002ce**. The notify-flag function (…eab334) is not on this path.

## sks cmd 7

- handler 0xf9f90 -> worker 0x12e48c (ends before 0x12f368).
- In the worker, rc -5 is set at 0x12efa8, reached when the new bag object (x26) has been
  freed by the cleanup block 0x12ee8c..0x12eed8. 17 checks branch to that block:
  0x12e774 0x12e790 0x12e79c 0x12e7ac 0x12e7c0 0x12e80c 0x12e828 0x12e898 0x12eb7c
  0x12ebcc 0x12ebf8 0x12ec18 0x12ed90 0x12edc4 0x12ede8 0x12edf4 0x12ee50
- Early ones, in order: new bag alloc/init (0x1141d0, 0x113f9c); optional 16-byte blob
  checks (0x12e790..0x12e7c0); 0x11832c(bag, old secret, len, out32, 0x20, flags|2) must
  return non-zero (0x12e80c); 0x124a70/0x124ab4 (0x12e828); 0x125554(new bag, new secret) (0x12e898).
- Which of the 17 fires is NOT determined.

The cmd 0x18 / flag 0x10 analysis above is still a correct description of that code,
but it is not what fails here (consistent with the lock/unlock timing test failing).

---

# Second pass on the cmd 7 worker (2026-11-29, late)

Static only. Still NOT determined which check fires; what follows narrows it.

## Argument mapping (kext selector 15 -> sks message -> worker 0x12e48c)

Kext: scalar[0] handle, [1] u32, [2] u8, [3..10] four (ptr,len) pairs mapped with
0xfffffe0007ed1564, [11] optional options word. Nothing in the pairs is produced by
the kext: all four come from keybagd.

Worker (msg = x19 in handler 0xf9f90, case at 0xfa0b4):

| worker arg | msg off | meaning |
|---|---|---|
| w1 | +96 | handle |
| x2,w3 | +104,+112 | pair 1 (0x1558a0 copies it to sp+0x78/0x84 = "old") |
| x4,w5 | +120,+128 | pair 2 ("new", sp+0x68/0x74) |
| x6,w7 | +136,+144 | pair 3 = "blob" |
| [x29,#16], [x29,#24] | +152,+160 | pair 4 |
| [x29,#28] | +164 | type, must be <= 9 when a blob is present, stored in bag+620 |
| [x29,#32] | +168 | mode w23, must be <= 4 (1 and 2 = two-phase) |
| [x29,#36] | +172 | flags (bit0 -> w26, bit2 -> copy flag) |
| [x29,#40] | — | out u32 |

## Not 17 but 18 ways to rc -5

0x12e754 (0x1141d0 returns NULL -> 0x12f320) also ends at 0x12efa8 with x26 == 0.

## Checks, in execution order

Before the cleanup block is reachable (other rc, so already passed here):
bag lookup (-3), mode > 4 (-11), mode != 0 with bag flag bit22 (-12), version < 5 (-24),
with blob: 0x1366b4() && new len != 0 && 0x1518d0(bag) else -2,
without blob: bag[7] bit2 set, !(flags & 0x20 | w26), new len != 0 -> -2 (0x12f34c),
0x1233f8(bag, w26, 6) and (…, 1) -> their own rc.

rc -5:

| # | addr | condition for failure | depends on |
|---|---|---|---|
| 0 | 0x12e754 | 0x1141d0(flags, uuid, 16) == NULL | alloc |
| 1 | 0x12e774 | 0x113f9c(new bag) != 0: RNG 32 bytes, if bag[936]&1 -> 0x154fc8 | SEP internal |
| 2 | 0x12e790 | blob present and pair 4 ptr == NULL | keybagd args |
| 3 | 0x12e79c | blob present and pair 4 len != 16 | keybagd args |
| 4 | 0x12e7ac | 0x151988(blob, len): len outside 0x10..0x80 | keybagd args |
| 5 | 0x12e7c0 | 0x152830(new bag, sha(blob), 0): digest all-zero, or 0x152678 ("ssc-f", wrap with key @0x189b58) fails | SEP internal |
| 6 | 0x12e80c | 0x11832c(bag, old, len, out, 0x20, flags|2) == 0 | old secret, xART |
| 7 | 0x12e828 | 0x124a70(bag) && !0x124ab4(bag, key) : check of bag+0x1f4 (0x30 bytes) | bag[6] bit0 |
| 8 | 0x12e898 | 0x125554(0, new bag, 1, bag[672], new, len, out) != 0 | new secret |
| 9 | 0x12eb7c | class-key rewrap loop (list at bag+0x3d8): 0x114588 / 0x1151e4 / 0x115098 | keys |
| 10 | 0x12ebcc | same, 0x124a70 variant (0x154144, 0x152b7c, 0x1543dc, 0x12e3a0) | keys |
| 11 | 0x12ebf8 | blob present and type > 9 | keybagd args |
| 12 | 0x12ec18 | 0x151c0c(ctx, old, new, key, pair 4, 16, type) != 0 ("ssc": 0x1266cc, 0x127944, wrap @0x189b58 -> new bag+0x25c) | SEP internal |
| 13 | 0x12ed90 | 0x12d41c(ctx, old, new, …) != 0 (only fails via 0x14b594 when bag[904] != 0) | bag state |
| 14 | 0x12edc4 | bag[6] bit3: 0x1430bc(…) != 0 | bag flag |
| 15 | 0x12ede8 | 0x120348(old, new): new[696] != 0 or 0x120048 fails on list old+0x2b8 | bag lists |
| 16 | 0x12edf4 | 0x14c3fc(old, new): same pattern, list +0x2c0 / 0x14bffc | bag lists |
| 17 | 0x12ee50 | 0x13d558 path: 0x13dc5c(…) != 0 | secret-dependent |

0x11832c detail: returns 0 at once if bag flags(+4) bit21 is set. With bit14 set
(the xART-based layout keybagd reports) it goes 0x11a158 -> 0x11a234: KDF 0x14d2f8,
then 0x158a00(slot = bag[392], key) or 0xf1e5c; requires bag[368] == 0x10 and flags bit0 clear.

## Timing hint (inference, not proof)

keybagd logs the call at 22:04:37.195593 and the kernel logs the failure at
22:04:37.200085: 4.5 ms for the whole round trip (5.7 ms in the 20:10 attempt).
0x114128 gives the KDF iteration counts used by this build: 50000 (12500 in one mode).
If one derivation takes longer than a few ms in this VM, the failure is before the
first complete derivation, i.e. checks 0..6. Not measured: needs the duration of a
call that is known to derive (e.g. a successful unlock/verify) in the same guest.

## What decides it

- Dump the 11/12 scalars of selector 15 in keybagd (lengths only): settles 2, 3, 4, 11
  by comparison (pair 4 must be exactly 16 bytes whenever pair 3 is non-empty).
- Repeat the call once with pair 3 = (NULL, 0): skips 2, 3, 4, 5, 11, 12.
  rc -2 (kext table entry 36, value not looked up; not e00002ce) would then mean the bag demands a blob (bag[7] bit2);
  rc 0 means the blob path was the cause; rc -5 again means it is 0, 1 or 6..17.

---

# Runtime result: selector 15 arguments (2026-11-29, 22:46)

`deploy/aks_sel15_probe.py`, read-only run, one attempt from Settings:

    scalars=12 handle=-3 s1=0x0 s2=0x0 options=0x4
    old    : ptr=set len=16
    new    : ptr=set len=16
    blob   : (0, 0)
    pair 4 : (0, 0)
    return 0xe00002ce

What it settles:

- **No blob is passed.** keybagd's "has blob" log line is not about pair 3. Checks
  2, 3, 4, 5, 11 and 12 are not executed, so they are ruled out. The `--drop-blob`
  test is pointless: the call already goes out without a blob.
- **The secrets are not the passcode bytes.** options bit 2 makes 0x1558a0 -> 0x1556c4
  treat each 16-byte pair as a handle: 0x1757cc(handle) looks up a context, then
  0x1757dc(ctx, 0xd, 0x2bd, buf, &len) or 0x17580c(ctx, 5, buf, &len) fetch up to 0x80
  bytes from it (credential-manager imports; the stubs are outside __text). A failed
  lookup returns -32, which the kext table maps to e007c01a, not e00002ce: both
  lookups therefore succeeded. What they returned (in particular whether the old
  secret came back empty) is not visible from outside.
- Kext table re-read in full: -5 is the only sks code that maps to e00002ce
  (-2 -> e00002e2, -32 -> e007c01a).

Still possible: 0, 1, 6, 7, 8, 9, 10, 13, 14, 15, 16, 17. Check 6 (old secret) is the
first one that depends on what the handle lookup returned.
