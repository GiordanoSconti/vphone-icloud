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

---

# Runtime result: raw secrets (2026-12-03)

`aks_sel15_probe.py --raw-secrets 123456`: the call went out with old = (0, 0),
new = 6 raw bytes, options = 0x0 and still returned 0xe00002ce.

- The credential manager is not the cause: the failure is the same when the
  secrets do not come from it.
- With an empty old secret the old-secret check (6) can only fail for an internal
  reason, not because of a mismatch.

## What checks 6 and 8 do on an xART-based bag (static)

- Check 6, 0x11832c -> 0x11a158 -> 0x11a234: derivation 0x14d2f8, then
  0x158a00(slot = bag[392], key, len): builds {u32 slot, 32-byte key} and sends it to
  another SEP service with 0x17676c(endpoint, 0x65, 0x4e24, 6, 0x24, buf); the reply
  replaces the key. If bag flag bit 28 is set it uses 0xf1e5c instead, which returns -14
  unless the global at 0x1890a0 has bit 0 set. Any failure here gives rc -22 inside,
  0 from 0x11832c, and -5 from the worker.
- Check 8, 0x125554 on the new bag (bit 14 copied from the old one) -> 0x11e160:
  0x11e07c may allocate a slot (0x13f088) only when the new secret is non-empty and
  0x1134a0() is true; then 0x11a234 again; then, if a slot was allocated,
  0x1744d8(slot, …) and 0x13f718(slot, 1, …) must succeed.
  With an empty new secret no slot is allocated and those calls are skipped.

Not determined: which of the two (or of 0, 1, 7, 9, 10, 13..17) fails.

## Next test

`aks_sel15_probe.py --empty-new`: empty -> empty change, same call otherwise.
rc 0 means the failure needs a non-empty new secret (slot allocation and the calls
after it, i.e. check 8 or later secret-dependent steps); e00002ce again means it does
not depend on the new secret (check 6 or the bag re-wrap/copy steps).

---

# Runtime result: empty -> empty (2026-12-03)

`aks_sel15_probe.py --empty-new`: old = (0, 0), new = (0, 0), options = 0x0
-> return 0xe00002bc after 3 ms.

- e00002bc is the kext translation of sks rc -1 (table entry 37), not -5.
- In the worker, rc -1 can come from: 0x1233f8 before the checks (those two calls ran
  the same way in the raw-secrets run, which got past them), or from the commit step
  after the new bag is complete: 0x12efb0 -> 0x12f4f0(owner = bag[952], handle = bag[940],
  &new, &out, 1) -> 0x12f344. Reaching 0x12efb0 requires x26 != 0, i.e. all 18 checks passed.
- Caveat: not proven that this e00002bc was produced by sks; the kext or its libaks stub
  could also return a generic error for a (0, 0) new secret before sending anything.

If the -1 is from the commit step:

- with an empty new secret every check passes, including the old-secret check (6):
  the -5 seen with a non-empty new secret therefore comes from a step that depends on
  the new secret: check 8 (0x125554 -> 0x11e160: slot allocation 0x13f088 -> 0x13ec44,
  then 0x1744d8 -> 0x17424c(1, …, 0x28, …, 0x28) and 0x13f718), or the secret-dependent
  branches of 9/10 and 17;
- the commit itself fails: 0x12f4f0 returns -1 when bag[940] == -1, or when
  0x121a84 finds another bag with the same handle still in the list (0x189638) after
  the old one was unlinked. Why that happens here is not determined (two bags,
  persona.kb and usersession.kb, are loaded in this guest).

Not determined: which secret-dependent call fails, and which SEP service it talks to.

---

# Slot functions read (2026-12-03)

- 0x13ec44 (slot allocation, reached from 0x11e07c -> 0x13f088): 0x12d7b0() is the
  number of slots and must be > 2; it walks the list of existing users of slots
  (0x13e6bc), counts them by kind ([+92] = 1..4) and returns -28 when the quota for
  the requested kind is used up; otherwise it picks a free index from the table at
  0x17b158. Pure bookkeeping, no call to another service in the part read
  (0x13ec44..0x13ee80).
- 0x1744d8(slot, in, 0x20, &rc, out, 0x20) -> 0x17424c(1, …, 0x28, …, 0x28):
  on first use it looks up the SEP service with the four-character name
  0x70617373 = "pass" (0x1765dc), maps a 0x4000-byte shared buffer and sends a first
  message (0x174a04(2, …)); any failure there ends at 0x1744a0. Then it copies the
  request into the shared buffer and sends command 3 with {op, length}
  (0x174a04(3, …)), checking that the reply echoes op and length.
  The firmware has an app named "pass_ocelot" (deploy/sep_split.py output).

So with a non-empty new secret on this xART-based bag, check 8 asks the "pass"
service to create an entry for the allocated slot, 0x28 bytes in and out, and then
calls 0x13f718(slot, 1, …). With an empty secret none of this runs.

Reading (inference, not observed): the -5 is check 8 failing because the "pass"
service does not complete that request in the VM. Not verified: whether the lookup,
the first message or command 3 is what fails, and what pass_ocelot needs underneath.

---

# pass_ocelot read (2026-12-03)

`deploy/sep_disasm.py apps/pass_ocelot.macho` (vm base 0xec000, __text 0xec8f0, 0x4e24 bytes).

- Entry 0xf1574 registers the service "pass" (0xf19d4(0x70617373)), runs the start-up
  init 0xedb30 (a property query, 0xf17d4(…, 0x43a5, …), whose result must be <= 3 or
  the app aborts) and installs three handlers: (0xfe00, 2) -> 0xee97c,
  (0xfe00, 3) -> 0xeea68, (0x68, …) -> 0xef5d8. Its service table also names
  "pdri", "pdre", " sks" and "SEPD".
- Handler 2 (0xee97c) maps the 0x4000-byte shared buffer sent by sks; it aborts if
  it is called a second time.
- Handler 3 (0xeea68) dispatches on the op byte, 0..8, and checks the request length
  per op (0x28 for ops 0, 1, 8; 0x6c for 4, 5; 0x10 for 3, 6; 0xc and 0x4 for others).
- Op 1 (what sks sends for a new non-empty secret): {u32 slot, 32 bytes} ->
  0xf04f0(slot, 10, data) builds a 0x24-byte request {u16 slot, u8 10, 32 bytes, u16 0}
  and sends it with 0xee0bc(0x15ff8, …) -> 0xee1dc -> 0xf19a4(endpoint, 0x65, 0x15ff8, 6,
  len, buf): the same driver-call primitive sks uses for 0x158a00. The 0x20-byte reply
  goes back to sks with status 0.
- Error handling differs by op: op 0 turns a failure into a reply status (-5 or -8);
  op 1 does not: if 0xf04f0 fails the handler goes to 0xf16ec (abort).

What this changes: the earlier reading ("pass does not complete the request") is
not established. If op 1 reached pass_ocelot and the driver call failed, the app
would abort instead of answering, and nothing like a SEP crash has been seen in the
guest. So either the driver call succeeds, or the request never reaches the handler.
Still open inside check 8: the "pass" lookup / first message in sks (0x17424c ->
0x1744a0), the slot allocation result (0x13f088 with flag bit 9), and the calls
after the reply (0x13f718, 0x11a3cc).

---

# Rest of check 8 read (2026-12-03)

Order of the slot-related calls in 0x11e160 when the new secret is non-empty and a
slot was allocated:

1. 0x1744d8 -> 0x17424c: "pass" op 1 (create). sks side: lookup of "pass", shared
   buffer, message 2 (init, once), message 3 with {1, op, length}; the reply must echo
   op and length and carry flag 1 (0x174408..0x174414). 0x174a04 is only the message
   send/receive wrapper (0x1763fc / 0x1763dc on the handle stored at 0x188eb0).
2. 0x13f718(slot, 1, …): 0x123774(slot) must be true (slot < 0x12d7b0()), else
   e007c00a; then 0x13f7a4 adds an in-memory record for the slot. For kind 1 with the
   all-zero UUID passed here (0x17b178) the record is not marked persistent, so the
   slot table is NOT written to storage (0x13e97c -> 0xeda68(0xa, …) is skipped).
3. 0x11a3cc: finds the slot again (0x13f348, -36 if missing), then, unless a cached
   value exists (0x140400), calls 0x17417c(slot, in, 0x20, &rc, out, 0x20, &flag):
   a second "pass" request that uses the entry just created. A transport failure gives
   -10; a non-zero status from pass is returned as is.

In pass_ocelot the first use of an entry is one of the ops whose failures come back
as a status (op 0: -5 or -8) instead of an abort.

Reading (inference): the most consistent sequence is create (op 1) answering without
an abort, then the first use of the new entry failing with a status, which 0x11e160
returns, 0x125554 passes on, and the worker turns into rc -5. This fits AA.gl never
changing (nothing in this path writes the slot table for this kind) and the absence of
any SEP crash. Not verified, and not verifiable from the AP side: the status pass
returns and what the driver behind command 0x15ff8 does in the VM.

Static analysis stops here: every remaining question is about the behaviour of the
SEP driver endpoint under pass_ocelot, which is outside the firmware apps.

---

# Host side of the VM's SEP (2026-12-03)

Read-only look at the VM bundle (vphone-cli 2.19.0, cloudOS 26.4 + iOS 27.2, variant jb).

- config.plist: platformType vresearch101; romImages.avpSEPBooter = OpenSEP.bin
  (147 KB, shipped by vphone-cli, not Apple's SEP ROM); sepStorage = SEPStorage.
- SEPStorage: 512 KB, only the first 9 blocks of 4 KB are used. 0x200-byte sectors,
  each starting with {u32 checksum, u32 counter, u32 id, u32 size}.
  Block 2 (id 0x00202001, 0x22 data bytes) has counter 0x3b and is the only block
  that differs from the template the VM was cloned from. Blocks 3..7 are five
  entries (ids 0x00201002, …06, …0a, …0e, …12; size 0x32) with counter 1 and all-zero data.
- Its modification time is the VM boot (2026-12-02 20:00 UTC); the passcode attempts
  of 2026-12-03 03:58..04:27 UTC did not change it. Caveat: if the framework maps the
  file, the time stamp may lag; a sector-by-sector comparison around one attempt
  is the proper test (hashes taken at 06:59 UTC, comparison pending).
- PatchPlan.plist, patches that touch this area: kernel-cfw-aks_unlock_bag,
  system-seputil-boot-gigalocker_uuid, system-gigalocker-boot-rename (enabled);
  sep-boot-vresearch101_sepd_dispatch (listed as not applicable to this build).
  What each one changes has not been read: the patch definitions are in vphone-cli,
  not in the VM bundle.

Result of the comparison (2026-12-03, hashes at 06:59 UTC, one normal passcode attempt
from Settings, read again at 07:01 UTC): no sector of SEPStorage changed, and its
modification time is still the boot time. A failed passcode attempt writes nothing
to the SEP storage file while the VM is running. Not yet checked: whether anything is
flushed to the file when the VM shuts down.

---

# What vphone-cli itself says (2026-12-03, source tree read locally)

- OpenSEP is only the SEP boot ROM (replacement for AVPSEPBooter: mailbox protocol,
  image loading, hand-off). It does not implement storage; the storage file belongs
  to the Virtualization framework's SEP device.
- `Research/Guest/screen_unlock.md`, section "Why a passcode cannot be set"
  (2026-10-05): same symptom (keybagd `change-secret failed e00002ce`, kernel
  `sel: 15 ret: e00002ce`), upstream issue #467 closed without a cause. Their
  explanation: no system keybag (`MKB_INIT: No system keybag found`), device tree
  with `no-effaceable-storage`, SEP firmware from the cloudOS (PCC) IPSW, whose nodes
  have no user passcode. Their conclusion: vphone does not support a passcode;
  making it work would mean changing how the guest's keystore is provisioned at
  restore and boot.
- The patches near this area do something else: `kernel-cfw-aks_unlock_bag` lets the
  kext accept the five-argument unlock call of newer userlands; the seputil/gigalocker
  patches fix the gigalocker file name to `AA.gl`.

Our notes agree with that conclusion and go one level further down: the call is
well-formed, the failure needs a non-empty new secret, that path goes through the
slot machinery and the `pass` service, and nothing reaches the SEP storage file.

---

# SEP firmware modification: groundwork (2026-12-03)

Read-only findings, plus one offline artefact. Nothing has been installed in any VM.

- vphone-cli does not patch the SEP firmware on this build (cloudOS 26.4 with
  vphone600 components): the running sks is the stock one disassembled here.
- OpenSEP checks the firmware's certificate chain, logs the result and continues
  (its build does not enforce image trust), so a modified SEP firmware can be loaded.
- vphone-cli already has one SEP patch for other builds
  (`FirmwarePatcher/SEP/SEPResearchBoardPatcher.swift`): an in-place edit of SEPD in
  the legion2 image, followed by recomputing the app's FIPS self-test value,
  HMAC-SHA256 with an all-zero key over `__text`, stored in `__TEXT,__fipspost_hmac`.
  Checked here: the stock sks, SEPD and pass_ocelot all match that formula.
  Its comment also says vphone600's SEPD sends one operation (0x31) to a shared handler
  that zeroes the reply.
- 0x1134a0() in sks is "expert property 0x43a5 >= 2". The property table (20 ids,
  0x188038) is filled from the SEP service "XPRT" (0x113878). pass_ocelot reads the
  same property at start-up. Where XPRT gets the value was not found (the constant
  appears in no other app).
- Correction to the earlier sections: bag[392], the third argument of 0x11a234 and
  the first of 0x158a00, is the derivation iteration count (set from 0x114128 /
  100000), not a slot number. 0x158a00 is the hardware-bound derivation step.

## Candidate patch

`deploy/sep_patch_sks.py` writes a copy of the firmware with one instruction changed
in sks, 0x11e0d4 `bl 0x1134a0` -> `mov w0, #0`, and the HMAC recomputed (35 bytes
differ in total). Effect by reading: 0x11e07c returns slot 0xff, 0x11e160 clears the
slot flags (0x600), runs the same derivation the empty passcode already uses and
skips 0x1744d8 / 0x13f718 / 0x11a3cc; the new bag is stored without slot flags, so
later unlocks do not look for a slot either.

Not tested. Unknowns: whether the remaining checks pass, the commit step that
returned -1 in the empty -> empty test, whether the firmware in the VM is byte-identical
to the copy analysed, and how to install a modified SEP firmware in an existing guest.
A passcode set this way has no attempt counter behind it: it is weaker than on a
real device.

---

# Result: found with diagnostic firmware, fixed (2026-12-03)

The modified firmware was installed in the guest by replacing
`usr/standalone/firmware/sep-firmware.img4` on the preboot volume (payload identical to
the analysed copy; the boot chain loads it although it no longer matches the manifest).

Four builds, one attempt each, return code read with `aks_sel15_probe.py`:

| Build | Return | Meaning |
|---|---|---|
| slot patch only (0x11e0d4) | e00002ce | no effect |
| + `--diag` | e007c018 | check 8, the new secret (0x12e898); also proves the firmware is live |
| + check 8 returning its own code | e00002bc | -1 from inside 0x125554 |
| + the two -1 sites renumbered | e007c01f | 0x1257c8: the bag is NOT on the flag-bit-14 path, and 0x118320 fails |

So several earlier readings in this file were about a branch this guest never takes:
the bit-14 path (0x11e160, slot allocation, the `pass` service) is not used, and the
slot patch could not have helped. The SEP storage observations still hold but are not
the cause.

The path actually taken, 0x125554 without bit 14: fresh 20-byte salt, iteration count
from 0x11416c, then 0x118320 -> 0x11832c -> 0x118210 -> 0x1180d0. There the derivation
type comes from 0x118060: 5, or 8 when bag[7] bit 4 (flag bit 28) is set. Both run
0x117b40 (0x14d2f8) and then 0x117c84 -> 0x158ad4, which for type 5 calls
0x158a00 (driver operation 0x4e24) and for type 8 takes a 64-byte context from
bag+0x4c0, or makes one with 0xf4294, and calls 0x1588e8 (operation 0x4e2e).

Bit 28 is set by the worker at 0x12e738..0x12e744 when 0x1333cc(old bag, new length)
is non-zero, which needs 0x125b78(flags) and, for this bag (handle field 0), a
non-empty new secret. An empty secret leaves type 5: that is why the guest works
without a passcode, and why the old-secret check passes.

Fix: 0x12e740 `csel w9, w9, wzr, ne` -> `mov w9, wzr`. With it (first together with
the diagnostics) change-secret returned 0; setting, changing and removing the passcode,
lock/unlock and unlock after reboot worked. `deploy/sep_patch_sks.py` without options
applies only this.

Not determined: which part of type 8 fails in the VM (0xf4294 or operation 0x4e2e),
and what the `e00002bc` of the earlier empty -> empty probe was.
