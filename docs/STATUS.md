# Status — in-guest Apple ID / iCloud sign-in (2026-11-29)

## What works

Signing in to an Apple ID from Settings inside the vphone-cli guest, with the
device-bound computations done by a real jailbroken iPhone:

| Stage | Result | How |
|-------|--------|-----|
| Anisette (`X-Apple-I-MD*`) | accepted by GrandSlam | minted on the phone, served inside guest `akd` |
| Password (SRP, `GsService2`) | `ec=0`, session tokens issued | unchanged guest code |
| Device registration (`postdata`) | HTTP 200, `liveness` accepted | phone's APNs token returned from `publicAPSTokenString` |
| AppleAccount Absinthe / NAC | init, key establishment and sign succeed | the three `AAAbsintheContext` operations proxied to the phone |

After this the guest's account store holds an active, authenticated
`com.apple.account.AppleAccount` with its service tokens. CloudKit, IDS and
push delivery inside the guest were **not** verified.

## Components and start order

Step-by-step commands and the check for each step are in [RUNBOOK.md](RUNBOOK.md).

1. **Real iPhone** — jailbroken, unlocked, screen on, `frida-server` running.
2. **AnisetteMiddleware** (`:6971`, separate repo: iCloudKitExtractor) with Frida
   attached to the phone's `akd`. Start with `dotnet ./AnisetteMiddleware.dll --headless`.
3. **Host mint bridge** (`:6972`) — `deploy/run_bridge.sh`.
4. **Guest `frida-server`** — has to be started again after a VM reboot.
5. **akd agent** — `deploy/run_agent.sh`: anisette served inside guest `akd`,
   refreshed every 10 s, plus the phone's APNs token.
6. **Absinthe bridge** — `deploy/absinthe_bridge.sh`, with Settings open in the guest.

No tweak is installed in the guest. The code under `guest/` is the earlier
tweak-based attempt and is not used: `akd` is a platform binary under code-signing
enforcement there, and an injected dev-signed dylib never gets executable pages.

## What does not work

- **Passcode** — cannot be set. The guest has no system keybag (`systembag.kb`) and
  `keybagd` fails with `change-secret failed e00002ce` (see below).
- **Keychain** — adds from `accountsd` fail with `-25293`.
- **iCloud Keychain trust / Advanced Data Protection** — the CDP/Octagon daemon is absent.
- **Frida on `accountsd` and `fairplayd`** — these cannot be instrumented on this guest.

## Not verified

- CloudKit, IDS and push delivery inside the guest.

## Open: passcode / `e00002ce`

Static analysis of the kernel extension and of the SEP `sks` app (cleartext
vphone600 firmware) shows:

- the failing call is AppleKeyStore selector 15, which sends `sks` command 7;
- `e00002ce` is the kext's translation of `sks` return code -5;
- in the command 7 worker, 18 different checks end with -5.

Which of the 18 fires is **not determined**. Two runtime tests in the guest decide it
(`deploy/aks_sel15_probe.py`): dumping the arguments `keybagd` passes, and repeating
the call once without the optional blob. The script has not been run yet. The
full notes, with addresses and the table of the 18 checks, are in
[SEP-PASSCODE-NOTES.md](SEP-PASSCODE-NOTES.md); `deploy/sep_split.py` and
`deploy/sep_disasm.py` reproduce the disassembly they refer to.
