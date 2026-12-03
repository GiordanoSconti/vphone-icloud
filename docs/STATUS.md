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

- **Passcode** — cannot be set on a stock guest (`keybagd`: `change-secret failed
  e00002ce`). It works with one instruction changed in the guest's SEP firmware:
  see [PASSCODE.md](PASSCODE.md).
- **Keychain** — adds from `accountsd` fail with `-25293`.
- **iCloud Keychain trust / Advanced Data Protection** — the CDP/Octagon daemon is absent.
- **Frida on `accountsd` and `fairplayd`** — these cannot be instrumented on this guest.

## Not verified

- CloudKit, IDS and push delivery inside the guest.

## Passcode / `e00002ce`: resolved

Cause: for a keybag with a passcode the SEP keystore (`sks`) selects a second kind
of key derivation whose last step does not work in the VM, so change-secret
(AppleKeyStore selector 15, `sks` command 7) returns -5, which the kext reports as
`e00002ce`. With the firmware patched not to select it, setting, changing and removing
the passcode, lock/unlock and unlock after reboot work (one guest tested, 2026-12-03).

- How to apply and undo it: [PASSCODE.md](PASSCODE.md), `deploy/sep_patch_sks.py`.
- How it was found, with addresses: [SEP-PASSCODE-NOTES.md](SEP-PASSCODE-NOTES.md).
- The passcode is weaker than on a real device; see the warnings in PASSCODE.md.
