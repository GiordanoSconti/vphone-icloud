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

1. **AnisetteMiddleware** (`:6971`, separate repo) with Frida attached to the phone's `akd`.
   Start with `dotnet ./AnisetteMi
