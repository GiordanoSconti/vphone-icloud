# VPhoneCliAKD — in-guest iCloud via a real device

## Boundary

- **Guest (vphone-cli VM):** UI and jailbreak, plus `frida-server`. It is not the
  source of any device-bound value.
- **Real jailbroken iPhone:** computes what the VM cannot: Anisette in `akd`
  (`X-Apple-I-MD*`, UDID, `X-MMe-Client-Info`), the APNs push token, and the
  AppleAccount Absinthe/NAC operations in Settings.
- **AnisetteMiddleware (host):** HTTP gate already used by iCloudKitExtractor
  (`127.0.0.1:6971`), with Frida attached to the phone's `akd`.
- **This project:** Frida agents and host-side bridges that connect the guest's
  AuthKit/AppleAccount code to the phone. No fake SEP inside the PCC image and
  nothing installed in the guest.

## Why Frida agents and not a tweak

The first design injected a dylib (`guest/AnisetteRemote.tweak`) into guest `akd`.
On this guest `akd` is a platform binary under code-signing enforcement: a
dlopen'd dev-signed dylib never gets executable pages and its initializer faults.
Frida's own agent does run inside `akd`, so the same AuthKit hooks are
implemented in a resident Frida agent (`deploy/agent-src/agent.js`). The tweak
sources are kept under `guest/` for reference and are not used.

## Data flow

Anisette and push token:

```
Settings (guest) ──► akd (guest) ◄── Frida agent ◄── anisette_frida_agent.py (host)
                                                              │
                                   mint, every 10 s           │      push token, at startup
                                 ┌────────────────────────────┴───────────────┐
                                 ▼                                            ▼
                       host mint bridge :6972                         Frida ► phone akd
                                 ▼
                       AnisetteMiddleware :6971
                                 ▼
                         Frida ► phone akd
```

The host process fetches the mint and pushes the snapshot into the agent; the
guest itself makes no connection to the host for this. The agent serves the
snapshot from `AKNativeAnisetteService`, adds the anisette headers to GSA
requests, keeps BAA disabled and returns the phone's APNs token from
`AKAppleIDPushHelperService`.

AppleAccount Absinthe / NAC:

```
Preferences (guest) ◄── Frida agent ◄──► absinthe_bridge.py (host) ◄──► Frida ► Settings (phone)
```

The three `AAAbsintheContext` operations (NAC init, key establishment, sign) are
proxied to an `AAAbsintheContext` on the phone. Only sizes are logged.

## Identity coherence

GrandSlam on the guest must present the **same** identity the mint returns (MD,
MD-M, MD-LU, Device-Id, Client-Info). A partial override gives `ec=-22410`.

## Mint freshness

The host refreshes the mint every 10 s. A stale one-time password is refused by
GSA with HTTP 434 / `ec=-22421`.

## Transport note

The host mint bridge exists so that a guest-side client could reach the
middleware through the vmnet gateway (typically `192.168.64.1:6972`); the tweak
used it that way. With the Frida agent the host fetches the mint itself at
`127.0.0.1:6972`. A vsock variant was sketched and never built; see
`host/anisette-vsock-bridge/VSOCK.md`.

## Non-goals

- Emulated SEP / MidService provisioning inside guest `adid`
- IDS / Push / Octagon after login
- Patching vphone-cli upstream
