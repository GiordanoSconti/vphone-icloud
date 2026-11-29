# VPhoneCliAKD — in-guest iCloud via real-device ADI

## Boundary

- **Guest (vphone-cli VM):** UI + jailbreak. Not the ADI/SEP source of truth.
- **Real jailbroken iPhone:** Frida → `akd` mints coherent Anisette (`X-Apple-I-MD*`, UDID, `X-MMe-Client-Info`).
- **AnisetteMiddleware (host):** HTTP gate already used by iCloudKitExtractor (`127.0.0.1:6971`).
- **This project:** connect guest AuthKit/`akd` to that gate. No fake SEP inside the PCC image.

## Data flow

```
Settings (guest) → akd → AnisetteRemote.tweak
                              │
                              │  HTTP mint (NAT gateway → host bridge)
                              ▼
                     anisette-bridge :6972
                              │
                              ▼
                     AnisetteMiddleware :6971
                              │
                              ▼
                     Frida → real iPhone akd
```

GrandSlam on the guest must present the **same** identity the mint returns (MD, MD-M, MD-LU, Device-Id, Client-Info). Partial override → `ec=-22410`.

## Transport note (vsock vs TCP)

Virtualization.framework vsock in vphone-cli is **host → guest** (host connects to guest listeners on 1337/1338). A guest-initiated vsock mint needs a host-side `VZVirtioSocketDevice` listener inside the vphone-cli process.

For a **standalone** lab project, the host bridge listens on TCP `0.0.0.0:6972` and the guest reaches the vmnet gateway (typically `192.168.64.1`). Protocol and JSON schema match what a future vsock listener would carry; see `host/anisette-vsock-bridge/`.

## Snapshot cache

Reuse one mint (`MD` + `X-Apple-I-Client-Time`) for the GSA `init`/`complete` window (~45s). Remint only after expiry or `fresh=1`.

## Non-goals (v1)

- Emulated SEP / MidService provisioning inside guest `adid`
- IDS / Push / Octagon after login
- Patching vphone-cli upstream (optional later: wire Swift vsock listener)
