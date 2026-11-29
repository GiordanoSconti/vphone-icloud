# VPhoneCliAKD

In-guest Apple ID / iCloud sign-in for [vphone-cli](https://github.com/Lakr233/vphone-cli) using **ADI/Anisette from a real jailbroken iPhone** (via AnisetteMiddleware), not a fake SEP.

See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md). To start the stack, sign in and run diagnostics, follow [docs/RUNBOOK.md](docs/RUNBOOK.md); current state is in [docs/STATUS.md](docs/STATUS.md).

## Prerequisites

- Apple Silicon Mac running a `jb` or `exp` vphone-cli VM (TweakLoader)
- AnisetteMiddleware up with Frida attached to real-device `akd` (`http://127.0.0.1:6971`)
- Guest can reach host vmnet gateway (NAT default)

## Quick start

```bash
# 1. Host mint proxy (guest → :6972 → middleware :6971)
python3 host/anisette-vsock-bridge/bridge.py

# 2. Build + deploy tweak into the guest
./deploy/build_tweak.sh
./deploy/deploy_tweak.sh <guest-ip>   # ssh root@IP (port 22), password alpine

# 3. Smoke mint from guest (optional)
./deploy/smoke_mint.sh <guest-ip>
```

Then on the guest: **Settings → Sign in to your iPhone** with an Apple ID. Watch `/tmp/anisette_remote.log` on the guest.

## Layout

| Path | Role |
|------|------|
| `guest/AnisetteRemote.tweak/` | AuthKit hooks in guest `akd` |
| `host/anisette-vsock-bridge/` | Host mint proxy + vsock integration notes |
| `deploy/` | Build / SCP / smoke scripts |
