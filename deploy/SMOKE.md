# Smoke checklist (live guest)

Prerequisites:

1. AnisetteMiddleware running, Frida → real iPhone `akd` (`http://127.0.0.1:6971/health` → ok)
2. Host bridge: `./deploy/run_bridge.sh`
3. vphone-cli VM (`jb` or `exp`) booted; note guest IP from window subtitle / `vphone-cli`

Steps:

```bash
# Offline (no phone / no VM)
./deploy/smoke_bridge_local.sh

# Build + push tweak
./deploy/build_tweak.sh
./deploy/deploy_tweak.sh <guest-ip>

# Mint identity from inside the guest (must be real-phone UDID, not 0000FE01-*)
./deploy/smoke_mint.sh <guest-ip>

# On guest UI
# Settings → Sign in to your iPhone → Apple ID + password + HSA2
# Tail guest log:
#   ssh -p 22222 root@<guest-ip> 'tail -f /tmp/anisette_remote.log'
```

Pass criteria:

- Guest mint `X-Mme-Device-Id` matches the jailbroken phone (not vphone `0000FE01-…`)
- `X-MMe-Client-Info` contains `com.apple.akd`
- Settings sign-in reaches HSA2 / completes Apple ID session

Out of scope if failing after login: IDS, Push, Octagon (device cert / APS).
