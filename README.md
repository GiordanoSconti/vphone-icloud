# VPhoneCliAKD

In-guest Apple ID / iCloud sign-in for [vphone-cli](https://github.com/Lakr233/vphone-cli).
The device-bound parts of the sign-in (ADI/Anisette, APNs push token, AppleAccount
Absinthe/NAC) are computed by a **real jailbroken iPhone** and served to the guest
through Frida agents. The guest only needs `frida-server`: no tweak, no fake SEP.

- How to start the stack, sign in and run diagnostics: [docs/RUNBOOK.md](docs/RUNBOOK.md)
- What works and what does not: [docs/STATUS.md](docs/STATUS.md)
- Design and why it is built on Frida agents: [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)

## How it works

```
guest Settings ──► guest akd ◄── Frida agent (run_agent.sh)
                                   │  anisette headers, push token
                                   ▼
                           host mint bridge :6972
                                   ▼
                          AnisetteMiddleware :6971
                                   ▼
                           Frida ► real iPhone akd

guest Preferences ◄── Absinthe bridge (absinthe_bridge.sh) ──► real iPhone Settings
                      proxies the three AAAbsintheContext (NAC) operations
```

## Prerequisites

This project does not create or jailbreak anything. Before you start you must
already have **both** of these, each **jailbroken** and each running **`frida-server`**:

1. **A vphone-cli VM** (`jb` or `exp` variant) on an Apple Silicon Mac — the guest
   where you sign in. `frida-server` must be reachable from the Mac
   (default `192.168.64.10:27042`).
2. **A real iPhone** — the device that computes the Anisette data, the push token
   and the Absinthe/NAC signatures. `frida-server` must be reachable from the Mac
   (default `192.168.0.216:27042`). During sign-in it has to stay connected,
   unlocked and with the screen on.

Without either one, or without the jailbreak and `frida-server` on either one,
nothing here works.

Also needed on the Mac:

- AnisetteMiddleware (separate repo: iCloudKitExtractor) and .NET to run it
- Python 3 with the `frida` package
- Node.js/npm (the agents are built with `frida-compile` on first run)

## Quick start

Addresses are the lab defaults; see the runbook for the table and the overrides
(`PHONE_FRIDA`, `PYTHON`). Each step has a check in the runbook: do not go on until it passes.

If the phone's address differs from the default, it must be changed in three places
(the middleware's own `middleware.json`, `run_agent.sh`, `absinthe_bridge.sh --phone`):
see [RUNBOOK.md §1.0](docs/RUNBOOK.md#10-if-the-phones-or-the-guests-address-changed).

```bash
# 1. Real iPhone: connected, unlocked, screen on, frida-server running
nc -z -w3 192.168.0.216 27042 && echo "phone frida OK"

# 2. AnisetteMiddleware (from the iCloudKitExtractor build output)
dotnet ./AnisetteMiddleware.dll --headless

# 3. Host mint bridge (:6972 -> middleware :6971) — leave running
./deploy/run_bridge.sh

# 4. Guest frida-server (guest, over SSH; does not survive a VM reboot otherwise).
#    Its plist must pass `-l 0.0.0.0`, or the Mac cannot reach it: runbook 1.4
launchctl load -w /var/jb/Library/LaunchDaemons/re.frida.server.plist

# 5. akd agent: anisette + push token — leave running
./deploy/run_agent.sh 2>&1 | tee -i deploy/diag/signin.log

# 6. Absinthe bridge — open Settings in the guest first, leave running
./deploy/absinthe_bridge.sh 2>&1 | tee -i deploy/diag/absinthe.log
```

Then in the guest: **Settings → Sign in** with an Apple ID and password. What a good
run looks like in the two logs is in [RUNBOOK.md §2](docs/RUNBOOK.md#2-sign-in).

## Passcode

A stock vphone-cli guest cannot set a passcode (`change-secret failed e00002ce`).
One changed instruction in the guest's SEP firmware makes it work:
`deploy/sep_patch_sks.py` patches your own copy of the firmware, and
[docs/PASSCODE.md](docs/PASSCODE.md) has the steps, the way back and the warnings.
No firmware is distributed here, and the passcode is weaker than on a real iPhone.

## Layout

| Path | Role |
|------|------|
| `deploy/run_agent.sh`, `anisette_frida_agent.py`, `agent-src/agent.js` | Frida agent in guest `akd`: anisette and push token |
| `deploy/absinthe_bridge.sh`, `absinthe_bridge.py`, `agent-src/absinthe_guest.js` | Absinthe/NAC bridge between guest Preferences and the phone |
| `deploy/run_bridge.sh`, `host/anisette-vsock-bridge/` | Host mint bridge in front of AnisetteMiddleware |
| `deploy/trace_services.sh`, `objc_map.py`, `push_probe.sh`, `phone_push_token.py`, `catch_spawn.py` | Read-only diagnostics (runbook §3) |
| `deploy/ams_anisette_trace.py` | Read-only trace of the App Store's Anisette path in guest `accountsd` (needs a guest where Frida can enter it, see `docs/STATUS.md`) |
| `deploy/run_all.sh` | One launcher: starts mint bridge, akd agent and the store bridge in sequence, one Ctrl-C stops all. Never sets `SPOOF_*`/`POC_*`. See its header for `COMPONENTS` |
| `deploy/bridge_ui.py` | Local web control panel (127.0.0.1): start/stop each bridge, status light (stopped/starting/ready/exited) and live log. Stdlib only; never sets `SPOOF_*`/`POC_*` |
| `deploy/fp_sap_bridge.py`, `fp_sap_engine.py` | Mescal (FairPlay SAP) session bridge: forwards `AMSMescalFairPlay` from guest `accountsd` to the phone so store requests are signed by a real device. `fp_sap_engine.py` is the phone side and its self-tests (see `docs/STATUS.md`) |
| `deploy/adi2_engine.py` | Read-only probe: the phone yields the store type 2 Anisette (`X-Apple-AMD`/`-AMD-M`); the bridge borrows these so the guest need not provision its own machine (see `docs/STATUS.md`) |
| `deploy/fairplayd_activity.py` | Read-only: when guest `fairplayd` receives Mach messages or calls a driver (numbers and sizes only) |
| `deploy/sep_patch_sks.py` | Patches the guest's SEP firmware so a passcode can be set (see `docs/PASSCODE.md`) |
| `deploy/sep_split.py`, `sep_disasm.py`, `aks_sel15_probe.py` | Passcode investigation: split and disassemble the SEP firmware, probe `keybagd` (see `docs/SEP-PASSCODE-NOTES.md`) |
| `deploy/diag/` | Captured logs, git-ignored |
| `host/vphone-cli-fairplay-device.patch`, `docs/FAIRPLAY-DEVICE.md` | Research: asking Virtualization for its FairPlay/ADI device (opt-in vphone-cli change; builds, not yet run) |
| `host/vphone-cli-notices-sigttou.patch` | Fix for a vphone-cli 2.19.0 build that never ends when started from Terminal (see `docs/FAIRPLAY-DEVICE.md`) |
| `host/vphone-cli-exc-guard-ios27.patch` | Experiment: make hardened guest processes survive EXC_GUARD on an iOS 27 base / cloudOS 26.4 kernel (`VPHONE_EXC_GUARD_27=1`, then `cfw update-kernel`). The kernel change works; it was not what kept Frida out of `adid` (see `docs/STATUS.md`) |
| `deploy/patch_frida_agent.py` | Stopgap: patches the guest's `frida-agent.dylib` (17.31.0) so Frida survives in daemons whose sandbox denies `mach_vm_remap` (`adid`, `fairplayd.H2`). Not a general fix: `accountsd` still cannot be entered (see `docs/STATUS.md`) |
| `host/vphone-cli-mig-filter.patch` | Experiment: switch off the sandbox filter on kernel MIG routines in a test VM's kernel (`VPHONE_MIG_FILTER_OFF=1` together with `VPHONE_EXC_GUARD_27=1`, then `cfw update-kernel`), so Frida can enter daemons such as `accountsd`. Run once: the guest boots and Frida attaches to `accountsd` (see `docs/STATUS.md`) |
| `host/vphone-cli-update-txm.patch`, `host/vphone-cli-systemhook-daemons.patch`, `host/vphone-cli-tweak-daemons-inject.patch`, `docs/TXM-UPDATE.md` | Tweaks in guest `akd`. Three local additions to vphone-cli 2.19.0: `cfw update-txm`, which replaces an installed guest's Preboot TXM in place (as `cfw update-kernel` does for the kernelcache) so `txm-exp-precheck_admission` — the TXM patch that lets injected ad-hoc dylibs reach RX — reaches a clone without the erasing restore (run: a `dlopen` of the tweak inside `akd` succeeds and its hooks fire); two opt-in guest patches that make SystemHook a load command of `akd` and `accountsd`, as vphone-cli does for `keybagd`, because `DYLD_INSERT_LIBRARIES` does not reach daemons; and a SystemHook change that makes tweak injection system-wide — ElleKit's TweakLoader into every daemon, as on Dopamine — while `<jbroot>/.tweak-daemons` exists (first run pending). `deploy/akd_view_probe.py` checks all of it from inside `akd`. The doc also has the new-VM route |
| `docs/` | Runbook, status, architecture notes |
| `guest/` | Earlier tweak-based approach (AnisetteRemote.tweak, TweakLoader). Not used any more |

## Logs

Files in `deploy/diag/` contain session tokens, the phone's push token and account
identifiers in clear text. They are git-ignored: do not commit or share them.

## Credits

This project builds on [vphone-cli](https://github.com/Lakr233/vphone-cli) by
[Lakr233](https://github.com/Lakr233) — the Virtualization.framework guest that
hosts the in-VM Apple ID / iCloud sign-in flow.

## License

Released under the [MIT License](LICENSE). Copyright (c) 2026 Giordano Sconti.
