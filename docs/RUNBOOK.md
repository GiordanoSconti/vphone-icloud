# Runbook — starting the stack, signing in, diagnostics

Operational guide for the in-guest Apple ID sign-in. For what works and what
does not, see [STATUS.md](STATUS.md); for the design, [ARCHITECTURE.md](ARCHITECTURE.md).

Addresses used below are the lab defaults — adjust to your setup:

| What | Default |
|------|---------|
| Guest frida-server | `192.168.64.10:27042` |
| Real iPhone frida-server | `192.168.0.216:27042` — set in **three** places, see [1.0](#10-if-the-phones-or-the-guests-address-changed) |
| AnisetteMiddleware | `http://127.0.0.1:6971` |
| Host mint bridge | `http://127.0.0.1:6972` |
| Guest UDID (usbmux) | `0000FE01-…` (`idevice_id -l`) |
| Python | `/Library/Frameworks/Python.framework/Versions/3.13/bin/python3` (override with `PYTHON=`) |

All commands run from the repository root on the Mac unless marked *(guest)*.

## 1. Start order

Each step has a check. Do not go on until the check passes.

### 1.0 If the phone's or the guest's address changed

The phone's address is not read from one place. When it changes (new Wi-Fi, new
DHCP lease) all three must be updated, or the stack starts but sign-in fails:

| Component | Where the phone address comes from |
|-----------|------------------------------------|
| AnisetteMiddleware (1.2) | `fridaHost` in its own `middleware.json` — **not** in this repo, no command-line flag, see 1.2 |
| akd agent (1.5) | third argument of `run_agent.sh`, or `PHONE_FRIDA=host:port` |
| Absinthe bridge (1.6) | `--phone host:port` (it does **not** read `PHONE_FRIDA`) |

The guest address is the first argument of `run_agent.sh` and `--guest host:port`
for the Absinthe bridge. The middleware does not use it.

### 1.1 Real iPhone

Connected, **unlocked, screen on**, frida-server running. The Absinthe bridge
spawns Settings on the phone and needs it in the foreground.

```bash
nc -z -w3 192.168.0.216 27042 && echo "phone frida OK"
```

### 1.2 AnisetteMiddleware (separate repo: iCloudKitExtractor)

The app host does not find a Homebrew .NET by itself; run the DLL through `dotnet`:

```bash
cd <iCloudKitExtractor>/src/AnisetteServer.Mac/bin/Release/net10.0
dotnet ./AnisetteMiddleware.dll --headless
```

At startup it prints the phone it will talk to:

```
Listening http://127.0.0.1:6971 → Frida 192.168.0.216:27042 · NAC /validation-data · HTTP (no cert)
```

If that is not the phone's current address, stop it and fix `fridaHost` in
`middleware.json`. Headless mode has no flag for it, and `FRIDA_ANISETTE_HOST`
is overwritten from the file. The file is in the middleware's data root, the
first of these that applies:

1. `$ANISETTE_LICENSE_ROOT/middleware.json`, if that variable is set
2. `~/Library/Application Support/iCloudKitExtractor/AnisetteMiddleware/middleware.json`
3. `~/Library/Application Support/ForensisLab/AnisetteMiddleware/middleware.json`
   (legacy folder, still used when it holds data and 2 does not)

```bash
CFG=~/Library/Application\ Support/iCloudKitExtractor/AnisetteMiddleware/middleware.json
grep -n fridaHost "$CFG"
sed -i '' 's/"fridaHost": *"[^"]*"/"fridaHost": "192.168.1.157:27042"/' "$CFG"   # new phone address
```

Starting the middleware without `--headless` opens its window, where the same
field can be edited and saved.

Check — must return JSON whose `X-Mme-Device-Id` is the phone's 40-hex UDID
(not `0000FE01-…`) and a current `X-Apple-I-Client-Time`:

```bash
curl -sS -i http://127.0.0.1:6971/v1/get_headers
```

If the process is alive but nothing listens on 6971, it lost the phone:
reconnect/unlock the phone and restart it.

If `curl` times out instead (exit 28, 0 bytes), the middleware is listening but
cannot reach the phone's `akd`: almost always a stale `fridaHost` (above).

### 1.3 Host mint bridge

```bash
./deploy/run_bridge.sh          # leave running
curl -sS -i "http://127.0.0.1:6972/v1/get_headers?fresh=1"   # same JSON, HTTP 200
```

Use `curl -sS -i`, never plain `-s`: `-s` hides connection errors and an empty
reply looks like a JSON problem.

### 1.4 Guest frida-server

It does not survive a VM reboot unless loaded as a daemon. *(guest, over SSH)*:

```bash
launchctl load -w /var/jb/Library/LaunchDaemons/re.frida.server.plist
launchctl list | grep -i frida
```

The daemon is reachable from the Mac only if it listens on all interfaces. A stock
`re.frida.server.plist` starts `frida-server` without `-l`, which binds to the guest's
loopback address: the process runs, `launchctl list` shows it, and port 27042 is
closed from the Mac. Add the option to `ProgramArguments` in the plist, as two separate
strings after the path that is already there, then unload and load the daemon again:

```xml
<key>ProgramArguments</key>
<array>
	<string>/var/jb/usr/sbin/frida-server</string>
	<string>-l</string>
	<string>0.0.0.0</string>
</array>
```

(Keep your own first `<string>`; the path above is an example.) This exposes Frida
to the guest's virtual network, which only the Mac is on.

**Guest with a passcode.** The daemons are not started at boot at all, because they
live on the user data volume, which stays locked until the passcode is entered. After
every reboot, unlock the guest and load them through the VM's control socket
*(Mac; needs neither SSH nor a token)*.
The socket is `<library>/machines/<vm>/vphone.sock`; the lab's path is used below.

```bash
SOCK=/Volumes/vphone-lib/vphone-data/machines/labphone-jb/vphone.sock

JB=$(printf '%s\n' '{"t":"rpc","method":"bootstrap.inspect","params":{}}' | nc -U "$SOCK" \
     | grep -o '"jbroot":"[^"]*"' | cut -d'"' -f4)
echo "jbroot: $JB"

printf '%s\n' "{\"t\":\"rpc\",\"method\":\"services.load\",\"params\":{\"paths\":[\"$JB/Library/LaunchDaemons\"]}}" | nc -U "$SOCK"

nc -z -w3 192.168.64.10 22 && echo "ssh OK"
nc -z -w3 192.168.64.10 27042 && echo "guest frida OK"
```

If `jbroot:` comes out empty, run the first `printf … | nc -U "$SOCK"` alone and copy
the path from its reply. A reply `"ok":false` naming only `com.apple.atrun.plist`
(`Service is disabled`) is expected: the other daemons are loaded. Details in
[PASSCODE.md](PASSCODE.md#after-every-reboot).

Manual start, if the daemon is not available:

```bash
FS=$(command -v frida-server || find / -name frida-server -type f 2>/dev/null | head -1)
nohup "$FS" -l 0.0.0.0 >/dev/null 2>&1 &
```

Check from the Mac:

```bash
nc -z -w3 192.168.64.10 27042 && echo "guest frida OK"
```

### 1.5 akd agent (anisette + push token)

```bash
./deploy/run_agent.sh 2>&1 | tee -i deploy/diag/signin.log
# args: [guest-frida] [bridge-url] [phone-frida | none]
# phone on another address:
PHONE_FRIDA=192.168.1.157:27042 ./deploy/run_agent.sh 2>&1 | tee -i deploy/diag/signin.log
```

Expected at startup:

- `[host] phone push token: len=64 …`
- `[agent] hooks installed: 30`
- `[host] status: {… 'haveSnap': True}`
- then `[host] push MD=… t=…` every 10 s, with the value changing over time

Pass `none` as third argument to run without the phone's push token.

### 1.6 Absinthe bridge (AppleAccount NAC)

Open **Settings in the guest** first, then:

```bash
./deploy/absinthe_bridge.sh 2>&1 | tee -i deploy/diag/absinthe.log
# non-default addresses (PHONE_FRIDA is not read here):
./deploy/absinthe_bridge.sh --guest 192.168.64.10:27042 --phone 192.168.1.157:27042 2>&1 | tee -i deploy/diag/absinthe.log
```

Expected:

- `[phone] signer ready (com.apple.Preferences pid=…)`
- three lines `proxied -[AAAbsintheContext …]`
- `[guest] Preferences hook installed=True`

If Settings in the guest is closed and reopened, the bridge re-attaches by itself.

## 2. Sign in

With 1.1–1.6 running: guest Settings → Sign in → Apple ID and password.

What a good run looks like:

| Log | Lines |
|-----|-------|
| `signin.log` | `fetchAuthMode` → `ec=0`; `GsService2` twice → `ec=0`; `postdata` → `status=200`, `liveness` |
| `absinthe.log` | `TgBfoO2wtF5L` (cert → request), `R6XtwiyjL3q2` → `true`, `cao1NI5PNJBn` (signatures) |

The three obfuscated `AAAbsintheContext` selectors map to NAC init, key
establishment and sign, in that order.

Keep attempts few and deliberate. Repeated failed sign-ins got the password
exchange refused for a while (`-22406`, then `-20970`) even with correct
credentials and a different account; it cleared by itself.

## 3. Diagnostics

All read-only. Output goes to `deploy/diag/`, which is git-ignored.

### 3.1 Guest syslog (no Frida needed)

```bash
idevice_id -l
idevicesyslog -u <guest-udid> \
  -p 'accountsd|akd|Preferences|cloudd|apsd|identityservicesd|adid|amsaccountsd' \
  > deploy/diag/guest_syslog.log 2>&1
```

Always filter with `-p`: unfiltered, the guest's Maps widget floods the log
(tens of MB per minute). Start it **before** the action you want to capture.
Many values are redacted as `<private>` by iOS.

### 3.2 Network and NSError trace of a guest process

```bash
./deploy/trace_services.sh --procs Preferences,cloudd,apsd 2>&1 | tee -i deploy/diag/services.log
```

Prints Apple/iCloud requests, status codes, error bodies and NSErrors, tagged
by process. The process must be running (open Settings for `Preferences`).

### 3.3 ObjC class map (guest or phone)

```bash
PY=/Library/Frameworks/Python.framework/Versions/3.13/bin/python3
$PY deploy/objc_map.py --host 192.168.64.10:27042 --process Preferences --match 'Absinthe|NAC'
$PY deploy/objc_map.py --host 192.168.0.216:27042 --spawn com.apple.Preferences --match 'Absinthe|NAC'
```

Use `--pid` on the phone while the Absinthe bridge is running: `--spawn`
restarts the Settings instance the bridge is using.

### 3.4 Push token

```bash
$PY deploy/phone_push_token.py --host 192.168.0.216:27042            # phone, redacted
./deploy/push_probe.sh --host 192.168.64.10:27042                    # guest: classes + token state
```

### 3.5 Attaching to a daemon at launch

```bash
$PY deploy/catch_spawn.py --process accountsd 2>&1 | tee -i deploy/diag/catch.log
# then (guest): killall -9 accountsd, and open Settings so launchd restarts it
```

While gating is on, every process launched in the guest is paused until the
script resumes it — do not leave it running idle; Ctrl-C always turns it off.

### 3.6 Reading the akd log

```bash
grep -E 'HTTP->|HTTP<-|ec=|ERR-BODY|NSError|publicAPSTokenString' deploy/diag/signin.log | tail -80
```

## 4. Error reference

| Where | Code / message | Meaning here | Fix |
|-------|----------------|--------------|-----|
| `akd` | `AKUnderlyingADIErrors -45017`, `AKAnisetteError -8025/-8004` | guest ADI is not provisioned | agent hooks on `AKNativeAnisetteService` (1.5) |
| GSA | HTTP 434 + `X-Apple-I-MD-DATA`, `ec=-22421` | one-time password too old, server asks for resync | fresh mint (`?fresh=1`), 10 s refresh — already in the agent |
| GSA | `ec=-22410` | identity headers not coherent | all headers must come from the same mint |
| GSA | `ec=-22406`, `ec=-20970` | credentials refused; also seen as temporary throttling | check the password; otherwise wait. After a password change, see 5 ("requests start by themselves") |
| GSA | `ec=-20209` "This Apple Account has been locked for security reasons" | account locked by Apple | stop everything; unlock at iforgot.apple.com from a trusted device, not from the guest |
| GSA | HTTP 440, `ec=-3000076` | request refused before any password check; seen with Anisette produced through the Mac's FairPlay device | none; see [FAIRPLAY-DEVICE.md](FAIRPLAY-DEVICE.md) |
| agent log | `MidService/startMachineProvisioning`, then `AKUnderlyingADIErrors -43004` / `-45061` | `adid` is running in the guest and `akd` is provisioning it with the phone's headers | stop the agent; `launchctl disable system/com.apple.adid` and `…absd`, reboot |
| guest crash log | `akd`, `EXC_ARM_PAC_FAIL` at `0x…d63f093f`, queue `com.apple.ak.anisette.xpc` | agent older than 2026-12-06 calling a reply block's signed pointer | update `deploy/agent-src/agent.js`; `run_agent.sh` rebuilds it |
| `gsas…/postdata` | 401 `ec=-800012` "Push token is invalid" | guest has no APNs token | phone token via `--phone` (1.5) |
| Preferences | `AAAbsintheError -44303` (AppleAccount `-4403`) | NAC session cannot start in the VM | Absinthe bridge (1.6) |
| `curl` | exit 7 | nothing listening on that port | start the service (1.2 / 1.3) |
| `curl` | exit 28 (timeout) on `:6971` and `:6972` | middleware cannot reach the phone | fix `fridaHost` in `middleware.json` (1.2), restart the middleware |
| Frida | `timeout was reached`, crash "while initializing suspended process", `connection is closed` | the daemon's sandbox denies a kernel call Frida needs (kernel log: `deny(1) syscall-mig <n>` for that process), or the guest is overloaded | `adid`, `fairplayd.H2` (call 317, `mach_vm_remap`): stopgap `deploy/patch_frida_agent.py`, see `docs/STATUS.md`. `accountsd`, `appleaccountd`: none known. Do not leave a tracer retrying: see the next row |
| Frida | `process with pid N either refused to load frida-agent, or terminated during injection`, with N changing | the attach kills the process (`identityservicesd`) and `trace_services` retries every 2 s | stop the tracer at once and drop that process from `--procs` |
| Settings | "Could Not Sign In – User name or password is incorrect" after the password was accepted (`ec=0`); guest log: `Encountered incomplete Anisette info! { M: (null), O: (null) … }`, then `Response code: 401` | the iCloud step in Settings got an attestation object without anisette | agent from 2026-12-06 or later (`hooks installed: 34` without the local options) |
| agent log | `allHeaders err TypeError: not a function`, then `AKAnisetteError -8001` | same cause, older agent | same |
| App Store | "Authentication Failed", `AMSErrorDomain Code=100`; `accountsd`: `AMSAnisette … error = -45017`, `signSapSetup` → 500 | the store's own sign-in, not covered by the bridge | none; see [STATUS.md](STATUS.md) |
| phone Frida | `connection is closed` on script load | the phone's frida-server drops large bundles | use the raw-runtime scripts (`objc_map.py`, `phone_push_token.py`) |

## 5. Troubleshooting

- **Log stops in the middle of a flow** — output was buffered or `tee` was killed
  by Ctrl-C. `run_agent.sh` runs Python unbuffered; keep using `tee -i`.
- **Settings in the guest hangs** — stop the bridges, close and reopen Settings;
  if it stays stuck, reboot the VM and redo 1.4–1.6.
- **`haveSnap: False` or `mint fetch failed`** — the mint chain is down; recheck 1.2 and 1.3.
  With `mint fetch failed: timed out` and a correct `phone push token` line, the
  agent reaches the phone but the middleware does not: its `fridaHost` is stale (1.0).
  Do not attempt a sign-in in this state.
- **Agent shows no `phone push token` line** — phone unreachable or locked; recheck 1.1.
- **Requests start by themselves** (lines in the agent log with nobody touching the
  guest, `papp = familycircled` or another daemon in the request body) — a guest
  daemon is re-authenticating with what the guest has stored. After a password
  change that is the old password, and each try is a refused sign-in (`-22406`).
  Stop the agent, disable the daemons that were turned back on, reboot, and only
  then answer the password prompt, once. Check before any sign-in that
  `grep -c -E "MidService|22406|20209" deploy/diag/signin.log` stays at 0 for two
  minutes.
- **`adid` in the guest** — must not be running while the bridge is used:
  `launchctl print system/com.apple.adid` has to answer `Could not find service`.
  It is disabled on a guest made from a vphone-cli template; it is only on if you
  enabled it (as the experiment in [FAIRPLAY-DEVICE.md](FAIRPLAY-DEVICE.md) does).
- **A button in Settings does nothing** (for example "Sign Out But Don't Erase →
  Continue") — Settings is probably waiting for a daemon that is disabled in the
  guest. Capture the guest syslog (3.1) while pressing it and look for
  `Code=4099` / `No such process`, which names the service.

## 6. Known limits

- No passcode can be set on a stock guest (`keybagd`: `change-secret failed e00002ce`);
  it needs the SEP firmware change described in [PASSCODE.md](PASSCODE.md).
- Keychain adds from `accountsd` fail with `-25293`.
- iCloud Keychain trust and Advanced Data Protection are not available. Their
  daemon (`cdpd`) is disabled by vphone-cli's service profile rather than absent;
  with it enabled the flow has not been completed. See [STATUS.md](STATUS.md).
- `accountsd` and `fairplayd` cannot be instrumented with Frida.

## 7. Handling the logs

Files in `deploy/diag/` contain session tokens, the phone's push token and
account identifiers in clear text. They are git-ignored: do not commit or
share them, and delete them when no longer needed.

## 8. Declaring model / iOS version (ProductType, ProductVersion, BuildVersion)

Like the IMEI PoC, the declared device model and iOS version are opt-in snapshot
fields served by `deploy/anisette_frida_agent.py`. Two layers:

- **AuthKit / GrandSlam** — the `<model> <iPhone OS;ver;build>` prefix of
  `X-MMe-Client-Info` (and `-[AKDevice serverFriendlyDescription]`). Rewritten
  from `--product-type` / `--os-version` / `--build-version`; untouched fields
  keep the real phone's values.
- **App Store / iTunes** — `MGCopyAnswer` keys (`ProductType`, `ProductVersion`,
  `BuildVersion`, `ModelNumber`, `HWModelStr`, `DeviceClass`). The store daemons
  (`itunesstored`, `storekitd`) read these, so the agent must be injected there
  too — pass them to `--process`.

Rebuild the agent on the **Mac** after pulling these changes (the bundle is
checked against `deploy/_agent.js`):

    cd deploy/agent-src && npm install && npm run build

Run, declaring e.g. an iPhone 15 Pro on iOS 18.1:

    PYTHON=... deploy/anisette_frida_agent.py \
      --host 192.168.64.10:27042 \
      --process akd,itunesstored,storekitd \
      --bridge http://127.0.0.1:6972 \
      --product-type iPhone16,1 --os-version 18.1 --build-version 22B83 \
      --model-number MTV03 --hw-model D83AP --device-class iPhone

Notes:
- Use a **real** `(model, iOS, build)` combination; a mismatched build is an easy
  tell. `MGCopyAnswer` values must be self-consistent (ModelNumber/HWModelStr of
  the same device).
- `MGCopyAnswer` is read **at daemon launch** and cached. If a store daemon was
  already running when the agent attached, kill it so it respawns and re-reads MG
  with the hook in place.
- Coherence with anisette: MD/MD-M are minted on the real phone and bound to its
  identity. Declaring a model/version far from the minting device may be rejected
  or flagged by GrandSlam; keep them consistent, or mint on a matching device.

### 8.1 Identity override + spawn-gating

Further opt-in snapshot fields (empty = passthrough):

- `SPOOF_DEVICE_ID` → `deviceId` / `X-Mme-Device-Id` / `uniqueDeviceIdentifier`.
- `SPOOF_SERIAL` → `serialNumber` / `X-Apple-I-SRL-NO`.

By default `deviceId` and serial are copied from the real phone, so the guest's
`postdata` updates the **phone's** device record (collision). Set distinct
values to make the guest register as its own device.

`SPOOF_SPAWN_GATE=itunesstored,storekitd` catches those daemons at launch via
Frida spawn-gating, so the `MGCopyAnswer` override lands before libMobileGestalt
caches its answers (attaching to an already-running daemon misses them). Every
spawn is resumed immediately, but spawn-gating briefly gates *all* new processes
on the guest — use on the research VM only.

Where the device-list IMEI/serial come from: akd reads `-[AKDevice
internationalMobileEquipmentIdentity]` / `serialNumber` and submits them as the
`imei` / `sn` keys in the `GsService2/postdata` body (event `liveness`), which
GrandSlam stores on the device record with no server-side verification. Model /
iOS version are NOT in postdata — accountsd registers those from MobileGestalt
directly, and accountsd is not Frida-instrumentable here.
