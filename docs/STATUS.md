# Status — in-guest Apple ID / iCloud sign-in (2026-12-06)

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

On 2026-12-06 the whole flow was repeated from a signed-out guest with a passcode
(sign out, then a first sign-in), after three agent fixes: the block-pointer
re-signing in `callBlock`, the nil case in `allHeaders`, and filling
`AKBAAAttestationData` from the snapshot. Without the last one Settings got that
object with empty machine ID and one-time password, sent its iCloud request without
them and showed "Could Not Sign In" (HTTP 401), although the password step had
returned `ec=0`.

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
- **iCloud Keychain trust / Advanced Data Protection** — not working. The daemon
  (`cdpd`) is not absent, as written here before: vphone-cli's `trimmed` service
  profile disables it (see "Guest services" below). With it enabled the guest asks
  for another device's passcode; that step has not been completed.
- **The Mac's FairPlay/ADI device as a replacement for the iPhone** — the guest
  produces Anisette data through it, and Apple's server refuses the requests
  (HTTP 440): [FAIRPLAY-DEVICE.md](FAIRPLAY-DEVICE.md).
- **Frida on `accountsd`** — cannot be instrumented on a stock guest; the attach times
  out (it works on a copy with the kernel's MIG filter off, see below). Also `identityservicesd` and `appleaccountd`: an attach attempt kills
  `identityservicesd`, and a tracer that retries keeps it in a crash loop. `adid` and
  `fairplayd.H2` can be entered only with a patched Frida agent: see "Frida in
  sandbox-filtered daemons" below.
- **App Store / Media & Purchases sign-in** — the App Store app and its daemons run
  once re-enabled, and `akd` gets the store credentials (`ec=0`), but the store's own
  sign-in fails in `accountsd` ("Authentication Failed", `AMSErrorDomain` 100) for two
  device-bound reasons the bridge does not cover:
  1. `AMSAnisette` asks `com.apple.adid` directly, not `akd`
     (`Failed to generate Anisette (type: 2) headers. error = -45017`; with `adid`
     disabled the lookup fails with "No such process");
  2. the FairPlay signing session, `POST https://fpinit.itunes.apple.com/v1/signSapSetup`,
     is answered with HTTP 500.
  Whether the second follows from the first was not separated.
  Traced on 2026-12-06 with `deploy/ams_anisette_trace.py` in `accountsd`, on the
  test copy where Frida can enter it and `adid` is enabled:
  - `accountsd` opens an XPC connection to `com.apple.adid` itself (CoreADI is not
    loaded in it) and gets `-45061` back within a millisecond;
    `+[AMSAnisette _headersForRequest:account:type:]` returns nil. The sign-in
    request to `auth.itunes.apple.com/auth/v1/native` therefore lacks the type 2
    headers. It does carry `X-Apple-I-MD` (40), `X-Apple-I-MD-M` (80) and
    `X-Apple-I-MD-RINFO` (8), so the Apple ID Anisette is there; only the store's
    own is missing.
  - `signSapSetup` is answered 500 and AMS reports "Mescal Session Failure: Context
    establishment failed during data exchange"; the sign-in request carries no
    Mescal signature either.
  - The Mescal step in detail: the sign-in URL matches the bag's sign-SAP list,
    `-[AMSMescalSession signData:bag:]` is asked to sign 1315 bytes, the session finds
    its cached setup certificate (`sap-setup-cert.txt`, 2385 bytes) and posts to
    `signSapSetup` (735-byte body, no Anisette headers); the answer is 500 with the
    body `sign-sap-setup-buffer = Error`. So the guest builds a FairPlay setup
    message and Apple's server refuses that message. No CoreFP / CoreADI module is loaded in
    `accountsd` when the trace starts.
  - The server answers the sign-in request with HTTP 200 and no provisioning action
    for `AMSAnisette` (`handleResponse:` returns nil, the provisioning task never
    starts); AMS turns the answer into "Authentication Failed" (`AMSErrorDomain` 100)
    and the sheet in Settings closes.
  - The many "Bag Value Missing" errors (204) around it are optional bag keys and are
    logged as having no functional impact.
  Not established: what `-45061` means for `adid` on this guest, whether the server
  would accept the sign-in with a valid Mescal signature alone, and why the setup
  message is refused (the guest has no hardware FairPlay identity; not shown to be
  the reason).

  Forwarding the FairPlay work to the real iPhone (bridge, like Anisette) was
  investigated and does not line up. The guest (iOS 27.2) builds the setup buffer
  through the modern FPDI stack (`AMSFairPlayDeviceIdentitySession` /
  `AMSMescalFairplaySession` / `AMSFairPlayDeviceIdentityProvider`). The jailbroken
  phone runs an older AppleMediaServices (338 vs 400 Obj-C classes) that has none of
  those classes — only `AMSMescalFairPlay` and `AMSFairPlayContext`. `deploy/fp_sap_engine.py`
  (read-only probe) confirms on the phone: `AMSMescalFairPlay` opens but produces no
  buffer from bare calls, and `AMSFairPlayDeviceIdentitySession` is absent. So there is
  no matching Obj-C boundary to bridge phone<->guest. The only layer common to both
  versions is the FairPlay IOKit user client (`AvpFairPlayUserClient`), but that same
  user client also serves content-key decryption, so a proxy there would be a general
  FairPlay/DRM proxy, out of scope for this project. The remaining in-bounds path is
  the Mac's own FairPlay device (`VPHONE_FAIRPLAY=1`): same guest AMS, real Mac SEP, no
  bridge.

  Measured 2026-12-06. Booted `labphone-guard` with `VPHONE_FAIRPLAY=1`, no bridge, no
  agent. `ioreg` confirmed the device was live and in use: `AvpFairPlayDriver`
  registered/matched/active, three `AvpFairPlayUserClient` open (two from `adid`, one
  from `fairplaydeviceidentityd`). The store sign-in still failed the same way:
  `signSapSetup` answered 500 with `sign-sap-setup-buffer = Error`, then
  Authentication Failed. No SEP keystore timeout this time; the attempt closed
  cleanly.
  Correction (same day): this did not test what it was meant to. The three user
  clients belong to `adid` and `fairplaydeviceidentityd`; `accountsd` never opens the
  FairPlay driver, no `fairplayd` activity appears in the log, and AMS logs
  "FairPlayDeviceIdentity: No signed action matched" for both requests. The
  `signSapSetup` buffer is built by the Mescal session inside `accountsd`, in
  software, so the Mac's device cannot change it, and its refusal says nothing
  about the Mac's FairPlay identity.

  State: the store refuses the guest's Mescal (SAP) setup buffer, with or without
  the Mac's FairPlay device, and the reason is not known: the `Error` body is opaque.
  Traced with `--devkeys`: `-[AMSMescalFairPlay initWithMescalType:logKey:error:]`
  succeeds, `exchangeData:` turns the cached 2385-byte setup certificate into a
  360-byte message with no local error (`isComplete` = NO, as expected after the
  first leg), and that message is what `signSapSetup` answers `Error` to. During
  those calls no MobileGestalt, IOKit-by-name or `sysctlbyname` read was seen on the
  FairPlay thread (12 exported entry points probed; code that issues MIG calls
  itself would not show). So nothing fails on the device: the server rejects a
  message the local FairPlay code considers valid.
  The message is built by `fairplayd.H2`, not inside `accountsd`:
  `deploy/fairplayd_activity.py` shows it receiving Mach messages 1200, 1201, 1202
  (x3) at the same milliseconds as `initWithMescalType:` and `exchangeData:`, and
  1202 again at `dealloc`. No call into a kernel driver through the IOKit library
  was seen in `fairplayd.H2` during them (a hand-made MIG call would not show).
  With `deploy/fp_sap_bridge.py` forwarding `AMSMescalFairPlay` from the guest's
  `accountsd` to the phone's (2026-12-06), the phone built the 360-byte message and
  **`signSapSetup` answered 200** with a 574-byte body instead of 500 `Error`. So the
  store accepts the phone's SAP message on a request sent by the guest, and the
  refusal was about which device built the message.
  Second run, after fixing the bridge (an empty answer to the last exchange leg is
  success, not an error): the phone session completed (`isComplete` YES) and signed
  four requests (379-byte signatures). `auth/v1/native` then answered with the `SP`
  action, AMS ran the type 2 Anisette provisioning (`otp/1.5/finish`, 200),
  `AMSAnisette` returned `X-Apple-AMD` / `X-Apple-AMD-M`, and the next
  `auth/v1/native` answered 200 with session cookies and no "Authentication Failed".
  Later errors in the same trace: "FPDI Signature Error" (902) on a subscription
  offers request and "Biometric Error" (11); their effect is not assessed.
  The SAP session lives on the phone: store requests are signed only while the
  bridge runs.
  Next the machine-ADI step failed: `AMSErrorDomain 307 "Anisette Provisioning
  Failed"` after `otp/1.5/finish`. Rather than provision the guest (the adid path
  tied to the earlier account lock), the bridge now also borrows the phone's type 2
  Anisette: it replaces the return of `+[AMSAnisette _headersForRequest:account:type:]`
  for type 2 with `X-Apple-AMD` / `X-Apple-AMD-M` fetched live from the phone
  (`deploy/adi2_engine.py` confirmed the phone yields them). With both in place
  (2026-12-06, labphone-guard, no VPHONE_FAIRPLAY, no agent, accountsd restarted
  first so it rebuilds through the bridge): signSapSetup 200, auth/v1/native 200, no
  307, and in Settings the Media & Purchases "Set up" disappeared — the store account
  is configured. Non-fatal in that run: `FPDI Signature Error (902)` on
  `subscription/offers/device` (it still answered 200) and `Biometric Error (11)` at
  the end (no prompt shown; the sheet just closed). Store sign-in needs the bridge
  running throughout; whether the configured state holds or store browsing/downloads
  work was not tested, and downloaded apps stay FairPlay-encrypted for the phone
  (out of scope).
  Store browsing: tried extending the bridge to `itunesstored` and `storekitd`
  (2026-12-06). `storekitd` cannot be attached (the attach closes the Frida
  connection and wedges frida-server, so restart it after). `accountsd` and
  `itunesstored` attach fine, but with both bridged a storefront Retry produced
  **no** bridged activity at all — no `AMSMescalFairPlay`, no type-2 Anisette — and
  the storefront still failed to load. So the App Store storefront does not use the
  Mescal/type-2 path the bridge covers; it signs its content requests some other way
  (in `itunesstored`/`storekitd`), still to be traced. Sign-in and storefront are
  separate mechanisms: the bridge gets sign-in through, not browsing.
  A read-only HTTP trace of `itunesstored` during a storefront Retry
  (`deploy/store_http_trace.py`) recorded nothing: no NSURLSession request, no
  store-domain NSError. So the storefront content is fetched by another process —
  likely `storekitd` (which cannot be instrumented, above) or the App Store app
  itself. Browsing is blocked on a process we cannot currently reach with Frida, not
  on a signature the bridge could forward. For later: identify the storefront
  process, and whether `storekitd` can be made instrumentable the way `adid` was.
  Correction (same evening, from the system log, no instrumentation): the storefront
  does use the same mechanism. Every AMS client keeps its own Mescal session and asks
  for its own type 2 Anisette: the `AppStore` app, `appstored`, `amsengagementd`,
  `promotedcontentd`, `itunescloudd`. Each one posts `signSapSetup`, gets 500, logs
  "Mescal Session Failure" and "Failed to generate Anisette (type: 2) ... -45061";
  in the app this ends in "AMSMediaTokenService: Token request encoding failed", and
  the storefront needs that media token. `itunesstored` and `storekitd` were simply
  not the processes involved, which is why bridging/tracing them showed nothing. So
  the bridge has to cover those processes, not a different signature. Also logged by
  the app, effect unknown: "Private Access Token: Device authentication invalid" and
  "Platform does not have LocalAuth".

  Result (2026-12-06): with the bridge extended to `accountsd`, `appstored`,
  `amsengagementd` and the `AppStore` app, the App Store storefront loads in the
  guest. Sign-in and browsing work, signed by the real phone, while the bridge runs.
  The per-app "Get"/download step is not pursued: downloading and running
  FairPlay-encrypted App Store apps in the guest under a borrowed device identity is
  content-protection circumvention and out of scope, the same boundary as the
  FairPlay IOKit user-client proxy. The deliverable is in-guest sign-in to iCloud /
  Media & Purchases / App Store with the phone as the real device behind the VM, not
  running protected apps.
  This also retracts the "version skew" argument above: the FPDI classes are not
  part of this flow; only `AMSMescalFairPlay` is, and the phone has that class. The Apple ID itself signs in
  (iCloud); it is the store step that fails.
- **Turning the fatal guard off in the kernel** — done on a copy of the VM, and not
  enough. On the cloudOS 26.4 research kernel the behaviour is data: the word
  `task_exc_guard_default` is 0x99, and `task_set_exc_guard_default` gives its low byte
  (VM and Mach-port guards, deliver + fatal) to hardened tasks and its second byte (0)
  to everyone else, which is why Frida works in `akd` and killed `adid`.
  vphone-cli's own patch (`kernel-boot-thread_guard_violation`, limited to iOS 16–18
  bases) does not find its function in this kernel; `host/vphone-cli-exc-guard-ios27.patch`
  offers it on an iOS 27 base when `VPHONE_EXC_GUARD_27=1` and adds a fallback that
  clears that byte. Applied with `cfw update-kernel` (data kept), the guest boots and
  `sysctl kern.task_exc_guard_default` reads 0 instead of 153.
  With the guard off, attaching to `adid` still killed it, now with `EXC_BREAKPOINT`
  (`brk 1337`). Neither crash was the cause: see the next item.
- **Frida in sandbox-filtered daemons** — partly solved, with a stopgap. The cause is
  the sandbox's filter on kernel MIG calls, which each daemon's profile sets
  differently. The kernel log names every refusal
  (`Autobox: adid(768) deny(1) syscall-mig 317`); the number is an index into the
  kernel's routine-name table.
  - `adid`: `mach_vm_remap` (317) is denied. Frida calls it once per process to test
    whether a remapped executable page stays executable. The call fails, Frida frees
    address 0 (the `EXC_GUARD` above), reads the failure as "code changes must go
    through a debugger" and issues `brk #1337` with no debugger attached (the
    `EXC_BREAKPOINT` above).
  - `deploy/patch_frida_agent.py` changes two instructions per architecture in
    `frida-agent.dylib` (the test always answers "no debugger needed", and address 0 is
    not freed). With it, on the copy with the guard off, Frida 17.31.0 attaches to
    `adid` and `fairplayd.H2` and a read-only script runs; `akd` is unaffected.
    **This is an arbitrary fix for one call in one Frida build, not a solution.** Not
    tried on the unmodified kernel. `task_threads` (191) and, in `fairplayd.H2`,
    `thread_terminate`, `thread_swap_exception_ports`, `mach_vm_region_recurse` and
    others are still denied, so Frida features that need them may fail there; only
    class enumeration was exercised.
  - `accountsd`: `thread_resume` (247) is denied. Frida's injected start-up code
    retries it (64 refusals logged) and the attach times out before the agent loads.
    The process survives with a stuck thread; restart it (`killall -9 accountsd`).
  - A general fix, run once on a test copy: `host/vphone-cli-mig-filter.patch`
    (on top of the exc-guard patch, opt-in with `VPHONE_MIG_FILTER_OFF=1`). After
    `cfw update-kernel` the guest boots and Frida 17.31.0 attaches to `accountsd`
    (read-only class map of `AMSAnisette`), which it could not do before. That copy
    also carried the patched Frida agent; whether the agent patch is still needed
    with the filter off was not checked, nor were `appleaccountd` and
    `identityservicesd`. In
    `ipc_kobject_server` the kernel asks for the task's MIG filter bitmap and skips the
    check when there is none; the patch turns that `cbz` into an unconditional branch,
    so no task is filtered. One instruction, found by the shape of the bitmap test,
    which occurs once in the cloudOS 26.4 kernel cache. The rest of the sandbox is
    untouched. For a test copy of the VM only.

## Not verified

- CloudKit, IDS and push delivery inside the guest.
- App Store, Media & Purchases, Messages, FaceTime, Find My. Their daemons and apps
  were off or removed in the guest until 2026-12-06 (next section); none has been
  exercised since.

## Guest services: what vphone-cli turns off

A VM made from a vphone-cli template has the `trimmed` service profile: about 135
launchd jobs disabled and ten system apps removed (kept as backups in the guest).
Among them `adid`, `absd`, `cdpd`, `identityservicesd`, `imagent`, `appstored`,
`itunesstored`, `itunescloudd`, the Find My daemons, `familycircled`, `followupd`,
`appleidsetupd`; and the apps App Store, iTunes Store, Messages, FaceTime, Find My,
Wallet, Home, Games, News, TV. Read the state with `services.profile` and
`apps.removed_system` on the VM's control socket; turn things back on with
`launchctl enable system/<label>` (takes a reboot) and `apps.restore_system`.
Details and commands: [FAIRPLAY-DEVICE.md](FAIRPLAY-DEVICE.md) and vphone-cli's
`Research/Guest/service_trimming.md`.

With all of the above re-enabled and restored, and the FairPlay device off, the guest
boots and unlocks normally (one guest, 2026-12-06). With the profile removed
completely (`services.profile.apply` with `"profile":"none"`, about 540 processes) it
still boots, but it is overloaded: apps are killed by the 10-second launch watchdog
(`0x8BADF00D`, "scene-create watchdog transgression"), `duetexpertd` crash-loops, and
Frida attaches time out. Use the `trimmed` profile with an `allow` list of the
daemons you need instead.

## Rules learned the hard way (2026-12-06)

- **Keep `adid` and `absd` disabled while the bridge is in use.** With `adid`
  running, guest `akd` sends `MidService/startMachineProvisioning` and
  `finishMachineProvisioning` with the phone's headers injected by the agent (both
  answered 200), then fails with `AKUnderlyingADIErrors -43004` / `-45061`. In the
  session where this happened, after a night of refused sign-in attempts through
  the Mac's device, Apple locked the test account (`ec -20209`). Which of the two
  caused the lock is not known.
- **After a password change, stop the background daemons before re-authenticating.**
  The guest still holds the old password; `familycircled` (through `accountsd`)
  retried with it on its own and got `ec -22406` twice within a minute. Disable the
  re-enabled daemons, reboot, then answer the password prompt once.
- **Use a secondary account, and one attempt at a time.** Every refused request
  counts on Apple's side.
- **`akd` crash when another process asks for Anisette** — fixed in the agent
  (`callBlock`, 2026-12-06). `akd` was killed with `EXC_ARM_PAC_FAIL` on the queue
  of `com.apple.ak.anisette.xpc` whenever a client's reply block was called: its
  invoke pointer is signed in a way Frida's call stub does not expect. Seen during
  the device-passcode and recovery-key steps and with more daemons enabled.
- **Sign-out needs daemons the profile disables.** With `cdpd` and the Find My
  daemons off, "Sign Out But Don't Erase → Continue" does nothing. Not yet confirmed
  which of them it waits for.

## Passcode / `e00002ce`: resolved

Cause: for a keybag with a passcode the SEP keystore (`sks`) selects a second kind
of key derivation whose last step does not work in the VM, so change-secret
(AppleKeyStore selector 15, `sks` command 7) returns -5, which the kext reports as
`e00002ce`. With the firmware patched not to select it, setting, changing and removing
the passcode, lock/unlock and unlock after reboot work (one guest tested, 2026-12-03).

- How to apply and undo it: [PASSCODE.md](PASSCODE.md), `deploy/sep_patch_sks.py`.
- How it was found, with addresses: [SEP-PASSCODE-NOTES.md](SEP-PASSCODE-NOTES.md).
- The passcode is weaker than on a real device; see the warnings in PASSCODE.md.
