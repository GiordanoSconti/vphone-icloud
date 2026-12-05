# Setting a passcode in the guest

A stock vphone-cli guest cannot set a passcode: Settings answers "Passcode Change
Failed", `keybagd` logs `change-secret failed e00002ce`. vphone-cli documents this as
unsupported. The cause is in the SEP firmware of the VM, and one changed instruction
in it makes the passcode work. This page is how to apply that change and how to undo it.
How it was found is in [SEP-PASSCODE-NOTES.md](SEP-PASSCODE-NOTES.md).

No firmware is distributed here. You patch the copy that is already in your own guest.

## Read first

- **Back up the VM before you start**, with the VM shut down. A SEP firmware that
  does not start leaves the VM unbootable, and the guest's data keys depend on the SEP.
- **Weaker than a real iPhone.** The passcode protects the keybag through the SEP's
  ordinary key derivation only. The patched path does not use the stronger derivation
  a real device selects for a passcode, and nothing was done to check what limits
  repeated guesses. Do not treat the guest as a secured device.
- **SSH and Frida stop coming up by themselves.** With a passcode the guest's data
  volume stays locked from boot until the first unlock, and the services of the
  package environment (the SSH server, `frida-server`) are not started. They have to
  be loaded by hand after each reboot: see [After every reboot](#after-every-reboot).
- **One build only.** The script was written against cloudOS 26.4 (23E5207q),
  `sep-firmware.vphone600.RELEASE`, payload SHA-256
  `06f744c97138a779d305b116b1b67284119607d9f1d52ac50eb66977a4a3f889`. It checks the
  input and refuses anything else.
- Tested on one guest: vphone-cli 2.19.0, variant `jb`, iOS 27.2 userland. Setting,
  changing and removing the passcode, locking and unlocking, and unlocking after a
  reboot worked there with a build that had the same fix plus the diagnostic changes
  of the investigation. The fix-only build the script makes by default was installed
  afterwards and boots and unlocks.

## What changes

In the SEP keystore app (`sks`), the change-secret routine marks a new keybag that has
a passcode for a second kind of key derivation. Its last step does not work in the VM,
so the routine fails. The patch stops it from setting that mark, and the keybag keeps
the derivation the guest already uses without a passcode. One instruction changes
(`0x12e740`), plus the 32-byte self-test value of the app: 36 bytes in all.

## Steps

Addresses are the lab defaults of the [runbook](RUNBOOK.md). In the guest's SSH shell
the real filesystem is under `/rootfs`.

1. **Back up.** Shut the VM down and copy its bundle (on APFS `cp -c` is instant):

   ```bash
   cd <vphone library>
   cp -Rc machines/<vm> backups/<vm>-$(date +%Y%m%d-%H%M)
   ```

2. **Find the firmware in the guest.** Start the VM, then:

   ```bash
   ssh root@192.168.64.10 "find /rootfs/private/preboot -name sep-firmware.img4"
   ```

   Call the directory it prints `$FW`.

3. **Copy it to the Mac and patch it:**

   ```bash
   mkdir -p deploy/diag/sep
   scp root@192.168.64.10:$FW/sep-firmware.img4 deploy/diag/sep/sep-firmware.guest.img4
   python3 deploy/sep_patch_sks.py deploy/diag/sep/sep-firmware.guest.img4 \
       deploy/diag/sep/sep-firmware.guest.FIXED-sks.img4
   ```

   The script prints the payload hashes. After the fix the payload SHA-256 is
   `bd4987574d294f643286873022b2640c4c4ae86c85f562ef031aae6b5bff1f2f`. The hash of the
   whole file differs from machine to machine, because the file carries the manifest
   of your VM: note the one the script prints.

4. **Install it,** keeping the original next to it:

   ```bash
   scp deploy/diag/sep/sep-firmware.guest.FIXED-sks.img4 root@192.168.64.10:$FW/sep-firmware.img4.new
   ssh root@192.168.64.10 "cd $FW && cp -p sep-firmware.img4 sep-firmware.img4.orig \
       && (sha256sum sep-firmware.img4.new || shasum -a 256 sep-firmware.img4.new)"
   ```

   Go on only if the hash is the one from step 3:

   ```bash
   ssh root@192.168.64.10 "cd $FW && mv sep-firmware.img4.new sep-firmware.img4 && sync"
   ```

5. **Reboot the VM** and set a passcode in Settings.

`deploy/diag/` is git-ignored: the firmware copies stay out of the repository.

## After every reboot

Once a passcode is set, the guest boots with its user data volume locked (the console
log shows `disk1s7 apfs is now LOCKED`) and unlocks it when the passcode is entered.
The package environment lives on that volume, so its launch daemons are not running
after a reboot: port 22 and the Frida port stay closed even with the guest at the
Home Screen.

Unlock the guest, then load them through the VM's control socket, which needs neither
SSH nor an API token:

```bash
SOCK=<vphone library>/machines/<vm>/vphone.sock

# 1. where the package environment is (read-only); note "jbroot" in the reply
printf '%s\n' '{"t":"rpc","method":"bootstrap.inspect","params":{}}' | nc -U "$SOCK"

# 2. load its launch daemons
JB=<jbroot from step 1>
printf '%s\n' "{\"t\":\"rpc\",\"method\":\"services.load\",\"params\":{\"paths\":[\"$JB/Library/LaunchDaemons\"]}}" | nc -U "$SOCK"

# 3. check
nc -z -w3 192.168.64.10 22 && echo "ssh OK"
nc -z -w3 192.168.64.10 27042 && echo "frida OK"
```

Step 2 may answer `"ok":false` with `launchd rejected 1 path(s)` naming
`com.apple.atrun.plist` and `Service is disabled`. That one service is disabled on
purpose; the others in the folder are loaded all the same.

If SSH answers and the Frida port does not, `frida-server` is running but bound to the
loopback address: its plist needs `-l 0.0.0.0`, see [runbook 1.4](RUNBOOK.md#14-guest-frida-server).

`bootstrap.inspect` and `services.load` are methods of vphone-cli's guest daemon
(see its `Research/vphoned_http_api.md`). After this, the start order of the
[runbook](RUNBOOK.md) applies as usual.

## Going back

- The guest boots: remove the passcode in Settings first, then

  ```bash
  ssh root@192.168.64.10 "cd $FW && cp -p sep-firmware.img4.orig sep-firmware.img4 && sync"
  ```

  and reboot. Putting the original firmware back while a passcode is set was not tested.
- The guest does not boot: shut it down and put the backup in place of the bundle.

## If it does not work

`deploy/aks_sel15_probe.py` (read-only) prints the return code of the change-secret
call. `sep_patch_sks.py --diag` and `--diag-rc8` build firmware in which that code
names the check that fails; the tables are in the script's help text. Those builds
are for one attempt and a reboot, not for keeping.
