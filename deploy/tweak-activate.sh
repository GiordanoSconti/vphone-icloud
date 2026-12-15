#!/bin/sh
# vphone-tweak-activate: re-arm AnisetteRemote tweak injection after boot.
#
# The runtime switches that make the in-guest tweak load into akd/accountsd are
# lost at every reboot (see docs/TXM-UPDATE.md "Starting the guest with tweaks
# on"): the global DYLD_INSERT_LIBRARIES / VPHONE_JB_ROOT and the marker file
# <jbroot>/.tweak-daemons. This daemon puts them back automatically.
#
# On a passcode guest akd starts before the data volume (and the jbroot) is
# unlocked, so we poll until the jbroot is visible, then arm the marker and
# kickstart the auth daemons so they respawn with the loader.
LOG=/var/mobile/Library/Caches/vphone-tweak-activate.log
SYSTEMHOOK=/usr/lib/SystemHook-vphone.dylib

echo "$(date) vphone-tweak-activate: start" >> "$LOG" 2>/dev/null

# SystemHook path is fixed and can be set immediately; akd carries it as a weak
# load command too, but daemons the hooks miss rely on this global.
launchctl setenv DYLD_INSERT_LIBRARIES "$SYSTEMHOOK"

i=0
while [ "$i" -lt 150 ]; do
    JB=$(ls -d /private/var/containers/Bundle/Application/.jbroot-* 2>/dev/null | head -1)
    if [ -n "$JB" ] && [ -d "$JB/usr/lib" ]; then
        launchctl setenv VPHONE_JB_ROOT "$JB"
        touch "$JB/.tweak-daemons" 2>/dev/null
        launchctl kickstart -k user/foreground/com.apple.akd 2>/dev/null
        launchctl kickstart -k user/foreground/com.apple.accountsd 2>/dev/null
        echo "$(date) vphone-tweak-activate: armed JB=$JB (marker + kickstart akd/accountsd)" >> "$LOG" 2>/dev/null
        exit 0
    fi
    i=$((i + 1))
    sleep 2
done

echo "$(date) vphone-tweak-activate: timeout waiting for jbroot unlock" >> "$LOG" 2>/dev/null
exit 0
