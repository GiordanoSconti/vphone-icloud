#!/usr/bin/env bash
# Read-only probe of the guest's RootHide/ElleKit bootstrap, to drive the
# trust-cache (point 1) and systemhook exclusion (point 3) work. Changes nothing.
# Usage: ./deploy/jb_env_probe.sh <guest-ip> [ssh-port=22]
set -euo pipefail
GUEST_IP="${1:-}"
SSH_PORT="${2:-22}"
if [[ -z "$GUEST_IP" ]]; then echo "usage: $0 <guest-ip> [ssh-port=22]" >&2; exit 1; fi
SSH=(sshpass -p alpine ssh -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -p "$SSH_PORT")

"${SSH[@]}" "root@$GUEST_IP" "bash -s" <<'REMOTE'
set +e
echo "=== /var/jb root ==="
ls -la /var/jb/ 2>/dev/null | head -30
echo; echo "=== version markers ==="
for f in /var/jb/.installed_dopamine /var/jb/.bootstrapped /var/jb/basebin/.version \
         /var/jb/.jbroot /var/jb/.thebootstrapper; do
  [ -e "$f" ] && { echo "--- $f ---"; cat "$f" 2>/dev/null; echo; }
done
echo; echo "=== basebin (systemhook, launchdhook, jbctl, trust cache) ==="
ls -la /var/jb/basebin/ 2>/dev/null
echo; echo "=== jbctl help/subcommands ==="
/var/jb/basebin/jbctl 2>&1 | head -50
/var/jb/basebin/jbctl help 2>&1 | head -50
echo; echo "=== ElleKit / injector / package versions ==="
ls -la /var/jb/usr/lib/ 2>/dev/null | grep -iE "ellekit|substrate|hooker|tweakinject|systemhook"
dpkg-query -W -f='${Package} ${Version}\n' 2>/dev/null | grep -iE "ellekit|dopamine|roothide|bootstrap|substrate|procursus"
echo; echo "=== tweak inject dir ==="
for d in /usr/lib/TweakInject /var/jb/usr/lib/TweakInject /var/jb/Library/MobileSubstrate/DynamicLibraries; do
  [ -d "$d" ] && { echo "--- $d ---"; ls -la "$d" 2>/dev/null; }
done
echo; echo "=== trust cache files / tools ==="
ls -la /var/jb/basebin/*.tc /var/jb/basebin/*trustcache* 2>/dev/null
for t in trustcache jbctl rebuildtrustcache; do command -v "$t" >/dev/null 2>&1 && echo "tool: $(command -v $t)"; done
echo; echo "=== existing systemhook exclusion config (if any) ==="
for f in /var/jb/basebin/systemhook.exclusions /var/jb/etc/roothide/* \
         /var/jb/etc/ellekit/* /var/jb/basebin/.systemhook*; do
  [ -e "$f" ] && { echo "--- $f ---"; cat "$f" 2>/dev/null; echo; }
done
echo; echo "=== akd / mobiletimerd code-signing flags (csops) ==="
for p in akd mobiletimerd; do pid=$(pgrep -x "$p" | head -1); [ -n "$pid" ] && echo "$p pid=$pid"; done
REMOTE
