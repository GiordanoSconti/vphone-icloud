#!/usr/bin/env bash
# Start the whole bridge stack in sequence and stop it all with one Ctrl-C.
#
# Components (override with COMPONENTS, comma separated; default all four):
#   mint     host Anisette mint bridge           (run_bridge.sh)
#   agent    akd type-1 Anisette agent (iCloud)   (run_agent.sh)   needs mint
#   absinthe Preferences<->phone NAC signer       (absinthe_bridge.sh)
#   store    FairPlay SAP + type-2 Anisette        (fp_sap_bridge.py)  App Store
#
#   COMPONENTS=mint,agent,store ./deploy/run_all.sh
#
# Hosts (env): GUEST_FRIDA (192.168.64.10:27042), PHONE_FRIDA (192.168.0.216:27042),
#              MINT_URL (http://127.0.0.1:6972), STORE_PROCS.
# This launcher never sets SPOOF_*/POC_* (device-identity spoofing); it passes the
# environment through untouched, so by default the phone's real identity is used.
set -uo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
PY="${PYTHON:-/Library/Frameworks/Python.framework/Versions/3.13/bin/python3}"
GUEST="${GUEST_FRIDA:-192.168.64.10:27042}"
PHONE="${PHONE_FRIDA:-192.168.0.216:27042}"
MINT="${MINT_URL:-http://127.0.0.1:6972}"
STORE_PROCS="${STORE_PROCS:-accountsd,appstored,amsengagementd,AppStore}"
COMPONENTS="${COMPONENTS:-mint,agent,store}"
LOGDIR="$ROOT/deploy/diag/run_all"; mkdir -p "$LOGDIR"
PIDS=()
NAMES=()

cleanup() {
  echo; echo "[run_all] stopping…"
  for i in "${!PIDS[@]}"; do
    kill "${PIDS[$i]}" 2>/dev/null && echo "[run_all] stopped ${NAMES[$i]} (pid ${PIDS[$i]})"
  done
  wait 2>/dev/null
  echo "[run_all] done."
}
trap cleanup INT TERM EXIT

LAST_PID=""
start() { # name  logfile  cmd...
  local name="$1" log="$2"; shift 2
  echo "[run_all] starting $name → $log"
  ( "$@" ) >"$log" 2>&1 &
  LAST_PID="$!"
  PIDS+=("$LAST_PID"); NAMES+=("$name")
}

wait_for() { # log  pattern  seconds  name  pid
  local log="$1" pat="$2" secs="$3" name="$4" pid="$5" i=0
  while (( i < secs )); do
    grep -qE "$pat" "$log" 2>/dev/null && { echo "[run_all] $name ready"; return 0; }
    # bail early if the process already died
    kill -0 "$pid" 2>/dev/null || { echo "[run_all] $name exited early — see $log"; return 1; }
    sleep 1; (( i++ ))
  done
  echo "[run_all] $name: ready marker not seen in ${secs}s (continuing; check $log)"
  return 0
}

has() { [[ ",$COMPONENTS," == *",$1,"* ]]; }

echo "[run_all] guest=$GUEST phone=$PHONE components=$COMPONENTS"
echo "[run_all] reminder: keep adid/absd disabled while the agent runs (account-lock risk); one VM at a time; iPhone unlocked."

if has mint; then
  start mint "$LOGDIR/mint.log" "$ROOT/deploy/run_bridge.sh"
  wait_for "$LOGDIR/mint.log" "listening|serving|Started|bridge up|6972" 10 mint "$LAST_PID" || true
fi

if has agent; then
  start agent "$LOGDIR/agent.log" "$ROOT/deploy/run_agent.sh" "$GUEST" "$MINT" "$PHONE"
  wait_for "$LOGDIR/agent.log" "resident agent|hooks installed" 30 agent "$LAST_PID" || true
fi

if has absinthe; then
  start absinthe "$LOGDIR/absinthe.log" "$ROOT/deploy/absinthe_bridge.sh" --guest "$GUEST" --phone "$PHONE"
  wait_for "$LOGDIR/absinthe.log" "bridge|ready|installed" 20 absinthe "$LAST_PID" || true
fi

if has store; then
  start store "$LOGDIR/store.log" "$PY" -u "$ROOT/deploy/fp_sap_bridge.py" \
    --guest "$GUEST" --phone "$PHONE" --processes "$STORE_PROCS"
  wait_for "$LOGDIR/store.log" "bridging|hooks" 30 store "$LAST_PID" || true
fi

echo "[run_all] all components up. Logs in $LOGDIR. Ctrl-C to stop everything."
# surface each component's log live
tail -n +1 -F "$LOGDIR"/*.log 2>/dev/null &
PIDS+=("$!"); NAMES+=("tail")
wait
