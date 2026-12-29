#!/usr/bin/env bash
# mg_spoof_apply.sh -- VPhoneCliAKD  (eseguire SUL MAC)
#
# Deploy B: edita la CacheExtra di MobileGestalt sulla guest senza richiedere
# python3 sulla guest. Per ogni path noto: pull -> edit sul Mac -> push indietro,
# poi riavvia amsaccountsd. Backup locali timestampati in ./mg-backups/.
#
# I flag identita' sono pass-through verso mg_cacheextra_spoof.py:
#   ./mg_spoof_apply.sh                 # default: --full (identita' iPhone 8 Plus)
#   ./mg_spoof_apply.sh --mvp           # solo il guid
#   ./mg_spoof_apply.sh --set ProductType=iPhone10,5 --int ChipID=0x8015
#
# Config via env (default per questo progetto):
#   HOST=192.168.64.11   SSH="sshpass -p alpine ssh -o StrictHostKeyChecking=no"
# Se hai gia' una chiave SSH o un alias, esporta SSH="ssh tuo-host" e HOST="".
set -euo pipefail

HOST="${HOST:-192.168.64.11}"
SSH="${SSH:-sshpass -p alpine ssh -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null}"
DEST="${HOST:+root@$HOST}"; DEST="${DEST:-root@127.0.0.1}"
HERE="$(cd "$(dirname "$0")" && pwd)"
PYS="$HERE/mg_cacheextra_spoof.py"
TMP="$(mktemp -d)"; BK="$HERE/mg-backups/$(date +%Y%m%d-%H%M%S)"; mkdir -p "$BK"
trap 'rm -rf "$TMP"' EXIT

# nessun -t: pipe binario pulito (niente mangling CRLF)
run(){ $SSH "$DEST" "$@"; }

ARGS=("$@"); [ ${#ARGS[@]} -eq 0 ] && ARGS=(--full)

PATHS=(
 "/private/var/containers/Shared/SystemGroup/systemgroup.com.apple.mobilegestaltcache/Library/Caches/com.apple.MobileGestalt.plist"
 "/var/mobile/Library/Caches/com.apple.MobileGestalt.plist"
 "/var/mobile/Library/Preferences/com.apple.MobileGestalt.plist"
)

command -v python3 >/dev/null || { echo "python3 non trovato sul Mac" >&2; exit 1; }
[ -f "$PYS" ] || { echo "manca $PYS" >&2; exit 1; }

echo ">> host: $DEST"
applied=0
for P in "${PATHS[@]}"; do
  if ! run "[ -f '$P' ]" 2>/dev/null; then
    echo "[skip] assente: $P"; continue
  fi
  safe=$(echo "$P" | tr '/' '_')
  echo "[pull] $P"
  run "cat '$P'" > "$TMP/$safe" || { echo "  pull fallito, skip"; continue; }
  cp "$TMP/$safe" "$BK/$safe"                       # backup Mac
  python3 "$PYS" "${ARGS[@]}" --plist "$TMP/$safe" --apply --no-backup
  echo "[push] $P"
  run "cat > '$P'" < "$TMP/$safe"
  applied=$((applied+1))
done

if [ "$applied" -gt 0 ]; then
  echo "[restart] killall -9 amsaccountsd"
  run "killall -9 amsaccountsd" 2>/dev/null || true
  echo "OK: aggiornati $applied plist. Backup in $BK"
  echo "Verifica: cattura auth/v1/native, il guid nel body deve essere 00008015-..."
else
  echo "Nessun plist trovato/aggiornato."
fi
