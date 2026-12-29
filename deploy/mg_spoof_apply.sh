#!/usr/bin/env bash
# mg_spoof_apply.sh -- VPhoneCliAKD  (eseguire SUL MAC)
#
# Deploy B: edita la CacheExtra di MobileGestalt sulla guest senza python3 sulla
# guest. Scopre il plist (prova /rootfs poi diretto), lo porta sul Mac, applica
# gli override con mg_cacheextra_spoof.py, lo ripusha e riavvia amsaccountsd.
# Backup locale in ./mg-backups/<data-ora>/.
#
# Opzioni SSH = identiche alla funzione `gc` (pubkey/agent + fallback sshpass).
# Poche connessioni + retry con pausa (le riconnessioni rapide alla guest a volte
# falliscono l'auth / MaxAuthTries).
#
# Uso:
#   ./mg_spoof_apply.sh            # --full (identita' iPhone 8 Plus)
#   ./mg_spoof_apply.sh --mvp      # solo il guid
#   ./mg_spoof_apply.sh --set K=V --int K=0x.. ...
#   --lock (default): rende il plist immutabile (chflags uchg) -> sopravvive ai reboot
#   --no-lock: lo lascia mutabile. Il tool sblocca sempre prima di riscrivere.
# Override: HOST=<ip>  SSH="<comando ssh>"  ROOTFS=<prefisso>|vuoto
set -euo pipefail

HOST="${HOST:-192.168.64.11}"
SSH="${SSH:-sshpass -p alpine ssh -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null}"
DEST="root@$HOST"
HERE="$(cd "$(dirname "$0")" && pwd)"
PYS="$HERE/mg_cacheextra_spoof.py"
TMP="$(mktemp -d)"; BK="$HERE/mg-backups/$(date +%Y%m%d-%H%M%S)"; mkdir -p "$BK"
trap 'rm -rf "$TMP"' EXIT

# estrai --lock/--no-lock (default: lock ON = persistenza via chflags uchg)
LOCK=1; ARGS=()
for a in "$@"; do
  case "$a" in
    --lock) LOCK=1 ;;
    --no-lock) LOCK=0 ;;
    *) ARGS+=("$a") ;;
  esac
done
[ ${#ARGS[@]} -eq 0 ] && ARGS=(--full)
if [ -n "${ROOTFS+x}" ]; then PREFIXES=("$ROOTFS"); else PREFIXES=("/rootfs" ""); fi
BASES=(
 "/private/var/containers/Shared/SystemGroup/systemgroup.com.apple.mobilegestaltcache/Library/Caches/com.apple.MobileGestalt.plist"
 "/var/containers/Shared/SystemGroup/systemgroup.com.apple.mobilegestaltcache/Library/Caches/com.apple.MobileGestalt.plist"
 "/var/mobile/Library/Caches/com.apple.MobileGestalt.plist"
 "/var/mobile/Library/Preferences/com.apple.MobileGestalt.plist"
)

command -v python3 >/dev/null || { echo "python3 non trovato sul Mac" >&2; exit 1; }
[ -f "$PYS" ] || { echo "manca $PYS" >&2; exit 1; }
echo ">> host: $DEST"

# run generico con retry (per comandi a output piccolo / cattura in \$())
run() { local n=0; until $SSH "$DEST" "$@"; do n=$((n+1)); [ "$n" -ge 4 ] && return 1; echo "  (ssh retry $n...)" >&2; sleep 2; done; }
# pull/push a prova di retry (riaprono il file ad ogni tentativo -> niente troncamenti)
pull() { local n=0; until $SSH "$DEST" "cat '$1'" > "$2.try"; do n=$((n+1)); [ "$n" -ge 4 ] && return 1; echo "  (pull retry $n...)" >&2; sleep 2; done; mv "$2.try" "$2"; }
push() { local n=0; until $SSH "$DEST" "cat > '$1'; killall -9 amsaccountsd 2>/dev/null; true" < "$2"; do n=$((n+1)); [ "$n" -ge 4 ] && return 1; echo "  (push retry $n...)" >&2; sleep 2; done; }
# lock/unlock del plist come immutabile (chflags dal bootstrap: /usr/bin o /var/jb/usr/bin)
unlock() { run "CHF=\$(command -v chflags || echo /var/jb/usr/bin/chflags); \$CHF nouchg '$1' 2>/dev/null; true"; }
lock()   { run "CHF=\$(command -v chflags || echo /var/jb/usr/bin/chflags); \$CHF uchg '$1' 2>/dev/null && echo '[locked] uchg attivo' || echo '[warn] chflags uchg fallito'"; }

# 1) scoperta in UNA connessione: primo path esistente
cand=""
for pre in "${PREFIXES[@]}"; do for b in "${BASES[@]}"; do cand="$cand '$pre$b'"; done; done
P="$(run "for p in $cand; do [ -f \"\$p\" ] && { echo \"\$p\"; break; }; done" | head -1 || true)"
if [ -z "${P:-}" ]; then
  echo "Nessun plist MobileGestalt trovato. Provo un find sulla guest:"
  run "find /rootfs/private/var /rootfs/var /private/var /var -name com.apple.MobileGestalt.plist 2>/dev/null" || true
  echo "Se compare un path, rilancia con:  ROOTFS= ... oppure passa --plist"
  exit 2
fi
echo "[trovato] $P"
echo "[unlock] sblocco pre-edit (se era locked)"; unlock "$P"

# 2) pull + backup
pull "$P" "$TMP/mg.plist" || { echo "pull fallito" >&2; exit 3; }
cp "$TMP/mg.plist" "$BK/mg.plist"; echo "[backup] $BK/mg.plist ($(wc -c < "$TMP/mg.plist") byte)"

# 3) edit locale
python3 "$PYS" "${ARGS[@]}" --plist "$TMP/mg.plist" --apply --no-backup

# 4) push + restart amsaccountsd in UNA connessione
echo "[push] $P  (+ killall -9 amsaccountsd)"
push "$P" "$TMP/mg.plist" || { echo "push fallito" >&2; exit 4; }

if [ "$LOCK" = 1 ]; then echo "[lock] rendo il plist immutabile (persistenza ai reboot)"; lock "$P"; fi
echo "OK. Backup originale in: $BK"
echo "Verifica: scarica un'app gratis e controlla il guid in auth/v1/native (atteso 00008015-...)."
