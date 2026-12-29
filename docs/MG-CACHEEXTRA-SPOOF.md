# Spoofing identità via MobileGestalt CacheExtra (userland, no patch binario)

> Presentare in userland l'identità del proprio iPhone 8 Plus (iPhone10,5,
> serial `F2MX5BCNJWLM`, guid `00008015-0015699930F9A02E`) sulla guest vphone-cli,
> **attivo dalla prima `MGCopyAnswer`** e quindi prima che `amsaccountsd` cachi il
> guid per `auth/v1/native`. Risolve il blocco `buyProduct` (`m-allowed=false`)
> senza toccare il boot e senza dipendere dall'iniezione del tweak.

## Perché serve / cosa risolve

Il chip-id della guest è `0xFE01` (identità fissa del SoC virtuale vresearch101,
imposta dall'host Virtualization.framework). Non è
cambiabile nativamente: il patch LLB `/chosen/chip-id` rompe la cryptex ignition
in dyld (risultato negativo documentato). Di conseguenza `libMobileGestalt`
costruisce `UniqueDeviceID` = `sprintf("%08llX-%016llX", chip-id, ECID)` =
`0000FE01-<ecid>`, e `amsaccountsd` legge quel guid e lo mette in `auth/v1/native`.

Il tweak (ElleKit/SystemHook) hooka `MGCopyAnswer*` troppo tardi: `amsaccountsd`
legge e **cacha** il guid all'avvio, prima che l'hook sia iniettato. Serve un
override **attivo dall'istruzione 0**, indipendente dall'iniezione.

## Il meccanismo: CacheExtra

`libMobileGestalt` risolve `MGCopyAnswer(key)` così (timac 2017, riverificato sul
dylib iOS 27.2 della guest):

1. cerca `key` (grezza) nel DB in-memory → se presente ritorna;
2. altrimenti calcola la **key offuscata** e la cerca → se presente ritorna;
3. altrimenti **calcola** la risposta (es. costruisce il guid).

Il DB è popolato da `CacheData` + **`CacheExtra`** del file
`com.apple.MobileGestalt.plist`, indicizzati per key offuscata. Un'entry in
`CacheExtra` viene trovata al **passo 2**, prima del calcolo del passo 3 →
**l'override vince anche per valori calcolati come il guid.**

Offuscamento (verificato contro mappature note e contro le stringhe del dylib):

```
obf(key) = base64( md5( "MGCopyAnswer" + key ) ).rstrip("=")
```

### Proprietà chiave
- **Precoce / injection-independent**: `CacheExtra` è letta al primo
  `MGCopyAnswer`, quindi `amsaccountsd` cacha già il guid giusto.
- **Persistenza ai reboot**: su questa piattaforma `MobileGestaltHelper`
  **rigenera il cache e scarta la `CacheExtra`** al boot. Per renderla permanente
  si blocca il plist come immutabile (`chflags uchg`) dopo la scrittura — vedi la
  sezione "Persistenza ai reboot". (Verificato: con `uchg` l'override sopravvive al reboot.)
- **Sicura per il boot**: è userland, letta DOPO la cryptex ignition (che usa la
  lettura device-tree di dyld, non MG). A differenza del patch LLB, non rompe nulla.
- **Nessun patch binario**: nessuna modifica alla dyld shared cache.

## Path del cache (ordine di precedenza, iOS 27)

1. `/private/var/containers/Shared/SystemGroup/systemgroup.com.apple.mobilegestaltcache/Library/Caches/com.apple.MobileGestalt.plist`  ← **primario** (quello che `amsaccountsd`, girando come `mobile`, legge)
2. `/var/mobile/Library/Caches/com.apple.MobileGestalt.plist`  (fallback)
3. `/var/mobile/Library/Preferences/com.apple.MobileGestalt.plist`  (fallback)

Lo script scrive su tutti quelli esistenti.

## Tabella chiavi (verificata dal dylib)

| MG key | valore iPhone 8 Plus | CacheExtra key (obf) | tipo |
|---|---|---|---|
| `UniqueDeviceID` | `00008015-0015699930F9A02E` | `re6Zb+zwFKJNlkQTUeT+/w` | str — **MVP** |
| `SerialNumber`   | `F2MX5BCNJWLM`              | `VasUgeSzVyHdB27g2XpN0g` | str |
| `ProductType`    | `iPhone10,5`               | `h9jDsbgj7xIVeIQ8S3/X3Q` | str |
| `UniqueChipID`   | `0x0015699930F9A02E`       | `TF31PAB6aO8KAbPyNKSxKA` | int (ECID) |
| `DieId`          | `0x0015699930F9A02E`       | `Z/TJS0IaLyq10dcSvUTGPg` | int |
| `ChipID`         | `0x8015`                   | `566JrJVMlDfnslGpwUzNlQ` | int |
| `HWModelStr`     | `D211AP` *(conferma)*      | `/YYygAofPDbhrwToVsXdeA` | str |
| `ModelNumber`    | *(da confermare)*          | `D0cJ8r7U5zve6uA6QbOiLA` | str |
| `DeviceName` | *(opz.)* `iPhone di Giordano` | `rkqlwPcRHwixY4gapPjanw` | str |
| `UserAssignedDeviceName` | *(opz.)* idem | `ghpAuGJlPoauWijdtPi7sQ` | str |

## Nome dispositivo (`vphone-1337`)

Il nome della guest (`vphone-<id>`, es. `vphone-1337`) **non** sta nella CacheExtra: è
l'hostname/nome dispositivo assegnato da vphone-cli alla creazione della VM, letto da
iOS via `DeviceName` / `UserAssignedDeviceName` (calcolati live). Non incide su
`auth/v1/native` (che usa il guid), ma se vuoi allinearlo lo sovrascrivi con lo stesso
override CacheExtra:

```bash
./deploy/mg_spoof_apply.sh --full \
  --set DeviceName="iPhone di Giordano" --set UserAssignedDeviceName="iPhone di Giordano"
```

Questo cambia solo ciò che riportano i consumatori MG. L'hostname reale della guest
(scutil / preferences) resta `vphone-1337` finché non lo rinomini sul dispositivo.

## Persistenza ai reboot (immutable / chflags uchg)

Al boot `MobileGestaltHelper` rigenera il cache e **scarta** la `CacheExtra`, quindi
l'override da solo non sopravvive. La guest non ha `python3`/`plutil` per riapplicarlo
on-device, ma ha `chflags`: scriviamo l'override (dal Mac) e poi **blocchiamo il plist
immutabile** così l'helper non può rigenerarlo.

`deploy/mg_spoof_apply.sh` lo fa di default (`--lock`): sblocca il file prima di
riscriverlo, applica l'override, riavvia `amsaccountsd`, poi `chflags uchg`. Con
`--no-lock` lascia il file mutabile.

```bash
./deploy/mg_spoof_apply.sh --full          # applica + lock (persistente ai reboot)
# riapplicare in futuro: lo script sblocca da solo prima di riscrivere
# verifica dopo un reboot (deve stampare serial + guid):
gc "tr -cd '[:print:]\n' < <plist> | grep -o -E 'F2MX5BCNJWLM|00008015-0015699930F9A02E' | sort -u"
# undo manuale: chflags nouchg <plist>
```

Verificato: con `uchg` la `CacheExtra` è ancora presente dopo il reboot. Se mai `uchg`
venisse rimosso (helper da root), si sale a `schg` (più ostico da togliere).

### Limite noto: serial/modello in Impostazioni → Info
Sono letti da **lockdownd dal registro IOKit**, non da MobileGestalt (verificato: con
l'override MG persistente, Info mostra ancora i valori della VM). Non incide su
`auth/v1/native` (il guid viene da MG). Allinearlo richiede un **hook su lockdownd/IOKit
via tweak**, non un edit di cache — task separato.

## Uso — `deploy/mg_cacheextra_spoof.py` (solo stdlib)

```bash
python3 mg_cacheextra_spoof.py --list-keys          # tabella key -> obf
python3 mg_cacheextra_spoof.py --mvp                # dry-run: solo il guid
python3 mg_cacheextra_spoof.py --full               # dry-run: identità completa
python3 mg_cacheextra_spoof.py --full --apply       # scrive (backup .bak), poi:
#   killall -9 amsaccountsd      (o reboot) per far rileggere il guid

# dinamico (scegli i valori):
python3 mg_cacheextra_spoof.py \
  --set UniqueDeviceID=00008015-0015699930F9A02E \
  --set SerialNumber=F2MX5BCNJWLM --set ProductType=iPhone10,5 \
  --int UniqueChipID=0x0015699930F9A02E --apply

# da JSON {"UniqueDeviceID":"...","UniqueChipID":6027081183502382,...}
python3 mg_cacheextra_spoof.py --config identity.json --apply
```

### Deploy A — python3 presente sulla guest
```bash
scp deploy/mg_cacheextra_spoof.py root@192.168.64.11:/tmp/     # pw: alpine
gc "python3 /tmp/mg_cacheextra_spoof.py --full --apply && killall -9 amsaccountsd"
```

### Deploy B — niente python3 sulla guest (edita dal Mac, pusha indietro)
Il Mac ha python3; la guest serve solo per `cat`/`tee`/`killall` (universali).
```bash
P=/private/var/containers/Shared/SystemGroup/systemgroup.com.apple.mobilegestaltcache/Library/Caches/com.apple.MobileGestalt.plist
gc "cat '$P' | base64" | base64 -d > /tmp/mg.plist                      # pull
python3 deploy/mg_cacheextra_spoof.py --full --plist /tmp/mg.plist --apply
gc "cat > '$P'" < /tmp/mg.plist                                          # push
gc "killall -9 amsaccountsd"
```
(ripeti per i due path di fallback se esistono).

## Verifica
```bash
# dalla guest, con un processo frida-attachabile (NON amsaccountsd):
gc "frida -U -n <daemon> -e 'MGCopyAnswer = ...'"     # oppure uno strumento MG
# oppure cattura auth/v1/native: il guid nel body deve essere 00008015-...
```
Attesi: `MGCopyAnswer(UniqueDeviceID)` → `00008015-0015699930F9A02E`;
`auth/v1/native` con quel guid; `buyProduct` → valuta `m-allowed`.

## Rapporto con il tweak
Questo override sostituisce la necessità di hookare `MGCopyAnswer*` via tweak per
l'identità. Il tweak resta utile per logiche non-MG; ma il guid, serial, product,
ECID ora arrivano dalla CacheExtra, attivi dal primo accesso e persistenti.

## Ambito
Lavoro sulla PROPRIA identità (iPhone 8 Plus reale dell'utente) sul PROPRIO
account/VM. Nessuna fabbricazione di identità multiple o di terzi.
