#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
mg_cacheextra_spoof.py  --  VPhoneCliAKD

Spoof della device-identity presentata in userland tramite la CacheExtra di
MobileGestalt (com.apple.MobileGestalt.plist), SENZA patch binario.

Perche' funziona
----------------
libMobileGestalt risolve ogni MGCopyAnswer(key) cosi' (cfr. timac 2017, verificato
sul dylib iOS 27.2 della guest):
  1. cerca la key (grezza) nel DB in-memory  -> se c'e', ritorna;
  2. altrimenti calcola la key OFFUSCATA e la cerca nel DB -> se c'e', ritorna;
  3. altrimenti CALCOLA la risposta (es. costruisce il guid "%08llX-%016llX").
Il DB in-memory e' popolato da CacheData + CacheExtra del plist, indicizzati per
key offuscata. Un'entry in CacheExtra viene quindi trovata al passo 2, PRIMA del
calcolo del passo 3 -> l'override vince anche per valori calcolati come il guid.

Offuscamento (verificato: DeviceClass/HWModelStr/RegionInfo/UniqueDeviceID/...):
  obf(key) = base64( md5( "MGCopyAnswer" + key ) ).rstrip("=")

CacheExtra e' preservata da MobileGestaltHelper alla rigenerazione del cache,
quindi l'override sopravvive ai reboot. E' userland e viene letto dopo la cryptex
ignition -> NON tocca il boot (a differenza del patch LLB del chip-id).

Questo risolve il blocco di buyProduct: amsaccountsd costruisce auth/v1/native
leggendo MGCopyAnswerWithError(UniqueDeviceID); con l'override attivo dal primo
MGCopyAnswer, legge il guid dell'iPhone invece del guid 0000FE01 della VM.

Uso tipico (sulla guest, come root):
  # MVP: solo il guid
  python3 mg_cacheextra_spoof.py --mvp --apply
  # Full: tutta l'identita' di default (iPhone 8 Plus)
  python3 mg_cacheextra_spoof.py --full --apply
  # Dinamico: scegli i valori
  python3 mg_cacheextra_spoof.py --set UniqueDeviceID=00008015-0015699930F9A02E \
          --set SerialNumber=F2MX5BCNJWLM --int UniqueChipID=0x0015699930F9A02E --apply
  # Da file JSON {"UniqueDeviceID":"...", "UniqueChipID":6027081183502382, ...}
  python3 mg_cacheextra_spoof.py --config identity.json --apply

Senza --apply fa un dry-run (mostra le entry che scriverebbe). --apply edita i
plist in-place (con backup .bak) su tutti i path noti che esistono.
Dopo l'apply: killall -9 amsaccountsd  (o reboot) per rileggere il guid.
"""
import argparse, base64, hashlib, json, os, plistlib, shutil, sys

# ---- path del cache MobileGestalt (ordine di precedenza su iOS 27) ----
CACHE_PATHS = [
    "/private/var/containers/Shared/SystemGroup/systemgroup.com.apple.mobilegestaltcache/Library/Caches/com.apple.MobileGestalt.plist",
    "/var/mobile/Library/Caches/com.apple.MobileGestalt.plist",
    "/var/mobile/Library/Preferences/com.apple.MobileGestalt.plist",
]

# ---- identita' di default: iPhone 8 Plus (iPhone10,5) reale dell'utente ----
# tipo: "s" = stringa, "i" = intero (CFNumber int64)
DEFAULT_IDENTITY = {
    "UniqueDeviceID": ("00008015-0015699930F9A02E", "s"),  # guid = ChipID(0x8015)-ECID
    "SerialNumber":   ("F2MX5BCNJWLM",              "s"),
    "ProductType":    ("iPhone10,5",                "s"),
    "UniqueChipID":   (0x0015699930F9A02E,          "i"),  # ECID
    "DieId":          (0x0015699930F9A02E,          "i"),
    "ChipID":         (0x8015,                      "i"),
    "HWModelStr":     ("D211AP",                    "s"),   # board iPhone10,5 (conferma)
    # opzionali (riempi se li conosci del tuo device):
    # "ModelNumber":  ("MQ8D2",   "s"),
    # "RegionInfo":   ("TN/A",    "s"),
}
MVP_KEYS = ["UniqueDeviceID"]  # il minimo per sbloccare auth/v1/native

def obf(key: str) -> str:
    return base64.b64encode(hashlib.md5(("MGCopyAnswer" + key).encode()).digest()).decode().rstrip("=")

def parse_int(v):
    v = v.strip()
    return int(v, 16) if v.lower().startswith("0x") else int(v)

def build_identity(args):
    ident = {}
    if args.full:
        ident.update(DEFAULT_IDENTITY)
    elif args.mvp:
        for k in MVP_KEYS:
            ident[k] = DEFAULT_IDENTITY[k]
    if args.config:
        with open(args.config) as f:
            for k, v in json.load(f).items():
                ident[k] = (v, "i" if isinstance(v, int) and not isinstance(v, bool) else "s")
    for pair in (args.set or []):
        k, v = pair.split("=", 1); ident[k] = (v, "s")
    for pair in (args.int or []):
        k, v = pair.split("=", 1); ident[k] = (parse_int(v), "i")
    return ident

def to_value(raw, typ):
    if typ == "i":
        return raw if isinstance(raw, int) else parse_int(str(raw))
    return str(raw)

def apply_to_plist(path, entries, do_write, make_backup=True):
    with open(path, "rb") as f:
        head = f.read(8); f.seek(0); data = plistlib.load(f)
    fmt = plistlib.FMT_BINARY if head.startswith(b"bplist") else plistlib.FMT_XML
    ce = data.get("CacheExtra")
    if not isinstance(ce, dict):
        ce = {}; data["CacheExtra"] = ce
    changed = []
    for key, (raw, typ) in entries.items():
        ok = obf(key); val = to_value(raw, typ)
        old = ce.get(ok, "<none>")
        if ce.get(ok) != val:
            changed.append((key, ok, old, val)); ce[ok] = val
    if do_write and changed:
        if make_backup and not os.path.exists(path + ".bak"):
            shutil.copy2(path, path + ".bak")
        with open(path, "wb") as f:
            plistlib.dump(data, f, fmt=fmt)
    return fmt, changed

def main():
    ap = argparse.ArgumentParser(description="Spoof device-identity via MobileGestalt CacheExtra")
    ap.add_argument("--mvp", action="store_true", help="solo UniqueDeviceID (guid)")
    ap.add_argument("--full", action="store_true", help="tutta l'identita' di default")
    ap.add_argument("--set", action="append", metavar="KEY=STR", help="override stringa (ripetibile)")
    ap.add_argument("--int", action="append", metavar="KEY=NUM", help="override intero/hex (ripetibile)")
    ap.add_argument("--config", metavar="JSON", help="file JSON {key: value}")
    ap.add_argument("--plist", action="append", help="path plist (default: i 3 path noti esistenti)")
    ap.add_argument("--apply", action="store_true", help="scrive davvero (default: dry-run)")
    ap.add_argument("--no-backup", action="store_true")
    ap.add_argument("--list-keys", action="store_true", help="stampa la tabella key->obf e esce")
    args = ap.parse_args()

    if args.list_keys:
        for k in DEFAULT_IDENTITY: print(f"{k:16} {obf(k)}")
        return
    entries = build_identity(args)
    if not entries:
        ap.error("niente da fare: usa --mvp / --full / --set / --int / --config")

    print("Entry da applicare (MG key -> CacheExtra key = valore):")
    for k, (raw, typ) in entries.items():
        v = to_value(raw, typ)
        print(f"  {k:16} {obf(k)} = {v!r}" + ("  [int]" if typ == "i" else ""))
    print()

    paths = args.plist or [p for p in CACHE_PATHS if os.path.exists(p)]
    if not paths:
        print("NESSUN plist cache trovato. Specifica --plist, o esegui sulla guest.", file=sys.stderr)
        print("Path attesi:"); [print("   ", p) for p in CACHE_PATHS]
        sys.exit(2)

    for p in paths:
        if not os.path.exists(p):
            print(f"[skip] non esiste: {p}"); continue
        fmt, changed = apply_to_plist(p, entries, args.apply, not args.no_backup)
        tag = "bin" if fmt == plistlib.FMT_BINARY else "xml"
        mode = "SCRITTO" if (args.apply and changed) else ("dry-run" if changed else "gia' a posto")
        print(f"[{tag}] {p}  ({mode})")
        for key, ok, old, new in changed:
            print(f"      {key}: {old!r} -> {new!r}")
    if not args.apply:
        print("\n(dry-run. aggiungi --apply per scrivere, poi: killall -9 amsaccountsd)")
    else:
        print("\nFatto. Ora: killall -9 amsaccountsd  (o reboot) per far rileggere il guid.")

if __name__ == "__main__":
    main()
