# Pruefwerte fuer den Gruppenschluessel der bcon-app (nostr/netz.js gruppeSchluessel), unabhaengig von WebCrypto:
#   ck = PBKDF2-HMAC-SHA256(NFC(passwort), salz "bcon-gruppe1", 200000 Runden, 32 B)
#   kennung = hex(SHA-256("bcon-gruppe-kennung" || ck)[0..8])
# Aufruf: python tools/gruppe_ref.py > test/test_gruppe/gruppe.vectors.json
import hashlib, json, unicodedata

FAELLE = [
    ("Der Kater sitzt auf dem Dach", "Beispiel aus test_netz_gruppe.mjs"),
    ("der Kater sitzt auf dem Dach", "Grossschreibung zaehlt"),
    ("Grüße aus 10115", "Umlaut zusammengesetzt (NFC)"),
    ("Grüße aus 10115", "Umlaut zerlegt (NFD) -> gleich wie NFC"),
    ("x", "kurz"),
]
out = []
for pw, was in FAELLE:
    nfc = unicodedata.normalize("NFC", pw).encode("utf-8")
    ck = hashlib.pbkdf2_hmac("sha256", nfc, b"bcon-gruppe1", 200000, 32)
    kennung = hashlib.sha256(b"bcon-gruppe-kennung" + ck).digest()[:8].hex()
    out.append({"was": was, "passwort_hex": pw.encode("utf-8").hex(), "nfc_hex": nfc.hex(), "ck": ck.hex(), "kennung": kennung})
print(json.dumps({"salz": "bcon-gruppe1", "runden": 200000, "faelle": out}, ensure_ascii=False, indent=1))
