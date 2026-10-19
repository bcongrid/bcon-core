#!/usr/bin/env python3
"""Referenz fuer test/test_pinnwand (Siegel und deterministischer Event-Bau, pinnwand_nostr.h), unabhaengig vom
C++-Code: NIP-01-Serialisierung und BIP-340 nach dem Referenzcode der BIP (reines Python, keine Bibliothek).
  python tools/pinnwand_ref.py
Gibt pubkey, ursprung, Event-ID und Signatur (aux = 32 Null-Bytes, deterministisch) fuer die Testfaelle aus."""
import hashlib

# ── BIP-340 (Referenzimplementierung, gekuerzt) ──
p = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
n = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
G = (0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
     0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8)


def tagged_hash(tag, msg):
    t = hashlib.sha256(tag.encode()).digest()
    return hashlib.sha256(t + t + msg).digest()


def point_add(P1, P2):
    if P1 is None:
        return P2
    if P2 is None:
        return P1
    if P1[0] == P2[0] and P1[1] != P2[1]:
        return None
    if P1 == P2:
        lam = (3 * P1[0] * P1[0] * pow(2 * P1[1], p - 2, p)) % p
    else:
        lam = ((P2[1] - P1[1]) * pow(P2[0] - P1[0], p - 2, p)) % p
    x3 = (lam * lam - P1[0] - P2[0]) % p
    return (x3, (lam * (P1[0] - x3) - P1[1]) % p)


def point_mul(P, k):
    R = None
    for i in range(256):
        if (k >> i) & 1:
            R = point_add(R, P)
        P = point_add(P, P)
    return R


def b32(x):
    return x.to_bytes(32, "big")


def i32(b):
    return int.from_bytes(b, "big")


def xor(a, b):
    return bytes(x ^ y for x, y in zip(a, b))


def pubkey(sk):
    return b32(point_mul(G, i32(sk))[0])


def sign(sk, msg, aux):
    d0 = i32(sk)
    P = point_mul(G, d0)
    d = d0 if P[1] % 2 == 0 else n - d0
    t = xor(b32(d), tagged_hash("BIP0340/aux", aux))
    k0 = i32(tagged_hash("BIP0340/nonce", t + b32(P[0]) + msg)) % n
    R = point_mul(G, k0)
    k = k0 if R[1] % 2 == 0 else n - k0
    e = i32(tagged_hash("BIP0340/challenge", b32(R[0]) + b32(P[0]) + msg)) % n
    return b32(R[0]) + b32((k + e * d) % n)


# ── NIP-01 ──
def esc(s):
    m = {'"': '\\"', '\\': '\\\\', '\n': '\\n', '\r': '\\r', '\t': '\\t', '\b': '\\b', '\f': '\\f'}
    return '"' + ''.join(m.get(c, c) for c in s) + '"'


def ident(pk_hex, created_at, kind, tags, content):
    t = ",".join("[" + ",".join(esc(w) for w in tag) + "]" for tag in tags)
    ser = '[0,"%s",%d,%d,[%s],%s]' % (pk_hex, created_at, kind, t, esc(content))
    return hashlib.sha256(ser.encode("utf-8")).digest()


sk = bytes(range(1, 33))
pk = pubkey(sk)
urs = pk[:6].hex()
print("pubkey  ", pk.hex())
print("ursprung", urs)
aux = bytes(32)

# Fall E: Eintrag suche + unterkunft, Ziel DE 1011 (PLZ 10115 -> PLZ4 1011), nr 13, created_at 1792000000,
# ablauf = created_at + 336 h, hash 01020304, Name „Jürgen“, Text „2 Betten für heute Nacht“
ca = 1792000000
ab = ca + 336 * 3600
tags = [["absicht", "suche"], ["sachgebiet", "unterkunft"], ["L", "bcon.plz"],
        ["l", "DE", "bcon.plz"], ["l", "DE1", "bcon.plz"], ["l", "DE10", "bcon.plz"], ["l", "DE101", "bcon.plz"],
        ["l", "DE1011", "bcon.plz"], ["expiration", str(ab)], ["ursprung", urs, "13"], ["hash", "01020304"],
        ["name", "Jürgen"]]
i = ident(pk.hex(), ca, 4434, tags, "2 Betten für heute Nacht")
print("E id    ", i.hex())
print("E sig   ", sign(sk, i, aux).hex())

e_id = i.hex()  # ID von Fall E (Bezug fuer F)

# Fall V: Vermisst ohne Ziel, ohne Hash, ohne Name, Ablauf 7 Tage (Pflicht), Text mit Anfuehrungszeichen
tags = [["absicht", "vermisst"], ["expiration", str(ca + 168 * 3600)], ["ursprung", urs, "2"]]
i = ident(pk.hex(), ca, 4432, tags, 'Bert "Test" | gesehen\nam Markt')
print("V id    ", i.hex())
print("V sig   ", sign(sk, i, aux).hex())

# Fall F: Folge erledigt zu Eintrag 13, von (ursprung, 14), geheimnis 0908070605040302
tags = [["e", e_id], ["ursprung", urs, "13"], ["stand", "erledigt"], ["geheimnis", "0908070605040302"], ["von", urs, "14"]]
i = ident(pk.hex(), ca + 60, 4435, tags, "")
print("F id    ", i.hex())
print("F sig   ", sign(sk, i, aux).hex())

# Fall C: Check-in „hilfe“, PLZ 01067 (fuehrende Null), nr 7, Name „Anna“, Ablauf 7 Tage
# d verlustfrei je Check-in (die Box signiert alle Check-ins mit ihrem Schluessel): "<plz5>-<ursprung>-<nr>"
tags = [["d", "01067-" + urs + "-7"], ["status", "hilfe"], ["ursprung", urs, "7"], ["expiration", str(ca + 168 * 3600)]]
i = ident(pk.hex(), ca, 34431, tags, "Anna")
print("C id    ", i.hex())
print("C sig   ", sign(sk, i, aux).hex())
