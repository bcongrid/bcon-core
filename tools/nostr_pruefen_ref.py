#!/usr/bin/env python3
"""Referenz-Ereignisse fuer test/test_nostr_event (nostr_event_pruefen): NIP-01-ID und BIP-340-Signatur in reinem
Python, unabhaengig vom C++-Code (Schnorr nach der BIP-340-Referenzbeschreibung, Hilfszufall = 32 Nullbytes).
Ausgegeben wird JSON so, wie fremde Relays es liefern koennen: andere Schluesselreihenfolge, Leerzeichen, \\u-Escapes.
  python tools/nostr_pruefen_ref.py      -> C-Zeichenketten fuer den Test
"""
import hashlib
import json

P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
G = (0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
     0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8)


def add(a, b):
    if a is None:
        return b
    if b is None:
        return a
    if a[0] == b[0] and a[1] != b[1]:
        return None
    if a == b:
        lam = 3 * a[0] * a[0] * pow(2 * a[1], P - 2, P) % P
    else:
        lam = (b[1] - a[1]) * pow(b[0] - a[0], P - 2, P) % P
    x = (lam * lam - a[0] - b[0]) % P
    return x, (lam * (a[0] - x) - a[1]) % P


def mul(pt, k):
    r = None
    while k:
        if k & 1:
            r = add(r, pt)
        pt = add(pt, pt)
        k >>= 1
    return r


def th(tag, *d):
    t = hashlib.sha256(tag.encode()).digest()
    return hashlib.sha256(t + t + b"".join(d)).digest()


def b32(x):
    return x.to_bytes(32, "big")


def pub(sk):
    return b32(mul(G, int.from_bytes(sk, "big"))[0])


def sign(msg, sk, aux=bytes(32)):
    d0 = int.from_bytes(sk, "big")
    pt = mul(G, d0)
    d = d0 if pt[1] % 2 == 0 else N - d0
    t = b32(d ^ int.from_bytes(th("BIP0340/aux", aux), "big"))
    k0 = int.from_bytes(th("BIP0340/nonce", t, b32(pt[0]), msg), "big") % N
    r = mul(G, k0)
    k = k0 if r[1] % 2 == 0 else N - k0
    e = int.from_bytes(th("BIP0340/challenge", b32(r[0]), b32(pt[0]), msg), "big") % N
    return b32(r[0]) + b32((k + e * d) % N)


def ereignis(sk, t, kind, tags, content):
    pk = pub(sk).hex()
    roh = json.dumps([0, pk, t, kind, tags, content], separators=(",", ":"), ensure_ascii=False)
    eid = hashlib.sha256(roh.encode("utf-8")).digest()
    return {"sig": sign(eid, sk).hex(), "content": content, "tags": tags, "kind": kind,
            "created_at": t, "pubkey": pk, "id": eid.hex()}


def c(s):
    return '"' + s.replace("\\", "\\\\").replace('"', '\\"') + '"'


sk = bytes(range(1, 33))
a = ereignis(sk, 1796300000, 4270,
             [["t", "typorf"], ["t", "typorf-cb"], ["zeilen", "14"], ["tempo", "Feld-Hell 245 (2,5 Z/s)"],
              ["empfaenger", "JN58td"], ["alt", "Grüße \"Welt\" \\ ok"]],
             "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=")
b = ereignis(bytes(range(40, 72)), 1796300100, 4271, [["e", a["id"]], ["t", "typorf"]], "CQ CQ DE N0CALL äöü €\n😀")
print("// erzeugt von tools/nostr_pruefen_ref.py")
for name, ev in (("kEreignisA", a), ("kEreignisB", b)):
    print("static const char* %s =\n    %s;" % (name, c(json.dumps(ev, ensure_ascii=True))))
print("static const char* kIdA = %s;" % c(a["id"]))
print("static const char* kPkA = %s;" % c(a["pubkey"]))
print("static const char* kIdB = %s;" % c(b["id"]))
