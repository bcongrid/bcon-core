#!/usr/bin/env python3
"""Referenz-IDs fuer test/test_nostr_event: kanonische Form nach NIP-01, unabhaengig vom C++-Code gerechnet.
  python tools/nostr_event_ref.py
Maskiert wird wie NIP-01 vorschreibt: nur " \\ \\n \\r \\t \\b \\f, alles andere (UTF-8, andere Steuerzeichen) roh."""
import hashlib


def esc(s):
    m = {'"': '\\"', '\\': '\\\\', '\n': '\\n', '\r': '\\r', '\t': '\\t', '\b': '\\b', '\f': '\\f'}
    return '"' + ''.join(m.get(c, c) for c in s) + '"'


def ident(pk_hex, created_at, kind, tags, content):
    t = ",".join("[" + ",".join(esc(w) for w in tag) + "]" for tag in tags)
    ser = '[0,"%s",%d,%d,[%s],%s]' % (pk_hex, created_at, kind, t, esc(content))
    return hashlib.sha256(ser.encode("utf-8")).hexdigest()


pk = bytes(range(1, 33)).hex()
print("A", ident(pk, 1700000000, 4430,
                 [["L", "bcon.plz"], ["l", "DE10115", "bcon.plz"], ["expiration", "1702592000"], ["n"]],
                 'Anna "sicher"\n\\ äöü \t\x01 Ende'))
print("B", ident(pk, 0, 1, [], ""))
