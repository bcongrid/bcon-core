#!/usr/bin/env python3
"""Alle Kern-Tests am PC (Windows, MSVC + AddressSanitizer) auf einmal – ohne Quellen von Hand aufzuzaehlen.

Die noetigen Quellen leitet das Skript aus den #include-Zeilen ab: Header -> gleichnamige .cpp/.c, rekursiv,
dazu libsecp256k1, wenn krypto/schnorr gebraucht wird, und FlashDB (Dateimodus), wenn daten/store gebraucht wird.
Gebaut und gestartet wird ueber tools/msvc_test.bat (Unity unter .pio/libdeps/native/Unity).

  python tools/alle_tests.py                 # alle
  python tools/alle_tests.py ws relay_kunde  # nur diese (ohne "test_")
  python tools/alle_tests.py --quellen ws    # nur anzeigen, welche Quellen ein Test bekommt
Rueckgabe 0 nur, wenn alle bestanden.
"""
import os
import re
import subprocess
import sys

WURZEL = os.path.normpath(os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
SRC = os.path.join(WURZEL, "src")
TEST = os.path.join(WURZEL, "test")
INC = re.compile(r'^\s*#\s*include\s*[<"]([^>"]+)[>"]', re.M)
SECP = ["secp256k1/src/secp256k1.c", "secp256k1/src/precomputed_ecmult.c", "secp256k1/src/precomputed_ecmult_gen.c"]
FLASHDB = ["flashdb/fdb.c", "flashdb/fdb_kvdb.c", "flashdb/fdb_tsdb.c", "flashdb/fdb_file.c", "flashdb/fdb_utils.c"]
# Unter MSVC nicht baubar/sinnvoll – wird als "uebersprungen" gemeldet, nicht als Fehler
NUR_POSIX = {"test_time": "systime nutzt setenv/POSIX-TZ (Sommerzeitregel M3.5.0); laeuft am Geraet (newlib) und in WSL"}


def aufloesen(name, von):
    for basis in (os.path.dirname(von), SRC):
        p = os.path.normpath(os.path.join(basis, name))
        if os.path.isfile(p) and p.startswith(SRC):
            return p
    return None


def quellen(test):
    start = os.path.join(TEST, test, "test_main.cpp")
    offen, gesehen, src = [start], set(), []
    while offen:
        f = offen.pop()
        if f in gesehen:
            continue
        gesehen.add(f)
        try:
            text = open(f, encoding="utf-8", errors="ignore").read()
        except OSError:
            continue
        for name in INC.findall(text):
            h = aufloesen(name, f)
            if not h or "secp256k1" in h or "flashdb" in h.replace("\\", "/").split("/src/")[-1].split("/")[0]:
                continue
            offen.append(h)
            stamm = os.path.splitext(h)[0]
            for end in (".cpp", ".c"):
                if os.path.isfile(stamm + end) and stamm + end not in gesehen:
                    offen.append(stamm + end)
                    src.append(stamm + end)
    rel = sorted({os.path.relpath(s, SRC) for s in src})
    if any(r.replace("\\", "/").endswith("krypto/schnorr.cpp") for r in rel):
        rel += SECP
    if any(r.replace("\\", "/").endswith("daten/store.cpp") for r in rel):
        rel += FLASHDB
    return [r.replace("/", "\\") for r in rel]


def main():
    args = [a for a in sys.argv[1:] if not a.startswith("--")]
    tests = ["test_" + a if not a.startswith("test_") else a for a in args] or sorted(
        d for d in os.listdir(TEST) if d.startswith("test_") and os.path.isfile(os.path.join(TEST, d, "test_main.cpp")))
    if "--quellen" in sys.argv:
        for t in tests:
            print(t, " ".join(quellen(t)))
        return 0
    erg = []
    for t in tests:
        if t in NUR_POSIX and os.name == "nt":
            print("%-6s %-20s %s" % ("--", t, "uebersprungen: " + NUR_POSIX[t]), flush=True)
            continue
        q = quellen(t)
        r = subprocess.run(["cmd", "/c", os.path.join(WURZEL, "tools", "msvc_test.bat"), t, *q],
                           capture_output=True, text=True, encoding="utf-8", errors="replace")
        aus = r.stdout + r.stderr
        m = re.search(r"(\d+) Tests (\d+) Failures (\d+) Ignored", aus)
        m2 = re.search(r"(\d+)/(\d+) bestanden", aus)          # Tests ohne Unity (z. B. zeitdienst)
        if m:
            n, f = int(m.group(1)), int(m.group(2))
            erg.append((t, f == 0 and r.returncode == 0, "%d/%d" % (n - f, n)))
        elif m2:
            g, n = int(m2.group(1)), int(m2.group(2))
            erg.append((t, g == n and r.returncode == 0, "%d/%d" % (g, n)))
        else:
            fehler = [z for z in aus.splitlines() if " error " in z or "error LNK" in z or "fatal error" in z][:2]
            erg.append((t, False, "Bau: " + (" | ".join(fehler)[:150] or "kein Ergebnis")))
        print("%-6s %-20s %s" % ("ok" if erg[-1][1] else "FEHLER", t, erg[-1][2]), flush=True)
    gut = sum(1 for _, ok, _ in erg if ok)
    print("\n%d von %d Testgruppen bestanden" % (gut, len(erg)))
    return 0 if gut == len(erg) else 1


if __name__ == "__main__":
    sys.exit(main())
