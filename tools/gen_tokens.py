#!/usr/bin/env python3
"""gen_tokens.py - b:con-Design-Tokens aus EINER Quelle (web/bcon_tokens.css), 19.10.2026.

Verallgemeinert ESP-NOW-ALPHA1.0/tools/gen_box_css.py (Box <-> Tower) auf alle Oberflaechen.

  python tools/gen_tokens.py                 -> Token-Zeilen ausgeben (:root, dark, prefers-color-scheme)
  python tools/gen_tokens.py --header        -> src/bcon/bedienung/tokens.h neu schreiben
  python tools/gen_tokens.py --verify DATEI  -> pruefen, ob DATEI die Token-Zeilen (:root + dark) enthaelt
                                                (Exit 1 bei Drift), z. B. box_web.cpp oder style.css
"""
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
QUELLE = os.path.join(HERE, "..", "web", "bcon_tokens.css")
KOPF = os.path.join(HERE, "..", "src", "bcon", "bedienung", "tokens.h")


def tokens(css, selector):
    m = re.search(re.escape(selector) + r"\s*\{([^}]*)\}", css)
    if not m:
        return None
    body = re.sub(r"/\*.*?\*/", "", m.group(1), flags=re.DOTALL)
    return ";".join(re.sub(r"\s+", "", d.strip()) for d in body.split(";") if d.strip().startswith("--"))


def zeilen(css):
    root, dark = tokens(css, ":root"), tokens(css, "html[data-theme=dark]")
    if not root or not dark:
        sys.exit("FEHLER: :root oder html[data-theme=dark] fehlt in " + QUELLE)
    # Dunkel auch ohne Umschalter nach Geraeteeinstellung, ausser hell ist fest gewaehlt
    media = "@media(prefers-color-scheme:dark){:root:not([data-theme=light]){" + dark + "}}"
    return ":root{" + root + "}", "html[data-theme=dark]{" + dark + "}", media


def c_text(s):
    return '"' + s.replace("\\", "\\\\").replace('"', '\\"') + '"'


def main():
    css = open(QUELLE, encoding="utf-8").read()
    root, dark, media = zeilen(css)
    if "--verify" in sys.argv:
        ziel = sys.argv[sys.argv.index("--verify") + 1]
        text = open(ziel, encoding="utf-8").read()
        ziel_css = "".join(re.sub(r"\s+", "", t) for t in [text])
        ok = root.replace(" ", "") in ziel_css and dark.replace(" ", "") in ziel_css
        if not ok:
            # Quelle im CSS-Format (mit Leerraum/Kommentaren): Tokens vergleichen
            r2, d2 = tokens(text, ":root"), tokens(text, "html[data-theme=dark]")
            ok = r2 == root[6:-1] and d2 == dark[22:-1]
        print(("OK: Tokens stimmen: " if ok else "DRIFT: Tokens weichen ab: ") + os.path.basename(ziel))
        sys.exit(0 if ok else 1)
    if "--header" in sys.argv:
        h = ("// ERZEUGT von tools/gen_tokens.py aus web/bcon_tokens.css - nicht von Hand aendern.\n"
             "// b:con-Design-Tokens fuer Geraeteseiten (Box, Funkbruecke, Relay, talk, Geraeteseite).\n"
             "#pragma once\n\nnamespace bcon {\nnamespace tokens {\n\n"
             "// :root (hell) + html[data-theme=dark] + Dunkel nach Geraeteeinstellung, ohne Leerraum\n"
             "constexpr char kCss[] =\n    " + c_text(root) + "\n    " + c_text(dark) + "\n    " + c_text(media) + ";\n\n"
             "}  // namespace tokens\n}  // namespace bcon\n")
        open(KOPF, "w", encoding="utf-8", newline="\n").write(h)
        print("geschrieben: " + os.path.relpath(KOPF))
        return
    print(root)
    print(dark)
    print(media)


if __name__ == "__main__":
    main()
