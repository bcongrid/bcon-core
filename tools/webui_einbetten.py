# Packt web/webui.html per gzip nach src/bcon/bedienung/webui_seite.h (Seite der Geraete-Web-Oberflaeche, bcon/webui).
# Von Hand aufrufen, wenn sich die Seite aendert:  python tools/webui_einbetten.py
# Die erzeugte Datei wird eingecheckt, damit einbindende Projekte nichts ausfuehren muessen.
import gzip
import os

root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
src = os.path.join(root, "web", "webui.html")
dst = os.path.join(root, "src", "bcon", "bedienung", "webui_seite.h")

raw = open(src, "rb").read()
data = gzip.compress(raw, compresslevel=9, mtime=0)
lines = ["  " + ", ".join("0x%02x" % b for b in data[i:i + 20]) + "," for i in range(0, len(data), 20)]
text = (
    "// Automatisch erzeugt aus web/webui.html durch tools/webui_einbetten.py. Nicht von Hand aendern.\n"
    "// Ausliefern mit Content-Encoding: gzip (alle Browser seit 20 Jahren).\n"
    "#pragma once\n#include <stddef.h>\n#include <stdint.h>\n\n"
    "namespace bcon {\nnamespace webui {\n"
    "static const uint8_t kSeiteGz[] = {\n%s\n};\n"
    "static const size_t kSeiteGzLen = %d;  // %d Byte unkomprimiert\n"
    "}  // namespace webui\n}  // namespace bcon\n" % ("\n".join(lines), len(data), len(raw))
)
with open(dst, "w", encoding="utf-8", newline="\n") as f:
    f.write(text)
print("webui: %d -> %d Byte gzip" % (len(raw), len(data)))
