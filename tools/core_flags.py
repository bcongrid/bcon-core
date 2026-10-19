# bcon-core: Bau-Schalter aus library.json fuer Projekte, die bcon-core-Quellen relativ einbinden (Wrapper wie
# bcon-mesh src/bcon/funknoten/bcon_core_*.cpp) statt als PlatformIO-Bibliothek. Einbinden als
#   extra_scripts = pre:../bcon-core/tools/core_flags.py
# Haengt "build.flags" aus bcon-core/library.json an die Bau-Schalter an (Include-Pfade werden absolut), damit
# Schalter wie ENABLE_MODULE_SCHNORRSIG nur an einer Stelle stehen (Auftrag "ein Kern" K8, 19.10.2026).
import json
import os

Import("env")  # noqa: F821 (PlatformIO-SCons)

KERN = os.path.normpath(os.path.join(os.path.dirname(os.path.abspath(env.subst("$PROJECT_DIR"))), "bcon-core"))  # noqa: F821
if not os.path.isfile(os.path.join(KERN, "library.json")):
    KERN = os.path.normpath(os.path.join(env.subst("$PROJECT_DIR"), "..", "bcon-core"))  # noqa: F821

with open(os.path.join(KERN, "library.json"), encoding="utf-8") as f:
    flags = json.load(f)["build"]["flags"]

neu = []
for fl in flags:
    if fl.startswith("-I") and not os.path.isabs(fl[2:]):
        neu.append("-I" + os.path.join(KERN, fl[2:]).replace("\\", "/"))
    else:
        neu.append(fl)
env.Append(BUILD_FLAGS=neu)  # noqa: F821
print("bcon-core: Bau-Schalter aus library.json:", " ".join(neu))

# Windows: ${platformio.packages_dir} liefert Backslashes (z. B. die NimBLE-Pfade in Meshtastics esp32_base). Der
# hybride Arduino-Bau von pioarduino verschluckt sie ("C:\pc32\packages" -> ".../builder/pc32packages", 19.10.2026,
# T-Beam). Darum alle -I-Pfade auf Schraegstriche umstellen.
fl = env.get("BUILD_FLAGS", [])  # noqa: F821
if isinstance(fl, str):
    fl = fl.split()
geaendert = [f.replace("\\", "/") if f.startswith("-I") and "\\" in f else f for f in fl]
if geaendert != list(fl):
    env.Replace(BUILD_FLAGS=geaendert)  # noqa: F821
    print("bcon-core: %d Include-Pfade auf / umgestellt" % sum(1 for a, b in zip(fl, geaendert) if a != b))
