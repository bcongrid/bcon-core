# Bauwaechter (18.10.2026): verhindert, dass ein Bau das angepasste Arduino-Framework eines PlatformIO-Cores
# still zuruecksetzt. Einbinden in jedem Env:  extra_scripts = pre:../bcon-core/tools/bauwaechter.py
#
# Hintergrund (pioarduino, builder/frameworks/arduino.py, check_reinstall_frwrk): Liegt im Paket
# framework-arduinoespressif32-libs eine Datei "sdkconfig" (= hybrid uebersetztes Framework, z. B. C3 mit
# custom_sdkconfig), dann loescht und installiert pioarduino das Framework neu, sobald
#   a) ein Env OHNE custom_sdkconfig gebaut wird (S3, XIAO, anderes Board, Spike), oder
#   b) ein Env MIT custom_sdkconfig gebaut wird, dessen sdkconfig.defaults-Kennung (# TASMOTA__<md5>) nicht passt.
# Danach baut kein C3-Projekt mehr, bis der Hybrid neu uebersetzt ist (~45 min, ~5 GB). Ist seit 04.10. oft passiert.
# Der Waechter bricht in beiden Faellen mit einer Erklaerung ab, statt die Neuinstallation zuzulassen.
# Absichtlich trotzdem bauen: Umgebungsvariable BCON_NEUINSTALL_OK=1 setzen.
import hashlib
import os
import sys

Import("env")  # noqa: F821

if os.environ.get("BCON_NEUINSTALL_OK") != "1" and "arduino" in env.subst("$PIOFRAMEWORK"):  # noqa: F821
    platform = env.PioPlatform()  # noqa: F821
    try:
        libs = platform.get_package_dir("framework-arduinoespressif32-libs")
    except Exception:  # Paket fehlt: dann gibt es auch nichts zu zerstoeren
        libs = None
    marke = os.path.join(libs, "sdkconfig") if libs else ""
    core = env.subst("$PROJECT_CORE_DIR")  # noqa: F821
    projekt = env.subst("$PROJECT_DIR")  # noqa: F821
    pioenv = env.subst("$PIOENV")  # noqa: F821

    def halt(text):
        sys.stderr.write("\n*** BAUWAECHTER (bcon-core/tools/bauwaechter.py): Bau von '%s' abgebrochen ***\n%s\n"
                         "Absichtlich trotzdem: BCON_NEUINSTALL_OK=1 setzen.\n\n" % (pioenv, text))
        env.Exit(2)  # noqa: F821

    if marke and os.path.exists(marke):
        try:
            eigen = env.GetProjectOption("custom_sdkconfig")  # noqa: F821
        except Exception:
            eigen = ""
        ziel = ""
        try:
            for z in open(marke, encoding="utf-8", errors="replace"):
                if z.startswith("CONFIG_IDF_TARGET="):
                    ziel = z.split("=", 1)[1].strip().strip('"')
                    break
        except OSError:
            pass
        if not eigen.strip():
            halt("Im Core %s liegt ein angepasstes Framework (Ziel %s). Dieses Env hat keine custom_sdkconfig\n"
                 "und wuerde es durch die Standardfassung ersetzen (alle Projekte dieses Cores bauen danach nicht\n"
                 "mehr). Mit dem passenden Core bauen, z. B. PLATFORMIO_CORE_DIR=C:\\pio_standard (S3 Standard).\n"
                 "Tabelle 'welches Env in welchem Core': bcon-mbs/docs/KOORDINATION.md." % (core, ziel or "?"))
        else:
            # Kennung so rechnen wie pioarduino (arduino.py matching_custom_sdkconfig)
            sdk = os.path.join(projekt, "sdkconfig.defaults")
            zeile = ""
            if os.path.exists(sdk):
                with open(sdk, encoding="utf-8", errors="replace") as f:
                    zeile = f.readline().strip()
            board = env.BoardConfig()  # noqa: F821
            mcu = board.get("build.mcu", "esp32")
            erwartet = None
            try:
                sys.path.insert(0, os.path.join(platform.get_dir(), "builder", "frameworks"))
                from component_manager import board_memory_fingerprint  # noqa: E402
                erwartet = hashlib.md5((eigen.strip() + mcu + board_memory_fingerprint(env, board))  # noqa: F821
                                       .encode("utf-8")).hexdigest()[:16]
            except Exception:
                erwartet = None
            if not zeile.startswith("# TASMOTA__"):
                halt("Im Projekt fehlt sdkconfig.defaults mit '# TASMOTA__…' (%s). pioarduino wuerde das Framework\n"
                     "im Core %s neu installieren. Vorher sdkconfig.defaults aus bcon-mbs in den Projektordner\n"
                     "kopieren (Regel pioarduino-Buildfallen)." % (sdk, core))
            elif erwartet and zeile.split("__", 1)[1].strip() != erwartet:
                halt("sdkconfig.defaults hat Kennung %s, erwartet %s (custom_sdkconfig geaendert oder Datei\n"
                     "veraltet). pioarduino wuerde das Framework im Core %s neu installieren und hybrid neu\n"
                     "uebersetzen (~45 min). Wenn die Aenderung gewollt ist: BCON_NEUINSTALL_OK=1, sonst\n"
                     "sdkconfig.defaults aus bcon-mbs kopieren." % (zeile.split("__", 1)[1].strip(), erwartet, core))
