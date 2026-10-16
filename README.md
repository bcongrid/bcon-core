# bcon_core – gemeinsamer Kern der bcon-Projekte

Lizenz: **Apache-2.0** (A10); FlashDB (armink) ebenfalls Apache-2.0, siehe `LICENSE-FlashDB`.
Entstanden im Umbau bcon-mbs 0.6 (Konzept `docs/umbau/KONZEPT_bcon-core_2026-10-06.md` in bcon-mbs). Seit 07.10.2026 eigenes Repo (Historie per `git subtree split`), zweiter Nutzer ist die b:con-box. Versionen: Tags `core-vX.Y.Z`, Änderungen in `CHANGELOG.md`.

**Regeln:**
- keine Abhängigkeit zu Projektcode;
- nur Arduino/ESP-IDF, mbedTLS und FlashDB;
- Tests am PC: `pio test -e native` im Repo-Wurzelverzeichnis (in WSL).

| Modul | Header | Zweck | Doku |
|---|---|---|---|
| store | `bcon/store.h` | `TopicLog` (Zeitreihe mit Nummern), `Kv` (Schlüssel/Wert), `FpTable` (Fingerabdrücke im RAM); FlashDB mit FAL-Port für ESP32/C3/S3 | [doc/store.md](doc/store.md) |
| json | `bcon/json_lite.h` | JSON-Überflieger ohne Heap (Ausschnitte statt Baum) | [doc/json.md](doc/json.md) |
| Sicherer Zugang | `bcon/noise.h`, `loch.h`, `weg.h`, `ws.h`, `wss_server.h`, `webui.h`, `passwort.h`, `netz.h`, `acme.h`, `dyndns.h` | Noise (BOLT 8), Lochstanzen, Wege, eigener wss-Server, Web-Oberfläche, IP-Zertifikat (ACME) | [doc/sicherer_zugang.md](doc/sicherer_zugang.md) |

**Einbinden in ein Projekt:**
1. `lib_deps = bcon_core=symlink://../bcon-core` (lokal nebeneinander) bzw. später per Git-Tag.
2. Partition `flashdb` (Typ data, Untertyp 0x41) in die Partitionstabelle eintragen.
3. Die Aufteilung in `include/bcon_fal_table.h` festlegen (Makro `BCON_FAL_PART_TABLE`, Beispiel in bcon-mbs).
