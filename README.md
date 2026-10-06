# bcon_core – gemeinsamer Kern der bcon-Projekte

Lizenz: **Apache-2.0** (A10); FlashDB (armink) ebenfalls Apache-2.0, siehe `LICENSE-FlashDB`.
Entstanden im Umbau bcon-mbs 0.6 (Konzept `docs/umbau/KONZEPT_bcon-core_2026-10-06.md`). Herausgezogen in ein eigenes Repo wird der Kern erst, wenn ein zweites Projekt (b:con-box) ihn nutzt.

**Regeln:**
- keine Abhängigkeit zu Projektcode;
- nur Arduino/ESP-IDF, mbedTLS und FlashDB;
- Tests am PC: `pio test -e native` (in WSL, A14).

| Modul | Header | Zweck | Doku |
|---|---|---|---|
| store | `bcon/store.h` | `TopicLog` (Zeitreihe mit Nummern), `Kv` (Schlüssel/Wert), `FpTable` (Fingerabdrücke im RAM); FlashDB mit FAL-Port für ESP32/C3/S3 | [doc/store.md](doc/store.md) |
| json | `bcon/json_lite.h` | JSON-Überflieger ohne Heap (Ausschnitte statt Baum) | [doc/json.md](doc/json.md) |

**Einbinden in ein Projekt:**
1. Ordner nach `lib/bcon_core` legen (später `lib_deps` auf das Repo).
2. Partition `flashdb` (Typ data, Untertyp 0x41) in die Partitionstabelle eintragen.
3. Die Aufteilung in `include/bcon_fal_table.h` festlegen (Makro `BCON_FAL_PART_TABLE`, Beispiel in bcon-mbs).
