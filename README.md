# bcon_core – gemeinsamer Kern der bcon-Projekte

Lizenz: **Apache-2.0** (A10); FlashDB (armink) ebenfalls Apache-2.0, siehe `LICENSE-FlashDB`.
Entstanden im Umbau bcon-mbs 0.6 (Konzept `docs/umbau/KONZEPT_bcon-core_2026-10-06.md` in bcon-mbs). Seit 07.10.2026 eigenes Repo (Historie per `git subtree split`), zweiter Nutzer ist die b:con-box. Versionen: Tags `core-vX.Y.Z`, Änderungen in `CHANGELOG.md`.

**Regeln:**
- keine Abhängigkeit zu Projektcode;
- nur Arduino/ESP-IDF, mbedTLS und FlashDB;
- Tests am PC: `pio test -e native` im Repo-Wurzelverzeichnis (in WSL).

**Ordner (seit 18.10.2026):** Die Module liegen nach Bereichen in `src/bcon/<ordner>/`. Neu einbinden als `bcon/<ordner>/<modul>.h`. Die alten Pfade `bcon/<modul>.h` gibt es übergangsweise als Weiterleitungs-Header (veraltet, fallen später weg). Fachordner hängen nur von den Grundbausteinen ab (krypto, daten, system, nostr), nicht voneinander. Stand 18.10.: bedienung, funk, netz → daten/krypto; talk → daten/krypto/nostr; wlan → nostr/system (bake nutzt region).

| Ordner | Module | Zweck | Doku |
|---|---|---|---|
| `krypto/` | schnorr, sha256, hmac, chachapoly, noise, passwort | BIP-340/ECDH (libsecp256k1), Hashes, HKDF, ChaCha20-Poly1305, Noise (BOLT 8), Passwort-Hash | [doc/sicherer_zugang.md](doc/sicherer_zugang.md) |
| `nostr/` | nostr_event, nostr_kompakt, nip44, region | Events bauen/signieren, Kompaktform für ESP-NOW, NIP-44, PLZ-Labels | |
| `netz/` | netz, loch, weg, ws, wss_server, tls_mem, acme, fremdbremse | Adressen, Lochstanzen, direkte Wege, WebSocket, wss-Server, IP-Zertifikat, Bremse für Fremde | [doc/sicherer_zugang.md](doc/sicherer_zugang.md) |
| `wlan/` | wifi_sta, wifi_util, ap, captive, improv, bake | WLAN-Client/Hotspot, Captive-Portal, Improv, Statusbake im Beacon | |
| `funk/` | espnow, flood, kanaele | ESP-NOW-Funkschicht, gesteuertes Fluten, Kanalplan | |
| `talk/` | talk | Sprechfunk-Rahmen (Codec2, PTT, Prio, Gruppen) | |
| `daten/` | store, cfg, json_lite, base64 | FlashDB-Ablage (TopicLog, Kv, FpTable), Einstellungsblock, JSON, Base64 | [doc/store.md](doc/store.md), [doc/json.md](doc/json.md) |
| `system/` | board, heapwatch, systime, zeit | Board-Betrieb, Heap-Wächter, Systemzeit, Zeitstempel | |
| `bedienung/` | dm_befehl, webui (+ webui_seite) | DM-Befehle, Web-Oberfläche/Fernkonsole | |

Tests am PC ohne WSL: `tools\msvc_test.bat <test> <quellen…>` (MSVC + AddressSanitizer).

**Einbinden in ein Projekt:**
1. `lib_deps = bcon_core=symlink://../bcon-core` (lokal nebeneinander) bzw. später per Git-Tag.
2. Partition `flashdb` (Typ data, Untertyp 0x41) in die Partitionstabelle eintragen.
3. Die Aufteilung in `include/bcon_fal_table.h` festlegen (Makro `BCON_FAL_PART_TABLE`, Beispiel in bcon-mbs).
