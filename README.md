# bcon_core – gemeinsamer Kern der bcon-Projekte

Lizenz: **Apache-2.0** (A10); FlashDB (armink) ebenfalls Apache-2.0, siehe `LICENSE-FlashDB`; libsecp256k1 MIT.
Entstanden im Umbau bcon-mbs 0.6 (Konzept `docs/umbau/KONZEPT_bcon-core_2026-10-06.md` in bcon-mbs). Seit 07.10.2026 eigenes Repo (Historie per `git subtree split`). Versionen: Tags `core-vX.Y.Z`, Änderungen in `CHANGELOG.md`.

**Regeln:**
- keine Abhängigkeit zu Projektcode; nur Arduino/ESP-IDF, mbedTLS, FlashDB, libsecp256k1;
- **nur Lauffähiges und Getestetes** (nativ am PC, gerätenahe Teile am Gerät; was nur am S3 lief, steht im CHANGELOG);
- nach Fähigkeit, nicht nach Board (`hw/`): jede Funktion hat einen Rückweg für Geräte ohne PSRAM (C3);
- Nostr-Ereignisarten nur über `doc/ARTEN.md`; C3-Projekte bauen mit `c3_basis.ini` und dem Bauwächter (`tools/bauwaechter.py`).

## Bausteine (Stand 03.12.2026)

Einbinden als `bcon/<ordner>/<baustein>.h`. Die alten Pfade `bcon/<baustein>.h` sind Weiterleitungen (veraltet, fallen weg). Fachordner hängen nur von den Grundbausteinen ab (krypto, daten, system, nostr).

| Ordner | Bausteine | Zweck | Doku |
|---|---|---|---|
| `krypto/` | schnorr, schluessel, sha256, hmac, chachapoly, noise, passwort | BIP-340/ECDH (libsecp256k1), **Geräteschlüssel erzeugen/prüfen**, Hashes, HKDF, ChaCha20-Poly1305, Noise (BOLT 8), Passwort-Hash | [doc/sicherer_zugang.md](doc/sicherer_zugang.md) |
| `nostr/` | nostr_event, relay_kunde, nip19, nip44, nostr_kompakt, region | Events bauen/signieren/**prüfen**, **Relay-Verkehr** (zerlegen, OK nach NIP-01, REQ/EOSE, veröffentlichen, NIP-42-AUTH), **npub/nsec**, NIP-44, Kompaktform für ESP-NOW, PLZ-Labels | [doc/ARTEN.md](doc/ARTEN.md) |
| `netz/` | ws, ws_client, tls_client, tls_mem, wurzeln*, wss_server (+ ausgang, fremdbremse, netz), loch, weg, acme, acme_client, aussen | WebSocket (Rahmen, Client mit großen Nachrichten auf Wunsch, Server), TLS (feste Wurzelliste*), Lochstanzen, direkte Wege, IP-Zertifikat, Adresse nach außen | [doc/sicherer_zugang.md](doc/sicherer_zugang.md) |
| `daten/` | json_lite, base64, store, cfg, pinnwand, pinnwand_nostr, abgleich, testlauf, mail_blob | JSON, Base64, FlashDB-Ablage (TopicLog, Kv, FpTable), Einstellungsblock, Pinnwand am Box-Bus, Abgleich (SVS), Testmodus, bcon-mail-Umschlag | [doc/store.md](doc/store.md), [doc/json.md](doc/json.md) |
| `wlan/` | wifi_sta, wifi_util, ap, captive, improv, bake | WLAN-Client/Hotspot, Captive-Portal, Improv, Statusbake im Beacon | |
| `funk/` | espnow, flood, kanaele | ESP-NOW-Funkschicht, gesteuertes Fluten, Kanalplan | |
| `talk/` | talk | Sprechfunk-Rahmen (Codec2, PTT, Gruppen) | |
| `system/` | zeit, systime, zeitdienst, board, heapwatch | Zeitstempel, Systemzeit, signierte Zeit, Board-Betrieb, Heap-Wächter | |
| `bedienung/` | webui (+ webui_seite, op_anmeldung), verbinden, dm_befehl, tokens | Web-Oberfläche/Fernkonsole, OP-Anmeldung per Signatur, Knoten verknüpfen, DM-Befehle, Design-Tokens | |
| `hw/` | speicher*, task* | großer Speicher und Task-Stapel bevorzugt im PSRAM, sonst intern | |

\* noch nicht committet bzw. Gerätetest am C3 offen (siehe bcon-mbs `docs/KOORDINATION.md`, Nr. 28).

**Nicht mehrfach aufrufbar** (statische Arbeitspuffer, im Header markiert): `pinnwand::Nachliefern`, `nostr_kompakt::kompakt_aus_json`, `improv::Geraet`, `wifi_reason_text`, `acme_client` – jeweils nur aus einem Task.

## Tests

Am PC (Windows, MSVC + AddressSanitizer, Unity unter `.pio/libdeps/native/Unity`):

```
python tools/alle_tests.py                 # alle Testgruppen, Quellen werden aus den #include abgeleitet
python tools/alle_tests.py ws relay_kunde  # einzelne
tools\msvc_test.bat <test> <quellen…>      # von Hand
```
Gerätenahe Bausteine (ws_client, tls_client, wifi_sta, espnow …) werden am Gerät geprüft; Beispiele für den C3: `pio run -e bsp_*`.

## Einbinden in ein Projekt

1. `lib_deps = bcon_core=symlink://../bcon-core` (lokal nebeneinander) – **alle Geräteprojekte so**, keine relativen Include-Pfade.
2. Partition `flashdb` (Typ data, Untertyp 0x41) in die Partitionstabelle eintragen; Aufteilung in `include/bcon_fal_table.h` (Makro `BCON_FAL_PART_TABLE`, Beispiel in bcon-mbs).
3. C3: `extra_configs = ../bcon-core/c3_basis.ini`, `platform`/`custom_sdkconfig` daraus, `sdkconfig.defaults` aus bcon-mbs kopieren, `extra_scripts = pre:../bcon-core/tools/bauwaechter.py`.
4. Eigenständige Repos (z. B. TypoRF) tragen eine **Kopie** der benutzten Bausteine, nie dort ändern, sondern hier – Abgleich mit einem Werkzeug wie TypoRF `tools/core_abgleich.py`, Stand in `CORE_STAND.txt`.
