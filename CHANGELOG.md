# Changelog bcon-core

## unveroeffentlicht
- **Ordner (18.10.2026, Nutzerin):** Module nach Bereichen in `src/bcon/{krypto,nostr,netz,wlan,funk,talk,daten,system,bedienung}/` (git mv, Geschichte bleibt). Includes innerhalb von bcon-core relativ (`../daten/store.h`), daher keine neuen Include-Pfade fuer Nutzer. Alte Pfade `bcon/<modul>.h` als Weiterleitungs-Header (veraltet). Tests auf neue Pfade umgestellt; MSVC/ASan vorher und nachher 13/13 Tests gruen (bake, captive, cfg, chachapoly, fremdbremse, improv, loch, nip44, noise, region, talk, webui, ws). `tools/webui_einbetten.py` schreibt nach `bedienung/`.
- `talk`: Sprechfunk (PTT, halbduplex) fuer bcon-talk, codec-neutral (Codec2 1600 Standard, 700C/1200/3200, Opus, CVSD per Kennung). ESP-NOW-Rahmen `bT` (Kopf zweimal, Sprachpakete 200-400 ms, Ende mit BIP-340-Signatur ueber den ganzen Strom nach M17-Vorbild), Weiterleiten ueber `flood`; Sender (Hoechstdauer 30 s), Empfang mit 3 Slots, Jitterpuffer (Verzoegerung fest, Takt zieht bei leerem Puffer nach), Luecken-Meldung, "belegt" je Sprechgruppe; Kompaktform fuer Sprachbox/Nostr; Nostr-Art 4420 in Teilen bis 1600 B (offen mit PLZ-Labels oder NIP-44-versiegelt an ein Geraet), Sammler setzt die Teile wieder zusammen. Test `test_talk`.
- `talk` Text (16.10.2026): Chat-Rahmen Typ 4, signiert (BIP-340 ueber "bcon-chat1" + Nutzlast), Ursprung muss zum Schluessel passen; v1 bis 126 B Text, mit ESP-NOW v2 bis 1470 B je Rahmen (Sprachrahmen bleiben <= 250 B). Ziel-Flag `kZielName` (Rufname). test_talk 11/11 (MSVC/ASan, WSL war nicht erreichbar).
- `talk` Bake (16.10.2026): Rahmentyp 5, signiert (Name, Funkmodus, Kanal, Art 0 Bake / 1 Ansage / 2 Ruf), 116 B. test_talk 12/12 (MSVC/ASan).
- `talk` Rufname (16.10.2026, Nutzerin): 1-7 Zeichen A-Z 0-9 -, `rufname_wie_afu()` (nur Warnung: bcon-talk ist kein Amateurfunk), Ziel "@NAME" als FNV-1a-Hash (`rufname_ziel`), weil 7 Zeichen nicht Base40 in 32 Bit passen. test_talk 13/13 (MSVC/ASan).
- `nostr_kompakt`: Nostr-Event binaer fuer ESP-NOW (Relay-Bauplan R2.1), verlustfrei zurueck in kanonisches NIP-01-JSON (ID/Signatur gueltig); 64-stellige Hex-Werte in Tags als 32 B. `sha256`: portables SHA-256. Test `test_kompakt` (200 signierte Zufalls-Events, Rundreise bytegleich, Escapes/Umlaute/\u, kaputte Eingaben).
- `schnorr`: BIP-340 pruefen/signieren mit libsecp256k1 v0.6.0 (MIT, `src/secp256k1`, nur schnorrsig/extrakeys, Fenster 8, Generator 22 kB; `precomputed_ecmult.c` unveraendert mit allen Fenstergroessen, uebersetzt wird nur Fenster 8). C3: ca. 18 ms je Pruefung statt ca. 390 ms mit mbedtls (R1a). Test `test_schnorr` (BIP-340-Vektoren 0/1, Manipulation).
- `wifi_sta`: WLAN-Station mit drei Zugaengen, Suche nach Signalstaerke, Probe, Rueckfall-Hotspot (aus bcon-mbs wifi_mgr, AUFTRAG_Relay-C3_Bauplan R0.2); neu: Modem-Sleep aus als Option, Kanal abfragen und `kanal_neu()` bei Kanalwechsel (Kanal folgen). Genutzt von bcon-mbs (Station) und env relay.
- `dm_befehl`: Zerleger fuer die DM-Bedienung (@ # !, m/a/x, Themen, Abo, ?, still/laut, info, sprache), ohne Zustand und ohne Arduino; `abstand()` fuer "Meintest du ...?". Gemeinsam fuer station und mesh-Mailbox (KONZEPT_Ein-Ausgabe_DM-Bedienung_2026-10-09). Test `test_dm`.

## core-v0.1.0 (07.10.2026)
- Herausgeloest aus bcon-mbs (`lib/bcon_core`, Historie per `git subtree split` erhalten).
- `store`: TopicLog, Kv, FpTable auf FlashDB (FAL-Port ESP32/C3/S3), TSDB-Stromausfall-Patch (mbs A15), Fuellstand (`Usage`).
- `json`: json_lite.
- Tests `pio test -e native` (WSL, ASan/UBSan).
