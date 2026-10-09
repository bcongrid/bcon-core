# Changelog bcon-core

## unveroeffentlicht
- `wifi_sta`: WLAN-Station mit drei Zugaengen, Suche nach Signalstaerke, Probe, Rueckfall-Hotspot (aus bcon-mbs wifi_mgr, AUFTRAG_Relay-C3_Bauplan R0.2); neu: Modem-Sleep aus als Option, Kanal abfragen und `kanal_neu()` bei Kanalwechsel (Kanal folgen). Genutzt von bcon-mbs (Station) und env relay.
- `dm_befehl`: Zerleger fuer die DM-Bedienung (@ # !, m/a/x, Themen, Abo, ?, still/laut, info, sprache), ohne Zustand und ohne Arduino; `abstand()` fuer "Meintest du ...?". Gemeinsam fuer station und mesh-Mailbox (KONZEPT_Ein-Ausgabe_DM-Bedienung_2026-10-09). Test `test_dm`.

## core-v0.1.0 (07.10.2026)
- Herausgeloest aus bcon-mbs (`lib/bcon_core`, Historie per `git subtree split` erhalten).
- `store`: TopicLog, Kv, FpTable auf FlashDB (FAL-Port ESP32/C3/S3), TSDB-Stromausfall-Patch (mbs A15), Fuellstand (`Usage`).
- `json`: json_lite.
- Tests `pio test -e native` (WSL, ASan/UBSan).
