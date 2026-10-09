# Changelog bcon-core

## unveroeffentlicht
- `wifi_sta`: WLAN-Station mit drei Zugaengen, Suche nach Signalstaerke, Probe, Rueckfall-Hotspot (aus bcon-mbs wifi_mgr, AUFTRAG_Relay-C3_Bauplan R0.2); neu: Modem-Sleep aus als Option, Kanal abfragen und `kanal_neu()` bei Kanalwechsel (Kanal folgen). Genutzt von bcon-mbs (Station) und env relay.

## core-v0.1.0 (07.10.2026)
- Herausgeloest aus bcon-mbs (`lib/bcon_core`, Historie per `git subtree split` erhalten).
- `store`: TopicLog, Kv, FpTable auf FlashDB (FAL-Port ESP32/C3/S3), TSDB-Stromausfall-Patch (mbs A15), Fuellstand (`Usage`).
- `json`: json_lite.
- Tests `pio test -e native` (WSL, ASan/UBSan).
