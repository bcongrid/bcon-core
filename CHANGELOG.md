# Changelog bcon-core

## core-v0.1.0 (07.10.2026)
- Herausgeloest aus bcon-mbs (`lib/bcon_core`, Historie per `git subtree split` erhalten).
- `store`: TopicLog, Kv, FpTable auf FlashDB (FAL-Port ESP32/C3/S3), TSDB-Stromausfall-Patch (mbs A15), Fuellstand (`Usage`).
- `json`: json_lite.
- Tests `pio test -e native` (WSL, ASan/UBSan).
