# bcon_core/store

## API (Kurzform)
| Klasse | Aufrufe | Hinweis |
|---|---|---|
| `TopicLog` | `open(name, where, max_blob)`, `append`, `append_at(num)`, `read(num)`, `each(from, to, reverse, …)`, `count`, `mark_deleted`, `first`, `last`, `capacity`, `format` | Zeit = fortlaufende Nummer. Rollover löscht die ältesten Sektoren **ohne Rücksicht auf den Status** (Angeheftetes muss der Nutzer anders sichern, siehe mbs A4). |
| `Kv` | `open`, `get(key, buf, cap)` (auch nur der Anfang), `set`, `del`, `each(prefix, …)`, `format` | FlashDB-KVDB mit Speicherbereinigung |
| `FpTable` | `begin(cap)`, `add(hash, ref)`, `find(hash, cb)`, `hash8(id)` | Ringpuffer, neueste zuerst; Treffer immer im Flash bestätigen |
| – | `store_init()` | FAL einrichten (Gerät); am PC ohne Wirkung |

`where` ist am Gerät der Name eines FAL-Bereichs aus `bcon_fal_table.h`, am PC ein Verzeichnis (FlashDB-Dateimodus).

## Kosten
| | Wert | Quelle |
|---|---|---|
| Code (Flash) | wird mit dem ersten Firmware-Bau eingetragen | Spike/Bau 0.6 |
| RAM statisch je `TopicLog` | `sizeof(fdb_tsdb)` | Spike |
| RAM statisch je `Kv` | `sizeof(fdb_kvdb)` (enthält den KV-Cache) | Spike |
| `FpTable` | 8 B je Eintrag (mbs: 2048 = 16 kB) | – |
| Laufzeit | siehe `docs/MESSUNGEN.md` (Spike) | Spike |

## Tests
`test/test_core` (PC):
- `TopicLog`: Anhängen/Lesen/Bereiche/Löschen/Neu-Öffnen sowie der Rollover (32 kB fassen 144 Einträge à 200 B);
- `Kv`: Präfix-Iteration, Teil-Lesen, Speicherbereinigung beim Überschreiben, Neu-Öffnen;
- `FpTable`: Ring und Reihenfolge.
