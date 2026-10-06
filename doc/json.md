# bcon_core/json (`json_lite`)

Kleinster JSON-Leser für Relay-Nachrichten: **kein Baum, kein Heap**. Er liefert Ausschnitte (`Slice`) in den Eingabepuffer.

| Aufruf | Zweck |
|---|---|
| `json_value_len(s, n)` | Länge des Werts ab `s[0]` (0 = Fehler) |
| `json_array(arr, out, max)` | Elemente eines Arrays |
| `json_get(obj, key, &val)` | Wert zu einem Schlüssel |
| `json_unescape(str, out, cap)` | Stringinhalt inkl. `\uXXXX`/Surrogate nach UTF-8 |
| `json_u32(v, &out)` | Ganzzahl ohne Vorzeichen |

**Grenzen:**
- `json_lite` **validiert nicht**. Er erkennt Werte und überspringt sie; viele ungültige Dokumente nimmt er trotzdem an.
- Für Nostr reicht das: Die Echtheit eines Events sichern ID-Hash und Signatur, nicht der Parser.
- Tiefe ist unbegrenzt: Es gibt keine Rekursion, nur einen Zähler.

## Härtung (Auftrag 5, 06.10.2026)
- **JSONTestSuite** (nst, Stand 1ef36fa), 318 Dateien, übersetzt mit **AddressSanitizer und UBSan**:
  - **keine Speicherfehler**;
  - gültige Dokumente (`y_`): 95 von 95 erkannt;
  - ungültige Dokumente (`n_`): 41 von 188 abgelehnt (gewollt, siehe oben).
- **Fuzzer** (A13, eigener Mutations-Fuzzer, feste Startzahl): **200 000 Eingaben** aus 323 Startwerten, keine Speicherfehler.
  - Mehr Durchläufe: `FUZZ_ITERS=2000000 pio test -e native`.
  - Die Prüffunktion `fuzz_one(data, len)` ist für libFuzzer vorbereitet, sobald clang verfügbar ist.
