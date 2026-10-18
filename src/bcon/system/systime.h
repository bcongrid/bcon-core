// bcon_core/time: Systemzeit fuer bcon-Geraete ohne eigene Uhr (Apache-2.0).
//   - "Uhr gueltig?" (Jahr >= 2024), Zeitzone DE (CET/CEST mit Sommerzeit).
//   - Zeit setzen aus einer uebergebenen Quelle (NTP macht configTzTime selbst; Tower, Stick-NITZ, Browser,
//     Meshtastic, Partner liefern Unix-Sekunden -> time_set_unix). Die Quellenkette selbst kommt spaeter.
//   - Rueckrechnung eines millis()-Stempels in Uhrzeit (Box: "HH:MM" bei gueltiger Uhr, sonst "Xm" Alter).
// Rechenfunktionen ohne Arduino (native testbar), Zeitzugriff ueber time()/settimeofday.
#pragma once
#include <stddef.h>
#include <stdint.h>
#include <time.h>

namespace bcon {

extern const char* const kTzDe;  // "CET-1CEST,M3.5.0,M10.5.0/3"

enum TimeSource : uint8_t { kTimeNone = 0, kTimeNtp, kTimeHub, kTimeModem, kTimeBrowser, kTimeMesh, kTimePeer, kTimeManual };

void time_tz_de();  // TZ setzen (setenv + tzset)
bool time_valid();  // Systemuhr plausibel (>= 2024-01-01)
bool time_set_unix(uint32_t unix_s, TimeSource src);  // false: Wert unplausibel
TimeSource time_source();
const char* time_source_name(TimeSource s);

// Unix-Sekunden eines millis()-Stempels; now_unix/now_ms = jetzt. 0, wenn now_unix ungueltig.
uint32_t time_at_ms(uint32_t stamp_ms, uint32_t now_ms, uint32_t now_unix);
// "HH:MM" (Ortszeit) bei gueltiger Uhr, sonst Alter "Xm" (Box-Verhalten). Rueckgabe: Laenge.
size_t time_fmt_hhmm(uint32_t stamp_ms, uint32_t now_ms, char* out, size_t cap);

}  // namespace bcon
