// bcon_core/json (Apache-2.0). Gehaertet mit JSONTestSuite und Fuzzing, siehe doc/json.md.
// Kleinster JSON-Leser fuer Nostr-Relay-Nachrichten: keine Baumstruktur, nur Ausschnitte
// (Slice) in den Eingabepuffer. Reicht fuer ["EVENT",sub,{...}], ["OK",...], ["AUTH",...] usw.
#pragma once
#include <stddef.h>
#include <stdint.h>

namespace bcon {

struct Slice {
  const char* p = nullptr;
  size_t n = 0;
  bool is_string() const { return n >= 2 && p[0] == '"'; }
  bool eq(const char* s) const;  // Vergleich mit dem unescapten Stringinhalt (nur ASCII-Faelle)
};

// Ueberspringt einen JSON-Wert ab s[0]; liefert die Laenge oder 0 bei Fehler.
size_t json_value_len(const char* s, size_t n);
// Elemente eines Arrays (s zeigt auf '['). Liefert die Anzahl (hoechstens max) oder -1.
int json_array(Slice arr, Slice* out, size_t max);
// Wert zu einem Schluessel eines Objekts (s zeigt auf '{').
bool json_get(Slice obj, const char* key, Slice* val);
// Stringinhalt unescapen (inkl. \uXXXX -> UTF-8). Liefert Laenge oder -1 (zu lang/kaputt).
int json_unescape(Slice str, char* out, size_t cap);
// Stringfeld eines Objekts unescapen UND mit 0 abschliessen (json_unescape tut das nicht). false: fehlt, kein
// String, kaputt oder laenger als cap-1.
bool json_text(Slice obj, const char* key, char* out, size_t cap);
// Ganzzahl (ohne Vorzeichen).
bool json_u32(Slice v, uint32_t* out);

}  // namespace bcon
