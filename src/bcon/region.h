// bcon_core/region: PLZ-Regionen als Nostr-Labels (Apache-2.0).
// Konzept: bcon-mbs docs/umbau/KONZEPT_PLZ-Regionen_als_Nostr-Abo_2026-10-14.md (Empfehlungen umgesetzt 14.10.2026,
// ohne Geohash). Nostr-Filter kennen keine Platzhalter; darum traegt jedes regionale Event alle Praefix-Stufen
// als NIP-32-Labels im Namensraum "bcon.plz":
//   ["L","bcon.plz"],["l","DE","bcon.plz"],["l","DE1","bcon.plz"],...,["l","DE10115","bcon.plz"]
// Abo wie MQTT ".../DE10/#":  {"#L":["bcon.plz"],"#l":["DE10"]}
// Region = Laendercode (ISO 3166-1 Alpha-2, gross) + PLZ (Ziffern/Grossbuchstaben), z. B. "DE10115".
// Die Labels werden immer vollstaendig und in fester Reihenfolge erzeugt: aus der Region allein wieder
// herstellbar (Event-ID bleibt beim Neuberechnen gleich, Kompaktformat ueberträgt nur die Region).
// Portabel (kein Arduino), nativ getestet.
#pragma once
#include <stddef.h>

namespace bcon {
namespace region {

constexpr size_t kMax = 12;        // Land (2) + hoechstens 10 Zeichen PLZ
constexpr size_t kPersonen = 3;    // Eintraege von Personen: hoechstens 3 PLZ-Stellen (Ortung, Schwachstelle D1)
constexpr size_t kBetreiber = 5;   // Betreiber/Station: bis 5 Stellen
constexpr const char* kNamensraum = "bcon.plz";

// Gueltig: 2 Grossbuchstaben + 0..10 Zeichen [0-9A-Z]. len = Laenge (ohne Nullbyte).
bool gueltig(const char* r, size_t len);
// Eingabe normalisieren: "10115" -> "DE10115" (land_standard), "de-10115", "DE 10115", "de10115" -> "DE10115".
// false bei ungueltiger Eingabe (out = "").
bool normalisieren(const char* in, char* out, size_t cap, const char* land_standard = "DE");
// Auf Land + hoechstens `stellen` PLZ-Zeichen kuerzen. Liefert die neue Laenge.
size_t kuerzen(const char* r, size_t stellen, char* out, size_t cap);
// Labels als JSON-Fragment ohne aeussere Klammern (fuer die Tag-Liste eines Events). Liefert die Laenge oder 0
// (ungueltige Region oder Puffer zu klein; dann keine Labels).
size_t labels(const char* r, size_t len, char* out, size_t cap);

}  // namespace region
}  // namespace bcon
