// bcon_core/kanaele: Kanalplan der bcon-Geraete auf 2,4 GHz (Apache-2.0). Festlegung der Nutzerin 16.10.2026
// (bcon-talk docs/NACHTRAG_Themenkanaele_Aufzeichnung_2026-10-16.md §13): talk und Box/mesh sollen sich nicht stoeren.
//   Kanal 1  (2 412 MHz): Box, mesh, Station, Relay (Daten) - Kanal-1-Regel unveraendert
//   Kanal 13 (2 472 MHz): talk (Sprache), fest; 60 MHz Abstand = groesstmoeglich im Band
// Kanal 12/13 brauchen die Laendereinstellung EU/DE (bcon::wifi_country_de()); Handys mit US-Einstellung sehen 13
// nicht (betrifft nur den Hotspot-Rueckfall von talk). Ein Funkteil = ein Kanal: kein Kanal-Huepfen.
#pragma once
#include <stdint.h>

namespace bcon {
constexpr uint8_t kKanalMesh = 1;   // Box, mesh, Station, Relay
constexpr uint8_t kKanalTalk = 13;  // Sprechfunk (bcon-talk)
}  // namespace bcon
