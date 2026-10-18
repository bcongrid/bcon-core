// bcon_core/kanaele: Kanalplan der bcon-Geraete auf 2,4 GHz (Apache-2.0).
// Festlegung der Nutzerin 18.10.2026 (bcon-mbs docs/umbau/KONZEPT_bcon-mail_App-Nutzer_2026-10-18.md §1, §5): alles auf
// Kanal 1 (2 412 MHz) - Box, mesh, Station, Relay und talk. Ein S3 hat einen Funkteil und damit einen Kanal; Relay und
// talk auf einem Geraet ("Telefonzelle") geht nur auf demselben Kanal. Runden trennen die talk-Gruppen (wie CTCSS).
// Der Kanalplan vom 16.10.2026 (talk auf Kanal 13) ist zurueckgenommen. Ein Funkteil = ein Kanal: kein Kanal-Huepfen.
#pragma once
#include <stdint.h>

namespace bcon {
constexpr uint8_t kKanalMesh = 1;  // Box, mesh, Station, Relay
constexpr uint8_t kKanalTalk = 1;  // Sprechfunk (bcon-talk), seit 18.10.2026 wie alle anderen auf Kanal 1
}  // namespace bcon
