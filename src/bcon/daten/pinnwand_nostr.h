// bcon_core/pinnwand_nostr: deterministischer Nostr-Event-Bau fuer Box-Bus-Inhalte (Apache-2.0), 18.10.2026.
// Vorschlag „Eine Kennung, ein Siegel“ (Box-Sitzung, Go der Konzept-Sitzung 18.10.):
//   - Der Ursprung (Box, Funknoten, Telefonzelle) baut aus seinem Eintrag das Event und signiert einmal
//     (siegeln) -> Busrahmen bQ.
//   - Jeder Bote baut aus bP + bQ byte-gleich dasselbe Event (gleiche ID, Signatur des Ursprungs) und reicht es
//     weiter (event_json). Das Relay entdoppelt nativ ueber die Event-ID, egal wie viele Boten es hochladen.
// NIP-01: ID = sha256([0,pubkey,created_at,kind,tags,content]); pubkey und created_at kommen aus dem Siegel,
// tags und content nur aus dem Bus-Rahmen nach festen Regeln (unten). Wer etwas aendert, bricht die Signatur.
//
// Art 4434 (Pinnwand-Eintrag) bzw. 4432 (absicht vermisst), content = text, Tags in dieser Reihenfolge:
//   ["absicht", wort]
//   ["sachgebiet", wort]                          nur wenn sach != 0
//   ["L","bcon.plz"] ["l",<Stufe>,"bcon.plz"]...   nur wenn ziel != 0; Region = Land (DE/AT/CH) + PLZ4, alle Stufen
//                                                  wie bcon-core region ("DE","DE1","DE10","DE101","DE1011")
//   ["expiration", "<ablauf>"]                     immer (aus dem Siegel, Pflicht)
//   ["ursprung", <12 hex>, "<nr>"]
//   ["hash", <8 hex>]                              nur wenn gesetzt
//   ["name", name]                                 nur wenn nicht leer
//   expiration ist bei 4434/4432 Pflicht (Relay nimmt sie nur mit expiration <= 7 Tage an): ablauf 0 -> kein Event.
// Art 4435 (Folge +1/erledigt) bzw. 5 (weg), content = "":
//   ["e", <64 hex Event-ID des Eintrags>]          nur wenn bekannt (bF mit bezug_id); NIP-09 loescht damit
//   ["ursprung", <12 hex Bezug>, "<nr>"] ["stand", "plus1"|"erledigt"|"weg"] ["geheimnis", <16 hex>] (nicht bei +1)
//   ["von", <12 hex>, "<von_nr>"]
// Relay-Rueckfall ohne e-Tag bzw. fremder Schluessel: erledigt/weg gilt, wenn die ersten 4 B von SHA-256(geheimnis)
// gleich dem ["hash"] des Eintrags mit gleichem ["ursprung"] sind (geheimnis_hash, pinnwand.h).
// Check-in (34431) folgt nach Klaerung des Datenschutzes (Name/PLZ oeffentlich?) mit der Konzept-Sitzung.
#pragma once
#include <stddef.h>
#include <stdint.h>

#include "../nostr/nostr_event.h"
#include "pinnwand.h"

namespace bcon {
namespace pinnwand {

constexpr uint32_t kArtEintrag = 4434, kArtVermisst = 4432, kArtFolge = 4435, kArtWeg = 5;

// Arbeitsbereich fuer ein Event (Tags zeigen in puf). Nach dem Bau gueltig, solange b lebt.
struct EventBau {
  static constexpr size_t kTags = 16;
  NostrTag tags[kTags];
  char puf[512];
  size_t pn = 0;
  NostrEvent e;
};

bool bau_eintrag(const Eintrag& e, uint32_t created_at, uint32_t ablauf, EventBau& b);
bool bau_folge(const Folge& f, uint32_t created_at, EventBau& b);

// Ursprung: Event-ID bilden und signieren. b muss mit denselben created_at/ablauf gebaut sein. Prueft, dass der
// Schluessel zum Ursprung im Rahmen passt (ursprung == pubkey[0..6]). aux32: Hilfszufall (darf nullptr sein).
bool siegeln(const uint8_t sk[32], const EventBau& b, const uint8_t ursprung[6], uint32_t nr, uint8_t art,
             uint32_t ablauf, const uint8_t* aux32, Siegel& s);

// Bote: passt das Siegel zum Rahmen (Ursprung, Signatur ueber die ID)? b mit s.created_at/s.ablauf bauen.
bool siegel_pruefen(const EventBau& b, const uint8_t ursprung[6], const Siegel& s);

// Bote: fertiges Event-Objekt {"id":..,"pubkey":..,...,"sig":..}. 0 = Siegel ungueltig oder Puffer zu klein.
size_t event_json(const EventBau& b, const uint8_t ursprung[6], const Siegel& s, char* out, size_t cap,
                  uint8_t id_out[32] = nullptr);

}  // namespace pinnwand
}  // namespace bcon
