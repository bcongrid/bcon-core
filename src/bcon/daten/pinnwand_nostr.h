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
// Art 34431 (Check-in, Nutzerin 19.10.2026 06:26: Relays nehmen ihn an, hoechstens 7 Tage), content = Vorname:
//   ["d", "<plz5>-<12 hex ursprung>-<nr>"]          je Check-in eindeutig: die Box signiert alle Check-ins ihrer
//                                                  Besucher mit einem Schluessel; d = PLZ allein liesse am Relay nur
//                                                  den letzten je Box und PLZ uebrig (Abweichung von ARTEN.md, gemeldet)
//   ["status", "ok"|"hilfe"] ["ursprung", <12 hex>, "<nr>"] ["expiration", "<ablauf>"] (Pflicht, Siegel-Art 'C')
#pragma once
#include <stddef.h>
#include <stdint.h>

#include "../nostr/nostr_event.h"
#include "pinnwand.h"

namespace bcon {
namespace pinnwand {

constexpr uint32_t kArtEintrag = 4434, kArtVermisst = 4432, kArtFolge = 4435, kArtWeg = 5, kArtCheckin = 34431;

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
bool bau_checkin(const Checkin& c, uint32_t created_at, uint32_t ablauf, EventBau& b);   // ablauf Pflicht

// Ursprung: Event-ID bilden und signieren. b muss mit denselben created_at/ablauf gebaut sein. Prueft, dass der
// Schluessel zum Ursprung im Rahmen passt (ursprung == pubkey[0..6]). aux32: Hilfszufall (darf nullptr sein).
bool siegeln(const uint8_t sk[32], const EventBau& b, const uint8_t ursprung[6], uint32_t nr, uint8_t art,
             uint32_t ablauf, const uint8_t* aux32, Siegel& s);

// Bote: passt das Siegel zum Rahmen (Ursprung, Signatur ueber die ID)? b mit s.created_at/s.ablauf bauen.
bool siegel_pruefen(const EventBau& b, const uint8_t ursprung[6], const Siegel& s);

// Bote: fertiges Event-Objekt {"id":..,"pubkey":..,...,"sig":..}. 0 = Siegel ungueltig oder Puffer zu klein.
size_t event_json(const EventBau& b, const uint8_t ursprung[6], const Siegel& s, char* out, size_t cap,
                  uint8_t id_out[32] = nullptr);

// bZ signieren bzw. pruefen (Format in pinnwand.h). zeit_pruefen: pk[0..6] == ursprung und Signatur gueltig.
bool zeit_siegeln(const uint8_t sk[32], uint64_t zeit_ms, uint8_t guete, uint8_t stufe, Zeit& z);
bool zeit_pruefen(const Zeit& z, const uint8_t pk[32]);

// Rueckweg (Schritt 2b, 19.10.2026): Event-Objekt {...} vom Relay zurueck in Rahmen + Siegel. Nur das b:con-Format
// oben: Aus den gelesenen Feldern wird das Event mit bau_eintrag/bau_checkin neu gebaut und die Signatur ueber die
// neu gebildete ID geprueft; jede Abweichung (fremde/zusaetzliche Tags, andere Reihenfolge, ursprung != pubkey)
// scheitert. art: kEintragR (4434/4432) oder kCheckinR (34431). e.text zeigt in text (nullterminiert).
struct AusEvent {
  uint8_t art = 0;
  Eintrag e;
  Checkin c;
  Siegel s;
  uint8_t id[32] = {};
};
bool aus_event(const char* json, size_t n, AusEvent& a, char* text, size_t text_cap, EventBau& b);

}  // namespace pinnwand
}  // namespace bcon
