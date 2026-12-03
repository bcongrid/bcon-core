// bcon_core/nostr_event: Nostr-Event bauen und signieren (NIP-01), projektneutral, portabel (Apache-2.0).
// 17.10.2026: Bisher gab es vier Spezialfassungen (talk Art 4420, mbs aus TLV, AUTH 22242 in Station und Relay,
// intern in nostr_kompakt). Dieser Baustein ist die gemeinsame Fassung fuer Box, Station, Relay und talk.
//
// Kanonische Form nach NIP-01: [0,"<pubkey hex>",created_at,kind,[[...],...],"<content>"], ID = SHA-256 darueber,
// Signatur BIP-340 (bcon::schnorr) ueber die ID. Strings werden wie in NIP-01 maskiert: nur \" \\ \n \r \t \b \f,
// alles andere (auch UTF-8) unveraendert - dieselbe Regel wie nostr_kompakt, damit IDs uebereinstimmen.
// Kein Heap: der Aufrufer stellt den Ausgabepuffer, die ID wird im Durchlauf gehasht.
#pragma once
#include <stddef.h>
#include <stdint.h>

namespace bcon {

// Ein Tag mit 1..4 Werten, z. B. {{"l", "DE10", "bcon.plz"}, 3}.
struct NostrTag {
  const char* w[4];
  uint8_t n;
};

struct NostrEvent {
  uint32_t created_at = 0;
  uint32_t kind = 1;
  const NostrTag* tags = nullptr;
  size_t ntags = 0;
  const char* content = "";
};

// NIP-01-ID des Events fuer den x-only-Schluessel pubkey.
void nostr_id(const uint8_t pubkey[32], const NostrEvent& e, uint8_t id[32]);

// Signiert e mit dem privaten Schluessel sk und schreibt das Event-Objekt
//   {"id":"..","pubkey":"..","created_at":..,"kind":..,"tags":[..],"content":"..","sig":".."}
// nach out (mit 0 abgeschlossen). aux32: Hilfszufall fuer BIP-340 (darf nullptr sein).
// Liefert die Laenge ohne Nullbyte oder 0 (Puffer zu klein, ungueltiger Schluessel, mehr als 4 Werte je Tag).
size_t nostr_event_bauen(const uint8_t sk[32], const NostrEvent& e, const uint8_t* aux32, char* out, size_t cap,
                         uint8_t id_out[32] = nullptr);

// Event-Objekt mit gegebener Signatur schreiben (z. B. Bote, der ein fremdes Siegel weiterreicht), Form wie
// nostr_event_bauen. Prueft die Signatur NICHT (dafuer nostr_id + schnorr_pruefen). Liefert die Laenge oder 0.
size_t nostr_event_schreiben(const uint8_t pubkey[32], const uint8_t sig[64], const NostrEvent& e, char* out,
                             size_t cap, uint8_t id_out[32] = nullptr);

// NIP-01-ID eines empfangenen Event-Objekts (JSON) nachrechnen, z. B. im Relay: Strings werden unescapt (auch
// \uXXXX mit Surrogaten) und kanonisch wie bei nostr_id wieder maskiert, die Schluessel-Reihenfolge im Objekt ist egal.
// Nimmt pubkey (64 hex), created_at, kind, tags (hoechstens 100 Tags zu je hoechstens 16 Strings) und content.
// tmp: Arbeitspuffer fuer den laengsten unescapten String (z. B. so gross wie das Event).
// false: Feld fehlt, falscher Typ, zu viele Tags/Werte oder String laenger als tmp. ID und Signatur prueft der Aufrufer.
bool nostr_id_json(const char* json, size_t n, char* tmp, size_t tmp_cap, uint8_t id[32]);

// String als JSON nach NIP-01 maskiert in Anfuehrungszeichen schreiben ("..."). Liefert die Laenge ohne
// Nullbyte oder 0, wenn out zu klein ist (out == nullptr: nur Laenge berechnen).
size_t nostr_text(const char* s, char* out, size_t cap);

// 32 Byte als 64 Hex-Zeichen (Kleinbuchstaben) plus Nullbyte.
void nostr_hex32(const uint8_t b[32], char out[65]);

// Kopfdaten eines geprueften Events.
struct NostrKopf {
  uint8_t id[32];
  uint8_t pubkey[32];
  uint32_t created_at;
  uint32_t kind;
};

// Empfangenes Event-Objekt vollstaendig pruefen (03.12.2026, aus TypoRF nostr_lesen, dort am S3 mit fremden Relays
// geprueft): ID nachrechnen (nostr_id_json), mit dem Feld "id" vergleichen, BIP-340-Signatur "sig" gegen "pubkey".
// Schluessel-Reihenfolge und Leerzeichen im Objekt sind egal. tmp wie bei nostr_id_json. kopf darf nullptr sein.
// false: Feld fehlt/kaputt, ID passt nicht oder Signatur falsch. Inhalt und Tags deutet der Aufrufer.
bool nostr_event_pruefen(const char* json, size_t n, char* tmp, size_t tmp_cap, NostrKopf* kopf = nullptr);

}  // namespace bcon
