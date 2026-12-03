// Nostr-Event kompakt (AUFTRAG_Relay-C3_Bauplan R2.1): binaere Form fuer ESP-NOW (MBL5-Rahmen), verlustfrei zurueck
// in kanonisches NIP-01-JSON. ID und Signatur bleiben gueltig, weil Tags und Inhalt bytegenau (als UTF-8) erhalten
// bleiben und die Serialisierung den NIP-01-Regeln folgt.
//
// Format (Version 1, little endian):
//   u8 1 | id 32 | pubkey 32 | sig 64 | u32 created_at | varint kind | u8 Tag-Anzahl
//   je Tag: u8 Anzahl Werte, je Wert: h < 0x80 -> String der Laenge h | 0x80 -> 32 B (64-stelliges Hex, klein)
//                                     | 0x81 -> u16 Laenge + String
//   varint Laenge + Inhalt
// Grundlast 133 B (statt ca. 350 B JSON ohne Tags/Inhalt); e-/p-Verweise 34 B statt ca. 72 B.
#pragma once
#include <stddef.h>
#include <stdint.h>

namespace bcon {

constexpr uint8_t kKompaktVersion = 1;

// JSON-Event-Objekt (z. B. aus ["EVENT",sub,{...}]) -> kompakt. Liefert die Laenge oder 0 (kaputt, zu gross).
// NICHT MEHRFACH AUFRUFBAR (03.12.2026): statische Arbeitspuffer (Tags, Wert) – nur aus einem Task aufrufen.
size_t kompakt_aus_json(const char* json, size_t n, uint8_t* out, size_t cap);

// kompakt -> kanonisches Event-Objekt {"id":..,"pubkey":..,"created_at":..,"kind":..,"tags":..,"content":..,"sig":..}
// Liefert die Laenge (ohne Nullbyte) oder 0. out wird mit 0 abgeschlossen, wenn Platz ist.
size_t json_aus_kompakt(const uint8_t* p, size_t n, char* out, size_t cap);

// Event-ID neu berechnen (SHA-256 ueber [0,pubkey,created_at,kind,tags,content] nach NIP-01) und mit der
// gespeicherten vergleichen. Prueft nicht die Signatur (dafuer bcon::schnorr_pruefen mit id/pubkey/sig).
bool kompakt_id_pruefen(const uint8_t* p, size_t n, uint8_t id_out[32]);

// Felder lesen (Zeiger in p), z. B. fuer Signaturpruefung und Ablage
struct KompaktKopf {
  const uint8_t* id = nullptr;
  const uint8_t* pubkey = nullptr;
  const uint8_t* sig = nullptr;
  uint32_t created_at = 0;
  uint32_t kind = 0;
};
bool kompakt_kopf(const uint8_t* p, size_t n, KompaktKopf& k);

}  // namespace bcon
