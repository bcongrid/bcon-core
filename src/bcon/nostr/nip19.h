// bcon_core/nostr/nip19 (03.12.2026): bech32-Schreibweise fuer Nostr-Schluessel (NIP-19 npub/nsec, BIP-173 bech32).
// Bisher hatte jedes Geraet eine eigene Fassung (TypoRF, App in JS). Portabel, ohne Heap.
// Nur die einfachen 32-Byte-Formen (npub, nsec, note); TLV-Formen (nprofile, nevent …) sind nicht dabei.
#pragma once
#include <stddef.h>
#include <stdint.h>

namespace bcon {
namespace nip19 {

// 32 Byte mit Kennung hrp ("npub", "nsec", "note") als bech32 nach out (mit Nullbyte). Liefert die Laenge oder 0.
// out braucht hoechstens strlen(hrp) + 1 + 52 + 6 + 1 Zeichen (npub: 64).
size_t kodieren(const char* hrp, const uint8_t daten[32], char* out, size_t cap);

// bech32 lesen: prueft Pruefsumme, Kennung (hrp, z. B. "npub") und Laenge (genau 32 Byte). Gross-/Kleinschreibung
// einheitlich erlaubt, gemischt nicht (BIP-173). false bei jedem Fehler.
bool dekodieren(const char* text, const char* hrp, uint8_t daten[32]);

}  // namespace nip19
}  // namespace bcon
