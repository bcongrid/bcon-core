// BIP-340-Schnorr (Nostr-Signaturen) mit libsecp256k1 v0.6.0 (MIT, src/secp256k1, nur schnorrsig/extrakeys).
// Auf dem ESP32-C3 ca. 18 ms je Pruefung statt ca. 390 ms mit mbedtls (Messung R1a, bcon-mbs docs/MESSUNGEN.md).
// Der Kontext wird beim ersten Aufruf angelegt (ca. 200 B); Pruefen braucht keine Zufallszahlen.
#pragma once
#include <stddef.h>
#include <stdint.h>

namespace bcon {

// true, wenn sig (64 B) eine gueltige BIP-340-Signatur von pk (x-only, 32 B) ueber msg (32 B) ist.
bool schnorr_pruefen(const uint8_t pk[32], const uint8_t msg[32], const uint8_t sig[64]);

// Signieren (BIP-340, mit Hilfszufall aux32, darf nullptr sein). sk = privater Schluessel (32 B).
// Liefert zusaetzlich den x-only-Schluessel (pk_out, darf nullptr sein). false bei ungueltigem sk.
bool schnorr_signieren(const uint8_t sk[32], const uint8_t msg[32], const uint8_t* aux32, uint8_t sig_out[64],
                       uint8_t* pk_out = nullptr);

}  // namespace bcon
