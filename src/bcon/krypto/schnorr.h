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

// ECDH auf secp256k1 (Modul ecdh, seit 14.10.2026) – ein Kontext, ein Baustein fuer NIP-44 und Noise/BOLT 8.
// NIP-44: gemeinsame x-Koordinate, ungehasht; pk als x-only (32 B, gerades y). false bei ungueltigen Schluesseln.
bool ecdh_x(const uint8_t sk[32], const uint8_t pk_xonly[32], uint8_t x_out[32]);
// BOLT 8: SHA-256 ueber den komprimierten gemeinsamen Punkt (33 B); pk komprimiert (33 B, 02/03).
bool ecdh_sha256(const uint8_t sk[32], const uint8_t pk33[33], uint8_t out[32]);
// Oeffentlicher Schluessel komprimiert (33 B) zu sk. false bei ungueltigem sk.
bool pubkey33(const uint8_t sk[32], uint8_t pk33[33]);
// Privater Schluessel, dessen Punkt gerades y hat (BIP-340/lift_x): sk selbst oder n - sk. Fuer Noise mit x-only-
// Nostr-Schluesseln (bcon-mail §4a): der Empfaenger rechnet mit sk_out gegen 02‖x. false bei ungueltigem sk.
bool privkey_gerade(const uint8_t sk[32], uint8_t sk_out[32]);

}  // namespace bcon
