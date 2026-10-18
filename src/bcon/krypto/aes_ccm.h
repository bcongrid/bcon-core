// bcon_core/aes_ccm: AES-256 (nur Vorwaertsrichtung) und CCM nach RFC 3610 / NIST SP 800-38C (Apache-2.0), 19.10.2026.
// Fuer bcon-mail (SPEZ bcon-mail §4): Nonce 12 Byte (L = 3, Nachricht hoechstens 16 MB), Tag 8 Byte. Portabel ohne
// mbedTLS, damit der native Test (MSVC/ASan) dieselbe Umsetzung prueft, die auf dem Geraet laeuft. Tabellen-AES:
// nicht zeitkonstant gegen Cache-Angriffe auf demselben Rechner (auf ESP32 ohne fremden Code unkritisch).
#pragma once
#include <stddef.h>
#include <stdint.h>

namespace bcon {

struct Aes256 {
  uint32_t rk[60];
};
void aes256_schluessel(Aes256& a, const uint8_t key[32]);
void aes256_block(const Aes256& a, const uint8_t in[16], uint8_t out[16]);

constexpr size_t kCcmNonce = 12, kCcmTag = 8;
// out: n + 8 Byte (Chiffrat ‖ Tag). aad hoechstens 65279 Byte. false bei unzulaessiger Laenge.
bool ccm_versiegeln(const uint8_t key[32], const uint8_t nonce[kCcmNonce], const uint8_t* aad, size_t aad_n,
                    const uint8_t* pt, size_t n, uint8_t* out);
// in: n Byte (Chiffrat ‖ Tag, n >= 8), out: n - 8 Byte. false = Tag falsch (out wird genullt) oder Laenge unzulaessig.
// Der Tag-Vergleich laeuft in konstanter Zeit.
bool ccm_oeffnen(const uint8_t key[32], const uint8_t nonce[kCcmNonce], const uint8_t* aad, size_t aad_n,
                 const uint8_t* in, size_t n, uint8_t* out);

}  // namespace bcon
