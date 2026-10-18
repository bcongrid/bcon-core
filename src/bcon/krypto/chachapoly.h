// bcon_core/chachapoly: ChaCha20, Poly1305 und AEAD_CHACHA20_POLY1305 nach RFC 8439 (Apache-2.0).
// Portabel, ohne dynamischen Speicher, nativ gegen die RFC-Testvektoren geprueft. Gebraucht fuer NIP-44 (ChaCha20)
// und Noise nach BOLT 8 (AEAD). Poly1305 nach dem gemeinfreien Verfahren "poly1305-donna" (32 Bit, 5 x 26 Bit).
#pragma once
#include <stddef.h>
#include <stdint.h>

namespace bcon {

// Ein 64-Byte-Block Schluesselstrom (RFC 8439 §2.3): 32-Bit-Zaehler, 96-Bit-Nonce.
void chacha20_block(const uint8_t key[32], uint32_t zaehler, const uint8_t nonce[12], uint8_t out[64]);
// in XOR Schluesselstrom ab Blockzaehler `zaehler` (in == out erlaubt).
void chacha20_xor(const uint8_t key[32], uint32_t zaehler, const uint8_t nonce[12], const uint8_t* in, uint8_t* out,
                  size_t n);

class Poly1305 {
 public:
  explicit Poly1305(const uint8_t key[32]);
  void update(const uint8_t* m, size_t n);
  void final(uint8_t tag[16]);

 private:
  void bloecke(const uint8_t* m, size_t n, bool letzter);
  uint32_t r_[5], h_[5], pad_[4];
  uint8_t buf_[16];
  size_t rest_ = 0;
};
void poly1305(const uint8_t key[32], const uint8_t* m, size_t n, uint8_t tag[16]);

// AEAD (RFC 8439 §2.8). ct darf gleich pt sein. Liefert immer true beim Versiegeln.
void aead_versiegeln(const uint8_t key[32], const uint8_t nonce[12], const uint8_t* aad, size_t aad_n,
                     const uint8_t* pt, size_t n, uint8_t* ct, uint8_t tag[16]);
// Oeffnen: false bei falschem Tag (dann ist pt unbestimmt und wird genullt). pt darf gleich ct sein.
bool aead_oeffnen(const uint8_t key[32], const uint8_t nonce[12], const uint8_t* aad, size_t aad_n,
                  const uint8_t* ct, size_t n, const uint8_t tag[16], uint8_t* pt);

// Vergleich in konstanter Zeit (true = gleich).
bool gleich_ct(const uint8_t* a, const uint8_t* b, size_t n);
// Geheimnis sicher nullen (wird nicht wegoptimiert).
void nullen(void* p, size_t n);

}  // namespace bcon
