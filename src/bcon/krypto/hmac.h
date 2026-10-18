// bcon_core/hmac: HMAC-SHA256 (RFC 2104/4231) und HKDF-SHA256 (RFC 5869), portabel (Apache-2.0).
// Gebraucht fuer NIP-44 (HKDF, HMAC) und Noise nach BOLT 8 (HKDF mit zwei Ausgaben).
#pragma once
#include <stddef.h>
#include <stdint.h>

#include "sha256.h"

namespace bcon {

class HmacSha256 {
 public:
  HmacSha256(const uint8_t* key, size_t key_n);
  void update(const void* p, size_t n);
  void final(uint8_t out[32]);

 private:
  Sha256 innen_, aussen_;
};
void hmac_sha256(const uint8_t* key, size_t key_n, const void* msg, size_t n, uint8_t out[32]);

// HKDF-Extract: prk = HMAC(salt, ikm)
void hkdf_extract(const uint8_t* salt, size_t salt_n, const uint8_t* ikm, size_t ikm_n, uint8_t prk[32]);
// HKDF-Expand: hoechstens 255 * 32 Byte. false bei zu grossem n.
bool hkdf_expand(const uint8_t prk[32], const uint8_t* info, size_t info_n, uint8_t* out, size_t n);

}  // namespace bcon
