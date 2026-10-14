#include "hmac.h"

#include <string.h>

#include "chachapoly.h"  // nullen

namespace bcon {

HmacSha256::HmacSha256(const uint8_t* key, size_t key_n) {
  uint8_t k[64] = {0};
  if (key_n > 64) sha256(key, key_n, k);
  else if (key_n) memcpy(k, key, key_n);
  uint8_t pad[64];
  for (int i = 0; i < 64; ++i) pad[i] = k[i] ^ 0x36;
  innen_.update(pad, 64);
  for (int i = 0; i < 64; ++i) pad[i] = k[i] ^ 0x5c;
  aussen_.update(pad, 64);
  nullen(k, sizeof k);
  nullen(pad, sizeof pad);
}

void HmacSha256::update(const void* p, size_t n) { innen_.update(p, n); }

void HmacSha256::final(uint8_t out[32]) {
  uint8_t h[32];
  innen_.final(h);
  aussen_.update(h, 32);
  aussen_.final(out);
  nullen(h, sizeof h);
}

void hmac_sha256(const uint8_t* key, size_t key_n, const void* msg, size_t n, uint8_t out[32]) {
  HmacSha256 h(key, key_n);
  h.update(msg, n);
  h.final(out);
}

void hkdf_extract(const uint8_t* salt, size_t salt_n, const uint8_t* ikm, size_t ikm_n, uint8_t prk[32]) {
  static const uint8_t null32[32] = {0};
  if (!salt || !salt_n) salt = null32, salt_n = 32;  // RFC 5869: ohne Salz HashLen Nullbytes
  hmac_sha256(salt, salt_n, ikm, ikm_n, prk);
}

bool hkdf_expand(const uint8_t prk[32], const uint8_t* info, size_t info_n, uint8_t* out, size_t n) {
  if (n > 255 * 32) return false;
  uint8_t t[32];
  size_t t_n = 0;
  for (uint8_t i = 1; n; ++i) {
    HmacSha256 h(prk, 32);
    h.update(t, t_n);
    if (info_n) h.update(info, info_n);
    h.update(&i, 1);
    h.final(t);
    t_n = 32;
    size_t k = n < 32 ? n : 32;
    memcpy(out, t, k);
    out += k;
    n -= k;
  }
  nullen(t, sizeof t);
  return true;
}

}  // namespace bcon
