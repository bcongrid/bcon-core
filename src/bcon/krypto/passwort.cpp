#include "passwort.h"

#include <string.h>

#include "chachapoly.h"  // gleich_ct, nullen
#include "hmac.h"

namespace bcon {

void pbkdf2_sha256(const uint8_t* pw, size_t pw_n, const uint8_t* salz, size_t salz_n, uint32_t runden, uint8_t* out,
                   size_t out_n, Pause pause) {
  uint32_t block = 1;
  while (out_n) {
    uint8_t u[32], t[32];
    HmacSha256 h(pw, pw_n);
    h.update(salz, salz_n);
    uint8_t zaehler[4] = {uint8_t(block >> 24), uint8_t(block >> 16), uint8_t(block >> 8), uint8_t(block)};
    h.update(zaehler, 4);
    h.final(u);
    memcpy(t, u, 32);
    for (uint32_t i = 1; i < runden; ++i) {
      uint8_t v[32];
      hmac_sha256(pw, pw_n, u, 32, v);
      memcpy(u, v, 32);
      for (int k = 0; k < 32; ++k) t[k] ^= u[k];
      if (pause && i % kPauseAlle == 0) pause();
    }
    size_t n = out_n < 32 ? out_n : 32;
    memcpy(out, t, n);
    out += n;
    out_n -= n;
    ++block;
    nullen(u, sizeof u);
    nullen(t, sizeof t);
  }
}

namespace passwort {

bool setzen(const char* pw, const uint8_t salz[16], Hash& h, uint32_t runden) {
  size_t n = strlen(pw);
  if (n < kMinLaenge || n > kMaxLaenge || runden == 0) return false;
  memcpy(h.salz, salz, 16);
  h.runden = runden;
  pbkdf2_sha256(reinterpret_cast<const uint8_t*>(pw), n, h.salz, 16, runden, h.wert, 32);
  return true;
}

bool pruefen(const char* pw, const Hash& h, Pause pause) {
  if (!gesetzt(h)) return false;
  size_t n = strlen(pw);
  if (n == 0 || n > kMaxLaenge) return false;
  uint8_t w[32];
  pbkdf2_sha256(reinterpret_cast<const uint8_t*>(pw), n, h.salz, 16, h.runden, w, 32, pause);
  bool ok = gleich_ct(w, h.wert, 32);
  nullen(w, sizeof w);
  return ok;
}

}  // namespace passwort
}  // namespace bcon
