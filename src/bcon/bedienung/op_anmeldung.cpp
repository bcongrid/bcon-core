#include "op_anmeldung.h"

#include <string.h>

#include "../krypto/schnorr.h"
#include "../krypto/sha256.h"

namespace bcon {
namespace op {

bool enthalten(const Liste& l, const uint8_t pk[32]) {
  for (int i = 0; i < l.n && i < kMax; ++i)
    if (!memcmp(l.pk[i], pk, 32)) return true;
  return false;
}

bool hinzufuegen(Liste& l, const uint8_t pk[32]) {
  if (l.n >= kMax || enthalten(l, pk)) return false;
  memcpy(l.pk[l.n++], pk, 32);
  return true;
}

bool entfernen(Liste& l, const uint8_t pk[32]) {
  for (int i = 0; i < l.n && i < kMax; ++i)
    if (!memcmp(l.pk[i], pk, 32)) {
      memmove(l.pk[i], l.pk[i + 1], static_cast<size_t>(l.n - i - 1) * 32);
      --l.n;
      memset(l.pk[l.n], 0, 32);
      return true;
    }
  return false;
}

void nachricht(const uint8_t nonce[kNonce], const char* zweck, uint8_t out[32]) {
  static const char kDomaene[] = "bcon-webui-op1";
  static const uint8_t kNull = 0;
  Sha256 h;
  h.update(kDomaene, sizeof kDomaene - 1);
  h.update(&kNull, 1);
  h.update(zweck, strlen(zweck));
  h.update(&kNull, 1);
  h.update(nonce, kNonce);
  h.final(out);
}

bool pruefen(const uint8_t pk[32], const uint8_t nonce[kNonce], const char* zweck, const uint8_t sig[64]) {
  uint8_t m[32];
  nachricht(nonce, zweck, m);
  return schnorr_pruefen(pk, m, sig);
}

bool hex_lesen(const char* s, uint8_t* out, size_t n) {
  if (!s || strlen(s) != 2 * n) return false;
  for (size_t i = 0; i < n; ++i) {
    int v[2];
    for (int k = 0; k < 2; ++k) {
      char c = s[2 * i + k];
      if (c >= '0' && c <= '9') v[k] = c - '0';
      else if (c >= 'a' && c <= 'f') v[k] = c - 'a' + 10;
      else if (c >= 'A' && c <= 'F') v[k] = c - 'A' + 10;
      else return false;
    }
    out[i] = static_cast<uint8_t>(v[0] << 4 | v[1]);
  }
  return true;
}

void hex_schreiben(const uint8_t* p, size_t n, char* out) {
  static const char kH[] = "0123456789abcdef";
  for (size_t i = 0; i < n; ++i) {
    out[2 * i] = kH[p[i] >> 4];
    out[2 * i + 1] = kH[p[i] & 15];
  }
  out[2 * n] = 0;
}

}  // namespace op
}  // namespace bcon
