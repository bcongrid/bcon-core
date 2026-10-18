#include "nip44.h"

#include <string.h>

#include "../daten/base64.h"
#include "../krypto/chachapoly.h"
#include "../krypto/hmac.h"
#include "../krypto/schnorr.h"

namespace bcon {
namespace nip44 {

bool unterhaltungsschluessel(const uint8_t sk[32], const uint8_t pk_xonly[32], uint8_t ck[32]) {
  uint8_t x[32];
  if (!ecdh_x(sk, pk_xonly, x)) return false;
  static const char kSalz[] = "nip44-v2";
  hkdf_extract(reinterpret_cast<const uint8_t*>(kSalz), sizeof kSalz - 1, x, 32, ck);
  nullen(x, sizeof x);
  return true;
}

void nachrichtenschluessel(const uint8_t ck[32], const uint8_t nonce[32], uint8_t chacha_key[32],
                           uint8_t chacha_nonce[12], uint8_t hmac_key[32]) {
  uint8_t k[76];
  hkdf_expand(ck, nonce, 32, k, sizeof k);
  memcpy(chacha_key, k, 32);
  memcpy(chacha_nonce, k + 32, 12);
  memcpy(hmac_key, k + 44, 32);
  nullen(k, sizeof k);
}

size_t aufgefuellt(size_t n) {
  if (n <= 32) return 32;
  size_t naechste = 1;
  while (naechste < n) naechste <<= 1;  // 1 << (floor(log2(n - 1)) + 1)
  size_t stueck = naechste <= 256 ? 32 : naechste / 8;
  return stueck * ((n - 1) / stueck + 1);
}

size_t nutzlast_laenge(size_t n) { return base64_laenge(arbeit_groesse(n)); }

namespace {
void mac(const uint8_t hmac_key[32], const uint8_t nonce[32], const uint8_t* ct, size_t n, uint8_t out[32]) {
  HmacSha256 h(hmac_key, 32);
  h.update(nonce, 32);  // AAD = Nonce
  h.update(ct, n);
  h.final(out);
}
}  // namespace

size_t verschluesseln(const uint8_t ck[32], const uint8_t nonce[32], const uint8_t* pt, size_t n, char* out,
                      size_t cap, uint8_t* arbeit, size_t arbeit_cap) {
  if (n < 1 || n > kMaxKlartext) return 0;
  size_t pad = aufgefuellt(n), gesamt = arbeit_groesse(n);
  if (arbeit_cap < gesamt || cap < base64_laenge(gesamt) + 1) return 0;
  uint8_t ckey[32], cnonce[12], hkey[32];
  nachrichtenschluessel(ck, nonce, ckey, cnonce, hkey);
  uint8_t* ct = arbeit + 33;
  ct[0] = static_cast<uint8_t>(n >> 8);
  ct[1] = static_cast<uint8_t>(n);
  memcpy(ct + 2, pt, n);
  memset(ct + 2 + n, 0, pad - n);
  chacha20_xor(ckey, 0, cnonce, ct, ct, 2 + pad);
  arbeit[0] = 2;
  memcpy(arbeit + 1, nonce, 32);
  mac(hkey, nonce, ct, 2 + pad, ct + 2 + pad);
  nullen(ckey, sizeof ckey);
  nullen(hkey, sizeof hkey);
  return base64_kodieren(arbeit, gesamt, out, cap);
}

size_t verschluesseln_zufall(const uint8_t ck[32], void (*zufall)(uint8_t* p, size_t n), const uint8_t* pt, size_t n,
                             char* out, size_t cap, uint8_t* arbeit, size_t arbeit_cap) {
  uint8_t nonce[32];
  zufall(nonce, 32);
  return verschluesseln(ck, nonce, pt, n, out, cap, arbeit, arbeit_cap);
}

long entschluesseln(const uint8_t ck[32], const char* nutzlast, size_t len, uint8_t* pt, size_t cap, uint8_t* arbeit,
                    size_t arbeit_cap) {
  if (len && nutzlast[0] == '#') return kNichtUnterstuetzt;
  if (len < 132 || len > 87472) return kGroesse;
  long d = base64_dekodieren(nutzlast, len, arbeit, arbeit_cap);
  if (d == -1 && len / 4 * 3 > arbeit_cap) return kPuffer;
  if (d < 0) return kBase64;
  if (d < 99 || d > 65603) return kGroesse;
  if (arbeit[0] != 2) return kVersion;
  const uint8_t* nonce = arbeit + 1;
  uint8_t* ct = arbeit + 33;
  size_t ct_n = static_cast<size_t>(d) - 65;
  uint8_t ckey[32], cnonce[12], hkey[32], m[32];
  nachrichtenschluessel(ck, nonce, ckey, cnonce, hkey);
  mac(hkey, nonce, ct, ct_n, m);
  bool ok = gleich_ct(m, ct + ct_n, 32);
  nullen(hkey, sizeof hkey);
  if (!ok) {
    nullen(ckey, sizeof ckey);
    return kMac;
  }
  chacha20_xor(ckey, 0, cnonce, ct, ct, ct_n);
  nullen(ckey, sizeof ckey);
  size_t n = static_cast<size_t>(ct[0]) << 8 | ct[1];
  if (n < 1 || ct_n != 2 + aufgefuellt(n)) {
    nullen(ct, ct_n);
    return kAuffuellung;
  }
  if (cap < n) {
    nullen(ct, ct_n);
    return kPuffer;
  }
  memcpy(pt, ct + 2, n);
  nullen(ct, ct_n);
  return static_cast<long>(n);
}

}  // namespace nip44
}  // namespace bcon
