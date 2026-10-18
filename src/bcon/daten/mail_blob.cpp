#include "mail_blob.h"

#include <string.h>

#include "../krypto/chachapoly.h"  // nullen
#include "../krypto/hmac.h"
#include "../krypto/schnorr.h"
#include "../krypto/sha256.h"

namespace bcon {
namespace mail {

bool schluessel(const uint8_t priv[32], const uint8_t pub_ander[32], const uint8_t pub_a[32], const uint8_t pub_e[32],
                uint8_t k[32]) {
  uint8_t x[32], prk[32], info[64];
  if (!ecdh_x(priv, pub_ander, x)) return false;
  hkdf_extract(reinterpret_cast<const uint8_t*>(kSalz), sizeof kSalz - 1, x, 32, prk);
  memcpy(info, pub_a, 32);
  memcpy(info + 32, pub_e, 32);
  bool ok = hkdf_expand(prk, info, sizeof info, k, 32);
  nullen(x, sizeof x), nullen(prk, sizeof prk);
  return ok;
}

void kennung(const uint8_t* umschlag, size_t n, uint8_t out[8]) {
  uint8_t h[32];
  sha256(umschlag, n, h);
  memcpy(out, h, 8);
}

}  // namespace mail
}  // namespace bcon
