#include "mail_blob.h"

#include <string.h>

#include "../krypto/chachapoly.h"  // nullen
#include "../krypto/noise.h"
#include "../krypto/schnorr.h"
#include "../krypto/sha256.h"

namespace bcon {
namespace mail {

namespace {
constexpr size_t kPrologN = sizeof kProlog - 1;

void prolog_bauen(const uint8_t kopf[kKopf], uint8_t p[kPrologN + kKopf]) {
  memcpy(p, kProlog, kPrologN);
  memcpy(p + kPrologN, kopf, kKopf);
}
}  // namespace

bool kopf_lesen(const uint8_t* u, size_t n, Kopf& k) {
  if (n < kZusatz || u[0] != kVersion) return false;
  k.version = u[0];
  k.art = u[1];
  k.zeit = u[2] | u[3] << 8 | u[4] << 16 | static_cast<uint32_t>(u[5]) << 24;
  memcpy(k.ziel, u + 6, 8);
  return true;
}

const char* pruefen(const uint8_t* u, size_t n, const uint8_t p[32], uint32_t jetzt) {
  Kopf k;
  if (!kopf_lesen(u, n, k)) return "invalid: not a bcon-mail envelope (v1)";
  if (memcmp(k.ziel, p, 8)) return "invalid: envelope target does not match p tag";
  if (jetzt && k.zeit > jetzt + 86400u) return "invalid: envelope time in the future";
  return nullptr;
}

size_t versiegeln(const uint8_t priv_a[32], const uint8_t pub_e[32], uint8_t art, uint32_t zeit,
                  const uint8_t e_priv[32], const uint8_t* brief, size_t n, uint8_t* out, size_t cap) {
  if (cap < kKopf) return 0;
  out[0] = kVersion;
  out[1] = art;
  for (int i = 0; i < 4; ++i) out[2 + i] = static_cast<uint8_t>(zeit >> (8 * i));
  memcpy(out + 6, pub_e, 8);
  uint8_t rs[33], pro[kPrologN + kKopf];
  rs[0] = 0x02;  // lift_x: gerades y
  memcpy(rs + 1, pub_e, 32);
  prolog_bauen(out, pro);
  size_t m = noise::x_schreiben(priv_a, rs, e_priv, pro, sizeof pro, brief, n, out + kKopf, cap - kKopf);
  return m ? kKopf + m : 0;
}

long oeffnen(const uint8_t priv_e[32], const uint8_t* u, size_t n, uint8_t* brief, size_t cap, uint8_t absender[32]) {
  Kopf k;
  if (!kopf_lesen(u, n, k)) return -1;
  uint8_t sk[32], pro[kPrologN + kKopf], rs[33];
  if (!privkey_gerade(priv_e, sk)) return -1;
  prolog_bauen(u, pro);
  long m = noise::x_lesen(sk, pro, sizeof pro, u + kKopf, n - kKopf, brief, cap, rs);
  nullen(sk, sizeof sk);
  if (m >= 0) memcpy(absender, rs + 1, 32);
  return m;
}

void kennung(const uint8_t* umschlag, size_t n, uint8_t out[8]) {
  uint8_t h[32];
  sha256(umschlag, n, h);
  memcpy(out, h, 8);
}

}  // namespace mail
}  // namespace bcon
