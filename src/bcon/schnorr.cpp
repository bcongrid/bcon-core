#include "schnorr.h"

#include "../secp256k1/include/secp256k1.h"
#include "../secp256k1/include/secp256k1_extrakeys.h"
#include "../secp256k1/include/secp256k1_schnorrsig.h"

namespace bcon {

namespace {
secp256k1_context* ctx() {
  static secp256k1_context* c = secp256k1_context_create(SECP256K1_CONTEXT_NONE);
  return c;
}
}  // namespace

bool schnorr_pruefen(const uint8_t pk[32], const uint8_t msg[32], const uint8_t sig[64]) {
  secp256k1_xonly_pubkey x;
  return ctx() && secp256k1_xonly_pubkey_parse(ctx(), &x, pk) && secp256k1_schnorrsig_verify(ctx(), sig, msg, 32, &x);
}

bool schnorr_signieren(const uint8_t sk[32], const uint8_t msg[32], const uint8_t* aux32, uint8_t sig_out[64],
                       uint8_t* pk_out) {
  secp256k1_keypair kp;
  if (!ctx() || !secp256k1_keypair_create(ctx(), &kp, sk)) return false;
  bool ok = secp256k1_schnorrsig_sign32(ctx(), sig_out, msg, &kp, aux32);
  if (ok && pk_out) {
    secp256k1_xonly_pubkey x;
    ok = secp256k1_keypair_xonly_pub(ctx(), &x, nullptr, &kp) && secp256k1_xonly_pubkey_serialize(ctx(), pk_out, &x);
  }
  // Schluesselpaar nicht im Speicher liegen lassen
  volatile uint8_t* p = reinterpret_cast<volatile uint8_t*>(&kp);
  for (size_t i = 0; i < sizeof kp; ++i) p[i] = 0;
  return ok;
}

}  // namespace bcon
