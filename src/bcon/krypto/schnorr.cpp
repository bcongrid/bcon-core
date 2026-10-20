#include "schnorr.h"

#include "../../secp256k1/include/secp256k1.h"
#include "../../secp256k1/include/secp256k1_ecdh.h"
#include "../../secp256k1/include/secp256k1_extrakeys.h"
#include "../../secp256k1/include/secp256k1_schnorrsig.h"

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

namespace {
int nur_x(unsigned char* out, const unsigned char* x32, const unsigned char*, void*) {
  for (int i = 0; i < 32; ++i) out[i] = x32[i];
  return 1;
}
}  // namespace

bool ecdh_x(const uint8_t sk[32], const uint8_t pk_xonly[32], uint8_t x_out[32]) {
  uint8_t c[33];
  c[0] = 0x02;  // x-only: gerades y (BIP-340)
  for (int i = 0; i < 32; ++i) c[1 + i] = pk_xonly[i];
  secp256k1_pubkey pk;
  return ctx() && secp256k1_ec_pubkey_parse(ctx(), &pk, c, 33) && secp256k1_ecdh(ctx(), x_out, &pk, sk, nur_x, nullptr);
}

bool ecdh_sha256(const uint8_t sk[32], const uint8_t pk33[33], uint8_t out[32]) {
  secp256k1_pubkey pk;
  return ctx() && secp256k1_ec_pubkey_parse(ctx(), &pk, pk33, 33) &&
         secp256k1_ecdh(ctx(), out, &pk, sk, secp256k1_ecdh_hash_function_sha256, nullptr);
}

bool pubkey33(const uint8_t sk[32], uint8_t pk33[33]) {
  secp256k1_pubkey pk;
  size_t n = 33;
  return ctx() && secp256k1_ec_pubkey_create(ctx(), &pk, sk) &&
         secp256k1_ec_pubkey_serialize(ctx(), pk33, &n, &pk, SECP256K1_EC_COMPRESSED) && n == 33;
}

bool privkey_gerade(const uint8_t sk[32], uint8_t sk_out[32]) {
  uint8_t pk[33];
  if (!pubkey33(sk, pk)) return false;
  for (int i = 0; i < 32; ++i) sk_out[i] = sk[i];
  return pk[0] == 0x02 || secp256k1_ec_seckey_negate(ctx(), sk_out);
}

}  // namespace bcon
