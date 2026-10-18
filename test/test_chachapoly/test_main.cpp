// Kern-Test chachapoly + hmac: offizielle Vektoren aus RFC 8439 (ChaCha20, Poly1305, AEAD), RFC 4231 (HMAC-SHA256)
// und RFC 5869 (HKDF-SHA256). Der AEAD-Vektor wird ohne den RFC-Klartext geprueft: der offizielle Geheimtext muss sich
// mit dem offiziellen Tag oeffnen lassen und beim erneuten Versiegeln exakt wieder herauskommen.
#include <stdio.h>
#include <string.h>
#include <unity.h>

#include <bcon/krypto/chachapoly.h>
#include <bcon/krypto/hmac.h>

using namespace bcon;

void setUp() {}
void tearDown() {}

static size_t hex(const char* h, uint8_t* out) {
  size_t n = 0;
  for (; h[0] && h[1]; h += 2) {
    unsigned v;
    sscanf(h, "%2x", &v);
    out[n++] = static_cast<uint8_t>(v);
  }
  return n;
}

void test_chacha20_block_2_3_2() {
  uint8_t key[32], nonce[12], erw[64], out[64];
  hex("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f", key);
  hex("000000090000004a00000000", nonce);
  hex("10f1e7e4d13b5915500fdd1fa32071c4c7d1f4c733c068030422aa9ac3d46c4e"
      "d2826446079faa0914c2d705d98b02a2b5129cd1de164eb9cbd083e8a2503c4e",
      erw);
  chacha20_block(key, 1, nonce, out);
  TEST_ASSERT_EQUAL_HEX8_ARRAY(erw, out, 64);
}

void test_chacha20_nullschluessel_a1() {
  // RFC 8439 Anhang A.1, Testvektor 1: Schluessel und Nonce 0, Zaehler 0
  uint8_t key[32] = {0}, nonce[12] = {0}, erw[64], out[64];
  hex("76b8e0ada0f13d90405d6ae55386bd28bdd219b8a08ded1aa836efcc8b770dc7"
      "da41597c5157488d7724e03fb8d84a376a43b8f41518a11cc387b669b2ee6586",
      erw);
  chacha20_block(key, 0, nonce, out);
  TEST_ASSERT_EQUAL_HEX8_ARRAY(erw, out, 64);
}

void test_poly1305_2_5_2() {
  uint8_t key[32], erw[16], tag[16];
  hex("85d6be7857556d337f4452fe42d506a80103808afb0db2fd4abff6af4149f51b", key);
  hex("a8061dc1305136c6c22b8baf0c0127a9", erw);
  const char* m = "Cryptographic Forum Research Group";
  poly1305(key, reinterpret_cast<const uint8_t*>(m), strlen(m), tag);
  TEST_ASSERT_EQUAL_HEX8_ARRAY(erw, tag, 16);
  // stueckweise (ungerade Teile) muss dasselbe ergeben
  Poly1305 p(key);
  p.update(reinterpret_cast<const uint8_t*>(m), 5);
  p.update(reinterpret_cast<const uint8_t*>(m) + 5, 17);
  p.update(reinterpret_cast<const uint8_t*>(m) + 22, strlen(m) - 22);
  p.final(tag);
  TEST_ASSERT_EQUAL_HEX8_ARRAY(erw, tag, 16);
}

void test_aead_2_8_2() {
  uint8_t key[32], nonce[12], aad[12], ct[114], tag[16], pt[114], ct2[114], tag2[16];
  hex("808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f", key);
  hex("070000004041424344454647", nonce);
  hex("50515253c0c1c2c3c4c5c6c7", aad);
  size_t n = hex(
      "d31a8d34648e60db7b86afbc53ef7ec2a4aded51296e08fea9e2b5a736ee62d6"
      "3dbea45e8ca9671282fafb69da92728b1a71de0a9e060b2905d6a5b67ecd3b36"
      "92ddbd7f2d778b8c9803aee328091b58fab324e4fad675945585808b4831d7bc"
      "3ff4def08e4b7a9de576d26586cec64b6116",
      ct);
  TEST_ASSERT_EQUAL(114, n);
  hex("1ae10b594f09e26a7e902ecbd0600691", tag);
  TEST_ASSERT_TRUE(aead_oeffnen(key, nonce, aad, 12, ct, n, tag, pt));
  for (size_t i = 0; i < n; ++i) TEST_ASSERT_TRUE(pt[i] >= 0x20 && pt[i] < 0x7f);  // Klartext ist ASCII-Text
  aead_versiegeln(key, nonce, aad, 12, pt, n, ct2, tag2);
  TEST_ASSERT_EQUAL_HEX8_ARRAY(ct, ct2, n);
  TEST_ASSERT_EQUAL_HEX8_ARRAY(tag, tag2, 16);
  // ein Bit falsch: abgelehnt, Ausgabe genullt
  ct2[50] ^= 1;
  uint8_t pt2[114];
  TEST_ASSERT_FALSE(aead_oeffnen(key, nonce, aad, 12, ct2, n, tag, pt2));
  for (size_t i = 0; i < n; ++i) TEST_ASSERT_EQUAL(0, pt2[i]);
  // AAD falsch: abgelehnt
  aad[0] ^= 1;
  TEST_ASSERT_FALSE(aead_oeffnen(key, nonce, aad, 12, ct, n, tag, pt2));
}

void test_aead_rundreise_laengen() {
  uint8_t key[32], nonce[12] = {1, 2, 3}, buf[200], ct[200], pt[200], tag[16];
  for (int i = 0; i < 32; ++i) key[i] = static_cast<uint8_t>(i * 7);
  for (int i = 0; i < 200; ++i) buf[i] = static_cast<uint8_t>(i);
  static const size_t laengen[] = {0, 1, 15, 16, 17, 63, 64, 65, 200};
  for (size_t n : laengen) {
    aead_versiegeln(key, nonce, nullptr, 0, buf, n, ct, tag);
    TEST_ASSERT_TRUE(aead_oeffnen(key, nonce, nullptr, 0, ct, n, tag, pt));
    if (n) TEST_ASSERT_EQUAL_MEMORY(buf, pt, n);
  }
}

void test_hmac_4231() {
  uint8_t k[131], d[64], erw[32], out[32];
  size_t kn = hex("0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b", k);
  size_t dn = hex("4869205468657265", d);
  hex("b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7", erw);
  hmac_sha256(k, kn, d, dn, out);
  TEST_ASSERT_EQUAL_HEX8_ARRAY(erw, out, 32);
  kn = hex("4a656665", k);
  dn = hex("7768617420646f2079612077616e7420666f72206e6f7468696e673f", d);
  hex("5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843", erw);
  hmac_sha256(k, kn, d, dn, out);
  TEST_ASSERT_EQUAL_HEX8_ARRAY(erw, out, 32);
  memset(k, 0xaa, 131);  // Test Case 6: Schluessel laenger als ein Block
  dn = hex("54657374205573696e67204c6172676572205468616e20426c6f636b2d53697a65204b6579202d2048617368204b6579204669727374",
           d);
  hex("60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54", erw);
  hmac_sha256(k, 131, d, dn, out);
  TEST_ASSERT_EQUAL_HEX8_ARRAY(erw, out, 32);
}

void test_hkdf_5869_a1() {
  uint8_t ikm[22], salt[13], info[10], prk[32], okm[42], erw_prk[32], erw_okm[42];
  hex("0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b", ikm);
  hex("000102030405060708090a0b0c", salt);
  hex("f0f1f2f3f4f5f6f7f8f9", info);
  hex("077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5", erw_prk);
  hex("3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865", erw_okm);
  hkdf_extract(salt, 13, ikm, 22, prk);
  TEST_ASSERT_EQUAL_HEX8_ARRAY(erw_prk, prk, 32);
  TEST_ASSERT_TRUE(hkdf_expand(prk, info, 10, okm, 42));
  TEST_ASSERT_EQUAL_HEX8_ARRAY(erw_okm, okm, 42);
  TEST_ASSERT_FALSE(hkdf_expand(prk, info, 10, okm, 255 * 32 + 1));
}

int main(int, char**) {
  UNITY_BEGIN();
  RUN_TEST(test_chacha20_block_2_3_2);
  RUN_TEST(test_chacha20_nullschluessel_a1);
  RUN_TEST(test_poly1305_2_5_2);
  RUN_TEST(test_aead_2_8_2);
  RUN_TEST(test_aead_rundreise_laengen);
  RUN_TEST(test_hmac_4231);
  RUN_TEST(test_hkdf_5869_a1);
  return UNITY_END();
}
