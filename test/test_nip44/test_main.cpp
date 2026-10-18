// Kern-Test nip44 (+ base64, ECDH): offizielle Vektoren aus paulmillr/nip44 (nip44.vectors.json, v2.valid:
// get_conversation_key, get_message_keys, calc_padded_len; Eingaben von encrypt_decrypt 1-3). Die vollstaendigen
// Nutzlasten stammen aus einer unabhaengigen Gegenrechnung (tools/nip44_ref.mjs: Node + @noble/curves/hashes +
// Node-ChaCha20), deren Unterhaltungsschluessel mit den offiziellen uebereinstimmen. Dazu Manipulationstests.
#include <stdio.h>
#include <string.h>
#include <unity.h>

#include <bcon/daten/base64.h>
#include <bcon/krypto/chachapoly.h>
#include <bcon/krypto/hmac.h>
#include <bcon/nostr/nip44.h>
#include <bcon/krypto/schnorr.h>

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

static uint8_t g_arbeit[70000];

void test_base64() {
  char t[16];
  uint8_t b[16];
  TEST_ASSERT_EQUAL(4, base64_kodieren(reinterpret_cast<const uint8_t*>("M"), 1, t, sizeof t));
  TEST_ASSERT_EQUAL_STRING("TQ==", t);
  base64_kodieren(reinterpret_cast<const uint8_t*>("Ma"), 2, t, sizeof t);
  TEST_ASSERT_EQUAL_STRING("TWE=", t);
  base64_kodieren(reinterpret_cast<const uint8_t*>("Man"), 3, t, sizeof t);
  TEST_ASSERT_EQUAL_STRING("TWFu", t);
  TEST_ASSERT_EQUAL(2, base64_dekodieren("TWE=", 4, b, sizeof b));
  TEST_ASSERT_EQUAL(-1, base64_dekodieren("TW=E", 4, b, sizeof b));
  TEST_ASSERT_EQUAL(-1, base64_dekodieren("TWE", 3, b, sizeof b));
  TEST_ASSERT_EQUAL(-1, base64_dekodieren("T!E=", 4, b, sizeof b));
}

void test_conversation_key_offiziell() {
  static const char* v[][3] = {
      {"315e59ff51cb9209768cf7da80791ddcaae56ac9775eb25b6dee1234bc5d2268",
       "c2f9d9948dc8c7c38321e4b85c8558872eafa0641cd269db76848a6073e69133",
       "3dfef0ce2a4d80a25e7a328accf73448ef67096f65f79588e358d9a0eb9013f1"},
      {"a1e37752c9fdc1273be53f68c5f74be7c8905728e8de75800b94262f9497c86e",
       "03bb7947065dde12ba991ea045132581d0954f042c84e06d8c00066e23c1a800",
       "4d14f36e81b8452128da64fe6f1eae873baae2f444b02c950b90e43553f2178b"},
      {"98a5902fd67518a0c900f0fb62158f278f94a21d6f9d33d30cd3091195500311",
       "aae65c15f98e5e677b5050de82e3aba47a6fe49b3dab7863cf35d9478ba9f7d1",
       "9c00b769d5f54d02bf175b7284a1cbd28b6911b06cda6666b2243561ac96bad7"},
      {"86ae5ac8034eb2542ce23ec2f84375655dab7f836836bbd3c54cefe9fdc9c19f",
       "59f90272378089d73f1339710c02e2be6db584e9cdbe86eed3578f0c67c23585",
       "19f934aafd3324e8415299b64df42049afaa051c71c98d0aa10e1081f2e3e2ba"},
  };
  for (auto& e : v) {
    uint8_t sk[32], pk[32], erw[32], ck[32];
    hex(e[0], sk), hex(e[1], pk), hex(e[2], erw);
    TEST_ASSERT_TRUE(nip44::unterhaltungsschluessel(sk, pk, ck));
    TEST_ASSERT_EQUAL_HEX8_ARRAY(erw, ck, 32);
  }
}

void test_message_keys_offiziell() {
  uint8_t ck[32], nonce[32], k[32], n[12], h[32], ek[32], en[12], eh[32];
  hex("a1a3d60f3470a8612633924e91febf96dc5366ce130f658b1f0fc652c20b3b54", ck);
  static const char* v[][4] = {
      {"e1e6f880560d6d149ed83dcc7e5861ee62a5ee051f7fde9975fe5d25d2a02d72",
       "f145f3bed47cb70dbeaac07f3a3fe683e822b3715edb7c4fe310829014ce7d76", "c4ad129bb01180c0933a160c",
       "027c1db445f05e2eee864a0975b0ddef5b7110583c8c192de3732571ca5838c4"},
      {"e1d6d28c46de60168b43d79dacc519698512ec35e8ccb12640fc8e9f26121101",
       "e35b88f8d4a8f1606c5082f7a64b100e5d85fcdb2e62aeafbec03fb9e860ad92", "22925e920cee4a50a478be90",
       "46a7c55d4283cb0df1d5e29540be67abfe709e3b2e14b7bf9976e6df994ded30"},
  };
  for (auto& e : v) {
    hex(e[0], nonce), hex(e[1], ek), hex(e[2], en), hex(e[3], eh);
    nip44::nachrichtenschluessel(ck, nonce, k, n, h);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(ek, k, 32);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(en, n, 12);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(eh, h, 32);
  }
}

void test_padded_len_offiziell() {
  static const size_t v[][2] = {{16, 32},   {32, 32},   {33, 64},   {37, 64},    {45, 64},    {49, 64},
                                {64, 64},   {65, 96},   {100, 128}, {111, 128},  {200, 224},  {250, 256},
                                {320, 320}, {383, 384}, {384, 384}, {400, 448},  {500, 512},  {512, 512},
                                {515, 640}, {700, 768}, {800, 896}, {900, 1024}, {1020, 1024}, {65536, 65536}};
  for (auto& e : v) TEST_ASSERT_EQUAL_UINT32(e[1], nip44::aufgefuellt(e[0]));
}

struct Fall {
  const char *sk, *pk, *ck, *nonce, *pt, *nutzlast;
};
static const Fall kFaelle[] = {
    {"0000000000000000000000000000000000000000000000000000000000000001",
     "c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5",
     "c41c775356fd92eadc63ff5a0dc1da211b268cbea22316767095b2871ea1412d",
     "0000000000000000000000000000000000000000000000000000000000000001", "61",
     "AgAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAABee0G5VSK0/9YypIObAtDKfYEAjD35uVkHyB0F4DwrcNaCXlCWZKaArsGrY6M9wnuTMxWfp1RTN9Xga8no+kF5Vsb"},
    {"0000000000000000000000000000000000000000000000000000000000000002",
     "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798",
     "c41c775356fd92eadc63ff5a0dc1da211b268cbea22316767095b2871ea1412d",
     "f00000000000000000000000000000f00000000000000000000000000000000f", "f09f8d95f09fab83",
     "AvAAAAAAAAAAAAAAAAAAAPAAAAAAAAAAAAAAAAAAAAAPSKSK6is9ngkX2+cSq85Th16oRTISAOfhStnixqZziKMDvB0QQzgFZdjLTPicCJaV8nDITO+QfaQ61+KbWQIOO2Yj"},
    {"5c0c523f52a5b6fad39ed2403092df8cebc36318b39383bca6c00808626fab3a",
     "fa3b4f81a620c66514bda0302847df167ed02a483141b5939e57bdd0cf76ad3b",
     "3e2b52a63be47d34fe0a80e34e73d436d6963bc8f39827f327057a9986c20a45",
     "b635236c42db20f021bb8d1cdff5ca75dd1a0cc72ea742ad750f33010b24f73b",
     "e8a1a8e3839de3818241e9b797c592c3a9efbca2e9808dc39cc39fc2aac485c3b1e4b882e39080f0a08080",
     "ArY1I2xC2yDwIbuNHN/1ynXdGgzHLqdCrXUPMwELJPc7s7JqlCMJBAIIjfkpHReBPXeoMCyuClwgbT419jUWU1PwaNl4FEQYKCDKVJz+97Mp3K+Q2YGa77B6gpxB/lr1QgoqpDf7wDVrDmOqGoiPjWDqy8KzLueKDcm9BVP8xeTJIxs="},
};

void test_verschluesseln_entschluesseln() {
  for (const Fall& f : kFaelle) {
    uint8_t sk[32], pk[32], ck[32], erw_ck[32], nonce[32], pt[64], aus[64];
    hex(f.sk, sk), hex(f.pk, pk), hex(f.ck, erw_ck), hex(f.nonce, nonce);
    size_t n = hex(f.pt, pt);
    TEST_ASSERT_TRUE(nip44::unterhaltungsschluessel(sk, pk, ck));
    TEST_ASSERT_EQUAL_HEX8_ARRAY(erw_ck, ck, 32);
    char t[512];
    size_t tl = nip44::verschluesseln(ck, nonce, pt, n, t, sizeof t, g_arbeit, sizeof g_arbeit);
    TEST_ASSERT_EQUAL(strlen(f.nutzlast), tl);
    TEST_ASSERT_EQUAL_STRING(f.nutzlast, t);
    TEST_ASSERT_EQUAL(tl, nip44::nutzlast_laenge(n));
    long m = nip44::entschluesseln(ck, f.nutzlast, strlen(f.nutzlast), aus, sizeof aus, g_arbeit, sizeof g_arbeit);
    TEST_ASSERT_EQUAL(static_cast<long>(n), m);
    TEST_ASSERT_EQUAL_MEMORY(pt, aus, n);
  }
}

void test_ecdh_symmetrisch() {
  // Unterhaltungsschluessel ist in beide Richtungen gleich (sk1,pk2) == (sk2,pk1)
  uint8_t sk1[32] = {0}, sk2[32] = {0}, pk1[33], pk2[33], a[32], b[32];
  sk1[31] = 7, sk2[31] = 11;
  TEST_ASSERT_TRUE(pubkey33(sk1, pk1) && pubkey33(sk2, pk2));
  TEST_ASSERT_TRUE(nip44::unterhaltungsschluessel(sk1, pk2 + 1, a));
  TEST_ASSERT_TRUE(nip44::unterhaltungsschluessel(sk2, pk1 + 1, b));
  TEST_ASSERT_EQUAL_HEX8_ARRAY(a, b, 32);
  uint8_t null[32] = {0};
  TEST_ASSERT_FALSE(nip44::unterhaltungsschluessel(null, pk2 + 1, a));  // sk 0 ungueltig
}

static const char* kNutz = kFaelle[0].nutzlast;

void test_ungueltige_nutzlasten() {
  uint8_t ck[32], aus[64];
  hex(kFaelle[0].ck, ck);
  char t[512];
  strcpy(t, kNutz);
  size_t l = strlen(t);
  TEST_ASSERT_EQUAL(nip44::kNichtUnterstuetzt, nip44::entschluesseln(ck, "#abc", 4, aus, sizeof aus, g_arbeit, sizeof g_arbeit));
  TEST_ASSERT_EQUAL(nip44::kGroesse, nip44::entschluesseln(ck, t, 100, aus, sizeof aus, g_arbeit, sizeof g_arbeit));
  // Version 1 statt 2 ("Ag" -> "AQ" aendert das erste Byte auf 1)
  t[0] = 'A', t[1] = 'Q';
  TEST_ASSERT_EQUAL(nip44::kVersion, nip44::entschluesseln(ck, t, l, aus, sizeof aus, g_arbeit, sizeof g_arbeit));
  strcpy(t, kNutz);
  t[60] = t[60] == 'A' ? 'B' : 'A';  // ein Zeichen im Geheimtext
  TEST_ASSERT_EQUAL(nip44::kMac, nip44::entschluesseln(ck, t, l, aus, sizeof aus, g_arbeit, sizeof g_arbeit));
  strcpy(t, kNutz);
  t[70] = '!';
  TEST_ASSERT_EQUAL(nip44::kBase64, nip44::entschluesseln(ck, t, l, aus, sizeof aus, g_arbeit, sizeof g_arbeit));
  uint8_t ck2[32];
  memcpy(ck2, ck, 32);
  ck2[0] ^= 1;  // falscher Schluessel
  TEST_ASSERT_EQUAL(nip44::kMac, nip44::entschluesseln(ck2, kNutz, l, aus, sizeof aus, g_arbeit, sizeof g_arbeit));
  TEST_ASSERT_EQUAL(nip44::kPuffer, nip44::entschluesseln(ck, kNutz, l, aus, 0, g_arbeit, sizeof g_arbeit));
}

void test_auffuellung_ungueltig() {
  // gueltige MAC, aber Laengenfeld passt nicht zur Auffuellung -> kAuffuellung
  uint8_t ck[32], nonce[32] = {9}, k[32], cn[12], hk[32], b[1 + 32 + 34 + 32];
  hex(kFaelle[0].ck, ck);
  nip44::nachrichtenschluessel(ck, nonce, k, cn, hk);
  b[0] = 2;
  memcpy(b + 1, nonce, 32);
  uint8_t* ct = b + 33;
  memset(ct, 0, 34);
  ct[0] = 0, ct[1] = 40;  // 40 Byte verlangt aufgefuellt(40) = 64, vorhanden sind nur 32
  chacha20_xor(k, 0, cn, ct, ct, 34);
  HmacSha256 h(hk, 32);
  h.update(nonce, 32);
  h.update(ct, 34);
  h.final(ct + 34);
  char t[256];
  size_t tl = base64_kodieren(b, sizeof b, t, sizeof t);
  uint8_t aus[64];
  TEST_ASSERT_EQUAL(nip44::kAuffuellung, nip44::entschluesseln(ck, t, tl, aus, sizeof aus, g_arbeit, sizeof g_arbeit));
}

void test_lang_und_grenzen() {
  uint8_t ck[32], nonce[32] = {1};
  hex(kFaelle[2].ck, ck);
  static uint8_t pt[65535], aus[65535];
  static char t[90000];
  for (size_t i = 0; i < sizeof pt; ++i) pt[i] = static_cast<uint8_t>(i * 31 + 7);
  static const size_t laengen[] = {1, 31, 32, 33, 255, 256, 257, 1000, 65535};
  for (size_t n : laengen) {
    size_t tl = nip44::verschluesseln(ck, nonce, pt, n, t, sizeof t, g_arbeit, sizeof g_arbeit);
    TEST_ASSERT_TRUE(tl > 0);
    long m = nip44::entschluesseln(ck, t, tl, aus, sizeof aus, g_arbeit, sizeof g_arbeit);
    TEST_ASSERT_EQUAL(static_cast<long>(n), m);
    TEST_ASSERT_EQUAL_MEMORY(pt, aus, n);
  }
  TEST_ASSERT_EQUAL(0, nip44::verschluesseln(ck, nonce, pt, 0, t, sizeof t, g_arbeit, sizeof g_arbeit));
  TEST_ASSERT_EQUAL(0, nip44::verschluesseln(ck, nonce, pt, 10, t, 20, g_arbeit, sizeof g_arbeit));  // Ausgabe zu klein
}

// ---------------------------------------------------------------- alle offiziellen Vektoren (vektoren.h)
#include "vektoren.h"

void test_alle_konv() {
  for (const VKonv& e : kKonv) {
    uint8_t sk[32], pk[32], erw[32], ck[32];
    hex(e.sk, sk), hex(e.pk, pk), hex(e.ck, erw);
    TEST_ASSERT_TRUE(nip44::unterhaltungsschluessel(sk, pk, ck));
    TEST_ASSERT_EQUAL_HEX8_ARRAY(erw, ck, 32);
  }
  for (const VKonvUng& e : kKonvUngueltig) {
    uint8_t sk[32], pk[32], ck[32];
    hex(e.sk, sk), hex(e.pk, pk);
    TEST_ASSERT_FALSE(nip44::unterhaltungsschluessel(sk, pk, ck));
  }
}

void test_alle_mk() {
  uint8_t ck[32];
  hex(kMkCk, ck);
  for (const VMk& e : kMk) {
    uint8_t nonce[32], k[32], n[12], h[32], ek[32], en[12], eh[32];
    hex(e.nonce, nonce), hex(e.key, ek), hex(e.cnonce, en), hex(e.hmac, eh);
    nip44::nachrichtenschluessel(ck, nonce, k, n, h);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(ek, k, 32);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(en, n, 12);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(eh, h, 32);
  }
}

void test_alle_enc() {
  static uint8_t pt[1024], aus[1024];
  static char t[4096];
  for (const VEnc& e : kEnc) {
    uint8_t sk1[32], sk2[32], pk2[33], ck[32], erw_ck[32], nonce[32];
    hex(e.sk1, sk1), hex(e.sk2, sk2), hex(e.ck, erw_ck), hex(e.nonce, nonce);
    TEST_ASSERT_TRUE(pubkey33(sk2, pk2));
    TEST_ASSERT_TRUE(nip44::unterhaltungsschluessel(sk1, pk2 + 1, ck));
    TEST_ASSERT_EQUAL_HEX8_ARRAY(erw_ck, ck, 32);
    size_t n = hex(e.pt_hex, pt);
    size_t tl = nip44::verschluesseln(ck, nonce, pt, n, t, sizeof t, g_arbeit, sizeof g_arbeit);
    TEST_ASSERT_EQUAL_STRING(e.nutzlast, t);
    TEST_ASSERT_EQUAL(strlen(e.nutzlast), tl);
    long m = nip44::entschluesseln(ck, e.nutzlast, strlen(e.nutzlast), aus, sizeof aus, g_arbeit, sizeof g_arbeit);
    TEST_ASSERT_EQUAL(static_cast<long>(n), m);
    TEST_ASSERT_EQUAL_MEMORY(pt, aus, n);
  }
}

void test_alle_lang() {
  static uint8_t pt[65535], aus[65535];
  static char t[90000];
  for (const VLang& e : kLang) {
    uint8_t ck[32], nonce[32], muster[8], h[32], erw[32];
    hex(e.ck, ck), hex(e.nonce, nonce);
    size_t ml = hex(e.muster_hex, muster), n = 0;
    for (unsigned i = 0; i < e.wdh; ++i) memcpy(pt + n, muster, ml), n += ml;
    sha256(pt, n, h);
    hex(e.pt_sha, erw);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(erw, h, 32);
    size_t tl = nip44::verschluesseln(ck, nonce, pt, n, t, sizeof t, g_arbeit, sizeof g_arbeit);
    TEST_ASSERT_TRUE(tl > 0);
    sha256(t, tl, h);
    hex(e.nutz_sha, erw);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(erw, h, 32);
    TEST_ASSERT_EQUAL(static_cast<long>(n), nip44::entschluesseln(ck, t, tl, aus, sizeof aus, g_arbeit, sizeof g_arbeit));
  }
}

void test_alle_dec_ungueltig() {
  static char t[1024];
  for (const VDec& e : kDecUngueltig) {
    uint8_t ck[32], aus[256];
    hex(e.ck, ck);
    size_t n = hex(e.nutzlast_hex, reinterpret_cast<uint8_t*>(t));
    t[n] = 0;
    long r = nip44::entschluesseln(ck, t, n, aus, sizeof aus, g_arbeit, sizeof g_arbeit);
    if (r >= 0) printf("nicht abgelehnt: %s\n", e.notiz);
    TEST_ASSERT_TRUE(r < 0);
  }
}

int main(int, char**) {
  UNITY_BEGIN();
  RUN_TEST(test_alle_konv);
  RUN_TEST(test_alle_mk);
  RUN_TEST(test_alle_enc);
  RUN_TEST(test_alle_lang);
  RUN_TEST(test_alle_dec_ungueltig);
  RUN_TEST(test_base64);
  RUN_TEST(test_conversation_key_offiziell);
  RUN_TEST(test_message_keys_offiziell);
  RUN_TEST(test_padded_len_offiziell);
  RUN_TEST(test_verschluesseln_entschluesseln);
  RUN_TEST(test_ecdh_symmetrisch);
  RUN_TEST(test_ungueltige_nutzlasten);
  RUN_TEST(test_auffuellung_ungueltig);
  RUN_TEST(test_lang_und_grenzen);
  return UNITY_END();
}
