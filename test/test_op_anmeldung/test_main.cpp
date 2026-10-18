// Kern-Test op_anmeldung: OP-Liste (hoechstens 3), Signatur ueber Einmal-Zahl und Zweck, Manipulationen scheitern.
#include <string.h>
#include <unity.h>

#include <bcon/bedienung/op_anmeldung.h>
#include <bcon/krypto/schnorr.h>

using namespace bcon;

void setUp() {}
void tearDown() {}

static void schluessel(uint8_t z, uint8_t sk[32]) {
  memset(sk, 0, 32);
  sk[31] = z;  // kleine, gueltige Skalare
}

static void unterschreiben(const uint8_t sk[32], const uint8_t nonce[32], const char* zweck, uint8_t sig[64],
                           uint8_t pk[32]) {
  uint8_t m[32], aux[32] = {};
  op::nachricht(nonce, zweck, m);
  TEST_ASSERT_TRUE(schnorr_signieren(sk, m, aux, sig, pk));
}

void test_liste() {
  op::Liste l;
  uint8_t a[32], b[32], c[32], d[32];
  memset(a, 1, 32), memset(b, 2, 32), memset(c, 3, 32), memset(d, 4, 32);
  TEST_ASSERT_TRUE(op::hinzufuegen(l, a));
  TEST_ASSERT_FALSE(op::hinzufuegen(l, a));  // doppelt
  TEST_ASSERT_TRUE(op::hinzufuegen(l, b));
  TEST_ASSERT_TRUE(op::hinzufuegen(l, c));
  TEST_ASSERT_FALSE(op::hinzufuegen(l, d));  // voll
  TEST_ASSERT_EQUAL(3, l.n);
  TEST_ASSERT_TRUE(op::entfernen(l, b));
  TEST_ASSERT_FALSE(op::entfernen(l, b));
  TEST_ASSERT_EQUAL(2, l.n);
  TEST_ASSERT_TRUE(op::enthalten(l, a));
  TEST_ASSERT_TRUE(op::enthalten(l, c));
  TEST_ASSERT_FALSE(op::enthalten(l, b));
  TEST_ASSERT_TRUE(op::hinzufuegen(l, d));
}

void test_signatur() {
  uint8_t sk[32], pk[32], sig[64], nonce[32];
  schluessel(7, sk);
  for (int i = 0; i < 32; ++i) nonce[i] = uint8_t(i * 5 + 3);
  unterschreiben(sk, nonce, "anmelden", sig, pk);
  TEST_ASSERT_TRUE(op::pruefen(pk, nonce, "anmelden", sig));
  // anderer Zweck, andere Einmal-Zahl, anderer Schluessel, veraenderte Signatur: alles nein
  TEST_ASSERT_FALSE(op::pruefen(pk, nonce, "erstop", sig));
  uint8_t n2[32];
  memcpy(n2, nonce, 32);
  n2[0] ^= 1;
  TEST_ASSERT_FALSE(op::pruefen(pk, n2, "anmelden", sig));
  uint8_t sk2[32], pk2[32], sig2[64];
  schluessel(9, sk2);
  unterschreiben(sk2, nonce, "anmelden", sig2, pk2);
  TEST_ASSERT_FALSE(op::pruefen(pk, nonce, "anmelden", sig2));
  sig[63] ^= 0x80;
  TEST_ASSERT_FALSE(op::pruefen(pk, nonce, "anmelden", sig));
}

void test_nachricht_fest() {
  // Festwert, damit App (JS) und Geraet dieselbe Nachricht bilden: SHA-256("bcon-webui-op1\0anmelden\0" ‖ 00..1f)
  uint8_t nonce[32], m[32];
  for (int i = 0; i < 32; ++i) nonce[i] = uint8_t(i);
  op::nachricht(nonce, "anmelden", m);
  char h[65];
  op::hex_schreiben(m, 32, h);
  // Gegenprobe Python: hashlib.sha256(b"bcon-webui-op1\x00anmelden\x00" + bytes(range(32))).hexdigest()
  TEST_ASSERT_EQUAL_STRING("221f29ad3e8aecd87772729adb7469339e747b05d79adbeaa01697ed61520ae8", h);
  uint8_t m2[32];
  op::nachricht(nonce, "anmelden", m2);
  TEST_ASSERT_EQUAL_MEMORY(m, m2, 32);
  op::nachricht(nonce, "erstop", m2);
  TEST_ASSERT_TRUE(memcmp(m, m2, 32) != 0);
}

void test_hex() {
  uint8_t b[3];
  TEST_ASSERT_TRUE(op::hex_lesen("0aFf10", b, 3));
  TEST_ASSERT_EQUAL_HEX8(0x0a, b[0]);
  TEST_ASSERT_EQUAL_HEX8(0xff, b[1]);
  TEST_ASSERT_FALSE(op::hex_lesen("0aFf1", b, 3));
  TEST_ASSERT_FALSE(op::hex_lesen("0aFg10", b, 3));
  TEST_ASSERT_FALSE(op::hex_lesen(nullptr, b, 3));
  char s[7];
  op::hex_schreiben(b, 3, s);
  TEST_ASSERT_EQUAL_STRING("0aff10", s);
}

int main() {
  UNITY_BEGIN();
  RUN_TEST(test_liste);
  RUN_TEST(test_signatur);
  RUN_TEST(test_nachricht_fest);
  RUN_TEST(test_hex);
  return UNITY_END();
}
