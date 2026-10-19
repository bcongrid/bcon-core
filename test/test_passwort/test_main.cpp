// Kern-Test passwort: PBKDF2-HMAC-SHA256 gegen RFC 7914 §11, Setzen/Pruefen, Laengengrenzen.
#include <stdio.h>
#include <string.h>
#include <unity.h>

#include <bcon/krypto/passwort.h>

using namespace bcon;

void setUp() {}
void tearDown() {}

static void hex(const uint8_t* p, size_t n, char* out) {
  for (size_t i = 0; i < n; ++i) sprintf(out + 2 * i, "%02x", p[i]);
}

static void pb(const char* pw, const char* salz, uint32_t c, const char* soll) {
  uint8_t o[64];
  char s[129];
  pbkdf2_sha256(reinterpret_cast<const uint8_t*>(pw), strlen(pw), reinterpret_cast<const uint8_t*>(salz),
                strlen(salz), c, o, 64);
  hex(o, 64, s);
  TEST_ASSERT_EQUAL_STRING(soll, s);
}

void test_rfc7914() {
  pb("passwd", "salt", 1,
     "55ac046e56e3089fec1691c22544b605f94185216dde0465e68b9d57c20dacbc"
     "49ca9cccf179b645991664b39d77ef317c71b845b1e30bd509112041d3a19783");
  pb("Password", "NaCl", 80000,
     "4ddcd8f60b98be21830cee5ef22701f9641a4418d04c0414aeff08876b34ab56"
     "a1d425a1225833549adb841b51c9b3176a272bdebba1d078478f62b397f33c8d");
}

void test_setzen_pruefen() {
  uint8_t salz[16];
  for (int i = 0; i < 16; ++i) salz[i] = uint8_t(i);
  passwort::Hash h;
  TEST_ASSERT_FALSE(passwort::gesetzt(h));
  TEST_ASSERT_FALSE(passwort::pruefen("geheim-1234", h));
  TEST_ASSERT_TRUE(passwort::setzen("geheim-1234", salz, h));
  char s[65];
  hex(h.wert, 32, s);
  TEST_ASSERT_EQUAL_STRING("88d5dc90de62407fea8dd07c6caf89551275e2108e90ba843a9a92c5b20cd3ee", s);  // Python hashlib
  TEST_ASSERT_TRUE(passwort::pruefen("geheim-1234", h));
  TEST_ASSERT_FALSE(passwort::pruefen("geheim-1235", h));
  TEST_ASSERT_FALSE(passwort::pruefen("", h));
}

void test_grenzen() {
  uint8_t salz[16] = {};
  passwort::Hash h;
  TEST_ASSERT_FALSE(passwort::setzen("kurz", salz, h));
  TEST_ASSERT_FALSE(passwort::gesetzt(h));
  char lang[80];
  memset(lang, 'x', 65);
  lang[65] = 0;
  TEST_ASSERT_FALSE(passwort::setzen(lang, salz, h));
  lang[64] = 0;
  TEST_ASSERT_TRUE(passwort::setzen(lang, salz, h, 2));
  lang[64] = 'x';
  TEST_ASSERT_FALSE(passwort::pruefen(lang, h));  // zu lang wird nicht einmal gerechnet
}

static int g_pausen = 0;
static void zaehle() { g_pausen++; }

// Pausen-Rueckruf: gleiches Ergebnis, alle kPauseAlle Runden ein Aufruf
void test_pause() {
  const uint8_t salz[16] = {1, 2, 3};
  uint8_t a[32], b[32];
  pbkdf2_sha256((const uint8_t*)"4711", 4, salz, 16, 1000, a, 32);
  g_pausen = 0;
  pbkdf2_sha256((const uint8_t*)"4711", 4, salz, 16, 1000, b, 32, zaehle);
  TEST_ASSERT_EQUAL_MEMORY(a, b, 32);
  TEST_ASSERT_EQUAL(9, g_pausen);  // Runden 100, 200 .. 900 (Runde 0 ist der erste Block)
  passwort::Hash h;
  TEST_ASSERT_TRUE(passwort::setzen("geheim-1234", salz, h, 300));
  g_pausen = 0;
  TEST_ASSERT_TRUE(passwort::pruefen("geheim-1234", h, zaehle));
  TEST_ASSERT_EQUAL(2, g_pausen);
  TEST_ASSERT_FALSE(passwort::pruefen("geheim-1235", h, zaehle));
}

int main() {
  UNITY_BEGIN();
  RUN_TEST(test_rfc7914);
  RUN_TEST(test_setzen_pruefen);
  RUN_TEST(test_grenzen);
  RUN_TEST(test_pause);
  return UNITY_END();
}
