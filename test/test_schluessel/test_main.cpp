// Kern-Test krypto/schluessel + nostr/nip19 (03.12.2026). Referenz: Beispiele der NIP-19-Spezifikation
// (npub/nsec), gegen typorf.py (bech32 + BIP-340 in Python) gegengeprueft: pub(nsec-Beispiel) = npub-Beispiel.
#include <string.h>

#include <bcon/krypto/schluessel.h>
#include <bcon/nostr/nip19.h>
#include <unity.h>

void setUp() {}
void tearDown() {}

static const char* kNpub = "npub10elfcs4fr0l0r8af98jlmgdh9c8tcxjvz9qkw038js35mp4dma8qzvjptg";
static const char* kNsec = "nsec1vl029mgpspedva04g90vltkh6fvh240zqtv9k0t9af8935ke9laqsnlfe5";
static const uint8_t kPk[32] = {0x7e, 0x7e, 0x9c, 0x42, 0xa9, 0x1b, 0xfe, 0xf1, 0x9f, 0xa9, 0x29, 0xe5, 0xfd, 0xa1, 0xb7, 0x2e,
                                0x0e, 0xbc, 0x1a, 0x4c, 0x11, 0x41, 0x67, 0x3e, 0x27, 0x94, 0x23, 0x4d, 0x86, 0xad, 0xdf, 0x4e};
static const uint8_t kSk[32] = {0x67, 0xde, 0xa2, 0xed, 0x01, 0x80, 0x72, 0xd6, 0x75, 0xf5, 0x41, 0x5e, 0xcf, 0xae, 0xd7, 0xd2,
                                0x59, 0x75, 0x55, 0xe2, 0x02, 0xd8, 0x5b, 0x3d, 0x65, 0xea, 0x4e, 0x58, 0xd2, 0xd9, 0x2f, 0xfa};

void test_nip19_beispiele() {
  char o[80];
  TEST_ASSERT_EQUAL(63, (int)bcon::nip19::kodieren("npub", kPk, o, sizeof o));
  TEST_ASSERT_EQUAL_STRING(kNpub, o);
  TEST_ASSERT_TRUE(bcon::nip19::kodieren("nsec", kSk, o, sizeof o) > 0);
  TEST_ASSERT_EQUAL_STRING(kNsec, o);
  uint8_t d[32];
  TEST_ASSERT_TRUE(bcon::nip19::dekodieren(kNpub, "npub", d));
  TEST_ASSERT_EQUAL_MEMORY(kPk, d, 32);
  TEST_ASSERT_TRUE(bcon::nip19::dekodieren(kNsec, "nsec", d));
  TEST_ASSERT_EQUAL_MEMORY(kSk, d, 32);
}

void test_nip19_fehler() {
  uint8_t d[32];
  char s[80];
  TEST_ASSERT_FALSE(bcon::nip19::dekodieren(kNpub, "nsec", d));                       // falsche Kennung
  strcpy(s, kNpub); s[20] = s[20] == 'q' ? 'p' : 'q';
  TEST_ASSERT_FALSE(bcon::nip19::dekodieren(s, "npub", d));                           // Pruefsumme
  strcpy(s, kNpub); for (char* p = s; *p; ++p) if (*p >= 'a' && *p <= 'z') *p -= 32;
  TEST_ASSERT_TRUE(bcon::nip19::dekodieren(s, "npub", d));                            // ganz gross erlaubt
  TEST_ASSERT_EQUAL_MEMORY(kPk, d, 32);
  s[5] = (char)(s[5] + 32);                                                            // gemischt verboten
  TEST_ASSERT_FALSE(bcon::nip19::dekodieren(s, "npub", d));
  TEST_ASSERT_FALSE(bcon::nip19::dekodieren("npub1qqqq", "npub", d));                 // zu kurz
  strcpy(s, kNpub); s[30] = 'b';                                                       // 'b' gibt es in bech32 nicht
  TEST_ASSERT_FALSE(bcon::nip19::dekodieren(s, "npub", d));
  char klein[10];
  TEST_ASSERT_EQUAL(0, (int)bcon::nip19::kodieren("npub", kPk, klein, sizeof klein));  // Puffer zu klein
}

static uint32_t g_zaehler = 1;
static void zufall_fest(uint8_t* p, size_t n) {   // deterministisch, aber gut gemischt (xorshift)
  for (size_t i = 0; i < n; ++i) {
    g_zaehler ^= g_zaehler << 13; g_zaehler ^= g_zaehler >> 17; g_zaehler ^= g_zaehler << 5;
    p[i] = (uint8_t)(g_zaehler >> 3);
  }
}
static void zufall_null(uint8_t* p, size_t n) { memset(p, 0, n); }
static void zufall_muster(uint8_t* p, size_t n) { for (size_t i = 0; i < n; ++i) p[i] = (uint8_t)(i % 4 * 17 + 3); }

void test_schluessel() {
  TEST_ASSERT_TRUE(bcon::schluessel_gueltig(kSk));
  uint8_t pk[32];
  TEST_ASSERT_TRUE(bcon::schluessel_oeffentlich(kSk, pk));
  TEST_ASSERT_EQUAL_MEMORY(kPk, pk, 32);
  uint8_t k[32] = {};
  TEST_ASSERT_FALSE(bcon::schluessel_gueltig(k));                 // null
  memset(k, 0xFF, 32);
  TEST_ASSERT_FALSE(bcon::schluessel_gueltig(k));                 // >= n
  memset(k, 0x11, 32);
  TEST_ASSERT_FALSE(bcon::schluessel_gueltig(k));                 // gleiche Bytes
  for (int i = 0; i < 32; ++i) k[i] = (uint8_t)(i % 5 + 1);
  TEST_ASSERT_FALSE(bcon::schluessel_gueltig(k));                 // Periode 5
  for (int i = 0; i < 32; ++i) k[i] = (uint8_t)(i + 1);
  TEST_ASSERT_FALSE(bcon::schluessel_gueltig(k));                 // Zaehler 1..32
  for (int i = 0; i < 32; ++i) k[i] = (uint8_t)(200 - 7 * i);
  TEST_ASSERT_FALSE(bcon::schluessel_gueltig(k));                 // Zaehler rueckwaerts mit Schritt 7
  uint8_t sk[32];
  TEST_ASSERT_TRUE(bcon::schluessel_erzeugen(zufall_fest, sk, pk));
  TEST_ASSERT_TRUE(bcon::schluessel_gueltig(sk));
  uint8_t pk2[32];
  TEST_ASSERT_TRUE(bcon::schluessel_oeffentlich(sk, pk2));
  TEST_ASSERT_EQUAL_MEMORY(pk2, pk, 32);
  TEST_ASSERT_FALSE(bcon::schluessel_erzeugen(zufall_null, sk, pk));      // kaputte Quelle -> false, sk geloescht
  uint8_t null32[32] = {};
  TEST_ASSERT_EQUAL_MEMORY(null32, sk, 32);
  TEST_ASSERT_FALSE(bcon::schluessel_erzeugen(zufall_muster, sk, nullptr));
}

int main(int, char**) {
  UNITY_BEGIN();
  RUN_TEST(test_nip19_beispiele);
  RUN_TEST(test_nip19_fehler);
  RUN_TEST(test_schluessel);
  return UNITY_END();
}
