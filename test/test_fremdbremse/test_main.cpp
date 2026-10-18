// Kern-Test fremdbremse: neue Verbindungen je Absendernetz und Minute begrenzen.
#include <string.h>
#include <unity.h>

#include <bcon/netz/fremdbremse.h>

using namespace bcon;

void setUp() {}
void tearDown() {}

static void v4(uint8_t a, uint8_t b, uint8_t c, uint8_t d, uint8_t out[16]) {
  memset(out, 0, 16);
  out[10] = out[11] = 0xff;
  out[12] = a, out[13] = b, out[14] = c, out[15] = d;
}

static void v6(uint16_t g0, uint16_t g1, uint16_t g2, uint16_t g3, uint16_t g7, uint8_t out[16]) {
  memset(out, 0, 16);
  uint16_t g[4] = {g0, g1, g2, g3};
  for (int i = 0; i < 4; ++i) out[2 * i] = uint8_t(g[i] >> 8), out[2 * i + 1] = uint8_t(g[i]);
  out[14] = uint8_t(g7 >> 8), out[15] = uint8_t(g7);
}

void test_aus() {
  fremdbremse::Bremse b(0);
  uint8_t a[16];
  v4(203, 0, 113, 5, a);
  for (int i = 0; i < 1000; ++i) TEST_ASSERT_TRUE(b.erlaubt(a, 1000));
  TEST_ASSERT_EQUAL_UINT32(0, b.gebremst());
}

void test_grenze_und_fenster() {
  fremdbremse::Bremse b(3);
  uint8_t a[16];
  v4(203, 0, 113, 5, a);
  TEST_ASSERT_TRUE(b.erlaubt(a, 1000));
  TEST_ASSERT_TRUE(b.erlaubt(a, 2000));
  TEST_ASSERT_TRUE(b.erlaubt(a, 3000));
  TEST_ASSERT_FALSE(b.erlaubt(a, 4000));
  TEST_ASSERT_FALSE(b.erlaubt(a, 60999));
  TEST_ASSERT_EQUAL_UINT32(2, b.gebremst());
  TEST_ASSERT_TRUE(b.erlaubt(a, 61000));  // neue Minute ab dem ersten Zugriff
}

void test_v6_gleiches_56_zaehlt_zusammen() {
  fremdbremse::Bremse b(2);
  uint8_t a[16], c[16], d[16];
  v6(0x2001, 0xdb8, 0x1200, 0x0001, 1, a);  // /56 = 2001:db8:1200:00xx
  v6(0x2001, 0xdb8, 0x1200, 0x00ab, 2, c);  // gleiches /56, anderes /64
  v6(0x2001, 0xdb8, 0x1200, 0x0101, 1, d);  // anderes /56
  TEST_ASSERT_TRUE(b.erlaubt(a, 0));
  TEST_ASSERT_TRUE(b.erlaubt(c, 0));
  TEST_ASSERT_FALSE(b.erlaubt(a, 0));
  TEST_ASSERT_TRUE(b.erlaubt(d, 0));
}

void test_v4_nicht_alle_zusammen() {
  fremdbremse::Bremse b(1);
  uint8_t a[16], c[16];
  v4(203, 0, 113, 5, a);
  v4(198, 51, 100, 7, c);
  TEST_ASSERT_TRUE(b.erlaubt(a, 0));
  TEST_ASSERT_TRUE(b.erlaubt(c, 0));  // abgebildete IPv4 duerfen nicht in einen gemeinsamen Schluessel fallen
  TEST_ASSERT_FALSE(b.erlaubt(a, 0));
}

void test_tabelle_voll_verdraengt_aeltesten() {
  fremdbremse::Bremse b(1);
  uint8_t a[16];
  for (int i = 0; i < fremdbremse::kTabelle; ++i) {
    v4(203, 0, 113, uint8_t(i), a);
    TEST_ASSERT_TRUE(b.erlaubt(a, uint32_t(i)));
  }
  v4(203, 0, 113, 200, a);
  TEST_ASSERT_TRUE(b.erlaubt(a, 100));  // ersetzt .0 (aeltester)
  v4(203, 0, 113, 0, a);
  TEST_ASSERT_TRUE(b.erlaubt(a, 101));  // .0 war vergessen -> wieder erlaubt (ersetzt .1)
  v4(203, 0, 113, 5, a);
  TEST_ASSERT_FALSE(b.erlaubt(a, 102));  // .5 noch in der Tabelle
}

void test_zeitueberlauf() {
  fremdbremse::Bremse b(1);
  uint8_t a[16];
  v4(203, 0, 113, 5, a);
  TEST_ASSERT_TRUE(b.erlaubt(a, 0xFFFFFF00u));
  TEST_ASSERT_FALSE(b.erlaubt(a, 0x00000010u));  // 272 ms spaeter (millis-Ueberlauf)
  TEST_ASSERT_TRUE(b.erlaubt(a, 0x0000FFFFu));    // > 60 s spaeter
}

int main(int, char**) {
  UNITY_BEGIN();
  RUN_TEST(test_aus);
  RUN_TEST(test_grenze_und_fenster);
  RUN_TEST(test_v6_gleiches_56_zaehlt_zusammen);
  RUN_TEST(test_v4_nicht_alle_zusammen);
  RUN_TEST(test_tabelle_voll_verdraengt_aeltesten);
  RUN_TEST(test_zeitueberlauf);
  return UNITY_END();
}
