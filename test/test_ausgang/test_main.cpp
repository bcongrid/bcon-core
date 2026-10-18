// Kern-Test ausgang: Ausgangsring des wss_server (ganz oder gar nicht, Umbruch, Teil-Verbrauch wie bei
// nicht blockierendem Senden, Reihenfolge ueber viele Runden).
#include <string.h>
#include <unity.h>

#include <bcon/netz/ausgang.h>

using namespace bcon;

void setUp() {}
void tearDown() {}

// alles Lesbare in out kopieren und verbrauchen, hoechstens max je Schritt (simuliert send() mit Teilschreiben)
static size_t abholen(Ausgang& a, uint8_t* out, size_t max) {
  size_t ges = 0;
  while (!a.leer()) {
    size_t len;
    const uint8_t* q = a.lesbar(len);
    if (len > max) len = max;
    memcpy(out + ges, q, len);
    ges += len;
    a.verbrauchen(len);
  }
  return ges;
}

void test_ganz_oder_gar_nicht() {
  uint8_t buf[16];
  Ausgang a;
  a.init(buf, sizeof buf);
  const uint8_t k[2] = {0x81, 10};
  uint8_t d[10];
  memset(d, 'x', sizeof d);
  TEST_ASSERT_TRUE(a.ablegen(k, 2, d, 10));
  TEST_ASSERT_EQUAL(4, a.frei());
  TEST_ASSERT_FALSE(a.ablegen(k, 2, d, 3));  // 5 > 4: nichts abgelegt
  TEST_ASSERT_EQUAL(12, a.n);
  TEST_ASSERT_TRUE(a.ablegen(k, 2, d, 2));
  TEST_ASSERT_EQUAL(0, a.frei());
  TEST_ASSERT_FALSE(a.ablegen(k, 1));
}

void test_umbruch_und_reihenfolge() {
  uint8_t buf[10], out[64];
  Ausgang a;
  a.init(buf, sizeof buf);
  const uint8_t s1[] = "ABCDEFG";  // 7
  TEST_ASSERT_TRUE(a.ablegen(s1, 7));
  size_t len;
  a.lesbar(len);
  a.verbrauchen(5);  // "FG" bleibt, kopf = 5
  const uint8_t s2[] = "HIJKLM";   // 6: 3 bis zum Ende, 3 vorn
  TEST_ASSERT_TRUE(a.ablegen(s2, 6));
  const uint8_t* q = a.lesbar(len);
  TEST_ASSERT_EQUAL(5, len);  // FGHIJ bis zum Ende
  TEST_ASSERT_EQUAL_MEMORY("FGHIJ", q, 5);
  size_t n = abholen(a, out, 3);
  TEST_ASSERT_EQUAL(8, n);
  TEST_ASSERT_EQUAL_MEMORY("FGHIJKLM", out, 8);
  TEST_ASSERT_TRUE(a.leer());
  TEST_ASSERT_EQUAL(0, a.kopf);  // leer: wieder vorn
}

void test_viele_runden() {
  uint8_t buf[37], out[4096], soll[4096];
  Ausgang a;
  a.init(buf, sizeof buf);
  size_t gelegt = 0, geholt = 0;
  uint8_t z = 0;
  for (int runde = 0; runde < 500 && gelegt < sizeof soll - 16; ++runde) {
    uint8_t st[9];
    size_t l = 1 + runde % 9;
    for (size_t i = 0; i < l; ++i) st[i] = z++;
    if (a.ablegen(st, l)) {
      memcpy(soll + gelegt, st, l);
      gelegt += l;
    } else {
      z = static_cast<uint8_t>(z - l);  // nicht abgelegt: Zaehler zurueck
    }
    if (runde % 3 == 0) {  // Teil-Abholen wie ein Socket, der nur wenig nimmt
      size_t len;
      const uint8_t* q = a.lesbar(len);
      size_t k = len > 4 ? 4 : len;
      memcpy(out + geholt, q, k);
      geholt += k;
      a.verbrauchen(k);
    }
  }
  geholt += abholen(a, out + geholt, 7);
  TEST_ASSERT_EQUAL(gelegt, geholt);
  TEST_ASSERT_EQUAL_MEMORY(soll, out, gelegt);
}

void test_ohne_puffer() {
  Ausgang a;
  const uint8_t x = 1;
  TEST_ASSERT_FALSE(a.ablegen(&x, 1));
  TEST_ASSERT_TRUE(a.leer());
}

int main() {
  UNITY_BEGIN();
  RUN_TEST(test_ganz_oder_gar_nicht);
  RUN_TEST(test_umbruch_und_reihenfolge);
  RUN_TEST(test_viele_runden);
  RUN_TEST(test_ohne_puffer);
  return UNITY_END();
}
