// Kern-Test daten/testlauf: bM (Start/Stopp, Signatur, Region-Praefix, mit und ohne Uhr), bL, Messsatz, Testeintraege.
#include <stdio.h>
#include <string.h>
#include <unity.h>

#include <bcon/daten/testlauf.h>
#include <bcon/krypto/schnorr.h>

using namespace bcon::testlauf;

void setUp() {}
void tearDown() {}

static uint8_t kSk[32], kPk[32], kSk2[32], kPk2[32];
static const uint32_t kJetzt = 1792530000;  // 20.10.2026 abends

static void schluessel() {
  for (int i = 0; i < 32; ++i) {
    kSk[i] = (uint8_t)(i + 1);
    kSk2[i] = (uint8_t)(0x40 + i);
  }
  uint8_t pk33[33];
  TEST_ASSERT_TRUE(bcon::pubkey33(kSk, pk33));
  memcpy(kPk, pk33 + 1, 32);
  TEST_ASSERT_TRUE(bcon::pubkey33(kSk2, pk33));
  memcpy(kPk2, pk33 + 1, 32);
}

static Start start(uint32_t kennung, uint32_t beginn, uint16_t dauer, const char* region) {
  Start s;
  s.kennung = kennung;
  s.start = beginn;
  s.dauer_min = dauer;
  s.arten = kArtFunktest | kArtLora | kArtSim | kArtLog;
  snprintf(s.region, sizeof s.region, "%s", region);
  TEST_ASSERT_TRUE(start_siegeln(kSk, s));
  return s;
}

void test_start_rundreise_und_signatur() {
  Start s = start(0x1234ABCD, kJetzt, 60, "DE101");
  uint8_t b[kStartLen + 4];
  TEST_ASSERT_EQUAL(kStartLen, start_kodieren(s, b, sizeof b));
  TEST_ASSERT_EQUAL_UINT8('b', b[0]);
  TEST_ASSERT_EQUAL_UINT8('M', b[1]);
  Start t;
  TEST_ASSERT_TRUE(start_lesen(b, kStartLen, t));
  TEST_ASSERT_EQUAL_UINT32(0x1234ABCD, t.kennung);
  TEST_ASSERT_EQUAL_UINT32(kJetzt, t.start);
  TEST_ASSERT_EQUAL_UINT16(60, t.dauer_min);
  TEST_ASSERT_EQUAL_STRING("DE101", t.region);
  TEST_ASSERT_EQUAL_MEMORY(kPk, t.ursprung, 6);
  TEST_ASSERT_TRUE(start_pruefen(t, kPk));
  TEST_ASSERT_FALSE(start_pruefen(t, kPk2));  // anderer Schluessel
  b[12] ^= 1;                                  // Dauer verfaelscht
  TEST_ASSERT_TRUE(start_lesen(b, kStartLen, t));
  TEST_ASSERT_FALSE(start_pruefen(t, kPk));
  TEST_ASSERT_FALSE(start_lesen(b, kStartLen - 1, t));
  b[14] = 'x';  // Region nur Grossbuchstaben/Ziffern
  TEST_ASSERT_FALSE(start_lesen(b, kStartLen, t));
}

void test_annehmen_mit_uhr() {
  Testlauf tl;
  Start s = start(7, kJetzt - 120, 30, "DE10");
  uint64_t mono = 5000000;
  TEST_ASSERT_EQUAL(Testlauf::kNeu, tl.annehmen(s, true, kJetzt, mono, "DE1011"));
  TEST_ASSERT_EQUAL(Testlauf::kBekannt, tl.annehmen(s, true, kJetzt, mono, "DE1011"));  // einmal weitergeben
  TEST_ASSERT_TRUE(tl.aktiv(mono));
  TEST_ASSERT_EQUAL_UINT8(kArtFunktest | kArtLora | kArtSim | kArtLog, tl.arten(mono));
  // Ende = start + 30 min, der Start war vor 2 min: noch 28 min
  TEST_ASSERT_TRUE(tl.aktiv(mono + 27ULL * 60000));
  TEST_ASSERT_FALSE(tl.aktiv(mono + 28ULL * 60000 + 1));
  // Stopp derselben Kennung
  Start stopp = start(7, kJetzt, 0, "DE10");
  TEST_ASSERT_EQUAL(Testlauf::kNeu, tl.annehmen(stopp, true, kJetzt, mono + 1000, "DE1011"));
  TEST_ASSERT_FALSE(tl.aktiv(mono + 2000));
}

void test_annehmen_abgelehnt() {
  Testlauf tl;
  uint64_t mono = 1000;
  TEST_ASSERT_EQUAL(Testlauf::kAbgelehnt, tl.annehmen(start(1, kJetzt, 30, ""), false, kJetzt, mono, "DE1011"));  // nicht zugelassen
  TEST_ASSERT_EQUAL(Testlauf::kAbgelehnt, tl.annehmen(start(2, kJetzt - 11 * 60, 30, ""), true, kJetzt, mono, "DE1011"));  // zu alt
  TEST_ASSERT_EQUAL(Testlauf::kAbgelehnt, tl.annehmen(start(3, kJetzt + 120, 30, ""), true, kJetzt, mono, "DE1011"));  // zu weit voraus
  TEST_ASSERT_EQUAL(Testlauf::kAbgelehnt, tl.annehmen(start(4, kJetzt, 30, "DE201"), true, kJetzt, mono, "DE1011"));  // andere Region (DE201: bleibt bei der Veroeffentlichung gleich)
  Start lang = start(5, kJetzt, kDauerMaxMin, "");
  lang.dauer_min = kDauerMaxMin + 1;
  TEST_ASSERT_EQUAL(Testlauf::kAbgelehnt, tl.annehmen(lang, true, kJetzt, mono, ""));
  TEST_ASSERT_FALSE(tl.aktiv(mono));
  // leere Region gilt fuer alle, auch fuer ein Geraet ohne Region
  TEST_ASSERT_EQUAL(Testlauf::kNeu, tl.annehmen(start(6, kJetzt, 30, ""), true, kJetzt, mono, ""));
  TEST_ASSERT_TRUE(tl.aktiv(mono));
}

void test_annehmen_ohne_uhr() {
  Testlauf tl;
  Start s = start(9, kJetzt - 3600, 20, "DE10");  // Zeitangabe ist ohne eigene Uhr nicht pruefbar
  uint64_t mono = 777000;
  TEST_ASSERT_EQUAL(Testlauf::kNeu, tl.annehmen(s, true, 0, mono, "DE1011"));
  TEST_ASSERT_TRUE(tl.aktiv(mono));
  TEST_ASSERT_TRUE(tl.aktiv(mono + 20ULL * 60000 - 1));  // Ende = Empfang + Dauer
  TEST_ASSERT_FALSE(tl.aktiv(mono + 20ULL * 60000));
}

void test_start_in_der_zukunft() {
  Testlauf tl;
  uint64_t mono = 10000;
  TEST_ASSERT_EQUAL(Testlauf::kNeu, tl.annehmen(start(11, kJetzt + 30, 10, ""), true, kJetzt, mono, "DE1011"));
  TEST_ASSERT_FALSE(tl.aktiv(mono));          // beginnt erst in 30 s
  TEST_ASSERT_TRUE(tl.aktiv(mono + 30000));
  TEST_ASSERT_TRUE(tl.aktiv(mono + 30000 + 10ULL * 60000 - 1));
  TEST_ASSERT_FALSE(tl.aktiv(mono + 30000 + 10ULL * 60000));
}

void test_gesehen_ring() {
  Testlauf tl;
  for (uint32_t k = 1; k <= 12; ++k) TEST_ASSERT_EQUAL(Testlauf::kNeu, tl.annehmen(start(k, kJetzt, 5, ""), true, kJetzt, 1, ""));
  // die letzten 8 sind bekannt, die ersten vergessen
  TEST_ASSERT_EQUAL(Testlauf::kBekannt, tl.annehmen(start(12, kJetzt, 5, ""), true, kJetzt, 1, ""));
  TEST_ASSERT_EQUAL(Testlauf::kBekannt, tl.annehmen(start(5, kJetzt, 5, ""), true, kJetzt, 1, ""));
  TEST_ASSERT_EQUAL(Testlauf::kNeu, tl.annehmen(start(1, kJetzt, 5, ""), true, kJetzt, 1, ""));
}

void test_lora_rundreise() {
  Lora l;
  l.kennung = 0xDEADBEEF;
  uint8_t a[6] = {1, 2, 3, 4, 5, 6}, p[6] = {9, 8, 7, 6, 5, 4};
  memcpy(l.absender, a, 6);
  memcpy(l.partner, p, 6);
  l.nr = 513;
  l.p_snr4 = -42;  // -10,5 dB
  l.p_rssi = -118;
  l.p_n = 255;
  uint8_t b[kLoraLen];
  TEST_ASSERT_EQUAL(kLoraLen, lora_kodieren(l, b, sizeof b));
  Lora m;
  TEST_ASSERT_TRUE(lora_lesen(b, kLoraLen, m));
  TEST_ASSERT_EQUAL_UINT32(0xDEADBEEF, m.kennung);
  TEST_ASSERT_EQUAL_UINT16(513, m.nr);
  TEST_ASSERT_EQUAL_INT8(-42, m.p_snr4);
  TEST_ASSERT_EQUAL_INT8(-118, m.p_rssi);
  TEST_ASSERT_EQUAL_UINT8(255, m.p_n);
  TEST_ASSERT_EQUAL_MEMORY(a, m.absender, 6);
  TEST_ASSERT_EQUAL_MEMORY(p, m.partner, 6);
  b[1] = 'X';
  TEST_ASSERT_FALSE(lora_lesen(b, kLoraLen, m));
}

void test_messsatz_csv() {
  TEST_ASSERT_EQUAL_STRING("zeit_ms,mono_ms,start,kennung,geraet,gegen,weg,rx,erwartet,rssi,snr,p_rssi,p_quote,lat_e7,lon_e7",
                           messsatz_kopf());
  Messsatz m;
  m.zeit_ms = 1792530000123ULL;
  m.mono_ms = 4567;
  m.start = 3;
  m.kennung = 7;
  uint8_t g[6] = {0xcd, 0xe4, 0x17, 0xcf, 0x56, 0xc3}, h[6] = {0x2d, 0x8a, 0x9f, 0x06, 0x28, 0xf6};
  memcpy(m.geraet, g, 6);
  memcpy(m.gegen, h, 6);
  m.weg = 'l';
  m.rx = 5;
  m.erwartet = 5;
  m.rssi = -71;
  m.snr4 = 38;  // 9,5 dB
  m.p_rssi = -80;
  m.p_quote = 100;
  m.hat_ort = true;
  m.lat_e7 = 483700000;
  m.lon_e7 = 108900000;
  char z[200];
  TEST_ASSERT_GREATER_THAN(0, messsatz_csv(m, z, sizeof z));
  TEST_ASSERT_EQUAL_STRING("1792530000123,4567,3,7,cde417cf56c3,2d8a9f0628f6,l,5,5,-71,9.50,-80,100,483700000,108900000\n", z);
  Messsatz leer;  // ohne Uhr, ohne Werte, ohne Ort
  leer.mono_ms = 10;
  TEST_ASSERT_GREATER_THAN(0, messsatz_csv(leer, z, sizeof z));
  TEST_ASSERT_EQUAL_STRING(",10,0,0,000000000000,000000000000,n,,,,,,,,\n", z);
  TEST_ASSERT_EQUAL(0, messsatz_csv(m, z, 20));  // zu klein
}

void test_testeintrag() {
  char t[80];
  TEST_ASSERT_GREATER_THAN(0, testeintrag_text(0x00abcdef, "Simulation #1", t, sizeof t));
  TEST_ASSERT_EQUAL_STRING("[T00abcdef] Simulation #1", t);
  uint32_t k = 0;
  TEST_ASSERT_TRUE(ist_testeintrag(t, &k));
  TEST_ASSERT_EQUAL_UINT32(0x00abcdef, k);
  TEST_ASSERT_FALSE(ist_testeintrag("[T123] kurz", &k));
  TEST_ASSERT_FALSE(ist_testeintrag("Feldtest", &k));
}

int main() {
  schluessel();
  UNITY_BEGIN();
  RUN_TEST(test_start_rundreise_und_signatur);
  RUN_TEST(test_annehmen_mit_uhr);
  RUN_TEST(test_annehmen_abgelehnt);
  RUN_TEST(test_annehmen_ohne_uhr);
  RUN_TEST(test_start_in_der_zukunft);
  RUN_TEST(test_gesehen_ring);
  RUN_TEST(test_lora_rundreise);
  RUN_TEST(test_messsatz_csv);
  RUN_TEST(test_testeintrag);
  return UNITY_END();
}
