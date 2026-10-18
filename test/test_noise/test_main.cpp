// Kern-Test noise: offizielle Testvektoren aus BOLT #8 (github.com/lightning/bolts 08-transport.md, Anhang A):
// Anrufer- und Gegenstellen-Handshake Akt 1-3, Sitzungsschluessel sk/rk, Nachrichten "hello" 0/1/500/501/1000/1001
// ueber die Schluesselwechsel hinweg. Dazu Manipulationstests und die b:con-Datagrammvariante (Wiederholungsfenster).
#include <stdio.h>
#include <string.h>
#include <unity.h>

#include <bcon/krypto/noise.h>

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

static void fuellen(uint8_t* p, uint8_t b) { memset(p, b, 32); }

static const char* kRsPub = "028d7500dd4c12685d1f568b4c2b5048e8534b873319f3a8daa612b469132ec7f7";
static const char* kLsPub = "034f355bdcb7cc0af728ef3cceb9615d90684bb5b2ca5f859ab0f0b704075871aa";
static const char* kAkt1 =
    "00036360e856310ce5d294e8be33fc807077dc56ac80d95d9cd4ddbd21325eff73f70df6086551151f58b8afe6c195782c6a";
static const char* kAkt2 =
    "0002466d7fcae563e5cb09a0d1870bb580344804617879a14949cf22285f1bae3f276e2470b93aac583c9ef6eafca3f730ae";
static const char* kAkt3 =
    "00b9e3a702e93e3a9948c2ed6e5fd7590a6e1c3a0344cfc9d5b57357049aa22355361aa02e55a8fc28fef5bd6d71ad0c38228dc68b1c466263"
    "b47fdf31e560e139ba";
static const char* kSk = "969ab31b4d288cedf6218839b27a3e2140827047f2c0f01bf5c04435d43511a9";
static const char* kRk = "bb9020b8965f4df047e07f955f3c4b88418984aadc5cdb35096b9ea8fa5c3442";

struct VNachricht {
  int nr;
  const char* out;
};
static const VNachricht kNachrichten[] = {
    {0, "cf2b30ddf0cf3f80e7c35a6e6730b59fe802473180f396d88a8fb0db8cbcf25d2f214cf9ea1d95"},
    {1, "72887022101f0b6753e0c7de21657d35a4cb2a1f5cde2650528bbc8f837d0f0d7ad833b1a256a1"},
    {500, "178cb9d7387190fa34db9c2d50027d21793c9bc2d40b1e14dcf30ebeeeb220f48364f7a4c68bf8"},
    {501, "1b186c57d44eb6de4c057c49940d79bb838a145cb528d6e8fd26dbe50a60ca2c104b56b60e45bd"},
    {1000, "4a2f3cc3b5e78ddb83dcb426d9863d9d9a723b0337c89dd0b005d89f8d3c05c52b76b29b740f09"},
    {1001, "2ecd8c8a5629d0d02ab457a0fdd0f7b90a192cd46be5ecb6ca570bfc5e268338b1a16cf4ef2d36"},
};

// Beide Seiten mit den BOLT-8-Schluesseln aufsetzen und den Handshake durchlaufen.
static void handshake(noise::Sitzung& a, noise::Sitzung& g) {
  uint8_t ls[32], e[32], rs[33], gs[32], ge[32], buf[66], anrufer[33];
  fuellen(ls, 0x11), fuellen(e, 0x12), fuellen(gs, 0x21), fuellen(ge, 0x22);
  hex(kRsPub, rs);
  noise::Handshake ha, hg;
  TEST_ASSERT_TRUE(noise::anrufer_beginnen(ha, ls, rs, e));
  TEST_ASSERT_TRUE(noise::gegenstelle_beginnen(hg, gs, ge));
  TEST_ASSERT_TRUE(noise::akt1_schreiben(ha, buf));
  TEST_ASSERT_TRUE(noise::akt1_lesen(hg, buf));
  TEST_ASSERT_TRUE(noise::akt2_schreiben(hg, buf));
  TEST_ASSERT_TRUE(noise::akt2_lesen(ha, buf));
  TEST_ASSERT_TRUE(noise::akt3_schreiben(ha, buf, a));
  TEST_ASSERT_TRUE(noise::akt3_lesen(hg, buf, g, anrufer));
}

void test_anrufer_vektoren() {
  uint8_t ls[32], e[32], rs[33], buf[66], soll[66];
  fuellen(ls, 0x11), fuellen(e, 0x12);
  hex(kRsPub, rs);
  noise::Handshake hs;
  noise::Sitzung s;
  TEST_ASSERT_TRUE(noise::anrufer_beginnen(hs, ls, rs, e));
  TEST_ASSERT_TRUE(noise::akt1_schreiben(hs, buf));
  hex(kAkt1, soll);
  TEST_ASSERT_EQUAL_HEX8_ARRAY(soll, buf, noise::kAkt12);
  hex(kAkt2, buf);
  TEST_ASSERT_TRUE(noise::akt2_lesen(hs, buf));
  TEST_ASSERT_TRUE(noise::akt3_schreiben(hs, buf, s));
  hex(kAkt3, soll);
  TEST_ASSERT_EQUAL_HEX8_ARRAY(soll, buf, noise::kAkt3);
  hex(kSk, soll);
  TEST_ASSERT_EQUAL_HEX8_ARRAY(soll, s.sk, 32);
  hex(kRk, soll);
  TEST_ASSERT_EQUAL_HEX8_ARRAY(soll, s.rk, 32);
}

void test_gegenstelle_vektoren() {
  uint8_t gs[32], ge[32], buf[66], soll[66], anrufer[33];
  fuellen(gs, 0x21), fuellen(ge, 0x22);
  noise::Handshake hs;
  noise::Sitzung s;
  TEST_ASSERT_TRUE(noise::gegenstelle_beginnen(hs, gs, ge));
  hex(kAkt1, buf);
  TEST_ASSERT_TRUE(noise::akt1_lesen(hs, buf));
  TEST_ASSERT_TRUE(noise::akt2_schreiben(hs, buf));
  hex(kAkt2, soll);
  TEST_ASSERT_EQUAL_HEX8_ARRAY(soll, buf, noise::kAkt12);
  hex(kAkt3, buf);
  TEST_ASSERT_TRUE(noise::akt3_lesen(hs, buf, s, anrufer));
  hex(kLsPub, soll);
  TEST_ASSERT_EQUAL_HEX8_ARRAY(soll, anrufer, 33);
  hex(kSk, soll);  // Senden der Gegenstelle = Empfangen des Anrufers
  TEST_ASSERT_EQUAL_HEX8_ARRAY(soll, s.rk, 32);
  hex(kRk, soll);
  TEST_ASSERT_EQUAL_HEX8_ARRAY(soll, s.sk, 32);
}

void test_strom_vektoren_und_schluesselwechsel() {
  noise::Sitzung a, g;
  handshake(a, g);
  uint8_t out[64], soll[64], klar[8];
  size_t k = 0;
  for (int i = 0; i <= 1001; ++i) {
    size_t n = noise::strom_senden(a, reinterpret_cast<const uint8_t*>("hello"), 5, out, sizeof out);
    TEST_ASSERT_EQUAL(noise::kKopf + 5 + noise::kTag, n);
    if (k < sizeof kNachrichten / sizeof kNachrichten[0] && kNachrichten[k].nr == i) {
      hex(kNachrichten[k].out, soll);
      TEST_ASSERT_EQUAL_HEX8_ARRAY_MESSAGE(soll, out, n, kNachrichten[k].out);
      ++k;
    }
    uint16_t len = 0;
    TEST_ASSERT_TRUE(noise::strom_kopf(g, out, len));
    TEST_ASSERT_EQUAL(5, len);
    TEST_ASSERT_TRUE(noise::strom_inhalt(g, out + noise::kKopf, len, klar));
    TEST_ASSERT_EQUAL_MEMORY("hello", klar, 5);
  }
  TEST_ASSERT_EQUAL(6, k);
  // Rueckrichtung
  noise::strom_senden(g, reinterpret_cast<const uint8_t*>("ok"), 2, out, sizeof out);
  uint16_t len = 0;
  TEST_ASSERT_TRUE(noise::strom_kopf(a, out, len));
  TEST_ASSERT_TRUE(noise::strom_inhalt(a, out + noise::kKopf, len, klar));
  TEST_ASSERT_EQUAL_MEMORY("ok", klar, 2);
}

void test_strom_manipulation() {
  noise::Sitzung a, g;
  handshake(a, g);
  uint8_t out[64], klar[8];
  noise::strom_senden(a, reinterpret_cast<const uint8_t*>("hello"), 5, out, sizeof out);
  out[noise::kKopf + 2] ^= 1;
  uint16_t len = 0;
  TEST_ASSERT_TRUE(noise::strom_kopf(g, out, len));
  TEST_ASSERT_FALSE(noise::strom_inhalt(g, out + noise::kKopf, len, klar));
  // Kopf verfaelscht
  noise::Sitzung a2, g2;
  handshake(a2, g2);
  noise::strom_senden(a2, reinterpret_cast<const uint8_t*>("hello"), 5, out, sizeof out);
  out[0] ^= 0x80;
  TEST_ASSERT_FALSE(noise::strom_kopf(g2, out, len));
  // zu kleiner Puffer, zu lange Nachricht
  TEST_ASSERT_EQUAL(0, noise::strom_senden(a2, reinterpret_cast<const uint8_t*>("hello"), 5, out, 38));
  TEST_ASSERT_EQUAL(0, noise::strom_senden(a2, out, noise::kMaxNachricht + 1, out, sizeof out));
}

void test_handshake_manipulation() {
  uint8_t gs[32], ge[32], buf[66], anrufer[33];
  fuellen(gs, 0x21), fuellen(ge, 0x22);
  noise::Handshake hs;
  noise::Sitzung s;
  // falsche Version (BOLT 8: Akt 1 mit Version 1)
  noise::gegenstelle_beginnen(hs, gs, ge);
  hex(kAkt1, buf);
  buf[0] = 1;
  TEST_ASSERT_FALSE(noise::akt1_lesen(hs, buf));
  // verfaelschtes Tag
  noise::gegenstelle_beginnen(hs, gs, ge);
  hex(kAkt1, buf);
  buf[49] ^= 1;
  TEST_ASSERT_FALSE(noise::akt1_lesen(hs, buf));
  // ungueltiger Punkt (BOLT 8: Schluessel mit Praefix 04)
  noise::gegenstelle_beginnen(hs, gs, ge);
  hex(kAkt1, buf);
  buf[1] = 4;
  TEST_ASSERT_FALSE(noise::akt1_lesen(hs, buf));
  // Akt 3: verfaelschter statischer Schluessel bzw. letztes Tag
  static const int kStellen[] = {10, 65};
  for (int stelle : kStellen) {
    noise::gegenstelle_beginnen(hs, gs, ge);
    hex(kAkt1, buf);
    TEST_ASSERT_TRUE(noise::akt1_lesen(hs, buf));
    TEST_ASSERT_TRUE(noise::akt2_schreiben(hs, buf));
    hex(kAkt3, buf);
    buf[stelle] ^= 1;
    TEST_ASSERT_FALSE(noise::akt3_lesen(hs, buf, s, anrufer));
    TEST_ASSERT_FALSE(s.bereit);
  }
  // falsche Reihenfolge
  noise::gegenstelle_beginnen(hs, gs, ge);
  TEST_ASSERT_FALSE(noise::akt2_schreiben(hs, buf));
  TEST_ASSERT_FALSE(noise::akt1_schreiben(hs, buf));
  // Anrufer mit falschem Gegenstellenschluessel: Gegenstelle lehnt Akt 1 ab
  uint8_t ls[32], e[32], falsch[33];
  fuellen(ls, 0x11), fuellen(e, 0x12);
  hex(kLsPub, falsch);
  noise::Handshake ha;
  TEST_ASSERT_TRUE(noise::anrufer_beginnen(ha, ls, falsch, e));
  TEST_ASSERT_TRUE(noise::akt1_schreiben(ha, buf));
  noise::gegenstelle_beginnen(hs, gs, ge);
  TEST_ASSERT_FALSE(noise::akt1_lesen(hs, buf));
}

void test_datagramm() {
  noise::Sitzung a, g;
  handshake(a, g);
  uint8_t p[8][64], klar[64];
  size_t n[8];
  for (int i = 0; i < 8; ++i) {
    char m[8];
    snprintf(m, sizeof m, "dg%d", i);
    n[i] = noise::dg_senden(a, reinterpret_cast<const uint8_t*>(m), 3, p[i], sizeof p[i]);
    TEST_ASSERT_EQUAL(noise::kDgKopf + 3 + noise::kTag, n[i]);
  }
  // vertauscht und mit Luecke
  TEST_ASSERT_EQUAL(3, noise::dg_empfangen(g, p[2], n[2], klar, sizeof klar));
  TEST_ASSERT_EQUAL_MEMORY("dg2", klar, 3);
  TEST_ASSERT_EQUAL(3, noise::dg_empfangen(g, p[0], n[0], klar, sizeof klar));
  TEST_ASSERT_EQUAL_MEMORY("dg0", klar, 3);
  TEST_ASSERT_EQUAL(3, noise::dg_empfangen(g, p[5], n[5], klar, sizeof klar));
  // Wiederholungen
  TEST_ASSERT_EQUAL(-1, noise::dg_empfangen(g, p[2], n[2], klar, sizeof klar));
  TEST_ASSERT_EQUAL(-1, noise::dg_empfangen(g, p[0], n[0], klar, sizeof klar));
  TEST_ASSERT_EQUAL(-1, noise::dg_empfangen(g, p[5], n[5], klar, sizeof klar));
  // verspaetet, aber im Fenster
  TEST_ASSERT_EQUAL(3, noise::dg_empfangen(g, p[1], n[1], klar, sizeof klar));
  TEST_ASSERT_EQUAL_MEMORY("dg1", klar, 3);
  // verfaelscht: Inhalt bzw. Zaehler (AD) – Paket abgelehnt, Zustand unveraendert
  p[3][noise::kDgKopf] ^= 1;
  TEST_ASSERT_EQUAL(-1, noise::dg_empfangen(g, p[3], n[3], klar, sizeof klar));
  p[3][noise::kDgKopf] ^= 1;
  p[3][0] ^= 0x40;
  TEST_ASSERT_EQUAL(-1, noise::dg_empfangen(g, p[3], n[3], klar, sizeof klar));
  p[3][0] ^= 0x40;
  TEST_ASSERT_EQUAL(3, noise::dg_empfangen(g, p[3], n[3], klar, sizeof klar));
  // zu kurz, Puffer zu klein
  TEST_ASSERT_EQUAL(-1, noise::dg_empfangen(g, p[4], noise::kDgKopf + noise::kTag - 1, klar, sizeof klar));
  TEST_ASSERT_EQUAL(-1, noise::dg_empfangen(g, p[4], n[4], klar, 2));
  TEST_ASSERT_EQUAL(3, noise::dg_empfangen(g, p[4], n[4], klar, sizeof klar));
  // Strom-Empfangsschluessel oeffnet kein Datagramm (getrennte Schluessel)
  uint8_t out[64];
  noise::strom_senden(a, reinterpret_cast<const uint8_t*>("x"), 1, out, sizeof out);
  TEST_ASSERT_EQUAL(-1, noise::dg_empfangen(g, out, 1 + noise::kKopf + noise::kTag - 2, klar, sizeof klar));
}

void test_datagramm_fenster() {
  noise::Sitzung a, g;
  handshake(a, g);
  static uint8_t p[100][32];
  size_t n = 0;
  uint8_t klar[8];
  for (int i = 0; i < 100; ++i) n = noise::dg_senden(a, reinterpret_cast<const uint8_t*>("z"), 1, p[i], sizeof p[i]);
  TEST_ASSERT_EQUAL(1, noise::dg_empfangen(g, p[99], n, klar, sizeof klar));
  TEST_ASSERT_EQUAL(1, noise::dg_empfangen(g, p[37], n, klar, sizeof klar));   // Abstand 62: im Fenster
  TEST_ASSERT_EQUAL(1, noise::dg_empfangen(g, p[36], n, klar, sizeof klar));   // Abstand 63: letzte Stelle
  TEST_ASSERT_EQUAL(-1, noise::dg_empfangen(g, p[35], n, klar, sizeof klar));  // Abstand 64: zu alt
  TEST_ASSERT_EQUAL(-1, noise::dg_empfangen(g, p[36], n, klar, sizeof klar));
  // Rueckrichtung unabhaengig
  uint8_t r[32];
  size_t rn = noise::dg_senden(g, reinterpret_cast<const uint8_t*>("y"), 1, r, sizeof r);
  TEST_ASSERT_EQUAL(1, noise::dg_empfangen(a, r, rn, klar, sizeof klar));
  TEST_ASSERT_EQUAL_MEMORY("y", klar, 1);
}

int main() {
  UNITY_BEGIN();
  RUN_TEST(test_anrufer_vektoren);
  RUN_TEST(test_gegenstelle_vektoren);
  RUN_TEST(test_strom_vektoren_und_schluesselwechsel);
  RUN_TEST(test_strom_manipulation);
  RUN_TEST(test_handshake_manipulation);
  RUN_TEST(test_datagramm);
  RUN_TEST(test_datagramm_fenster);
  return UNITY_END();
}
