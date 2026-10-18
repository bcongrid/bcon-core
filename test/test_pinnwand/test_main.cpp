// Kern-Test daten/pinnwand: Listen, Rahmen bP/bF/bC/bH/bS, Vektoruhr, Nachliefern, Testvektor fuer andere Geraete.
#include <stdio.h>
#include <string.h>
#include <unity.h>

#include <string>
#include <vector>

#include <bcon/daten/pinnwand.h>

using namespace bcon::pinnwand;

void setUp() {}
void tearDown() {}

static const uint8_t kA[6] = {0x02, 0x00, 0x00, 0x00, 0x00, 0x01};
static const uint8_t kB[6] = {0x02, 0x79, 0x09, 0x80, 0xEE, 0xFF};
static const uint8_t kC[6] = {0x11, 0x22, 0x33, 0x44, 0x55, 0x66};

static std::string hex(const uint8_t* p, size_t n) {
  std::string s;
  char b[3];
  for (size_t i = 0; i < n; i++) {
    snprintf(b, sizeof b, "%02x", p[i]);
    s += b;
  }
  return s;
}

static void test_listen() {
  TEST_ASSERT_EQUAL_STRING("suche", absicht(kSuche)->wort);
  TEST_ASSERT_EQUAL_STRING("\xF0\x9F\x8F\xA0", sachgebiet(kUnterkunft)->symbol);
  TEST_ASSERT_NULL(absicht(0));
  TEST_ASSERT_NULL(absicht(kAbsichtEnde));
  TEST_ASSERT_NOT_NULL(sachgebiet(kKeins));
  TEST_ASSERT_NULL(sachgebiet_wort(""));
  uint8_t a, s;
  const char* alt[] = {"chat", "suche", "biete", "treff", "info", "vermisst"};
  for (const char* t : alt) {
    TEST_ASSERT_TRUE(aus_typ(t, &a, &s));
    TEST_ASSERT_EQUAL(kKeins, s);
    TEST_ASSERT_EQUAL_STRING(t, als_typ(a, s));
  }
  const char* sach[] = {"unterkunft", "transport", "nahrung"};
  for (const char* t : sach) {
    TEST_ASSERT_TRUE(aus_typ(t, &a, &s));
    TEST_ASSERT_EQUAL(kInfo, a);
    TEST_ASSERT_EQUAL_STRING(t, als_typ(a, s));
  }
  TEST_ASSERT_FALSE(aus_typ("quatsch", &a, &s));
  TEST_ASSERT_EQUAL(kChat, a);
  TEST_ASSERT_EQUAL(336, absicht(kSuche)->ablauf_h);
}

static Eintrag beispiel() {
  Eintrag e;
  memcpy(e.ursprung, kA, 6);
  e.nr = 13;
  e.hops = 0;
  e.ziel = (0 << 14) | 8615;
  e.absicht = kSuche;
  e.sach = kUnterkunft;
  e.rest_h = 336;
  e.zeit = 1792000000;
  const uint8_t h[4] = {1, 2, 3, 4};
  memcpy(e.hash, h, 4);
  strcpy(e.name, "J\xC3\xBCrgen");  // Jürgen
  e.text = "2 Betten f\xC3\xBCr heute Nacht";
  e.text_n = (uint16_t)strlen(e.text);
  return e;
}

static void test_eintrag_rundweg() {
  Eintrag e = beispiel();
  uint8_t r[kRahmenMax];
  size_t n = eintrag_kodieren(e, r, sizeof r);
  TEST_ASSERT_EQUAL(kKopfEintrag + strlen(e.name) + e.text_n, n);
  TEST_ASSERT_EQUAL(kEintragR, rahmen_typ(r, n));
  Eintrag d;
  TEST_ASSERT_TRUE(eintrag_lesen(r, n, d));
  TEST_ASSERT_EQUAL_MEMORY(kA, d.ursprung, 6);
  TEST_ASSERT_EQUAL(13, d.nr);
  TEST_ASSERT_EQUAL(8615, d.ziel);
  TEST_ASSERT_EQUAL(kSuche, d.absicht);
  TEST_ASSERT_EQUAL(kUnterkunft, d.sach);
  TEST_ASSERT_EQUAL(336, d.rest_h);
  TEST_ASSERT_EQUAL_UINT32(1792000000u, d.zeit);
  TEST_ASSERT_EQUAL_MEMORY(e.hash, d.hash, 4);
  TEST_ASSERT_EQUAL_STRING(e.name, d.name);
  TEST_ASSERT_EQUAL(e.text_n, d.text_n);
  TEST_ASSERT_EQUAL_MEMORY(e.text, d.text, e.text_n);
  // Weiterleiten: nur hops aendern
  TEST_ASSERT_TRUE(eintrag_hops_setzen(r, n, 3));
  TEST_ASSERT_TRUE(eintrag_lesen(r, n, d));
  TEST_ASSERT_EQUAL(3, d.hops);
  // ohne Text, ohne Name
  Eintrag leer;
  memcpy(leer.ursprung, kB, 6);
  leer.nr = 1;
  n = eintrag_kodieren(leer, r, sizeof r);
  TEST_ASSERT_EQUAL(kKopfEintrag, n);
  TEST_ASSERT_TRUE(eintrag_lesen(r, n, d));
  TEST_ASSERT_EQUAL(0, d.text_n);
  TEST_ASSERT_EQUAL_STRING("", d.name);
}

static void test_eintrag_kuerzen() {
  Eintrag e = beispiel();
  std::string lang;
  for (int i = 0; i < 300; i++) lang += "\xC3\xA4";  // ä, 2 Byte
  e.text = lang.c_str();
  e.text_n = (uint16_t)lang.size();
  uint8_t r[400];
  size_t n = eintrag_kodieren(e, r, sizeof r);
  TEST_ASSERT_TRUE(n <= kRahmenMax);
  Eintrag d;
  TEST_ASSERT_TRUE(eintrag_lesen(r, n, d));
  TEST_ASSERT_EQUAL(0, d.text_n % 2);  // kein halbes ä
  TEST_ASSERT_TRUE(n >= kRahmenMax - 1);
  // Name laenger als 32 Byte wird UTF-8-sicher gekuerzt
  for (int i = 0; i < 16; i++) strcpy(e.name + i * 2, "\xC3\xB6");  // 16 x ö = 32 B
  e.name[32] = 0;
  n = eintrag_kodieren(e, r, sizeof r);
  TEST_ASSERT_TRUE(eintrag_lesen(r, n, d));
  TEST_ASSERT_EQUAL(32, strlen(d.name));
  // zu kleiner Puffer
  TEST_ASSERT_EQUAL(0, eintrag_kodieren(e, r, 20));
}

static void test_eintrag_kaputt() {
  Eintrag e = beispiel();
  uint8_t r[kRahmenMax];
  size_t n = eintrag_kodieren(e, r, sizeof r);
  Eintrag d;
  uint8_t k[kRahmenMax];
  memcpy(k, r, n);
  k[2] = 2;  // andere Version
  TEST_ASSERT_FALSE(eintrag_lesen(k, n, d));
  TEST_ASSERT_EQUAL(kKeinRahmen, rahmen_typ(k, n));
  memcpy(k, r, n);
  k[16] = 99;  // unbekannte Absicht
  TEST_ASSERT_FALSE(eintrag_lesen(k, n, d));
  memcpy(k, r, n);
  k[17] = 99;  // unbekanntes Sachgebiet
  TEST_ASSERT_FALSE(eintrag_lesen(k, n, d));
  memcpy(k, r, n);
  memset(k + 9, 0, 4);  // nr 0
  TEST_ASSERT_FALSE(eintrag_lesen(k, n, d));
  memcpy(k, r, n);
  k[31] = 200;  // Namenslaenge zu gross
  TEST_ASSERT_FALSE(eintrag_lesen(k, n, d));
  for (size_t m = 0; m < kKopfEintrag; m++) TEST_ASSERT_FALSE(eintrag_lesen(r, m, d));
  TEST_ASSERT_FALSE(eintrag_lesen((const uint8_t*)"POST|A|1|0|0|n|t|x", 18, d));
}

static void test_folge() {
  Folge f;
  memcpy(f.ursprung, kA, 6);
  f.nr = 13;
  f.art = kErledigt;
  memcpy(f.von, kA, 6);
  f.von_nr = 14;
  const uint8_t g[8] = {9, 8, 7, 6, 5, 4, 3, 2};
  memcpy(f.geheimnis, g, 8);
  uint8_t r[64];
  size_t n = folge_kodieren(f, r, sizeof r);
  TEST_ASSERT_EQUAL(32, n);
  TEST_ASSERT_EQUAL(kFolgeR, rahmen_typ(r, n));
  Folge d;
  TEST_ASSERT_TRUE(folge_lesen(r, n, d));
  TEST_ASSERT_EQUAL(kErledigt, d.art);
  TEST_ASSERT_EQUAL(14, d.von_nr);
  uint8_t h[4];
  geheimnis_hash(g, h);
  TEST_ASSERT_TRUE(folge_berechtigt(d, h));
  uint8_t falsch[4] = {h[0] ^ 1, h[1], h[2], h[3]};
  TEST_ASSERT_FALSE(folge_berechtigt(d, falsch));
  const uint8_t null4[4] = {};
  TEST_ASSERT_FALSE(folge_berechtigt(d, null4));
  d.art = kPlus1;
  TEST_ASSERT_TRUE(folge_berechtigt(d, null4));
  r[13] = 7;
  TEST_ASSERT_FALSE(folge_lesen(r, n, d));
  TEST_ASSERT_FALSE(folge_lesen(r, 31, d));
}

static void test_checkin() {
  Checkin c;
  memcpy(c.ursprung, kB, 6);
  c.nr = 5;
  c.plz = 10115;
  c.status = kOk;
  strcpy(c.name, "Anna");
  uint8_t r[64];
  size_t n = checkin_kodieren(c, r, sizeof r);
  TEST_ASSERT_EQUAL(19 + 4, n);
  Checkin d;
  TEST_ASSERT_TRUE(checkin_lesen(r, n, d));
  TEST_ASSERT_EQUAL_UINT32(10115, d.plz);
  TEST_ASSERT_EQUAL_STRING("Anna", d.name);
  TEST_ASSERT_FALSE(checkin_lesen(r, n - 1, d));
  c.name[0] = 0;
  TEST_ASSERT_EQUAL(0, checkin_kodieren(c, r, sizeof r));
  strcpy(c.name, "Anna");
  c.plz = 100000;
  n = checkin_kodieren(c, r, sizeof r);
  TEST_ASSERT_FALSE(checkin_lesen(r, n, d));
}

static void test_uhr_hallo() {
  Uhr u;
  TEST_ASSERT_TRUE(u.setzen(kA, 5));
  TEST_ASSERT_TRUE(u.setzen(kA, 3));  // kleiner: bleibt 5
  TEST_ASSERT_EQUAL(5, u.wert(kA));
  TEST_ASSERT_EQUAL(0, u.wert(kB));
  TEST_ASSERT_TRUE(u.setzen(kB, 12));
  uint8_t r[kRahmenMax];
  size_t n = hallo_kodieren(kAnfrageR, kC, u, r, sizeof r);
  TEST_ASSERT_EQUAL(30, n);
  RahmenTyp art;
  uint8_t abs[6];
  Uhr d;
  TEST_ASSERT_TRUE(hallo_lesen(r, n, &art, abs, d));
  TEST_ASSERT_EQUAL(kAnfrageR, art);
  TEST_ASSERT_EQUAL_MEMORY(kC, abs, 6);
  TEST_ASSERT_EQUAL(12, d.wert(kB));
  TEST_ASSERT_FALSE(hallo_lesen(r, n - 1, &art, abs, d));
  TEST_ASSERT_EQUAL(0, hallo_kodieren(kEintragR, kC, u, r, sizeof r));
  // volle Uhr: 20 Eintraege passen in 210 B
  Uhr voll;
  for (int i = 0; i < Uhr::kMax; i++) {
    uint8_t m[6] = {1, 2, 3, 4, 5, (uint8_t)i};
    TEST_ASSERT_TRUE(voll.setzen(m, (uint32_t)i + 1));
  }
  TEST_ASSERT_FALSE(voll.setzen(kA, 1));
  n = hallo_kodieren(kHalloR, kC, voll, r, sizeof r);
  TEST_ASSERT_EQUAL(210, n);
  TEST_ASSERT_TRUE(hallo_lesen(r, n, &art, abs, d));
  TEST_ASSERT_EQUAL(20, d.n);
}

// Ablage fuer den Nachliefern-Test: Nummer i (1..n) = Eintrag
struct Ablage {
  std::vector<Eintrag> e;
  std::vector<std::vector<uint8_t>> gesendet;
};
static uint32_t hoechste(void* c) { return (uint32_t)((Ablage*)c)->e.size(); }
static uint32_t niedrigste(void*) { return 1; }
static bool lesen(uint32_t num, Eintrag& e, char* puf, size_t cap, void* c) {
  Ablage* a = (Ablage*)c;
  if (num < 1 || num > a->e.size()) return false;
  e = a->e[num - 1];
  snprintf(puf, cap, "Text %u", (unsigned)num);
  e.text = puf;
  e.text_n = (uint16_t)strlen(puf);
  return true;
}
static void senden(const uint8_t* p, size_t n, void* c) { ((Ablage*)c)->gesendet.emplace_back(p, p + n); }

static void test_nachliefern() {
  Ablage ab;
  // 9 Eintraege: A#1..3, B#1..3, C#1..3 (Ablage in dieser Reihenfolge)
  const uint8_t* q[3] = {kA, kB, kC};
  for (int o = 0; o < 3; o++)
    for (uint32_t k = 1; k <= 3; k++) {
      Eintrag e;
      memcpy(e.ursprung, q[o], 6);
      e.nr = k;
      e.absicht = kInfo;
      ab.e.push_back(e);
    }
  Lieferquelle lq;
  lq.hoechste = hoechste;
  lq.niedrigste = niedrigste;
  lq.lesen = lesen;
  lq.senden = senden;
  lq.ctx = &ab;
  lq.hops_sync = 5;
  Nachliefern nl;
  nl.begin(lq);
  // Gegenstelle ist B und kennt A bis 1, C bis 3
  Uhr u;
  u.setzen(kA, 1);
  u.setzen(kC, 3);
  TEST_ASSERT_TRUE(nl.auftrag(kB, u, 10, 1000, 100, 20, kAnfrageR));
  nl.loop(1050);
  TEST_ASSERT_EQUAL(0, ab.gesendet.size());  // noch nicht faellig
  for (uint32_t t = 1100; t < 2000; t += 5) nl.loop(t);
  // erwartet: nur A#3, A#2 (neueste zuerst), nicht B (eigene), nicht C (bekannt), nicht A#1
  TEST_ASSERT_EQUAL(2, ab.gesendet.size());
  Eintrag d;
  TEST_ASSERT_TRUE(eintrag_lesen(ab.gesendet[0].data(), ab.gesendet[0].size(), d));
  TEST_ASSERT_EQUAL_MEMORY(kA, d.ursprung, 6);
  TEST_ASSERT_EQUAL(3, d.nr);
  TEST_ASSERT_EQUAL(5, d.hops);
  TEST_ASSERT_EQUAL(6, d.text_n);  // "Text 3": A#3 liegt an Ablagenummer 3
  TEST_ASSERT_TRUE(eintrag_lesen(ab.gesendet[1].data(), ab.gesendet[1].size(), d));
  TEST_ASSERT_EQUAL(2, d.nr);
  TEST_ASSERT_FALSE(nl.aktiv());
  // Hoechstzahl und Abstand: leere Uhr, Gegenstelle C, hoechstens 4
  ab.gesendet.clear();
  Uhr leer;
  TEST_ASSERT_TRUE(nl.auftrag(kC, leer, 4, 5000, 0, 30, kHalloR));
  nl.loop(5000);
  nl.loop(5010);  // Abstand 30 ms noch nicht um
  TEST_ASSERT_EQUAL(1, ab.gesendet.size());
  for (uint32_t t = 5030; t < 6000; t += 30) nl.loop(t);
  TEST_ASSERT_EQUAL(4, ab.gesendet.size());
  // drei Auftraege belegen, vierter wird verworfen; gleicher (ziel, art) ersetzt
  TEST_ASSERT_TRUE(nl.auftrag(kA, leer, 9, 0, 1000, 10, kHalloR));
  TEST_ASSERT_TRUE(nl.auftrag(kB, leer, 9, 0, 1000, 10, kHalloR));
  TEST_ASSERT_TRUE(nl.auftrag(kC, leer, 9, 0, 1000, 10, kHalloR));
  TEST_ASSERT_TRUE(nl.auftrag(kC, leer, 9, 0, 1000, 10, kHalloR));
  TEST_ASSERT_FALSE(nl.auftrag(kC, leer, 9, 0, 1000, 10, kAnfrageR));
  TEST_ASSERT_EQUAL(1, nl.verworfen());
}

static void test_mac() {
  char t[18];
  mac_text(kA, t);
  TEST_ASSERT_EQUAL_STRING("02:00:00:00:00:01", t);
  uint8_t m[6];
  TEST_ASSERT_TRUE(mac_lesen(t, m));
  TEST_ASSERT_EQUAL_MEMORY(kA, m, 6);
  TEST_ASSERT_TRUE(mac_lesen("020000000001", m));
  TEST_ASSERT_EQUAL_MEMORY(kA, m, 6);
  TEST_ASSERT_FALSE(mac_lesen("02:00:00:00:00", m));
  TEST_ASSERT_FALSE(mac_lesen("02:00:00:00:00:01:00", m));
  TEST_ASSERT_FALSE(mac_lesen("zz:CB:8F:20:2D:C8", m));
}

// Testvektor fuer Funknoten, Telefonzelle und App (gleiche Bytes ueberall)
static void test_vektor() {
  Eintrag e = beispiel();
  uint8_t r[kRahmenMax];
  size_t n = eintrag_kodieren(e, r, sizeof r);
  TEST_ASSERT_EQUAL_STRING(
      "6250010200000000010d00000000a7210101500100c0cf6a01020304000000074ac3bc7267656e"
      "322042657474656e2066c3bc72206865757465204e61636874",
      hex(r, n).c_str());
}

int main() {
  UNITY_BEGIN();
  RUN_TEST(test_listen);
  RUN_TEST(test_eintrag_rundweg);
  RUN_TEST(test_eintrag_kuerzen);
  RUN_TEST(test_eintrag_kaputt);
  RUN_TEST(test_folge);
  RUN_TEST(test_checkin);
  RUN_TEST(test_uhr_hallo);
  RUN_TEST(test_nachliefern);
  RUN_TEST(test_mac);
  RUN_TEST(test_vektor);
  return UNITY_END();
}
