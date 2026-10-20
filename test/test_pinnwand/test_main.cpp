// Kern-Test daten/pinnwand: Listen, Rahmen bP/bF/bC/bH/bS, Vektoruhr, Nachliefern, Testvektor fuer andere Geraete.
#include <stdio.h>
#include <string.h>
#include <unity.h>

#include <string>
#include <vector>

#include <bcon/daten/pinnwand.h>
#include <bcon/daten/pinnwand_nostr.h>
#include <bcon/krypto/schnorr.h>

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
  TEST_ASSERT_EQUAL(168, absicht(kSuche)->ablauf_h);   // hoechstens 7 Tage (Relay-Grenze, Nutzerin 18.10.)
  for (uint8_t c = kSuche; c < kAbsichtEnde; c++) TEST_ASSERT_TRUE(absicht(c)->ablauf_h <= 168);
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

static void test_uhr() {
  Uhr u;
  TEST_ASSERT_TRUE(u.setzen(kA, 5));
  TEST_ASSERT_TRUE(u.setzen(kA, 3));  // kleiner: bleibt 5
  TEST_ASSERT_EQUAL(5, u.wert(kA));
  TEST_ASSERT_EQUAL(0, u.wert(kB));
  Uhr voll;
  for (int i = 0; i < Uhr::kMax; i++) {
    uint8_t m[6] = {1, 2, 3, 4, 5, (uint8_t)i};
    TEST_ASSERT_TRUE(voll.setzen(m, (uint32_t)i + 1));
  }
  TEST_ASSERT_FALSE(voll.setzen(kA, 1));
  // bH/bS Version 1 gibt es nicht mehr
  const uint8_t alt[10] = {'b', 'H', 1, 1, 2, 3, 4, 5, 6, 0};
  TEST_ASSERT_EQUAL(kKeinRahmen, rahmen_typ(alt, sizeof alt));
  const uint8_t neu[3] = {'b', 'H', 2};
  TEST_ASSERT_EQUAL(kHalloR, rahmen_typ(neu, sizeof neu));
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
  // zwei Auftraege belegen, ein dritter wird verworfen; gleicher (ziel, art) ersetzt
  TEST_ASSERT_TRUE(nl.auftrag(kA, leer, 9, 0, 1000, 10, kHalloR));
  TEST_ASSERT_TRUE(nl.auftrag(kB, leer, 9, 0, 1000, 10, kHalloR));
  TEST_ASSERT_TRUE(nl.auftrag(kB, leer, 9, 0, 1000, 10, kHalloR));
  TEST_ASSERT_FALSE(nl.auftrag(kC, leer, 9, 0, 1000, 10, kAnfrageR));
  TEST_ASSERT_EQUAL(1, nl.verworfen());

  // Siegel-Rueckruf: fuer gerade Ablagenummern liegt ein Siegel vor -> bQ direkt vor dem bP
  Nachliefern n2;
  lq.siegel = [](uint32_t num, Siegel& s, void*) -> bool {
    if (num % 2) return false;
    s.nr = num;
    s.art = 'P';
    s.created_at = 1792000000;
    return true;
  };
  n2.begin(lq);
  ab.gesendet.clear();
  TEST_ASSERT_TRUE(n2.auftrag(kB, leer, 3, 0, 0, 1, kAnfrageR));
  for (uint32_t t = 0; t < 50; t++) n2.loop(t);
  // Ablage 9..1, B (Nummern 4..6) ausgelassen: gesendet 9 (ungerade), 8 (gerade: bQ+bP), 7 -> 4 Rahmen
  TEST_ASSERT_EQUAL(4, ab.gesendet.size());
  TEST_ASSERT_EQUAL(kEintragR, rahmen_typ(ab.gesendet[0].data(), ab.gesendet[0].size()));
  TEST_ASSERT_EQUAL(kSiegelR, rahmen_typ(ab.gesendet[1].data(), ab.gesendet[1].size()));
  Siegel sg;
  TEST_ASSERT_TRUE(siegel_lesen(ab.gesendet[1].data(), ab.gesendet[1].size(), sg));
  TEST_ASSERT_EQUAL(8, sg.nr);
  TEST_ASSERT_EQUAL(kEintragR, rahmen_typ(ab.gesendet[2].data(), ab.gesendet[2].size()));
  TEST_ASSERT_EQUAL(kEintragR, rahmen_typ(ab.gesendet[3].data(), ab.gesendet[3].size()));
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


// ── Kennung, Siegel, deterministischer Event-Bau (Referenz: tools/pinnwand_ref.py, reines Python) ──
static void test_kennung() {
  // FNV-1a ueber 6 + 4 Bytes; unabhaengig nachgerechnet
  uint32_t h = 2166136261u;
  const uint8_t b[10] = {0x02, 0x00, 0x00, 0x00, 0x00, 0x01, 13, 0, 0, 0};
  for (uint8_t x : b) h = (h ^ x) * 16777619u;
  TEST_ASSERT_EQUAL_HEX32(h ? h : 1, kennung_key(kA, 13));
  TEST_ASSERT_NOT_EQUAL(kennung_key(kA, 13), kennung_key(kA, 14));
  TEST_ASSERT_NOT_EQUAL(kennung_key(kA, 13), kennung_key(kB, 13));
  uint8_t pk[32], u[6];
  for (int i = 0; i < 32; i++) pk[i] = (uint8_t)(0xF0 + i);
  ursprung_aus_pubkey(pk, u);
  TEST_ASSERT_EQUAL_MEMORY(pk, u, 6);
}

static void test_siegel_rahmen() {
  Siegel s;
  for (int i = 0; i < 32; i++) s.pubkey[i] = (uint8_t)i;
  s.nr = 13;
  s.art = 'P';
  s.created_at = 1792000000;
  s.ablauf = 1793209600;
  for (int i = 0; i < 64; i++) s.sig[i] = (uint8_t)(255 - i);
  uint8_t r[200];
  size_t n = siegel_kodieren(s, r, sizeof r);
  TEST_ASSERT_EQUAL(112, n);
  TEST_ASSERT_EQUAL(kSiegelR, rahmen_typ(r, n));
  Siegel d;
  TEST_ASSERT_TRUE(siegel_lesen(r, n, d));
  TEST_ASSERT_EQUAL_MEMORY(s.pubkey, d.pubkey, 32);
  TEST_ASSERT_EQUAL_MEMORY(s.sig, d.sig, 64);
  TEST_ASSERT_EQUAL_UINT32(1793209600u, d.ablauf);
  TEST_ASSERT_FALSE(siegel_lesen(r, 111, d));
  r[39] = 'X';
  TEST_ASSERT_FALSE(siegel_lesen(r, n, d));
  s.created_at = 0;
  TEST_ASSERT_EQUAL(0, siegel_kodieren(s, r, sizeof r));
}

static const char* kPk = "84bf7562262bbd6940085748f3be6afa52ae317155181ece31b66351ccffa4b0";
static const uint8_t kSk[32] = {1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16,
                                17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32};
static const uint8_t kUrs[6] = {0x84, 0xbf, 0x75, 0x62, 0x26, 0x2b};
static const uint8_t kAux0[32] = {};

static void siegel_pruefen_fall(EventBau& b, uint32_t nr, uint8_t art, uint32_t ablauf, const char* id_hex,
                                const char* sig_hex) {
  Siegel s;
  TEST_ASSERT_TRUE(siegeln(kSk, b, kUrs, nr, art, ablauf, kAux0, s));
  TEST_ASSERT_EQUAL_STRING(kPk, hex(s.pubkey, 32).c_str());
  TEST_ASSERT_EQUAL_STRING(sig_hex, hex(s.sig, 64).c_str());
  TEST_ASSERT_TRUE(siegel_pruefen(b, kUrs, s));
  // Bote: Siegel ueber den Bus, Event-JSON mit derselben ID
  uint8_t r[200];
  size_t n = siegel_kodieren(s, r, sizeof r);
  Siegel d;
  TEST_ASSERT_TRUE(siegel_lesen(r, n, d));
  static char js[1500];
  uint8_t id[32];
  TEST_ASSERT_TRUE(event_json(b, kUrs, d, js, sizeof js, id) > 0);
  TEST_ASSERT_EQUAL_STRING(id_hex, hex(id, 32).c_str());
  TEST_ASSERT_NOT_NULL(strstr(js, id_hex));
  TEST_ASSERT_NOT_NULL(strstr(js, sig_hex));
  // falscher Ursprung oder veraenderte Signatur: kein Event
  uint8_t falsch[6] = {kUrs[0], kUrs[1], kUrs[2], kUrs[3], kUrs[4], (uint8_t)(kUrs[5] ^ 1)};
  TEST_ASSERT_EQUAL(0, event_json(b, falsch, d, js, sizeof js));
  d.sig[10] ^= 1;
  TEST_ASSERT_EQUAL(0, event_json(b, kUrs, d, js, sizeof js));
}

static void test_event_eintrag() {
  Eintrag e = beispiel();
  memcpy(e.ursprung, kUrs, 6);
  e.ziel = 1011;  // DE, PLZ 10115 -> PLZ4 1011
  uint32_t ca = 1792000000, ab = ca + 336 * 3600;
  EventBau b;
  TEST_ASSERT_TRUE(bau_eintrag(e, ca, ab, b));
  TEST_ASSERT_EQUAL_UINT32(kArtEintrag, b.e.kind);
  TEST_ASSERT_EQUAL(12, b.e.ntags);
  siegel_pruefen_fall(b, 13, 'P', ab,
                      "8a62a6dfcd6356338671191895e67973709145e91d5cea16f803330a05bfeb9b",
                      "24eeb24fdd2d6937f67f9aa96e42d55b53a34a3ce9d7b573fd093c8ca4185bf0"
                      "42fbdcb79e5569f7cf7eef00912849f8b9239d669542da6526ce3232ddc31c3c");
  // Bote mit anderem Text (z. B. gekuerzt) -> Siegel passt nicht
  Siegel s;
  TEST_ASSERT_TRUE(siegeln(kSk, b, kUrs, 13, 'P', ab, kAux0, s));
  Eintrag f = e;
  f.text_n = (uint16_t)(f.text_n - 1);
  EventBau b2;
  TEST_ASSERT_TRUE(bau_eintrag(f, ca, ab, b2));
  TEST_ASSERT_FALSE(siegel_pruefen(b2, kUrs, s));
  // Siegel eines fremden Schluessels fuer diesen Ursprung wird abgelehnt
  TEST_ASSERT_FALSE(siegeln(kSk, b, kA, 13, 'P', ab, kAux0, s));
  // ohne Zeit kein Event
  TEST_ASSERT_FALSE(bau_eintrag(e, 0, 0, b2));
}

static void test_event_vermisst_folge() {
  Eintrag v;
  memcpy(v.ursprung, kUrs, 6);
  v.nr = 2;
  v.absicht = kVermisst;
  v.text = "Bert \"Test\" | gesehen\nam Markt";
  v.text_n = (uint16_t)strlen(v.text);
  EventBau b;
  TEST_ASSERT_FALSE(bau_eintrag(v, 1792000000, 0, b));   // ohne expiration kein Event (Relay-Pflicht)
  uint32_t ab = 1792000000 + 168 * 3600;
  TEST_ASSERT_TRUE(bau_eintrag(v, 1792000000, ab, b));
  TEST_ASSERT_EQUAL_UINT32(kArtVermisst, b.e.kind);
  siegel_pruefen_fall(b, 2, 'P', ab, "37d91cbd12aa2e2e9197628f17bbd979d90f073810bf192818c1392653ae7f41",
                      "6c8e9557c67db641d724d9aaebb870dc9379606305638daaf671cd1a30a5b30e"
                      "9eb426ae4aff9dc1ca63113ed2f48a1d72e7b981adba436e515ed471ac62065a");
  Folge f;
  memcpy(f.ursprung, kUrs, 6);
  f.nr = 13;
  f.art = kErledigt;
  memcpy(f.von, kUrs, 6);
  f.von_nr = 14;
  const uint8_t g[8] = {9, 8, 7, 6, 5, 4, 3, 2};
  memcpy(f.geheimnis, g, 8);
  // Bezug: Event-ID von Fall E (8a62a6df...), als ["e", ...] fuer NIP-09
  const char* eid = "8a62a6dfcd6356338671191895e67973709145e91d5cea16f803330a05bfeb9b";
  for (int i = 0; i < 32; i++) {
    unsigned x;
    sscanf(eid + 2 * i, "%2x", &x);
    f.bezug_id[i] = (uint8_t)x;
  }
  f.hat_bezug = true;
  uint8_t fr[80];
  TEST_ASSERT_EQUAL(64, folge_kodieren(f, fr, sizeof fr));   // bF mit Bezug-ID
  Folge fd;
  TEST_ASSERT_TRUE(folge_lesen(fr, 64, fd));
  TEST_ASSERT_TRUE(fd.hat_bezug);
  TEST_ASSERT_EQUAL_MEMORY(f.bezug_id, fd.bezug_id, 32);
  TEST_ASSERT_TRUE(bau_folge(fd, 1792000060, b));
  TEST_ASSERT_EQUAL_UINT32(kArtFolge, b.e.kind);
  TEST_ASSERT_EQUAL_STRING("e", b.e.tags[0].w[0]);
  siegel_pruefen_fall(b, 14, 'F', 0, "bcbb0cf5b7ae60e36cc313ccf7b4988dfa946f6e5d29f398b557a3f1ebb45a62",
                      "1b0dca817155d07c02714a4d89127eea6587788e6714db0ba4577198170e19ff"
                      "b94d77d0147d792b2c2afd66912781f0e4bcab7167cf4d26dcfb10d3f4e434a8");
  f.art = kWeg;
  TEST_ASSERT_TRUE(bau_folge(f, 1792000060, b));
  TEST_ASSERT_EQUAL_UINT32(kArtWeg, b.e.kind);
}

// Check-in 34431 (Fall C in tools/pinnwand_ref.py): bC + bQ(art 'C') -> Event mit d je Check-in
static void test_event_checkin() {
  Checkin c;
  memcpy(c.ursprung, kUrs, 6);
  c.nr = 7;
  c.plz = 1067;   // 01067: fuehrende Null im d-Tag
  c.status = kHilfe;
  strcpy(c.name, "Anna");
  uint8_t r[64];
  size_t n = checkin_kodieren(c, r, sizeof r);
  Checkin cd;
  TEST_ASSERT_TRUE(checkin_lesen(r, n, cd));
  EventBau b;
  TEST_ASSERT_FALSE(bau_checkin(cd, 1792000000, 0, b));   // ohne expiration kein Event
  uint32_t ab = 1792000000 + 168 * 3600;
  TEST_ASSERT_TRUE(bau_checkin(cd, 1792000000, ab, b));
  TEST_ASSERT_EQUAL_UINT32(kArtCheckin, b.e.kind);
  TEST_ASSERT_EQUAL_STRING("01067-84bf7562262b-7", b.e.tags[0].w[1]);
  TEST_ASSERT_EQUAL_STRING("Anna", b.e.content);
  siegel_pruefen_fall(b, 7, 'C', ab, "9945d2d33cfbe3b0417f40c662b341fbb65fbbef913d767ed7d57461175d6cbf",
                      "020d93576c3cdad1ca2a6de549399e9dbb8dcfff587921bdfecd76748925c316"
                      "3e0fdcf8eb1acfa92487ce564b669abf2ac8b0c2a78af081cc8fa07b4a759f91");
  Checkin leer = cd;
  leer.name[0] = 0;
  TEST_ASSERT_FALSE(bau_checkin(leer, 1792000000, ab, b));
}

// Rueckweg (2b): event_json -> aus_event liefert dieselben Felder und dieselbe ID; jede Aenderung scheitert
static std::string json_fall(EventBau& b, uint32_t nr, uint8_t art, uint32_t ablauf) {
  Siegel s;
  TEST_ASSERT_TRUE(siegeln(kSk, b, kUrs, nr, art, ablauf, kAux0, s));
  static char js[1500];
  TEST_ASSERT_TRUE(event_json(b, kUrs, s, js, sizeof js) > 0);
  return js;
}
static bool aus(const std::string& j, AusEvent& a, char* text, size_t cap) {
  EventBau b;
  return aus_event(j.data(), j.size(), a, text, cap, b);
}
static std::string ersetze(std::string j, const char* alt, const char* neu) {
  size_t i = j.find(alt);
  TEST_ASSERT_TRUE(i != std::string::npos);
  return j.replace(i, strlen(alt), neu);
}
static void test_aus_event() {
  char text[600];
  AusEvent a;
  // Fall E: Eintrag mit Ziel, Sachgebiet, Hash, Name
  Eintrag e = beispiel();
  memcpy(e.ursprung, kUrs, 6);
  e.ziel = 1011;
  uint32_t ca = 1792000000, ab = ca + 336 * 3600;
  EventBau b;
  TEST_ASSERT_TRUE(bau_eintrag(e, ca, ab, b));
  std::string j = json_fall(b, 13, 'P', ab);
  TEST_ASSERT_TRUE(aus(j, a, text, sizeof text));
  TEST_ASSERT_EQUAL('P', a.art);
  TEST_ASSERT_EQUAL_STRING("8a62a6dfcd6356338671191895e67973709145e91d5cea16f803330a05bfeb9b", hex(a.id, 32).c_str());
  TEST_ASSERT_EQUAL_MEMORY(kUrs, a.e.ursprung, 6);
  TEST_ASSERT_EQUAL_UINT32(13, a.e.nr);
  TEST_ASSERT_EQUAL(1011, a.e.ziel);
  TEST_ASSERT_EQUAL(e.absicht, a.e.absicht);
  TEST_ASSERT_EQUAL(e.sach, a.e.sach);
  TEST_ASSERT_EQUAL_STRING(e.name, a.e.name);
  TEST_ASSERT_EQUAL_MEMORY(e.hash, a.e.hash, 4);
  TEST_ASSERT_EQUAL(336, a.e.rest_h);
  TEST_ASSERT_EQUAL_UINT32(ab, a.s.ablauf);
  TEST_ASSERT_EQUAL_STRING_LEN(e.text, a.e.text, e.text_n);
  // Aenderungen: Text, zusaetzlicher Tag, Ursprung, Signatur, zu kleiner Textpuffer
  TEST_ASSERT_FALSE(aus(ersetze(j, "Betten", "Bettem"), a, text, sizeof text));
  TEST_ASSERT_FALSE(aus(ersetze(j, "\"tags\":[", "\"tags\":[[\"t\",\"x\"],"), a, text, sizeof text));
  TEST_ASSERT_FALSE(aus(ersetze(j, "\"ursprung\",\"84bf", "\"ursprung\",\"84bE"), a, text, sizeof text));
  TEST_ASSERT_FALSE(aus(ersetze(j, "\"sig\":\"24", "\"sig\":\"25"), a, text, sizeof text));
  TEST_ASSERT_FALSE(aus(j, a, text, 10));
  TEST_ASSERT_FALSE(aus(ersetze(j, "\"kind\":4434", "\"kind\":1"), a, text, sizeof text));
  // Fall V: Vermisst, Text mit Anfuehrungszeichen und Zeilenumbruch
  Eintrag v;
  memcpy(v.ursprung, kUrs, 6);
  v.nr = 2;
  v.absicht = kVermisst;
  v.text = "Bert \"Test\" | gesehen\nam Markt";
  v.text_n = (uint16_t)strlen(v.text);
  uint32_t av = ca + 168 * 3600;
  TEST_ASSERT_TRUE(bau_eintrag(v, ca, av, b));
  TEST_ASSERT_TRUE(aus(json_fall(b, 2, 'P', av), a, text, sizeof text));
  TEST_ASSERT_EQUAL(kVermisst, a.e.absicht);
  TEST_ASSERT_EQUAL_STRING("37d91cbd12aa2e2e9197628f17bbd979d90f073810bf192818c1392653ae7f41", hex(a.id, 32).c_str());
  TEST_ASSERT_EQUAL_STRING(v.text, text);
  // Fall C: Check-in
  Checkin c;
  memcpy(c.ursprung, kUrs, 6);
  c.nr = 7;
  c.plz = 1067;
  c.status = kHilfe;
  strcpy(c.name, "Anna");
  TEST_ASSERT_TRUE(bau_checkin(c, ca, av, b));
  j = json_fall(b, 7, 'C', av);
  TEST_ASSERT_TRUE(aus(j, a, text, sizeof text));
  TEST_ASSERT_EQUAL('C', a.art);
  TEST_ASSERT_EQUAL_STRING("9945d2d33cfbe3b0417f40c662b341fbb65fbbef913d767ed7d57461175d6cbf", hex(a.id, 32).c_str());
  TEST_ASSERT_EQUAL_UINT32(1067, a.c.plz);
  TEST_ASSERT_EQUAL(kHilfe, a.c.status);
  TEST_ASSERT_EQUAL_STRING("Anna", a.c.name);
  TEST_ASSERT_FALSE(aus(ersetze(j, "01067-", "01068-"), a, text, sizeof text));
  TEST_ASSERT_FALSE(aus(ersetze(j, "\"hilfe\"", "\"ok\""), a, text, sizeof text));
}

// Funktest-Rahmen bX: feste Bytes (Gegenstelle mesh baut denselben Rahmen)
static void test_funktest() {
  Funktest f;
  memcpy(f.absender, kUrs, 6);
  f.nr = 0x01020304;
  f.tx_dbm = -2;
  const uint8_t p[6] = {0xcd, 0xe4, 0x17, 0xcf, 0x56, 0xc3};
  memcpy(f.partner, p, 6);
  f.p_rssi = -92;
  f.p_quote = 87;
  f.p_lr = 2;
  uint8_t r[30];
  TEST_ASSERT_EQUAL(kFunktestLen, funktest_kodieren(f, r, sizeof r));
  const uint8_t soll[23] = {'b', 'X', 1, 0x84, 0xbf, 0x75, 0x62, 0x26, 0x2b, 0x04, 0x03, 0x02, 0x01, 0xfe,
                            0xcd, 0xe4, 0x17, 0xcf, 0x56, 0xc3, 0xa4, 87, 2};
  TEST_ASSERT_EQUAL_MEMORY(soll, r, 23);
  TEST_ASSERT_EQUAL(kFunktestR, rahmen_typ(r, 23));
  Funktest g;
  TEST_ASSERT_TRUE(funktest_lesen(r, 23, g));
  TEST_ASSERT_EQUAL_MEMORY(kUrs, g.absender, 6);
  TEST_ASSERT_EQUAL_UINT32(0x01020304, g.nr);
  TEST_ASSERT_EQUAL(-2, g.tx_dbm);
  TEST_ASSERT_EQUAL_MEMORY(p, g.partner, 6);
  TEST_ASSERT_EQUAL(-92, g.p_rssi);
  TEST_ASSERT_EQUAL(87, g.p_quote);
  TEST_ASSERT_EQUAL(2, g.p_lr);
  TEST_ASSERT_FALSE(funktest_lesen(r, 22, g));   // falsche Laenge
  r[21] = 101;
  TEST_ASSERT_FALSE(funktest_lesen(r, 23, g));   // Quote ueber 100 (ausser 255)
  r[21] = 87;
  r[2] = 2;
  TEST_ASSERT_FALSE(funktest_lesen(r, 23, g));   // falsche Version
  f.nr = 0;
  TEST_ASSERT_EQUAL(0, funktest_kodieren(f, r, sizeof r));   // Nummer 0 gibt es nicht
}

// bZ: Rahmen, Signatur
static void test_zeit_rahmen() {
  Zeit z;
  TEST_ASSERT_TRUE(zeit_siegeln(kSk, 1792500000123ull, kGueteNtp, 1, z));
  TEST_ASSERT_EQUAL_MEMORY(kUrs, z.ursprung, 6);
  uint8_t r[100];
  TEST_ASSERT_EQUAL(kZeitLen, zeit_kodieren(z, r, sizeof r));
  const uint8_t kopf[19] = {'b', 'Z', 1, 0x7b, 0x65, 0x53, 0x59, 0xa1, 0x01, 0, 0, kGueteNtp, 1,
                            0x84, 0xbf, 0x75, 0x62, 0x26, 0x2b};
  TEST_ASSERT_EQUAL_MEMORY(kopf, r, 19);
  TEST_ASSERT_EQUAL(kZeitR, rahmen_typ(r, kZeitLen));
  Zeit g;
  TEST_ASSERT_TRUE(zeit_lesen(r, kZeitLen, g));
  TEST_ASSERT_TRUE(g.zeit_ms == 1792500000123ull);
  uint8_t pk[32];
  memcpy(pk, z.ursprung, 6);  // voller Schluessel aus kSk
  uint8_t pk33[33];
  TEST_ASSERT_TRUE(bcon::pubkey33(kSk, pk33));
  TEST_ASSERT_TRUE(zeit_pruefen(g, pk33 + 1));
  g.zeit_ms += 1000;  // verschoben: Signatur passt nicht
  TEST_ASSERT_FALSE(zeit_pruefen(g, pk33 + 1));
  g.zeit_ms -= 1000;
  pk33[5] ^= 1;  // anderer Schluessel
  TEST_ASSERT_FALSE(zeit_pruefen(g, pk33 + 1));
  r[11] = 9;  // Guete unbekannt
  TEST_ASSERT_FALSE(zeit_lesen(r, kZeitLen, g));
  r[11] = kGueteNtp;
  TEST_ASSERT_FALSE(zeit_lesen(r, kZeitLen - 1, g));
}

static Zeit zprobe(uint8_t id, uint64_t zeit_ms, uint8_t guete, uint8_t stufe) {
  Zeit z;
  z.zeit_ms = zeit_ms;
  z.guete = guete;
  z.stufe = stufe;
  memset(z.ursprung, id, 6);
  return z;
}

// Auswahl: (a) bekannt Stufe <= 1, (b) 3 bekannte einig, (c) fremde Mehrheit, LoRa, Wiederholung, Frische
static void test_zeitwahl() {
  const uint64_t T = 1792500000000ull;
  uint64_t u = 0;
  uint8_t g = 0, st = 0;
  int q = 0;
  {  // (a) eine bekannte NTP-Quelle Stufe 1, 5 s spaeter abgefragt
    Zeitwahl w;
    TEST_ASSERT_FALSE(w.ergebnis(1000, u));
    TEST_ASSERT_TRUE(w.probe(zprobe(1, T, kGueteNtp, 1), true, 1000));
    TEST_ASSERT_TRUE(w.ergebnis(6000, u, &g, &st, &q));
    TEST_ASSERT_TRUE(u == T + 5000);
    TEST_ASSERT_EQUAL(kGueteNtp, g);
    TEST_ASSERT_EQUAL(2, st);
    // GPS Stufe 0 schlaegt NTP
    TEST_ASSERT_TRUE(w.probe(zprobe(2, T + 300, kGueteGps, 0), true, 1000));
    TEST_ASSERT_TRUE(w.ergebnis(1000, u, &g, &st));
    TEST_ASSERT_TRUE(u == T + 300);
    TEST_ASSERT_EQUAL(kGueteGps, g);
    TEST_ASSERT_EQUAL(1, st);
    // Wiederholung: aelterer bZ derselben Quelle wird verworfen
    TEST_ASSERT_FALSE(w.probe(zprobe(2, T + 100, kGueteGps, 0), true, 2000));
    // nach 10 min veraltet
    TEST_ASSERT_FALSE(w.ergebnis(1000 + Zeitwahl::kFrischMs + 1, u));
  }
  {  // (b) drei bekannte Stufe 2, einer weicht 1 min ab -> verworfen
    Zeitwahl w;
    w.probe(zprobe(1, T, kGueteNtp, 2), true, 1000);
    w.probe(zprobe(2, T + 500, kGueteNtp, 2), true, 1000);
    TEST_ASSERT_FALSE(w.ergebnis(1000, u));  // erst zwei
    w.probe(zprobe(3, T + 60000, kGueteNtp, 2), true, 1000);
    TEST_ASSERT_FALSE(w.ergebnis(1000, u));  // drei, aber nur zwei einig
    w.probe(zprobe(4, T + 1000, kGueteNtp, 2), true, 1000);
    TEST_ASSERT_TRUE(w.ergebnis(1000, u, &g, &st, &q));
    TEST_ASSERT_EQUAL(3, q);
    TEST_ASSERT_TRUE(u == T + 500);
  }
  {  // (c) fremde Mehrheit nur, wenn erlaubt; Guete hoechstens Mesh
    Zeitwahl w;
    for (uint8_t i = 1; i <= 3; i++) w.probe(zprobe(i, T + i * 100, kGueteGps, 0), false, 1000);
    TEST_ASSERT_FALSE(w.ergebnis(1000, u));
    w.fremde_mehrheit = true;
    TEST_ASSERT_TRUE(w.ergebnis(1000, u, &g));
    TEST_ASSERT_EQUAL(kGueteMesh, g);
    TEST_ASSERT_TRUE(u == T + 200);
  }
  {  // LoRa: Stufe + 1; zaehlt nur ohne frische ESP-NOW-Probe
    Zeitwahl w;
    w.probe(zprobe(1, T, kGueteGps, 0), true, 1000, kWegLora);
    TEST_ASSERT_TRUE(w.ergebnis(1000, u, &g, &st));
    TEST_ASSERT_EQUAL(2, st);  // 0 + 1 (LoRa) + 1 (eigene)
    w.probe(zprobe(9, T + 3000, kGueteNtp, 3), false, 1000);  // ESP-NOW, aber unbekannt -> keine Wahl moeglich
    TEST_ASSERT_FALSE(w.ergebnis(1000, u));
    Zeitwahl w2;  // LoRa Stufe 1 -> zaehlt als 2: fuer (a) zu schlecht
    w2.probe(zprobe(1, T, kGueteNtp, 1), true, 1000, kWegLora);
    TEST_ASSERT_FALSE(w2.ergebnis(1000, u));
  }
}

int main() {
  UNITY_BEGIN();
  RUN_TEST(test_listen);
  RUN_TEST(test_eintrag_rundweg);
  RUN_TEST(test_eintrag_kuerzen);
  RUN_TEST(test_eintrag_kaputt);
  RUN_TEST(test_folge);
  RUN_TEST(test_checkin);
  RUN_TEST(test_uhr);
  RUN_TEST(test_nachliefern);
  RUN_TEST(test_mac);
  RUN_TEST(test_vektor);
  RUN_TEST(test_kennung);
  RUN_TEST(test_siegel_rahmen);
  RUN_TEST(test_event_eintrag);
  RUN_TEST(test_event_vermisst_folge);
  RUN_TEST(test_event_checkin);
  RUN_TEST(test_aus_event);
  RUN_TEST(test_funktest);
  RUN_TEST(test_zeit_rahmen);
  RUN_TEST(test_zeitwahl);
  return UNITY_END();
}
