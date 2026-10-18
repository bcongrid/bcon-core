// Kern-Test daten/abgleich (SVS): Rahmen Version 2, Pruefsumme, Teile, und eine Funk-Simulation mit drei Geraeten
// (gemeinsame Luft, jeder hoert jeden, 1 ms Laufzeit): Gleichstand, Unterdrueckung, Kosten in Rahmen.
#include <stdio.h>
#include <string.h>
#include <unity.h>

#include <algorithm>
#include <set>
#include <string>
#include <vector>

#include <bcon/daten/abgleich.h>

using namespace bcon::pinnwand;

void setUp() {}
void tearDown() {}

static uint32_t g_rng = 12345;
static uint32_t rnd() { return g_rng = g_rng * 1103515245u + 12345u; }

static void mac(uint8_t m[6], uint8_t a) {
  const uint8_t b[6] = {0x2D, 0x8A, 0x9F, 0x06, 0x28, a};
  memcpy(m, b, 6);
}

// ── Rahmen ──────────────────────────────────────────────────
static void test_summe_reihenfolge() {
  Uhr a, b;
  uint8_t m[6];
  for (uint8_t i = 0; i < 10; i++) {
    mac(m, i);
    a.setzen(m, i + 1u);
  }
  for (int i = 9; i >= 0; i--) {
    mac(m, (uint8_t)i);
    b.setzen(m, (uint32_t)i + 1u);
  }
  TEST_ASSERT_EQUAL_HEX32(uhr_summe(a), uhr_summe(b));
  mac(m, 3);
  b.setzen(m, 9);
  TEST_ASSERT_NOT_EQUAL(uhr_summe(a), uhr_summe(b));
  Uhr leer;
  TEST_ASSERT_EQUAL_HEX32(0, uhr_summe(leer));
}

static void test_hallo2() {
  Hallo h;
  mac(h.absender, 1);
  h.summe = 0xDEADBEEF;
  h.anzahl = 7;
  h.k = 2;
  mac(h.neu[0].u, 2);
  h.neu[0].nr = 5;
  mac(h.neu[1].u, 3);
  h.neu[1].nr = 9;
  uint8_t r[64];
  size_t n = hallo2_kodieren(h, r, sizeof r);
  TEST_ASSERT_EQUAL(35, n);
  Hallo d;
  TEST_ASSERT_TRUE(hallo2_lesen(r, n, d));
  TEST_ASSERT_EQUAL_HEX32(0xDEADBEEF, d.summe);
  TEST_ASSERT_EQUAL(2, d.k);
  TEST_ASSERT_EQUAL(9, d.neu[1].nr);
  // Version 1 liest Version 2 nicht (Umstellung ohne Verwechslung)
  TEST_ASSERT_EQUAL(kKeinRahmen, rahmen_typ(r, n));
  TEST_ASSERT_FALSE(hallo2_lesen(r, n - 1, d));
  h.k = 0;
  TEST_ASSERT_EQUAL(15, hallo2_kodieren(h, r, sizeof r));   // Ruhezustand: 15 B statt bis 210
}

static void test_anfrage2_teile() {
  Uhr u;
  uint8_t m[6] = {1, 2, 3, 4, 5, 0};
  for (int i = 0; i < 45; i++) {
    m[5] = (uint8_t)i;
    m[4] = (uint8_t)(i * 7);
    TEST_ASSERT_TRUE(u.setzen(m, (uint32_t)i + 100));
  }
  TEST_ASSERT_EQUAL(3, anfrage2_teile(u));
  uint8_t abs[6];
  mac(abs, 9);
  Uhr zusammen;
  for (uint8_t t = 0; t < 3; t++) {
    uint8_t r[kRahmenMax];
    size_t n = anfrage2_kodieren(abs, u, t, r, sizeof r);
    TEST_ASSERT_TRUE(n > 0 && n <= kRahmenMax);
    uint8_t a2[6], teil, teile;
    Uhr tu;
    TEST_ASSERT_TRUE(anfrage2_lesen(r, n, a2, &teil, &teile, tu));
    TEST_ASSERT_EQUAL(t, teil);
    TEST_ASSERT_EQUAL(3, teile);
    for (int i = 0; i < tu.n; i++) zusammen.setzen(tu.e[i].u, tu.e[i].nr);
  }
  TEST_ASSERT_EQUAL(45, zusammen.n);
  TEST_ASSERT_EQUAL_HEX32(uhr_summe(u), uhr_summe(zusammen));
  Uhr leer;
  TEST_ASSERT_EQUAL(1, anfrage2_teile(leer));
  uint8_t r[64];
  TEST_ASSERT_EQUAL(12, anfrage2_kodieren(abs, leer, 0, r, sizeof r));
  TEST_ASSERT_EQUAL(0, anfrage2_kodieren(abs, leer, 1, r, sizeof r));
}

// ── Simulation ──────────────────────────────────────────────
struct Netz;
struct Knoten {
  Netz* netz;
  int id;
  uint8_t ich[6];
  struct E {
    Eintrag e;
    std::string text;
  };
  std::vector<E> ablage;
  std::set<std::pair<std::string, uint32_t>> kennt;
  Abgleich ab;
  int tx_bp = 0, tx_bh = 0, tx_bs = 0;
};
struct Funk {
  uint32_t t;
  int von;
  std::vector<uint8_t> d;
};
struct Netz {
  std::vector<Knoten*> k;
  std::vector<Funk> luft;
  uint32_t jetzt = 0;
};

static std::string schluessel(const uint8_t u[6]) { return std::string((const char*)u, 6); }

static void ablegen(Knoten* k, const Eintrag& e, const std::string& text) {
  auto kk = std::make_pair(schluessel(e.ursprung), e.nr);
  if (k->kennt.count(kk)) return;
  k->kennt.insert(kk);
  Knoten::E x{e, text};
  k->ablage.push_back(x);
}

static void uhr_von(Uhr& u, void* c) {
  Knoten* k = (Knoten*)c;
  u.n = 0;
  u.setzen(k->ich, 0);
  for (auto& x : k->ablage) u.setzen(x.e.ursprung, x.e.nr);
}
static void funk_senden(const uint8_t* p, size_t n, void* c) {
  Knoten* k = (Knoten*)c;
  if (n >= 2 && p[1] == 'P') k->tx_bp++;
  if (n >= 2 && p[1] == 'H') k->tx_bh++;
  if (n >= 2 && p[1] == 'S') k->tx_bs++;
  k->netz->luft.push_back({k->netz->jetzt + 1, k->id, std::vector<uint8_t>(p, p + n)});
}
static uint32_t q_hoechste(void* c) { return (uint32_t)((Knoten*)c)->ablage.size(); }
static uint32_t q_niedrigste(void*) { return 1; }
static bool q_lesen(uint32_t num, Eintrag& e, char* puf, size_t cap, void* c) {
  Knoten* k = (Knoten*)c;
  if (num < 1 || num > k->ablage.size()) return false;
  e = k->ablage[num - 1].e;
  size_t n = std::min(cap, k->ablage[num - 1].text.size());
  memcpy(puf, k->ablage[num - 1].text.data(), n);
  e.text = puf;
  e.text_n = (uint16_t)n;
  return true;
}

static Netz* netz_bauen(int n) {
  Netz* z = new Netz;
  for (int i = 0; i < n; i++) {
    Knoten* k = new Knoten;
    k->netz = z;
    k->id = i;
    mac(k->ich, (uint8_t)(0xA0 + i));
    z->k.push_back(k);
  }
  return z;
}
static void netz_starten(Netz* z) {
  for (Knoten* k : z->k) {
    Lieferquelle q;
    q.hoechste = q_hoechste;
    q.niedrigste = q_niedrigste;
    q.lesen = q_lesen;
    q.senden = funk_senden;
    q.ctx = k;
    q.ctx = k;
    AbgleichParams p;
    k->ab.begin(k->ich, p, uhr_von, funk_senden, q, k, z->jetzt, rnd);
    k->ab.nachbarn((int)z->k.size() - 1);
  }
}
static void eigen(Knoten* k, uint32_t nr, const char* text) {
  Eintrag e;
  memcpy(e.ursprung, k->ich, 6);
  e.nr = nr;
  e.absicht = kInfo;
  ablegen(k, e, text);
}
static void laufen(Netz* z, uint32_t bis) {
  for (; z->jetzt < bis; z->jetzt++) {
    // faellige Empfaenge
    std::vector<Funk> jetzt_da;
    for (size_t i = 0; i < z->luft.size();) {
      if ((int32_t)(z->jetzt - z->luft[i].t) >= 0) {
        jetzt_da.push_back(z->luft[i]);
        z->luft.erase(z->luft.begin() + (long)i);
      } else
        i++;
    }
    for (Funk& f : jetzt_da)
      for (Knoten* k : z->k) {
        if (k->id == f.von) continue;
        Eintrag e;
        if (eintrag_lesen(f.d.data(), f.d.size(), e)) ablegen(k, e, std::string(e.text, e.text_n));
        k->ab.empfangen(f.d.data(), f.d.size(), z->jetzt);
      }
    for (Knoten* k : z->k) k->ab.loop(z->jetzt);
  }
}
static int summe_bp(Netz* z) {
  int s = 0;
  for (Knoten* k : z->k) s += k->tx_bp;
  return s;
}
static void abbauen(Netz* z) {
  for (Knoten* k : z->k) delete k;
  delete z;
}

// A hat 5 eigene Eintraege, B und C sind leer: alle haben am Ende 5, jeder Eintrag geht moeglichst nur einmal
static void test_sim_verteilen() {
  g_rng = 1;
  Netz* z = netz_bauen(3);
  for (uint32_t i = 1; i <= 5; i++) eigen(z->k[0], i, "Eintrag");
  netz_starten(z);
  laufen(z, 20000);
  TEST_ASSERT_EQUAL(5, (int)z->k[1]->ablage.size());
  TEST_ASSERT_EQUAL(5, (int)z->k[2]->ablage.size());
  printf("verteilen: bP gesamt %d (ideal 5), bS %d/%d/%d\n", summe_bp(z), z->k[0]->tx_bs, z->k[1]->tx_bs,
         z->k[2]->tx_bs);
  TEST_ASSERT_TRUE(summe_bp(z) <= 7);
  abbauen(z);
}

// Gleichstand: nach dem Anlauf nur noch kurze Hallos, keine Anfragen, keine Eintraege
static void test_sim_ruhe() {
  g_rng = 2;
  Netz* z = netz_bauen(3);
  for (Knoten* k : z->k)
    for (uint32_t i = 1; i <= 3; i++) {
      Eintrag e;
      memcpy(e.ursprung, z->k[0]->ich, 6);
      e.nr = i;
      e.absicht = kInfo;
      ablegen(k, e, "gleich");
    }
  netz_starten(z);
  laufen(z, 10000);  // Anlauf (Start-Anfragen)
  int bp0 = summe_bp(z), bs0 = 0;
  for (Knoten* k : z->k) bs0 += k->tx_bs;
  laufen(z, 310000);  // 5 Minuten Ruhe
  int bs1 = 0, bh = 0;
  uint32_t gleich = 0;
  for (Knoten* k : z->k) {
    bs1 += k->tx_bs;
    bh += k->tx_bh;
    gleich += k->ab.stats().gleich;
  }
  uint32_t still = 0;
  for (Knoten* k : z->k) still += k->ab.stats().geschwiegen;
  printf("ruhe: bH %d in 5 min (3 Geraete, Trickle), geschwiegen %u, bS %d, bP %d, Abschnitt %u ms\n", bh,
         (unsigned)still, bs1 - bs0, summe_bp(z) - bp0, (unsigned)z->k[0]->ab.abschnitt_ms());
  TEST_ASSERT_EQUAL(0, summe_bp(z) - bp0);
  TEST_ASSERT_EQUAL(0, bs1 - bs0);
  TEST_ASSERT_TRUE(bh <= 16);   // fester 30-s-Takt waere ~30; Trickle mit Schweigen deutlich weniger
  TEST_ASSERT_TRUE(still > 0);
  TEST_ASSERT_EQUAL(120000, (int)z->k[0]->ab.abschnitt_ms());   // Ruhe: laengster Abschnitt
  TEST_ASSERT_TRUE(gleich > 0);
  // Abweichung setzt zurueck: neuer Eintrag bei A -> Abschnitt wieder kurz, B und C holen ihn
  Eintrag e;
  memcpy(e.ursprung, z->k[0]->ich, 6);
  e.nr = 4;
  e.absicht = kInfo;
  ablegen(z->k[0], e, "neu in Ruhe");
  z->k[0]->ab.neu_lokal(z->jetzt);
  TEST_ASSERT_EQUAL(15000, (int)z->k[0]->ab.abschnitt_ms());
  laufen(z, z->jetzt + 5000);
  TEST_ASSERT_EQUAL(4, (int)z->k[1]->ablage.size());
  TEST_ASSERT_EQUAL(4, (int)z->k[2]->ablage.size());
  abbauen(z);
}

// A und C haben dieselben 4 Eintraege, B fehlt alles: B bekommt alle, Doppeltes wird weitgehend unterdrueckt
static void test_sim_unterdrueckung() {
  g_rng = 3;
  Netz* z = netz_bauen(3);
  for (uint32_t i = 1; i <= 4; i++) {
    eigen(z->k[0], i, "von A");
    Eintrag e;
    memcpy(e.ursprung, z->k[0]->ich, 6);
    e.nr = i;
    e.absicht = kInfo;
    ablegen(z->k[2], e, "von A");
  }
  netz_starten(z);
  laufen(z, 20000);
  TEST_ASSERT_EQUAL(4, (int)z->k[1]->ablage.size());
  uint32_t aus = 0;
  for (Knoten* k : z->k) aus += k->ab.stats().ausgelassen;
  printf("unterdrueckung: bP gesamt %d (ideal 4, ohne Unterdrueckung 8), ausgelassen %u\n", summe_bp(z),
         (unsigned)aus);
  TEST_ASSERT_TRUE(summe_bp(z) <= 6);
  abbauen(z);
}

// neuer eigener Eintrag: Hallo nach 1..2 s, die anderen holen ihn ab
static void test_sim_neu() {
  g_rng = 4;
  Netz* z = netz_bauen(2);
  netz_starten(z);
  laufen(z, 40000);
  int bh0 = z->k[0]->tx_bh;
  eigen(z->k[0], 1, "neu");
  z->k[0]->ab.neu_lokal(z->jetzt);
  uint32_t t0 = z->jetzt;
  while (z->k[1]->ablage.empty() && z->jetzt < t0 + 5000) laufen(z, z->jetzt + 1);
  TEST_ASSERT_EQUAL(1, (int)z->k[1]->ablage.size());
  printf("neu: angekommen nach %u ms\n", (unsigned)(z->jetzt - t0));
  TEST_ASSERT_TRUE(z->jetzt - t0 <= 2600);
  TEST_ASSERT_TRUE(z->k[0]->tx_bh > bh0);
  abbauen(z);
}

int main() {
  UNITY_BEGIN();
  RUN_TEST(test_summe_reihenfolge);
  RUN_TEST(test_hallo2);
  RUN_TEST(test_anfrage2_teile);
  RUN_TEST(test_sim_verteilen);
  RUN_TEST(test_sim_ruhe);
  RUN_TEST(test_sim_unterdrueckung);
  RUN_TEST(test_sim_neu);
  return UNITY_END();
}
