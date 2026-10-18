// Kern-Test daten/abgleich (SVS + Trickle, Schritt 2): Rahmen Version 2, Buchfuehrung (lueckenlos bis, Luecken
// schliessen, Verdraengung ab 64 Urspruengen), Mengenbremse, LoRa-Grenzen und eine Funk-Simulation mit drei
// Geraeten (gemeinsame Luft, jeder hoert jeden, 1 ms Laufzeit, Verlust einstellbar).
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

static void mac(uint8_t m[6], uint8_t a, uint8_t b = 0) {
  const uint8_t x[6] = {0x2D, 0x8A, 0x9F, b, 0x28, a};
  memcpy(m, x, 6);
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
}

static void test_hallo2_anfrage2() {
  Hallo h;
  mac(h.absender, 1);
  h.summe = 0xDEADBEEF;
  h.anzahl = 7;
  h.k = 2;
  mac(h.neu[0].u, 2);
  h.neu[0].nr = 5;
  mac(h.neu[1].u, 3);
  h.neu[1].nr = 9;
  uint8_t r[kRahmenMax];
  size_t n = hallo2_kodieren(h, r, sizeof r);
  TEST_ASSERT_EQUAL(35, n);
  TEST_ASSERT_EQUAL(kHalloR, rahmen_typ(r, n));
  Hallo d;
  TEST_ASSERT_TRUE(hallo2_lesen(r, n, d));
  TEST_ASSERT_EQUAL_HEX32(0xDEADBEEF, d.summe);
  TEST_ASSERT_FALSE(hallo2_lesen(r, n - 1, d));
  h.k = 0;
  TEST_ASSERT_EQUAL(15, hallo2_kodieren(h, r, sizeof r));
  // Anfrage in Teilen
  Uhr u;
  uint8_t m[6];
  for (int i = 0; i < 45; i++) {
    mac(m, (uint8_t)i, (uint8_t)(i * 7));
    u.setzen(m, (uint32_t)i + 100);
  }
  TEST_ASSERT_EQUAL(3, anfrage2_teile(u));
  Uhr zusammen;
  for (uint8_t t = 0; t < 3; t++) {
    n = anfrage2_kodieren(h.absender, u, t, r, sizeof r);
    TEST_ASSERT_TRUE(n > 0 && n <= kRahmenMax);
    uint8_t a2[6], teil, teile;
    Uhr tu;
    TEST_ASSERT_TRUE(anfrage2_lesen(r, n, a2, &teil, &teile, tu));
    for (int i = 0; i < tu.n; i++) zusammen.setzen(tu.e[i].u, tu.e[i].nr);
  }
  TEST_ASSERT_EQUAL_HEX32(uhr_summe(u), uhr_summe(zusammen));
}

// ── Buchfuehrung ────────────────────────────────────────────
static void test_buch_lueckenlos() {
  UhrBuch b;
  uint8_t m[6];
  mac(m, 1);
  // beliebige Reihenfolge: 3, 1, 5, 2 -> lueckenlos bis 3, 5 liegt darueber
  b.merke(m, 3, 100, 10);
  TEST_ASSERT_EQUAL(0, b.lueckenlos(m));
  b.merke(m, 1, 100, 10);
  TEST_ASSERT_EQUAL(1, b.lueckenlos(m));
  b.merke(m, 5, 100, 10);
  b.merke(m, 2, 100, 10);
  TEST_ASSERT_EQUAL(3, b.lueckenlos(m));
  TEST_ASSERT_TRUE(b.hat(m, 5));
  TEST_ASSERT_FALSE(b.hat(m, 4));
  TEST_ASSERT_EQUAL(1, b.offene_luecken());
  b.merke(m, 4, 100, 20);
  TEST_ASSERT_EQUAL(5, b.lueckenlos(m));
  TEST_ASSERT_EQUAL(0, b.offene_luecken());
  // Luecke, die nicht mehr zu schliessen ist: nach Frist geschlossen
  b.merke(m, 7, 100, 1000);
  TEST_ASSERT_EQUAL(5, b.lueckenlos(m));
  TEST_ASSERT_EQUAL(0, b.luecken_schliessen(1000 + 599999, 600000));
  TEST_ASSERT_EQUAL(1, b.luecken_schliessen(1000 + 600001, 600000));
  TEST_ASSERT_EQUAL(7, b.lueckenlos(m));
  // weit voraus (> 64): Fenster verschiebt sich
  b.merke(m, 500, 100, 2000);
  TEST_ASSERT_EQUAL(436, b.lueckenlos(m));
  TEST_ASSERT_TRUE(b.hat(m, 500));
}

static void test_buch_verdraengung() {
  // zwei Geraete mit demselben Bestand von 80 Urspruengen, in verschiedener Reihenfolge gemerkt
  UhrBuch a, b;
  uint8_t m[6];
  for (int i = 0; i < 80; i++) {
    mac(m, (uint8_t)i, (uint8_t)(i / 10));
    a.merke(m, 3, 1000 + (uint32_t)(i % 40), 0);  // Zeiten mit Gleichstaenden
    a.merke(m, 1, 0, 0);
    a.merke(m, 2, 0, 0);
  }
  for (int i = 79; i >= 0; i--) {
    mac(m, (uint8_t)i, (uint8_t)(i / 10));
    b.merke(m, 1, 0, 0);
    b.merke(m, 3, 1000 + (uint32_t)(i % 40), 0);
    b.merke(m, 2, 0, 0);
  }
  Uhr ua, ub;
  a.uhr(ua, 0, 0);
  b.uhr(ub, 0, 0);
  TEST_ASSERT_EQUAL(64, ua.n);
  TEST_ASSERT_EQUAL(64, ub.n);
  TEST_ASSERT_EQUAL_HEX32(uhr_summe(ua), uhr_summe(ub));
  // die 16 mit den aeltesten Zeiten fehlen (zeit 1000..1007, je 2 Urspruenge)
  for (int i = 0; i < ua.n; i++) TEST_ASSERT_EQUAL(3, ua.e[i].nr);
  // Alter: mit bekannter Uhrzeit fallen zu alte Urspruenge ganz heraus
  a.uhr(ua, 1000 + 20 + 7 * 86400, 7 * 86400);
  TEST_ASSERT_TRUE(ua.n < 64);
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
  UhrBuch buch;
  Abgleich ab;
  int tx_bp = 0, tx_bh = 0, tx_bs = 0;
  bool taub_fuer_bp = false;  // Verlust simulieren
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
  k->ablage.push_back({e, text});
  k->buch.merke(e.ursprung, e.nr, e.zeit, k->netz->jetzt);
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
static void netz_starten(Netz* z, const AbgleichParams& p = AbgleichParams()) {
  for (Knoten* k : z->k) {
    Lieferquelle q;
    q.hoechste = q_hoechste;
    q.niedrigste = q_niedrigste;
    q.lesen = q_lesen;
    q.senden = funk_senden;
    q.ctx = k;
    k->ab.begin(k->ich, p, &k->buch, funk_senden, q, k, z->jetzt, rnd);
  }
}
static Eintrag eintrag(Knoten* von, uint32_t nr) {
  Eintrag e;
  memcpy(e.ursprung, von->ich, 6);
  e.nr = nr;
  e.absicht = kInfo;
  e.zeit = 1792000000 + nr;
  return e;
}
static void eigen(Knoten* k, uint32_t nr) { ablegen(k, eintrag(k, nr), "Eintrag"); }
static void laufen(Netz* z, uint32_t bis) {
  for (; z->jetzt < bis; z->jetzt++) {
    std::vector<Funk> da;
    for (size_t i = 0; i < z->luft.size();) {
      if ((int32_t)(z->jetzt - z->luft[i].t) >= 0) {
        da.push_back(z->luft[i]);
        z->luft.erase(z->luft.begin() + (long)i);
      } else
        i++;
    }
    for (Funk& f : da)
      for (Knoten* k : z->k) {
        if (k->id == f.von) continue;
        Eintrag e;
        if (eintrag_lesen(f.d.data(), f.d.size(), e)) {
          if (k->taub_fuer_bp) continue;
          ablegen(k, e, std::string(e.text, e.text_n));
        }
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

static void test_sim_verteilen() {
  g_rng = 1;
  Netz* z = netz_bauen(3);
  for (uint32_t i = 1; i <= 5; i++) eigen(z->k[0], i);
  netz_starten(z);
  laufen(z, 20000);
  TEST_ASSERT_EQUAL(5, (int)z->k[1]->ablage.size());
  TEST_ASSERT_EQUAL(5, (int)z->k[2]->ablage.size());
  printf("verteilen: bP gesamt %d (ideal 5)\n", summe_bp(z));
  TEST_ASSERT_TRUE(summe_bp(z) <= 7);
  abbauen(z);
}

static void test_sim_ruhe() {
  g_rng = 2;
  Netz* z = netz_bauen(3);
  for (Knoten* k : z->k)
    for (uint32_t i = 1; i <= 3; i++) ablegen(k, eintrag(z->k[0], i), "gleich");
  netz_starten(z);
  laufen(z, 10000);
  int bp0 = summe_bp(z), bs0 = 0;
  for (Knoten* k : z->k) bs0 += k->tx_bs;
  laufen(z, 310000);
  int bs1 = 0, bh = 0;
  for (Knoten* k : z->k) {
    bs1 += k->tx_bs;
    bh += k->tx_bh;
  }
  printf("ruhe: bH %d in 5 min (3 Geraete), bS %d, bP %d\n", bh, bs1 - bs0, summe_bp(z) - bp0);
  TEST_ASSERT_EQUAL(0, summe_bp(z) - bp0);
  TEST_ASSERT_EQUAL(0, bs1 - bs0);
  TEST_ASSERT_TRUE(bh <= 16);
  abbauen(z);
}

// Lueckenschluss: B verpasst Eintrag 2 (taub), bekommt 3 -> Luecke -> wird nachgeliefert
static void test_sim_lueckenschluss() {
  g_rng = 5;
  Netz* z = netz_bauen(2);
  netz_starten(z);
  laufen(z, 30000);
  eigen(z->k[0], 1);
  z->k[0]->ab.neu_lokal(z->jetzt);
  laufen(z, z->jetzt + 5000);
  TEST_ASSERT_EQUAL(1, (int)z->k[1]->ablage.size());
  z->k[1]->taub_fuer_bp = true;  // Eintrag 2 geht verloren
  eigen(z->k[0], 2);
  // A sendet live (wie meshSendPost)
  uint8_t r[kRahmenMax];
  Eintrag e2 = eintrag(z->k[0], 2);
  funk_senden(r, eintrag_kodieren(e2, r, sizeof r), z->k[0]);
  laufen(z, z->jetzt + 100);
  z->k[1]->taub_fuer_bp = false;
  eigen(z->k[0], 3);
  Eintrag e3 = eintrag(z->k[0], 3);
  funk_senden(r, eintrag_kodieren(e3, r, sizeof r), z->k[0]);
  z->k[0]->ab.neu_lokal(z->jetzt);
  laufen(z, z->jetzt + 200);
  TEST_ASSERT_EQUAL(1, z->k[1]->buch.lueckenlos(z->k[0]->ich));   // 3 da, 2 fehlt
  TEST_ASSERT_TRUE(z->k[1]->buch.hat(z->k[0]->ich, 3));
  laufen(z, z->jetzt + 20000);
  printf("lueckenschluss: B lueckenlos bis %u, Ablage %d\n", (unsigned)z->k[1]->buch.lueckenlos(z->k[0]->ich),
         (int)z->k[1]->ablage.size());
  TEST_ASSERT_EQUAL(3, z->k[1]->buch.lueckenlos(z->k[0]->ich));
  TEST_ASSERT_EQUAL(3, (int)z->k[1]->ablage.size());
  abbauen(z);
}

// Luecke nirgends zu schliessen (Eintrag 2 bei allen weg): nach der Frist zu, danach Ruhe
static void test_sim_luecke_aufgeben() {
  g_rng = 6;
  Netz* z = netz_bauen(2);
  AbgleichParams p;
  p.luecke_ms = 60000;
  // A kennt 1 und 3 (2 abgelaufen), B kennt 1 und 3 ebenfalls -> beide haben dieselbe Luecke
  for (Knoten* k : z->k) {
    ablegen(k, eintrag(z->k[0], 1), "x");
    ablegen(k, eintrag(z->k[0], 3), "x");
  }
  // C-artiger Nachbar ohne Luecke: B kennt zusaetzlich nichts; A schliesst seine Luecke spaeter als B
  netz_starten(z, p);
  laufen(z, 200000);
  TEST_ASSERT_EQUAL(3, z->k[0]->buch.lueckenlos(z->k[0]->ich));
  TEST_ASSERT_EQUAL(3, z->k[1]->buch.lueckenlos(z->k[0]->ich));
  int bs0 = z->k[0]->tx_bs + z->k[1]->tx_bs;
  laufen(z, z->jetzt + 300000);
  int bs1 = z->k[0]->tx_bs + z->k[1]->tx_bs;
  printf("luecke_aufgeben: geschlossen %u/%u, Anfragen danach %d\n", (unsigned)z->k[0]->ab.stats().luecken_zu,
         (unsigned)z->k[1]->ab.stats().luecken_zu, bs1 - bs0);
  TEST_ASSERT_EQUAL(0, bs1 - bs0);   // Summen sind zur Ruhe gekommen
  abbauen(z);
}

static void test_sim_unterdrueckung() {
  g_rng = 3;
  Netz* z = netz_bauen(3);
  for (uint32_t i = 1; i <= 4; i++) {
    eigen(z->k[0], i);
    ablegen(z->k[2], eintrag(z->k[0], i), "Eintrag");
  }
  netz_starten(z);
  laufen(z, 20000);
  TEST_ASSERT_EQUAL(4, (int)z->k[1]->ablage.size());
  printf("unterdrueckung: bP gesamt %d (ideal 4, ohne Unterdrueckung 8)\n", summe_bp(z));
  TEST_ASSERT_TRUE(summe_bp(z) <= 6);
  abbauen(z);
}

// Mengenbremse: dieselbe (gefaelschte) Anfrage zehnmal je Sekunde -> nur ein Nachliefern je Minute
static void test_mengenbremse() {
  g_rng = 7;
  Netz* z = netz_bauen(1);
  for (uint32_t i = 1; i <= 10; i++) eigen(z->k[0], i);
  netz_starten(z);
  laufen(z, 5000);
  int bp0 = z->k[0]->tx_bp;
  uint8_t fremd[6];
  mac(fremd, 0x55);
  Uhr leer;
  uint8_t r[kRahmenMax];
  size_t n = anfrage2_kodieren(fremd, leer, 0, r, sizeof r);
  for (int i = 0; i < 10; i++) {
    z->k[0]->ab.empfangen(r, n, z->jetzt);
    laufen(z, z->jetzt + 1000);
  }
  laufen(z, z->jetzt + 5000);
  printf("mengenbremse: bP %d nach 10 Anfragen in 10 s, gebremst %u\n", z->k[0]->tx_bp - bp0,
         (unsigned)z->k[0]->ab.stats().gebremst);
  TEST_ASSERT_EQUAL(10, z->k[0]->tx_bp - bp0);   // ein Nachliefern (10 Eintraege), nicht zehn
  TEST_ASSERT_EQUAL(9, (int)z->k[0]->ab.stats().gebremst);
  abbauen(z);
}

// LoRa-Grenzen: hoechstens 4 Rahmen je Anfrage, ohne Unterdrueckung, Takt in Minuten
static void test_lora_params() {
  AbgleichParams p = lora_params();
  TEST_ASSERT_EQUAL(4, p.max_rahmen);
  TEST_ASSERT_FALSE(p.unterdruecken);
  TEST_ASSERT_TRUE(p.trickle_min_ms >= 60000);
  g_rng = 8;
  Netz* z = netz_bauen(2);
  for (uint32_t i = 1; i <= 10; i++) eigen(z->k[0], i);
  netz_starten(z, p);
  laufen(z, 60000);   // Start-Anfrage von B nach ~15-20 s
  printf("lora: B hat %d von 10 nach 60 s (4 je Anfrage)\n", (int)z->k[1]->ablage.size());
  TEST_ASSERT_TRUE(z->k[1]->ablage.size() >= 4 && z->k[1]->ablage.size() <= 8);
  abbauen(z);
}

int main() {
  UNITY_BEGIN();
  RUN_TEST(test_summe_reihenfolge);
  RUN_TEST(test_hallo2_anfrage2);
  RUN_TEST(test_buch_lueckenlos);
  RUN_TEST(test_buch_verdraengung);
  RUN_TEST(test_sim_verteilen);
  RUN_TEST(test_sim_ruhe);
  RUN_TEST(test_sim_lueckenschluss);
  RUN_TEST(test_sim_luecke_aufgeben);
  RUN_TEST(test_sim_unterdrueckung);
  RUN_TEST(test_mengenbremse);
  RUN_TEST(test_lora_params);
  return UNITY_END();
}
