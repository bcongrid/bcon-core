// Kern-Test loch: Lochstanzen in einem nativ simulierten Netz. Zwei Seiten hinter NATs (Abbildung unabhaengig vom
// Ziel = "cone", oder symmetrisch; Filter nach Adresse+Port wie bei Heimroutern, Loecher verfallen nach 30 s), RUF
// ueber ein simuliertes Relay, 20 ms Laufzeit je Richtung. Prueft: gleichzeitiges Stanzen, beobachtete Adresse,
// Abgleich im Keepalive, Loch bleibt ueber Minuten offen, Wegverlust -> Relay + neuer RUF, symmetrisches NAT ->
// Relay, IPv6 vor IPv4, fremde/wiederholte Pakete.
#include <string.h>
#include <unity.h>

#include <map>
#include <vector>

#include <bcon/netz/loch.h>

using namespace bcon;
using loch::Ort;

void setUp() {}
void tearDown() {}

static Ort v4(uint8_t a, uint8_t b, uint8_t c, uint8_t d, uint16_t port) {
  Ort o;
  o.fam = 4;
  o.ip[0] = a, o.ip[1] = b, o.ip[2] = c, o.ip[3] = d;
  o.port = port;
  return o;
}
static Ort v6(uint8_t letztes, uint16_t port) {
  Ort o;
  o.fam = 6;
  o.ip[0] = 0x20, o.ip[1] = 0x01, o.ip[15] = letztes;
  o.port = port;
  return o;
}

static uint32_t g_zufall = 1;
static void zufall(uint8_t* p, size_t n) {
  for (size_t i = 0; i < n; ++i) {
    g_zufall = g_zufall * 1103515245u + 12345u;
    p[i] = static_cast<uint8_t>(g_zufall >> 16);
  }
}

struct Nat {
  uint8_t ip[4];
  bool symmetrisch = false;
  uint16_t naechster = 40000;
  uint16_t fest = 0;  // cone: ein Port fuer alles
  std::map<uint64_t, uint16_t> sym;
  struct Loch {
    uint16_t ext;
    Ort fern;
    uint32_t bis;
  };
  std::vector<Loch> loecher;
  static uint64_t schl(const Ort& o) { return (uint64_t)o.ip[12] << 40 | (uint64_t)o.ip[3] << 32 | o.ip[15] << 16 | o.port; }
  uint16_t raus(const Ort& ziel, uint32_t now) {
    uint16_t ext;
    if (symmetrisch) {
      auto it = sym.find(schl(ziel));
      ext = it != sym.end() ? it->second : (sym[schl(ziel)] = naechster++);
    } else {
      if (!fest) fest = naechster++;
      ext = fest;
    }
    for (auto& l : loecher)
      if (l.ext == ext && l.fern.gleich(ziel)) {
        l.bis = now + 30000;
        return ext;
      }
    loecher.push_back({ext, ziel, now + 30000});
    return ext;
  }
  bool rein(uint16_t ext, const Ort& von, uint32_t now) const {
    for (auto& l : loecher)
      if (l.ext == ext && l.fern.gleich(von) && static_cast<int32_t>(l.bis - now) > 0) return true;
    return false;
  }
};

struct Netz;
struct Seite {
  loch::Weg w;
  uint8_t priv[32], pub[33];
  Ort lan, v6;
  Nat* nat = nullptr;
  Seite* gegen = nullptr;
  Netz* netz = nullptr;
  int abgleich_rein = 0;
  char abgleich_text[16] = {};
  char zuletzt[80] = {};
};

struct Paket {
  uint32_t an;
  Ort von, zu;
  std::vector<uint8_t> d;
};

struct Netz {
  uint32_t now = 0;
  bool tot = false;
  std::vector<Paket> unterwegs;
  Seite* s[2];
  int zugestellt = 0, verworfen = 0;

  Ort oeffentlich(Seite& x, const Ort& ziel) {
    if (ziel.fam == 6) return x.v6;  // IPv6 ohne NAT (Firewall offen fuer bcon-Port angenommen)
    if (!x.nat) return x.lan;
    return v4(x.nat->ip[0], x.nat->ip[1], x.nat->ip[2], x.nat->ip[3], x.nat->raus(ziel, now));
  }
  void senden(Seite& x, const Ort& ziel, const uint8_t* p, size_t n) {
    Paket k{now + 20, oeffentlich(x, ziel), ziel, std::vector<uint8_t>(p, p + n)};
    if (!tot) unterwegs.push_back(k);
  }
  Seite* empfaenger(const Paket& k) {
    for (Seite* x : s) {
      if (k.zu.fam == 6 && x->v6.gleich(k.zu)) return x;
      if (k.zu.fam == 4 && x->nat && memcmp(x->nat->ip, k.zu.ip, 4) == 0)
        return x->nat->rein(k.zu.port, k.von, now) ? x : nullptr;
      if (k.zu.fam == 4 && !x->nat && x->lan.gleich(k.zu)) return x;
    }
    return nullptr;
  }
  void lauf(uint32_t bis, uint32_t schritt = 10) {
    while (now < bis) {
      now += schritt;
      std::vector<Paket> jetzt;
      for (size_t i = 0; i < unterwegs.size();)
        if (static_cast<int32_t>(now - unterwegs[i].an) >= 0) {
          jetzt.push_back(unterwegs[i]);
          unterwegs.erase(unterwegs.begin() + i);
        } else {
          ++i;
        }
      for (auto& k : jetzt) {
        Seite* x = empfaenger(k);
        if (!x) {
          ++verworfen;
          continue;
        }
        ++zugestellt;
        x->w.empfangen(k.von, k.d.data(), k.d.size(), now);
      }
      for (Seite* x : s) x->w.tick(now);
    }
  }
};

static void cb_senden(void* ctx, const Ort& ziel, const uint8_t* p, size_t n) {
  Seite* x = static_cast<Seite*>(ctx);
  x->netz->senden(*x, ziel, p, n);
}
static size_t cb_geben(void* ctx, uint8_t* out, size_t cap) {
  Seite* x = static_cast<Seite*>(ctx);
  size_t n = strlen(x->abgleich_text);
  if (n > cap) return 0;
  memcpy(out, x->abgleich_text, n);
  return n;
}
static void cb_erhalten(void* ctx, const uint8_t* p, size_t n) {
  Seite* x = static_cast<Seite*>(ctx);
  ++x->abgleich_rein;
  memcpy(x->zuletzt, p, n < 79 ? n : 79);
  x->zuletzt[n < 79 ? n : 79] = 0;
}

static void aufbauen(Netz& netz, Seite& a, Seite& b, Nat* na, Nat* nb) {
  netz.s[0] = &a, netz.s[1] = &b;
  memset(a.priv, 0x31, 32), memset(b.priv, 0x32, 32);
  a.lan = v4(192, 168, 1, 10, 5000), b.lan = v4(192, 168, 178, 20, 5000);
  a.v6 = v6(0xa, 5000), b.v6 = v6(0xb, 5000);
  a.nat = na, b.nat = nb;
  a.gegen = &b, b.gegen = &a;
  a.netz = b.netz = &netz;
  strcpy(a.abgleich_text, "roster7 rel3");
  strcpy(b.abgleich_text, "roster7 rel4");
  loch::Rueckrufe ra{&a, cb_senden, zufall, cb_geben, cb_erhalten};
  loch::Rueckrufe rb{&b, cb_senden, zufall, cb_geben, cb_erhalten};
  // oeffentliche Schluessel ueber einen Hilfsweg holen: Weg berechnet ihn intern, hier direkt per bcon::pubkey33
  extern bool pub(const uint8_t*, uint8_t*);
  TEST_ASSERT_TRUE(pub(a.priv, a.pub));
  TEST_ASSERT_TRUE(pub(b.priv, b.pub));
  TEST_ASSERT_TRUE(a.w.beginnen(a.priv, b.pub, ra));
  TEST_ASSERT_TRUE(b.w.beginnen(b.priv, a.pub, rb));
}

#include <bcon/krypto/schnorr.h>
bool pub(const uint8_t* sk, uint8_t* pk) { return bcon::pubkey33(sk, pk); }

// Beide schicken einander ueber das Relay einen RUF mit ihren Kandidaten (LAN + oeffentlich, wie ihn das
// UDP-Echo des Relays meldet). Bei cone-NAT ist der oeffentliche Port fuer alle Ziele gleich.
static void rufen(Netz& netz, Seite& x, bool mit_v6) {
  Ort eigene[3];
  size_t n = 0;
  eigene[n++] = x.lan;
  if (x.nat) {
    Ort echo = v4(9, 9, 9, 9, 3478);  // Relay-Echo
    eigene[n++] = netz.oeffentlich(x, echo);
  }
  if (mit_v6) eigene[n++] = x.v6;
  uint8_t p[loch::kMaxPaket];
  size_t len = x.w.ruf_bauen(netz.now, eigene, n, p, sizeof p);
  TEST_ASSERT_TRUE(len > 0);
  TEST_ASSERT_TRUE(x.gegen->w.empfangen(Ort{}, p, len, netz.now + 150));  // Relay braucht ~150 ms
}

void test_cone_nat_stanzen() {
  Netz netz;
  Seite a, b;
  Nat na{{80, 1, 1, 1}}, nb{{90, 2, 2, 2}};
  aufbauen(netz, a, b, &na, &nb);
  rufen(netz, a, false);
  rufen(netz, b, false);
  netz.lauf(5000);
  TEST_ASSERT_EQUAL(loch::Zustand::Direkt, a.w.zustand());
  TEST_ASSERT_EQUAL(loch::Zustand::Direkt, b.w.zustand());
  TEST_ASSERT_NOT_NULL(a.w.bester());
  TEST_ASSERT_EQUAL(90, a.w.bester()->ip[0]);  // oeffentliche Adresse von B, nicht das fremde LAN
  TEST_ASSERT_EQUAL(80, b.w.bester()->ip[0]);
  TEST_ASSERT_EQUAL(40, a.w.laufzeit_ms());    // 2 x 20 ms
  // beobachtete eigene Adresse = NAT-Abbildung
  TEST_ASSERT_NOT_NULL(a.w.beobachtet());
  TEST_ASSERT_EQUAL(80, a.w.beobachtet()->ip[0]);
  TEST_ASSERT_EQUAL(na.fest, a.w.beobachtet()->port);
  TEST_ASSERT_TRUE(netz.verworfen > 0);  // die ersten PINGs prallen am fremden NAT ab – das ist das Stanzen
  // Abgleich kam mit
  TEST_ASSERT_EQUAL_STRING("roster7 rel4", a.zuletzt);
  TEST_ASSERT_EQUAL_STRING("roster7 rel3", b.zuletzt);
}

void test_keepalive_mit_abgleich() {
  Netz netz;
  Seite a, b;
  Nat na{{80, 1, 1, 1}}, nb{{90, 2, 2, 2}};
  aufbauen(netz, a, b, &na, &nb);
  rufen(netz, a, false);
  rufen(netz, b, false);
  netz.lauf(5000);
  int vorher = a.abgleich_rein;
  strcpy(b.abgleich_text, "roster8 rel4");  // B hat Neues
  netz.lauf(5000 + 10 * 60 * 1000, 50);       // zehn Minuten, NAT-Loecher verfallen nach 30 s
  TEST_ASSERT_EQUAL(loch::Zustand::Direkt, a.w.zustand());
  TEST_ASSERT_EQUAL(loch::Zustand::Direkt, b.w.zustand());
  TEST_ASSERT_EQUAL_STRING("roster8 rel4", a.zuletzt);
  int n = a.abgleich_rein - vorher;
  // je 25 s ein eigener PING (PONG zurueck) und ein PING der Gegenseite: rund 2 Abgleiche je 25 s
  TEST_ASSERT_TRUE(n >= 40 && n <= 60);
  TEST_ASSERT_FALSE(a.w.ruf_noetig());
}

void test_wegverlust() {
  Netz netz;
  Seite a, b;
  Nat na{{80, 1, 1, 1}}, nb{{90, 2, 2, 2}};
  aufbauen(netz, a, b, &na, &nb);
  rufen(netz, a, false);
  rufen(netz, b, false);
  netz.lauf(5000);
  TEST_ASSERT_EQUAL(loch::Zustand::Direkt, a.w.zustand());
  netz.tot = true;
  netz.lauf(5000 + 60000, 50);
  TEST_ASSERT_EQUAL(loch::Zustand::Direkt, a.w.zustand());  // noch im Vertrauensfenster
  netz.lauf(5000 + 80000, 50);
  TEST_ASSERT_EQUAL(loch::Zustand::Relay, a.w.zustand());
  TEST_ASSERT_NULL(a.w.bester());
  TEST_ASSERT_TRUE(a.w.ruf_noetig());
  TEST_ASSERT_FALSE(a.w.ruf_noetig());  // nur einmal
  // Netz wieder da: neuer RUF, neue Loecher
  netz.tot = false;
  rufen(netz, a, false);
  rufen(netz, b, false);
  netz.lauf(netz.now + 5000);
  TEST_ASSERT_EQUAL(loch::Zustand::Direkt, a.w.zustand());
}

void test_symmetrisches_nat_bleibt_relay() {
  Netz netz;
  Seite a, b;
  Nat na{{80, 1, 1, 1}}, nb{{90, 2, 2, 2}};
  na.symmetrisch = nb.symmetrisch = true;
  aufbauen(netz, a, b, &na, &nb);
  rufen(netz, a, false);
  rufen(netz, b, false);
  netz.lauf(15000);
  TEST_ASSERT_EQUAL(loch::Zustand::Relay, a.w.zustand());
  TEST_ASSERT_EQUAL(loch::Zustand::Relay, b.w.zustand());
  TEST_ASSERT_NULL(a.w.bester());
}

void test_ipv6_vor_ipv4() {
  Netz netz;
  Seite a, b;
  Nat na{{80, 1, 1, 1}}, nb{{90, 2, 2, 2}};
  aufbauen(netz, a, b, &na, &nb);
  rufen(netz, a, true);
  rufen(netz, b, true);
  netz.lauf(5000);
  TEST_ASSERT_NOT_NULL(a.w.bester());
  TEST_ASSERT_EQUAL(6, a.w.bester()->fam);
  TEST_ASSERT_EQUAL(0xb, a.w.bester()->ip[15]);
}

void test_fremde_und_wiederholte_pakete() {
  Netz netz;
  Seite a, b;
  Nat na{{80, 1, 1, 1}}, nb{{90, 2, 2, 2}};
  aufbauen(netz, a, b, &na, &nb);
  // RUF von B mitschneiden und doppelt einspielen
  Ort eigene[1] = {v4(90, 2, 2, 2, 40000)};
  uint8_t p[loch::kMaxPaket];
  size_t len = b.w.ruf_bauen(0, eigene, 1, p, sizeof p);
  TEST_ASSERT_TRUE(a.w.empfangen(Ort{}, p, len, 0));
  TEST_ASSERT_FALSE(a.w.empfangen(Ort{}, p, len, 10));
  // verfaelscht
  len = b.w.ruf_bauen(0, eigene, 1, p, sizeof p);
  p[60] ^= 1;
  TEST_ASSERT_FALSE(a.w.empfangen(Ort{}, p, len, 20));
  // Dritter mit eigenem Schluessel gibt sich als B aus (Absenderfeld = B), kann aber nicht versiegeln
  Seite c;
  memset(c.priv, 0x33, 32);
  loch::Rueckrufe rc{&c, cb_senden, zufall, nullptr, nullptr};
  TEST_ASSERT_TRUE(c.w.beginnen(c.priv, a.pub, rc));
  len = c.w.ruf_bauen(0, eigene, 1, p, sizeof p);
  uint8_t absender[33];
  TEST_ASSERT_TRUE(loch::absender(p, len, absender));
  memcpy(p + 3, b.pub, 33);
  TEST_ASSERT_FALSE(a.w.empfangen(Ort{}, p, len, 30));
  // zu kurzes Paket ist kein loch-Paket
  TEST_ASSERT_FALSE(loch::absender(p, 10, absender));
}

void test_echo() {
  uint8_t txid[8] = {1, 2, 3, 4, 5, 6, 7, 8}, frage[loch::kEchoFrage], antwort[loch::kEchoAntwort];
  TEST_ASSERT_EQUAL(loch::kEchoFrage, loch::echo_frage(txid, frage));
  Ort von = v4(80, 1, 1, 1, 40000);
  TEST_ASSERT_EQUAL(loch::kEchoAntwort, loch::echo_antwort(von, frage, sizeof frage, antwort));
  Ort beob;
  TEST_ASSERT_TRUE(loch::echo_lesen(antwort, sizeof antwort, txid, beob));
  TEST_ASSERT_TRUE(beob.gleich(von));
  uint8_t fremd[8] = {9};
  TEST_ASSERT_FALSE(loch::echo_lesen(antwort, sizeof antwort, fremd, beob));
  TEST_ASSERT_EQUAL(0, loch::echo_antwort(von, antwort, sizeof antwort, antwort));  // Antwort ist keine Frage
  TEST_ASSERT_EQUAL(0, loch::echo_antwort(Ort{}, frage, sizeof frage, antwort));
  Ort sechs = v6(0xa, 57001);
  loch::echo_antwort(sechs, frage, sizeof frage, antwort);
  TEST_ASSERT_TRUE(loch::echo_lesen(antwort, sizeof antwort, txid, beob));
  TEST_ASSERT_TRUE(beob.gleich(sechs));
}

int main() {
  UNITY_BEGIN();
  RUN_TEST(test_echo);
  RUN_TEST(test_cone_nat_stanzen);
  RUN_TEST(test_keepalive_mit_abgleich);
  RUN_TEST(test_wegverlust);
  RUN_TEST(test_symmetrisches_nat_bleibt_relay);
  RUN_TEST(test_ipv6_vor_ipv4);
  RUN_TEST(test_fremde_und_wiederholte_pakete);
  return UNITY_END();
}
