// Kern-Test talk: Sprechfunk-Rahmen, Sender -> Empfang (Jitterpuffer, Luecken, Signatur), Kompaktform,
// Nostr-Teile (offen mit PLZ-Labels, versiegelt mit NIP-44).
#include <stdio.h>
#include <string.h>
#include <unity.h>

#include <algorithm>
#include <vector>

#include <bcon/nostr/nostr_kompakt.h>
#include <bcon/krypto/schnorr.h>
#include <bcon/talk/talk.h>

using namespace bcon;
using namespace bcon::talk;

namespace {

uint32_t g_rng = 4711;
uint32_t rnd() { return g_rng = g_rng * 1103515245u + 12345u; }
void zufall(uint8_t* p, size_t n) {
  for (size_t i = 0; i < n; ++i) p[i] = (uint8_t)(rnd() >> 16);
}

const uint8_t kSk[32] = {1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16,
                         17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32};
const uint8_t kSkB[32] = {7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7,
                          7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 9};

struct Gesendet {
  uint32_t t;  // Sendezeit
  std::vector<uint8_t> d;
};

// Eine Uebertragung senden: n Codec-Rahmen im Takt des Codecs. Liefert die Rahmen mit Sendezeit.
std::vector<Gesendet> senden(Sender& s, const Kopf& k, int rahmen, std::vector<uint8_t>* kompakt = nullptr,
                             uint16_t strom = 0x1234) {
  std::vector<Gesendet> v;
  uint8_t out[kMaxRahmen];
  static uint8_t kp[16384];
  const CodecInfo* ci = codec_info(k.codec);
  size_t n = s.beginnen(kSk, k, strom, out, sizeof out, kompakt ? kp : nullptr, sizeof kp);
  TEST_ASSERT_TRUE(n > 0);
  v.push_back({0, std::vector<uint8_t>(out, out + n)});
  v.push_back({5, std::vector<uint8_t>(out, out + n)});  // Kopf zweimal
  uint32_t t = 0;
  for (int i = 0; i < rahmen && !s.voll(); ++i) {
    uint8_t r[64];
    size_t rl = ci->rahmen_bytes ? ci->rahmen_bytes : 10 + i % 20;
    for (size_t j = 0; j < rl; ++j) r[j] = (uint8_t)(i * 7 + j);
    t += ci->rahmen_ms;
    n = s.rahmen(r, rl, out, sizeof out);
    if (n) v.push_back({t, std::vector<uint8_t>(out, out + n)});
  }
  n = s.rest(out, sizeof out);
  if (n) v.push_back({t, std::vector<uint8_t>(out, out + n)});
  n = s.ende(out, sizeof out);
  TEST_ASSERT_TRUE(n > 0);
  v.push_back({t + 1, std::vector<uint8_t>(out, out + n)});
  if (kompakt) {
    TEST_ASSERT_TRUE(s.kompakt_laenge() > 0);
    kompakt->assign(kp, kp + s.kompakt_laenge());
  }
  return v;
}

struct Lauf {
  std::vector<int> nr;        // abgespielte Pakete (0 = Luecke)
  std::vector<uint32_t> zeit; // Abspielzeitpunkte
  Ergebnis e{};
  bool fertig = false;
  std::vector<uint8_t> kompakt;
};

// Empfang simulieren: Rahmen kommen mit Verzoegerung (+ Zufall) an, verlorene werden weggelassen.
Lauf empfangen(const std::vector<Gesendet>& v, std::vector<size_t> verlieren = {}, uint32_t jitter = 0,
               bool verfaelschen = false) {
  static uint8_t speicher[Empfang::kSlots * 8192];
  Empfang em;
  TEST_ASSERT_TRUE(em.begin(speicher, 8192, 800, 3000));
  struct Ank {
    uint32_t t;
    std::vector<uint8_t> d;
  };
  std::vector<Ank> an;
  for (size_t i = 0; i < v.size(); ++i) {
    if (std::find(verlieren.begin(), verlieren.end(), i) != verlieren.end()) continue;
    Ank a{v[i].t + 20 + (jitter ? rnd() % jitter : 0), v[i].d};
    if (verfaelschen && i == 4) a.d.back() ^= 1;
    an.push_back(a);
  }
  std::stable_sort(an.begin(), an.end(), [](const Ank& a, const Ank& b) { return a.t < b.t; });
  Lauf l;
  size_t k = 0;
  for (uint32_t now = 1; now < 60000 && !l.fertig; ++now) {
    while (k < an.size() && an[k].t <= now) {
      Rahmen r;
      TEST_ASSERT_TRUE(rahmen_lesen(an[k].d.data(), an[k].d.size(), r));
      em.rahmen(r, now);
      ++k;
    }
    Ausgabe a;
    while (em.abspielen(now, a)) l.nr.push_back(a.daten ? a.nr : 0), l.zeit.push_back(now);
    if (em.fertig(now, l.e)) {
      l.fertig = true;
      uint8_t kp[16384];
      size_t n = em.kompakt(l.e.slot, kp, sizeof kp);
      l.kompakt.assign(kp, kp + n);
      em.freigeben(l.e.slot);
    }
  }
  return l;
}

Kopf kopf_std() {
  Kopf k;
  k.codec = kCodec2_1600;
  strcpy(k.name, "Lisa");
  strcpy(k.region, "DE101");
  k.zeit = 1791000000;
  return k;
}

}  // namespace

void setUp() {}
void tearDown() {}

void test_base40() {
  uint64_t v;
  char s[16];
  TEST_ASSERT_TRUE(base40_packen("DL1ABC", v, 9));
  base40_entpacken(v, s, sizeof s);
  TEST_ASSERT_EQUAL_STRING("DL1ABC", s);
  TEST_ASSERT_TRUE(base40_packen("lisa.m-9/", v, 9));
  base40_entpacken(v, s, sizeof s);
  TEST_ASSERT_EQUAL_STRING("LISA.M-9/", s);
  TEST_ASSERT_FALSE(base40_packen("zehnzeichen", v, 9));
  TEST_ASSERT_FALSE(base40_packen("Jörg", v, 9));
  TEST_ASSERT_FALSE(base40_packen("a b", v, 9));
  uint32_t g;
  TEST_ASSERT_TRUE(gruppe("@alle", g));
  TEST_ASSERT_EQUAL_UINT32(kGruppeAlle, g);
  TEST_ASSERT_TRUE(gruppe("HELFER", g));
  TEST_ASSERT_FALSE(gruppe("HELFERX", g));
  TEST_ASSERT_FALSE(gruppe("@", g));
}

void test_kopf() {
  Kopf k = kopf_std(), r;
  k.flags = kVorrang | kSprachbox;
  zufall(k.schluessel, 32);
  uint8_t b[kMaxKopfNutz];
  size_t n = kopf_schreiben(k, b, sizeof b);
  TEST_ASSERT_EQUAL(56, n);  // mit Gruppe
  TEST_ASSERT_TRUE(kopf_lesen(b, n, r));
  TEST_ASSERT_EQUAL_STRING("LISA", r.name);
  TEST_ASSERT_EQUAL_STRING("DE101", r.region);
  TEST_ASSERT_EQUAL_UINT32(kGruppeAlle, r.ziel);
  TEST_ASSERT_EQUAL_UINT8(kVorrang | kSprachbox, r.flags);
  TEST_ASSERT_EQUAL_MEMORY(k.schluessel, r.schluessel, 32);
  TEST_ASSERT_FALSE(kopf_lesen(b, n - 1, r));
  strcpy(k.region, "DE\"1");
  TEST_ASSERT_EQUAL(0, kopf_schreiben(k, b, sizeof b));
}

void test_rahmen_format() {
  Sender s;
  Kopf k = kopf_std();
  auto v = senden(s, k, 50);  // 2 s Codec2 1600 = 5 Pakete zu 400 ms
  TEST_ASSERT_EQUAL(2 + 5 + 1, v.size());
  Rahmen r;
  TEST_ASSERT_TRUE(rahmen_lesen(v[2].d.data(), v[2].d.size(), r));
  TEST_ASSERT_EQUAL(kSprache, r.typ);
  TEST_ASSERT_EQUAL(1, r.nr);
  TEST_ASSERT_EQUAL(80, r.n);  // 10 Rahmen zu 8 B
  TEST_ASSERT_EQUAL(91, v[2].d.size());
  TEST_ASSERT_TRUE(rahmen_lesen(v.back().d.data(), v.back().d.size(), r));
  TEST_ASSERT_EQUAL(kEnde, r.typ);
  TEST_ASSERT_EQUAL(5, r.nutz[0]);
  // Weiterleitung zaehlt Hops hoch, Flood-Nummer eindeutig je Paket
  uint8_t w[kMaxRahmen];
  size_t wn = weiterleitung(v[2].d.data(), v[2].d.size(), w, sizeof w);
  TEST_ASSERT_TRUE(rahmen_lesen(w, wn, r));
  TEST_ASSERT_EQUAL(1, r.hops);
  TEST_ASSERT_EQUAL_UINT32(0x123401, seq_von(r));
  // fremde Rahmen
  uint8_t x[20] = {'b', 'L'};
  TEST_ASSERT_FALSE(ist_talk(x, sizeof x));
  TEST_ASSERT_FALSE(rahmen_lesen(v[2].d.data(), 10, r));
}

void test_durchlauf() {
  Sender s;
  std::vector<uint8_t> kp;
  auto v = senden(s, kopf_std(), 100, &kp);  // 4 s, 10 Pakete
  Lauf l = empfangen(v, {}, 150);
  TEST_ASSERT_TRUE(l.fertig);
  TEST_ASSERT_EQUAL(10, l.nr.size());
  for (int i = 0; i < 10; ++i) TEST_ASSERT_EQUAL(i + 1, l.nr[i]);
  for (int i = 1; i < 10; ++i) TEST_ASSERT_EQUAL_UINT32(400, l.zeit[i] - l.zeit[i - 1]);  // gleichmaessig
  TEST_ASSERT_TRUE(l.zeit[0] >= 400 + 800);  // erstes Paket nach Verzoegerung
  TEST_ASSERT_TRUE(l.e.kopf_da && l.e.ende_da);
  TEST_ASSERT_EQUAL(0, l.e.fehlend);
  TEST_ASSERT_TRUE(l.e.signatur_ok);
  TEST_ASSERT_EQUAL_STRING("LISA", l.e.kopf.name);
  // Kompaktform beim Empfaenger = beim Sender (bytegleich), Signatur pruefbar
  TEST_ASSERT_EQUAL(kp.size(), l.kompakt.size());
  TEST_ASSERT_EQUAL_MEMORY(kp.data(), l.kompakt.data(), kp.size());
  KompaktInfo ki;
  TEST_ASSERT_TRUE(kompakt_lesen(kp.data(), kp.size(), ki));
  TEST_ASSERT_TRUE(ki.signatur_ok);
  TEST_ASSERT_EQUAL(10, ki.pakete);
  const uint8_t* d;
  size_t dl;
  TEST_ASSERT_TRUE(kompakt_paket(kp.data(), kp.size(), 3, d, dl));
  TEST_ASSERT_EQUAL(80, dl);
  TEST_ASSERT_FALSE(kompakt_paket(kp.data(), kp.size(), 11, d, dl));
  kp[30] ^= 1;  // Kopf verfaelscht
  TEST_ASSERT_TRUE(kompakt_lesen(kp.data(), kp.size(), ki));
  TEST_ASSERT_FALSE(ki.signatur_ok);
  TEST_ASSERT_FALSE(kompakt_lesen(kp.data(), kp.size() - 1, ki));
}

void test_luecke_und_verlust() {
  Sender s;
  auto v = senden(s, kopf_std(), 100);
  // Rahmen 0 (Kopf, erste Kopie) und Paket 4 (Index 2 + 3) gehen verloren
  Lauf l = empfangen(v, {0, 5});
  TEST_ASSERT_TRUE(l.fertig);
  TEST_ASSERT_EQUAL(10, l.nr.size());
  TEST_ASSERT_EQUAL(0, l.nr[3]);  // Luecke an Stelle 4
  TEST_ASSERT_EQUAL(5, l.nr[4]);
  TEST_ASSERT_EQUAL(1, l.e.fehlend);
  TEST_ASSERT_TRUE(l.e.kopf_da);  // zweite Kopf-Kopie kam an
  TEST_ASSERT_FALSE(l.e.signatur_ok);
  KompaktInfo ki;
  TEST_ASSERT_TRUE(kompakt_lesen(l.kompakt.data(), l.kompakt.size(), ki));
  TEST_ASSERT_EQUAL(1, ki.fehlend);
  // Ende verloren: Abschluss ueber Stille
  l = empfangen(v, {v.size() - 1});
  TEST_ASSERT_TRUE(l.fertig);
  TEST_ASSERT_FALSE(l.e.ende_da);
  TEST_ASSERT_EQUAL(10, l.e.pakete);
}

void test_verfaelscht() {
  Sender s;
  auto v = senden(s, kopf_std(), 100);
  Lauf l = empfangen(v, {}, 0, true);
  TEST_ASSERT_TRUE(l.fertig);
  TEST_ASSERT_EQUAL(0, l.e.fehlend);
  TEST_ASSERT_FALSE(l.e.signatur_ok);
}

void test_hoechstdauer_und_opus() {
  Sender s;
  auto v = senden(s, kopf_std(), 2000);  // 80 s gewuenscht, nach 30 s Schluss
  TEST_ASSERT_TRUE(s.dauer_ms() == kHoechstdauerMs);
  TEST_ASSERT_EQUAL(75, s.pakete());
  Kopf k = kopf_std();
  k.codec = kOpus8k;
  std::vector<uint8_t> kp;
  v = senden(s, k, 50, &kp);  // 1 s Opus in 20-ms-Rahmen variabler Groesse
  TEST_ASSERT_TRUE(s.pakete() >= 5);  // volle Pakete werden frueher abgeschickt
  Lauf l = empfangen(v, {}, 100);
  TEST_ASSERT_TRUE(l.e.signatur_ok);
  TEST_ASSERT_EQUAL_MEMORY(kp.data(), l.kompakt.data(), kp.size());
  uint8_t out[kMaxRahmen], r[300] = {};
  Kopf kk = kopf_std();
  TEST_ASSERT_TRUE(s.beginnen(kSk, kk, 1, out, sizeof out) > 0);
  TEST_ASSERT_EQUAL(0, s.rahmen(r, 7, out, sizeof out));  // Codec2 1600 hat 8-B-Rahmen
  kk.codec = 0x77;
  TEST_ASSERT_EQUAL(0, s.beginnen(kSk, kk, 1, out, sizeof out));  // unbekannter Codec
}

void test_belegt() {
  static uint8_t speicher[Empfang::kSlots * 4096];
  Empfang em;
  TEST_ASSERT_TRUE(em.begin(speicher, 4096));
  Sender s;
  auto v = senden(s, kopf_std(), 20);
  Rahmen r;
  rahmen_lesen(v[0].d.data(), v[0].d.size(), r);
  em.rahmen(r, 100);
  TEST_ASSERT_TRUE(em.belegt(kGruppeAlle, 200));
  TEST_ASSERT_FALSE(em.belegt(kGruppeAlle, 200, s.ursprung()));  // eigener Strom zaehlt nicht
  uint32_t g;
  gruppe("LAGE", g);
  TEST_ASSERT_FALSE(em.belegt(g, 200));
  TEST_ASSERT_FALSE(em.belegt(kGruppeAlle, 5000));  // Stille
  // Kopf mit fremdem Ursprung wird abgewiesen
  std::vector<uint8_t> f = v[0].d;
  f[4] ^= 1;
  rahmen_lesen(f.data(), f.size(), r);
  TEST_ASSERT_EQUAL(-1, em.rahmen(r, 300));
}

void test_nostr_offen() {
  Sender s;
  std::vector<uint8_t> kp;
  senden(s, kopf_std(), 750, &kp);  // 30 s Codec2 1600 = ca. 6 KB -> 4 Teile
  uint8_t teile = nostr_teile(kp.size());
  TEST_ASSERT_EQUAL(4, teile);
  static uint8_t arbeit[kNostrArbeit], sammel[16384], teilbuf[2048];
  NostrSammler sm;
  sm.begin(sammel, sizeof sammel);
  bool komplett = false;
  for (int i = teile - 1; i >= 0; --i) {  // Reihenfolge egal
    NostrTeil t;
    t.kompakt = kp.data(), t.kompakt_n = kp.size(), t.teil = (uint8_t)i, t.zeit = 1791000123, t.region = "DE101";
    char ev[4096];
    size_t n = nostr_event(t, kSkB, zufall, ev, sizeof ev, arbeit, sizeof arbeit);
    TEST_ASSERT_TRUE(n > 0 && n <= 3800);
    TEST_ASSERT_NOT_NULL(strstr(ev, "[\"l\",\"DE10\",\"bcon.plz\"]"));
    // Event ist gueltiges NIP-01 (ID neu berechnet, Signatur)
    uint8_t k[4096], id[32];
    size_t kn = kompakt_aus_json(ev, n, k, sizeof k);
    TEST_ASSERT_TRUE(kn > 0);
    TEST_ASSERT_TRUE(kompakt_id_pruefen(k, kn, id));
    KompaktKopf kk;
    TEST_ASSERT_TRUE(kompakt_kopf(k, kn, kk));
    TEST_ASSERT_EQUAL_UINT32(kNostrArt, kk.kind);
    TEST_ASSERT_TRUE(schnorr_pruefen(kk.pubkey, kk.id, kk.sig));
    NostrTeilInfo ti;
    long dn = nostr_teil_lesen(ev, n, nullptr, ti, teilbuf, sizeof teilbuf, arbeit, sizeof arbeit);
    TEST_ASSERT_TRUE(dn > 0);
    TEST_ASSERT_FALSE(ti.versiegelt);
    TEST_ASSERT_EQUAL(i, ti.teil);
    komplett = sm.teil(ti, teilbuf, (size_t)dn);
    if (i) TEST_ASSERT_FALSE(komplett);
    if (i == 2) TEST_ASSERT_FALSE(sm.teil(ti, teilbuf, (size_t)dn - 1));  // falsche Teilgroesse
  }
  TEST_ASSERT_TRUE(komplett);
  TEST_ASSERT_EQUAL(kp.size(), sm.laenge());
  TEST_ASSERT_EQUAL_MEMORY(kp.data(), sm.kompakt(), kp.size());
  KompaktInfo ki;
  TEST_ASSERT_TRUE(kompakt_lesen(sm.kompakt(), sm.laenge(), ki));
  TEST_ASSERT_TRUE(ki.signatur_ok);
  TEST_ASSERT_EQUAL(75, ki.pakete);
}

void test_nostr_versiegelt() {
  Sender s;
  std::vector<uint8_t> kp;
  Kopf k = kopf_std();
  k.flags = kZielGeraet;
  senden(s, k, 750, &kp);
  uint8_t pk33[33];
  TEST_ASSERT_TRUE(pubkey33(kSk, pk33));  // Empfaenger: Geraet mit kSk
  static uint8_t arbeit[kNostrArbeit], sammel[16384], teilbuf[2048];
  NostrSammler sm;
  sm.begin(sammel, sizeof sammel);
  bool komplett = false;
  for (uint8_t i = 0; i < nostr_teile(kp.size()); ++i) {
    NostrTeil t;
    t.kompakt = kp.data(), t.kompakt_n = kp.size(), t.teil = i, t.zeit = 1791000123, t.region = "DE101";
    t.an = pk33 + 1;
    char ev[4096];
    size_t n = nostr_event(t, kSkB, zufall, ev, sizeof ev, arbeit, sizeof arbeit);
    TEST_ASSERT_TRUE(n > 0 && n <= 3800);
    TEST_ASSERT_NULL(strstr(ev, "bcon.plz"));  // versiegelt: keine Region
    NostrTeilInfo ti;
    TEST_ASSERT_EQUAL(-1, nostr_teil_lesen(ev, n, nullptr, ti, teilbuf, sizeof teilbuf, arbeit, sizeof arbeit));
    TEST_ASSERT_TRUE(nostr_teil_lesen(ev, n, kSkB, ti, teilbuf, sizeof teilbuf, arbeit, sizeof arbeit) < 0);
    long dn = nostr_teil_lesen(ev, n, kSk, ti, teilbuf, sizeof teilbuf, arbeit, sizeof arbeit);
    TEST_ASSERT_TRUE(dn > 0);
    TEST_ASSERT_TRUE(ti.versiegelt);
    komplett = sm.teil(ti, teilbuf, (size_t)dn);
  }
  TEST_ASSERT_TRUE(komplett);
  TEST_ASSERT_EQUAL_MEMORY(kp.data(), sm.kompakt(), kp.size());
}

void test_text() {
  Text t;
  strcpy(t.name, "Lisa");
  t.zeit = 1791000000;
  const char* msg = "Hallo Funk Ã¤Ã¶Ã¼ â alles ok?";
  t.text = reinterpret_cast<const uint8_t*>(msg), t.text_n = strlen(msg);
  uint8_t f[kMaxRahmenV2];
  size_t n = text_bauen(kSk, t, 0x4242, f, kMaxRahmen);
  TEST_ASSERT_EQUAL(kKopfLen + kTextFest + strlen(msg), n);
  Rahmen r;
  TEST_ASSERT_TRUE(rahmen_lesen(f, n, r));
  TEST_ASSERT_EQUAL(kText, r.typ);
  TEST_ASSERT_EQUAL_UINT32(0x4242FE, seq_von(r));
  Text e;
  TEST_ASSERT_TRUE(text_lesen(r, e));
  TEST_ASSERT_EQUAL_STRING("LISA", e.name);
  TEST_ASSERT_EQUAL(strlen(msg), e.text_n);
  TEST_ASSERT_EQUAL_MEMORY(msg, e.text, e.text_n);
  TEST_ASSERT_EQUAL_UINT32(kGruppeAlle, e.ziel);
  TEST_ASSERT_EQUAL_UINT32(1791000000, e.zeit);
  // Text-Rahmen gehoeren nicht in die Sprach-Slots
  static uint8_t speicher[Empfang::kSlots * 1024];
  Empfang em;
  em.begin(speicher, 1024);
  TEST_ASSERT_EQUAL(-1, em.rahmen(r, 10));
  // verfaelscht / fremder Ursprung
  f[n - 70] ^= 1;
  TEST_ASSERT_TRUE(rahmen_lesen(f, n, r));
  TEST_ASSERT_FALSE(text_lesen(r, e));
  f[n - 70] ^= 1;
  f[4] ^= 1;
  TEST_ASSERT_TRUE(rahmen_lesen(f, n, r));
  TEST_ASSERT_FALSE(text_lesen(r, e));
  // Grenzen: v1 hoechstens kMaxTextV1 Byte Text, v2 laenger
  static uint8_t lang[1400];
  memset(lang, 'x', sizeof lang);
  t.text = lang, t.text_n = kMaxTextV1;
  TEST_ASSERT_EQUAL(kMaxRahmen, text_bauen(kSk, t, 1, f, kMaxRahmen));
  t.text_n = kMaxTextV1 + 1;
  TEST_ASSERT_EQUAL(0, text_bauen(kSk, t, 1, f, kMaxRahmen));
  t.text_n = 1000;
  n = text_bauen(kSk, t, 1, f, kMaxRahmenV2);
  TEST_ASSERT_TRUE(n > kMaxRahmen);
  TEST_ASSERT_TRUE(rahmen_lesen(f, n, r));
  TEST_ASSERT_TRUE(text_lesen(r, e));
  TEST_ASSERT_EQUAL(1000, e.text_n);
  t.text_n = 0;
  TEST_ASSERT_EQUAL(0, text_bauen(kSk, t, 1, f, kMaxRahmenV2));
  // Sprachrahmen ueber 250 B werden nicht angenommen
  Sender s;
  auto v = senden(s, kopf_std(), 10);
  std::vector<uint8_t> gross = v[2].d;
  gross.resize(300, 0);
  TEST_ASSERT_FALSE(rahmen_lesen(gross.data(), gross.size(), r));
}

void test_bake() {
  Bake b;
  strcpy(b.name, "Lisa");
  b.modus = 3, b.kanal = 6, b.art = 1;
  uint8_t f[kMaxRahmen];
  size_t n = bake_bauen(kSk, b, 7, f, sizeof f);
  TEST_ASSERT_EQUAL(kKopfLen + kBakeNutz, n);
  TEST_ASSERT_EQUAL(116, n);
  Rahmen r;
  TEST_ASSERT_TRUE(rahmen_lesen(f, n, r));
  TEST_ASSERT_EQUAL(kBake, r.typ);
  Bake e;
  TEST_ASSERT_TRUE(bake_lesen(r, e));
  TEST_ASSERT_EQUAL_STRING("LISA", e.name);
  TEST_ASSERT_EQUAL(3, e.modus);
  TEST_ASSERT_EQUAL(6, e.kanal);
  TEST_ASSERT_EQUAL(1, e.art);
  static uint8_t speicher[Empfang::kSlots * 1024];
  Empfang em;
  em.begin(speicher, 1024);
  TEST_ASSERT_EQUAL(-1, em.rahmen(r, 1));
  f[11 + 6] ^= 1;  // Modus verfaelscht
  TEST_ASSERT_TRUE(rahmen_lesen(f, n, r));
  TEST_ASSERT_FALSE(bake_lesen(r, e));
  TEST_ASSERT_FALSE(rahmen_lesen(f, n - 1, r));
}

void test_rufname() {
  char n[8];
  TEST_ASSERT_TRUE(rufname_normalisieren("lisa-7", n, sizeof n));
  TEST_ASSERT_EQUAL_STRING("LISA-7", n);
  char n9[10];
  TEST_ASSERT_TRUE(rufname_normalisieren("ABCDEFGHI", n9, sizeof n9));  // 9 Zeichen
  TEST_ASSERT_FALSE(rufname_normalisieren("ABCDEFGHIJ", n9, sizeof n9));  // 10 Zeichen
  TEST_ASSERT_FALSE(rufname_normalisieren("AB", n, sizeof n));         // 2 Zeichen
  TEST_ASSERT_TRUE(rufname_normalisieren("ABC", n, sizeof n));
  TEST_ASSERT_FALSE(rufname_normalisieren("A.B", n, sizeof n));       // Punkt nicht erlaubt
  TEST_ASSERT_FALSE(rufname_normalisieren("", n, sizeof n));
  TEST_ASSERT_FALSE(rufname_normalisieren("JÃ¶rg", n, sizeof n));
  // AFu-Muster nur zum Warnen
  TEST_ASSERT_TRUE(rufname_wie_afu("DL1ABC"));
  TEST_ASSERT_TRUE(rufname_wie_afu("K1A"));
  TEST_ASSERT_TRUE(rufname_wie_afu("9A1AA"));
  TEST_ASSERT_TRUE(rufname_wie_afu("D2ABCD"));
  TEST_ASSERT_TRUE(rufname_wie_afu("OE3XYZ"));
  TEST_ASSERT_FALSE(rufname_wie_afu("LISA"));
  TEST_ASSERT_FALSE(rufname_wie_afu("DL1ABCDE"));
  TEST_ASSERT_FALSE(rufname_wie_afu("TALK-7"));
  TEST_ASSERT_FALSE(rufname_wie_afu("1234"));
  // Ziel: gross/klein gleich, verschiedene Namen verschieden, nie 0
  TEST_ASSERT_EQUAL_UINT32(rufname_ziel("peter"), rufname_ziel("PETER"));
  TEST_ASSERT_NOT_EQUAL(rufname_ziel("PETER"), rufname_ziel("PETRA"));
  TEST_ASSERT_TRUE(rufname_ziel("ABCDEFG") != 0);
  TEST_ASSERT_TRUE(rufname_ziel("ZU-LANG-X") != 0);  // 9 Zeichen gueltig
  TEST_ASSERT_EQUAL_UINT32(0, rufname_ziel("ZU-LANG-XY"));
  TEST_ASSERT_EQUAL_UINT32(0, rufname_ziel("AB"));
}

void test_ausbau() {
  // Kopf mit Gruppe und Prioritaet; alter Kopf ohne Gruppe bleibt lesbar
  Kopf k = kopf_std(), r;
  k.gruppe = 4711;
  k.flags = mit_prio(k.flags, 1);
  TEST_ASSERT_EQUAL(1, prio_von(k.flags));
  TEST_ASSERT_TRUE(k.flags & kVorrang);
  zufall(k.schluessel, 32);
  uint8_t b[kMaxKopfNutz];
  size_t n = kopf_schreiben(k, b, sizeof b);
  TEST_ASSERT_TRUE(kopf_lesen(b, n, r));
  TEST_ASSERT_EQUAL_UINT16(4711, r.gruppe);
  TEST_ASSERT_EQUAL(1, prio_von(r.flags));
  TEST_ASSERT_TRUE(kopf_lesen(b, n - 2, r));  // Form ohne Gruppe (aelteres Postfach)
  TEST_ASSERT_EQUAL_UINT16(0, r.gruppe);
  TEST_ASSERT_EQUAL(0, prio_von(mit_prio(k.flags, 0)));
  TEST_ASSERT_FALSE(mit_prio(k.flags, 0) & kVorrang);
  TEST_ASSERT_EQUAL(1, prio_von(mit_prio(0, 5)));       // mehr als 1 gibt es nicht
  TEST_ASSERT_EQUAL(1, prio_von(0x40));                  // aeltere Rahmen mit Prio 2 gelten als 1

  // TTL: eigener Wert im Rahmen, Weiterleiten verringert, Grenze greift, 0 = Schluss, "immer" trotzdem
  ttl_setzen(3);
  Sender s;
  auto v = senden(s, kopf_std(), 10);
  ttl_setzen(kTtlStandard);
  Rahmen rr;
  TEST_ASSERT_TRUE(rahmen_lesen(v[2].d.data(), v[2].d.size(), rr));
  TEST_ASSERT_EQUAL(3, rr.ttl);
  TEST_ASSERT_EQUAL(0, rr.hops);
  uint8_t w[kMaxRahmen], w2[kMaxRahmen];
  size_t wn = weiterleitung(v[2].d.data(), v[2].d.size(), w, sizeof w);
  TEST_ASSERT_TRUE(rahmen_lesen(w, wn, rr));
  TEST_ASSERT_EQUAL(2, rr.ttl);
  TEST_ASSERT_EQUAL(1, rr.hops);
  wn = weiterleitung(w, wn, w2, sizeof w2, 1);  // eigene Grenze 1
  TEST_ASSERT_TRUE(rahmen_lesen(w2, wn, rr));
  TEST_ASSERT_EQUAL(1, rr.ttl);
  wn = weiterleitung(w2, wn, w, sizeof w);
  TEST_ASSERT_TRUE(rahmen_lesen(w, wn, rr));
  TEST_ASSERT_EQUAL(0, rr.ttl);
  TEST_ASSERT_EQUAL(0, weiterleitung(w, wn, w2, sizeof w2));        // verbraucht
  TEST_ASSERT_TRUE(weiterleitung(w, wn, w2, sizeof w2, 7, true) > 0);  // immer: trotzdem
  TEST_ASSERT_TRUE(rahmen_lesen(w2, wn, rr));
  TEST_ASSERT_EQUAL(1, rr.ttl);

  // Text mit Gruppe
  Text t;
  strcpy(t.name, "LISA");
  t.gruppe = 99;
  t.flags = mit_prio(0, 1);
  const char* msg = "Gruppe 99";
  t.text = reinterpret_cast<const uint8_t*>(msg), t.text_n = strlen(msg);
  uint8_t f[kMaxRahmen];
  n = text_bauen(kSk, t, 5, f, sizeof f);
  TEST_ASSERT_TRUE(n > 0);
  TEST_ASSERT_TRUE(rahmen_lesen(f, n, rr));
  Text e;
  TEST_ASSERT_TRUE(text_lesen(rr, e));
  TEST_ASSERT_EQUAL_UINT16(99, e.gruppe);
  TEST_ASSERT_EQUAL(1, prio_von(e.flags));
  TEST_ASSERT_FALSE(e.flags & kMitGruppe);

  // Steuerrahmen
  uint8_t daten[5] = {1, 2, 3, 4, 5};
  n = steuer_bauen(0x11223344, 7, 0xBEEF, daten, sizeof daten, f, sizeof f);
  TEST_ASSERT_EQUAL(kKopfLen + 6, n);
  TEST_ASSERT_TRUE(rahmen_lesen(f, n, rr));
  TEST_ASSERT_EQUAL(kSteuer, rr.typ);
  TEST_ASSERT_EQUAL_UINT32(0x11223344, rr.ursprung);
  TEST_ASSERT_EQUAL_UINT16(0xBEEF, rr.strom);
  TEST_ASSERT_EQUAL(7, rr.nutz[0]);
  TEST_ASSERT_EQUAL_MEMORY(daten, rr.nutz + 1, 5);
  static uint8_t speicher[Empfang::kSlots * 1024];
  Empfang em;
  em.begin(speicher, 1024);
  TEST_ASSERT_EQUAL(-1, em.rahmen(rr, 1));  // Steuerrahmen gehoeren nicht in die Sprach-Slots
}

int main(int, char**) {
  UNITY_BEGIN();
  RUN_TEST(test_base40);
  RUN_TEST(test_kopf);
  RUN_TEST(test_rahmen_format);
  RUN_TEST(test_durchlauf);
  RUN_TEST(test_luecke_und_verlust);
  RUN_TEST(test_verfaelscht);
  RUN_TEST(test_hoechstdauer_und_opus);
  RUN_TEST(test_belegt);
  RUN_TEST(test_nostr_offen);
  RUN_TEST(test_nostr_versiegelt);
  RUN_TEST(test_text);
  RUN_TEST(test_bake);
  RUN_TEST(test_rufname);
  RUN_TEST(test_ausbau);
  return UNITY_END();
}
