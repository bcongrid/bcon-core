// Kern-Test verbinden: VERBINDE/KOPPELN mit Einmal-Code, Bestaetigung per Signatur, PKI-Pflicht, Ablauf, TRENNE.
#include <stdio.h>
#include <string.h>
#include <unity.h>

#include <bcon/bedienung/verbinden.h>
#include <bcon/krypto/schnorr.h>

using namespace bcon;
using verbinden::Zweck;

void setUp() {}
void tearDown() {}

static void zufall(uint8_t* p, size_t n) {
  static uint32_t z = 7;
  for (size_t i = 0; i < n; ++i) z = z * 1103515245u + 12345u, p[i] = uint8_t(z >> 16);
}

static void schluessel(uint8_t sk_z, uint8_t sk[32], uint8_t pk[32]) {
  memset(sk, 0, 32);
  sk[31] = sk_z;
  uint8_t m[32] = {}, aux[32] = {}, sig[64];
  schnorr_signieren(sk, m, aux, sig, pk);
}

static void sign(Zweck z, const uint8_t sk[32], const char* code, uint32_t knoten, uint8_t sig[64]) {
  uint8_t m[32], aux[32] = {}, pk[32];
  verbinden::nachricht(z, code, knoten, m);
  TEST_ASSERT_TRUE(schnorr_signieren(sk, m, aux, sig, pk));
}

// Code aus der Antwort "Code XXXXXX (10 min)..." holen
static void code_von(const char* antwort, char code[7]) {
  const char* p = strstr(antwort, "Code ");
  TEST_ASSERT_NOT_NULL(p);
  memcpy(code, p + 5, 6);
  code[6] = 0;
}

void test_verbinden_ablauf() {
  verbinden::Speicher s;
  verbinden::Tabelle t(s);
  uint8_t sk[32], pk[32], sig[64];
  schluessel(7, sk, pk);
  char kurz[17], a[96], code[7];
  op::hex_schreiben(pk, 8, kurz);  // 16 Hex-Zeichen
  const uint32_t knoten = 0x1a2b3c4d;
  // ohne PKI nein
  TEST_ASSERT_FALSE(t.anfrage(Zweck::Verbinden, knoten, false, false, kurz, 1000, zufall, a, sizeof a));
  TEST_ASSERT_NOT_NULL(strstr(a, "PKI"));
  // kaputte Kennung
  TEST_ASSERT_FALSE(t.anfrage(Zweck::Verbinden, knoten, true, false, "12zz", 1000, zufall, a, sizeof a));
  TEST_ASSERT_TRUE(t.anfrage(Zweck::Verbinden, knoten, true, false, kurz, 1000, zufall, a, sizeof a));
  code_von(a, code);
  sign(Zweck::Verbinden, sk, code, knoten, sig);
  char txt[96];
  // falscher Code (Klein-/Grossschreibung egal, aber andere Zeichen nicht)
  char falsch[7];
  memcpy(falsch, code, 7);
  falsch[0] = falsch[0] == 'A' ? 'B' : 'A';
  TEST_ASSERT_FALSE(t.bestaetigen(Zweck::Verbinden, knoten, falsch, pk, sig, nullptr, 2000, txt, sizeof txt));
  // richtig, Code in Kleinschreibung
  char klein[7];
  for (int i = 0; i < 7; ++i) klein[i] = (code[i] >= 'A' && code[i] <= 'Z') ? char(code[i] + 32) : code[i];
  TEST_ASSERT_TRUE(t.bestaetigen(Zweck::Verbinden, knoten, klein, pk, sig, nullptr, 3000, txt, sizeof txt));
  TEST_ASSERT_EQUAL(1, s.n);
  TEST_ASSERT_EQUAL_MEMORY(pk, t.schluessel(knoten), 32);
  TEST_ASSERT_EQUAL(0, t.offene());
  // Code nur einmal
  TEST_ASSERT_FALSE(t.bestaetigen(Zweck::Verbinden, knoten, code, pk, sig, nullptr, 3100, txt, sizeof txt));
  // TRENNE nur mit PKI
  TEST_ASSERT_FALSE(t.trennen(knoten, false, a, sizeof a));
  TEST_ASSERT_TRUE(t.trennen(knoten, true, a, sizeof a));
  TEST_ASSERT_NULL(t.schluessel(knoten));
  TEST_ASSERT_EQUAL(0, s.n);
}

void test_fremder_schluessel_und_ablauf() {
  verbinden::Speicher s;
  verbinden::Tabelle t(s);
  uint8_t sk[32], pk[32], sk2[32], pk2[32], sig[64];
  schluessel(7, sk, pk);
  schluessel(9, sk2, pk2);
  char kurz[17], a[96], code[7], txt[96];
  op::hex_schreiben(pk, 8, kurz);
  TEST_ASSERT_TRUE(t.anfrage(Zweck::Verbinden, 42, true, false, kurz, 0, zufall, a, sizeof a));
  code_von(a, code);
  // anderer Schluessel mit gueltiger Signatur, passt aber nicht zur Kennung
  sign(Zweck::Verbinden, sk2, code, 42, sig);
  TEST_ASSERT_FALSE(t.bestaetigen(Zweck::Verbinden, 42, code, pk2, sig, nullptr, 1000, txt, sizeof txt));
  TEST_ASSERT_NOT_NULL(strstr(txt, "Kennung"));
  // Signatur fuer anderen Knoten
  sign(Zweck::Verbinden, sk, code, 43, sig);
  TEST_ASSERT_FALSE(t.bestaetigen(Zweck::Verbinden, 42, code, pk, sig, nullptr, 1000, txt, sizeof txt));
  // dritter Fehler verwirft die Anfrage
  TEST_ASSERT_FALSE(t.bestaetigen(Zweck::Verbinden, 42, "ZZZZZZ", pk, sig, nullptr, 1000, txt, sizeof txt));
  TEST_ASSERT_EQUAL(0, t.offene());
  // abgelaufen
  TEST_ASSERT_TRUE(t.anfrage(Zweck::Verbinden, 42, true, false, kurz, 0, zufall, a, sizeof a));
  code_von(a, code);
  sign(Zweck::Verbinden, sk, code, 42, sig);
  TEST_ASSERT_FALSE(t.bestaetigen(Zweck::Verbinden, 42, code, pk, sig, nullptr, verbinden::kGueltigMs, txt, sizeof txt));
  TEST_ASSERT_EQUAL(0, s.n);
}

void test_ein_schluessel_je_knoten_und_grenzen() {
  verbinden::Speicher s;
  verbinden::Tabelle t(s);
  uint8_t sk[32], pk[32], sk2[32], pk2[32], sig[64];
  schluessel(7, sk, pk);
  schluessel(9, sk2, pk2);
  char kurz[17], kurz2[17], a[96], code[7], txt[96];
  op::hex_schreiben(pk, 8, kurz);
  op::hex_schreiben(pk2, 8, kurz2);
  t.anfrage(Zweck::Verbinden, 5, true, false, kurz, 0, zufall, a, sizeof a);
  code_von(a, code);
  sign(Zweck::Verbinden, sk, code, 5, sig);
  TEST_ASSERT_TRUE(t.bestaetigen(Zweck::Verbinden, 5, code, pk, sig, nullptr, 1, txt, sizeof txt));
  t.anfrage(Zweck::Verbinden, 5, true, false, kurz2, 2, zufall, a, sizeof a);
  code_von(a, code);
  sign(Zweck::Verbinden, sk2, code, 5, sig);
  TEST_ASSERT_TRUE(t.bestaetigen(Zweck::Verbinden, 5, code, pk2, sig, nullptr, 3, txt, sizeof txt));
  TEST_ASSERT_EQUAL(1, s.n);  // ersetzt, nicht zusaetzlich
  TEST_ASSERT_EQUAL_MEMORY(pk2, t.schluessel(5), 32);
  // hoechstens kOffen gleichzeitig offen
  for (uint32_t k = 100; k < 100 + verbinden::kOffen; ++k)
    TEST_ASSERT_TRUE(t.anfrage(Zweck::Verbinden, k, true, false, kurz, 10, zufall, a, sizeof a));
  TEST_ASSERT_FALSE(t.anfrage(Zweck::Verbinden, 999, true, false, kurz, 10, zufall, a, sizeof a));
  // gleiche Anfrage nochmal ersetzt die offene (kein neuer Platz noetig)
  TEST_ASSERT_TRUE(t.anfrage(Zweck::Verbinden, 100, true, false, kurz, 11, zufall, a, sizeof a));
}

void test_koppeln() {
  verbinden::Speicher s;
  verbinden::Tabelle t(s);
  uint8_t skop[32], pkop[32], sk2[32], pk2[32], sig[64];
  schluessel(11, skop, pkop);
  schluessel(13, sk2, pk2);
  op::Liste ops;
  op::hinzufuegen(ops, pkop);
  char a[96], code[7], txt[96];
  const char* relay = "0123456789abcdef";
  TEST_ASSERT_FALSE(t.anfrage(Zweck::Koppeln, 77, true, false, relay, 0, zufall, a, sizeof a));  // kein Admin
  TEST_ASSERT_NOT_NULL(strstr(a, "Admin"));
  TEST_ASSERT_TRUE(t.anfrage(Zweck::Koppeln, 77, true, true, relay, 0, zufall, a, sizeof a));
  code_von(a, code);
  // Nicht-OP mit gueltiger Signatur: nein
  sign(Zweck::Koppeln, sk2, code, 77, sig);
  TEST_ASSERT_FALSE(t.bestaetigen(Zweck::Koppeln, 77, code, pk2, sig, &ops, 1, txt, sizeof txt));
  // Signatur mit Domaene "verbinden" statt "koppeln": nein
  sign(Zweck::Verbinden, skop, code, 77, sig);
  TEST_ASSERT_FALSE(t.bestaetigen(Zweck::Koppeln, 77, code, pkop, sig, &ops, 2, txt, sizeof txt));
  sign(Zweck::Koppeln, skop, code, 77, sig);
  TEST_ASSERT_TRUE(t.bestaetigen(Zweck::Koppeln, 77, code, pkop, sig, &ops, 3, txt, sizeof txt));
  TEST_ASSERT_EQUAL_STRING(relay, s.relay);
}

void test_nachricht_fest() {
  // Gegenprobe Python: hashlib.sha256(b"bcon-verbinde1\x00ABC234\x00" + (0x1a2b3c4d).to_bytes(4, "little")).hexdigest()
  uint8_t m[32];
  char h[65];
  verbinden::nachricht(Zweck::Verbinden, "ABC234", 0x1a2b3c4d, m);
  op::hex_schreiben(m, 32, h);
  TEST_ASSERT_EQUAL_STRING("1a12fc0e6e4250fdba9cdb49ed0dd941d7411b343013fde2291bc5d148cec285", h);
}

int main() {
  UNITY_BEGIN();
  RUN_TEST(test_verbinden_ablauf);
  RUN_TEST(test_fremder_schluessel_und_ablauf);
  RUN_TEST(test_ein_schluessel_je_knoten_und_grenzen);
  RUN_TEST(test_koppeln);
  RUN_TEST(test_nachricht_fest);
  return UNITY_END();
}
