// Kern-Test mail_blob: Umschlag v1 nach SPEZ bcon-mail §4a (Noise X). Vektoren aus tools/mail_v1_ref.mjs, einer
// unabhaengigen Noise-X-Umsetzung (Node/OpenSSL + noble); dieselbe Datei mail_v1.vectors.json nutzt die App.
#include <stdio.h>
#include <string.h>
#include <unity.h>

#include "bcon/daten/mail_blob.h"
#include "bcon/krypto/noise.h"
#include "bcon/krypto/schnorr.h"
#include "vektoren.h"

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

static uint8_t g_u[512], g_soll[512], g_brief[512], g_b[512];

static void test_siegeln_wie_referenz() {
  for (const auto& v : kGut) {
    uint8_t a[32], pe[32], e[32], k[8], k_soll[8];
    hex(v.priv_a, a), hex(v.pub_e, pe), hex(v.e_priv, e), hex(v.kennung, k_soll);
    size_t bn = hex(v.brief, g_brief), sn = hex(v.umschlag, g_soll);
    size_t n = mail::versiegeln(a, pe, v.art, v.zeit, e, g_brief, bn, g_u, sizeof g_u);
    TEST_ASSERT_EQUAL_MESSAGE(sn, n, v.name);
    TEST_ASSERT_EQUAL_UINT(mail::kZusatz + bn, n);
    TEST_ASSERT_EQUAL_HEX8_ARRAY_MESSAGE(g_soll, g_u, n, v.name);
    mail::kennung(g_u, n, k);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(k_soll, k, 8);
  }
}

static void test_oeffnen_wie_referenz() {
  for (const auto& v : kGut) {
    uint8_t pe[32], pa[32], abs[32];
    hex(v.priv_e, pe), hex(v.pub_a, pa);
    size_t bn = hex(v.brief, g_brief), un = hex(v.umschlag, g_u);
    long m = mail::oeffnen(pe, g_u, un, g_b, sizeof g_b, abs);
    TEST_ASSERT_EQUAL_MESSAGE(static_cast<long>(bn), m, v.name);
    if (bn) TEST_ASSERT_EQUAL_HEX8_ARRAY(g_brief, g_b, bn);
    TEST_ASSERT_EQUAL_HEX8_ARRAY_MESSAGE(pa, abs, 32, v.name);
  }
}

static void test_ungueltig_scheitert_still() {
  for (const auto& v : kSchlecht) {
    uint8_t pe[32], abs[32] = {0xAA};
    hex(v.priv_e, pe);
    size_t un = hex(v.umschlag, g_u);
    memset(g_b, 0x55, sizeof g_b);
    long m = mail::oeffnen(pe, g_u, un, g_b, sizeof g_b, abs);
    TEST_ASSERT_EQUAL_MESSAGE(-1, m, v.name);
    TEST_ASSERT_EQUAL_HEX8(0xAA, abs[0]);  // Absender bleibt unberuehrt
    if (un >= mail::kZusatz)               // Briefpuffer genullt
      for (size_t i = 0; i < un - mail::kZusatz; ++i) TEST_ASSERT_EQUAL_HEX8(0, g_b[i]);
  }
}

static void test_kopf_und_relaypruefung() {
  const auto& v = kGut[0];
  uint8_t pe[32];
  hex(v.pub_e, pe);
  size_t un = hex(v.umschlag, g_u);
  mail::Kopf k;
  TEST_ASSERT_TRUE(mail::kopf_lesen(g_u, un, k));
  TEST_ASSERT_EQUAL(1, k.version);
  TEST_ASSERT_EQUAL(v.art, k.art);
  TEST_ASSERT_EQUAL_UINT32(v.zeit, k.zeit);
  TEST_ASSERT_EQUAL_HEX8_ARRAY(pe, k.ziel, 8);
  TEST_ASSERT_NULL(mail::pruefen(g_u, un, pe, v.zeit));
  TEST_ASSERT_NULL(mail::pruefen(g_u, un, pe, 0));                     // Uhr unbekannt
  TEST_ASSERT_NULL(mail::pruefen(g_u, un, pe, v.zeit - 86400));        // genau 1 Tag voraus
  TEST_ASSERT_NOT_NULL(mail::pruefen(g_u, un, pe, v.zeit - 86401));    // mehr als 1 Tag voraus
  TEST_ASSERT_NOT_NULL(mail::pruefen(g_u, mail::kZusatz - 1, pe, 0));  // zu kurz
  pe[3] ^= 1;
  TEST_ASSERT_NOT_NULL(mail::pruefen(g_u, un, pe, 0));  // ziel != p
  pe[3] ^= 1;
  g_u[0] = 2;
  TEST_ASSERT_NOT_NULL(mail::pruefen(g_u, un, pe, 0));  // version
}

static void test_puffer_zu_klein() {
  const auto& v = kGut[0];
  uint8_t a[32], pe[32], e[32], pr[32], abs[32];
  hex(v.priv_a, a), hex(v.pub_e, pe), hex(v.e_priv, e), hex(v.priv_e, pr);
  size_t bn = hex(v.brief, g_brief);
  TEST_ASSERT_EQUAL_UINT(0, mail::versiegeln(a, pe, 1, 1, e, g_brief, bn, g_u, mail::kZusatz + bn - 1));
  size_t n = mail::versiegeln(a, pe, 1, 1, e, g_brief, bn, g_u, sizeof g_u);
  TEST_ASSERT_EQUAL(-1, mail::oeffnen(pr, g_u, n, g_b, bn - 1, abs));
  TEST_ASSERT_EQUAL(static_cast<long>(bn), mail::oeffnen(pr, g_u, n, g_b, bn, abs));
}

// Noise X allgemein (eigener Prolog, komprimierter Empfaengerschluessel beliebiger Paritaet)
static void test_noise_x_rundlauf() {
  uint8_t sa[32], sb[32], e[32], pb[33], rs[33], pa[33], out[200], m[64];
  memset(sa, 0x11, 32), memset(sb, 0x22, 32), memset(e, 0x33, 32);
  TEST_ASSERT_TRUE(pubkey33(sb, pb));
  TEST_ASSERT_TRUE(pubkey33(sa, pa));
  const uint8_t pro[] = "prolog";
  const uint8_t txt[] = "Nutzlast";
  size_t n = noise::x_schreiben(sa, pb, e, pro, 6, txt, 8, out, sizeof out);
  TEST_ASSERT_EQUAL_UINT(noise::kXZusatz + 8, n);
  TEST_ASSERT_EQUAL(8, noise::x_lesen(sb, pro, 6, out, n, m, sizeof m, rs));
  TEST_ASSERT_EQUAL_MEMORY(txt, m, 8);
  TEST_ASSERT_EQUAL_HEX8_ARRAY(pa, rs, 33);
  TEST_ASSERT_EQUAL(-1, noise::x_lesen(sb, pro, 5, out, n, m, sizeof m, rs));  // anderer Prolog
  TEST_ASSERT_EQUAL(-1, noise::x_lesen(sa, pro, 6, out, n, m, sizeof m, rs));  // falscher Empfaenger
}

int main() {
  UNITY_BEGIN();
  RUN_TEST(test_siegeln_wie_referenz);
  RUN_TEST(test_oeffnen_wie_referenz);
  RUN_TEST(test_ungueltig_scheitert_still);
  RUN_TEST(test_kopf_und_relaypruefung);
  RUN_TEST(test_puffer_zu_klein);
  RUN_TEST(test_noise_x_rundlauf);
  return UNITY_END();
}
