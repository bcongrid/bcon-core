// Tests fuer bcon/cfg (Einstellungspartition bcon_cfg) am PC: pio test -e native -f test_cfg (in WSL).
// vector.h stammt vom bcon-flasher (tools/cfg_vector.py): gleiche Bytes wie Flasher und mbs.
#include <string.h>
#include <unity.h>

#include <bcon/daten/cfg.h>

#include "vector.h"

using namespace bcon;

namespace {

void full(const uint8_t* src, size_t n, uint8_t* out) {
  memset(out, 0xff, kCfgHalf);
  memcpy(out, src, n);
}

uint8_t A[kCfgHalf], B[kCfgHalf], B9[kCfgHalf];

void load() {
  full(kHalfA, sizeof kHalfA, A);
  full(kHalfB, sizeof kHalfB, B);
  full(kHalfB9, sizeof kHalfB9, B9);
}

}  // namespace

void setUp() { load(); }
void tearDown() {}

void test_crc() {
  // zlib.crc32(b"123456789") = 0xCBF43926
  TEST_ASSERT_EQUAL_HEX32(0xCBF43926, cfg_crc32(reinterpret_cast<const uint8_t*>("123456789"), 9));
}

void test_pick_newer_and_read() {
  Cfg c;
  TEST_ASSERT_EQUAL(1, c.pick(A, B, kCfgHalf));
  TEST_ASSERT_EQUAL_UINT32(8, c.counter());
  TEST_ASSERT_TRUE(c.valid());
  char s[40];
  TEST_ASSERT_TRUE(c.get_str(1, s, sizeof s));
  TEST_ASSERT_EQUAL_STRING("Heim äö", s);
  TEST_ASSERT_TRUE(c.get_str(2, s, sizeof s));
  TEST_ASSERT_EQUAL_STRING("geheim123", s);
  TEST_ASSERT_TRUE(c.get_str(64, s, sizeof s));
  TEST_ASSERT_EQUAL_STRING("10.0.0.1", s);
  TEST_ASSERT_EQUAL_UINT32(1883, c.get_u32(65));
  TEST_ASSERT_EQUAL_UINT32(4403, c.get_u32(4));  // Flasher schreibt immer den Knoten-Port
  TEST_ASSERT_EQUAL_UINT32(1, c.get_u32(9));
  TEST_ASSERT_TRUE(c.get_str(68, s, sizeof s));
  TEST_ASSERT_EQUAL_STRING("98765", s);
  TEST_ASSERT_FALSE(c.get_str(3, s, sizeof s));
  TEST_ASSERT_EQUAL_STRING("", s);
  TEST_ASSERT_EQUAL_UINT32(77, c.get_u32(99, 77));
  // gekuerzt
  char k[4];
  c.get_str(64, k, sizeof k);
  TEST_ASSERT_EQUAL_STRING("10.", k);
  // Reihenfolge der Haelften egal
  Cfg d;
  TEST_ASSERT_EQUAL(0, d.pick(B, A, kCfgHalf));
  TEST_ASSERT_EQUAL_UINT32(8, d.counter());
}

void test_reencode_bytewise() {
  Cfg c;
  c.pick(A, B, kCfgHalf);
  uint8_t out[kCfgHalf];
  TEST_ASSERT_TRUE(c.encode(out, sizeof out));
  TEST_ASSERT_EQUAL_MEMORY(B9, out, kCfgHalf);
}

void test_broken_half_falls_back() {
  Cfg c;
  B[kCfgHeader + 3] ^= 1;  // CRC falsch -> A gilt
  TEST_ASSERT_EQUAL(0, c.pick(A, B, kCfgHalf));
  char s[16];
  c.get_str(68, s, sizeof s);
  TEST_ASSERT_EQUAL_STRING("1234", s);
  A[0] = 0;  // beide kaputt
  TEST_ASSERT_EQUAL(-1, c.pick(A, B, kCfgHalf));
  TEST_ASSERT_FALSE(c.valid());
  TEST_ASSERT_EQUAL_UINT32(0, c.used());
  uint8_t e[kCfgHalf];
  memset(e, 0xff, sizeof e);  // geloeschte Partition
  TEST_ASSERT_EQUAL(-1, c.pick(e, e, kCfgHalf));
}

void test_truncated_tlv_rejected() {
  // gueltige CRC, aber letzter TLV laenger als die Daten -> ungueltig (wie Flasher decode_half)
  uint8_t h[kCfgHalf];
  memset(h, 0xff, sizeof h);
  const uint8_t d[] = {1, 3, 'a', 'b', 'c', 2, 9, 'x'};
  memcpy(h, "BCFG", 4);
  h[4] = 1;
  h[5] = h[6] = h[7] = 0;
  h[8] = 5;
  h[9] = h[10] = h[11] = 0;
  h[12] = sizeof d;
  h[13] = h[14] = h[15] = 0;
  memcpy(h + kCfgHeader, d, sizeof d);
  uint32_t crc = cfg_crc32(d, sizeof d);
  for (int i = 0; i < 4; ++i) h[16 + i] = (crc >> (8 * i)) & 0xff;
  Cfg c;
  TEST_ASSERT_FALSE(c.decode(h, sizeof h));
  TEST_ASSERT_EQUAL(1, c.pick(h, A, kCfgHalf));
}

void test_set_remove_keep_unknown() {
  Cfg c;
  c.pick(A, B, kCfgHalf);
  size_t before = c.used();
  TEST_ASSERT_TRUE(c.set_str(64, "broker.example"));
  TEST_ASSERT_TRUE(c.set_u16(65, 8883));
  TEST_ASSERT_TRUE(c.set_str(70, ""));  // leer = entfernen (war nicht da)
  c.remove(68);
  char s[40];
  c.get_str(64, s, sizeof s);
  TEST_ASSERT_EQUAL_STRING("broker.example", s);
  TEST_ASSERT_EQUAL_UINT32(8883, c.get_u32(65));
  TEST_ASSERT_FALSE(c.has(68));
  TEST_ASSERT_TRUE(c.has(4));  // fremder Tag bleibt
  TEST_ASSERT_EQUAL(before + 6 - 7, c.used());  // 64: +6 Byte, 68 ("98765"): -7
  uint8_t out[kCfgHalf];
  c.encode(out, sizeof out);
  Cfg d;
  TEST_ASSERT_TRUE(d.decode(out, sizeof out));
  TEST_ASSERT_EQUAL_UINT32(9, d.counter());
  d.get_str(1, s, sizeof s);
  TEST_ASSERT_EQUAL_STRING("Heim äö", s);
  TEST_ASSERT_EQUAL_UINT32(8883, d.get_u32(65));
}

void test_limits() {
  Cfg c;
  uint8_t v[255];
  memset(v, 'x', sizeof v);
  TEST_ASSERT_FALSE(c.set(1, v, 256));
  int n = 0;
  for (uint8_t t = 1; t < 200 && c.set(t, v, 255); ++t) ++n;
  TEST_ASSERT_EQUAL(15, n);  // 15 x 257 = 3855 <= 4076, 16 x 257 > 4076
  TEST_ASSERT_LESS_OR_EQUAL(kCfgData, c.used());
  TEST_ASSERT_TRUE(c.set(1, v, 10));  // ersetzen schafft Platz
}

void test_pick_older_for_rueckkehr() {
  // A: Zaehler 7, B: Zaehler 8 -> aeltere ist A; danach Zaehler der neueren, Schreiben ergibt 9 mit A-Inhalt
  Cfg c;
  uint32_t co = 0;
  TEST_ASSERT_EQUAL(0, c.pick_older(A, B, kCfgHalf, &co));
  TEST_ASSERT_EQUAL_UINT32(7, co);
  TEST_ASSERT_EQUAL_UINT32(8, c.counter());
  TEST_ASSERT_TRUE(c.valid());
  Cfg a;
  TEST_ASSERT_TRUE(a.decode(A, kCfgHalf));
  TEST_ASSERT_EQUAL(a.used(), c.used());
  uint8_t out[kCfgHalf];
  TEST_ASSERT_TRUE(c.encode(out, sizeof out));
  Cfg d;
  TEST_ASSERT_TRUE(d.decode(out, sizeof out));
  TEST_ASSERT_EQUAL_UINT32(9, d.counter());
  TEST_ASSERT_EQUAL_MEMORY(A + kCfgHeader, out + kCfgHeader, a.used());  // Daten wie A
  // die neue Haelfte gilt danach als neuere, die andere (8) als aeltere: erneute Rueckkehr waere B
  Cfg e;
  TEST_ASSERT_EQUAL(0, e.pick(out, B, kCfgHalf));
  TEST_ASSERT_EQUAL(1, e.pick_older(out, B, kCfgHalf, &co));
  TEST_ASSERT_EQUAL_UINT32(8, co);
  // Reihenfolge der Haelften egal
  Cfg f;
  TEST_ASSERT_EQUAL(1, f.pick_older(B, A, kCfgHalf));
  TEST_ASSERT_EQUAL_UINT32(8, f.counter());
}

void test_pick_older_needs_two_valid_halves() {
  // nur eine gueltige Haelfte (Ersteinrichtung, Flasher) -> keine Rueckkehr, Inhalt bleibt
  Cfg c;
  c.pick(A, B, kCfgHalf);
  size_t before = c.used();
  uint8_t e[kCfgHalf];
  memset(e, 0xff, sizeof e);
  TEST_ASSERT_EQUAL(-1, c.pick_older(e, B, kCfgHalf));
  TEST_ASSERT_EQUAL(-1, c.pick_older(A, e, kCfgHalf));
  TEST_ASSERT_EQUAL(-1, c.pick_older(e, e, kCfgHalf));
  B[kCfgHeader + 3] ^= 1;  // CRC der neueren falsch
  TEST_ASSERT_EQUAL(-1, c.pick_older(A, B, kCfgHalf));
  TEST_ASSERT_EQUAL_UINT32(8, c.counter());
  TEST_ASSERT_EQUAL(before, c.used());
}

int main(int, char**) {
  UNITY_BEGIN();
  RUN_TEST(test_crc);
  RUN_TEST(test_pick_newer_and_read);
  RUN_TEST(test_reencode_bytewise);
  RUN_TEST(test_broken_half_falls_back);
  RUN_TEST(test_truncated_tlv_rejected);
  RUN_TEST(test_set_remove_keep_unknown);
  RUN_TEST(test_limits);
  RUN_TEST(test_pick_older_for_rueckkehr);
  RUN_TEST(test_pick_older_needs_two_valid_halves);
  return UNITY_END();
}
