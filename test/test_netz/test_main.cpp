// Kern-Test netz: Heimnetz-Pruefung fuer IPv4 (abgebildet) und IPv6.
#include <stdio.h>
#include <string.h>
#include <unity.h>

#include <bcon/netz/netz.h>

using namespace bcon;

void setUp() {}
void tearDown() {}

static void v4(uint8_t a, uint8_t b, uint8_t c, uint8_t d, uint8_t out[16]) {
  uint8_t x[4] = {a, b, c, d};
  uint32_t n;
  memcpy(&n, x, 4);
  netz::v4_abbilden(n, out);
}

static bool ist(const char* hex16, const uint8_t (*eigen)[16] = nullptr, int n = 0) {
  uint8_t a[16];
  for (int i = 0; i < 16; ++i) {
    unsigned x;
    sscanf(hex16 + 2 * i, "%02x", &x);
    a[i] = uint8_t(x);
  }
  return netz::lokal(a, eigen, n);
}

void test_v4() {
  uint8_t a[16];
  v4(192, 168, 178, 20, a);
  TEST_ASSERT_EQUAL_HEX8(0xFF, a[10]);
  TEST_ASSERT_EQUAL_HEX8(192, a[12]);
  TEST_ASSERT_TRUE(netz::lokal(a, nullptr, 0));
  v4(10, 1, 2, 3, a);
  TEST_ASSERT_TRUE(netz::lokal(a, nullptr, 0));
  v4(172, 16, 0, 1, a);
  TEST_ASSERT_TRUE(netz::lokal(a, nullptr, 0));
  v4(172, 31, 255, 1, a);
  TEST_ASSERT_TRUE(netz::lokal(a, nullptr, 0));
  v4(172, 32, 0, 1, a);
  TEST_ASSERT_FALSE(netz::lokal(a, nullptr, 0));
  v4(169, 254, 1, 1, a);
  TEST_ASSERT_TRUE(netz::lokal(a, nullptr, 0));
  v4(8, 8, 8, 8, a);
  TEST_ASSERT_FALSE(netz::lokal(a, nullptr, 0));
  v4(192, 169, 1, 1, a);
  TEST_ASSERT_FALSE(netz::lokal(a, nullptr, 0));
}

void test_v6() {
  TEST_ASSERT_TRUE(ist("00000000000000000000000000000001"));
  TEST_ASSERT_TRUE(ist("fe800000000000001234567890abcdef"));
  TEST_ASSERT_TRUE(ist("febf0000000000001234567890abcdef"));
  TEST_ASSERT_FALSE(ist("fec00000000000001234567890abcdef"));
  TEST_ASSERT_TRUE(ist("fd000000000000001234567890abcdef"));
  TEST_ASSERT_TRUE(ist("fc000000000000001234567890abcdef"));
  TEST_ASSERT_FALSE(ist("2001db80000000011234567890abcdef"));
  TEST_ASSERT_FALSE(ist("00000000000000000000000000000000"));
}

void test_gleiches_praefix() {
  uint8_t eigen[2][16] = {};
  eigen[0][0] = 0xFE;  // link-lokal zaehlt nicht als Praefix
  eigen[0][1] = 0x80;
  const uint8_t p[8] = {0x20, 0x01, 0x0d, 0xb8, 0x00, 0x00, 0x00, 0x01};
  memcpy(eigen[1], p, 8);
  eigen[1][15] = 0x42;
  TEST_ASSERT_TRUE(ist("20010db80000000111112222333344ff", eigen, 2));
  TEST_ASSERT_FALSE(ist("20010db80000000211112222333344ff", eigen, 2));
  TEST_ASSERT_FALSE(ist("20010db80000000111112222333344ff", eigen, 1));
  TEST_ASSERT_FALSE(ist("fe800000000000000000000000000000", eigen, 0) == false);
}

int main() {
  UNITY_BEGIN();
  RUN_TEST(test_v4);
  RUN_TEST(test_v6);
  RUN_TEST(test_gleiches_praefix);
  return UNITY_END();
}
