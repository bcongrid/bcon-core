// Kern-Test aussen: Interface-ID nach aussen aus dem Geraetegeheimnis (Erwartung: Python hmac/hashlib).
#include <string.h>
#include <unity.h>

#include <bcon/netz/aussen.h>

using namespace bcon;

void setUp() {}
void tearDown() {}

void test_iid() {
  uint8_t g[32], iid[8];
  for (int i = 0; i < 32; ++i) g[i] = static_cast<uint8_t>(i);
  aussen::iid_aus_geheimnis(g, iid);
  const uint8_t e1[8] = {0x78, 0xcc, 0xd4, 0x40, 0x5d, 0xa1, 0xfd, 0x1b};
  TEST_ASSERT_EQUAL_MEMORY(e1, iid, 8);
  char t[48];
  aussen::iid_text(iid, t, sizeof t);
  TEST_ASSERT_EQUAL_STRING("::78cc:d440:5da1:fd1b", t);
  memset(g, 0xff, sizeof g);
  aussen::iid_aus_geheimnis(g, iid);
  const uint8_t e2[8] = {0x9c, 0xbf, 0x96, 0xcb, 0xc2, 0xcd, 0xe4, 0xd9};  // zweites Geheimnis
  TEST_ASSERT_EQUAL_MEMORY(e2, iid, 8);
  // Geheimnis 32 x 0x00: HMAC beginnt mit e3 (u-Bit gesetzt) -> e1
  memset(g, 0, sizeof g);
  aussen::iid_aus_geheimnis(g, iid);
  const uint8_t e3[8] = {0xe1, 0x17, 0xca, 0x00, 0x77, 0xba, 0x92, 0xd6};
  TEST_ASSERT_EQUAL_MEMORY(e3, iid, 8);
}

void test_text_kurz() {
  const uint8_t iid[8] = {0, 1, 0, 0, 0x0a, 0xbc, 0, 0};
  char t[48];
  aussen::iid_text(iid, t, sizeof t);
  TEST_ASSERT_EQUAL_STRING("::1:0:abc:0", t);
}

int main() {
  UNITY_BEGIN();
  RUN_TEST(test_iid);
  RUN_TEST(test_text_kurz);
  return UNITY_END();
}
