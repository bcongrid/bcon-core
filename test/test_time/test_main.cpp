// Kern-Test time am PC: Rueckrechnung millis-Stempel -> Uhrzeit, Ueberlauf, Formatierung ohne Uhr.
#include <string.h>
#include <unity.h>

#include <bcon/system/systime.h>

using namespace bcon;

void setUp() {}
void tearDown() {}

void test_at_ms() {
  const uint32_t now_unix = 1760000000;  // 2025-10-09
  TEST_ASSERT_EQUAL_UINT32(now_unix - 60, time_at_ms(10000, 70000, now_unix));
  TEST_ASSERT_EQUAL_UINT32(0, time_at_ms(10000, 70000, 1000));  // ungueltige Uhr
  // millis-Ueberlauf: Stempel kurz vor, jetzt kurz nach dem Ueberlauf (5 s Abstand)
  TEST_ASSERT_EQUAL_UINT32(now_unix - 5, time_at_ms(0xFFFFF000u, 0xFFFFF000u + 5000u, now_unix));
}

void test_fmt_without_clock() {
  // Testlauf am PC hat eine echte Uhr; deshalb nur das Format pruefen: HH:MM (5 Zeichen) oder "Xm".
  char b[8];
  size_t n = time_fmt_hhmm(0, 125000, b, sizeof b);
  TEST_ASSERT_TRUE(n == 5 || strcmp(b, "2m") == 0);
  TEST_ASSERT_EQUAL_size_t(strlen(b), n);
}

void test_source_names() {
  TEST_ASSERT_EQUAL_STRING("keine", time_source_name(kTimeNone));
  TEST_ASSERT_EQUAL_STRING("manuell", time_source_name(kTimeManual));
  TEST_ASSERT_FALSE(time_set_unix(1000, kTimeManual));  // unplausibel, Uhr unveraendert
}

void test_tz_de() {
  time_tz_de();
  time_t winter = 1767268800;  // 2026-01-01 12:00 UTC -> 13:00 MEZ
  time_t summer = 1782907200;  // 2026-07-01 12:00 UTC -> 14:00 MESZ
  struct tm a, b;
  localtime_r(&winter, &a);
  localtime_r(&summer, &b);
  TEST_ASSERT_EQUAL_INT(13, a.tm_hour);
  TEST_ASSERT_EQUAL_INT(14, b.tm_hour);
}

int main(int, char**) {
  UNITY_BEGIN();
  RUN_TEST(test_at_ms);
  RUN_TEST(test_fmt_without_clock);
  RUN_TEST(test_source_names);
  RUN_TEST(test_tz_de);
  return UNITY_END();
}
