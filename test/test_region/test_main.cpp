// Kern-Test region: PLZ normalisieren, kuerzen, Praefix-Labels (NIP-32, Namensraum bcon.plz).
#include <string.h>
#include <unity.h>

#include <bcon/nostr/region.h>

using namespace bcon::region;

void setUp() {}
void tearDown() {}

void test_normalisieren() {
  char o[16];
  TEST_ASSERT_TRUE(normalisieren("10115", o, sizeof o));
  TEST_ASSERT_EQUAL_STRING("DE10115", o);
  TEST_ASSERT_TRUE(normalisieren("de-10115", o, sizeof o));
  TEST_ASSERT_EQUAL_STRING("DE10115", o);
  TEST_ASSERT_TRUE(normalisieren("DE 10115", o, sizeof o));
  TEST_ASSERT_EQUAL_STRING("DE10115", o);
  TEST_ASSERT_TRUE(normalisieren("at1010", o, sizeof o));
  TEST_ASSERT_EQUAL_STRING("AT1010", o);
  TEST_ASSERT_TRUE(normalisieren("IE", o, sizeof o));  // Land ohne PLZ
  TEST_ASSERT_EQUAL_STRING("IE", o);
  TEST_ASSERT_TRUE(normalisieren("gb sw1a1aa", o, sizeof o));
  TEST_ASSERT_EQUAL_STRING("GBSW1A1AA", o);
  TEST_ASSERT_FALSE(normalisieren("", o, sizeof o));
  TEST_ASSERT_EQUAL_STRING("", o);
  TEST_ASSERT_FALSE(normalisieren("D", o, sizeof o));
  TEST_ASSERT_FALSE(normalisieren("DE10\"159", o, sizeof o));  // kein JSON-Einschleusen
  TEST_ASSERT_FALSE(normalisieren("DE12345678901", o, sizeof o));  // zu lang
  TEST_ASSERT_FALSE(normalisieren("10115", o, 8));                // Puffer zu klein
}

void test_kuerzen() {
  char o[16];
  TEST_ASSERT_EQUAL(5, kuerzen("DE10115", kPersonen, o, sizeof o));
  TEST_ASSERT_EQUAL_STRING("DE101", o);
  TEST_ASSERT_EQUAL(7, kuerzen("DE10115", kBetreiber, o, sizeof o));
  TEST_ASSERT_EQUAL_STRING("DE10115", o);
  TEST_ASSERT_EQUAL(2, kuerzen("IE", kPersonen, o, sizeof o));
  TEST_ASSERT_EQUAL_STRING("IE", o);
}

void test_labels_alle_stufen_in_fester_reihenfolge() {
  char o[400];
  size_t n = labels("DE10115", 7, o, sizeof o);
  TEST_ASSERT_TRUE(n > 0);
  TEST_ASSERT_EQUAL_STRING(
      "[\"L\",\"bcon.plz\"],[\"l\",\"DE\",\"bcon.plz\"],[\"l\",\"DE1\",\"bcon.plz\"],[\"l\",\"DE10\",\"bcon.plz\"],"
      "[\"l\",\"DE101\",\"bcon.plz\"],[\"l\",\"DE1011\",\"bcon.plz\"],[\"l\",\"DE10115\",\"bcon.plz\"]",
      o);
  TEST_ASSERT_EQUAL(strlen(o), n);
  n = labels("DE101", 5, o, sizeof o);
  TEST_ASSERT_EQUAL_STRING(
      "[\"L\",\"bcon.plz\"],[\"l\",\"DE\",\"bcon.plz\"],[\"l\",\"DE1\",\"bcon.plz\"],[\"l\",\"DE10\",\"bcon.plz\"],"
      "[\"l\",\"DE101\",\"bcon.plz\"]",
      o);
}

void test_labels_ungueltig_oder_zu_klein() {
  char o[400];
  TEST_ASSERT_EQUAL(0, labels("de101", 5, o, sizeof o));   // klein: ungueltig
  TEST_ASSERT_EQUAL(0, labels("DE1\"1", 5, o, sizeof o));  // Anfuehrungszeichen
  TEST_ASSERT_EQUAL(0, labels("D", 1, o, sizeof o));
  TEST_ASSERT_EQUAL(0, labels("DE10115", 7, o, 40));       // Puffer zu klein
  TEST_ASSERT_EQUAL(0, labels("DE10115", 7, o, 0));
}

int main(int, char**) {
  UNITY_BEGIN();
  RUN_TEST(test_normalisieren);
  RUN_TEST(test_kuerzen);
  RUN_TEST(test_labels_alle_stufen_in_fester_reihenfolge);
  RUN_TEST(test_labels_ungueltig_oder_zu_klein);
  return UNITY_END();
}
