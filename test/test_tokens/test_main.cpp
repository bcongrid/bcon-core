// b:con-Design-Tokens (bedienung/tokens.h, erzeugt von tools/gen_tokens.py aus web/bcon_tokens.css), 19.10.2026.
// Prueft den erzeugten Kopf: Grundwerte der b:con-Linie, hell und dunkel, Klammern geschlossen.
#include <string.h>
#include <unity.h>

#include "bcon/bedienung/tokens.h"

void setUp() {}
void tearDown() {}

static void test_grundwerte() {
  const char* c = bcon::tokens::kCss;
  TEST_ASSERT_NOT_NULL(strstr(c, ":root{--bg:#faf9f6;"));
  TEST_ASSERT_NOT_NULL(strstr(c, "--accent:#c44;"));
  TEST_ASSERT_NOT_NULL(strstr(c, "--font:Georgia,serif"));
  TEST_ASSERT_NOT_NULL(strstr(c, "html[data-theme=dark]{--bg:#181818;"));
  TEST_ASSERT_NOT_NULL(strstr(c, "@media(prefers-color-scheme:dark){:root:not([data-theme=light]){"));
  TEST_ASSERT_NULL(strchr(c, ' '));  // ohne Leerraum (Geraeteseiten, PROGMEM)
}

static void test_klammern() {
  int tiefe = 0;
  for (const char* p = bcon::tokens::kCss; *p; ++p) {
    if (*p == '{') ++tiefe;
    if (*p == '}') --tiefe;
    TEST_ASSERT_TRUE(tiefe >= 0);
  }
  TEST_ASSERT_EQUAL(0, tiefe);
  TEST_ASSERT_TRUE(sizeof bcon::tokens::kCss < 1200);  // klein genug fuer den C3
}

int main() {
  UNITY_BEGIN();
  RUN_TEST(test_grundwerte);
  RUN_TEST(test_klammern);
  return UNITY_END();
}
