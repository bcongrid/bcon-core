// Kern-Test webui: Erstpasswort (Fenster, Heimnetz), Anmelden (Klartext nur lokal), Bremse, Rechte, Setzen,
// Passwortwechsel, kaputte Nachrichten, nichts preisgeben von aussen.
#include <stdio.h>
#include <string.h>
#include <unity.h>

#include <bcon/bedienung/webui.h>

using namespace bcon;

static passwort::Hash g_gespeichert;
static int g_speichern = 0;
static char g_k[24], g_v[128];

static void zustand(void*, webui::Aus& a) {
  a.paar("Laufzeit", "3 h");
  a.paar("Name \"x\"", "a\\b");
}
static void einst(void*, webui::Aus& a) { a.roh("{\"k\":\"welt\",\"n\":\"Welt\",\"typ\":\"schalter\",\"v\":\"an\"}"); }
static bool setzen(void*, const char* k, const char* v, char* text, size_t cap) {
  snprintf(g_k, sizeof g_k, "%s", k);
  snprintf(g_v, sizeof g_v, "%s", v);
  if (!strcmp(v, "boese")) {
    snprintf(text, cap, "Wert ungueltig");
    return false;
  }
  return true;
}
static bool laden(void*, passwort::Hash& h) {
  h = g_gespeichert;
  return true;
}
static bool speichern(void*, const passwort::Hash& h) {
  g_gespeichert = h;
  ++g_speichern;
  return true;
}
static void zufall(uint8_t* p, size_t n) {
  for (size_t i = 0; i < n; ++i) p[i] = uint8_t(i * 7 + 1);
}

static char g_befehl[128];
static bool konsole(void*, const char* b, webui::Aus& a) {
  snprintf(g_befehl, sizeof g_befehl, "%s", b);
  if (!strcmp(b, "fehler")) {
    a.str("unbekannter Befehl");
    return false;
  }
  a.str("Zeile 1\nZeile \"2\"");
  return true;
}
static void protokoll(void*, uint32_t ab, webui::Aus& a) {
  a.roh("\"ab\":");
  a.zahl(long(ab));
  a.roh(",\"bis\":");
  a.zahl(long(ab + 2));
  a.roh(",\"text\":");
  a.str("a\nb\n");
}

static webui::Kern k;
static char out[2048];

static const char* tx(int id, const char* m, uint32_t t) {
  size_t n = k.nachricht(id, m, strlen(m), t, out, sizeof out);
  out[n] = 0;
  return out;
}

void setUp() {
  g_gespeichert = passwort::Hash{};
  g_speichern = 0;
  webui::Geraet g;
  g.name = "Funknoten B";
  g.zustand = zustand;
  g.einstellungen = einst;
  g.setzen = setzen;
  g.hash_laden = laden;
  g.hash_speichern = speichern;
  g.zufall = zufall;
  g.konsole = konsole;
  g.protokoll = protokoll;
  g.runden = 2;  // Test schnell
  k = webui::Kern{};
  k.begin(g, 1000);
  k.offen(17, true, false);   // Heimnetz, Klartext
  k.offen(33, false, false);  // Internet, Klartext
  k.offen(49, false, true);   // Internet, TLS
}
void tearDown() {}

void test_hallo_und_erstpw() {
  TEST_ASSERT_EQUAL_STRING(
      "{\"t\":\"info\",\"name\":\"Funknoten B\",\"pw\":false,\"erst\":600,\"lokal\":true,\"sicher\":false,\"an\":false}",
      tx(17, "{\"t\":\"hallo\"}", 1000));
  TEST_ASSERT_NOT_NULL(strstr(tx(33, "{\"t\":\"erstpw\",\"pw\":\"geheim-1234\"}", 2000), "nur aus dem Heimnetz"));
  TEST_ASSERT_NOT_NULL(strstr(tx(49, "{\"t\":\"erstpw\",\"pw\":\"geheim-1234\"}", 2000), "nur aus dem Heimnetz"));
  TEST_ASSERT_NOT_NULL(strstr(tx(17, "{\"t\":\"erstpw\",\"pw\":\"kurz\"}", 2000), "mindestens 10"));
  TEST_ASSERT_EQUAL(0, g_speichern);
  TEST_ASSERT_NOT_NULL(strstr(tx(17, "{\"t\":\"erstpw\",\"pw\":\"geheim-1234\"}", 2000), "\"ok\":true"));
  TEST_ASSERT_EQUAL(1, g_speichern);
  TEST_ASSERT_TRUE(k.angemeldet(17));
  TEST_ASSERT_NOT_NULL(strstr(tx(17, "{\"t\":\"erstpw\",\"pw\":\"anderes-pw-99\"}", 3000), "schon gesetzt"));
  TEST_ASSERT_NOT_NULL(strstr(tx(17, "{\"t\":\"hallo\"}", 3000), "\"pw\":true,\"erst\":0"));
}

// 17.10.2026: von aussen vor der Anmeldung weder Name noch Erstfenster; nach der Anmeldung (TLS) wieder mit Name
void test_hallo_von_aussen() {
  TEST_ASSERT_EQUAL_STRING(
      "{\"t\":\"info\",\"name\":\"\",\"pw\":false,\"erst\":0,\"lokal\":false,\"sicher\":false,\"an\":false}",
      tx(33, "{\"t\":\"hallo\"}", 1000));
  TEST_ASSERT_EQUAL_STRING(
      "{\"t\":\"info\",\"name\":\"\",\"pw\":false,\"erst\":0,\"lokal\":false,\"sicher\":true,\"an\":false}",
      tx(49, "{\"t\":\"hallo\"}", 1000));
  tx(17, "{\"t\":\"erstpw\",\"pw\":\"geheim-1234\"}", 2000);
  TEST_ASSERT_NOT_NULL(strstr(tx(49, "{\"t\":\"anmelden\",\"pw\":\"geheim-1234\"}", 3000), "\"ok\":true"));
  TEST_ASSERT_NOT_NULL(strstr(tx(49, "{\"t\":\"hallo\"}", 3000), "\"name\":\"Funknoten B\""));
  TEST_ASSERT_NOT_NULL(strstr(tx(33, "{\"t\":\"hallo\"}", 3000), "\"name\":\"\""));
}

void test_erstfenster_abgelaufen() {
  TEST_ASSERT_NOT_NULL(strstr(tx(17, "{\"t\":\"hallo\"}", 600000), "\"erst\":1,"));
  TEST_ASSERT_NOT_NULL(strstr(tx(17, "{\"t\":\"erstpw\",\"pw\":\"geheim-1234\"}", 601000), "abgelaufen"));
  TEST_ASSERT_EQUAL(0, g_speichern);
}

void test_anmelden_und_rechte() {
  tx(17, "{\"t\":\"erstpw\",\"pw\":\"geheim-1234\"}", 2000);
  // Zustand: lokal ohne Anmeldung ja, Internet nein
  TEST_ASSERT_EQUAL_STRING("{\"t\":\"zustand\",\"f\":[[\"Laufzeit\",\"3 h\"],[\"Name \\\"x\\\"\",\"a\\\\b\"]]}",
                           tx(17, "{\"t\":\"zustand\"}", 3000));
  TEST_ASSERT_NOT_NULL(strstr(tx(33, "{\"t\":\"zustand\"}", 3000), "Anmeldung noetig"));
  TEST_ASSERT_NOT_NULL(strstr(tx(49, "{\"t\":\"einst\"}", 3000), "Anmeldung noetig"));
  // Klartext aus dem Internet: Anmelden verweigert, auch mit richtigem Passwort (ohne Fehlerzaehlung)
  TEST_ASSERT_NOT_NULL(strstr(tx(33, "{\"t\":\"anmelden\",\"pw\":\"geheim-1234\"}", 3000), "nur im Heimnetz"));
  TEST_ASSERT_FALSE(k.angemeldet(33));
  TEST_ASSERT_EQUAL(0, k.fehlversuche());
  // TLS aus dem Internet: ja
  TEST_ASSERT_NOT_NULL(strstr(tx(49, "{\"t\":\"anmelden\",\"pw\":\"geheim-1234\"}", 3000), "\"ok\":true"));
  TEST_ASSERT_TRUE(k.angemeldet(49));
  TEST_ASSERT_EQUAL_STRING("{\"t\":\"einst\",\"f\":[{\"k\":\"welt\",\"n\":\"Welt\",\"typ\":\"schalter\",\"v\":\"an\"}]}",
                           tx(49, "{\"t\":\"einst\"}", 3000));
  TEST_ASSERT_NOT_NULL(strstr(tx(49, "{\"t\":\"setzen\",\"k\":\"welt\",\"v\":\"aus\"}", 3000), "\"ok\":true"));
  TEST_ASSERT_EQUAL_STRING("welt", g_k);
  TEST_ASSERT_EQUAL_STRING("aus", g_v);
  TEST_ASSERT_EQUAL_STRING("{\"t\":\"setzen\",\"k\":\"welt\",\"ok\":false,\"text\":\"Wert ungueltig\"}",
                           tx(49, "{\"t\":\"setzen\",\"k\":\"welt\",\"v\":\"boese\"}", 3000));
  // Abmelden und Verbindungsende
  tx(49, "{\"t\":\"abmelden\"}", 3000);
  TEST_ASSERT_FALSE(k.angemeldet(49));
  k.zu(17);
  TEST_ASSERT_FALSE(k.angemeldet(17));
  TEST_ASSERT_EQUAL(0, k.nachricht(17, "{\"t\":\"hallo\"}", 13, 3000, out, sizeof out));
}

void test_bremse() {
  tx(17, "{\"t\":\"erstpw\",\"pw\":\"geheim-1234\"}", 2000);
  tx(17, "{\"t\":\"abmelden\"}", 2000);
  TEST_ASSERT_NOT_NULL(strstr(tx(17, "{\"t\":\"anmelden\",\"pw\":\"falsch-0001\"}", 10000), "Passwort falsch"));
  TEST_ASSERT_NOT_NULL(strstr(tx(17, "{\"t\":\"anmelden\",\"pw\":\"falsch-0002\"}", 10000), "Passwort falsch"));
  TEST_ASSERT_NOT_NULL(strstr(tx(17, "{\"t\":\"anmelden\",\"pw\":\"falsch-0003\"}", 10000), "\"warte\":5"));
  // gesperrt: auch das richtige Passwort wird nicht geprueft, auch nicht ueber eine andere Verbindung
  TEST_ASSERT_NOT_NULL(strstr(tx(49, "{\"t\":\"anmelden\",\"pw\":\"geheim-1234\"}", 12000), "\"warte\":3"));
  TEST_ASSERT_FALSE(k.angemeldet(49));
  TEST_ASSERT_NOT_NULL(strstr(tx(17, "{\"t\":\"anmelden\",\"pw\":\"falsch-0004\"}", 15000), "\"warte\":10"));
  TEST_ASSERT_NOT_NULL(strstr(tx(17, "{\"t\":\"anmelden\",\"pw\":\"geheim-1234\"}", 25000), "\"ok\":true"));
  TEST_ASSERT_EQUAL(0, k.fehlversuche());
}

void test_bremse_obergrenze() {
  tx(17, "{\"t\":\"erstpw\",\"pw\":\"geheim-1234\"}", 2000);
  uint32_t t = 10000;
  for (int i = 0; i < 20; ++i) {
    tx(17, "{\"t\":\"anmelden\",\"pw\":\"falsch-xxxx\"}", t);
    t += 400000;
  }
  TEST_ASSERT_NOT_NULL(strstr(tx(17, "{\"t\":\"anmelden\",\"pw\":\"falsch-xxxx\"}", t), "\"warte\":300"));
}

void test_pwneu() {
  tx(17, "{\"t\":\"erstpw\",\"pw\":\"geheim-1234\"}", 2000);
  tx(49, "{\"t\":\"anmelden\",\"pw\":\"geheim-1234\"}", 2000);
  TEST_ASSERT_NOT_NULL(
      strstr(tx(17, "{\"t\":\"pwneu\",\"alt\":\"geheim-1234\",\"neu\":\"kurz\"}", 3000), "neues Passwort"));
  TEST_ASSERT_NOT_NULL(
      strstr(tx(17, "{\"t\":\"pwneu\",\"alt\":\"x-falsch-xx\",\"neu\":\"neues-pw-5678\"}", 3000), "altes"));
  TEST_ASSERT_NOT_NULL(
      strstr(tx(17, "{\"t\":\"pwneu\",\"alt\":\"geheim-1234\",\"neu\":\"neues-pw-5678\"}", 3000), "\"ok\":true"));
  TEST_ASSERT_TRUE(k.angemeldet(17));
  TEST_ASSERT_FALSE(k.angemeldet(49));  // andere Sitzungen abgemeldet
  TEST_ASSERT_TRUE(passwort::pruefen("neues-pw-5678", g_gespeichert));
  TEST_ASSERT_NOT_NULL(strstr(tx(49, "{\"t\":\"anmelden\",\"pw\":\"geheim-1234\"}", 3000), "falsch"));
}

void test_kaputt() {
  const char* boese[] = {"",          "{",   "[]", "{\"t\":1}", "{\"t\":\"hallo\"", "{\"t\":\"hallo\"}x",
                         "nix", "{\"t\":\"sehr-langer-typ-name\"}"};
  for (const char* m : boese) TEST_ASSERT_EQUAL_MESSAGE(0, k.nachricht(17, m, strlen(m), 2000, out, sizeof out), m);
  TEST_ASSERT_NOT_NULL(strstr(tx(17, "{\"t\":\"bla\"}", 2000), "Anmeldung noetig"));
  TEST_ASSERT_EQUAL(0, k.nachricht(99, "{\"t\":\"hallo\"}", 13, 2000, out, sizeof out));  // unbekannte Verbindung
  // zu kleiner Ausgabepuffer: keine halbe Antwort
  TEST_ASSERT_EQUAL(0, k.nachricht(17, "{\"t\":\"zustand\"}", 15, 2000, out, 20));
}

void test_konsole_protokoll() {
  // ohne Anmeldung: nichts (auch nicht aus dem Heimnetz)
  TEST_ASSERT_NOT_NULL(strstr(tx(17, "{\"t\":\"kons\",\"b\":\"zustand\"}", 2000), "Anmeldung noetig"));
  TEST_ASSERT_NOT_NULL(strstr(tx(17, "{\"t\":\"proto\",\"ab\":0}", 2000), "Anmeldung noetig"));
  tx(17, "{\"t\":\"erstpw\",\"pw\":\"geheim-1234\"}", 2000);
  TEST_ASSERT_EQUAL_STRING("{\"t\":\"kons\",\"ok\":true ,\"text\":\"Zeile 1\\u000aZeile \\\"2\\\"\"}",
                           tx(17, "{\"t\":\"kons\",\"b\":\"zustand\"}", 2000));
  TEST_ASSERT_EQUAL_STRING("zustand", g_befehl);
  TEST_ASSERT_EQUAL_STRING("{\"t\":\"kons\",\"ok\":false,\"text\":\"unbekannter Befehl\"}",
                           tx(17, "{\"t\":\"kons\",\"b\":\"fehler\"}", 2000));
  TEST_ASSERT_NOT_NULL(strstr(tx(17, "{\"t\":\"kons\"}", 2000), "Befehl fehlt"));
  char lang[300] = "{\"t\":\"kons\",\"b\":\"";
  memset(lang + strlen(lang), 'x', 200);
  strcpy(lang + strlen(lang), "\"}");
  TEST_ASSERT_NOT_NULL(strstr(tx(17, lang, 2000), "zu lang"));
  TEST_ASSERT_EQUAL_STRING("{\"t\":\"proto\",\"ab\":42,\"bis\":44,\"text\":\"a\\u000ab\\u000a\"}",
                           tx(17, "{\"t\":\"proto\",\"ab\":42}", 2000));
  TEST_ASSERT_EQUAL_STRING("{\"t\":\"proto\",\"ab\":0,\"bis\":2,\"text\":\"a\\u000ab\\u000a\"}",
                           tx(17, "{\"t\":\"proto\"}", 2000));
  // zu kleiner Puffer: keine halbe Antwort
  TEST_ASSERT_EQUAL(0, k.nachricht(17, "{\"t\":\"kons\",\"b\":\"zustand\"}", 26, 2000, out, 30));
}

int main() {
  UNITY_BEGIN();
  RUN_TEST(test_hallo_und_erstpw);
  RUN_TEST(test_hallo_von_aussen);
  RUN_TEST(test_erstfenster_abgelaufen);
  RUN_TEST(test_anmelden_und_rechte);
  RUN_TEST(test_bremse);
  RUN_TEST(test_bremse_obergrenze);
  RUN_TEST(test_pwneu);
  RUN_TEST(test_kaputt);
  RUN_TEST(test_konsole_protokoll);
  return UNITY_END();
}
