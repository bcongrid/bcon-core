// Kern-Test dm_befehl: alle Befehle aus KONZEPT_Ein-Ausgabe_DM-Bedienung_2026-10-09 §3/§4 und Grenzfaelle.
#include <string.h>
#include <unity.h>

#include <bcon/bedienung/dm_befehl.h>

using namespace bcon::dm;

void setUp() {}
void tearDown() {}

static char g_buf[256];
static Befehl z(const char* s) {
  strncpy(g_buf, s, sizeof g_buf - 1);
  g_buf[sizeof g_buf - 1] = 0;
  return zerlegen(g_buf);
}
#define ART(a, b) TEST_ASSERT_EQUAL_STRING(art_name(a), art_name((b).art))

void test_mail() {
  Befehl b = z("@anna komme morgen um 10");
  ART(Art::Mail, b);
  TEST_ASSERT_EQUAL_STRING("anna", b.name);
  TEST_ASSERT_EQUAL_STRING("komme morgen um 10", b.text);
  b = z("@anna@bcon-b0b1 hallo du");
  TEST_ASSERT_EQUAL_STRING("anna@bcon-b0b1", b.name);
  TEST_ASSERT_EQUAL_STRING("hallo du", b.text);
  b = z("@anna");
  ART(Art::Mail, b);
  TEST_ASSERT_EQUAL_STRING("", b.text);
  b = z("@ Anna, Hallo");  // Autokorrektur: Leerzeichen nach @, Komma hinter dem Namen
  TEST_ASSERT_EQUAL_STRING("Anna", b.name);
  TEST_ASSERT_EQUAL_STRING("Hallo", b.text);
}

void test_mail_liste_lesen() {
  ART(Art::MailListe, z("m"));
  ART(Art::MailListe, z("M"));
  ART(Art::MailListe, z("Mail."));
  Befehl b = z("m alle");
  ART(Art::MailListe, b);
  TEST_ASSERT_TRUE(b.alle);
  b = z("m vor 9");
  ART(Art::MailListe, b);
  TEST_ASSERT_EQUAL_UINT32(9, b.vor);
  b = z("m alle vor 9");
  TEST_ASSERT_EQUAL_UINT32(9, b.vor);
  b = z("m 14");
  ART(Art::MailLesen, b);
  TEST_ASSERT_EQUAL_UINT32(14, b.nr);
  b = z("14");
  ART(Art::MailLesen, b);
  TEST_ASSERT_EQUAL_UINT32(14, b.nr);
  b = z("14.");
  ART(Art::MailLesen, b);
  b = z("lies 14");
  ART(Art::MailLesen, b);
  TEST_ASSERT_EQUAL_UINT32(14, b.nr);
  b = z("Read 3");
  TEST_ASSERT_EQUAL_UINT32(3, b.nr);
}

void test_mail_antwort_loeschen() {
  Befehl b = z("a 14 passt, bis dann");
  ART(Art::MailAntwort, b);
  TEST_ASSERT_EQUAL_UINT32(14, b.nr);
  TEST_ASSERT_EQUAL_STRING("passt, bis dann", b.text);
  b = z("Antwort 14 ok");
  ART(Art::MailAntwort, b);
  b = z("a 14");
  ART(Art::MailAntwort, b);
  TEST_ASSERT_EQUAL_STRING("", b.text);
  b = z("x 14");
  ART(Art::MailLoeschen, b);
  TEST_ASSERT_EQUAL_UINT32(14, b.nr);
  b = z("L\xC3\x96SCH 14");  // LÖSCH
  ART(Art::MailLoeschen, b);
  b = z("del 2!");
  TEST_ASSERT_EQUAL_UINT32(2, b.nr);
}

void test_themen() {
  ART(Art::ThemenListe, z("#"));
  ART(Art::ThemenListe, z("# "));
  ART(Art::ThemenListe, z("# Themen"));  // so steht es in den Hinweisen (Fund am Handy)
  ART(Art::ThemenListe, z("#themen"));
  ART(Art::ThemenListe, z("Themen"));
  ART(Art::ThemaSchreiben, z("#themen gibt es hier"));  // mit Text bleibt es ein Eintrag (Thema unbekannt)
  Befehl b = z("#Markt");
  ART(Art::ThemaNeueste, b);
  TEST_ASSERT_EQUAL_STRING("markt", b.name);
  b = z("#markt vor 8");
  ART(Art::ThemaNeueste, b);
  TEST_ASSERT_EQUAL_UINT32(8, b.vor);
  b = z("#markt 12");
  ART(Art::ThemaLesen, b);
  TEST_ASSERT_EQUAL_UINT32(12, b.nr);
  b = z("#markt 12 sch\xC3\xB6ne Kakteen");  // immer neuer Eintrag
  ART(Art::ThemaSchreiben, b);
  TEST_ASSERT_EQUAL_STRING("12 sch\xC3\xB6ne Kakteen", b.text);
  b = z("#markt biete Fahrrad 26 Zoll, Berlin");
  ART(Art::ThemaSchreiben, b);
  TEST_ASSERT_EQUAL_STRING("markt", b.name);
  TEST_ASSERT_EQUAL_STRING("biete Fahrrad 26 Zoll, Berlin", b.text);
  b = z("# markt hallo");  // Leerzeichen nach #
  ART(Art::ThemaSchreiben, b);
  TEST_ASSERT_EQUAL_STRING("markt", b.name);
  b = z("a #markt 12 gern");
  ART(Art::ThemaAntwort, b);
  TEST_ASSERT_EQUAL_STRING("markt", b.name);
  TEST_ASSERT_EQUAL_UINT32(12, b.nr);
  TEST_ASSERT_EQUAL_STRING("gern", b.text);
  b = z("x #markt 12");
  ART(Art::ThemaLoeschen, b);
  TEST_ASSERT_EQUAL_UINT32(12, b.nr);
  TEST_ASSERT_EQUAL_STRING("markt", b.name);
}

void test_abo_weg() {  // Konzept §12: kein abo per DM
  ART(Art::Unbekannt, z("abo #markt"));
  ART(Art::Unbekannt, z("abo"));
}

void test_at_regel() {  // Konzept §14: jedes @ ist Empfaenger, hoechstens 3
  Befehl b = z("@anna komme morgen");
  TEST_ASSERT_EQUAL_UINT8(1, b.n_empf);
  TEST_ASSERT_EQUAL_STRING("anna", b.empf[0]);
  b = z("Hallo morgen treffen @maik komm auch @rolf sei p\xC3\xBCnktlich");
  ART(Art::Mail, b);
  TEST_ASSERT_EQUAL_UINT8(2, b.n_empf);
  TEST_ASSERT_EQUAL_STRING("maik", b.empf[0]);
  TEST_ASSERT_EQUAL_STRING("rolf", b.empf[1]);
  TEST_ASSERT_EQUAL_STRING("Hallo morgen treffen @maik komm auch @rolf sei p\xC3\xBCnktlich", b.text);
  TEST_ASSERT_FALSE(b.zu_viele);
  b = z("@anna @ben Treffen um 10");
  TEST_ASSERT_EQUAL_UINT8(2, b.n_empf);
  TEST_ASSERT_EQUAL_STRING("ben", b.empf[1]);
  TEST_ASSERT_EQUAL_STRING("Treffen um 10", b.text);
  b = z("@anna Treffen @ben, @Anna und @ carl.");  // Doppelte zaehlen nicht, "@ carl" = "@carl"
  TEST_ASSERT_EQUAL_UINT8(3, b.n_empf);
  TEST_ASSERT_EQUAL_STRING("carl", b.empf[2]);
  TEST_ASSERT_FALSE(b.zu_viele);
  b = z("@a hi @b @c @d");
  TEST_ASSERT_TRUE(b.zu_viele);
  b = z("Gruss an @!0000b0b1 morgen");
  ART(Art::Mail, b);
  TEST_ASSERT_EQUAL_STRING("!0000b0b1", b.empf[0]);
  b = z("@!0000b0b1 hallo");
  TEST_ASSERT_EQUAL_STRING("!0000b0b1", b.name);
  b = z("@anna? kommst du");
  TEST_ASSERT_EQUAL_STRING("anna", b.empf[0]);
  b = z("treffen @ 10 uhr");  // Zahl ist keine Person
  ART(Art::Unbekannt, b);
  b = z("mail an anna@bcon-b0b1");  // @ mitten im Wort: kein Empfaenger
  ART(Art::Unbekannt, b);
  b = z("@anna@bcon-b0b1.DE10115 hallo");
  TEST_ASSERT_EQUAL_STRING("anna@bcon-b0b1.DE10115", b.empf[0]);
  // In Befehlen bleibt @ Text
  b = z("#markt biete Rad @anna");
  ART(Art::ThemaSchreiben, b);
  TEST_ASSERT_EQUAL_UINT8(0, b.n_empf);
  b = z("a 14 ok @ben");
  ART(Art::MailAntwort, b);
  TEST_ASSERT_EQUAL_STRING("ok @ben", b.text);
  b = z("m bla @ben");  // kein Befehl -> Mail an ben, Text unveraendert
  ART(Art::Mail, b);
  TEST_ASSERT_EQUAL_STRING("m bla @ben", b.text);
  ART(Art::Unbekannt, z("hallo wie gehts"));  // ohne @ keine Mail
}

void test_allgemein() {
  ART(Art::Lage, z("?"));
  ART(Art::Lage, z("??"));
  ART(Art::Lage, z("Hilfe"));
  Befehl b = z("? Mail");
  ART(Art::Hilfe, b);
  TEST_ASSERT_EQUAL_STRING("mail", b.name);
  b = z("hilfe themen");
  ART(Art::Hilfe, b);
  TEST_ASSERT_EQUAL_STRING("themen", b.name);
  ART(Art::Still, z("Still"));
  ART(Art::Laut, z("laut!"));
  ART(Art::Info, z("Info"));
  b = z("sprache en");
  ART(Art::Sprache, b);
  TEST_ASSERT_EQUAL_STRING("en", b.name);
  ART(Art::Ping, z("ping"));
  ART(Art::Wer, z("@"));
  b = z("@anna?");
  ART(Art::Gesehen, b);
  TEST_ASSERT_EQUAL_STRING("anna", b.name);
  b = z("@anna? kommst du");  // mit Text bleibt es Mail
  ART(Art::Mail, b);
  b = z("@op Bitte Eintrag 12 loeschen");
  ART(Art::Mail, b);
  TEST_ASSERT_EQUAL_STRING("op", b.name);
  ART(Art::Nah, z("Nah"));
  ART(Art::Unsichtbar, z("unsichtbar"));
  ART(Art::Sichtbar, z("Sichtbar."));
  ART(Art::Regeln, z("Regeln"));
}

void test_betreiber() {
  Befehl b = z("!welt mc");
  ART(Art::Betreiber, b);
  TEST_ASSERT_EQUAL_STRING("welt", b.name);
  TEST_ASSERT_EQUAL_STRING("mc", b.text);
  b = z("!L\xC3\xB6sch #markt 12");
  TEST_ASSERT_EQUAL_STRING("l\xC3\xB6sch", b.name);
  TEST_ASSERT_EQUAL_STRING("#markt 12", b.text);
}

void test_uebersetzer() {
  Befehl b = z("VERBINDE 0123ABCDef");
  ART(Art::Verbinde, b);
  TEST_ASSERT_EQUAL_STRING("0123ABCDef", b.name);
  b = z("verbinden 0123abcd.");
  ART(Art::Verbinde, b);
  TEST_ASSERT_EQUAL_STRING("0123abcd", b.name);
  b = z("link deadbeef");
  ART(Art::Verbinde, b);
  b = z("verbinde");
  ART(Art::Verbinde, b);
  TEST_ASSERT_EQUAL_STRING("", b.name);
  ART(Art::Trenne, z("TRENNE"));
  ART(Art::Trenne, z("unlink"));
  b = z("Koppeln 0123456789abcdef");
  ART(Art::Koppeln, b);
  TEST_ASSERT_EQUAL_STRING("0123456789abcdef", b.name);
  TEST_ASSERT_EQUAL_STRING("Verbinde", art_name(Art::Verbinde));
  TEST_ASSERT_EQUAL_STRING("Koppeln", art_name(Art::Koppeln));
}

void test_unbekannt() {
  ART(Art::Leer, z("   "));
  ART(Art::Unbekannt, z("hallo wie gehts"));
  ART(Art::Unbekannt, z("..."));
  ART(Art::Unbekannt, z("m bla"));
  ART(Art::Unbekannt, z("SM,,anna,,Betreff,,Text"));  // kein TC2 mehr
  ART(Art::Unbekannt, z("CM"));
}

void test_abstand() {
  TEST_ASSERT_EQUAL_UINT(1, abstand("ana", "anna"));
  TEST_ASSERT_EQUAL_UINT(0, abstand("Anna", "anna"));
  TEST_ASSERT_EQUAL_UINT(1, abstand("mrkt", "markt"));
  TEST_ASSERT_EQUAL_UINT(3, abstand("xyz", "markt"));  // > max -> max+1
  TEST_ASSERT_EQUAL_UINT(2, abstand("tchnk", "technik"));
}

int main() {
  UNITY_BEGIN();
  RUN_TEST(test_mail);
  RUN_TEST(test_mail_liste_lesen);
  RUN_TEST(test_mail_antwort_loeschen);
  RUN_TEST(test_themen);
  RUN_TEST(test_abo_weg);
  RUN_TEST(test_at_regel);
  RUN_TEST(test_allgemein);
  RUN_TEST(test_betreiber);
  RUN_TEST(test_unbekannt);
  RUN_TEST(test_uebersetzer);
  RUN_TEST(test_abstand);
  return UNITY_END();
}
