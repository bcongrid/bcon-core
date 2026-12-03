// Kern-Test nostr/relay_kunde (03.12.2026): Zerlegen von Relay-Nachrichten (auch mit Leerraum wie Python-Relays,
// Escapes, fehlerhafte Formen), Einordnung nach NIP-01, REQ bauen, Wartezeit. Der Geraeteteil wird mit TypoRF am S3
// gegen die Relay-Attrappe und oeffentliche Relays geprueft.
#include <string.h>

#include <bcon/nostr/nostr_event.h>
#include <bcon/nostr/relay_kunde.h>
#include <unity.h>

using namespace bcon::relay;

void setUp() {}
void tearDown() {}

static bool z(const char* s, Nachricht* m) { return zerlegen(s, strlen(s), m); }

void test_ok() {
  Nachricht m;
  TEST_ASSERT_TRUE(z("[\"OK\",\"ab12\",true,\"\"]", &m));
  TEST_ASSERT_TRUE(m.art == Art::ok);
  TEST_ASSERT_TRUE(m.angenommen);
  TEST_ASSERT_TRUE(m.id.eq("ab12"));
  // mit Leerraum (Python json.dumps) – daran scheiterte TypoRF vorher
  TEST_ASSERT_TRUE(z("[\"OK\", \"ab12\", true, \"\"]", &m));
  TEST_ASSERT_TRUE(m.angenommen);
  TEST_ASSERT_TRUE(z(" [ \"OK\" ,\n\"ab12\" , false , \"blocked: \\\"nein\\\" \\u00e4\" ] ", &m));
  TEST_ASSERT_FALSE(m.angenommen);
  TEST_ASSERT_EQUAL_STRING("blocked: \"nein\" \xC3\xA4", m.meldung);
  // ohne Meldung (aelter, NIP-01 erlaubt es)
  TEST_ASSERT_TRUE(z("[\"OK\",\"x\",true]", &m));
  TEST_ASSERT_EQUAL_STRING("", m.meldung);
  // kein Wahrheitswert -> abgelehnt
  TEST_ASSERT_FALSE(z("[\"OK\",\"x\",\"true\",\"\"]", &m));
  TEST_ASSERT_FALSE(z("[\"OK\",\"x\",1,\"\"]", &m));
}

void test_event_eose_closed_notice_auth() {
  Nachricht m;
  TEST_ASSERT_TRUE(z("[\"EVENT\",\"s1\",{\"id\":\"a\",\"kind\":1}]", &m));
  TEST_ASSERT_TRUE(m.art == Art::event);
  TEST_ASSERT_TRUE(m.sub.eq("s1"));
  TEST_ASSERT_EQUAL(19, (int)m.ereignis.n);
  TEST_ASSERT_EQUAL_CHAR('{', m.ereignis.p[0]);
  TEST_ASSERT_FALSE(z("[\"EVENT\",\"s1\",\"kein Objekt\"]", &m));
  TEST_ASSERT_TRUE(z("[\"EOSE\", \"s1\"]", &m));
  TEST_ASSERT_TRUE(m.art == Art::eose);
  TEST_ASSERT_TRUE(z("[\"CLOSED\",\"s1\",\"auth-required: bitte anmelden\"]", &m));
  TEST_ASSERT_TRUE(m.art == Art::closed);
  TEST_ASSERT_EQUAL_STRING("auth-required: bitte anmelden", m.meldung);
  TEST_ASSERT_TRUE(z("[\"NOTICE\",\"error: zu gross\"]", &m));
  TEST_ASSERT_TRUE(m.art == Art::notice);
  TEST_ASSERT_TRUE(z("[\"AUTH\",\"challenge-123\"]", &m));
  TEST_ASSERT_TRUE(m.art == Art::auth);
  TEST_ASSERT_EQUAL_STRING("challenge-123", m.meldung);
  // fremd oder kaputt
  TEST_ASSERT_FALSE(z("[\"COUNT\",\"s1\",{\"count\":3}]", &m));
  TEST_ASSERT_FALSE(z("{\"OK\":true}", &m));
  TEST_ASSERT_FALSE(z("[\"OK\"", &m));
  TEST_ASSERT_FALSE(z("", &m));
  TEST_ASSERT_FALSE(z("[]", &m));
  // ueberlange Meldung wird gekuerzt, nicht verworfen
  char lang[400];
  strcpy(lang, "[\"NOTICE\",\"");
  for (int i = 0; i < 300; ++i) strcat(lang, "x");
  strcat(lang, "\"]");
  TEST_ASSERT_TRUE(z(lang, &m));
  TEST_ASSERT_EQUAL(95, (int)strlen(m.meldung));
}

void test_einordnen() {
  TEST_ASSERT_TRUE(einordnen(true, "duplicate: egal") == Urteil::kAngenommen);
  TEST_ASSERT_TRUE(einordnen(false, "duplicate: schon da") == Urteil::kSchonDa);
  TEST_ASSERT_TRUE(einordnen(false, "rate-limited: langsam") == Urteil::kSpaeter);
  TEST_ASSERT_TRUE(einordnen(false, "error: intern") == Urteil::kSpaeter);
  TEST_ASSERT_TRUE(einordnen(false, "auth-required: NIP-42") == Urteil::kAnmelden);
  TEST_ASSERT_TRUE(einordnen(false, "invalid: signature") == Urteil::kAbgelehnt);
  TEST_ASSERT_TRUE(einordnen(false, "blocked: deleted") == Urteil::kAbgelehnt);
  TEST_ASSERT_TRUE(einordnen(false, "restricted: whitelist") == Urteil::kAbgelehnt);
  TEST_ASSERT_TRUE(einordnen(false, "pow: 20 bits") == Urteil::kAbgelehnt);
  TEST_ASSERT_TRUE(einordnen(false, "") == Urteil::kAbgelehnt);
  TEST_ASSERT_TRUE(einordnen(false, nullptr) == Urteil::kAbgelehnt);
  TEST_ASSERT_EQUAL_STRING("schon da", urteil_name(Urteil::kSchonDa));
}

void test_req_und_wartezeit() {
  char o[128];
  const char* f[] = {"{\"kinds\":[4270],\"limit\":5}", "{\"kinds\":[30270]}"};
  size_t n = req_bauen("typorf-l", f, 2, o, sizeof o);
  TEST_ASSERT_EQUAL_STRING("[\"REQ\",\"typorf-l\",{\"kinds\":[4270],\"limit\":5},{\"kinds\":[30270]}]", o);
  TEST_ASSERT_EQUAL(strlen(o), n);
  TEST_ASSERT_EQUAL(0, (int)req_bauen("typorf-l", f, 2, o, 20));   // zu klein
  TEST_ASSERT_EQUAL(0, (int)req_bauen("s", f, 2, o, n - 10));
  TEST_ASSERT_EQUAL(0, (int)req_bauen("s", f, 0, nullptr, 10));
  TEST_ASSERT_EQUAL(13, (int)req_bauen("abc", f, 0, o, sizeof o));   // ["REQ","abc"]
  TEST_ASSERT_EQUAL_UINT32(2000u, wartezeit_ms(1, 0));
  TEST_ASSERT_EQUAL_UINT32(6000u, wartezeit_ms(3, 0));
  TEST_ASSERT_EQUAL_UINT32(60000u, wartezeit_ms(99, 0));
  TEST_ASSERT_EQUAL_UINT32(2000u, wartezeit_ms(0, 0));
  TEST_ASSERT_EQUAL_UINT32(120000u, wartezeit_ms(1, 120));
  TEST_ASSERT_EQUAL_UINT32(3600000u, wartezeit_ms(1, 999999));
}

// NIP-42: AUTH-Antwort bauen und wie ein Relay pruefen (Signatur, Art, Tags)
void test_auth() {
  uint8_t sk[32], id[32];
  for (int i = 0; i < 32; ++i) sk[i] = (uint8_t)(i * 7 + 3);
  static char o[1024], tmp[256];
  size_t n = auth_bauen(sk, "wss://relay.example/", "abc\"123", 1796300000, nullptr, o, sizeof o, id);
  TEST_ASSERT_TRUE(n > 0);
  TEST_ASSERT_EQUAL(strlen(o), n);
  TEST_ASSERT_EQUAL_MEMORY("[\"AUTH\",{", o, 9);
  bcon::Slice el[3];
  TEST_ASSERT_EQUAL(2, bcon::json_array(bcon::Slice{o, n}, el, 3));
  TEST_ASSERT_TRUE(el[0].eq("AUTH"));
  bcon::NostrKopf k;
  TEST_ASSERT_TRUE(bcon::nostr_event_pruefen(el[1].p, el[1].n, tmp, sizeof tmp, &k));
  TEST_ASSERT_EQUAL_UINT32(22242u, k.kind);
  TEST_ASSERT_EQUAL_UINT32(1796300000u, k.created_at);
  TEST_ASSERT_EQUAL_MEMORY(id, k.id, 32);
  TEST_ASSERT_NOT_NULL(strstr(o, "[\"relay\",\"wss://relay.example/\"]"));
  TEST_ASSERT_NOT_NULL(strstr(o, "[\"challenge\",\"abc\\\"123\"]"));   // maskiert nach NIP-01
  TEST_ASSERT_EQUAL(0, (int)auth_bauen(sk, "wss://r/", "c", 1, nullptr, o, 100));   // Puffer zu klein
  uint8_t null32[32] = {};
  TEST_ASSERT_EQUAL(0, (int)auth_bauen(null32, "wss://r/", "c", 1, nullptr, o, sizeof o));   // ungueltiger Schluessel
}

int main(int, char**) {
  UNITY_BEGIN();
  RUN_TEST(test_auth);
  RUN_TEST(test_ok);
  RUN_TEST(test_event_eose_closed_notice_auth);
  RUN_TEST(test_einordnen);
  RUN_TEST(test_req_und_wartezeit);
  return UNITY_END();
}
