// Kern-Test dyndns: Anfragen je Dienst, Basic-Auth, Kodierung, Antworten, Planer (Wartezeiten wie No-IP DUC).
#include <string.h>
#include <unity.h>

#include <bcon/dyndns.h>

using namespace bcon::dyndns;

void setUp() {}
void tearDown() {}

static Zugang zugang(Dienst d, const char* name, const char* user, const char* geheim, const char* url = "") {
  Zugang z;
  z.dienst = d;
  strcpy(z.name, name);
  strcpy(z.benutzer, user);
  strcpy(z.geheim, geheim);
  strcpy(z.url, url);
  return z;
}
static Adressen adr(const char* v4, const char* v6) {
  Adressen a;
  strcpy(a.v4, v4);
  strcpy(a.v6, v6);
  return a;
}

void test_desec() {
  Anfrage q;
  Zugang z = zugang(Dienst::Desec, "bcon-xyz.dedyn.io", "", "geheimtoken");
  TEST_ASSERT_TRUE(anfrage_bauen(z, adr("auto", "2001:db8::1"), q));
  TEST_ASSERT_TRUE(q.tls);
  TEST_ASSERT_EQUAL_STRING("update.dedyn.io", q.host);
  TEST_ASSERT_EQUAL(443, q.port);
  TEST_ASSERT_EQUAL_STRING("/?hostname=bcon-xyz.dedyn.io&myipv6=2001:db8::1", q.ziel);
  // Basic base64("bcon-xyz.dedyn.io:geheimtoken")
  TEST_ASSERT_EQUAL_STRING("Basic YmNvbi14eXouZGVkeW4uaW86Z2VoZWltdG9rZW4=", q.auth);
  // nur v6, v4 nicht melden -> preserve
  TEST_ASSERT_TRUE(anfrage_bauen(z, adr("", "2a02::1"), q));
  TEST_ASSERT_EQUAL_STRING("/?hostname=bcon-xyz.dedyn.io&myipv4=preserve&myipv6=2a02::1", q.ziel);
  // nur v4
  TEST_ASSERT_TRUE(anfrage_bauen(z, adr("95.114.1.2", ""), q));
  TEST_ASSERT_EQUAL_STRING("/?hostname=bcon-xyz.dedyn.io&myipv4=95.114.1.2&myipv6=preserve", q.ziel);
}

void test_noip() {
  Anfrage q;
  Zugang z = zugang(Dienst::NoIp, "bcon.ddns.net", "nutzer:gruppe", "pw");
  TEST_ASSERT_TRUE(anfrage_bauen(z, adr("1.2.3.4", "2001:db8::1"), q));
  TEST_ASSERT_EQUAL_STRING("dynupdate.no-ip.com", q.host);
  TEST_ASSERT_EQUAL_STRING("/nic/update?hostname=bcon.ddns.net&myip=1.2.3.4&myipv6=2001:db8::1", q.ziel);
  // ':' im Benutzer als %3A (wie No-IP DUC): base64("nutzer%3Agruppe:pw")
  TEST_ASSERT_EQUAL_STRING("Basic bnV0emVyJTNBZ3J1cHBlOnB3", q.auth);
  // v4 auto: myip weglassen
  TEST_ASSERT_TRUE(anfrage_bauen(z, adr("auto", ""), q));
  TEST_ASSERT_EQUAL_STRING("/nic/update?hostname=bcon.ddns.net", q.ziel);
  // ohne Passwort: unvollstaendig
  Zugang leer = zugang(Dienst::NoIp, "bcon.ddns.net", "nutzer", "");
  TEST_ASSERT_FALSE(anfrage_bauen(leer, adr("1.2.3.4", ""), q));
}

void test_duckdns_dynv6() {
  Anfrage q;
  TEST_ASSERT_TRUE(anfrage_bauen(zugang(Dienst::DuckDns, "bconxyz", "", "t-1"), adr("auto", "2001:db8::2"), q));
  TEST_ASSERT_EQUAL_STRING("www.duckdns.org", q.host);
  TEST_ASSERT_EQUAL_STRING("/update?domains=bconxyz&token=t-1&ip=&ipv6=2001:db8::2", q.ziel);
  TEST_ASSERT_EQUAL_STRING("", q.auth);
  TEST_ASSERT_TRUE(anfrage_bauen(zugang(Dienst::Dynv6, "bcon.dynv6.net", "", "tok"), adr("auto", "2001:db8::3"), q));
  TEST_ASSERT_EQUAL_STRING("dynv6.com", q.host);
  TEST_ASSERT_EQUAL_STRING("/api/update?hostname=bcon.dynv6.net&token=tok&ipv4=auto&ipv6=2001:db8::3", q.ziel);
}

void test_eigener_server_und_kodierung() {
  Anfrage q;
  Zugang z = zugang(Dienst::Eigen, "haus.example.org", "u", "p&q", "http://192.0.2.47:8080/nic/update");
  TEST_ASSERT_TRUE(anfrage_bauen(z, adr("10.0.0.1", ""), q));
  TEST_ASSERT_FALSE(q.tls);
  TEST_ASSERT_EQUAL_STRING("192.0.2.47", q.host);
  TEST_ASSERT_EQUAL(8080, q.port);
  TEST_ASSERT_EQUAL_STRING("/nic/update?hostname=haus.example.org&myip=10.0.0.1", q.ziel);
  // Token mit Sonderzeichen in der Query wird kodiert (DuckDNS)
  TEST_ASSERT_TRUE(anfrage_bauen(zugang(Dienst::DuckDns, "x", "", "a b&c"), adr("auto", ""), q));
  TEST_ASSERT_EQUAL_STRING("/update?domains=x&token=a%20b%26c&ip=", q.ziel);
  // eigener Server ohne Pfad: Standardpfad; ohne Schema: ungueltig
  TEST_ASSERT_TRUE(anfrage_bauen(zugang(Dienst::Eigen, "h", "", "", "https://dyn.example.org"), adr("auto", ""), q));
  TEST_ASSERT_EQUAL_STRING("/nic/update?hostname=h", q.ziel);
  TEST_ASSERT_FALSE(anfrage_bauen(zugang(Dienst::Eigen, "h", "", "", "dyn.example.org"), adr("auto", ""), q));
}

void test_ungueltige_eingaben() {
  Anfrage q;
  Zugang z = zugang(Dienst::Desec, "bcon.dedyn.io", "", "t");
  TEST_ASSERT_FALSE(anfrage_bauen(zugang(Dienst::Desec, "bcon dedyn.io", "", "t"), adr("auto", ""), q));
  TEST_ASSERT_FALSE(anfrage_bauen(zugang(Dienst::Desec, "x&hostname=y", "", "t"), adr("auto", ""), q));
  TEST_ASSERT_FALSE(anfrage_bauen(z, adr("", ""), q));             // nichts zu melden
  TEST_ASSERT_FALSE(anfrage_bauen(z, adr("1.2.3", ""), q));        // v4 unvollstaendig
  TEST_ASSERT_FALSE(anfrage_bauen(z, adr("1.2.3.400", ""), q));    // v4 > 255
  TEST_ASSERT_FALSE(anfrage_bauen(z, adr("", "2001:db8::1&x=1"), q));  // v6 mit Fremdzeichen
}

void test_antworten() {
  TEST_ASSERT_EQUAL(Ergebnis::Geaendert, antwort_lesen(Dienst::Desec, 200, "good 1.2.3.4\n"));
  TEST_ASSERT_EQUAL(Ergebnis::Unveraendert, antwort_lesen(Dienst::NoIp, 200, "nochg 1.2.3.4"));
  TEST_ASSERT_EQUAL(Ergebnis::AnmeldungFalsch, antwort_lesen(Dienst::NoIp, 200, "badauth"));
  TEST_ASSERT_EQUAL(Ergebnis::AnmeldungFalsch, antwort_lesen(Dienst::Desec, 401, ""));
  TEST_ASSERT_EQUAL(Ergebnis::NameUnbekannt, antwort_lesen(Dienst::NoIp, 200, "nohost"));
  TEST_ASSERT_EQUAL(Ergebnis::Gesperrt, antwort_lesen(Dienst::NoIp, 200, "abuse"));
  TEST_ASSERT_EQUAL(Ergebnis::Gesperrt, antwort_lesen(Dienst::NoIp, 200, "!donator"));
  TEST_ASSERT_EQUAL(Ergebnis::Stoerung, antwort_lesen(Dienst::NoIp, 200, "911"));
  TEST_ASSERT_EQUAL(Ergebnis::Stoerung, antwort_lesen(Dienst::Desec, 503, ""));
  TEST_ASSERT_EQUAL(Ergebnis::Stoerung, antwort_lesen(Dienst::Desec, 429, "Throttled"));
  TEST_ASSERT_EQUAL(Ergebnis::Geaendert, antwort_lesen(Dienst::DuckDns, 200, "OK"));
  TEST_ASSERT_EQUAL(Ergebnis::AnmeldungFalsch, antwort_lesen(Dienst::DuckDns, 200, "KO"));
  TEST_ASSERT_EQUAL(Ergebnis::Unveraendert, antwort_lesen(Dienst::Dynv6, 200, "addresses unchanged"));
  TEST_ASSERT_EQUAL(Ergebnis::Unbekannt, antwort_lesen(Dienst::Desec, 200, "<html>"));
  TEST_ASSERT_TRUE(dauerhaft(Ergebnis::Gesperrt));
  TEST_ASSERT_FALSE(dauerhaft(Ergebnis::Stoerung));
}

void test_planer() {
  Planer p(300, 86400, 1800);
  Adressen a = adr("auto", "2001:db8::1");
  TEST_ASSERT_TRUE(p.faellig(1000, a));  // noch nie gemeldet
  p.ergebnis(1000, Ergebnis::Geaendert, a);
  TEST_ASSERT_FALSE(p.faellig(1100, a));  // unveraendert
  TEST_ASSERT_TRUE(p.faellig(1100, adr("auto", "2001:db8::2")));  // neue IPv6
  TEST_ASSERT_TRUE(p.faellig(1000 + 1800, a));  // v4 auto: Auffrischung nach 30 min
  // Stoerung: Zuschlag je Fehlversuch wie No-IP DUC: 1. +0, 2. +300, 3. +600, 4. +3600, ab 5. +86400
  // (jeweils zusaetzlich zum Pruefabstand von 300 s)
  Adressen b = adr("", "2001:db8::9");
  uint32_t t = 5000;
  const uint32_t erwartet[] = {300, 600, 900, 3900, 86700, 86700};
  for (int i = 0; i < 6; ++i) {
    p.ergebnis(t, Ergebnis::Stoerung, b);
    TEST_ASSERT_FALSE(p.faellig(t + erwartet[i] - 1, b));
    TEST_ASSERT_TRUE(p.faellig(t + erwartet[i], b));
    t += erwartet[i];
  }
  p.ergebnis(t, Ergebnis::Unveraendert, b);
  TEST_ASSERT_EQUAL(0, p.versuche());
  // dauerhafter Fehler: nie wieder, bis zuruecksetzen
  p.ergebnis(t, Ergebnis::AnmeldungFalsch, b);
  TEST_ASSERT_TRUE(p.gestoppt());
  TEST_ASSERT_FALSE(p.faellig(t + 10 * 86400, adr("", "2001:db8::a")));
  p.zuruecksetzen();
  TEST_ASSERT_TRUE(p.faellig(t + 1, b));
  // ohne Adressen nie faellig
  TEST_ASSERT_FALSE(p.faellig(t + 1, adr("", "")));
}

int main() {
  UNITY_BEGIN();
  RUN_TEST(test_desec);
  RUN_TEST(test_noip);
  RUN_TEST(test_duckdns_dynv6);
  RUN_TEST(test_eigener_server_und_kodierung);
  RUN_TEST(test_ungueltige_eingaben);
  RUN_TEST(test_antworten);
  RUN_TEST(test_planer);
  return UNITY_END();
}
