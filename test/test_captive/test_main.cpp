// Kern-Test captive: Pruefadressen, Zeitfenster je Client, fremder Host, Ringpuffer, RFC-8908-JSON.
#include <string.h>
#include <unity.h>

#include <bcon/wlan/captive.h>

using namespace bcon::captive;

void setUp() {}
void tearDown() {}

static const char* kIp = "192.168.4.1";

static Antwort frage(const char* pfad, const char* host, uint32_t ip, uint32_t t, Fenster& f) {
  return entscheide(pfad, host, kIp, "bcon.local", ip, t, f);
}

void test_pruefadressen_im_fenster_portal() {
  const char* pfade[] = {"/generate_204",  "/gen_204",  "/hotspot-detect.html", "/library/test/success.html",
                         "/connecttest.txt", "/ncsi.txt", "/success.txt"};
  uint32_t ip = 0x0A04A8C0;
  for (const char* p : pfade) {
    Fenster f;
    Antwort a = frage(p, "connectivitycheck.gstatic.com", ip, 1000, f);
    TEST_ASSERT_EQUAL_MESSAGE(static_cast<int>(Art::kPortal), static_cast<int>(a.art), p);
    TEST_ASSERT_EQUAL(302, a.code);
  }
}

void test_pruefadressen_nach_fenster_erfolg() {
  struct {
    const char* pfad;
    int code;
    const char* typ;
    const char* text;
  } soll[] = {
      {"/generate_204", 204, "text/plain", ""},
      {"/gen_204", 204, "text/plain", ""},
      {"/hotspot-detect.html", 200, "text/html", "<HTML><HEAD><TITLE>Success</TITLE></HEAD><BODY>Success</BODY></HTML>"},
      {"/library/test/success.html", 200, "text/html",
       "<HTML><HEAD><TITLE>Success</TITLE></HEAD><BODY>Success</BODY></HTML>"},
      {"/connecttest.txt", 200, "text/plain", "Microsoft Connect Test"},
      {"/ncsi.txt", 200, "text/plain", "Microsoft NCSI"},
      {"/success.txt", 200, "text/plain", "success"},
  };
  for (auto& s : soll) {
    Fenster f;
    frage(s.pfad, "x", 7, 100, f);                           // erster Kontakt -> Portal
    Antwort a = frage(s.pfad, "x", 7, 100 + kFensterStandard, f);  // Fenster vorbei
    TEST_ASSERT_EQUAL_MESSAGE(static_cast<int>(Art::kErfolg), static_cast<int>(a.art), s.pfad);
    TEST_ASSERT_EQUAL(s.code, a.code);
    TEST_ASSERT_EQUAL_STRING(s.typ, a.typ);
    TEST_ASSERT_EQUAL_STRING(s.text, a.text);
  }
}

void test_fenster_grenze() {
  Fenster f(5000);
  TEST_ASSERT_TRUE(f.portal(1, 10));
  TEST_ASSERT_TRUE(f.portal(1, 5009));   // 4999 ms: noch im Fenster
  TEST_ASSERT_FALSE(f.portal(1, 5010));  // genau 5000 ms: vorbei
  TEST_ASSERT_FALSE(f.portal(1, 900000));
  TEST_ASSERT_TRUE(f.im_fenster(2, 0) == false);  // unbekannt, wird nicht gemerkt
  TEST_ASSERT_EQUAL(1, f.anzahl());
  // Ueberlauf von millis(): erster Kontakt kurz vor 2^32
  Fenster g(5000);
  TEST_ASSERT_TRUE(g.portal(9, 0xFFFFF000u));
  TEST_ASSERT_TRUE(g.portal(9, 0x00000100u));   // 4352 ms spaeter
  TEST_ASSERT_FALSE(g.portal(9, 0x00001000u));  // 8192 ms spaeter
  // Fenster 0: nie Portal nach dem ersten Kontakt (auch der erste ist Portal: neu gemerkt)
  Fenster h(0);
  TEST_ASSERT_TRUE(h.portal(3, 1));
  TEST_ASSERT_FALSE(h.portal(3, 1));
}

void test_query_wird_ignoriert() {
  Fenster f;
  TEST_ASSERT_EQUAL(static_cast<int>(Art::kPortal), static_cast<int>(frage("/generate_204?x=1", "a", 1, 0, f).art));
  TEST_ASSERT_TRUE(pruefadresse("/ncsi.txt#x"));
  TEST_ASSERT_FALSE(pruefadresse("/ncsi.txtx"));
  TEST_ASSERT_FALSE(pruefadresse("/generate_20"));
  TEST_ASSERT_FALSE(pruefadresse("generate_204"));
  TEST_ASSERT_FALSE(pruefadresse(""));
  TEST_ASSERT_FALSE(pruefadresse(nullptr));
}

void test_unbekannte_pfade_eigener_host() {
  Fenster f;
  const char* hosts[] = {"192.168.4.1", "192.168.4.1:80", "BCON.local", "bcon.local:8080", "", nullptr};
  for (const char* h : hosts) {
    Antwort a = frage("/api/status", h, 5, 0, f);
    TEST_ASSERT_EQUAL(static_cast<int>(Art::kNormal), static_cast<int>(a.art));
    a = frage("/", h, 5, 0, f);
    TEST_ASSERT_EQUAL(static_cast<int>(Art::kNormal), static_cast<int>(a.art));
  }
  TEST_ASSERT_EQUAL(0, f.anzahl());  // eigene Seite merkt keinen Client
  TEST_ASSERT_EQUAL(static_cast<int>(Art::kNormal), static_cast<int>(frage(nullptr, kIp, 5, 0, f).art));
}

void test_fremder_host_umleitung() {
  Fenster f;
  // Aehnliche, aber fremde Hosts duerfen nicht als eigene durchgehen.
  const char* fremd[] = {"example.com", "192.168.4.10", "192.168.4.1.evil", "192.168.4", "bcon.localx"};
  uint32_t ip = 100;
  for (const char* h : fremd) {
    Antwort a = frage("/irgendwas", h, ip, 0, f);
    TEST_ASSERT_EQUAL_MESSAGE(static_cast<int>(Art::kPortal), static_cast<int>(a.art), h);
    a = frage("/irgendwas", h, ip, kFensterStandard + 1, f);
    TEST_ASSERT_EQUAL_MESSAGE(static_cast<int>(Art::kErfolg), static_cast<int>(a.art), h);
    TEST_ASSERT_EQUAL(204, a.code);
    TEST_ASSERT_EQUAL_STRING("", a.text);
    ++ip;
  }
  // ohne eigen_name: "bcon.local" ist fremd
  Fenster g;
  Antwort a = entscheide("/", "bcon.local", kIp, nullptr, 1, 0, g);
  TEST_ASSERT_EQUAL(static_cast<int>(Art::kPortal), static_cast<int>(a.art));
}

void test_viele_clients_ringpuffer() {
  Fenster f(1000);
  // erster Client zur Zeit 0, dann 16 weitere -> der erste faellt heraus
  TEST_ASSERT_TRUE(f.portal(1, 0));
  TEST_ASSERT_FALSE(f.portal(1, 2000));  // bekannt, Fenster vorbei
  for (uint32_t i = 2; i < 2 + kMaxClients; ++i) TEST_ASSERT_TRUE(f.portal(i, 2000));
  TEST_ASSERT_EQUAL(kMaxClients, f.anzahl());
  TEST_ASSERT_TRUE(f.portal(1, 2500));  // vergessen -> wieder Portal (harmlos)
  TEST_ASSERT_EQUAL(kMaxClients, f.anzahl());
  // die anderen sind (bis auf den aeltesten, der fuer Client 1 weichen musste) noch bekannt
  TEST_ASSERT_FALSE(f.portal(5, 3500));
  TEST_ASSERT_FALSE(f.portal(1 + kMaxClients, 3500));
  // 1000 Clients ueberstehen ohne Speicherfehler (ASan)
  for (uint32_t i = 0; i < 1000; ++i) f.portal(0x10000 + i, i);
  TEST_ASSERT_EQUAL(kMaxClients, f.anzahl());
  f.leeren();
  TEST_ASSERT_EQUAL(0, f.anzahl());
}

void test_rfc8908() {
  Fenster f;
  Antwort a = frage("/.well-known/captive-portal", kIp, 3, 0, f);
  TEST_ASSERT_EQUAL(static_cast<int>(Art::kApi), static_cast<int>(a.art));
  TEST_ASSERT_EQUAL_STRING("application/captive+json", a.typ);
  TEST_ASSERT_TRUE(a.captive);
  a = frage("/.well-known/captive-portal", kIp, 3, kFensterStandard, f);
  TEST_ASSERT_FALSE(a.captive);
  char o[96];
  TEST_ASSERT_EQUAL(56, rfc8908("http://192.168.4.1/", true, o, sizeof o));
  TEST_ASSERT_EQUAL(strlen(o), 56);
  TEST_ASSERT_EQUAL_STRING("{\"captive\":true,\"user-portal-url\":\"http://192.168.4.1/\"}", o);
  TEST_ASSERT_TRUE(rfc8908(nullptr, false, o, sizeof o) > 0);
  TEST_ASSERT_EQUAL_STRING("{\"captive\":false}", o);
  TEST_ASSERT_EQUAL(0, rfc8908("http://x/\"", true, o, sizeof o));  // kein JSON-Einschleusen
  TEST_ASSERT_EQUAL_STRING("", o);
  TEST_ASSERT_EQUAL(0, rfc8908("http://192.168.4.1/", true, o, 20));  // Puffer zu klein
  TEST_ASSERT_EQUAL_STRING("", o);
}

int main() {
  UNITY_BEGIN();
  RUN_TEST(test_pruefadressen_im_fenster_portal);
  RUN_TEST(test_pruefadressen_nach_fenster_erfolg);
  RUN_TEST(test_fenster_grenze);
  RUN_TEST(test_query_wird_ignoriert);
  RUN_TEST(test_unbekannte_pfade_eigener_host);
  RUN_TEST(test_fremder_host_umleitung);
  RUN_TEST(test_viele_clients_ringpuffer);
  RUN_TEST(test_rfc8908);
  return UNITY_END();
}
