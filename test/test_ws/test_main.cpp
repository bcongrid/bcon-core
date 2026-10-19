// Kern-Test ws: SHA-1 (FIPS 180-2 Beispiele), Sec-WebSocket-Accept (RFC 6455 §1.3), Rahmen lesen/bauen
// (RFC 6455 §5.7 Beispiele), Upgrade-Anfrage zerlegen, ungueltige Rahmen.
#include <stdio.h>
#include <string.h>
#include <unity.h>

#include <bcon/netz/ws.h>

using namespace bcon;

void setUp() {}
void tearDown() {}

static void hex(const uint8_t* p, size_t n, char* out) {
  for (size_t i = 0; i < n; ++i) sprintf(out + 2 * i, "%02x", p[i]);
}

void test_sha1() {
  uint8_t h[20];
  char s[41];
  sha1("abc", 3, h);
  hex(h, 20, s);
  TEST_ASSERT_EQUAL_STRING("a9993e364706816aba3e25717850c26c9cd0d89d", s);
  const char* m = "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq";  // 56 Byte: zwei Bloecke
  sha1(m, strlen(m), h);
  hex(h, 20, s);
  TEST_ASSERT_EQUAL_STRING("84983e441c3bd26ebaae4aa1f95129e5e54670f1", s);
  sha1("", 0, h);
  hex(h, 20, s);
  TEST_ASSERT_EQUAL_STRING("da39a3ee5e6b4b0d3255bfef95601890afd80709", s);
  static char mio[1000001];
  memset(mio, 'a', 1000000);
  sha1(mio, 1000000, h);
  hex(h, 20, s);
  TEST_ASSERT_EQUAL_STRING("34aa973cd4c4daa4f61eeb2bdbad27316534016f", s);
}

void test_accept() {
  char a[29];
  TEST_ASSERT_TRUE(ws::accept_wert("dGhlIHNhbXBsZSBub25jZQ==", a));
  TEST_ASSERT_EQUAL_STRING("s3pPLMBiTxaQ9kYGzzhZRbK+xOo=", a);
}

void test_rahmen_rfc_beispiele() {
  ws::Rahmen r;
  // unmaskiert "Hello"
  const uint8_t a[] = {0x81, 0x05, 0x48, 0x65, 0x6c, 0x6c, 0x6f};
  TEST_ASSERT_EQUAL(1, ws::kopf_lesen(a, sizeof a, r));
  TEST_ASSERT_TRUE(r.fin);
  TEST_ASSERT_EQUAL(ws::kText, r.op);
  TEST_ASSERT_EQUAL(5, (int)r.laenge);
  TEST_ASSERT_EQUAL(2, (int)r.kopf);
  // maskiert "Hello"
  uint8_t b[] = {0x81, 0x85, 0x37, 0xfa, 0x21, 0x3d, 0x7f, 0x9f, 0x4d, 0x51, 0x58};
  TEST_ASSERT_EQUAL(1, ws::kopf_lesen(b, sizeof b, r));
  TEST_ASSERT_TRUE(r.maskiert);
  TEST_ASSERT_EQUAL(6, (int)r.kopf);
  ws::entmaskieren(b + r.kopf, 5, r.maske);
  TEST_ASSERT_EQUAL_MEMORY("Hello", b + 6, 5);
  // stueckweise entmaskieren ergibt dasselbe
  uint8_t c[] = {0x7f, 0x9f, 0x4d, 0x51, 0x58};
  ws::entmaskieren(c, 2, r.maske, 0);
  ws::entmaskieren(c + 2, 3, r.maske, 2);
  TEST_ASSERT_EQUAL_MEMORY("Hello", c, 5);
  // 256 Byte binaer (16-Bit-Laenge) und 64 KiB (64-Bit-Laenge)
  const uint8_t d[] = {0x82, 0x7E, 0x01, 0x00};
  TEST_ASSERT_EQUAL(1, ws::kopf_lesen(d, sizeof d, r));
  TEST_ASSERT_EQUAL(256, (int)r.laenge);
  const uint8_t e[] = {0x82, 0x7F, 0, 0, 0, 0, 0, 1, 0, 0};
  TEST_ASSERT_EQUAL(1, ws::kopf_lesen(e, sizeof e, r));
  TEST_ASSERT_EQUAL(65536, (int)r.laenge);
  // Ping "Hello" (unmaskiert)
  const uint8_t f[] = {0x89, 0x05};
  TEST_ASSERT_EQUAL(1, ws::kopf_lesen(f, sizeof f, r));
  TEST_ASSERT_EQUAL(ws::kPing, r.op);
}

void test_rahmen_unvollstaendig_und_ungueltig() {
  ws::Rahmen r;
  const uint8_t a[] = {0x81};
  TEST_ASSERT_EQUAL(0, ws::kopf_lesen(a, 1, r));
  const uint8_t b[] = {0x82, 0x7E, 0x01};
  TEST_ASSERT_EQUAL(0, ws::kopf_lesen(b, sizeof b, r));
  const uint8_t c[] = {0x81, 0x85, 0x37, 0xfa};
  TEST_ASSERT_EQUAL(0, ws::kopf_lesen(c, sizeof c, r));
  const uint8_t rsv[] = {0xC1, 0x00};
  TEST_ASSERT_EQUAL(-1, ws::kopf_lesen(rsv, 2, r));
  const uint8_t op[] = {0x83, 0x00};
  TEST_ASSERT_EQUAL(-1, ws::kopf_lesen(op, 2, r));
  const uint8_t ping_lang[] = {0x89, 0x7E, 0x00, 0x80};
  TEST_ASSERT_EQUAL(-1, ws::kopf_lesen(ping_lang, sizeof ping_lang, r));
  const uint8_t ping_frag[] = {0x09, 0x00};
  TEST_ASSERT_EQUAL(-1, ws::kopf_lesen(ping_frag, 2, r));
  const uint8_t riesig[] = {0x82, 0x7F, 0x80, 0, 0, 0, 0, 0, 0, 0};
  TEST_ASSERT_EQUAL(-1, ws::kopf_lesen(riesig, sizeof riesig, r));
}

void test_kopf_bauen() {
  uint8_t k[10];
  TEST_ASSERT_EQUAL(2, (int)ws::kopf_bauen(k, ws::kText, 5));
  TEST_ASSERT_EQUAL_HEX8(0x81, k[0]);
  TEST_ASSERT_EQUAL_HEX8(0x05, k[1]);
  TEST_ASSERT_EQUAL(4, (int)ws::kopf_bauen(k, ws::kBinaer, 256));
  TEST_ASSERT_EQUAL_HEX8(0x7E, k[1]);
  TEST_ASSERT_EQUAL_HEX8(0x01, k[2]);
  TEST_ASSERT_EQUAL_HEX8(0x00, k[3]);
  TEST_ASSERT_EQUAL(10, (int)ws::kopf_bauen(k, ws::kBinaer, 65536));
  TEST_ASSERT_EQUAL_HEX8(0x7F, k[1]);
  TEST_ASSERT_EQUAL_HEX8(0x01, k[7]);
  ws::Rahmen r;
  TEST_ASSERT_EQUAL(1, ws::kopf_lesen(k, 10, r));  // Gegenprobe
  TEST_ASSERT_EQUAL(65536, (int)r.laenge);
  TEST_ASSERT_FALSE(r.maskiert);
}

void test_anfrage() {
  const char* q =
      "GET /chat?x=1 HTTP/1.1\r\nHost: server.example.com\r\nUpgrade: websocket\r\nConnection: keep-alive, Upgrade\r\n"
      "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nOrigin: https://bcongrid.codeberg.page\r\n"
      "Sec-WebSocket-Version: 13\r\n\r\nRESTDATEN";
  ws::Anfrage a;
  TEST_ASSERT_EQUAL((int)(strstr(q, "RESTDATEN") - q), (int)ws::kopf_ende(q, strlen(q)));
  TEST_ASSERT_TRUE(ws::anfrage_lesen(q, strlen(q), a));
  TEST_ASSERT_TRUE(a.upgrade);
  TEST_ASSERT_EQUAL_STRING("GET", a.methode);
  TEST_ASSERT_EQUAL_STRING("/chat", a.pfad);
  TEST_ASSERT_EQUAL_STRING("dGhlIHNhbXBsZSBub25jZQ==", a.key);
  TEST_ASSERT_EQUAL_STRING("server.example.com", a.host);
  TEST_ASSERT_EQUAL_STRING("https://bcongrid.codeberg.page", a.origin);
  // normales GET, kein Upgrade
  const char* g = "GET /index.html HTTP/1.1\r\nHost: x\r\n\r\n";
  TEST_ASSERT_TRUE(ws::anfrage_lesen(g, strlen(g), a));
  TEST_ASSERT_FALSE(a.upgrade);
  TEST_ASSERT_EQUAL_STRING("/index.html", a.pfad);
  TEST_ASSERT_FALSE(a.will_nostr);
  TEST_ASSERT_FALSE(a.will_html);
  // Accept: NIP-11 (Nostr-Client) und Browser unterscheiden
  const char* n11 = "GET / HTTP/1.1\r\nHost: x\r\nAccept: Application/Nostr+JSON\r\n\r\n";
  TEST_ASSERT_TRUE(ws::anfrage_lesen(n11, strlen(n11), a));
  TEST_ASSERT_TRUE(a.will_nostr);
  TEST_ASSERT_FALSE(a.will_html);
  const char* br = "GET / HTTP/1.1\r\nHost: x\r\naccept: text/html,application/xhtml+xml;q=0.9,*/*;q=0.8\r\n\r\n";
  TEST_ASSERT_TRUE(ws::anfrage_lesen(br, strlen(br), a));
  TEST_ASSERT_FALSE(a.will_nostr);
  TEST_ASSERT_TRUE(a.will_html);
  // Upgrade ohne Version 13 -> kein Upgrade
  const char* v = "GET / HTTP/1.1\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: abc\r\n\r\n";
  TEST_ASSERT_TRUE(ws::anfrage_lesen(v, strlen(v), a));
  TEST_ASSERT_FALSE(a.upgrade);
  // unvollstaendig und kaputt
  TEST_ASSERT_FALSE(ws::anfrage_lesen("GET / HTTP/1.1\r\nHost: x\r\n", 26, a));
  const char* k = "GET kaputt HTTP/1.1\r\n\r\n";
  TEST_ASSERT_FALSE(ws::anfrage_lesen(k, strlen(k), a));
  const char* z = "GET / HTTP/1.1\r\nKeinDoppelpunkt\r\n\r\n";
  TEST_ASSERT_FALSE(ws::anfrage_lesen(z, strlen(z), a));
}

void test_herkunft_eigen() {
  ws::Anfrage a;
  snprintf(a.host, sizeof a.host, "192.0.2.101");
  TEST_ASSERT_TRUE(ws::herkunft_eigen(a, false));  // ohne Origin: Werkzeug
  snprintf(a.origin, sizeof a.origin, "http://192.0.2.101");
  TEST_ASSERT_TRUE(ws::herkunft_eigen(a, false));
  TEST_ASSERT_FALSE(ws::herkunft_eigen(a, true));  // Schema muss passen
  snprintf(a.origin, sizeof a.origin, "http://192.0.2.10");
  TEST_ASSERT_FALSE(ws::herkunft_eigen(a, false));
  snprintf(a.origin, sizeof a.origin, "http://192.0.2.1011");
  TEST_ASSERT_FALSE(ws::herkunft_eigen(a, false));
  snprintf(a.origin, sizeof a.origin, "https://boese.example");
  TEST_ASSERT_FALSE(ws::herkunft_eigen(a, true));
  snprintf(a.origin, sizeof a.origin, "null");
  TEST_ASSERT_FALSE(ws::herkunft_eigen(a, false));
  snprintf(a.host, sizeof a.host, "[2001:DB8::1]");
  snprintf(a.origin, sizeof a.origin, "https://[2001:db8::1]");
  TEST_ASSERT_TRUE(ws::herkunft_eigen(a, true));
  a.host[0] = 0;
  TEST_ASSERT_FALSE(ws::herkunft_eigen(a, true));  // Origin ohne Host: ablehnen
}


void test_url() {
  ws::Url u;
  TEST_ASSERT_TRUE(ws::url_zerlegen("wss://relay.example.org/", u));
  TEST_ASSERT_TRUE(u.tls);
  TEST_ASSERT_EQUAL_STRING("relay.example.org", u.host);
  TEST_ASSERT_EQUAL_STRING("relay.example.org", u.host_kopf);
  TEST_ASSERT_EQUAL(443, u.port);
  TEST_ASSERT_EQUAL_STRING("/", u.pfad);
  TEST_ASSERT_TRUE(ws::url_zerlegen("ws://192.0.2.121", u));
  TEST_ASSERT_FALSE(u.tls);
  TEST_ASSERT_EQUAL(80, u.port);
  TEST_ASSERT_EQUAL_STRING("/", u.pfad);
  TEST_ASSERT_TRUE(ws::url_zerlegen("ws://host:7777/b?x=1", u));
  TEST_ASSERT_EQUAL_STRING("host", u.host);
  TEST_ASSERT_EQUAL_STRING("host:7777", u.host_kopf);
  TEST_ASSERT_EQUAL(7777, u.port);
  TEST_ASSERT_EQUAL_STRING("/b?x=1", u.pfad);
  TEST_ASSERT_TRUE(ws::url_zerlegen("wss://[2001:db8::1]/", u));
  TEST_ASSERT_EQUAL_STRING("2001:db8::1", u.host);
  TEST_ASSERT_EQUAL_STRING("[2001:db8::1]", u.host_kopf);
  TEST_ASSERT_EQUAL(443, u.port);
  TEST_ASSERT_TRUE(ws::url_zerlegen("wss://[::1]:8443/b", u));
  TEST_ASSERT_EQUAL_STRING("::1", u.host);
  TEST_ASSERT_EQUAL_STRING("[::1]:8443", u.host_kopf);
  TEST_ASSERT_EQUAL(8443, u.port);
  TEST_ASSERT_EQUAL_STRING("/b", u.pfad);
  TEST_ASSERT_FALSE(ws::url_zerlegen("http://host/", u));
  TEST_ASSERT_FALSE(ws::url_zerlegen("ws://", u));
  TEST_ASSERT_FALSE(ws::url_zerlegen("ws://[::1/", u));       // Klammer offen
  TEST_ASSERT_FALSE(ws::url_zerlegen("ws://host:abc/", u));   // Port keine Zahl
  TEST_ASSERT_FALSE(ws::url_zerlegen("ws://host:70000/", u)); // Port zu gross
  TEST_ASSERT_FALSE(ws::url_zerlegen("ws://host:/", u));      // Port leer
}

int main() {
  UNITY_BEGIN();
  RUN_TEST(test_sha1);
  RUN_TEST(test_accept);
  RUN_TEST(test_rahmen_rfc_beispiele);
  RUN_TEST(test_rahmen_unvollstaendig_und_ungueltig);
  RUN_TEST(test_kopf_bauen);
  RUN_TEST(test_anfrage);
  RUN_TEST(test_herkunft_eigen);
  RUN_TEST(test_url);
  return UNITY_END();
}
