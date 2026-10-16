// Kern-Test acme: base64url, JWK/Thumbprint (RFC 7638), Key-Authorization, JWS-Rahmen (Erwartung mit Python
// hashlib/base64 erzeugt, Dummy-Signierer), Nutzlasten, Antworten nach RFC 8555 zerlegen, Wartezeiten.
#include <stdio.h>
#include <string.h>
#include <unity.h>

#include <bcon/acme.h>
#include <bcon/sha256.h>

using namespace bcon;

void setUp() {}
void tearDown() {}

static uint8_t X[32], Y[32];
static const char* kJwk =
    "{\"crv\":\"P-256\",\"kty\":\"EC\",\"x\":\"AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8\",\"y\":"
    "\"ICEiIyQlJicoKSorLC0uLzAxMjM0NTY3ODk6Ozw9Pj8\"}";

// Dummy-Signierer: sha256(d) || sha256(sha256(d)) - wie im Python-Erzeuger
static int g_signiert = 0;
static bool dummy(void*, const uint8_t* d, size_t n, uint8_t sig[64]) {
  sha256(d, n, sig);
  sha256(sig, 32, sig + 32);
  ++g_signiert;
  return true;
}
static bool versagt(void*, const uint8_t*, size_t, uint8_t*) { return false; }

void test_b64url() {
  char o[16];
  const char* soll[] = {"Zg", "Zm8", "Zm9v", "Zm9vYg"};
  for (int i = 0; i < 4; ++i) {
    TEST_ASSERT_EQUAL(strlen(soll[i]), acme::b64url(reinterpret_cast<const uint8_t*>("foob"), i + 1, o, sizeof o));
    TEST_ASSERT_EQUAL_STRING(soll[i], o);
  }
  const uint8_t ff[] = {0xfb, 0xff};
  acme::b64url(ff, 2, o, sizeof o);
  TEST_ASSERT_EQUAL_STRING("-_8", o);
  TEST_ASSERT_EQUAL(0, acme::b64url(ff, 2, o, 3));  // 3 Zeichen + 0 passen nicht in 3
  TEST_ASSERT_EQUAL(3, acme::b64url(ff, 2, o, 4));
  TEST_ASSERT_EQUAL(0, acme::b64url(ff, 0, o, sizeof o));
  TEST_ASSERT_EQUAL_STRING("", o);
}

void test_jwk_thumbprint() {
  for (int i = 0; i < 32; ++i) X[i] = uint8_t(i), Y[i] = uint8_t(32 + i);
  char j[160];
  TEST_ASSERT_EQUAL(strlen(kJwk), acme::jwk_p256(X, Y, j, sizeof j));
  TEST_ASSERT_EQUAL_STRING(kJwk, j);
  char t[44];
  acme::thumbprint(X, Y, t);
  TEST_ASSERT_EQUAL_STRING("0r62zgBj277RicA3LnaBKQ5_9RCDIomrlbpWjO0QTG0", t);
  char ka[200];
  TEST_ASSERT_TRUE(acme::key_auth("evaGxfADs6pSRb2LAv9IZf17Dt3juxGJ-PCt92wr-oA", t, ka, sizeof ka) > 0);
  TEST_ASSERT_EQUAL_STRING("evaGxfADs6pSRb2LAv9IZf17Dt3juxGJ-PCt92wr-oA.0r62zgBj277RicA3LnaBKQ5_9RCDIomrlbpWjO0QTG0", ka);
}

void test_token() {
  TEST_ASSERT_TRUE(acme::token_ok("evaGxfADs6pSRb2LAv9IZf17Dt3juxGJ-PCt92wr-oA"));
  TEST_ASSERT_FALSE(acme::token_ok("kurz"));
  TEST_ASSERT_FALSE(acme::token_ok("../../../../etc/passwd/xxxxxxxx"));
  TEST_ASSERT_FALSE(acme::token_ok("abcdefghijklmnop%2F"));
  TEST_ASSERT_FALSE(acme::token_ok("abcdefghijklmnop qrs"));
}

void test_jws() {
  static char o[2048];
  acme::Kopf k;
  k.nonce = "N1";
  k.url = "https://a/new-acct";
  k.jwk = kJwk;
  size_t n = acme::jws(k, "{\"termsOfServiceAgreed\":true}", dummy, nullptr, o, sizeof o);
  TEST_ASSERT_EQUAL_STRING(
      "{\"protected\":\"eyJhbGciOiJFUzI1NiIsImp3ayI6eyJjcnYiOiJQLTI1NiIsImt0eSI6IkVDIiwieCI6IkFBRUNBd1FGQmdjSUNRb0xEQT"
      "BPRHhBUkVoTVVGUllYR0JrYUd4d2RIaDgiLCJ5IjoiSUNFaUl5UWxKaWNvS1NvckxDMHVMekF4TWpNME5UWTNPRGs2T3p3OVBqOCJ9LCJub2"
      "5jZSI6Ik4xIiwidXJsIjoiaHR0cHM6Ly9hL25ldy1hY2N0In0\",\"payload\":\"eyJ0ZXJtc09mU2VydmljZUFncmVlZCI6dHJ1ZX0\","
      "\"signature\":\"JV-J7AaIx71WFjirJv8ISNZ3cWPdD2ty7QlYHwz52XlSK9zm_yRb8C9QXMBkp0DeQVYIdDFGKGQbkXj80uuOiw\"}",
      o);
  TEST_ASSERT_EQUAL(strlen(o), n);
  // POST-as-GET mit kid
  acme::Kopf k2;
  k2.nonce = "N2";
  k2.url = "https://a/authz/9";
  k2.kid = "https://a/acct/1";
  n = acme::jws(k2, "", dummy, nullptr, o, sizeof o);
  TEST_ASSERT_EQUAL_STRING(
      "{\"protected\":\"eyJhbGciOiJFUzI1NiIsImtpZCI6Imh0dHBzOi8vYS9hY2N0LzEiLCJub25jZSI6Ik4yIiwidXJsIjoiaHR0cHM6Ly9hL2F1"
      "dGh6LzkifQ\",\"payload\":\"\",\"signature\":\"AzfoFXeQDlbs39kZ81vB9oe0k51MVK-VzyQcW695rTRYk7c3nSgQbINjpTSHgCsbiYUG"
      "kax88MBfbXfKleIqXw\"}",
      o);
  // Fehlerfaelle: Signierer versagt, Puffer zu klein, boese Nonce, weder kid noch jwk
  TEST_ASSERT_EQUAL(0, acme::jws(k2, "", versagt, nullptr, o, sizeof o));
  TEST_ASSERT_EQUAL(0, acme::jws(k2, "", dummy, nullptr, o, 100));
  acme::Kopf k3 = k2;
  k3.nonce = "a\"b";
  TEST_ASSERT_EQUAL(0, acme::jws(k3, "", dummy, nullptr, o, sizeof o));
  acme::Kopf k4;
  TEST_ASSERT_EQUAL(0, acme::jws(k4, "", dummy, nullptr, o, sizeof o));
}

void test_nutzlasten() {
  char o[256];
  acme::new_order("2001:db8::1", o, sizeof o);
  TEST_ASSERT_EQUAL_STRING(
      "{\"identifiers\":[{\"type\":\"ip\",\"value\":\"2001:db8::1\"}],\"profile\":\"shortlived\"}", o);
  TEST_ASSERT_EQUAL(0, acme::new_order("x\"", o, sizeof o));
  const uint8_t der[] = {0x30, 0x82, 0x01, 0x00};
  acme::finalize(der, 4, o, sizeof o);
  TEST_ASSERT_EQUAL_STRING("{\"csr\":\"MIIBAA\"}", o);
  TEST_ASSERT_EQUAL(0, acme::finalize(der, 4, o, 12));
}

void test_antworten() {
  const char* dir =
      "{\"keyChange\":\"https://a/key-change\",\"meta\":{\"profiles\":{\"shortlived\":\"x\"}},"
      "\"newAccount\":\"https://a/new-acct\",\"newNonce\":\"https://a/new-nonce\",\"newOrder\":\"https://a/new-order\","
      "\"revokeCert\":\"https://a/revoke-cert\"}";
  acme::Verzeichnis v;
  TEST_ASSERT_TRUE(acme::verzeichnis_lesen(dir, strlen(dir), v));
  TEST_ASSERT_EQUAL_STRING("https://a/new-nonce", v.new_nonce);
  TEST_ASSERT_EQUAL_STRING("https://a/new-order", v.new_order);
  TEST_ASSERT_FALSE(acme::verzeichnis_lesen("{}", 2, v));

  const char* ord =
      "{\n  \"status\": \"pending\",\n  \"expires\": \"2026-10-23T10:00:00Z\",\n  \"identifiers\": [{\"type\": \"ip\", "
      "\"value\": \"2001:db8::1\"}],\n  \"authorizations\": [\"https://a/authz/7\"],\n  \"finalize\": "
      "\"https://a/finalize/1/2\"\n}";
  acme::Auftrag a;
  TEST_ASSERT_TRUE(acme::auftrag_lesen(ord, strlen(ord), a));
  TEST_ASSERT_EQUAL(int(acme::Status::Pending), int(a.status));
  TEST_ASSERT_EQUAL_STRING("https://a/authz/7", a.authz);
  TEST_ASSERT_EQUAL_STRING("https://a/finalize/1/2", a.finalize);
  TEST_ASSERT_EQUAL_STRING("", a.zertifikat);
  const char* ord2 =
      "{\"status\":\"valid\",\"authorizations\":[\"https://a/authz/7\"],\"finalize\":\"https://a/f\","
      "\"certificate\":\"https://a/cert/abc\"}";
  TEST_ASSERT_TRUE(acme::auftrag_lesen(ord2, strlen(ord2), a));
  TEST_ASSERT_EQUAL(int(acme::Status::Valid), int(a.status));
  TEST_ASSERT_EQUAL_STRING("https://a/cert/abc", a.zertifikat);
  TEST_ASSERT_FALSE(acme::auftrag_lesen("{\"status\":\"pending\",\"authorizations\":[]}", 41, a));

  const char* az =
      "{\"status\":\"pending\",\"identifier\":{\"type\":\"ip\",\"value\":\"2001:db8::1\"},\"challenges\":["
      "{\"type\":\"tls-alpn-01\",\"url\":\"https://a/chall/1\",\"status\":\"pending\",\"token\":\"AAAAAAAAAAAAAAAAAAAAAA\"},"
      "{\"type\":\"http-01\",\"url\":\"https://a/chall/2\",\"status\":\"pending\","
      "\"token\":\"evaGxfADs6pSRb2LAv9IZf17Dt3juxGJ-PCt92wr-oA\"}]}";
  acme::Pruefung p;
  TEST_ASSERT_TRUE(acme::pruefung_lesen(az, strlen(az), p));
  TEST_ASSERT_EQUAL(int(acme::Status::Pending), int(p.status));
  TEST_ASSERT_EQUAL_STRING("https://a/chall/2", p.url);
  TEST_ASSERT_EQUAL_STRING("evaGxfADs6pSRb2LAv9IZf17Dt3juxGJ-PCt92wr-oA", p.token);
  const char* az_boese =
      "{\"status\":\"pending\",\"challenges\":[{\"type\":\"http-01\",\"url\":\"https://a/c\","
      "\"token\":\"../../etc/passwd/xxxxxxxxxx\"}]}";
  TEST_ASSERT_FALSE(acme::pruefung_lesen(az_boese, strlen(az_boese), p));
  TEST_ASSERT_EQUAL(int(acme::Status::Valid), int(acme::status_lesen("{\"status\":\"valid\"}", 18)));

  char t[128];
  const char* prob =
      "{\"type\":\"urn:ietf:params:acme:error:rateLimited\",\"detail\":\"too many certificates\",\"status\":429}";
  acme::problem_lesen(prob, strlen(prob), t, sizeof t);
  TEST_ASSERT_EQUAL_STRING("rateLimited: too many certificates", t);
}

void test_wartezeit() {
  TEST_ASSERT_EQUAL(0, acme::wartezeit_s(0));
  TEST_ASSERT_EQUAL(3600, acme::wartezeit_s(1));
  TEST_ASSERT_EQUAL(7200, acme::wartezeit_s(2));
  TEST_ASSERT_EQUAL(4 * 3600, acme::wartezeit_s(3));
  TEST_ASSERT_EQUAL(16 * 3600, acme::wartezeit_s(5));
  TEST_ASSERT_EQUAL(24 * 3600, acme::wartezeit_s(6));
  TEST_ASSERT_EQUAL(24 * 3600, acme::wartezeit_s(1000));
}

int main() {
  UNITY_BEGIN();
  RUN_TEST(test_b64url);
  RUN_TEST(test_jwk_thumbprint);
  RUN_TEST(test_token);
  RUN_TEST(test_jws);
  RUN_TEST(test_nutzlasten);
  RUN_TEST(test_antworten);
  RUN_TEST(test_wartezeit);
  return UNITY_END();
}
