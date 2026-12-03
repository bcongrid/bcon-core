// Kern-Test nostr_event (17.10.2026): ID gegen Python-Referenz (tools/nostr_event_ref.py, NIP-01 unabhaengig
// gerechnet), gebautes Event gegen nostr_kompakt (ID neu berechnet) und bcon::schnorr (Signatur), Grenzen.
#include <stdio.h>
#include <string.h>

#include <bcon/nostr/nostr_event.h>
#include <bcon/nostr/nostr_kompakt.h>
#include <bcon/krypto/schnorr.h>
#include <unity.h>

void setUp() {}
void tearDown() {}

static const char* kInhaltA = "Anna \"sicher\"\n\\ \xC3\xA4\xC3\xB6\xC3\xBC \t\x01 Ende";

using bcon::NostrEvent;
using bcon::NostrTag;

static const NostrTag kTagsA[] = {
    {{"L", "bcon.plz"}, 2},
    {{"l", "DE10115", "bcon.plz"}, 3},
    {{"expiration", "1702592000"}, 2},
    {{"n"}, 1},
};

static NostrEvent eventA() {
  NostrEvent e;
  e.created_at = 1700000000;
  e.kind = 4430;
  e.tags = kTagsA;
  e.ntags = 4;
  e.content = kInhaltA;
  return e;
}

static void hex32(const uint8_t* b, char* out) { bcon::nostr_hex32(b, out); }

void test_id_referenz() {
  uint8_t pk[32], id[32];
  for (int i = 0; i < 32; ++i) pk[i] = (uint8_t)(i + 1);
  char h[65];
  bcon::nostr_id(pk, eventA(), id);
  hex32(id, h);
  TEST_ASSERT_EQUAL_STRING("05e26b82ece3939ac899c04899ba24cb2a019015a47db4b2cc2ba559f6b04a92", h);
  NostrEvent leer;
  leer.created_at = 0;
  leer.kind = 1;
  bcon::nostr_id(pk, leer, id);
  hex32(id, h);
  TEST_ASSERT_EQUAL_STRING("966b9d0886663b28039287042d031e88de1490314a479d6dd771ed25f75d0286", h);
}

void test_bauen_kompakt_signatur() {
  uint8_t sk[32];
  for (int i = 0; i < 32; ++i) sk[i] = (uint8_t)(0x11 + i);
  char out[1024];
  uint8_t id[32];
  size_t n = bcon::nostr_event_bauen(sk, eventA(), nullptr, out, sizeof out, id);
  TEST_ASSERT_GREATER_THAN(0, n);
  TEST_ASSERT_EQUAL(strlen(out), n);
  // ueber den Codec: ID neu rechnen (eigene, unabhaengige Serialisierung im Codec) und Kopf lesen
  uint8_t k[1024];
  size_t kn = bcon::kompakt_aus_json(out, n, k, sizeof k);
  TEST_ASSERT_GREATER_THAN(0, kn);
  uint8_t id2[32];
  TEST_ASSERT_TRUE(bcon::kompakt_id_pruefen(k, kn, id2));
  TEST_ASSERT_EQUAL_MEMORY(id, id2, 32);
  bcon::KompaktKopf kopf;
  TEST_ASSERT_TRUE(bcon::kompakt_kopf(k, kn, kopf));
  TEST_ASSERT_EQUAL_UINT32(4430, kopf.kind);
  TEST_ASSERT_EQUAL_UINT32(1700000000, kopf.created_at);
  TEST_ASSERT_TRUE(bcon::schnorr_pruefen(kopf.pubkey, kopf.id, kopf.sig));
  // Rueckweg Codec -> JSON muss bytegleich sein (kanonische Feldreihenfolge, gleiche Maskierung)
  char rueck[1024];
  size_t rn = bcon::json_aus_kompakt(k, kn, rueck, sizeof rueck);
  TEST_ASSERT_EQUAL(n, rn);
  TEST_ASSERT_EQUAL_STRING(out, rueck);
  // Manipulation faellt auf
  out[n - 5] = out[n - 5] == '0' ? '1' : '0';
  kn = bcon::kompakt_aus_json(out, n, k, sizeof k);
  TEST_ASSERT_TRUE(kn == 0 || !bcon::kompakt_kopf(k, kn, kopf) || !bcon::schnorr_pruefen(kopf.pubkey, kopf.id, kopf.sig));
}

void test_grenzen() {
  uint8_t sk[32];
  for (int i = 0; i < 32; ++i) sk[i] = (uint8_t)(0x11 + i);
  char out[1024];
  size_t n = bcon::nostr_event_bauen(sk, eventA(), nullptr, out, sizeof out);
  TEST_ASSERT_GREATER_THAN(0, n);
  char knapp[1024];
  TEST_ASSERT_EQUAL(n, bcon::nostr_event_bauen(sk, eventA(), nullptr, knapp, n + 1));   // genau passend
  TEST_ASSERT_EQUAL(0, bcon::nostr_event_bauen(sk, eventA(), nullptr, knapp, n));       // ein Byte zu wenig
  NostrTag zuviel[] = {{{"a", "b", "c", "d"}, 5}};
  NostrEvent e = eventA();
  e.tags = zuviel;
  e.ntags = 1;
  TEST_ASSERT_EQUAL(0, bcon::nostr_event_bauen(sk, e, nullptr, out, sizeof out));
  uint8_t null[32] = {};
  TEST_ASSERT_EQUAL(0, bcon::nostr_event_bauen(null, eventA(), nullptr, out, sizeof out));   // ungueltiger Schluessel
}

void test_text() {
  char o[64];
  TEST_ASSERT_EQUAL(14, bcon::nostr_text("a\"b\\c\nd\t", o, sizeof o));
  TEST_ASSERT_EQUAL_STRING("\"a\\\"b\\\\c\\nd\\t\"", o);
  TEST_ASSERT_EQUAL(14, bcon::nostr_text("a\"b\\c\nd\t", nullptr, 0));
  TEST_ASSERT_EQUAL(0, bcon::nostr_text("a\"b\\c\nd\t", o, 14));
  TEST_ASSERT_EQUAL(2, bcon::nostr_text("", o, sizeof o));
}

// nostr_id_json: empfangene Events (nicht-kanonisch maskiert), Referenz tools/nostr_id_json_ref.mjs (Node)
void test_id_json() {
  static const char* const kJson[] = {
      "{\"content\":\"Gr\\u00fc\\u00dfe \\\"Welt\\\"\\n\\t\\ud83d\\ude00 \\\\ Ende\",\"kind\":4434,\"tags\":[[\"t\",\"a\\/b\"],[\"e\",\"abc\"],[\"x\",\"1\",\"2\",\"3\",\"4\",\"5\",\"6\",\"7\"]],\"created_at\":1792355025,\"pubkey\":\"0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20\",\"id\":\"egal\",\"sig\":\"egal\"}",
      "{\"id\":\"x\",\"pubkey\":\"0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20\",\"created_at\":0,\"kind\":1,\"tags\":[],\"content\":\"\",\"sig\":\"y\"}",
      "{\"id\":\"x\",\"pubkey\":\"0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20\",\"created_at\":1700000000,\"kind\":30000,\"tags\":[[\"d\",\"\"],[\"n\"]],\"content\":\"äöü €\",\"sig\":\"y\"}",
  };
  static const char* const kId[] = {
      "435adbdd6649cbc4315b9128c5287c5d7be90f5e5de7f02628aa83134ca91a5e",
      "966b9d0886663b28039287042d031e88de1490314a479d6dd771ed25f75d0286",
      "42b27daab17f7fc8109ad7173e9a8eba5a45ebed5dc9bf4900b3942e85871981",
  };
  char tmp[256], h[65];
  uint8_t id[32];
  for (int f = 0; f < 3; ++f) {
    TEST_ASSERT_TRUE(bcon::nostr_id_json(kJson[f], strlen(kJson[f]), tmp, sizeof tmp, id));
    hex32(id, h);
    TEST_ASSERT_EQUAL_STRING(kId[f], h);
  }
  TEST_ASSERT_FALSE(bcon::nostr_id_json(kJson[0], strlen(kJson[0]), tmp, 8, id));  // tmp zu klein
  const char* ohne = "{\"pubkey\":\"0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20\",\"created_at\":1,\"kind\":1,\"tags\":[]}";
  TEST_ASSERT_FALSE(bcon::nostr_id_json(ohne, strlen(ohne), tmp, sizeof tmp, id));  // content fehlt
  const char* zahl = "{\"pubkey\":\"0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20\",\"created_at\":1,\"kind\":1,\"tags\":[[\"a\",5]],\"content\":\"\"}";
  TEST_ASSERT_FALSE(bcon::nostr_id_json(zahl, strlen(zahl), tmp, sizeof tmp, id));  // Tag-Wert keine Zeichenkette
}

// nostr_event_pruefen: fremd signierte Events (Python, BIP-340 unabhaengig: tools/nostr_pruefen_ref.py), JSON mit
// anderer Schluesselreihenfolge, Leerzeichen und \u-Escapes; dazu Verfaelschungen und ein selbst gebautes Event.
// erzeugt von tools/nostr_pruefen_ref.py
static const char* kEreignisA =
    "{\"sig\": \"1f76d3d0808ec30060dc3470de3c0e8bfffba1cd1be3311bef6884e333c055dc64a4d4f0f9ae00933d53d35e3c4d234a5a6a1e91f5c5df37d549bc0982d8af12\", \"content\": \"AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=\", \"tags\": [[\"t\", \"typorf\"], [\"t\", \"typorf-cb\"], [\"zeilen\", \"14\"], [\"tempo\", \"Feld-Hell 245 (2,5 Z/s)\"], [\"empfaenger\", \"JN58td\"], [\"alt\", \"Gr\\u00fc\\u00dfe \\\"Welt\\\" \\\\ ok\"]], \"kind\": 4270, \"created_at\": 1796300000, \"pubkey\": \"84bf7562262bbd6940085748f3be6afa52ae317155181ece31b66351ccffa4b0\", \"id\": \"7516fc4601884cdb02160a50a8397d276d4458376111f69100355d5c59eda681\"}";
static const char* kEreignisB =
    "{\"sig\": \"93c656ca44c679253944c0eb7e8a92066814068fcd9f94d5d215893a670dce1f8474d4c9c174f39445d618bcc7351336a8bfcd52153ca52bf30f0d1aaad9943c\", \"content\": \"CQ CQ DE N0CALL \\u00e4\\u00f6\\u00fc \\u20ac\\n\\ud83d\\ude00\", \"tags\": [[\"e\", \"7516fc4601884cdb02160a50a8397d276d4458376111f69100355d5c59eda681\"], [\"t\", \"typorf\"]], \"kind\": 4271, \"created_at\": 1796300100, \"pubkey\": \"34866f7d6b2268d6972343034db667350273f8f973218c903286068aff4ac66d\", \"id\": \"104b83b03da9e54a790a3a38ac2ceef6f3023a3b0088896af9f56d779d283cff\"}";
static const char* kIdA = "7516fc4601884cdb02160a50a8397d276d4458376111f69100355d5c59eda681";
static const char* kPkA = "84bf7562262bbd6940085748f3be6afa52ae317155181ece31b66351ccffa4b0";
static const char* kIdB = "104b83b03da9e54a790a3a38ac2ceef6f3023a3b0088896af9f56d779d283cff";

static void tausche(char* s, const char* was, const char* durch) {   // gleich lange Ersetzung an erster Stelle
  char* p = strstr(s, was);
  TEST_ASSERT_NOT_NULL(p);
  memcpy(p, durch, strlen(durch));
}

void test_pruefen() {
  static char tmp[512], h[65], kopie[2048];
  bcon::NostrKopf k;
  TEST_ASSERT_TRUE(bcon::nostr_event_pruefen(kEreignisA, strlen(kEreignisA), tmp, sizeof tmp, &k));
  hex32(k.id, h);
  TEST_ASSERT_EQUAL_STRING(kIdA, h);
  hex32(k.pubkey, h);
  TEST_ASSERT_EQUAL_STRING(kPkA, h);
  TEST_ASSERT_EQUAL_UINT32(1796300000u, k.created_at);
  TEST_ASSERT_EQUAL_UINT32(4270u, k.kind);
  TEST_ASSERT_TRUE(bcon::nostr_event_pruefen(kEreignisB, strlen(kEreignisB), tmp, sizeof tmp, &k));
  hex32(k.id, h);
  TEST_ASSERT_EQUAL_STRING(kIdB, h);
  TEST_ASSERT_TRUE(bcon::nostr_event_pruefen(kEreignisB, strlen(kEreignisB), tmp, sizeof tmp));  // ohne Kopf
  // Inhalt veraendert -> ID passt nicht
  strcpy(kopie, kEreignisA); tausche(kopie, "AAECAw", "AAECAx");
  TEST_ASSERT_FALSE(bcon::nostr_event_pruefen(kopie, strlen(kopie), tmp, sizeof tmp));
  // Tag veraendert
  strcpy(kopie, kEreignisA); tausche(kopie, "JN58td", "JN58tc");
  TEST_ASSERT_FALSE(bcon::nostr_event_pruefen(kopie, strlen(kopie), tmp, sizeof tmp));
  // created_at veraendert
  strcpy(kopie, kEreignisA); tausche(kopie, "1796300000", "1796300001");
  TEST_ASSERT_FALSE(bcon::nostr_event_pruefen(kopie, strlen(kopie), tmp, sizeof tmp));
  // Signatur veraendert (erstes Zeichen nach "sig": ")
  strcpy(kopie, kEreignisA);
  char* sp = strstr(kopie, "\"sig\": \"") + 8;
  *sp = *sp == '0' ? '1' : '0';
  TEST_ASSERT_FALSE(bcon::nostr_event_pruefen(kopie, strlen(kopie), tmp, sizeof tmp));
  // ID-Feld eines anderen Events eingesetzt (Signatur passt dann nicht mehr zur angegebenen ID)
  strcpy(kopie, kEreignisA); tausche(kopie, kIdA, kIdB);
  TEST_ASSERT_FALSE(bcon::nostr_event_pruefen(kopie, strlen(kopie), tmp, sizeof tmp));
  // tmp zu klein, Feld fehlt
  TEST_ASSERT_FALSE(bcon::nostr_event_pruefen(kEreignisB, strlen(kEreignisB), tmp, 4));
  const char* ohne = "{\"pubkey\":\"0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20\",\"created_at\":1,\"kind\":1,\"tags\":[],\"content\":\"\"}";
  TEST_ASSERT_FALSE(bcon::nostr_event_pruefen(ohne, strlen(ohne), tmp, sizeof tmp));
  // selbst gebaut (nostr_event_bauen) wird angenommen
  uint8_t sk[32];
  for (int i = 0; i < 32; ++i) sk[i] = (uint8_t)(i + 7);
  NostrEvent e = eventA();
  size_t n = bcon::nostr_event_bauen(sk, e, nullptr, kopie, sizeof kopie);
  TEST_ASSERT_TRUE(n > 0);
  TEST_ASSERT_TRUE(bcon::nostr_event_pruefen(kopie, n, tmp, sizeof tmp, &k));
  TEST_ASSERT_EQUAL_UINT32(4430u, k.kind);
}

int main(int, char**) {
  UNITY_BEGIN();
  RUN_TEST(test_id_referenz);
  RUN_TEST(test_bauen_kompakt_signatur);
  RUN_TEST(test_grenzen);
  RUN_TEST(test_text);
  RUN_TEST(test_id_json);
  RUN_TEST(test_pruefen);
  return UNITY_END();
}
