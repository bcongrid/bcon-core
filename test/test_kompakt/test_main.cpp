// Kern-Test nostr_kompakt (Bauplan R2.1, Abnahme "zufaellige Events -> Codec -> JSON, ID/Signatur gleich"):
// echte signierte Events (bcon::schnorr), JSON teils mit \u-Escapes und \/ (Normalisierung), Rundreise
// JSON -> kompakt -> JSON -> kompakt (bytegleich), ID neu berechnet = gespeicherte, Signatur gueltig.
#include <stdio.h>
#include <string.h>

#include <random>
#include <string>
#include <vector>

#include <bcon/nostr/nostr_kompakt.h>
#include <bcon/krypto/schnorr.h>
#include <bcon/krypto/sha256.h>
#include <unity.h>

void setUp() {}
void tearDown() {}

namespace {
std::mt19937 rng(7);

std::string hex(const uint8_t* b, size_t n) {
  static const char* z = "0123456789abcdef";
  std::string s;
  for (size_t i = 0; i < n; ++i) {
    s += z[b[i] >> 4];
    s += z[b[i] & 15];
  }
  return s;
}

// kanonisch nach NIP-01 (eigene Umsetzung, unabhaengig vom Codec)
std::string esc(const std::string& s) {
  std::string o = "\"";
  for (char c : s) {
    switch (c) {
      case '"': o += "\\\""; break;
      case '\\': o += "\\\\"; break;
      case '\n': o += "\\n"; break;
      case '\r': o += "\\r"; break;
      case '\t': o += "\\t"; break;
      case '\b': o += "\\b"; break;
      case '\f': o += "\\f"; break;
      default: o += c;
    }
  }
  return o + "\"";
}

// Transport-JSON: wie kanonisch, aber ae/oe/ue als ä usw. und / als \/ (erlaubt, muss normalisiert werden)
std::string escTransport(const std::string& s) {
  std::string k = esc(s), o;
  for (size_t i = 0; i < k.size(); ++i) {
    unsigned char c = k[i];
    if (c == 0xC3 && i + 1 < k.size() && ((unsigned char)k[i + 1] == 0xA4 || (unsigned char)k[i + 1] == 0xB6)) {
      o += (unsigned char)k[i + 1] == 0xA4 ? "\\u00e4" : "\\u00f6";
      ++i;
    } else if (c == '/') {
      o += "\\/";
    } else {
      o += (char)c;
    }
  }
  return o;
}

std::string zufallText(size_t max) {
  static const char* teile[] = {"Hallo ", "Fahrrad 26\" ", "\xC3\xA4pfel ", "\xC3\xB6l\n", "a/b ", "\\pfad ", "\ttab ",
                                "\xF0\x9F\x9A\xB2 ", "Markt ", "x"};
  std::string s;
  size_t n = rng() % max;
  while (s.size() < n) s += teile[rng() % 10];
  return s;
}

struct Ev {
  std::vector<std::vector<std::string>> tags;
  std::string content, json;
  uint8_t id[32], pk[32], sig[64];
};

Ev erzeugen() {
  Ev e;
  uint8_t sk[32];
  for (auto& b : sk) b = static_cast<uint8_t>(rng());
  sk[0] |= 1;
  uint32_t ca = 1790000000u + rng() % 1000000, kind = (rng() % 3) ? 1 : 30078;
  uint8_t h[32];
  for (auto& b : h) b = static_cast<uint8_t>(rng());
  e.tags.push_back({"t", "bcon-markt"});
  e.tags.push_back({"e", hex(h, 32), "", "reply"});
  h[3] ^= 0x55;
  e.tags.push_back({"p", hex(h, 32)});
  std::string gross = hex(h, 32);
  for (auto& c : gross) c = (char)toupper(c);
  e.tags.push_back({"x", gross});                       // Grossbuchstaben bleiben String
  e.tags.push_back({"subject", zufallText(60)});
  if (rng() % 2) e.tags.push_back({"long", std::string(300 + rng() % 200, 'L')});  // > 127 B
  if (rng() % 3 == 0) e.tags.push_back({});           // leerer Tag
  e.content = zufallText(900);
  // kanonische Serialisierung -> ID -> Signatur
  std::string tj = "[";
  for (size_t t = 0; t < e.tags.size(); ++t) {
    tj += t ? ",[" : "[";
    for (size_t w = 0; w < e.tags[t].size(); ++w) tj += (w ? "," : "") + esc(e.tags[t][w]);
    tj += "]";
  }
  tj += "]";
  uint8_t pk[32];
  uint8_t dummy[64], nullmsg[32] = {0};
  bcon::schnorr_signieren(sk, nullmsg, nullptr, dummy, pk);
  std::string ser = "[0,\"" + hex(pk, 32) + "\"," + std::to_string(ca) + "," + std::to_string(kind) + "," + tj + "," +
                    esc(e.content) + "]";
  bcon::sha256(ser.data(), ser.size(), e.id);
  bcon::schnorr_signieren(sk, e.id, nullptr, e.sig, e.pk);
  // Transport-JSON (andere Reihenfolge der Schluessel, Escapes)
  std::string ttj = "[";
  for (size_t t = 0; t < e.tags.size(); ++t) {
    ttj += t ? ",[" : "[";
    for (size_t w = 0; w < e.tags[t].size(); ++w) ttj += (w ? "," : "") + escTransport(e.tags[t][w]);
    ttj += "]";
  }
  ttj += "]";
  e.json = "{\"kind\":" + std::to_string(kind) + ",\"id\":\"" + hex(e.id, 32) + "\",\"content\":" +
           escTransport(e.content) + ",\"tags\":" + ttj + ",\"created_at\":" + std::to_string(ca) + ",\"sig\":\"" +
           hex(e.sig, 64) + "\",\"pubkey\":\"" + hex(e.pk, 32) + "\"}";
  return e;
}
}  // namespace

void test_rundreise() {
  static uint8_t k1[8192], k2[8192];
  static char j2[16384];
  size_t summe_json = 0, summe_kompakt = 0;
  for (int i = 0; i < 200; ++i) {
    Ev e = erzeugen();
    size_t n1 = bcon::kompakt_aus_json(e.json.data(), e.json.size(), k1, sizeof k1);
    TEST_ASSERT_TRUE(n1 > 0);
    uint8_t id[32];
    TEST_ASSERT_TRUE(bcon::kompakt_id_pruefen(k1, n1, id));  // ID aus kompakt neu berechnet = gespeichert
    TEST_ASSERT_EQUAL_MEMORY(e.id, id, 32);
    bcon::KompaktKopf kk;
    TEST_ASSERT_TRUE(bcon::kompakt_kopf(k1, n1, kk));
    TEST_ASSERT_TRUE(bcon::schnorr_pruefen(kk.pubkey, kk.id, kk.sig));
    size_t m = bcon::json_aus_kompakt(k1, n1, j2, sizeof j2);
    TEST_ASSERT_TRUE(m > 0);
    size_t n2 = bcon::kompakt_aus_json(j2, m, k2, sizeof k2);
    TEST_ASSERT_EQUAL_size_t(n1, n2);
    TEST_ASSERT_EQUAL_MEMORY(k1, k2, n1);  // bytegleich nach der Rundreise
    summe_json += e.json.size();
    summe_kompakt += n1;
  }
  printf("200 Events: JSON %zu B, kompakt %zu B (%.0f %%)\n", summe_json, summe_kompakt, 100.0 * summe_kompakt / summe_json);
}

void test_kaputt() {
  static uint8_t k[4096];
  static char j[8192];
  Ev e = erzeugen();
  size_t n = bcon::kompakt_aus_json(e.json.data(), e.json.size(), k, sizeof k);
  TEST_ASSERT_TRUE(n > 0);
  for (size_t cut : {(size_t)1, (size_t)100, n / 2, n - 1})  // abgeschnitten -> 0, kein Absturz
    TEST_ASSERT_EQUAL_size_t(0, bcon::json_aus_kompakt(k, cut, j, sizeof j));
  k[n - 1] ^= 1;  // Inhalt veraendert -> ID passt nicht mehr
  uint8_t id[32];
  TEST_ASSERT_FALSE(bcon::kompakt_id_pruefen(k, n, id));
  TEST_ASSERT_EQUAL_size_t(0, bcon::kompakt_aus_json("{\"id\":\"zz\"}", 11, k, sizeof k));
  TEST_ASSERT_EQUAL_size_t(0, bcon::kompakt_aus_json(e.json.data(), e.json.size(), k, 100));  // zu klein
}

void test_sha256() {
  uint8_t h[32];
  bcon::sha256("abc", 3, h);
  TEST_ASSERT_EQUAL_STRING("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad", hex(h, 32).c_str());
  std::string lang(1000000, 'a');
  bcon::sha256(lang.data(), lang.size(), h);
  TEST_ASSERT_EQUAL_STRING("cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0", hex(h, 32).c_str());
}

int main() {
  UNITY_BEGIN();
  RUN_TEST(test_sha256);
  RUN_TEST(test_rundreise);
  RUN_TEST(test_kaputt);
  return UNITY_END();
}
