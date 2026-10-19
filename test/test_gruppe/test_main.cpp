// Pruefwerte fuer den Gruppenschluessel der bcon-app (nostr/netz.js gruppeSchluessel), 19.10.2026:
//   ck = PBKDF2-HMAC-SHA256(NFC(passwort), "bcon-gruppe1", 200000, 32), kennung = SHA-256("bcon-gruppe-kennung" || ck)[0..8]
// Werte aus tools/gruppe_ref.py (Python hashlib, unabhaengig von WebCrypto) -> gruppe.vectors.json; hier gegen
// bcon::pbkdf2_sha256 / bcon::sha256. Die App prueft dieselbe Datei. NFC macht die App, hier steht schon nfc_hex.
#include <string.h>
#include <unity.h>

#include "bcon/krypto/passwort.h"
#include "bcon/krypto/sha256.h"

namespace {
struct Fall {
  const char *was, *nfc, *ck, *kennung;
};
const Fall kFaelle[] = {
    {"Beispiel aus test_netz_gruppe.mjs", "446572204b61746572207369747a74206175662064656d2044616368", "651eb0b16b30205e675329bcc06c3a335c5d02e0c1ca687bff49a70ed3c6972b", "6b224aa5178b1df7"},
    {"Grossschreibung zaehlt", "646572204b61746572207369747a74206175662064656d2044616368", "c205ce7bb107e109fde17b4d804ce6f9daf9905386811323617a4860a9ee07bb", "c349b79a3914e1e6"},
    {"Umlaut zusammengesetzt (NFC)", "4772c3bcc39f6520617573203130313135", "fe2a6afd84b208623b4b5ca8729a7fcd59ef204bb6a02df0d374c41c016ff0e8", "f4f4d7d3a12a945d"},
    {"Umlaut zerlegt (NFD) -> gleich wie NFC", "4772c3bcc39f6520617573203130313135", "fe2a6afd84b208623b4b5ca8729a7fcd59ef204bb6a02df0d374c41c016ff0e8", "f4f4d7d3a12a945d"},
    {"kurz", "78", "c47cffdb744d487ea79959d12762f217f5d4a11c90817998382237f772c855eb", "d5acf1155d2583f1"},
};
size_t unhex(const char* h, uint8_t* out) {
  size_t n = strlen(h) / 2;
  for (size_t i = 0; i < n; i++) {
    auto d = [](char c) { return c <= '9' ? c - '0' : (c | 32) - 'a' + 10; };
    out[i] = (uint8_t)(d(h[2 * i]) << 4 | d(h[2 * i + 1]));
  }
  return n;
}
}  // namespace

void setUp() {}
void tearDown() {}

static void test_gruppe_vektoren() {
  for (const Fall& f : kFaelle) {
    uint8_t pw[128], ck[32], soll[32], kenn[8], buf[19 + 32], h[32];
    size_t n = unhex(f.nfc, pw);
    bcon::pbkdf2_sha256(pw, n, (const uint8_t*)"bcon-gruppe1", 12, 200000, ck, 32);
    unhex(f.ck, soll);
    TEST_ASSERT_EQUAL_HEX8_ARRAY_MESSAGE(soll, ck, 32, f.was);
    memcpy(buf, "bcon-gruppe-kennung", 19);
    memcpy(buf + 19, ck, 32);
    bcon::sha256(buf, sizeof buf, h);
    unhex(f.kennung, kenn);
    TEST_ASSERT_EQUAL_HEX8_ARRAY_MESSAGE(kenn, h, 8, f.was);
  }
}

int main() {
  UNITY_BEGIN();
  RUN_TEST(test_gruppe_vektoren);
  return UNITY_END();
}
