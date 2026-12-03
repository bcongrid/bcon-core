#include "nip19.h"

#include <string.h>

namespace bcon {
namespace nip19 {

namespace {
const char kZeichen[] = "qpzry9x8gf2tvdw0s3jn54khce6mua7l";

uint32_t polymod(const uint8_t* v, size_t n) {
  static const uint32_t G[5] = {0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3};
  uint32_t c = 1;
  for (size_t i = 0; i < n; ++i) {
    uint8_t b = static_cast<uint8_t>(c >> 25);
    c = ((c & 0x1ffffff) << 5) ^ v[i];
    for (int k = 0; k < 5; ++k)
      if ((b >> k) & 1) c ^= G[k];
  }
  return c;
}

// hrp erweitern (BIP-173) nach v; liefert die Anzahl
size_t hrp_erweitern(const char* hrp, size_t h, uint8_t* v) {
  size_t m = 0;
  for (size_t i = 0; i < h; ++i) v[m++] = static_cast<uint8_t>(hrp[i]) >> 5;
  v[m++] = 0;
  for (size_t i = 0; i < h; ++i) v[m++] = static_cast<uint8_t>(hrp[i]) & 31;
  return m;
}

int wert(char c) {
  if (c >= 'A' && c <= 'Z') c = static_cast<char>(c - 'A' + 'a');
  const char* p = strchr(kZeichen, c);
  return (p && c) ? static_cast<int>(p - kZeichen) : -1;
}
}  // namespace

size_t kodieren(const char* hrp, const uint8_t daten[32], char* out, size_t cap) {
  if (!hrp || !daten || !out) return 0;
  size_t h = strlen(hrp);
  if (!h || h > 20) return 0;
  uint8_t v[2 * 20 + 1 + 52 + 6];
  size_t m = hrp_erweitern(hrp, h, v);
  size_t d0 = m;
  uint32_t acc = 0;
  int bits = 0;
  for (int i = 0; i < 32; ++i) {   // 8 -> 5 Bit, aufgefuellt
    acc = (acc << 8) | daten[i];
    bits += 8;
    while (bits >= 5) { bits -= 5; v[m++] = static_cast<uint8_t>((acc >> bits) & 31); }
  }
  if (bits) v[m++] = static_cast<uint8_t>((acc << (5 - bits)) & 31);
  size_t d1 = m;
  for (int i = 0; i < 6; ++i) v[m++] = 0;
  uint32_t pm = polymod(v, m) ^ 1;
  size_t laenge = h + 1 + (d1 - d0) + 6;
  if (cap < laenge + 1) return 0;
  char* o = out;
  memcpy(o, hrp, h); o += h; *o++ = '1';
  for (size_t i = d0; i < d1; ++i) *o++ = kZeichen[v[i]];
  for (int i = 0; i < 6; ++i) *o++ = kZeichen[(pm >> (5 * (5 - i))) & 31];
  *o = 0;
  return laenge;
}

bool dekodieren(const char* text, const char* hrp, uint8_t daten[32]) {
  if (!text || !hrp || !daten) return false;
  size_t n = strlen(text), h = strlen(hrp);
  if (n < h + 1 + 52 + 6 || n > 90 || h > 20) return false;
  bool gross = false, klein = false;
  for (size_t i = 0; i < n; ++i) {
    char c = text[i];
    if (c < 33 || c > 126) return false;
    if (c >= 'A' && c <= 'Z') gross = true;
    if (c >= 'a' && c <= 'z') klein = true;
  }
  if (gross && klein) return false;
  const char* trenner = strrchr(text, '1');
  if (!trenner || static_cast<size_t>(trenner - text) != h) return false;
  for (size_t i = 0; i < h; ++i) {
    char c = text[i];
    if (c >= 'A' && c <= 'Z') c = static_cast<char>(c - 'A' + 'a');
    if (c != hrp[i]) return false;
  }
  size_t nd = n - h - 1;              // Datenteil samt 6 Pruefzeichen
  if (nd != 52 + 6) return false;     // 32 Byte = 52 Zeichen zu 5 Bit
  uint8_t v[2 * 20 + 1 + 58];
  size_t m = hrp_erweitern(hrp, h, v);
  size_t d0 = m;
  for (size_t i = 0; i < nd; ++i) {
    int w = wert(trenner[1 + i]);
    if (w < 0) return false;
    v[m++] = static_cast<uint8_t>(w);
  }
  if (polymod(v, m) != 1) return false;
  uint32_t acc = 0;
  int bits = 0;
  size_t k = 0;
  for (size_t i = d0; i < d0 + 52; ++i) {   // 5 -> 8 Bit
    acc = (acc << 5) | v[i];
    bits += 5;
    if (bits >= 8) {
      bits -= 8;
      if (k >= 32) return false;
      daten[k++] = static_cast<uint8_t>((acc >> bits) & 0xff);
    }
  }
  if (k != 32 || bits >= 5 || ((acc << (8 - bits)) & 0xff)) return false;   // Auffuellung muss null sein
  return true;
}

}  // namespace nip19
}  // namespace bcon
