#include "base64.h"

namespace bcon {

namespace {
const char kAlpha[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
int wert(char c) {
  if (c >= 'A' && c <= 'Z') return c - 'A';
  if (c >= 'a' && c <= 'z') return c - 'a' + 26;
  if (c >= '0' && c <= '9') return c - '0' + 52;
  if (c == '+') return 62;
  if (c == '/') return 63;
  return -1;
}
}  // namespace

size_t base64_kodieren(const uint8_t* in, size_t n, char* out, size_t cap) {
  size_t l = base64_laenge(n);
  if (cap < l + 1) return 0;
  size_t o = 0;
  for (size_t i = 0; i < n; i += 3) {
    uint32_t v = static_cast<uint32_t>(in[i]) << 16;
    if (i + 1 < n) v |= static_cast<uint32_t>(in[i + 1]) << 8;
    if (i + 2 < n) v |= in[i + 2];
    out[o++] = kAlpha[(v >> 18) & 63];
    out[o++] = kAlpha[(v >> 12) & 63];
    out[o++] = i + 1 < n ? kAlpha[(v >> 6) & 63] : '=';
    out[o++] = i + 2 < n ? kAlpha[v & 63] : '=';
  }
  out[o] = 0;
  return o;
}

long base64_dekodieren(const char* in, size_t n, uint8_t* out, size_t cap) {
  if (n % 4) return -1;
  size_t o = 0;
  for (size_t i = 0; i < n; i += 4) {
    bool letzter = i + 4 == n;
    int a = wert(in[i]), b = wert(in[i + 1]);
    int c = in[i + 2] == '=' && letzter ? -2 : wert(in[i + 2]);
    int d = in[i + 3] == '=' && letzter ? -2 : wert(in[i + 3]);
    if (a < 0 || b < 0 || c == -1 || d == -1 || (c == -2 && d != -2)) return -1;
    uint32_t v = static_cast<uint32_t>(a) << 18 | static_cast<uint32_t>(b) << 12;
    if (c >= 0) v |= static_cast<uint32_t>(c) << 6;
    if (d >= 0) v |= static_cast<uint32_t>(d);
    size_t k = c < 0 ? 1 : d < 0 ? 2 : 3;
    if (o + k > cap) return -1;
    out[o++] = static_cast<uint8_t>(v >> 16);
    if (k > 1) out[o++] = static_cast<uint8_t>(v >> 8);
    if (k > 2) out[o++] = static_cast<uint8_t>(v);
  }
  return static_cast<long>(o);
}

}  // namespace bcon
