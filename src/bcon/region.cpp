#include "region.h"

#include <stdio.h>
#include <string.h>

namespace bcon {
namespace region {

namespace {
bool gross(char c) { return c >= 'A' && c <= 'Z'; }
bool ziffer(char c) { return c >= '0' && c <= '9'; }
char hoch(char c) { return c >= 'a' && c <= 'z' ? static_cast<char>(c - 32) : c; }
}  // namespace

bool gueltig(const char* r, size_t len) {
  if (!r || len < 2 || len > kMax || !gross(r[0]) || !gross(r[1])) return false;
  for (size_t i = 2; i < len; ++i)
    if (!gross(r[i]) && !ziffer(r[i])) return false;
  return true;
}

bool normalisieren(const char* in, char* out, size_t cap, const char* land_standard) {
  if (cap) out[0] = 0;
  if (!in || cap < kMax + 1) return false;
  char t[kMax + 4];
  size_t n = 0;
  for (const char* p = in; *p; ++p) {
    char c = hoch(*p);
    if (c == ' ' || c == '-' || c == '_') continue;  // Trenner weglassen
    if (n >= sizeof t - 1) return false;
    t[n++] = c;
  }
  t[n] = 0;
  if (n && ziffer(t[0])) {  // nur PLZ: Standardland voranstellen
    if (!land_standard || strlen(land_standard) != 2 || n + 2 > kMax) return false;
    memmove(t + 2, t, n + 1);
    t[0] = hoch(land_standard[0]);
    t[1] = hoch(land_standard[1]);
    n += 2;
  }
  if (!gueltig(t, n)) return false;
  memcpy(out, t, n + 1);
  return true;
}

size_t kuerzen(const char* r, size_t stellen, char* out, size_t cap) {
  size_t len = r ? strlen(r) : 0;
  if (len > 2 + stellen) len = 2 + stellen;
  if (!cap) return 0;
  if (len >= cap) len = cap - 1;
  memcpy(out, r, len);
  out[len] = 0;
  return len;
}

size_t labels(const char* r, size_t len, char* out, size_t cap) {
  if (!gueltig(r, len)) return 0;
  int k = snprintf(out, cap, "[\"L\",\"%s\"]", kNamensraum);
  if (k < 0 || static_cast<size_t>(k) >= cap) return 0;
  size_t o = static_cast<size_t>(k);
  for (size_t stufe = 2; stufe <= len; ++stufe) {
    k = snprintf(out + o, cap - o, ",[\"l\",\"%.*s\",\"%s\"]", static_cast<int>(stufe), r, kNamensraum);
    if (k < 0 || o + static_cast<size_t>(k) >= cap) return 0;
    o += static_cast<size_t>(k);
  }
  return o;
}

}  // namespace region
}  // namespace bcon
