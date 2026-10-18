#include "netz.h"

#include <string.h>

namespace bcon {
namespace netz {

void v4_abbilden(uint32_t v4_netz, uint8_t a[16]) {
  memset(a, 0, 10);
  a[10] = a[11] = 0xFF;
  memcpy(a + 12, &v4_netz, 4);  // Netzreihenfolge bleibt Byte fuer Byte erhalten
}

bool lokal(const uint8_t a[16], const uint8_t (*eigen)[16], int n) {
  static const uint8_t kMap[12] = {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xFF, 0xFF};
  if (!memcmp(a, kMap, 12)) {
    const uint8_t* v = a + 12;
    return v[0] == 10 || v[0] == 127 || (v[0] == 172 && (v[1] & 0xF0) == 16) || (v[0] == 192 && v[1] == 168) ||
           (v[0] == 169 && v[1] == 254);
  }
  static const uint8_t kLoop[16] = {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1};
  if (!memcmp(a, kLoop, 16)) return true;
  if (a[0] == 0xFE && (a[1] & 0xC0) == 0x80) return true;  // fe80::/10
  if ((a[0] & 0xFE) == 0xFC) return true;                   // fc00::/7
  if ((a[0] & 0xE0) != 0x20) return false;                  // nur global unicast 2000::/3 vergleichen
  for (int i = 0; i < n; ++i)
    if ((eigen[i][0] & 0xE0) == 0x20 && !memcmp(a, eigen[i], 8)) return true;
  return false;
}

}  // namespace netz
}  // namespace bcon
