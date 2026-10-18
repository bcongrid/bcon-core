#include "fremdbremse.h"

#include <string.h>

namespace bcon {
namespace fremdbremse {

void netz_von(const uint8_t ip[16], uint8_t out[8]) {
  static const uint8_t kV4[12] = {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff};
  if (!memcmp(ip, kV4, 12)) {
    out[0] = out[1] = 0xff;
    memcpy(out + 2, ip + 12, 4);
    out[6] = out[7] = 0;
  } else {
    memcpy(out, ip, 7);
    out[7] = 0;
  }
}

bool Bremse::erlaubt(const uint8_t ip[16], uint32_t jetzt_ms) {
  if (!je_min_) return true;
  uint8_t k[8];
  netz_von(ip, k);
  Eintrag* frei = nullptr;
  Eintrag* aeltester = &e_[0];
  for (Eintrag& e : e_) {
    if (e.belegt && jetzt_ms - e.seit >= kFensterMs) e.belegt = false;  // Fenster vorbei: vergessen
    if (e.belegt && !memcmp(e.netz, k, 8)) {
      if (e.n >= je_min_) {
        ++gebremst_;
        return false;
      }
      ++e.n;
      return true;
    }
    if (!e.belegt && !frei) frei = &e;
    if (e.belegt && jetzt_ms - e.seit > jetzt_ms - aeltester->seit) aeltester = &e;
  }
  // neues Netz; Tabelle voll -> den aeltesten Eintrag ersetzen (viele verschiedene Absender = keiner dominiert)
  Eintrag* z = frei ? frei : aeltester;
  memcpy(z->netz, k, 8);
  z->n = 1;
  z->belegt = true;
  z->seit = jetzt_ms;
  return true;
}

}  // namespace fremdbremse
}  // namespace bcon
