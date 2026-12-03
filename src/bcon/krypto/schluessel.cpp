#include "schluessel.h"

#include <string.h>

#include "schnorr.h"

namespace bcon {

namespace {
// Ordnung n der Gruppe secp256k1 (big endian)
const uint8_t kN[32] = {0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFE,
                        0xBA, 0xAE, 0xDC, 0xE6, 0xAF, 0x48, 0xA0, 0x3B, 0xBF, 0xD2, 0x5E, 0x8C, 0xD0, 0x36, 0x41, 0x41};

bool plausibel(const uint8_t* k) {
  // 1) mindestens 16 verschiedene Bytewerte (32 echte Zufallsbytes haben im Mittel ~30; < 16 ist praktisch unmoeglich)
  bool da[256] = {};
  int verschieden = 0;
  for (int i = 0; i < 32; ++i)
    if (!da[k[i]]) { da[k[i]] = true; ++verschieden; }
  if (verschieden < 16) return false;
  // 2) keine kurze Wiederholung (Periode 1..8, z. B. ein Zaehler oder ein kopierter 4-Byte-Wert)
  for (int p = 1; p <= 8; ++p) {
    bool wiederholt = true;
    for (int i = p; i < 32 && wiederholt; ++i) wiederholt = k[i] == k[i - p];
    if (wiederholt) return false;
  }
  // 3) kein gleichmaessiger Zaehler (gleiche Differenz von Byte zu Byte, z. B. 1, 2, 3 …)
  bool zaehler = true;
  for (int i = 2; i < 32 && zaehler; ++i)
    zaehler = static_cast<uint8_t>(k[i] - k[i - 1]) == static_cast<uint8_t>(k[1] - k[0]);
  if (zaehler) return false;
  return true;
}
}  // namespace

bool schluessel_gueltig(const uint8_t sk[32]) {
  if (!sk) return false;
  bool null = true;
  for (int i = 0; i < 32; ++i) null = null && sk[i] == 0;
  if (null || memcmp(sk, kN, 32) >= 0) return false;   // 0 < sk < n
  return plausibel(sk);
}

bool schluessel_oeffentlich(const uint8_t sk[32], uint8_t pk[32]) {
  uint8_t p33[33];
  if (!sk || !pk || !pubkey33(sk, p33)) return false;
  memcpy(pk, p33 + 1, 32);
  return true;
}

bool schluessel_erzeugen(void (*zufall)(uint8_t* p, size_t n), uint8_t sk[32], uint8_t* pk) {
  if (!zufall || !sk) return false;
  for (int versuch = 0; versuch < 8; ++versuch) {
    zufall(sk, 32);
    if (schluessel_gueltig(sk) && (!pk || schluessel_oeffentlich(sk, pk))) return true;
  }
  memset(sk, 0, 32);
  return false;
}

}  // namespace bcon
