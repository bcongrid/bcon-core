#include "zeitdienst.h"

#include <stdio.h>
#include <string.h>

#include "../krypto/schnorr.h"
#include "../krypto/sha256.h"

namespace bcon {
namespace zeit {

namespace {
void put64(uint8_t* p, int64_t v) {
  uint64_t u = static_cast<uint64_t>(v);
  for (int i = 0; i < 8; ++i) p[i] = static_cast<uint8_t>(u >> (8 * i));
}
int64_t get64(const uint8_t* p) {
  uint64_t u = 0;
  for (int i = 7; i >= 0; --i) u = u << 8 | p[i];
  return static_cast<int64_t>(u);
}
void signierbar(const Antwort& a, uint8_t h[32]) {
  uint8_t b[4 + 8 + 24 + 1];
  memcpy(b, "BCZ1", 4);
  memcpy(b + 4, a.nonce, 8);
  put64(b + 12, a.t1), put64(b + 20, a.t2), put64(b + 28, a.t3);
  b[36] = a.stufe;
  sha256(b, sizeof b, h);
}
void fehler(char* f, size_t cap, const char* t) {
  if (f && cap) snprintf(f, cap, "%s", t);
}
}  // namespace

bool antworten(const Frage& f, int64_t t2, int64_t t3, uint8_t stufe, const uint8_t sk[32], Antwort& a) {
  memcpy(a.nonce, f.nonce, 8);
  a.t1 = f.t1, a.t2 = t2, a.t3 = t3, a.stufe = stufe;
  uint8_t h[32];
  signierbar(a, h);
  return schnorr_signieren(sk, h, nullptr, a.sig, a.pk);
}

void frage_kodieren(const Frage& f, uint8_t o[kFrage]) {
  memcpy(o, f.nonce, 8);
  put64(o + 8, f.t1);
}

bool frage_dekodieren(const uint8_t* p, size_t n, Frage& f) {
  if (n != kFrage) return false;
  memcpy(f.nonce, p, 8);
  f.t1 = get64(p + 8);
  return true;
}

void kodieren(const Antwort& a, uint8_t o[kAntwort]) {
  memcpy(o, a.nonce, 8);
  put64(o + 8, a.t1), put64(o + 16, a.t2), put64(o + 24, a.t3);
  o[32] = a.stufe;
  memcpy(o + 33, a.pk, 32);
  memcpy(o + 65, a.sig, 64);
}

bool dekodieren(const uint8_t* p, size_t n, Antwort& a) {
  if (n != kAntwort) return false;
  memcpy(a.nonce, p, 8);
  a.t1 = get64(p + 8), a.t2 = get64(p + 16), a.t3 = get64(p + 24);
  a.stufe = p[32];
  memcpy(a.pk, p + 33, 32);
  memcpy(a.sig, p + 65, 64);
  return true;
}

int pruefen(const Frage& f, const Antwort& a, int64_t t4, const uint8_t (*zug)[32], size_t n_zug, Probe& p,
            char* fe, size_t cap) {
  if (memcmp(a.nonce, f.nonce, 8) || a.t1 != f.t1) return fehler(fe, cap, "passt nicht zur Frage"), 1;
  bool bekannt = false;
  for (size_t i = 0; i < n_zug && !bekannt; ++i) bekannt = !memcmp(zug[i], a.pk, 32);
  if (!bekannt) return fehler(fe, cap, "Zeitgeber nicht zugelassen"), 2;
  if (a.stufe >= kStufeMax) return fehler(fe, cap, "Stufe zu schlecht"), 3;
  if (a.t3 < a.t2 || t4 < a.t1) return fehler(fe, cap, "Zeiten unplausibel"), 4;
  int64_t laufzeit = (t4 - a.t1) - (a.t3 - a.t2);
  if (laufzeit < 0 || laufzeit > kLaufzeitMax) return fehler(fe, cap, "Laufzeit zu lang"), 5;
  uint8_t h[32];
  signierbar(a, h);
  if (!schnorr_pruefen(a.pk, h, a.sig)) return fehler(fe, cap, "Signatur ungueltig"), 6;
  p.abweichung = ((a.t2 - a.t1) + (a.t3 - t4)) / 2;
  p.laufzeit = laufzeit;
  p.stufe = a.stufe;
  return 0;
}

bool auswerten(const Probe* p, size_t n, int64_t& abw, uint8_t& stufe, size_t* genutzt) {
  if (n < kMinQuellen || n > 16) return false;
  int64_t w[16];
  for (size_t i = 0; i < n; ++i) w[i] = p[i].abweichung;
  for (size_t i = 1; i < n; ++i)
    for (size_t j = i; j > 0 && w[j - 1] > w[j]; --j) {
      int64_t t = w[j];
      w[j] = w[j - 1], w[j - 1] = t;
    }
  int64_t median = n % 2 ? w[n / 2] : (w[n / 2 - 1] + w[n / 2]) / 2;
  // Ausreisser weg, dann Mittel der Uebrigen gewichtet nach kurzer Laufzeit (genauer)
  int64_t summe = 0, gewicht = 0;
  size_t k = 0;
  uint8_t beste = 255;
  for (size_t i = 0; i < n; ++i) {
    int64_t d = p[i].abweichung - median;
    if (d < -kAusreisser || d > kAusreisser) continue;
    int64_t g = 1 + kLaufzeitMax / (1 + p[i].laufzeit);
    summe += p[i].abweichung * g, gewicht += g, ++k;
    if (p[i].stufe < beste) beste = p[i].stufe;
  }
  if (genutzt) *genutzt = k;
  if (k < kMinQuellen) return false;
  abw = summe / gewicht;
  stufe = static_cast<uint8_t>(beste + 1);
  return true;
}

}  // namespace zeit
}  // namespace bcon
