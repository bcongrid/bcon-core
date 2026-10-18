#include "abgleich.h"

#include <string.h>

namespace bcon {
namespace pinnwand {

namespace {

void put32(uint8_t* p, uint32_t v) {
  for (int i = 0; i < 4; i++) p[i] = (uint8_t)(v >> (8 * i));
}
uint32_t get32(const uint8_t* p) {
  return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}
bool kopf2(const uint8_t* p, size_t n, char b) { return n >= 3 && p[0] == 'b' && p[1] == (uint8_t)b && p[2] == kVersion2; }

uint32_t lcg_zustand = 0x9E3779B9u;
uint32_t lcg() { return lcg_zustand = lcg_zustand * 1664525u + 1013904223u; }

}  // namespace

uint32_t uhr_summe(const Uhr& u) {
  uint32_t s = 0;
  for (int i = 0; i < u.n; i++)
    if (u.e[i].nr) s += kennung_key(u.e[i].u, u.e[i].nr);
  return s;
}

// ── Rahmen Version 2 ────────────────────────────────────────
size_t hallo2_kodieren(const Hallo& h, uint8_t* out, size_t cap) {
  if (h.k > kHalloNeuMax) return 0;
  size_t len = 15 + (size_t)h.k * 10;
  if (cap < len) return 0;
  out[0] = 'b';
  out[1] = 'H';
  out[2] = kVersion2;
  memcpy(out + 3, h.absender, 6);
  put32(out + 9, h.summe);
  out[13] = h.anzahl;
  out[14] = h.k;
  for (int i = 0; i < h.k; i++) {
    memcpy(out + 15 + i * 10, h.neu[i].u, 6);
    put32(out + 21 + i * 10, h.neu[i].nr);
  }
  return len;
}

bool hallo2_lesen(const uint8_t* p, size_t n, Hallo& h) {
  if (!kopf2(p, n, 'H') || n < 15) return false;
  uint8_t k = p[14];
  if (k > kHalloNeuMax || n != 15 + (size_t)k * 10) return false;
  memcpy(h.absender, p + 3, 6);
  h.summe = get32(p + 9);
  h.anzahl = p[13];
  h.k = k;
  for (int i = 0; i < k; i++) {
    memcpy(h.neu[i].u, p + 15 + i * 10, 6);
    h.neu[i].nr = get32(p + 21 + i * 10);
  }
  return true;
}

uint8_t anfrage2_teile(const Uhr& u) { return u.n ? (uint8_t)((u.n + kUhrJeRahmen - 1) / kUhrJeRahmen) : 1; }

size_t anfrage2_kodieren(const uint8_t absender[6], const Uhr& u, uint8_t teil, uint8_t* out, size_t cap) {
  uint8_t teile = anfrage2_teile(u);
  if (teil >= teile) return 0;
  int von = teil * kUhrJeRahmen;
  int k = u.n - von;
  if (k > kUhrJeRahmen) k = kUhrJeRahmen;
  if (k < 0) k = 0;
  size_t len = 12 + (size_t)k * 10;
  if (cap < len) return 0;
  out[0] = 'b';
  out[1] = 'S';
  out[2] = kVersion2;
  memcpy(out + 3, absender, 6);
  out[9] = teil;
  out[10] = teile;
  out[11] = (uint8_t)k;
  for (int i = 0; i < k; i++) {
    memcpy(out + 12 + i * 10, u.e[von + i].u, 6);
    put32(out + 18 + i * 10, u.e[von + i].nr);
  }
  return len;
}

bool anfrage2_lesen(const uint8_t* p, size_t n, uint8_t absender[6], uint8_t* teil, uint8_t* teile, Uhr& teiluhr) {
  if (!kopf2(p, n, 'S') || n < 12) return false;
  uint8_t k = p[11];
  if (k > kUhrJeRahmen || n != 12 + (size_t)k * 10 || p[10] == 0 || p[9] >= p[10] || p[10] > 8) return false;
  memcpy(absender, p + 3, 6);
  *teil = p[9];
  *teile = p[10];
  teiluhr.n = 0;
  for (int i = 0; i < k; i++) teiluhr.setzen(p + 12 + i * 10, get32(p + 18 + i * 10));
  return true;
}

// ── Abgleich ────────────────────────────────────────────────
void Abgleich::begin(const uint8_t ich[6], const AbgleichParams& p, UhrFn uhr, SendFn senden,
                     const Lieferquelle& quelle, void* ctx, uint32_t jetzt, RandFn rnd) {
  memcpy(ich_, ich, 6);
  p_ = p;
  uhr_ = uhr;
  senden_ = senden;
  ctx_ = ctx;
  rnd_ = rnd ? rnd : lcg;
  nl_.begin(quelle);
  vorher_.n = 0;
  // Start: zuerst den Altbestand erfragen (Anfrage nach kurzer Zufallszeit), Trickle mit kurzem Abschnitt
  anfrage_geplant_ = true;
  anfrage_um_ = jetzt + p_.neu_max_ms + zufall(p_.anfrage_warte_ms);
  abschnitt_ = p_.trickle_min_ms;
  abschnitt_beginnen(jetzt);
}

uint32_t Abgleich::zufall(uint32_t max) { return max ? rnd_() % (max + 1) : 0; }

// Trickle: neuer Abschnitt der Laenge abschnitt_, Sendezeitpunkt zufaellig in der zweiten Haelfte
void Abgleich::abschnitt_beginnen(uint32_t jetzt) {
  abschnitt_ende_ = jetzt + abschnitt_;
  naechstes_hallo_ = jetzt + abschnitt_ / 2 + zufall(abschnitt_ / 2);
  gehoert_gleich_ = 0;
  gesendet_ = false;
}

void Abgleich::abweichung(uint32_t jetzt) {
  if (abschnitt_ > p_.trickle_min_ms) {
    abschnitt_ = p_.trickle_min_ms;
    abschnitt_beginnen(jetzt);
  }
}

void Abgleich::neu_lokal(uint32_t jetzt) {
  abweichung(jetzt);
  uint32_t t = jetzt + p_.neu_min_ms + zufall(p_.neu_max_ms > p_.neu_min_ms ? p_.neu_max_ms - p_.neu_min_ms : 0);
  if ((int32_t)(naechstes_hallo_ - t) > 0 || gesendet_) {
    naechstes_hallo_ = t;
    gesendet_ = false;
  }
}

void Abgleich::hallo_senden(uint32_t jetzt) {
  static Uhr u;  // 641 B, nicht auf dem Stapel
  uhr_(u, ctx_);
  Hallo h;
  memcpy(h.absender, ich_, 6);
  h.summe = uhr_summe(u);
  h.anzahl = (uint8_t)(u.n > 255 ? 255 : u.n);
  for (int i = 0; i < u.n && h.k < kHalloNeuMax; i++)
    if (u.e[i].nr > vorher_.wert(u.e[i].u)) h.neu[h.k++] = u.e[i];
  vorher_ = u;
  uint8_t r[64];
  size_t n = hallo2_kodieren(h, r, sizeof r);
  if (n) {
    senden_(r, n, ctx_);
    st_.hallo_tx++;
  }
  (void)jetzt;
}

void Abgleich::anfrage_senden() {
  static Uhr u;
  uhr_(u, ctx_);
  uint8_t teile = anfrage2_teile(u);
  uint8_t r[kRahmenMax];
  for (uint8_t t = 0; t < teile; t++) {
    size_t n = anfrage2_kodieren(ich_, u, t, r, sizeof r);
    if (n) senden_(r, n, ctx_);
  }
  st_.anfrage_tx++;
}

void Abgleich::empfangen(const uint8_t* p, size_t n, uint32_t jetzt) {
  if (n >= 3 && p[0] == 'b' && p[1] == 'P') {
    Eintrag e;
    if (eintrag_lesen(p, n, e)) nl_.gehoert(e.ursprung, e.nr, jetzt);
    return;
  }
  static Uhr meine;
  Hallo h;
  if (hallo2_lesen(p, n, h)) {
    if (!memcmp(h.absender, ich_, 6)) return;
    st_.hallo_rx++;
    uhr_(meine, ctx_);
    if (h.summe == uhr_summe(meine)) {
      st_.gleich++;
      if (gehoert_gleich_ < 255) gehoert_gleich_++;   // Trickle: gleiches Hallo gehoert
      return;
    }
    abweichung(jetzt);
    if (!anfrage_geplant_) {  // Staende verschieden: nach Zufallszeit eigene Uhr senden
      anfrage_geplant_ = true;
      anfrage_um_ = jetzt + zufall(p_.anfrage_warte_ms);
    }
    return;
  }
  uint8_t abs[6], teil, teile;
  static Uhr teiluhr;
  if (!anfrage2_lesen(p, n, abs, &teil, &teile, teiluhr) || !memcmp(abs, ich_, 6)) return;
  // Teile je Absender zusammensetzen
  Sammler* s = nullptr;
  for (Sammler& k : sammler_)
    if (k.belegt && !memcmp(k.absender, abs, 6)) s = &k;
  if (!s)
    for (Sammler& k : sammler_)
      if (!k.belegt || (int32_t)(jetzt - k.seit) > (int32_t)p_.sammel_ms) {
        s = &k;
        break;
      }
  if (!s) return;
  if (!s->belegt || s->teile != teile) {
    s->belegt = true;
    memcpy(s->absender, abs, 6);
    s->teile = teile;
    s->da = 0;
    s->seit = jetzt;
    s->uhr.n = 0;
  }
  for (int i = 0; i < teiluhr.n; i++) s->uhr.setzen(teiluhr.e[i].u, teiluhr.e[i].nr);
  s->da |= (uint8_t)(1u << teil);
  if (s->da != (uint8_t)((1u << teile) - 1)) return;
  s->belegt = false;
  st_.anfrage_rx++;
  uhr_(meine, ctx_);
  bool gleich = uhr_summe(s->uhr) == uhr_summe(meine);
  if (anfrage_geplant_ && gleich) {  // ein anderer hat schon denselben Stand gefragt
    anfrage_geplant_ = false;
    st_.unterdrueckt++;
  }
  // Hat der Fragende etwas, das mir fehlt? Dann auch selbst fragen (er liefert dann)
  bool mir_fehlt = false;
  for (int i = 0; i < s->uhr.n && !mir_fehlt; i++)
    if (s->uhr.e[i].nr > meine.wert(s->uhr.e[i].u)) mir_fehlt = true;
  if (!gleich) abweichung(jetzt);
  if (mir_fehlt && !anfrage_geplant_) {
    anfrage_geplant_ = true;
    anfrage_um_ = jetzt + zufall(p_.anfrage_warte_ms);
  }
  if (!gleich)
    nl_.auftrag(s->absender, s->uhr, p_.max_rahmen, jetzt, zufall(p_.liefer_warte_ms), p_.abstand_ms, kAnfrageR);
}

void Abgleich::loop(uint32_t jetzt) {
  if (anfrage_geplant_ && (int32_t)(jetzt - anfrage_um_) >= 0) {
    anfrage_geplant_ = false;
    anfrage_senden();
  }
  if (!gesendet_ && (int32_t)(jetzt - naechstes_hallo_) >= 0) {
    gesendet_ = true;
    if (gehoert_gleich_ < p_.trickle_k)
      hallo_senden(jetzt);
    else
      st_.geschwiegen++;
  }
  if ((int32_t)(jetzt - abschnitt_ende_) >= 0) {   // Abschnitt vorbei, ohne Abweichung: verdoppeln
    abschnitt_ = abschnitt_ * 2 > p_.trickle_max_ms ? p_.trickle_max_ms : abschnitt_ * 2;
    abschnitt_beginnen(jetzt);
  }
  nl_.loop(jetzt);
  st_.ausgelassen = nl_.ausgelassen();
}

}  // namespace pinnwand
}  // namespace bcon
