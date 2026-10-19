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

// Arbeits-Uhren, gemeinsam fuer alle Abgleich-Instanzen (eine Hauptschleife, nie gleichzeitig benutzt; RAM sparen):
// g_arbeit = eigene Uhr (Hallo, Anfrage, Vergleich), g_teil = empfangenes Anfrage-Teilstueck.
Uhr g_arbeit, g_teil;

uint32_t lcg_zustand = 0x9E3779B9u;
uint32_t lcg() { return lcg_zustand = lcg_zustand * 1664525u + 1013904223u; }

int hoechstes_bit(uint64_t v) {
  int i = -1;
  while (v) {
    v >>= 1;
    i++;
  }
  return i;
}

}  // namespace

uint32_t uhr_summe(const Uhr& u) {
  uint32_t s = 0;
  for (int i = 0; i < u.n; i++)
    if (u.e[i].nr) s += kennung_key(u.e[i].u, u.e[i].nr);
  return s;
}

AbgleichParams lora_params() {
  AbgleichParams p;
  p.trickle_min_ms = 120000;   // 2 min
  p.trickle_max_ms = 3600000;  // 60 min
  p.neu_min_ms = 5000;
  p.neu_max_ms = 15000;
  p.anfrage_warte_ms = 5000;
  p.liefer_warte_ms = 0;
  p.abstand_ms = 3000;  // ein LoRa-Paket braucht ~1 s Sendezeit
  p.max_rahmen = 4;
  p.unterdruecken = false;
  p.sammel_ms = 30000;
  p.luecke_ms = 3600000;
  p.bremse_anfrage_ms = 600000;
  p.bremse_hallo_ms = 60000;
  p.budget_je_min = 6;
  return p;
}

// ── Buchfuehrung ────────────────────────────────────────────
UhrBuch::E* UhrBuch::finden(const uint8_t u[6]) {
  for (int i = 0; i < n_; i++)
    if (!memcmp(e_[i].u, u, 6)) return &e_[i];
  return nullptr;
}
const UhrBuch::E* UhrBuch::finden(const uint8_t u[6]) const {
  for (int i = 0; i < n_; i++)
    if (!memcmp(e_[i].u, u, 6)) return &e_[i];
  return nullptr;
}

void UhrBuch::merke(const uint8_t u[6], uint32_t nr, uint32_t zeit, uint32_t jetzt_ms) {
  if (!nr) return;
  E* e = finden(u);
  if (!e) {
    if (n_ < kMax) {
      e = &e_[n_++];
    } else {  // voll: den Ursprung mit dem aeltesten neuesten Eintrag ersetzen (nur wenn der neue juenger ist)
      E* alt = &e_[0];
      for (int i = 1; i < n_; i++)
        if (e_[i].zeit < alt->zeit) alt = &e_[i];
      if (zeit <= alt->zeit) return;
      e = alt;
    }
    memcpy(e->u, u, 6);
    e->bis = 0;
    e->bits = 0;
    e->zeit = 0;
    e->luecke_seit = 0;
    e->geaendert = false;
  }
  if (zeit > e->zeit) e->zeit = zeit;
  if (nr <= e->bis) return;
  uint32_t vorher = e->bis;
  uint32_t d = nr - e->bis - 1;  // Bit d = Nummer bis + 1 + d
  if (d >= 64) {                 // weit voraus: Fenster verschieben, aeltere Luecke aufgeben
    e->bis = nr - 64;
    e->bits = 0;
    d = 63;
  }
  e->bits |= 1ull << d;
  while (e->bits & 1) {  // lueckenlos weiterzaehlen
    e->bits >>= 1;
    e->bis++;
  }
  if (!e->bits)
    e->luecke_seit = 0;
  else if (!e->luecke_seit)
    e->luecke_seit = jetzt_ms | 1;
  if (e->bis != vorher) e->geaendert = true;
}

int UhrBuch::geaenderte_holen(Uhr::E* out, int max) {
  int k = 0;
  for (int i = 0; i < n_; i++) {
    if (!e_[i].geaendert) continue;
    e_[i].geaendert = false;
    if (k < max && e_[i].bis) {
      memcpy(out[k].u, e_[i].u, 6);
      out[k].nr = e_[i].bis;
      k++;
    }
  }
  return k;
}

uint32_t UhrBuch::lueckenlos(const uint8_t u[6]) const {
  const E* e = finden(u);
  return e ? e->bis : 0;
}

bool UhrBuch::hat(const uint8_t u[6], uint32_t nr) const {
  const E* e = finden(u);
  if (!e || !nr) return false;
  if (nr <= e->bis) return true;
  uint32_t d = nr - e->bis - 1;
  return d < 64 && ((e->bits >> d) & 1);
}

int UhrBuch::offene_luecken() const {
  int k = 0;
  for (int i = 0; i < n_; i++)
    if (e_[i].bits) k++;
  return k;
}

int UhrBuch::luecken_schliessen(uint32_t jetzt_ms, uint32_t frist_ms) {
  int k = 0;
  for (int i = 0; i < n_; i++) {
    E& e = e_[i];
    if (!e.bits || (int32_t)(jetzt_ms - e.luecke_seit) < (int32_t)frist_ms) continue;
    e.bis += (uint32_t)hoechstes_bit(e.bits) + 1;
    e.bits = 0;
    e.luecke_seit = 0;
    e.geaendert = true;
    k++;
  }
  return k;
}

void UhrBuch::uhr(Uhr& out, uint32_t jetzt_unix, uint32_t max_alter_s) const {
  out.n = 0;
  bool genommen[kMax] = {};
  while (out.n < Uhr::kMax) {
    int best = -1;
    for (int i = 0; i < n_; i++) {
      const E& e = e_[i];
      if (genommen[i] || !e.bis) continue;
      if (jetzt_unix && e.zeit && max_alter_s && e.zeit + max_alter_s < jetzt_unix) continue;  // zu alt
      if (best < 0) {
        best = i;
        continue;
      }
      const E& b = e_[best];
      if (e.zeit > b.zeit || (e.zeit == b.zeit && memcmp(e.u, b.u, 6) < 0)) best = i;
    }
    if (best < 0) break;
    genommen[best] = true;
    memcpy(out.e[out.n].u, e_[best].u, 6);
    out.e[out.n].nr = e_[best].bis;
    out.n++;
  }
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
void Abgleich::begin(const uint8_t ich[6], const AbgleichParams& p, UhrBuch* buch, SendFn senden,
                     const Lieferquelle& quelle, void* ctx, uint32_t jetzt, RandFn rnd, UnixFn unix) {
  memcpy(ich_, ich, 6);
  buch_ = buch;
  senden_ = senden;
  ctx_ = ctx;
  rnd_ = rnd ? rnd : lcg;
  unix_ = unix;
  nl_.begin(quelle);
  set_params(p);
  // Start: zuerst den Altbestand erfragen (Anfrage nach kurzer Zufallszeit), Trickle mit kurzem Abschnitt
  anfrage_geplant_ = true;
  anfrage_um_ = jetzt + p_.neu_max_ms + zufall(p_.anfrage_warte_ms);
  abschnitt_ = p_.trickle_min_ms;
  abschnitt_beginnen(jetzt);
  luecken_pruefung_ = jetzt;
}

void Abgleich::set_params(const AbgleichParams& p) {
  p_ = p;
  nl_.unterdruecken(p.unterdruecken);
  nl_.budget(p.budget_je_min);
}

uint32_t Abgleich::zufall(uint32_t max) { return max ? rnd_() % (max + 1) : 0; }

void Abgleich::eigene_uhr(Uhr& u) const {
  if (buch_)
    buch_->uhr(u, unix_ ? unix_() : 0, p_.max_alter_s);
  else
    u.n = 0;
}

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

// Mengenbremse je Absender: true = in der Sperrzeit, nicht reagieren. Anfragen: gesperrt wird nur dieselbe Uhr
// (Wiederholung bzw. Faelschung); ein neuer Stand (z. B. Lueckenschluss) kommt durch, die Menge begrenzt das Budget.
bool Abgleich::bremse(const uint8_t absender[6], bool anfrage, uint32_t summe, uint32_t jetzt) {
  Bremse* b = nullptr;
  for (Bremse& x : bremse_)
    if (x.belegt && !memcmp(x.u, absender, 6)) b = &x;
  if (!b) {
    b = &bremse_[bremse_n_++ % 16];  // aeltester Platz im Ring
    memcpy(b->u, absender, 6);
    b->anfrage = b->hallo = b->summe = 0;
    b->belegt = true;
  }
  uint32_t& t = anfrage ? b->anfrage : b->hallo;
  uint32_t sperre = anfrage ? p_.bremse_anfrage_ms : p_.bremse_hallo_ms;
  if (t && (int32_t)(jetzt - t) < (int32_t)sperre && (!anfrage || b->summe == summe)) {
    st_.gebremst++;
    return true;
  }
  t = jetzt | 1;
  if (anfrage) b->summe = summe;
  return false;
}

void Abgleich::hallo_senden(uint32_t jetzt) {
  Uhr& u = g_arbeit;
  eigene_uhr(u);
  Hallo h;
  memcpy(h.absender, ich_, 6);
  h.summe = uhr_summe(u);
  h.anzahl = (uint8_t)(u.n > 255 ? 255 : u.n);
  if (buch_) h.k = (uint8_t)buch_->geaenderte_holen(h.neu, kHalloNeuMax);   // zuletzt geaenderte Urspruenge
  uint8_t r[64];
  size_t n = hallo2_kodieren(h, r, sizeof r);
  if (n) {
    senden_(r, n, ctx_);
    st_.hallo_tx++;
  }
  (void)jetzt;
}

void Abgleich::anfrage_senden() {
  Uhr& u = g_arbeit;
  eigene_uhr(u);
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
  Uhr& meine = g_arbeit;
  Hallo h;
  if (hallo2_lesen(p, n, h)) {
    if (!memcmp(h.absender, ich_, 6)) return;
    st_.hallo_rx++;
    eigene_uhr(meine);
    if (h.summe == uhr_summe(meine)) {
      st_.gleich++;
      if (gehoert_gleich_ < 255) gehoert_gleich_++;  // Trickle: gleiches Hallo gehoert
      return;
    }
    if (bremse(h.absender, false, 0, jetzt)) return;  // Hallo-Flut eines Absenders: nicht jedes Mal reagieren
    abweichung(jetzt);
    if (!anfrage_geplant_) {  // Staende verschieden: nach Zufallszeit eigene Uhr senden
      anfrage_geplant_ = true;
      anfrage_um_ = jetzt + zufall(p_.anfrage_warte_ms);
    }
    return;
  }
  uint8_t abs[6], teil, teile;
  Uhr& teiluhr = g_teil;
  if (!anfrage2_lesen(p, n, abs, &teil, &teile, teiluhr) || !memcmp(abs, ich_, 6)) return;
  if (teile == 1) {  // Normalfall (bis 20 Urspruenge): ohne Sammler
    anfrage_verarbeiten(abs, teiluhr, jetzt);
    return;
  }
  Sammler& s = sammler_;
  bool fremd = s.belegt && memcmp(s.absender, abs, 6);
  if (fremd && (int32_t)(jetzt - s.seit) <= (int32_t)p_.sammel_ms) return;  // belegt: der andere fragt spaeter erneut
  if (!s.belegt || fremd || s.teile != teile) {
    s.belegt = true;
    memcpy(s.absender, abs, 6);
    s.teile = teile;
    s.da = 0;
    s.seit = jetzt;
    s.uhr.n = 0;
  }
  for (int i = 0; i < teiluhr.n; i++) s.uhr.setzen(teiluhr.e[i].u, teiluhr.e[i].nr);
  s.da |= (uint8_t)(1u << teil);
  if (s.da != (uint8_t)((1u << teile) - 1)) return;
  s.belegt = false;
  anfrage_verarbeiten(s.absender, s.uhr, jetzt);
}

void Abgleich::anfrage_verarbeiten(const uint8_t absender[6], const Uhr& uhr, uint32_t jetzt) {
  st_.anfrage_rx++;
  Uhr& meine = g_arbeit;
  eigene_uhr(meine);
  bool gleich = uhr_summe(uhr) == uhr_summe(meine);
  if (anfrage_geplant_ && gleich) {  // ein anderer hat schon denselben Stand gefragt
    anfrage_geplant_ = false;
    st_.unterdrueckt++;
  }
  // Hat der Fragende etwas, das mir fehlt? Dann auch selbst fragen (er liefert dann)
  bool mir_fehlt = false;
  for (int i = 0; i < uhr.n && !mir_fehlt; i++)
    if (uhr.e[i].nr > meine.wert(uhr.e[i].u)) mir_fehlt = true;
  if (!gleich) abweichung(jetzt);
  if (mir_fehlt && !anfrage_geplant_) {
    anfrage_geplant_ = true;
    anfrage_um_ = jetzt + zufall(p_.anfrage_warte_ms);
  }
  if (!gleich && !bremse(absender, true, uhr_summe(uhr), jetzt))  // dieselbe Anfrage hoechstens einmal je Sperrzeit
    nl_.auftrag(absender, uhr, p_.max_rahmen, jetzt, zufall(p_.liefer_warte_ms), p_.abstand_ms, kAnfrageR);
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
  if ((int32_t)(jetzt - abschnitt_ende_) >= 0) {  // Abschnitt vorbei, ohne Abweichung: verdoppeln
    abschnitt_ = abschnitt_ * 2 > p_.trickle_max_ms ? p_.trickle_max_ms : abschnitt_ * 2;
    abschnitt_beginnen(jetzt);
  }
  if (buch_ && (int32_t)(jetzt - luecken_pruefung_) >= 1000) {  // einmal je Sekunde: alte Luecken schliessen
    luecken_pruefung_ = jetzt;
    int k = buch_->luecken_schliessen(jetzt, p_.luecke_ms);
    if (k) {
      st_.luecken_zu += (uint32_t)k;
      abweichung(jetzt);  // Summe hat sich geaendert
    }
  }
  nl_.loop(jetzt);
  st_.ausgelassen = nl_.ausgelassen();
}

}  // namespace pinnwand
}  // namespace bcon
