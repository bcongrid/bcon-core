#include "pinnwand.h"

#include <string.h>

#include "../krypto/sha256.h"

namespace bcon {
namespace pinnwand {

namespace {

// Symbole wie in der b:con-box (UTF-8)
const Art kAbsichten[] = {
    // Laufzeit hoechstens 7 Tage (Relay-Grenze fuer expiration, Nutzerin 18.10.2026: "7 Tage passt vorerst")
    {kSuche, "suche", "\xF0\x9F\x99\x8B", 168},      // 🙋 7 Tage
    {kBiete, "biete", "\xF0\x9F\xA4\x9D", 168},      // 🤝 7 Tage
    {kInfo, "info", "\xE2\x84\xB9\xEF\xB8\x8F", 168},  // ℹ️ 7 Tage
    {kTreff, "treff", "\xF0\x9F\x93\x8D", 72},       // 📍 3 Tage (bis Datum: spaeter)
    {kChat, "chat", "\xF0\x9F\x92\xAC", 72},         // 💬 3 Tage
    {kVermisst, "vermisst", "\xF0\x9F\x94\x8E", 168},  // 🔎 7 Tage
};
const Art kSachgebiete[] = {
    {kKeins, "", "", 0},
    {kUnterkunft, "unterkunft", "\xF0\x9F\x8F\xA0", 0},  // 🏠
    {kTransport, "transport", "\xF0\x9F\x9A\x97", 0},    // 🚗
    {kNahrung, "nahrung", "\xF0\x9F\x8D\x9E", 0},        // 🍞
    {kWasser, "wasser", "\xF0\x9F\x92\xA7", 0},          // 💧
    {kStrom, "strom", "\xE2\x9A\xA1", 0},                // ⚡
    {kMedizin, "medizin", "\xF0\x9F\x92\x8A", 0},        // 💊
};

void put16(uint8_t* p, uint16_t v) {
  p[0] = (uint8_t)v;
  p[1] = (uint8_t)(v >> 8);
}
void put32(uint8_t* p, uint32_t v) {
  for (int i = 0; i < 4; i++) p[i] = (uint8_t)(v >> (8 * i));
}
uint16_t get16(const uint8_t* p) { return (uint16_t)(p[0] | (p[1] << 8)); }
uint32_t get32(const uint8_t* p) {
  return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

// Laenge, die hoechstens max Bytes hat und kein UTF-8-Zeichen zerschneidet
size_t utf8_kuerzen(const char* s, size_t n, size_t max) {
  if (n <= max) return n;
  size_t k = max;
  while (k > 0 && ((uint8_t)s[k] & 0xC0) == 0x80) k--;
  return k;
}

size_t name_laenge(const char* name) {
  size_t n = strnlen(name, kNameMax);
  return utf8_kuerzen(name, n, kNameMax);
}

bool name_lesen(const uint8_t* p, size_t n, size_t* off, char* name) {
  if (*off >= n) return false;
  size_t l = p[(*off)++];
  if (l > kNameMax || *off + l > n) return false;
  memcpy(name, p + *off, l);
  name[l] = 0;
  *off += l;
  return true;
}

bool kopf(const uint8_t* p, size_t n, char buchstabe) {
  return n >= 3 && p[0] == 'b' && p[1] == (uint8_t)buchstabe && p[2] == kVersion;
}

}  // namespace

const Art* absicht(uint8_t code) {
  for (const Art& a : kAbsichten)
    if (a.code == code) return &a;
  return nullptr;
}
const Art* sachgebiet(uint8_t code) {
  for (const Art& a : kSachgebiete)
    if (a.code == code) return &a;
  return nullptr;
}
const Art* absicht_wort(const char* wort) {
  if (!wort) return nullptr;
  for (const Art& a : kAbsichten)
    if (!strcmp(a.wort, wort)) return &a;
  return nullptr;
}
const Art* sachgebiet_wort(const char* wort) {
  if (!wort || !*wort) return nullptr;
  for (const Art& a : kSachgebiete)
    if (a.code != kKeins && !strcmp(a.wort, wort)) return &a;
  return nullptr;
}

bool aus_typ(const char* typ, uint8_t* absicht_out, uint8_t* sach_out) {
  if (const Art* a = absicht_wort(typ)) {
    *absicht_out = a->code;
    *sach_out = kKeins;
    return true;
  }
  if (const Art* s = sachgebiet_wort(typ)) {
    *absicht_out = kInfo;
    *sach_out = s->code;
    return true;
  }
  *absicht_out = kChat;
  *sach_out = kKeins;
  return false;
}

const char* als_typ(uint8_t absicht_code, uint8_t sach) {
  const Art* s = sachgebiet(sach);
  if (s && s->code != kKeins) return s->wort;
  const Art* a = absicht(absicht_code);
  return a ? a->wort : "chat";
}

RahmenTyp rahmen_typ(const uint8_t* p, size_t n) {
  if (n < 3 || p[0] != 'b') return kKeinRahmen;
  if (p[1] == 'H' || p[1] == 'S') return p[2] == kVersion2 ? (p[1] == 'H' ? kHalloR : kAnfrageR) : kKeinRahmen;
  if (p[2] != kVersion) return kKeinRahmen;
  switch (p[1]) {
    case 'P': return kEintragR;
    case 'F': return kFolgeR;
    case 'C': return kCheckinR;
    case 'H': return kHalloR;
    case 'S': return kAnfrageR;
    case 'Q': return kSiegelR;
    case 'X': return kFunktestR;
    case 'Z': return kZeitR;
    default: return kKeinRahmen;
  }
}

// ── Eintrag ─────────────────────────────────────────────────
size_t eintrag_kodieren(const Eintrag& e, uint8_t* out, size_t cap) {
  size_t nl = name_laenge(e.name);
  size_t kopf_n = kKopfEintrag + nl;
  if (cap > kRahmenMax) cap = kRahmenMax;
  if (cap < kopf_n) return 0;
  uint8_t* p = out;
  p[0] = 'b';
  p[1] = 'P';
  p[2] = kVersion;
  memcpy(p + 3, e.ursprung, 6);
  put32(p + 9, e.nr);
  p[13] = e.hops;
  put16(p + 14, e.ziel);
  p[16] = e.absicht;
  p[17] = e.sach;
  put16(p + 18, e.rest_h);
  put32(p + 20, e.zeit);
  memcpy(p + 24, e.hash, 4);
  // p[28..30]: frei (0), Platz fuer spaetere Felder ohne neue Version
  p[28] = p[29] = p[30] = 0;
  p[31] = (uint8_t)nl;
  memcpy(p + 32, e.name, nl);
  size_t tn = e.text ? utf8_kuerzen(e.text, e.text_n, cap - kopf_n) : 0;
  if (tn) memcpy(p + kopf_n, e.text, tn);
  return kopf_n + tn;
}

bool eintrag_lesen(const uint8_t* p, size_t n, Eintrag& e) {
  if (!kopf(p, n, 'P') || n < kKopfEintrag || n > kRahmenMax) return false;
  memcpy(e.ursprung, p + 3, 6);
  e.nr = get32(p + 9);
  e.hops = p[13];
  e.ziel = get16(p + 14);
  e.absicht = p[16];
  e.sach = p[17];
  e.rest_h = get16(p + 18);
  e.zeit = get32(p + 20);
  memcpy(e.hash, p + 24, 4);
  size_t off = 31;
  if (!name_lesen(p, n, &off, e.name)) return false;
  if (!absicht(e.absicht) || !sachgebiet(e.sach) || e.nr == 0) return false;
  e.text = (const char*)p + off;
  e.text_n = (uint16_t)(n - off);
  return true;
}

bool eintrag_hops_setzen(uint8_t* p, size_t n, uint8_t hops) {
  if (!kopf(p, n, 'P') || n < kKopfEintrag) return false;
  p[13] = hops;
  return true;
}

// ── Folge ───────────────────────────────────────────────────
size_t folge_kodieren(const Folge& f, uint8_t* out, size_t cap) {
  if (cap < (f.hat_bezug ? 64u : 32u)) return 0;
  out[0] = 'b';
  out[1] = 'F';
  out[2] = kVersion;
  memcpy(out + 3, f.ursprung, 6);
  put32(out + 9, f.nr);
  out[13] = f.art;
  memcpy(out + 14, f.von, 6);
  put32(out + 20, f.von_nr);
  memcpy(out + 24, f.geheimnis, 8);
  if (!f.hat_bezug) return 32;
  memcpy(out + 32, f.bezug_id, 32);
  return 64;
}

bool folge_lesen(const uint8_t* p, size_t n, Folge& f) {
  if (!kopf(p, n, 'F') || (n != 32 && n != 64)) return false;
  memcpy(f.ursprung, p + 3, 6);
  f.nr = get32(p + 9);
  f.art = p[13];
  memcpy(f.von, p + 14, 6);
  f.von_nr = get32(p + 20);
  memcpy(f.geheimnis, p + 24, 8);
  f.hat_bezug = n == 64;
  if (f.hat_bezug) memcpy(f.bezug_id, p + 32, 32);
  return f.art >= kPlus1 && f.art <= kWeg && f.nr != 0 && f.von_nr != 0;
}

void geheimnis_hash(const uint8_t geheimnis[8], uint8_t hash[4]) {
  uint8_t h[32];
  sha256(geheimnis, 8, h);
  memcpy(hash, h, 4);
}

bool folge_berechtigt(const Folge& f, const uint8_t hash_des_eintrags[4]) {
  if (f.art == kPlus1) return true;
  static const uint8_t null4[4] = {};
  if (!memcmp(hash_des_eintrags, null4, 4)) return false;  // Eintrag ist nicht zuruecknehmbar
  uint8_t h[4];
  geheimnis_hash(f.geheimnis, h);
  return !memcmp(h, hash_des_eintrags, 4);
}

// ── Check-in ────────────────────────────────────────────────
size_t checkin_kodieren(const Checkin& c, uint8_t* out, size_t cap) {
  size_t nl = name_laenge(c.name);
  size_t len = 3 + 6 + 4 + 4 + 1 + 1 + nl;
  if (cap < len || nl == 0) return 0;
  out[0] = 'b';
  out[1] = 'C';
  out[2] = kVersion;
  memcpy(out + 3, c.ursprung, 6);
  put32(out + 9, c.nr);
  put32(out + 13, c.plz);
  out[17] = c.status;
  out[18] = (uint8_t)nl;
  memcpy(out + 19, c.name, nl);
  return len;
}

size_t funktest_kodieren(const Funktest& f, uint8_t* out, size_t cap) {
  if (cap < kFunktestLen || f.nr == 0) return 0;
  out[0] = 'b';
  out[1] = 'X';
  out[2] = kVersion;
  memcpy(out + 3, f.absender, 6);
  put32(out + 9, f.nr);
  out[13] = (uint8_t)f.tx_dbm;
  memcpy(out + 14, f.partner, 6);
  out[20] = (uint8_t)f.p_rssi;
  out[21] = f.p_quote;
  out[22] = f.p_lr;
  return kFunktestLen;
}

bool funktest_lesen(const uint8_t* p, size_t n, Funktest& f) {
  if (n != kFunktestLen || p[0] != 'b' || p[1] != 'X' || p[2] != kVersion) return false;
  memcpy(f.absender, p + 3, 6);
  f.nr = get32(p + 9);
  f.tx_dbm = (int8_t)p[13];
  memcpy(f.partner, p + 14, 6);
  f.p_rssi = (int8_t)p[20];
  f.p_quote = p[21];
  f.p_lr = p[22];
  return f.nr != 0 && (f.p_quote <= 100 || f.p_quote == kQuoteUnbekannt);
}

// ── Zeit (bZ) ────────────────────────────────────────────────
size_t zeit_kodieren(const Zeit& z, uint8_t* out, size_t cap) {
  if (cap < kZeitLen || !z.zeit_ms || z.stufe > kZeitStufeMax) return 0;
  out[0] = 'b';
  out[1] = 'Z';
  out[2] = kVersion;
  for (int i = 0; i < 8; i++) out[3 + i] = (uint8_t)(z.zeit_ms >> (8 * i));
  out[11] = z.guete;
  out[12] = z.stufe;
  memcpy(out + 13, z.ursprung, 6);
  memcpy(out + 19, z.sig, 64);
  return kZeitLen;
}

bool zeit_lesen(const uint8_t* p, size_t n, Zeit& z) {
  if (n != kZeitLen || p[0] != 'b' || p[1] != 'Z' || p[2] != kVersion) return false;
  z.zeit_ms = 0;
  for (int i = 7; i >= 0; i--) z.zeit_ms = (z.zeit_ms << 8) | p[3 + i];
  z.guete = p[11];
  z.stufe = p[12];
  memcpy(z.ursprung, p + 13, 6);
  memcpy(z.sig, p + 19, 64);
  return z.zeit_ms != 0 && z.guete >= kGueteHandy && z.guete <= kGueteGps && z.stufe <= kZeitStufeMax;
}

void zeit_nachricht(const Zeit& z, uint8_t hash[32]) {
  uint8_t m[4 + 8 + 1 + 1 + 6] = {'B', 'C', 'Z', '0'};
  for (int i = 0; i < 8; i++) m[4 + i] = (uint8_t)(z.zeit_ms >> (8 * i));
  m[12] = z.guete;
  m[13] = z.stufe;
  memcpy(m + 14, z.ursprung, 6);
  sha256(m, sizeof m, hash);
}

bool Zeitwahl::probe(const Zeit& z, bool bekannt, uint64_t empfang_ms, uint8_t weg) {
  if (z.stufe > kZeitStufeMax) return false;
  P* ziel = nullptr;
  for (P& x : p_)
    if (x.belegt && !memcmp(x.u, z.ursprung, 6)) ziel = &x;
  if (ziel && z.zeit_ms <= ziel->zeit_ms) return false;  // nicht neuer als die letzte: Wiederholung
  if (!ziel)
    for (P& x : p_)
      if (!x.belegt) { ziel = &x; break; }
  if (!ziel) {  // voll: aelteste ersetzen
    ziel = &p_[0];
    for (P& x : p_)
      if (x.t < ziel->t) ziel = &x;
  }
  ziel->belegt = true;
  memcpy(ziel->u, z.ursprung, 6);
  ziel->versatz = (int64_t)z.zeit_ms - (int64_t)empfang_ms;
  ziel->zeit_ms = z.zeit_ms;
  ziel->guete = z.guete;
  ziel->lora = weg == kWegLora;
  ziel->stufe = (uint8_t)(z.stufe + (ziel->lora ? 1 : 0));
  ziel->bekannt = bekannt;
  ziel->t = empfang_ms;
  return true;
}

int Zeitwahl::anzahl(uint64_t jetzt_ms) const {
  int k = 0;
  for (const P& x : p_)
    if (x.belegt && jetzt_ms - x.t <= kFrischMs) k++;
  return k;
}

namespace {
int64_t median(int64_t* v, int n) {
  for (int i = 1; i < n; i++)
    for (int j = i; j > 0 && v[j - 1] > v[j]; j--) {
      int64_t t = v[j];
      v[j] = v[j - 1];
      v[j - 1] = t;
    }
  return n % 2 ? v[n / 2] : (v[n / 2 - 1] + v[n / 2]) / 2;
}
}  // namespace

bool Zeitwahl::waehlen(bool lora, uint64_t jetzt_ms, uint64_t& unix_ms, uint8_t* guete, uint8_t* stufe,
                       int* quellen) const {
  int64_t v[kProben];
  const int64_t einig = lora ? kEinigLoraMs : kEinigMs;
  auto frisch = [&](const P& x) { return x.belegt && x.lora == lora && jetzt_ms - x.t <= kFrischMs; };
  // (a) zugelassen, Stufe <= 1: beste Guete, dann kleinste Stufe
  int bg = -1, bs = 99;
  for (const P& x : p_)
    if (frisch(x) && x.bekannt && x.stufe <= 1 && (x.guete > bg || (x.guete == bg && x.stufe < bs))) {
      bg = x.guete;
      bs = x.stufe;
    }
  int n = 0;
  bool fremd = false;
  if (bg >= 0) {
    for (const P& x : p_)
      if (frisch(x) && x.bekannt && x.guete == bg && x.stufe == bs) v[n++] = x.versatz;
  } else {
    // (b) zugelassene bzw. (c) auch fremde: Einigkeit mehrerer Quellen
    for (int runde = 0; runde < 2 && n == 0; runde++) {
      bool nur_bekannt = runde == 0;
      if (!nur_bekannt && !fremde_mehrheit) break;
      int64_t w[kProben];
      int k = 0;
      for (const P& x : p_)
        if (frisch(x) && (x.bekannt || !nur_bekannt)) w[k++] = x.versatz;
      int mind = nur_bekannt ? 3 : kFremdeMin;
      if (k < mind) continue;
      int64_t m = median(w, k);
      bg = 0;
      bs = 0;
      for (const P& x : p_)
        if (frisch(x) && (x.bekannt || !nur_bekannt) && x.versatz - m <= einig && m - x.versatz <= einig) {
          v[n++] = x.versatz;
          if (x.guete > bg) bg = x.guete;
          if (x.stufe > bs) bs = x.stufe;
        }
      if (n < mind) n = 0;
      fremd = !nur_bekannt;
    }
    if (!n) return false;
    if (fremd && bg > kGueteMesh) bg = kGueteMesh;  // ungepruefte Mehrheit: hoechstens Guete Mesh
  }
  unix_ms = (uint64_t)((int64_t)jetzt_ms + median(v, n));
  if (guete) *guete = (uint8_t)bg;
  if (stufe) *stufe = (uint8_t)(bs + 1 > kZeitStufeMax ? kZeitStufeMax : bs + 1);
  if (quellen) *quellen = n;
  return true;
}

bool Zeitwahl::ergebnis(uint64_t jetzt_ms, uint64_t& unix_ms, uint8_t* guete, uint8_t* stufe, int* quellen) const {
  bool esp_frisch = false;
  for (const P& x : p_)
    if (x.belegt && !x.lora && jetzt_ms - x.t <= kFrischMs) esp_frisch = true;
  if (waehlen(false, jetzt_ms, unix_ms, guete, stufe, quellen)) return true;
  return !esp_frisch && waehlen(true, jetzt_ms, unix_ms, guete, stufe, quellen);  // LoRa nur ohne ESP-NOW
}

bool checkin_lesen(const uint8_t* p, size_t n, Checkin& c) {
  if (!kopf(p, n, 'C') || n < 19) return false;
  memcpy(c.ursprung, p + 3, 6);
  c.nr = get32(p + 9);
  c.plz = get32(p + 13);
  c.status = p[17];
  size_t off = 18;
  if (!name_lesen(p, n, &off, c.name)) return false;
  return off == n && c.name[0] && c.nr != 0 && c.plz <= 99999 && c.status <= kHilfe;
}

// ── Vektoruhr ───────────────────────────────────────────────
bool Uhr::setzen(const uint8_t u[6], uint32_t nr) {
  for (int i = 0; i < n; i++)
    if (!memcmp(e[i].u, u, 6)) {
      if (nr > e[i].nr) e[i].nr = nr;
      return true;
    }
  if (n >= kMax) return false;
  memcpy(e[n].u, u, 6);
  e[n].nr = nr;
  n++;
  return true;
}

uint32_t Uhr::wert(const uint8_t u[6]) const {
  for (int i = 0; i < n; i++)
    if (!memcmp(e[i].u, u, 6)) return e[i].nr;
  return 0;
}

// ── Nachliefern ─────────────────────────────────────────────
bool Nachliefern::auftrag(const uint8_t ziel[6], const Uhr& uhr, int max_rahmen, uint32_t jetzt, uint32_t start_in_ms,
                          uint16_t abstand_ms, RahmenTyp art) {
  int frei = -1;
  for (int i = 0; i < kAuftraege; i++) {
    if (a_[i].belegt && !memcmp(a_[i].ziel, ziel, 6) && a_[i].art == art) {
      frei = i;  // ersetzen
      break;
    }
    if (!a_[i].belegt && frei < 0) frei = i;
  }
  if (frei < 0 || !q_.hoechste || !q_.niedrigste || !q_.lesen || !q_.senden) {
    verworfen_++;
    return false;
  }
  Auftrag& a = a_[frei];
  a.belegt = true;
  memcpy(a.ziel, ziel, 6);
  a.uhr = uhr;
  a.cur = q_.hoechste(q_.ctx);
  a.low = q_.niedrigste(q_.ctx);
  a.sent = 0;
  a.max = max_rahmen;
  a.naechst = jetzt + start_in_ms;
  a.start = jetzt;
  a.abstand = abstand_ms;
  a.art = art;
  return true;
}

void Nachliefern::gehoert(const uint8_t ursprung[6], uint32_t nr, uint32_t jetzt) {
  gehoert_[gehoert_n_++ % 32] = {kennung_key(ursprung, nr), jetzt};
}

bool Nachliefern::schon_gehoert(uint32_t key, uint32_t seit) const {
  for (const Gehoert& g : gehoert_)
    if (g.key == key && (int32_t)(g.t - seit) >= 0) return true;
  return false;
}

bool Nachliefern::aktiv() const {
  for (const Auftrag& a : a_)
    if (a.belegt) return true;
  return false;
}

void Nachliefern::loop(uint32_t jetzt) {
  static char text[kRahmenMax];
  static uint8_t rahmen[kRahmenMax];
  if (budget_ && (int32_t)(jetzt - fenster_start_) >= 60000) {
    fenster_start_ = jetzt;
    im_fenster_ = 0;
  }
  for (Auftrag& a : a_) {
    if (!a.belegt || (int32_t)(jetzt - a.naechst) < 0) continue;
    if (budget_ && im_fenster_ >= budget_) {   // Budget der Minute aufgebraucht: spaeter weiter
      gebremst_++;
      a.naechst = fenster_start_ + 60000;
      continue;
    }
    bool einer = false;
    while (a.cur >= a.low && a.cur > 0 && a.sent < a.max && !einer) {
      Eintrag e;
      uint32_t num = a.cur--;
      if (!q_.lesen(num, e, text, sizeof text, q_.ctx)) continue;
      if (!memcmp(e.ursprung, a.ziel, 6)) continue;      // eigene kennt die Gegenstelle
      if (e.nr <= a.uhr.wert(e.ursprung)) continue;      // hat sie schon
      if (unterdruecken_ && schon_gehoert(kennung_key(e.ursprung, e.nr), a.start)) {   // ein anderer war schneller
        ausgelassen_++;
        continue;
      }
      e.hops = q_.hops_sync;
      size_t n = eintrag_kodieren(e, rahmen, sizeof rahmen);
      if (!n) continue;
      Siegel sg;
      if (q_.siegel && q_.siegel(num, sg, q_.ctx)) {
        uint8_t sr[112];
        size_t sn = siegel_kodieren(sg, sr, sizeof sr);
        if (sn) q_.senden(sr, sn, q_.ctx);
      }
      q_.senden(rahmen, n, q_.ctx);
      a.sent++;
      gesendet_++;
      im_fenster_++;
      einer = true;
    }
    bool mehr = a.cur >= a.low && a.cur > 0 && a.sent < a.max;
    if (einer && mehr)
      a.naechst = jetzt + a.abstand;
    else
      a.belegt = false;
  }
}

// ── Kennung ─────────────────────────────────────────────────
uint32_t kennung_key(const uint8_t ursprung[6], uint32_t nr) {
  uint32_t h = 2166136261u;
  for (int i = 0; i < 6; i++) h = (h ^ ursprung[i]) * 16777619u;
  for (int i = 0; i < 4; i++) h = (h ^ (uint8_t)(nr >> (8 * i))) * 16777619u;
  return h ? h : 1;
}

void ursprung_aus_pubkey(const uint8_t pubkey[32], uint8_t ursprung[6]) { memcpy(ursprung, pubkey, 6); }

// ── Siegel ──────────────────────────────────────────────────
size_t siegel_kodieren(const Siegel& s, uint8_t* out, size_t cap) {
  if (cap < 112 || !s.created_at) return 0;
  out[0] = 'b';
  out[1] = 'Q';
  out[2] = kVersion;
  memcpy(out + 3, s.pubkey, 32);
  put32(out + 35, s.nr);
  out[39] = s.art;
  put32(out + 40, s.created_at);
  put32(out + 44, s.ablauf);
  memcpy(out + 48, s.sig, 64);
  return 112;
}

bool siegel_lesen(const uint8_t* p, size_t n, Siegel& s) {
  if (!kopf(p, n, 'Q') || n != 112) return false;
  memcpy(s.pubkey, p + 3, 32);
  s.nr = get32(p + 35);
  s.art = p[39];
  s.created_at = get32(p + 40);
  s.ablauf = get32(p + 44);
  memcpy(s.sig, p + 48, 64);
  return s.nr != 0 && s.created_at != 0 && (s.art == 'P' || s.art == 'C' || s.art == 'F');
}

// ── Hilfen ──────────────────────────────────────────────────
void mac_text(const uint8_t m[6], char out[18]) {
  static const char hx[] = "0123456789ABCDEF";
  for (int i = 0; i < 6; i++) {
    out[i * 3] = hx[m[i] >> 4];
    out[i * 3 + 1] = hx[m[i] & 15];
    out[i * 3 + 2] = i < 5 ? ':' : 0;
  }
}

bool mac_lesen(const char* s, uint8_t m[6]) {
  int k = 0, halb = -1;
  for (; *s; s++) {
    char c = *s;
    int v;
    if (c >= '0' && c <= '9') v = c - '0';
    else if (c >= 'a' && c <= 'f') v = c - 'a' + 10;
    else if (c >= 'A' && c <= 'F') v = c - 'A' + 10;
    else if (c == ':' && halb < 0) continue;
    else return false;
    if (halb < 0) halb = v;
    else {
      if (k >= 6) return false;
      m[k++] = (uint8_t)(halb << 4 | v);
      halb = -1;
    }
  }
  return k == 6 && halb < 0;
}

}  // namespace pinnwand
}  // namespace bcon
