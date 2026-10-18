// bcon_core/talk: Sprechfunk (PTT) ueber ESP-NOW und Nostr (Apache-2.0). Beschreibung in talk.h.
#include "talk.h"

#include <stdio.h>
#include <string.h>

#include "../daten/base64.h"
#include "../daten/json_lite.h"
#include "../nostr/nip44.h"
#include "../nostr/region.h"
#include "../krypto/schnorr.h"

namespace bcon {
namespace talk {

namespace {

const CodecInfo kCodecs[] = {
    {kCodec2_3200, 20, 8, 200, "codec2-3200"}, {kCodec2_2400, 20, 6, 200, "codec2-2400"},
    {kCodec2_1600, 40, 8, 400, "codec2-1600"}, {kCodec2_1400, 40, 7, 400, "codec2-1400"},
    {kCodec2_1300, 40, 7, 400, "codec2-1300"}, {kCodec2_1200, 40, 6, 400, "codec2-1200"},
    {kCodec2_700C, 40, 4, 400, "codec2-700c"}, {kOpus8k, 20, 0, 200, "opus-8k"},
    {kCvsd16, 20, 40, 80, "cvsd-16k"},
};

void put16(uint8_t* p, uint16_t v) { p[0] = v, p[1] = v >> 8; }
void put32(uint8_t* p, uint32_t v) { p[0] = v, p[1] = v >> 8, p[2] = v >> 16, p[3] = v >> 24; }
uint16_t get16(const uint8_t* p) { return p[0] | p[1] << 8; }
uint32_t get32(const uint8_t* p) { return p[0] | p[1] << 8 | p[2] << 16 | (uint32_t)p[3] << 24; }

int b40_wert(char c) {
  if (c >= 'a' && c <= 'z') c -= 32;
  if (c >= 'A' && c <= 'Z') return c - 'A' + 1;
  if (c >= '0' && c <= '9') return c - '0' + 27;
  if (c == '-') return 37;
  if (c == '/') return 38;
  if (c == '.') return 39;
  return -1;
}

uint8_t g_ttl = kTtlStandard;

size_t rahmen_kopf(uint8_t* out, Typ t, uint8_t hops, uint32_t u, uint16_t s, uint8_t nr) {
  out[0] = 'b', out[1] = 'T', out[2] = kVersion << 4 | t, out[3] = (uint8_t)(g_ttl << 4 | (hops & 15));
  put32(out + 4, u);
  put16(out + 8, s);
  out[10] = nr;
  return kKopfLen;
}

void hex(const uint8_t* b, size_t n, char* out) {
  static const char* z = "0123456789abcdef";
  for (size_t i = 0; i < n; ++i) out[2 * i] = z[b[i] >> 4], out[2 * i + 1] = z[b[i] & 15];
  out[2 * n] = 0;
}

int hexwert(char c) {
  if (c >= '0' && c <= '9') return c - '0';
  if (c >= 'a' && c <= 'f') return c - 'a' + 10;
  return -1;
}

bool hex_lesen(const char* s, size_t n, uint8_t* out) {
  for (size_t i = 0; i < n; ++i) {
    int a = hexwert(s[2 * i]), b = hexwert(s[2 * i + 1]);
    if (a < 0 || b < 0) return false;
    out[i] = a << 4 | b;
  }
  return true;
}

// Dauer eines Sprachpakets aus seinen Codec-Rahmen
uint16_t paket_dauer(const CodecInfo* ci, const uint8_t* d, size_t n, uint16_t vorgabe) {
  if (!ci) return vorgabe;
  if (ci->rahmen_bytes) return (uint16_t)(n / ci->rahmen_bytes * ci->rahmen_ms);
  uint16_t ms = 0;
  for (size_t i = 0; i < n;) i += 1 + d[i], ms += ci->rahmen_ms;
  return ms;
}

}  // namespace

void ttl_setzen(uint8_t ttl) { g_ttl = ttl > kTtlMax ? kTtlMax : ttl; }
uint8_t ttl_eigen() { return g_ttl; }

const CodecInfo* codec_info(uint8_t id) {
  for (const CodecInfo& c : kCodecs)
    if (c.id == id) return &c;
  return nullptr;
}

bool base40_packen(const char* s, uint64_t& v, size_t max_zeichen) {
  size_t n = strlen(s);
  v = 0;
  if (n > max_zeichen) return false;
  for (size_t i = n; i-- > 0;) {
    int w = b40_wert(s[i]);
    if (w < 0) return false;
    v = v * 40 + (uint64_t)w;
  }
  return true;
}

size_t base40_entpacken(uint64_t v, char* out, size_t cap) {
  static const char* z = " ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-/.";
  size_t n = 0;
  while (v && n + 1 < cap) {
    out[n++] = z[v % 40];
    v /= 40;
  }
  if (cap) out[n] = 0;
  return n;
}

bool gruppe(const char* name, uint32_t& id) {
  if (*name == '@') ++name;
  uint64_t v;
  if (!*name || !base40_packen(name, v, 6)) return false;
  id = (uint32_t)v;
  return true;
}

bool rufname_normalisieren(const char* in, char* out, size_t cap) {
  size_t n = strlen(in);
  if (n < kRufnameMin || n > kRufnameMax || cap <= n) return false;
  for (size_t i = 0; i < n; ++i) {
    char c = in[i];
    if (c >= 'a' && c <= 'z') c -= 32;
    if (!((c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-')) return false;
    out[i] = c;
  }
  out[n] = 0;
  return true;
}

bool rufname_wie_afu(const char* s) {
  auto buch = [](char c) { return c >= 'A' && c <= 'Z'; };
  auto zif = [](char c) { return c >= '0' && c <= '9'; };
  size_t n = strlen(s);
  // Praefix: 1-2 Buchstaben, Ziffer+Buchstabe oder Buchstabe+Ziffer; dann eine Ziffer; dann 1-4 Buchstaben
  for (size_t p = 1; p <= 2 && p < n; ++p) {
    bool pre = p == 1 ? buch(s[0]) : (buch(s[0]) && buch(s[1])) || (zif(s[0]) && buch(s[1])) || (buch(s[0]) && zif(s[1]));
    if (!pre || !zif(s[p])) continue;
    size_t rest = n - p - 1;
    if (rest < 1 || rest > 4) continue;
    bool ok = true;
    for (size_t i = p + 1; i < n; ++i) ok = ok && buch(s[i]);
    if (ok) return true;
  }
  return false;
}

uint32_t rufname_ziel(const char* name) {
  char n[kRufnameMax + 1];
  if (!rufname_normalisieren(name, n, sizeof n)) return 0;
  uint32_t h = 2166136261u;
  for (const char* p = n; *p; ++p) h = (h ^ (uint8_t)*p) * 16777619u;
  return h ? h : 1;
}

uint32_t ursprung_von(const uint8_t schluessel[32]) { return get32(schluessel); }

size_t kopf_schreiben(const Kopf& k, uint8_t* out, size_t cap) {
  uint64_t name;
  size_t rl = strlen(k.region);
  if (!base40_packen(k.name, name, 9)) return 0;
  if (rl && !region::gueltig(k.region, rl)) return 0;
  size_t n = 1 + 1 + 4 + 4 + 6 + 32 + 1 + rl + 2;
  if (n > cap) return 0;
  out[0] = k.codec, out[1] = k.flags;
  put32(out + 2, k.ziel);
  put32(out + 6, k.zeit);
  for (int i = 0; i < 6; ++i) out[10 + i] = (uint8_t)(name >> (8 * i));
  memcpy(out + 16, k.schluessel, 32);
  out[48] = (uint8_t)rl;
  memcpy(out + 49, k.region, rl);
  put16(out + 49 + rl, k.gruppe);
  return n;
}

bool kopf_lesen(const uint8_t* p, size_t n, Kopf& k) {
  // mit Gruppe (seit 17.10.2026): 51 + Region; ohne (aeltere Postfach-Eintraege): 49 + Region, Gruppe 0
  if (n < 49 || p[48] > kMaxRegion || (n != 49u + p[48] && n != 51u + p[48])) return false;
  k.gruppe = n == 51u + p[48] ? get16(p + 49 + p[48]) : 0;
  k.codec = p[0], k.flags = p[1];
  k.ziel = get32(p + 2);
  k.zeit = get32(p + 6);
  uint64_t name = 0;
  for (int i = 0; i < 6; ++i) name |= (uint64_t)p[10 + i] << (8 * i);
  if (name >= 262144000000000ull) return false;  // 40^9: mehr als 9 Zeichen
  base40_entpacken(name, k.name, sizeof k.name);
  memcpy(k.schluessel, p + 16, 32);
  memcpy(k.region, p + 49, p[48]);
  k.region[p[48]] = 0;
  return !p[48] || region::gueltig(k.region, p[48]);
}

bool ist_talk(const uint8_t* p, size_t n) { return n >= kKopfLen && p[0] == 'b' && p[1] == 'T' && p[2] >> 4 == kVersion; }

bool rahmen_lesen(const uint8_t* p, size_t n, Rahmen& r) {
  if (!ist_talk(p, n) || n > kMaxRahmenV2) return false;
  r.typ = (Typ)(p[2] & 15);
  r.hops = p[3] & 15;
  r.ttl = p[3] >> 4;
  r.ursprung = get32(p + 4);
  r.strom = get16(p + 8);
  r.nr = p[10];
  r.nutz = p + kKopfLen;
  r.n = n - kKopfLen;
  switch (r.typ) {
    case kKopf: return r.nr == kNrKopf && r.n >= 49 && n <= kMaxRahmen;
    case kSprache: return r.nr >= 1 && r.nr <= kMaxPakete && r.n >= 1 && n <= kMaxRahmen;
    case kEnde: return r.nr == kNrEnde && r.n == 65;
    case kText: return r.nr == kNrText && r.n > 49 + 64;  // mit oder ohne Gruppe
    case kBake: return r.nr == kNrBake && r.n == kBakeNutz;
    case kSteuer: return r.nr == kNrSteuer && r.n >= 1;
    default: return false;
  }
}

size_t weiterleitung(const uint8_t* p, size_t n, uint8_t* out, size_t cap, uint8_t ttl_max, bool immer) {
  if (n > cap || n < kKopfLen) return 0;
  uint8_t ttl = p[3] >> 4, hops = p[3] & 15;
  if (!ttl && !immer) return 0;
  uint8_t neu = ttl ? (uint8_t)(ttl - 1) : 0;
  if (neu > ttl_max) neu = ttl_max;
  if (immer && !neu) neu = 1;  // immer weiterleiten (TTL bleibt mindestens 1)
  memcpy(out, p, n);
  out[3] = (uint8_t)(neu << 4 | (hops < 15 ? hops + 1 : 15));
  return n;
}

size_t steuer_bauen(uint32_t ursprung, uint8_t unterart, uint16_t kennung, const uint8_t* daten, size_t n,
                    uint8_t* out, size_t cap) {
  if (cap < kKopfLen + 1 + n || kKopfLen + 1 + n > kMaxRahmenV2) return 0;
  size_t o = rahmen_kopf(out, kSteuer, 0, ursprung, kennung, kNrSteuer);
  out[o] = unterart;
  if (n) memcpy(out + o + 1, daten, n);
  return o + 1 + n;
}

// ---- Text ---------------------------------------------------------------------------------------------------
namespace {
void text_hash(const uint8_t* nutz, size_t n, uint8_t out[32]) {
  Sha256 h;
  h.update("bcon-chat1", 10);
  h.update(nutz, n);
  h.final(out);
}
}  // namespace

size_t text_bauen(const uint8_t sk[32], const Text& t, uint16_t nummer, uint8_t* out, size_t cap,
                  const uint8_t* aux32) {
  uint64_t name;
  if (!t.text || !t.text_n || t.text_n > 0xFFFF || !base40_packen(t.name, name, 9)) return 0;
  size_t n = kKopfLen + kTextFest + t.text_n;
  if (n > cap || n > kMaxRahmenV2) return 0;
  uint8_t pk33[33];
  if (!pubkey33(sk, pk33)) return 0;
  uint32_t u = ursprung_von(pk33 + 1);
  size_t o = rahmen_kopf(out, kText, 0, u, nummer, kNrText);
  uint8_t* nutz = out + o;
  put32(out + o, t.ziel);
  out[o + 4] = t.flags | kMitGruppe;
  put32(out + o + 5, t.zeit);
  put16(out + o + 9, t.gruppe);
  for (int i = 0; i < 6; ++i) out[o + 11 + i] = (uint8_t)(name >> (8 * i));
  memcpy(out + o + 17, pk33 + 1, 32);
  put16(out + o + 49, (uint16_t)t.text_n);
  memcpy(out + o + 51, t.text, t.text_n);
  size_t ohne_sig = 51 + t.text_n;
  uint8_t h[32];
  text_hash(nutz, ohne_sig, h);
  if (!schnorr_signieren(sk, h, aux32, out + o + ohne_sig)) return 0;
  return n;
}

bool text_lesen(const Rahmen& r, Text& t) {
  if (r.typ != kText || r.n < 49 + 64 + 1) return false;
  const uint8_t* p = r.nutz;
  size_t g = (p[4] & kMitGruppe) ? 2 : 0;  // aeltere Rahmen ohne Gruppe bleiben lesbar
  if (r.n < 49 + g + 64 + 1) return false;
  size_t tn = get16(p + 47 + g);
  if (49 + g + tn + 64 != r.n || !tn) return false;
  uint64_t name = 0;
  for (int i = 0; i < 6; ++i) name |= (uint64_t)p[9 + g + i] << (8 * i);
  if (name >= 262144000000000ull) return false;
  memcpy(t.schluessel, p + 15 + g, 32);
  if (ursprung_von(t.schluessel) != r.ursprung) return false;
  uint8_t h[32];
  text_hash(p, 49 + g + tn, h);
  if (!schnorr_pruefen(t.schluessel, h, p + 49 + g + tn)) return false;
  t.ziel = get32(p), t.flags = p[4] & ~kMitGruppe, t.zeit = get32(p + 5);
  t.gruppe = g ? get16(p + 9) : 0;
  base40_entpacken(name, t.name, sizeof t.name);
  t.text = p + 49 + g, t.text_n = tn;
  return true;
}

// ---- Bake ---------------------------------------------------------------------------------------------------
namespace {
void bake_hash(const uint8_t* nutz, uint8_t out[32]) {
  Sha256 h;
  h.update("bcon-bake1", 10);
  h.update(nutz, kBakeNutz - 64);
  h.final(out);
}
}  // namespace

size_t bake_bauen(const uint8_t sk[32], const Bake& b, uint16_t zaehler, uint8_t* out, size_t cap,
                  const uint8_t* aux32) {
  uint64_t name;
  if (cap < kKopfLen + kBakeNutz || !base40_packen(b.name, name, 9)) return 0;
  uint8_t pk33[33];
  if (!pubkey33(sk, pk33)) return 0;
  size_t o = rahmen_kopf(out, kBake, 0, ursprung_von(pk33 + 1), zaehler, kNrBake);
  uint8_t* p = out + o;
  for (int i = 0; i < 6; ++i) p[i] = (uint8_t)(name >> (8 * i));
  p[6] = b.modus, p[7] = b.kanal, p[8] = b.art;
  memcpy(p + 9, pk33 + 1, 32);
  uint8_t h[32];
  bake_hash(p, h);
  if (!schnorr_signieren(sk, h, aux32, p + 41)) return 0;
  return o + kBakeNutz;
}

bool bake_lesen(const Rahmen& r, Bake& b) {
  if (r.typ != kBake || r.n != kBakeNutz) return false;
  const uint8_t* p = r.nutz;
  uint64_t name = 0;
  for (int i = 0; i < 6; ++i) name |= (uint64_t)p[i] << (8 * i);
  if (name >= 262144000000000ull || ursprung_von(p + 9) != r.ursprung) return false;
  uint8_t h[32];
  bake_hash(p, h);
  if (!schnorr_pruefen(p + 9, h, p + 41)) return false;
  base40_entpacken(name, b.name, sizeof b.name);
  b.modus = p[6], b.kanal = p[7], b.art = p[8];
  memcpy(b.schluessel, p + 9, 32);
  return true;
}

// ---- Strom-Hash ---------------------------------------------------------------------------------------------
void StromHash::start(const uint8_t* kopf_nutz, size_t n) {
  s_.reset();
  s_.update("bcon-talk1", 10);
  s_.update(kopf_nutz, n);
}
void StromHash::paket(uint8_t nr, const uint8_t* d, size_t n) {
  uint8_t l = (uint8_t)n;
  s_.update(&nr, 1);
  s_.update(&l, 1);
  s_.update(d, n);
}
void StromHash::ende(uint8_t out[32]) { s_.final(out); }

// ---- Sender -------------------------------------------------------------------------------------------------
void Sender::k_put(const uint8_t* d, size_t n) {
  if (!k_ok_) return;
  if (k_len_ + n > k_cap_) {
    k_ok_ = false;
    return;
  }
  memcpy(k_ + k_len_, d, n);
  k_len_ += n;
}

size_t Sender::beginnen(const uint8_t sk[32], const Kopf& k, uint16_t strom, uint8_t* out, size_t cap,
                        uint8_t* kompakt, size_t kompakt_cap) {
  aktiv_ = voll_ = false;
  ci_ = codec_info(k.codec);
  if (!ci_ || cap < kKopfLen + kMaxKopfNutz) return 0;
  uint8_t pk33[33];
  if (!pubkey33(sk, pk33)) return 0;
  Kopf kk = k;
  memcpy(kk.schluessel, pk33 + 1, 32);
  kopf_n_ = kopf_schreiben(kk, kopf_, sizeof kopf_);
  if (!kopf_n_) return 0;
  memcpy(sk_, sk, 32);
  ursprung_ = ursprung_von(kk.schluessel);
  strom_ = strom;
  paket_ms_ = ci_->paket_ms;
  nr_ = 0, sammel_n_ = 0, sammel_ms_ = 0, dauer_ms_ = 0;
  h_.start(kopf_, kopf_n_);
  k_ = kompakt, k_cap_ = kompakt_cap, k_len_ = 0, k_ok_ = kompakt != nullptr;
  uint8_t v[2] = {1, (uint8_t)kopf_n_};
  k_put(v, 2);
  k_put(kopf_, kopf_n_);
  k_anzahl_pos_ = k_len_;
  k_put(v, 1);  // Platzhalter Anzahl
  aktiv_ = true;
  size_t n = rahmen_kopf(out, kKopf, 0, ursprung_, strom_, kNrKopf);
  memcpy(out + n, kopf_, kopf_n_);
  return n + kopf_n_;
}

size_t Sender::paket_bauen(uint8_t* out, size_t cap) {
  if (!sammel_n_ || cap < kKopfLen + sammel_n_ || nr_ >= kMaxPakete) return 0;
  ++nr_;
  size_t n = rahmen_kopf(out, kSprache, 0, ursprung_, strom_, nr_);
  memcpy(out + n, sammel_, sammel_n_);
  h_.paket(nr_, sammel_, sammel_n_);
  uint8_t l = (uint8_t)sammel_n_;
  k_put(&l, 1);
  k_put(sammel_, sammel_n_);
  n += sammel_n_;
  sammel_n_ = 0, sammel_ms_ = 0;
  if (nr_ >= kMaxPakete) voll_ = true;
  return n;
}

size_t Sender::rahmen(const uint8_t* d, size_t n, uint8_t* out, size_t cap) {
  if (!aktiv_ || voll_ || !n) return 0;
  bool fest = ci_->rahmen_bytes != 0;
  if (fest ? n != ci_->rahmen_bytes : n > 255) return 0;
  size_t noetig = fest ? n : n + 1;
  size_t fertig = 0;
  if (sammel_n_ + noetig > kMaxSprache) {
    fertig = paket_bauen(out, cap);
    if (voll_) return fertig;
  }
  if (!fest) sammel_[sammel_n_++] = (uint8_t)n;
  memcpy(sammel_ + sammel_n_, d, n);
  sammel_n_ += n;
  sammel_ms_ += ci_->rahmen_ms;
  dauer_ms_ += ci_->rahmen_ms;
  if (!fertig && sammel_ms_ >= paket_ms_) fertig = paket_bauen(out, cap);
  if (dauer_ms_ >= kHoechstdauerMs) voll_ = true;
  return fertig;
}

size_t Sender::rest(uint8_t* out, size_t cap) { return aktiv_ ? paket_bauen(out, cap) : 0; }

size_t Sender::ende(uint8_t* out, size_t cap, const uint8_t* aux32) {
  if (!aktiv_ || sammel_n_ || cap < kKopfLen + 65) return 0;  // rest() zuerst
  uint8_t h[32], sig[64];
  h_.ende(h);
  bool ok = schnorr_signieren(sk_, h, aux32, sig);
  memset(sk_, 0, sizeof sk_);
  aktiv_ = false;
  if (!ok) return 0;
  if (k_ok_) k_[k_anzahl_pos_] = nr_;
  k_put(sig, 64);
  size_t n = rahmen_kopf(out, kEnde, 0, ursprung_, strom_, kNrEnde);
  out[n] = nr_;
  memcpy(out + n + 1, sig, 64);
  return n + 65;
}

// ---- Empfang ------------------------------------------------------------------------------------------------
bool Empfang::begin(uint8_t* speicher, size_t daten_cap, uint16_t verzoegerung_ms, uint32_t stille_ms) {
  if (!speicher || daten_cap < kMaxSprache || daten_cap > 65535) return false;
  for (int i = 0; i < kSlots; ++i) {
    sl_[i] = Slot();
    sl_[i].daten = speicher + i * daten_cap;
  }
  cap_ = daten_cap, verz_ = verzoegerung_ms, stille_ = stille_ms;
  st_ = EmpfangStats();
  return true;
}

int Empfang::finden(uint32_t u, uint16_t s) const {
  for (int i = 0; i < kSlots; ++i)
    if (!sl_[i].frei && sl_[i].ursprung == u && sl_[i].strom == s) return i;
  return -1;
}

int Empfang::anlegen(uint32_t u, uint16_t s, uint32_t now) {
  int w = -1;
  for (int i = 0; i < kSlots && w < 0; ++i)
    if (sl_[i].frei) w = i;
  for (int i = 0; i < kSlots && w < 0; ++i)
    if (sl_[i].gemeldet) w = i;
  if (w < 0) {  // den am laengsten stillen verdraengen
    w = 0;
    for (int i = 1; i < kSlots; ++i)
      if ((int32_t)(sl_[i].letzt_ms - sl_[w].letzt_ms) < 0) w = i;
    ++st_.verdraengt;
  }
  uint8_t* d = sl_[w].daten;
  sl_[w] = Slot();
  Slot& s2 = sl_[w];
  s2.daten = d, s2.frei = false, s2.ursprung = u, s2.strom = s, s2.letzt_ms = now;
  return w;
}

int Empfang::rahmen(const Rahmen& r, uint32_t now) {
  ++st_.rahmen;
  if (r.typ == kText || r.typ == kBake || r.typ == kSteuer) return -1;  // gehoeren nicht in die Sprach-Slots
  int i = finden(r.ursprung, r.strom);
  if (i >= 0 && sl_[i].gemeldet) return -1;  // schon abgeschlossen (spaete Duplikate)
  if (r.typ == kKopf) {
    Kopf k;
    if (!kopf_lesen(r.nutz, r.n, k) || ursprung_von(k.schluessel) != r.ursprung) {
      ++st_.kaputt;
      return -1;
    }
    if (i < 0) i = anlegen(r.ursprung, r.strom, now);
    Slot& s = sl_[i];
    if (!s.kopf_da) {
      s.kopf = k, s.kopf_da = true, s.kopf_n = (uint8_t)r.n;
      memcpy(s.kopf_nutz, r.nutz, r.n);
      const CodecInfo* ci = codec_info(k.codec);
      if (ci) s.paket_ms = ci->paket_ms;
      ++st_.kopf;
    }
    s.letzt_ms = now;
    return i;
  }
  if (i < 0) i = anlegen(r.ursprung, r.strom, now);
  Slot& s = sl_[i];
  s.letzt_ms = now;
  if (r.typ == kEnde) {
    if (!s.ende_da) s.ende_da = true, s.anzahl = r.nutz[0], memcpy(s.sig, r.nutz + 1, 64), ++st_.ende;
    return i;
  }
  if (r.typ != kSprache || r.n > kMaxSprache) return -1;
  if (s.da[r.nr]) return i;
  if (s.daten_n + r.n > cap_) {
    ++st_.kaputt;
    return -1;
  }
  if (!s.start_ms) s.start_ms = (now + verz_ - (uint32_t)(r.nr - 1) * s.paket_ms) | 1;
  if (r.nr <= s.gespielt) ++st_.zu_spaet;
  s.off[r.nr] = (uint16_t)s.daten_n, s.len[r.nr] = (uint8_t)r.n, s.da[r.nr] = true;
  memcpy(s.daten + s.daten_n, r.nutz, r.n);
  s.daten_n += r.n;
  if (r.nr > s.hoechste) s.hoechste = r.nr;
  ++st_.sprache;
  return i;
}

bool Empfang::abspielen(uint32_t now, Ausgabe& a) {
  for (int i = 0; i < kSlots; ++i) {
    Slot& s = sl_[i];
    if (s.frei || s.gemeldet || !s.start_ms || s.gespielt >= kMaxPakete) continue;
    uint8_t nr = s.gespielt + 1;
    if (s.ende_da && nr > s.anzahl) continue;
    uint32_t faellig = s.start_ms + (uint32_t)(nr - 1) * s.paket_ms;
    if ((int32_t)(now - faellig) < 0) continue;
    bool bekannt = s.da[nr] || nr < s.hoechste || (s.ende_da && nr <= s.anzahl);
    if (!bekannt) {  // Puffer leer gelaufen: warten und den Takt nachziehen
      s.start_ms += now - faellig;
      continue;
    }
    a.slot = i, a.ursprung = s.ursprung, a.strom = s.strom, a.nr = nr;
    if (s.da[nr]) {
      a.daten = s.daten + s.off[nr], a.n = s.len[nr];
      a.dauer_ms = paket_dauer(codec_info(s.kopf.codec), a.daten, a.n, s.paket_ms);
    } else {
      a.daten = nullptr, a.n = 0, a.dauer_ms = s.paket_ms;
      ++st_.luecken;
    }
    s.gespielt = nr;
    return true;
  }
  return false;
}

bool Empfang::abgeschlossen(const Slot& s, uint32_t now) const {
  if (s.frei || s.gemeldet) return false;
  if (s.ende_da && s.gespielt >= s.anzahl) return true;
  return (int32_t)(now - s.letzt_ms) > (int32_t)stille_;
}

bool Empfang::fertig(uint32_t now, Ergebnis& e) {
  for (int i = 0; i < kSlots; ++i) {
    Slot& s = sl_[i];
    if (!abgeschlossen(s, now)) continue;
    s.gemeldet = true;
    ++st_.fertig;
    e.slot = i, e.kopf = s.kopf, e.kopf_da = s.kopf_da, e.ende_da = s.ende_da;
    e.pakete = s.ende_da ? s.anzahl : s.hoechste;
    e.fehlend = 0;
    for (int k = 1; k <= e.pakete; ++k)
      if (!s.da[k]) ++e.fehlend;
    e.signatur_ok = false;
    if (s.kopf_da && s.ende_da && !e.fehlend) {
      StromHash h;
      uint8_t d[32];
      h.start(s.kopf_nutz, s.kopf_n);
      for (int k = 1; k <= s.anzahl; ++k) h.paket((uint8_t)k, s.daten + s.off[k], s.len[k]);
      h.ende(d);
      e.signatur_ok = schnorr_pruefen(s.kopf.schluessel, d, s.sig);
      ++(e.signatur_ok ? st_.sig_ok : st_.sig_falsch);
    }
    return true;
  }
  return false;
}

size_t Empfang::kompakt(int slot, uint8_t* out, size_t cap) const {
  if (slot < 0 || slot >= kSlots) return 0;
  const Slot& s = sl_[slot];
  if (s.frei || !s.kopf_da) return 0;
  uint8_t n = s.ende_da ? s.anzahl : s.hoechste;
  size_t len = 2 + s.kopf_n + 1 + n + 64;
  for (int k = 1; k <= n; ++k)
    if (s.da[k]) len += s.len[k];
  if (len > cap) return 0;
  size_t o = 0;
  out[o++] = 1, out[o++] = s.kopf_n;
  memcpy(out + o, s.kopf_nutz, s.kopf_n);
  o += s.kopf_n;
  out[o++] = n;
  for (int k = 1; k <= n; ++k) {
    uint8_t l = s.da[k] ? s.len[k] : 0;
    out[o++] = l;
    memcpy(out + o, s.daten + s.off[k], l);
    o += l;
  }
  if (s.ende_da) memcpy(out + o, s.sig, 64);
  else memset(out + o, 0, 64);
  return o + 64;
}

void Empfang::freigeben(int slot) {
  if (slot < 0 || slot >= kSlots) return;
  uint8_t* d = sl_[slot].daten;
  sl_[slot] = Slot();
  sl_[slot].daten = d;
}

bool Empfang::belegt(uint32_t ziel, uint32_t now, uint32_t ursprung_aus) const {
  for (const Slot& s : sl_)
    if (!s.frei && !s.gemeldet && s.kopf_da && s.kopf.ziel == ziel && s.ursprung != ursprung_aus && !s.ende_da &&
        (int32_t)(now - s.letzt_ms) <= (int32_t)stille_)
      return true;
  return false;
}

// ---- Kompaktform --------------------------------------------------------------------------------------------
namespace {
// Laeuft die Kompaktform ab; liefert false bei kaputter Form. Rueckruf je Paket (i, d, n).
template <typename F>
bool kompakt_laufen(const uint8_t* p, size_t n, const uint8_t*& kopf, uint8_t& kopf_n, uint8_t& anzahl,
                    const uint8_t*& sig, F f) {
  if (n < 3 || p[0] != 1) return false;
  kopf_n = p[1];
  size_t o = 2 + kopf_n;
  if (kopf_n > kMaxKopfNutz || o + 1 > n) return false;
  kopf = p + 2;
  anzahl = p[o++];
  if (anzahl > kMaxPakete) return false;
  for (int i = 1; i <= anzahl; ++i) {
    if (o + 1 > n) return false;
    uint8_t l = p[o++];
    if (o + l > n) return false;
    f((uint8_t)i, p + o, (size_t)l);
    o += l;
  }
  if (o + 64 != n) return false;
  sig = p + o;
  return true;
}
}  // namespace

bool kompakt_lesen(const uint8_t* p, size_t n, KompaktInfo& info) {
  const uint8_t *kopf, *sig;
  uint8_t kn, anz;
  uint8_t fehl = 0;
  if (!kompakt_laufen(p, n, kopf, kn, anz, sig, [&](uint8_t, const uint8_t*, size_t l) { fehl += l == 0; }))
    return false;
  if (!kopf_lesen(kopf, kn, info.kopf)) return false;
  info.pakete = anz, info.fehlend = fehl, info.signatur_ok = false;
  if (!fehl) {
    StromHash h;
    uint8_t d[32];
    h.start(kopf, kn);
    kompakt_laufen(p, n, kopf, kn, anz, sig, [&](uint8_t i, const uint8_t* q, size_t l) { h.paket(i, q, l); });
    h.ende(d);
    info.signatur_ok = schnorr_pruefen(info.kopf.schluessel, d, sig);
  }
  return true;
}

bool kompakt_paket(const uint8_t* p, size_t n, uint8_t i, const uint8_t*& d, size_t& len) {
  const uint8_t *kopf, *sig;
  uint8_t kn, anz;
  bool da = false;
  if (!kompakt_laufen(p, n, kopf, kn, anz, sig, [&](uint8_t k, const uint8_t* q, size_t l) {
        if (k == i && l) d = q, len = l, da = true;
      }))
    return false;
  return da;
}

// ---- Nostr --------------------------------------------------------------------------------------------------
uint64_t nostr_kennung(const uint8_t* kompakt, size_t n) {
  uint8_t h[32];
  sha256(kompakt, n, h);
  uint64_t v = 0;
  for (int i = 0; i < 8; ++i) v = v << 8 | h[i];
  return v;
}

size_t nostr_event(const NostrTeil& t, const uint8_t sk[32], void (*zufall)(uint8_t* p, size_t n), char* out,
                   size_t cap, uint8_t* arbeit, size_t arbeit_cap) {
  uint8_t anzahl = nostr_teile(t.kompakt_n);
  if (!t.kompakt || !anzahl || anzahl > 64 || t.teil >= anzahl || arbeit_cap < kNostrArbeit || !zufall) return 0;
  const uint8_t* d = t.kompakt + (size_t)t.teil * kNostrTeil;
  size_t dn = t.kompakt_n - (size_t)t.teil * kNostrTeil;
  if (dn > kNostrTeil) dn = kNostrTeil;
  uint8_t pk33[33];
  if (!pubkey33(sk, pk33)) return 0;
  char pkh[65];
  hex(pk33 + 1, 32, pkh);

  // Inhalt (Base64 bzw. NIP-44-Nutzlast) im ersten Teil des Arbeitspuffers, Serialisierung dahinter
  char* inhalt = reinterpret_cast<char*>(arbeit);
  const size_t inhalt_cap = 2816;
  char* ser = inhalt + inhalt_cap;
  const size_t ser_cap = arbeit_cap - inhalt_cap;
  size_t il;
  if (t.an) {
    uint8_t ck[32];
    if (!nip44::unterhaltungsschluessel(sk, t.an, ck)) return 0;
    il = nip44::verschluesseln_zufall(ck, zufall, d, dn, inhalt, inhalt_cap, reinterpret_cast<uint8_t*>(ser),
                                      ser_cap);
    memset(ck, 0, sizeof ck);
  } else {
    il = base64_kodieren(d, dn, inhalt, inhalt_cap);
  }
  if (!il) return 0;

  char tags[480];
  uint64_t kenn = nostr_kennung(t.kompakt, t.kompakt_n);
  int tl = snprintf(tags, sizeof tags, "[[\"talk\",\"%08lx%08lx\",\"%u\",\"%u\"],[\"alt\",\"b:con-Sprechfunk\"]",
                    (unsigned long)(kenn >> 32), (unsigned long)(kenn & 0xffffffffu), t.teil, anzahl);
  if (t.an) {
    char anh[65];
    hex(t.an, 32, anh);
    tl += snprintf(tags + tl, sizeof tags - tl, ",[\"p\",\"%s\"]", anh);
  } else if (t.region && *t.region) {
    tags[tl++] = ',';
    size_t ll = region::labels(t.region, strlen(t.region), tags + tl, sizeof tags - tl - 2);
    if (!ll) return 0;
    tl += (int)ll;
  }
  if (tl + 2 > (int)sizeof tags) return 0;
  tags[tl++] = ']', tags[tl] = 0;

  int sn = snprintf(ser, ser_cap, "[0,\"%s\",%lu,%lu,%s,\"%s\"]", pkh, (unsigned long)t.zeit,
                    (unsigned long)kNostrArt, tags, inhalt);
  if (sn <= 0 || (size_t)sn >= ser_cap) return 0;
  uint8_t id[32], sig[64], aux[32];
  sha256(ser, sn, id);
  zufall(aux, 32);
  if (!schnorr_signieren(sk, id, aux, sig)) return 0;
  char idh[65], sigh[129];
  hex(id, 32, idh);
  hex(sig, 64, sigh);
  int n = snprintf(out, cap,
                   "{\"id\":\"%s\",\"pubkey\":\"%s\",\"created_at\":%lu,\"kind\":%lu,\"tags\":%s,\"content\":\"%s\","
                   "\"sig\":\"%s\"}",
                   idh, pkh, (unsigned long)t.zeit, (unsigned long)kNostrArt, tags, inhalt, sigh);
  if (n <= 0 || (size_t)n >= cap || (size_t)n > kNostrEventMax) return 0;
  return (size_t)n;
}

long nostr_teil_lesen(const char* json, size_t n, const uint8_t* sk_eigen, NostrTeilInfo& info, uint8_t* out,
                      size_t cap, uint8_t* arbeit, size_t arbeit_cap) {
  Slice obj{json, n}, v, tags, inhalt, pk;
  uint32_t art;
  if (!json_get(obj, "kind", &v) || !json_u32(v, &art) || art != kNostrArt) return -1;
  if (!json_get(obj, "tags", &tags) || !json_get(obj, "content", &inhalt) || !inhalt.is_string()) return -1;
  Slice tl[24];
  int nt = json_array(tags, tl, 24);
  bool talk_da = false;
  info = NostrTeilInfo();
  for (int i = 0; i < nt; ++i) {
    Slice e[4];
    int ne = json_array(tl[i], e, 4);
    if (ne == 4 && e[0].eq("talk") && e[1].n == 18) {
      uint8_t b[8];
      uint32_t teil, anz;
      Slice z1{e[2].p + 1, e[2].n - 2}, z2{e[3].p + 1, e[3].n - 2};
      if (!hex_lesen(e[1].p + 1, 8, b) || !e[2].is_string() || !e[3].is_string() || !json_u32(z1, &teil) ||
          !json_u32(z2, &anz) || !anz || anz > 64 || teil >= anz)
        return -1;
      for (int k = 0; k < 8; ++k) info.kennung = info.kennung << 8 | b[k];
      info.teil = (uint8_t)teil, info.anzahl = (uint8_t)anz;
      talk_da = true;
    } else if (ne >= 2 && e[0].eq("p")) {
      info.versiegelt = true;
    }
  }
  if (!talk_da) return -1;
  const char* ip = inhalt.p + 1;
  size_t il = inhalt.n - 2;
  if (memchr(ip, '\\', il)) return -1;  // Base64 kommt ohne Escapes aus
  if (!info.versiegelt) return base64_dekodieren(ip, il, out, cap);
  if (!sk_eigen || !json_get(obj, "pubkey", &pk) || pk.n != 66) return -1;
  uint8_t pkb[32], ck[32];
  if (!hex_lesen(pk.p + 1, 32, pkb) || !nip44::unterhaltungsschluessel(sk_eigen, pkb, ck)) return -1;
  long r = nip44::entschluesseln(ck, ip, il, out, cap, arbeit, arbeit_cap);
  memset(ck, 0, sizeof ck);
  return r;
}

bool NostrSammler::teil(const NostrTeilInfo& i, const uint8_t* d, size_t n) {
  if (!p_ || !i.anzahl || i.anzahl > 64 || i.teil >= i.anzahl) return false;
  if (i.kennung != kennung_ || i.anzahl != anzahl_) reset(), kennung_ = i.kennung, anzahl_ = i.anzahl;
  bool letzter = i.teil == i.anzahl - 1;
  if (letzter ? (n == 0 || n > kNostrTeil) : n != kNostrTeil) return false;
  size_t off = (size_t)i.teil * kNostrTeil;
  if (off + n > cap_) return false;
  memcpy(p_ + off, d, n);
  maske_ |= 1ull << i.teil;
  if (letzter) len_ = off + n;
  uint64_t alle = anzahl_ == 64 ? ~0ull : (1ull << anzahl_) - 1;
  return maske_ == alle && len_ && nostr_kennung(p_, len_) == kennung_;
}

}  // namespace talk
}  // namespace bcon
