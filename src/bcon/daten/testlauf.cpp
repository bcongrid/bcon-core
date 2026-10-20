// bcon_core/daten/testlauf (siehe testlauf.h). Apache-2.0.
#include "testlauf.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "../krypto/schnorr.h"
#include "../krypto/sha256.h"

namespace bcon {
namespace testlauf {
namespace {

constexpr uint8_t kVersion = 1;
constexpr size_t kKern = 4 + 4 + 2 + 1 + kRegionLen + 6;  // Bytes 3..25

void put16(uint8_t* p, uint16_t v) {
  p[0] = (uint8_t)v;
  p[1] = (uint8_t)(v >> 8);
}
void put32(uint8_t* p, uint32_t v) {
  for (int i = 0; i < 4; ++i) p[i] = (uint8_t)(v >> (8 * i));
}
uint16_t get16(const uint8_t* p) { return (uint16_t)(p[0] | (p[1] << 8)); }
uint32_t get32(const uint8_t* p) {
  return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

size_t region_n(const char* r) {
  size_t n = 0;
  while (n < kRegionLen && r[n]) ++n;
  return n;
}

void kern(const Start& s, uint8_t k[kKern]) {
  put32(k, s.kennung);
  put32(k + 4, s.start);
  put16(k + 8, s.dauer_min);
  k[10] = s.arten;
  memset(k + 11, 0, kRegionLen);
  memcpy(k + 11, s.region, region_n(s.region));
  memcpy(k + 11 + kRegionLen, s.ursprung, 6);
}

// eigene Region beginnt mit dem Praefix (leer = alle)
bool region_passt(const char* eigene, const char* praefix) {
  size_t n = region_n(praefix);
  if (!n) return true;
  if (!eigene) return false;
  return strlen(eigene) >= n && !strncmp(eigene, praefix, n);
}

}  // namespace

size_t start_kodieren(const Start& s, uint8_t* out, size_t cap) {
  if (cap < kStartLen || !s.kennung) return 0;
  out[0] = 'b';
  out[1] = 'M';
  out[2] = kVersion;
  kern(s, out + 3);
  memcpy(out + 3 + kKern, s.sig, 64);
  return kStartLen;
}

bool start_lesen(const uint8_t* p, size_t n, Start& s) {
  if (n != kStartLen || p[0] != 'b' || p[1] != 'M' || p[2] != kVersion) return false;
  s.kennung = get32(p + 3);
  s.start = get32(p + 7);
  s.dauer_min = get16(p + 11);
  s.arten = p[13];
  memcpy(s.region, p + 14, kRegionLen);
  s.region[kRegionLen] = 0;
  bool ende = false;  // Buchstaben/Ziffern, dann nur noch 0
  for (size_t i = 0; i < kRegionLen; ++i) {
    char c = s.region[i];
    if (!c) {
      ende = true;
      continue;
    }
    if (ende || !((c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9'))) return false;
  }
  memcpy(s.ursprung, p + 14 + kRegionLen, 6);
  memcpy(s.sig, p + 3 + kKern, 64);
  return s.kennung != 0 && s.dauer_min <= kDauerMaxMin;
}

void start_nachricht(const Start& s, uint8_t hash[32]) {
  uint8_t m[4 + kKern];
  memcpy(m, "BCM0", 4);
  kern(s, m + 4);
  sha256(m, sizeof m, hash);
}

bool start_siegeln(const uint8_t sk[32], Start& s) {
  uint8_t pk33[33];
  if (!pubkey33(sk, pk33)) return false;
  memcpy(s.ursprung, pk33 + 1, 6);
  uint8_t h[32];
  start_nachricht(s, h);
  return schnorr_signieren(sk, h, nullptr, s.sig);
}

bool start_pruefen(const Start& s, const uint8_t pk[32]) {
  if (memcmp(pk, s.ursprung, 6)) return false;
  uint8_t h[32];
  start_nachricht(s, h);
  return schnorr_pruefen(pk, h, s.sig);
}

size_t lora_kodieren(const Lora& l, uint8_t* out, size_t cap) {
  if (cap < kLoraLen || !l.kennung) return 0;
  out[0] = 'b';
  out[1] = 'L';
  out[2] = kVersion;
  put32(out + 3, l.kennung);
  memcpy(out + 7, l.absender, 6);
  put16(out + 13, l.nr);
  memcpy(out + 15, l.partner, 6);
  out[21] = (uint8_t)l.p_snr4;
  out[22] = (uint8_t)l.p_rssi;
  out[23] = l.p_n;
  return kLoraLen;
}

bool lora_lesen(const uint8_t* p, size_t n, Lora& l) {
  if (n != kLoraLen || p[0] != 'b' || p[1] != 'L' || p[2] != kVersion) return false;
  l.kennung = get32(p + 3);
  memcpy(l.absender, p + 7, 6);
  l.nr = get16(p + 13);
  memcpy(l.partner, p + 15, 6);
  l.p_snr4 = (int8_t)p[21];
  l.p_rssi = (int8_t)p[22];
  l.p_n = p[23];
  return l.kennung != 0;
}

Testlauf::Ergebnis Testlauf::annehmen(const Start& s, bool bekannt, uint32_t jetzt, uint64_t mono, const char* region) {
  if (!bekannt || !s.kennung || s.dauer_min > kDauerMaxMin || !region_passt(region, s.region)) return kAbgelehnt;
  if (jetzt && s.start && (s.start + kAlterMaxS < jetzt || s.start > jetzt + kVorausMaxS)) return kAbgelehnt;
  for (int i = 0; i < gn_; ++i)
    if (!memcmp(g_[i].u, s.ursprung, 6) && g_[i].kennung == s.kennung && g_[i].dauer == s.dauer_min) return kBekannt;
  if (gn_ == kGesehen) {  // aeltesten vergessen
    memmove(g_, g_ + 1, sizeof(Gesehen) * (kGesehen - 1));
    gn_--;
  }
  Gesehen& g = g_[gn_++];
  memcpy(g.u, s.ursprung, 6);
  g.kennung = s.kennung;
  g.dauer = s.dauer_min;
  if (!s.dauer_min) {  // Stopp: nur derselbe Testlauf
    if (s_.kennung == s.kennung && !memcmp(s_.ursprung, s.ursprung, 6)) ende_mono_ = 0;
    return kNeu;
  }
  s_ = s;
  // mit Uhr ab start (Beginn ggf. in der nahen Zukunft), ohne Uhr ab Empfang
  int64_t rest_ms = (int64_t)s.dauer_min * 60000;
  int64_t vor_ms = 0;  // wie lange der Start schon her ist (>0) bzw. noch dauert (<0)
  if (jetzt && s.start) vor_ms = ((int64_t)jetzt - (int64_t)s.start) * 1000;
  beginn_mono_ = vor_ms < 0 ? mono + (uint64_t)(-vor_ms) : mono;
  ende_mono_ = rest_ms > vor_ms ? mono + (uint64_t)(rest_ms - vor_ms) : 0;
  if (ende_mono_ && ende_mono_ <= beginn_mono_) ende_mono_ = 0;
  return kNeu;
}

size_t testeintrag_text(uint32_t kennung, const char* text, char* out, size_t cap) {
  int k = snprintf(out, cap, "[T%08lx] %s", (unsigned long)kennung, text ? text : "");
  return k > 0 && (size_t)k < cap ? (size_t)k : 0;
}

bool ist_testeintrag(const char* text, uint32_t* kennung) {
  if (!text || text[0] != '[' || text[1] != 'T') return false;
  char* e = nullptr;
  unsigned long k = strtoul(text + 2, &e, 16);
  if (!e || *e != ']' || e - (text + 2) != 8) return false;
  if (kennung) *kennung = (uint32_t)k;
  return true;
}

const char* messsatz_kopf() {
  return "zeit_ms,mono_ms,start,kennung,geraet,gegen,weg,rx,erwartet,rssi,snr,p_rssi,p_quote,lat_e7,lon_e7";
}

size_t messsatz_csv(const Messsatz& m, char* out, size_t cap) {
  char f[9][24];
  auto zahl = [&](int i, long long v, bool leer) {
    if (leer)
      f[i][0] = 0;
    else
      snprintf(f[i], sizeof f[i], "%lld", v);
  };
  zahl(0, (long long)m.zeit_ms, !m.zeit_ms);
  zahl(1, m.rx, m.rx < 0);
  zahl(2, m.erwartet, m.erwartet < 0);
  zahl(3, m.rssi, m.rssi == kRssiKeiner);
  if (m.snr4 == kRssiKeiner)
    f[4][0] = 0;
  else
    snprintf(f[4], sizeof f[4], "%.2f", m.snr4 / 4.0);
  zahl(5, m.p_rssi, m.p_rssi == kRssiKeiner);
  zahl(6, m.p_quote, m.p_quote < 0);
  zahl(7, m.lat_e7, !m.hat_ort);
  zahl(8, m.lon_e7, !m.hat_ort);
  int k = snprintf(out, cap,
                   "%s,%llu,%lu,%lu,%02x%02x%02x%02x%02x%02x,%02x%02x%02x%02x%02x%02x,%c,%s,%s,%s,%s,%s,%s,%s,%s\n", f[0],
                   (unsigned long long)m.mono_ms, (unsigned long)m.start, (unsigned long)m.kennung, m.geraet[0],
                   m.geraet[1], m.geraet[2], m.geraet[3], m.geraet[4], m.geraet[5], m.gegen[0], m.gegen[1], m.gegen[2],
                   m.gegen[3], m.gegen[4], m.gegen[5], m.weg, f[1], f[2], f[3], f[4], f[5], f[6], f[7], f[8]);
  return k > 0 && (size_t)k < cap ? (size_t)k : 0;
}

}  // namespace testlauf
}  // namespace bcon
