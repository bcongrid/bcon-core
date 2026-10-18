#include "loch.h"

#include <string.h>

#include "../krypto/chachapoly.h"
#include "../krypto/hmac.h"
#include "../krypto/schnorr.h"

namespace bcon {
namespace loch {

// Paket: 'b' 'L' | Version 1 | Absender 33 | Nonce 12 | versiegelt(Typ 1 | Inhalt) | Tag 16; AD = die ersten 48 Byte
namespace {
constexpr size_t kKopfLen = 48;
constexpr uint8_t kVersion = 1;
constexpr uint8_t kPing = 1, kPong = 2, kRuf = 3;
constexpr size_t kOrtLen = 19;

void ort_schreiben(const Ort& o, uint8_t* b) {
  b[0] = o.fam;
  memcpy(b + 1, o.ip, 16);
  b[17] = static_cast<uint8_t>(o.port >> 8);
  b[18] = static_cast<uint8_t>(o.port);
}
Ort ort_lesen(const uint8_t* b) {
  Ort o;
  o.fam = b[0];
  memcpy(o.ip, b + 1, 16);
  o.port = static_cast<uint16_t>(b[17] << 8 | b[18]);
  return o;
}
bool vorbei(uint32_t now, uint32_t seit, uint32_t dauer) { return static_cast<uint32_t>(now - seit) >= dauer; }
}  // namespace

bool Ort::gleich(const Ort& o) const {
  return fam == o.fam && port == o.port && memcmp(ip, o.ip, fam == 4 ? 4 : 16) == 0;
}

bool absender(const uint8_t* p, size_t n, uint8_t pub33[33]) {
  if (n < kKopfLen + 1 + 16 || p[0] != 'b' || p[1] != 'L' || p[2] != kVersion) return false;
  memcpy(pub33, p + 3, 33);
  return true;
}

size_t echo_frage(const uint8_t txid[8], uint8_t out[kEchoFrage]) {
  out[0] = 'b', out[1] = 'E', out[2] = 1;
  memcpy(out + 3, txid, 8);
  memset(out + 11, 0, kEchoFrage - 11);
  return kEchoFrage;
}

size_t echo_antwort(const Ort& von, const uint8_t* in, size_t n, uint8_t out[kEchoAntwort]) {
  if (n != kEchoFrage || in[0] != 'b' || in[1] != 'E' || in[2] != 1 || !von.gueltig()) return 0;
  out[0] = 'b', out[1] = 'E', out[2] = 2;
  memcpy(out + 3, in + 3, 8);
  ort_schreiben(von, out + 11);
  return kEchoAntwort;
}

bool echo_lesen(const uint8_t* in, size_t n, const uint8_t txid[8], Ort& beobachtet) {
  if (n != kEchoAntwort || in[0] != 'b' || in[1] != 'E' || in[2] != 2 || memcmp(in + 3, txid, 8) != 0) return false;
  Ort o = ort_lesen(in + 11);
  if (!o.gueltig()) return false;
  beobachtet = o;
  return true;
}

bool Weg::beginnen(const uint8_t s_priv[32], const uint8_t partner_pub33[33], const Rueckrufe& r) {
  // Felder einzeln zuruecksetzen statt *this = Weg{}: das Temporaerobjekt (~0,5 KB) kostete Stapel genau vor der
  // ECDH-Rechnung, die selbst viel Stapel braucht (Absturz im Loop-Task der Station, 14.10.).
  for (auto& k : k_) k = Kand{};
  kn_ = 0;
  zustand_ = Zustand::Relay;
  beob_ = Ort{};
  ruf_aus_ = ruf_ein_ = letzter_ka_ = 0;
  ruf_noetig_ = bereit_ = false;
  if (!r.senden || !r.zufall) return false;
  uint8_t gem[32];
  if (!pubkey33(s_priv, ich_) || !ecdh_sha256(s_priv, partner_pub33, gem)) return false;
  static const char kSalz[] = "bcon-loch";
  hkdf_extract(reinterpret_cast<const uint8_t*>(kSalz), sizeof kSalz - 1, gem, 32, key_);
  nullen(gem, sizeof gem);
  memcpy(partner_, partner_pub33, 33);
  r_ = r;
  bereit_ = true;
  return true;
}

size_t Weg::versiegeln(uint8_t typ, const uint8_t* body, size_t bn, uint8_t* out, size_t cap) {
  size_t n = kKopfLen + 1 + bn + 16;
  if (!bereit_ || n > cap) return 0;
  out[0] = 'b', out[1] = 'L', out[2] = kVersion;
  memcpy(out + 3, ich_, 33);
  r_.zufall(out + 36, 12);
  uint8_t klar[kMaxPaket];
  klar[0] = typ;
  memcpy(klar + 1, body, bn);
  aead_versiegeln(key_, out + 36, out, kKopfLen, klar, 1 + bn, out + kKopfLen, out + kKopfLen + 1 + bn);
  return n;
}

void Weg::senden(const Ort& ziel, uint8_t typ, const uint8_t* body, size_t bn) {
  uint8_t p[kMaxPaket];
  size_t n = versiegeln(typ, body, bn, p, sizeof p);
  if (n) r_.senden(r_.ctx, ziel, p, n);
}

size_t Weg::abgleich_anhaengen(uint8_t* b) {
  size_t n = r_.abgleich_geben ? r_.abgleich_geben(r_.ctx, b + 1, kMaxAbgleich) : 0;
  if (n > kMaxAbgleich) n = 0;
  b[0] = static_cast<uint8_t>(n);
  return 1 + n;
}

void Weg::abgleich_lesen(const uint8_t* b, size_t n) {
  if (n < 1 || b[0] > n - 1 || b[0] > kMaxAbgleich) return;
  if (b[0] && r_.abgleich_erhalten) r_.abgleich_erhalten(r_.ctx, b + 1, b[0]);
}

Weg::Kand* Weg::finden(const Ort& o) {
  for (uint8_t i = 0; i < kn_; ++i)
    if (k_[i].ort.gleich(o)) return &k_[i];
  return nullptr;
}

Weg::Kand* Weg::aufnehmen(const Ort& o) {
  if (!o.gueltig()) return nullptr;
  if (Kand* k = finden(o)) return k;
  if (kn_ < kMaxKandidaten) {
    k_[kn_] = Kand{};
    k_[kn_].ort = o;
    return &k_[kn_++];
  }
  for (uint8_t i = 0; i < kn_; ++i)  // voll: einen unbestaetigten ersetzen
    if (!k_[i].bestaetigt) {
      k_[i] = Kand{};
      k_[i].ort = o;
      return &k_[i];
    }
  return nullptr;
}

void Weg::pingen(Kand& k, uint32_t now) {
  uint8_t b[8 + 1 + kMaxAbgleich];
  r_.zufall(k.txid, 8);
  memcpy(b, k.txid, 8);
  size_t n = 8 + abgleich_anhaengen(b + 8);
  k.ping_ms = now;
  k.offen = true;
  if (k.versuche < 255) ++k.versuche;
  senden(k.ort, kPing, b, n);
}

void Weg::suche_starten(uint32_t now) {
  for (uint8_t i = 0; i < kn_; ++i)
    if (!k_[i].bestaetigt) {
      k_[i].versuche = 0;
      pingen(k_[i], now);
    }
  if (zustand_ == Zustand::Relay) zustand_ = Zustand::Suche;
}

size_t Weg::ruf_bauen(uint32_t now_ms, const Ort* eigene, size_t n, uint8_t* out, size_t cap) {
  uint8_t b[5 + kMaxKandidaten * kOrtLen];
  uint8_t m = 0;
  for (size_t i = 0; i < n && m < kMaxKandidaten; ++i)
    if (eigene[i].gueltig()) ort_schreiben(eigene[i], b + 5 + kOrtLen * m++);
  ++ruf_aus_;
  for (int i = 0; i < 4; ++i) b[i] = static_cast<uint8_t>(ruf_aus_ >> (24 - 8 * i));
  b[4] = m;
  size_t len = versiegeln(kRuf, b, 5 + kOrtLen * m, out, cap);
  if (len) suche_starten(now_ms);  // gleichzeitig selbst stanzen
  return len;
}

void Weg::kandidat(const Ort& o, uint32_t now_ms) {
  Kand* k = aufnehmen(o);
  if (k && !k->bestaetigt) {
    k->versuche = 0;
    pingen(*k, now_ms);
    if (zustand_ == Zustand::Relay) zustand_ = Zustand::Suche;
  }
}

bool Weg::empfangen(const Ort& von, const uint8_t* p, size_t n, uint32_t now) {
  if (!bereit_ || n < kKopfLen + 1 + 16 || n > kMaxPaket) return false;
  if (p[0] != 'b' || p[1] != 'L' || p[2] != kVersion || memcmp(p + 3, partner_, 33) != 0) return false;
  size_t bn = n - kKopfLen - 16;
  uint8_t klar[kMaxPaket];
  if (!aead_oeffnen(key_, p + 36, p, kKopfLen, p + kKopfLen, bn, p + n - 16, klar)) return false;
  const uint8_t* b = klar + 1;
  --bn;
  switch (klar[0]) {
    case kPing: {
      if (bn < 9) return false;
      abgleich_lesen(b + 8, bn - 8);
      if (!von.gueltig()) return true;  // ueber das Relay: keine direkte Antwort moeglich
      uint8_t a[8 + kOrtLen + 1 + kMaxAbgleich];
      memcpy(a, b, 8);
      ort_schreiben(von, a + 8);
      size_t an = 8 + kOrtLen + abgleich_anhaengen(a + 8 + kOrtLen);
      senden(von, kPong, a, an);
      // Absenderadresse als Kandidat (peer-reflexiv): so oeffnet sich auch unser Loch in ihre Richtung
      Kand* k = finden(von);
      if (!k) {
        k = aufnehmen(von);
        if (k) pingen(*k, now);
      }
      if (zustand_ == Zustand::Relay) zustand_ = Zustand::Suche;
      return true;
    }
    case kPong: {
      if (bn < 8 + kOrtLen + 1) return false;
      Kand* k = finden(von);
      if (!k || !k->offen || memcmp(k->txid, b, 8) != 0) return false;  // unbekannt, alt oder wiederholt
      k->offen = false;
      k->bestaetigt = true;
      k->pong_ms = now;
      k->rtt = now - k->ping_ms;
      Ort o = ort_lesen(b + 8);
      if (o.gueltig()) beob_ = o;
      abgleich_lesen(b + 8 + kOrtLen, bn - 8 - kOrtLen);
      if (zustand_ != Zustand::Direkt) letzter_ka_ = now;
      zustand_ = Zustand::Direkt;
      return true;
    }
    case kRuf: {
      if (bn < 5) return false;
      uint32_t seq = static_cast<uint32_t>(b[0]) << 24 | b[1] << 16 | b[2] << 8 | b[3];
      uint8_t m = b[4];
      if (seq <= ruf_ein_ || m > kMaxKandidaten || bn < 5 + kOrtLen * m) return false;
      ruf_ein_ = seq;
      for (uint8_t i = 0; i < m; ++i) aufnehmen(ort_lesen(b + 5 + kOrtLen * i));
      suche_starten(now);
      return true;
    }
  }
  return false;
}

void Weg::tick(uint32_t now) {
  if (!bereit_) return;
  bool lebend = false, suchend = false;
  for (uint8_t i = 0; i < kn_; ++i) {
    Kand& k = k_[i];
    if (k.bestaetigt && vorbei(now, k.pong_ms, kWegVerloren)) k.bestaetigt = false;
    if (k.bestaetigt) {
      lebend = true;
    } else if (zustand_ != Zustand::Relay && k.versuche < kStanzVersuche) {
      suchend = true;
      if (vorbei(now, k.ping_ms, kStanzAbstand)) pingen(k, now);
    }
  }
  if (lebend) {
    zustand_ = Zustand::Direkt;
    if (vorbei(now, letzter_ka_, kKeepalive)) {  // Keepalive = PING mit Abgleich an alle bestaetigten Wege
      letzter_ka_ = now;
      for (uint8_t i = 0; i < kn_; ++i)
        if (k_[i].bestaetigt) pingen(k_[i], now);
    }
  } else if (zustand_ == Zustand::Direkt) {
    zustand_ = Zustand::Relay;  // Weg verloren
    ruf_noetig_ = true;
  } else if (zustand_ == Zustand::Suche && !suchend) {
    zustand_ = Zustand::Relay;  // Stanzen gescheitert -> Relay bleibt
  }
}

const Ort* Weg::bester() const {
  const Kand* b = nullptr;
  for (uint8_t i = 0; i < kn_; ++i) {
    const Kand& k = k_[i];
    if (!k.bestaetigt) continue;
    // IPv6 direkt vor IPv4 (meist gestanzt), sonst kleinste Laufzeit
    if (!b || (k.ort.fam == 6 && b->ort.fam != 6) || (k.ort.fam == b->ort.fam && k.rtt < b->rtt)) b = &k;
  }
  return b ? &b->ort : nullptr;
}

uint32_t Weg::laufzeit_ms() const {
  const Ort* o = bester();
  for (uint8_t i = 0; o && i < kn_; ++i)
    if (&k_[i].ort == o) return k_[i].rtt;
  return 0;
}

bool Weg::ruf_noetig() {
  bool r = ruf_noetig_;
  ruf_noetig_ = false;
  return r;
}

}  // namespace loch
}  // namespace bcon
