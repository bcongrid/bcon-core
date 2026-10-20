#include "noise.h"

#include <string.h>

#include "chachapoly.h"
#include "hmac.h"
#include "schnorr.h"
#include "sha256.h"

namespace bcon {
namespace noise {

namespace {

const char kProtokoll[] = "Noise_XK_secp256k1_ChaChaPoly_SHA256";
const char kProlog[] = "lightning";

void mische(uint8_t h[32], const uint8_t* d, size_t n) {  // h = SHA256(h || d)
  Sha256 s;
  s.update(h, 32);
  s.update(d, n);
  s.final(h);
}

// ck, k = HKDF(ck, ikm): 64 Byte, erste Haelfte neuer ck, zweite k
void hkdf2(uint8_t ck[32], const uint8_t* ikm, size_t n, uint8_t k[32]) {
  uint8_t prk[32], o[64];
  hkdf_extract(ck, 32, ikm, n, prk);
  hkdf_expand(prk, nullptr, 0, o, 64);
  memcpy(ck, o, 32);
  memcpy(k, o + 32, 32);
  nullen(prk, sizeof prk);
  nullen(o, sizeof o);
}

void nonce(uint64_t n, uint8_t out[12]) {  // 32 Nullbits + 64-Bit-Zaehler little-endian
  memset(out, 0, 4);
  for (int i = 0; i < 8; ++i) out[4 + i] = static_cast<uint8_t>(n >> (8 * i));
}

void verschl(const uint8_t k[32], uint64_t n, const uint8_t* ad, size_t ad_n, const uint8_t* pt, size_t len,
             uint8_t* out) {
  uint8_t no[12];
  nonce(n, no);
  aead_versiegeln(k, no, ad, ad_n, pt, len, out, out + len);
}

bool entschl(const uint8_t k[32], uint64_t n, const uint8_t* ad, size_t ad_n, const uint8_t* ct, size_t len,
             uint8_t* out) {
  uint8_t no[12];
  nonce(n, no);
  return aead_oeffnen(k, no, ad, ad_n, ct, len, ct + len, out);
}

// Gemeinsamer Anfang aller Muster: h = SHA-256(Protokollname) (Namen > 32 B), ck = h, Prolog einmischen.
void anfang(uint8_t h[32], uint8_t ck[32], const char* protokoll, const uint8_t* prolog, size_t prolog_n) {
  sha256(protokoll, strlen(protokoll), h);
  memcpy(ck, h, 32);
  mische(h, prolog, prolog_n);
}

void anfang(Handshake& hs) {
  anfang(hs.h, hs.ck, kProtokoll, reinterpret_cast<const uint8_t*>(kProlog), sizeof kProlog - 1);
}

void fertig(Handshake& hs, Sitzung& s) {
  uint8_t a[32], b[32];
  memcpy(a, hs.ck, 32);
  hkdf2(a, nullptr, 0, b);  // BOLT 8: sk, rk = HKDF(ck, "") – erste Haelfte gehoert dem Anrufer
  // hkdf2 ueberschreibt a mit der ersten Haelfte, b ist die zweite
  if (hs.anrufer) memcpy(s.sk, a, 32), memcpy(s.rk, b, 32);
  else memcpy(s.rk, a, 32), memcpy(s.sk, b, 32);
  memcpy(s.sck, hs.ck, 32);
  memcpy(s.rck, hs.ck, 32);
  s.sn = s.rn = 0;
  // Datagramm-Schluessel getrennt ableiten (eigene Info), damit nie eine Nonce mit dem Strom geteilt wird
  uint8_t prk[32], o[64];
  static const char kDg[] = "bcon-dg";
  hkdf_extract(hs.ck, 32, reinterpret_cast<const uint8_t*>(kDg), sizeof kDg - 1, prk);
  hkdf_expand(prk, reinterpret_cast<const uint8_t*>(kDg), sizeof kDg - 1, o, 64);
  if (hs.anrufer) memcpy(s.dsk, o, 32), memcpy(s.drk, o + 32, 32);
  else memcpy(s.drk, o, 32), memcpy(s.dsk, o + 32, 32);
  s.dsn = s.dmax = s.dfenster = 0;
  s.bereit = true;
  nullen(a, sizeof a), nullen(b, sizeof b), nullen(prk, sizeof prk), nullen(o, sizeof o);
  nullen(&hs, sizeof hs);  // fluechtige Schluessel und Zwischenstaende weg
}

}  // namespace

bool anrufer_beginnen(Handshake& hs, const uint8_t s_priv[32], const uint8_t rs_pub[33], const uint8_t e_priv[32]) {
  hs = Handshake{};
  hs.anrufer = true;
  memcpy(hs.s_priv, s_priv, 32);
  memcpy(hs.e_priv, e_priv, 32);
  memcpy(hs.rs, rs_pub, 33);
  if (!pubkey33(s_priv, hs.s_pub) || !pubkey33(e_priv, hs.e_pub)) return false;
  anfang(hs);
  mische(hs.h, hs.rs, 33);  // XK: statischer Schluessel der Gegenstelle ist vorab bekannt
  hs.schritt = 1;
  return true;
}

bool gegenstelle_beginnen(Handshake& hs, const uint8_t s_priv[32], const uint8_t e_priv[32]) {
  hs = Handshake{};
  hs.anrufer = false;
  memcpy(hs.s_priv, s_priv, 32);
  memcpy(hs.e_priv, e_priv, 32);
  if (!pubkey33(s_priv, hs.s_pub) || !pubkey33(e_priv, hs.e_pub)) return false;
  anfang(hs);
  mische(hs.h, hs.s_pub, 33);
  hs.schritt = 1;
  return true;
}

bool akt1_schreiben(Handshake& hs, uint8_t out[kAkt12]) {
  if (!hs.anrufer || hs.schritt != 1) return false;
  mische(hs.h, hs.e_pub, 33);
  uint8_t es[32];
  if (!ecdh_sha256(hs.e_priv, hs.rs, es)) return false;
  hkdf2(hs.ck, es, 32, hs.temp_k);
  nullen(es, sizeof es);
  out[0] = 0;
  memcpy(out + 1, hs.e_pub, 33);
  verschl(hs.temp_k, 0, hs.h, 32, nullptr, 0, out + 34);
  mische(hs.h, out + 34, kTag);
  hs.schritt = 2;
  return true;
}

bool akt1_lesen(Handshake& hs, const uint8_t in[kAkt12]) {
  if (hs.anrufer || hs.schritt != 1 || in[0] != 0) return false;
  memcpy(hs.re, in + 1, 33);
  mische(hs.h, hs.re, 33);
  uint8_t es[32];
  if (!ecdh_sha256(hs.s_priv, hs.re, es)) return false;
  hkdf2(hs.ck, es, 32, hs.temp_k);
  nullen(es, sizeof es);
  if (!entschl(hs.temp_k, 0, hs.h, 32, in + 34, 0, nullptr)) return false;
  mische(hs.h, in + 34, kTag);
  hs.schritt = 2;
  return true;
}

bool akt2_schreiben(Handshake& hs, uint8_t out[kAkt12]) {
  if (hs.anrufer || hs.schritt != 2) return false;
  mische(hs.h, hs.e_pub, 33);
  uint8_t ee[32];
  if (!ecdh_sha256(hs.e_priv, hs.re, ee)) return false;
  hkdf2(hs.ck, ee, 32, hs.temp_k);
  nullen(ee, sizeof ee);
  out[0] = 0;
  memcpy(out + 1, hs.e_pub, 33);
  verschl(hs.temp_k, 0, hs.h, 32, nullptr, 0, out + 34);
  mische(hs.h, out + 34, kTag);
  hs.schritt = 3;
  return true;
}

bool akt2_lesen(Handshake& hs, const uint8_t in[kAkt12]) {
  if (!hs.anrufer || hs.schritt != 2 || in[0] != 0) return false;
  memcpy(hs.re, in + 1, 33);
  mische(hs.h, hs.re, 33);
  uint8_t ee[32];
  if (!ecdh_sha256(hs.e_priv, hs.re, ee)) return false;
  hkdf2(hs.ck, ee, 32, hs.temp_k);
  nullen(ee, sizeof ee);
  if (!entschl(hs.temp_k, 0, hs.h, 32, in + 34, 0, nullptr)) return false;
  mische(hs.h, in + 34, kTag);
  hs.schritt = 3;
  return true;
}

bool akt3_schreiben(Handshake& hs, uint8_t out[kAkt3], Sitzung& s) {
  if (!hs.anrufer || hs.schritt != 3) return false;
  out[0] = 0;
  verschl(hs.temp_k, 1, hs.h, 32, hs.s_pub, 33, out + 1);  // 33 + 16
  mische(hs.h, out + 1, 33 + kTag);
  uint8_t se[32];
  if (!ecdh_sha256(hs.s_priv, hs.re, se)) return false;
  hkdf2(hs.ck, se, 32, hs.temp_k);
  nullen(se, sizeof se);
  verschl(hs.temp_k, 0, hs.h, 32, nullptr, 0, out + 50);
  fertig(hs, s);
  return true;
}

bool akt3_lesen(Handshake& hs, const uint8_t in[kAkt3], Sitzung& s, uint8_t rs_out[33]) {
  if (hs.anrufer || hs.schritt != 3 || in[0] != 0) return false;
  if (!entschl(hs.temp_k, 1, hs.h, 32, in + 1, 33, hs.rs)) return false;
  mische(hs.h, in + 1, 33 + kTag);
  uint8_t se[32];
  if (!ecdh_sha256(hs.e_priv, hs.rs, se)) return false;
  hkdf2(hs.ck, se, 32, hs.temp_k);
  nullen(se, sizeof se);
  if (!entschl(hs.temp_k, 0, hs.h, 32, in + 50, 0, nullptr)) return false;
  memcpy(rs_out, hs.rs, 33);
  fertig(hs, s);
  return true;
}

// ---------------------------------------------------------------- Strom

namespace {
void weiter_senden(Sitzung& s) {
  if (++s.sn == 1000) {  // Schluesselwechsel (BOLT 8): ck, k = HKDF(ck, k)
    uint8_t k[32];
    memcpy(k, s.sk, 32);
    hkdf2(s.sck, k, 32, s.sk);
    nullen(k, sizeof k);
    s.sn = 0;
  }
}
void weiter_empfangen(Sitzung& s) {
  if (++s.rn == 1000) {
    uint8_t k[32];
    memcpy(k, s.rk, 32);
    hkdf2(s.rck, k, 32, s.rk);
    nullen(k, sizeof k);
    s.rn = 0;
  }
}
}  // namespace

size_t strom_senden(Sitzung& s, const uint8_t* m, size_t n, uint8_t* out, size_t cap) {
  if (!s.bereit || n > kMaxNachricht || cap < kKopf + n + kTag) return 0;
  uint8_t l[2] = {static_cast<uint8_t>(n >> 8), static_cast<uint8_t>(n)};
  verschl(s.sk, s.sn, nullptr, 0, l, 2, out);
  weiter_senden(s);
  verschl(s.sk, s.sn, nullptr, 0, m, n, out + kKopf);
  weiter_senden(s);
  return kKopf + n + kTag;
}

bool strom_kopf(Sitzung& s, const uint8_t in[kKopf], uint16_t& n) {
  uint8_t l[2];
  if (!s.bereit || !entschl(s.rk, s.rn, nullptr, 0, in, 2, l)) return false;
  weiter_empfangen(s);
  n = static_cast<uint16_t>(l[0] << 8 | l[1]);
  return true;
}

bool strom_inhalt(Sitzung& s, const uint8_t* in, size_t n, uint8_t* out) {
  if (!s.bereit || !entschl(s.rk, s.rn, nullptr, 0, in, n, out)) return false;
  weiter_empfangen(s);
  return true;
}

// ---------------------------------------------------------------- Datagramm

size_t dg_senden(Sitzung& s, const uint8_t* m, size_t n, uint8_t* out, size_t cap) {
  if (!s.bereit || n > kMaxNachricht || cap < kDgKopf + n + kTag || s.dsn == UINT64_MAX) return 0;
  uint64_t z = s.dsn++;
  for (int i = 0; i < 8; ++i) out[i] = static_cast<uint8_t>(z >> (8 * i));
  verschl(s.dsk, z, out, kDgKopf, m, n, out + kDgKopf);
  return kDgKopf + n + kTag;
}

long dg_empfangen(Sitzung& s, const uint8_t* in, size_t n, uint8_t* out, size_t cap) {
  if (!s.bereit || n < kDgKopf + kTag) return -1;
  size_t len = n - kDgKopf - kTag;
  if (len > cap) return -1;
  uint64_t z = 0;
  for (int i = 7; i >= 0; --i) z = z << 8 | in[i];
  if (z == UINT64_MAX) return -1;
  // Wiederholungsfenster vor dem teuren Entschluesseln pruefen
  if (z < s.dmax) {
    uint64_t abstand = s.dmax - 1 - z;
    if (abstand >= 64 || (s.dfenster >> abstand & 1)) return -1;
  }
  if (!entschl(s.drk, z, in, kDgKopf, in + kDgKopf, len, out)) return -1;
  if (z >= s.dmax) {
    uint64_t schub = z + 1 - s.dmax;
    s.dfenster = schub >= 64 ? 0 : s.dfenster << schub;
    s.dfenster |= 1;  // Bit 0 = z
    s.dmax = z + 1;
  } else {
    s.dfenster |= 1ull << (s.dmax - 1 - z);
  }
  return static_cast<long>(len);
}

// ---------------------------------------------------------------- Muster X

namespace {
const char kProtokollX[] = "Noise_X_secp256k1_ChaChaPoly_SHA256";
}  // namespace

size_t x_schreiben(const uint8_t s_priv[32], const uint8_t rs_pub[33], const uint8_t e_priv[32], const uint8_t* prolog,
                   size_t prolog_n, const uint8_t* m, size_t n, uint8_t* out, size_t cap) {
  if (n > cap || cap - n < kXZusatz) return 0;
  uint8_t h[32], ck[32], k[32], s_pub[33], dh[32];
  if (!pubkey33(s_priv, s_pub) || !pubkey33(e_priv, out)) return 0;  // out[0..33] = e
  anfang(h, ck, kProtokollX, prolog, prolog_n);
  mische(h, rs_pub, 33);  // <- s
  mische(h, out, 33);     // -> e
  bool ok = ecdh_sha256(e_priv, rs_pub, dh);  // es
  if (ok) {
    hkdf2(ck, dh, 32, k);
    verschl(k, 0, h, 32, s_pub, 33, out + 33);  // s
    mische(h, out + 33, 33 + kTag);
    ok = ecdh_sha256(s_priv, rs_pub, dh);  // ss
  }
  if (ok) {
    hkdf2(ck, dh, 32, k);
    verschl(k, 0, h, 32, m, n, out + 33 + 33 + kTag);  // Nutzlast
  }
  nullen(ck, sizeof ck), nullen(k, sizeof k), nullen(dh, sizeof dh);
  return ok ? kXZusatz + n : 0;
}

long x_lesen(const uint8_t s_priv[32], const uint8_t* prolog, size_t prolog_n, const uint8_t* in, size_t n, uint8_t* out,
             size_t cap, uint8_t rs_out[33]) {
  if (n < kXZusatz || n - kXZusatz > cap) return -1;
  const size_t m = n - kXZusatz;
  uint8_t h[32], ck[32], k[32], s_pub[33], rs[33], dh[32];
  if (!pubkey33(s_priv, s_pub)) return -1;
  anfang(h, ck, kProtokollX, prolog, prolog_n);
  mische(h, s_pub, 33);
  mische(h, in, 33);
  if (!ecdh_sha256(s_priv, in, dh)) return -1;  // e ist kein Punkt: offen sichtbar, verraet nichts
  hkdf2(ck, dh, 32, k);
  bool ok_s = entschl(k, 0, h, 32, in + 33, 33, rs);
  mische(h, in + 33, 33 + kTag);
  // Bei falschem Absenderteil mit e weiterrechnen: gleicher Aufwand wie bei falscher Nutzlast.
  bool ok_ss = ecdh_sha256(s_priv, ok_s ? rs : in, dh);
  hkdf2(ck, dh, 32, k);
  bool ok_m = entschl(k, 0, h, 32, in + 33 + 33 + kTag, m, out);
  bool ok = ok_s & ok_ss & ok_m;
  if (ok) memcpy(rs_out, rs, 33);
  else memset(out, 0, m);
  nullen(ck, sizeof ck), nullen(k, sizeof k), nullen(dh, sizeof dh), nullen(rs, sizeof rs);
  return ok ? static_cast<long>(m) : -1;
}

}  // namespace noise
}  // namespace bcon
