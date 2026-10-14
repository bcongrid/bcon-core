#include "chachapoly.h"

#include <string.h>

namespace bcon {

namespace {

inline uint32_t le32(const uint8_t* p) {
  return static_cast<uint32_t>(p[0]) | static_cast<uint32_t>(p[1]) << 8 | static_cast<uint32_t>(p[2]) << 16 |
         static_cast<uint32_t>(p[3]) << 24;
}
inline void st32(uint8_t* p, uint32_t v) {
  p[0] = static_cast<uint8_t>(v);
  p[1] = static_cast<uint8_t>(v >> 8);
  p[2] = static_cast<uint8_t>(v >> 16);
  p[3] = static_cast<uint8_t>(v >> 24);
}
inline uint32_t rotl(uint32_t v, int c) { return (v << c) | (v >> (32 - c)); }

#define QR(a, b, c, d)          \
  a += b, d ^= a, d = rotl(d, 16); \
  c += d, b ^= c, b = rotl(b, 12); \
  a += b, d ^= a, d = rotl(d, 8);  \
  c += d, b ^= c, b = rotl(b, 7)

}  // namespace

void chacha20_block(const uint8_t key[32], uint32_t zaehler, const uint8_t nonce[12], uint8_t out[64]) {
  uint32_t s[16], x[16];
  s[0] = 0x61707865;  // "expand 32-byte k"
  s[1] = 0x3320646e;
  s[2] = 0x79622d32;
  s[3] = 0x6b206574;
  for (int i = 0; i < 8; ++i) s[4 + i] = le32(key + 4 * i);
  s[12] = zaehler;
  for (int i = 0; i < 3; ++i) s[13 + i] = le32(nonce + 4 * i);
  memcpy(x, s, sizeof x);
  for (int i = 0; i < 10; ++i) {
    QR(x[0], x[4], x[8], x[12]);
    QR(x[1], x[5], x[9], x[13]);
    QR(x[2], x[6], x[10], x[14]);
    QR(x[3], x[7], x[11], x[15]);
    QR(x[0], x[5], x[10], x[15]);
    QR(x[1], x[6], x[11], x[12]);
    QR(x[2], x[7], x[8], x[13]);
    QR(x[3], x[4], x[9], x[14]);
  }
  for (int i = 0; i < 16; ++i) st32(out + 4 * i, x[i] + s[i]);
  nullen(x, sizeof x);
  nullen(s, sizeof s);
}

void chacha20_xor(const uint8_t key[32], uint32_t zaehler, const uint8_t nonce[12], const uint8_t* in, uint8_t* out,
                  size_t n) {
  uint8_t ks[64];
  while (n) {
    chacha20_block(key, zaehler++, nonce, ks);
    size_t k = n < 64 ? n : 64;
    for (size_t i = 0; i < k; ++i) out[i] = in[i] ^ ks[i];
    in += k;
    out += k;
    n -= k;
  }
  nullen(ks, sizeof ks);
}

// ---------------------------------------------------------------- Poly1305 (donna, 32 Bit)

Poly1305::Poly1305(const uint8_t key[32]) {
  r_[0] = le32(key + 0) & 0x3ffffff;
  r_[1] = (le32(key + 3) >> 2) & 0x3ffff03;
  r_[2] = (le32(key + 6) >> 4) & 0x3ffc0ff;
  r_[3] = (le32(key + 9) >> 6) & 0x3f03fff;
  r_[4] = (le32(key + 12) >> 8) & 0x00fffff;
  for (int i = 0; i < 5; ++i) h_[i] = 0;
  for (int i = 0; i < 4; ++i) pad_[i] = le32(key + 16 + 4 * i);
}

void Poly1305::bloecke(const uint8_t* m, size_t n, bool letzter) {
  const uint32_t hibit = letzter ? 0 : (1u << 24);
  const uint32_t r0 = r_[0], r1 = r_[1], r2 = r_[2], r3 = r_[3], r4 = r_[4];
  const uint32_t s1 = r1 * 5, s2 = r2 * 5, s3 = r3 * 5, s4 = r4 * 5;
  uint32_t h0 = h_[0], h1 = h_[1], h2 = h_[2], h3 = h_[3], h4 = h_[4];
  while (n >= 16) {
    h0 += le32(m + 0) & 0x3ffffff;
    h1 += (le32(m + 3) >> 2) & 0x3ffffff;
    h2 += (le32(m + 6) >> 4) & 0x3ffffff;
    h3 += (le32(m + 9) >> 6) & 0x3ffffff;
    h4 += (le32(m + 12) >> 8) | hibit;
    uint64_t d0 = (uint64_t)h0 * r0 + (uint64_t)h1 * s4 + (uint64_t)h2 * s3 + (uint64_t)h3 * s2 + (uint64_t)h4 * s1;
    uint64_t d1 = (uint64_t)h0 * r1 + (uint64_t)h1 * r0 + (uint64_t)h2 * s4 + (uint64_t)h3 * s3 + (uint64_t)h4 * s2;
    uint64_t d2 = (uint64_t)h0 * r2 + (uint64_t)h1 * r1 + (uint64_t)h2 * r0 + (uint64_t)h3 * s4 + (uint64_t)h4 * s3;
    uint64_t d3 = (uint64_t)h0 * r3 + (uint64_t)h1 * r2 + (uint64_t)h2 * r1 + (uint64_t)h3 * r0 + (uint64_t)h4 * s4;
    uint64_t d4 = (uint64_t)h0 * r4 + (uint64_t)h1 * r3 + (uint64_t)h2 * r2 + (uint64_t)h3 * r1 + (uint64_t)h4 * r0;
    uint32_t c = static_cast<uint32_t>(d0 >> 26);
    h0 = static_cast<uint32_t>(d0) & 0x3ffffff;
    d1 += c;
    c = static_cast<uint32_t>(d1 >> 26);
    h1 = static_cast<uint32_t>(d1) & 0x3ffffff;
    d2 += c;
    c = static_cast<uint32_t>(d2 >> 26);
    h2 = static_cast<uint32_t>(d2) & 0x3ffffff;
    d3 += c;
    c = static_cast<uint32_t>(d3 >> 26);
    h3 = static_cast<uint32_t>(d3) & 0x3ffffff;
    d4 += c;
    c = static_cast<uint32_t>(d4 >> 26);
    h4 = static_cast<uint32_t>(d4) & 0x3ffffff;
    h0 += c * 5;
    c = h0 >> 26;
    h0 &= 0x3ffffff;
    h1 += c;
    m += 16;
    n -= 16;
  }
  h_[0] = h0, h_[1] = h1, h_[2] = h2, h_[3] = h3, h_[4] = h4;
}

void Poly1305::update(const uint8_t* m, size_t n) {
  if (rest_) {
    size_t k = 16 - rest_;
    if (k > n) k = n;
    memcpy(buf_ + rest_, m, k);
    rest_ += k;
    m += k;
    n -= k;
    if (rest_ < 16) return;
    bloecke(buf_, 16, false);
    rest_ = 0;
  }
  if (n >= 16) {
    size_t k = n & ~static_cast<size_t>(15);
    bloecke(m, k, false);
    m += k;
    n -= k;
  }
  if (n) {
    memcpy(buf_, m, n);
    rest_ = n;
  }
}

void Poly1305::final(uint8_t tag[16]) {
  if (rest_) {
    buf_[rest_++] = 1;
    while (rest_ < 16) buf_[rest_++] = 0;
    bloecke(buf_, 16, true);
  }
  uint32_t h0 = h_[0], h1 = h_[1], h2 = h_[2], h3 = h_[3], h4 = h_[4], c;
  c = h1 >> 26;
  h1 &= 0x3ffffff;
  h2 += c;
  c = h2 >> 26;
  h2 &= 0x3ffffff;
  h3 += c;
  c = h3 >> 26;
  h3 &= 0x3ffffff;
  h4 += c;
  c = h4 >> 26;
  h4 &= 0x3ffffff;
  h0 += c * 5;
  c = h0 >> 26;
  h0 &= 0x3ffffff;
  h1 += c;
  // h - p berechnen und je nach Vorzeichen waehlen (konstante Zeit)
  uint32_t g0 = h0 + 5;
  c = g0 >> 26;
  g0 &= 0x3ffffff;
  uint32_t g1 = h1 + c;
  c = g1 >> 26;
  g1 &= 0x3ffffff;
  uint32_t g2 = h2 + c;
  c = g2 >> 26;
  g2 &= 0x3ffffff;
  uint32_t g3 = h3 + c;
  c = g3 >> 26;
  g3 &= 0x3ffffff;
  uint32_t g4 = h4 + c - (1u << 26);
  uint32_t maske = (g4 >> 31) - 1;  // g >= p: alle Bits, sonst 0
  g0 &= maske, g1 &= maske, g2 &= maske, g3 &= maske, g4 &= maske;
  maske = ~maske;
  h0 = (h0 & maske) | g0;
  h1 = (h1 & maske) | g1;
  h2 = (h2 & maske) | g2;
  h3 = (h3 & maske) | g3;
  h4 = (h4 & maske) | g4;
  h0 = h0 | (h1 << 26);
  h1 = (h1 >> 6) | (h2 << 20);
  h2 = (h2 >> 12) | (h3 << 14);
  h3 = (h3 >> 18) | (h4 << 8);
  uint64_t f = (uint64_t)h0 + pad_[0];
  st32(tag + 0, static_cast<uint32_t>(f));
  f = (uint64_t)h1 + pad_[1] + (f >> 32);
  st32(tag + 4, static_cast<uint32_t>(f));
  f = (uint64_t)h2 + pad_[2] + (f >> 32);
  st32(tag + 8, static_cast<uint32_t>(f));
  f = (uint64_t)h3 + pad_[3] + (f >> 32);
  st32(tag + 12, static_cast<uint32_t>(f));
  nullen(this, sizeof *this);
}

void poly1305(const uint8_t key[32], const uint8_t* m, size_t n, uint8_t tag[16]) {
  Poly1305 p(key);
  p.update(m, n);
  p.final(tag);
}

// ---------------------------------------------------------------- AEAD

namespace {
void aead_tag(const uint8_t key[32], const uint8_t nonce[12], const uint8_t* aad, size_t aad_n, const uint8_t* ct,
              size_t n, uint8_t tag[16]) {
  uint8_t block[64];
  chacha20_block(key, 0, nonce, block);  // Poly1305-Schluessel = erste 32 Byte von Block 0
  Poly1305 p(block);
  nullen(block, sizeof block);
  static const uint8_t null16[16] = {0};
  p.update(aad, aad_n);
  if (aad_n % 16) p.update(null16, 16 - aad_n % 16);
  p.update(ct, n);
  if (n % 16) p.update(null16, 16 - n % 16);
  uint8_t l[16];
  uint64_t a = aad_n, c = n;
  for (int i = 0; i < 8; ++i) l[i] = static_cast<uint8_t>(a >> (8 * i)), l[8 + i] = static_cast<uint8_t>(c >> (8 * i));
  p.update(l, 16);
  p.final(tag);
}
}  // namespace

void aead_versiegeln(const uint8_t key[32], const uint8_t nonce[12], const uint8_t* aad, size_t aad_n,
                     const uint8_t* pt, size_t n, uint8_t* ct, uint8_t tag[16]) {
  chacha20_xor(key, 1, nonce, pt, ct, n);
  aead_tag(key, nonce, aad, aad_n, ct, n, tag);
}

bool aead_oeffnen(const uint8_t key[32], const uint8_t nonce[12], const uint8_t* aad, size_t aad_n,
                  const uint8_t* ct, size_t n, const uint8_t tag[16], uint8_t* pt) {
  uint8_t t[16];
  aead_tag(key, nonce, aad, aad_n, ct, n, t);
  bool ok = gleich_ct(t, tag, 16);
  nullen(t, sizeof t);
  if (!ok) {
    nullen(pt, n);
    return false;
  }
  chacha20_xor(key, 1, nonce, ct, pt, n);
  return true;
}

bool gleich_ct(const uint8_t* a, const uint8_t* b, size_t n) {
  uint8_t d = 0;
  for (size_t i = 0; i < n; ++i) d |= a[i] ^ b[i];
  return d == 0;
}

void nullen(void* p, size_t n) {
  volatile uint8_t* v = static_cast<volatile uint8_t*>(p);
  while (n--) *v++ = 0;
}

}  // namespace bcon
