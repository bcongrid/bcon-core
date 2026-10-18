#include "aes_ccm.h"

#include <string.h>

#include "chachapoly.h"  // nullen, gleich_ct

namespace bcon {
namespace {

const uint8_t kSbox[256] = {
    0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab, 0x76, 0xca, 0x82, 0xc9,
    0x7d, 0xfa, 0x59, 0x47, 0xf0, 0xad, 0xd4, 0xa2, 0xaf, 0x9c, 0xa4, 0x72, 0xc0, 0xb7, 0xfd, 0x93, 0x26, 0x36, 0x3f,
    0xf7, 0xcc, 0x34, 0xa5, 0xe5, 0xf1, 0x71, 0xd8, 0x31, 0x15, 0x04, 0xc7, 0x23, 0xc3, 0x18, 0x96, 0x05, 0x9a, 0x07,
    0x12, 0x80, 0xe2, 0xeb, 0x27, 0xb2, 0x75, 0x09, 0x83, 0x2c, 0x1a, 0x1b, 0x6e, 0x5a, 0xa0, 0x52, 0x3b, 0xd6, 0xb3,
    0x29, 0xe3, 0x2f, 0x84, 0x53, 0xd1, 0x00, 0xed, 0x20, 0xfc, 0xb1, 0x5b, 0x6a, 0xcb, 0xbe, 0x39, 0x4a, 0x4c, 0x58,
    0xcf, 0xd0, 0xef, 0xaa, 0xfb, 0x43, 0x4d, 0x33, 0x85, 0x45, 0xf9, 0x02, 0x7f, 0x50, 0x3c, 0x9f, 0xa8, 0x51, 0xa3,
    0x40, 0x8f, 0x92, 0x9d, 0x38, 0xf5, 0xbc, 0xb6, 0xda, 0x21, 0x10, 0xff, 0xf3, 0xd2, 0xcd, 0x0c, 0x13, 0xec, 0x5f,
    0x97, 0x44, 0x17, 0xc4, 0xa7, 0x7e, 0x3d, 0x64, 0x5d, 0x19, 0x73, 0x60, 0x81, 0x4f, 0xdc, 0x22, 0x2a, 0x90, 0x88,
    0x46, 0xee, 0xb8, 0x14, 0xde, 0x5e, 0x0b, 0xdb, 0xe0, 0x32, 0x3a, 0x0a, 0x49, 0x06, 0x24, 0x5c, 0xc2, 0xd3, 0xac,
    0x62, 0x91, 0x95, 0xe4, 0x79, 0xe7, 0xc8, 0x37, 0x6d, 0x8d, 0xd5, 0x4e, 0xa9, 0x6c, 0x56, 0xf4, 0xea, 0x65, 0x7a,
    0xae, 0x08, 0xba, 0x78, 0x25, 0x2e, 0x1c, 0xa6, 0xb4, 0xc6, 0xe8, 0xdd, 0x74, 0x1f, 0x4b, 0xbd, 0x8b, 0x8a, 0x70,
    0x3e, 0xb5, 0x66, 0x48, 0x03, 0xf6, 0x0e, 0x61, 0x35, 0x57, 0xb9, 0x86, 0xc1, 0x1d, 0x9e, 0xe1, 0xf8, 0x98, 0x11,
    0x69, 0xd9, 0x8e, 0x94, 0x9b, 0x1e, 0x87, 0xe9, 0xce, 0x55, 0x28, 0xdf, 0x8c, 0xa1, 0x89, 0x0d, 0xbf, 0xe6, 0x42,
    0x68, 0x41, 0x99, 0x2d, 0x0f, 0xb0, 0x54, 0xbb, 0x16};

inline uint8_t xtime(uint8_t x) { return static_cast<uint8_t>((x << 1) ^ ((x >> 7) * 0x1b)); }

uint32_t sub_word(uint32_t w) {
  return static_cast<uint32_t>(kSbox[w >> 24]) << 24 | static_cast<uint32_t>(kSbox[(w >> 16) & 0xff]) << 16 |
         static_cast<uint32_t>(kSbox[(w >> 8) & 0xff]) << 8 | kSbox[w & 0xff];
}

}  // namespace

void aes256_schluessel(Aes256& a, const uint8_t key[32]) {
  for (int i = 0; i < 8; ++i)
    a.rk[i] = static_cast<uint32_t>(key[4 * i]) << 24 | static_cast<uint32_t>(key[4 * i + 1]) << 16 |
              static_cast<uint32_t>(key[4 * i + 2]) << 8 | key[4 * i + 3];
  uint8_t rcon = 1;
  for (int i = 8; i < 60; ++i) {
    uint32_t t = a.rk[i - 1];
    if (i % 8 == 0) {
      t = sub_word(t << 8 | t >> 24) ^ (static_cast<uint32_t>(rcon) << 24);
      rcon = xtime(rcon);
    } else if (i % 8 == 4) {
      t = sub_word(t);
    }
    a.rk[i] = a.rk[i - 8] ^ t;
  }
}

void aes256_block(const Aes256& a, const uint8_t in[16], uint8_t out[16]) {
  uint8_t s[16];
  for (int c = 0; c < 4; ++c)
    for (int r = 0; r < 4; ++r) s[4 * c + r] = in[4 * c + r] ^ static_cast<uint8_t>(a.rk[c] >> (24 - 8 * r));
  for (int runde = 1; runde <= 14; ++runde) {
    uint8_t t[16];
    for (int i = 0; i < 16; ++i) t[i] = kSbox[s[i]];
    // ShiftRows: Zeile r um r Spalten nach links (Spalte c = Bytes 4c..4c+3)
    for (int c = 0; c < 4; ++c)
      for (int r = 0; r < 4; ++r) s[4 * c + r] = t[4 * ((c + r) % 4) + r];
    if (runde < 14) {  // MixColumns
      for (int c = 0; c < 4; ++c) {
        uint8_t* p = s + 4 * c;
        uint8_t a0 = p[0], a1 = p[1], a2 = p[2], a3 = p[3], x = a0 ^ a1 ^ a2 ^ a3;
        p[0] = a0 ^ x ^ xtime(a0 ^ a1);
        p[1] = a1 ^ x ^ xtime(a1 ^ a2);
        p[2] = a2 ^ x ^ xtime(a2 ^ a3);
        p[3] = a3 ^ x ^ xtime(a3 ^ a0);
      }
    }
    for (int c = 0; c < 4; ++c)
      for (int r = 0; r < 4; ++r) s[4 * c + r] ^= static_cast<uint8_t>(a.rk[4 * runde + c] >> (24 - 8 * r));
  }
  memcpy(out, s, 16);
  nullen(s, sizeof s);
}

namespace {

// CBC-MAC (Tag T, unverschluesselt) ueber B0, AAD und Klartext
void ccm_mac(const Aes256& a, const uint8_t nonce[kCcmNonce], const uint8_t* aad, size_t aad_n, const uint8_t* pt,
             size_t n, uint8_t x[16]) {
  uint8_t b[16];
  b[0] = static_cast<uint8_t>((aad_n ? 0x40 : 0) | (((kCcmTag - 2) / 2) << 3) | (15 - kCcmNonce - 1));
  memcpy(b + 1, nonce, kCcmNonce);
  b[13] = static_cast<uint8_t>(n >> 16), b[14] = static_cast<uint8_t>(n >> 8), b[15] = static_cast<uint8_t>(n);
  aes256_block(a, b, x);
  if (aad_n) {
    // erster Block: 2 Byte Laenge + Anfang der AAD, danach in 16er-Bloecken, aufgefuellt mit Nullen
    size_t pos = 0, fuell = 2;
    uint8_t blk[16] = {static_cast<uint8_t>(aad_n >> 8), static_cast<uint8_t>(aad_n)};
    while (pos < aad_n || fuell) {
      size_t k = 16 - fuell;
      if (k > aad_n - pos) k = aad_n - pos;
      memset(blk + fuell, 0, 16 - fuell);
      memcpy(blk + fuell, aad + pos, k);
      pos += k;
      fuell = 0;
      for (int i = 0; i < 16; ++i) x[i] ^= blk[i];
      aes256_block(a, x, x);
    }
  }
  for (size_t pos = 0; pos < n; pos += 16) {
    size_t k = n - pos < 16 ? n - pos : 16;
    for (size_t i = 0; i < k; ++i) x[i] ^= pt[pos + i];
    aes256_block(a, x, x);
  }
}

// Zaehlerblock A_i
void ccm_ctr(const Aes256& a, const uint8_t nonce[kCcmNonce], uint32_t i, uint8_t s[16]) {
  uint8_t b[16];
  b[0] = static_cast<uint8_t>(15 - kCcmNonce - 1);
  memcpy(b + 1, nonce, kCcmNonce);
  b[13] = static_cast<uint8_t>(i >> 16), b[14] = static_cast<uint8_t>(i >> 8), b[15] = static_cast<uint8_t>(i);
  aes256_block(a, b, s);
}

void ccm_xor(const Aes256& a, const uint8_t nonce[kCcmNonce], const uint8_t* in, size_t n, uint8_t* out) {
  uint8_t s[16];
  for (size_t pos = 0, i = 1; pos < n; pos += 16, ++i) {
    ccm_ctr(a, nonce, static_cast<uint32_t>(i), s);
    size_t k = n - pos < 16 ? n - pos : 16;
    for (size_t j = 0; j < k; ++j) out[pos + j] = in[pos + j] ^ s[j];
  }
  nullen(s, sizeof s);
}

}  // namespace

bool ccm_versiegeln(const uint8_t key[32], const uint8_t nonce[kCcmNonce], const uint8_t* aad, size_t aad_n,
                    const uint8_t* pt, size_t n, uint8_t* out) {
  if (n >= (1u << 24) || aad_n >= 0xFF00) return false;
  Aes256 a;
  aes256_schluessel(a, key);
  uint8_t t[16], s0[16];
  ccm_mac(a, nonce, aad, aad_n, pt, n, t);
  ccm_ctr(a, nonce, 0, s0);
  ccm_xor(a, nonce, pt, n, out);
  for (size_t i = 0; i < kCcmTag; ++i) out[n + i] = t[i] ^ s0[i];
  nullen(&a, sizeof a), nullen(t, sizeof t), nullen(s0, sizeof s0);
  return true;
}

bool ccm_oeffnen(const uint8_t key[32], const uint8_t nonce[kCcmNonce], const uint8_t* aad, size_t aad_n,
                 const uint8_t* in, size_t n, uint8_t* out) {
  if (n < kCcmTag || n - kCcmTag >= (1u << 24) || aad_n >= 0xFF00) return false;
  size_t m = n - kCcmTag;
  Aes256 a;
  aes256_schluessel(a, key);
  uint8_t t[16], s0[16], soll[kCcmTag];
  ccm_xor(a, nonce, in, m, out);
  ccm_mac(a, nonce, aad, aad_n, out, m, t);
  ccm_ctr(a, nonce, 0, s0);
  for (size_t i = 0; i < kCcmTag; ++i) soll[i] = t[i] ^ s0[i];
  bool ok = gleich_ct(soll, in + m, kCcmTag);
  if (!ok) nullen(out, m);
  nullen(&a, sizeof a), nullen(t, sizeof t), nullen(s0, sizeof s0), nullen(soll, sizeof soll);
  return ok;
}

}  // namespace bcon
