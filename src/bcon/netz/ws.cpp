#include "ws.h"

#include <ctype.h>
#include <stdio.h>
#include <string.h>

#include "../daten/base64.h"

namespace bcon {

// ---------------------------------------------------------------- SHA-1 (FIPS 180-4)
namespace {
uint32_t rol(uint32_t x, int n) { return (x << n) | (x >> (32 - n)); }

void block(uint32_t h[5], const uint8_t* b) {
  uint32_t w[80];
  for (int i = 0; i < 16; ++i) w[i] = uint32_t(b[4 * i]) << 24 | b[4 * i + 1] << 16 | b[4 * i + 2] << 8 | b[4 * i + 3];
  for (int i = 16; i < 80; ++i) w[i] = rol(w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16], 1);
  uint32_t a = h[0], bb = h[1], c = h[2], d = h[3], e = h[4];
  for (int i = 0; i < 80; ++i) {
    uint32_t f, k;
    if (i < 20) f = (bb & c) | (~bb & d), k = 0x5A827999;
    else if (i < 40) f = bb ^ c ^ d, k = 0x6ED9EBA1;
    else if (i < 60) f = (bb & c) | (bb & d) | (c & d), k = 0x8F1BBCDC;
    else f = bb ^ c ^ d, k = 0xCA62C1D6;
    uint32_t t = rol(a, 5) + f + e + k + w[i];
    e = d, d = c, c = rol(bb, 30), bb = a, a = t;
  }
  h[0] += a, h[1] += bb, h[2] += c, h[3] += d, h[4] += e;
}
}  // namespace

void sha1(const void* p, size_t n, uint8_t out[20]) {
  uint32_t h[5] = {0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0};
  const uint8_t* d = static_cast<const uint8_t*>(p);
  size_t i = 0;
  for (; i + 64 <= n; i += 64) block(h, d + i);
  uint8_t rest[128] = {0};
  size_t r = n - i;
  memcpy(rest, d + i, r);
  rest[r] = 0x80;
  size_t gesamt = r + 1 + 8 <= 64 ? 64 : 128;
  uint64_t bits = uint64_t(n) * 8;
  for (int k = 0; k < 8; ++k) rest[gesamt - 1 - k] = uint8_t(bits >> (8 * k));
  block(h, rest);
  if (gesamt == 128) block(h, rest + 64);
  for (int k = 0; k < 5; ++k)
    for (int j = 0; j < 4; ++j) out[4 * k + j] = uint8_t(h[k] >> (24 - 8 * j));
}

namespace ws {

bool accept_wert(const char* key, char out[29]) {
  static const char kGuid[] = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
  size_t kn = strlen(key);
  if (kn == 0 || kn > 60) return false;
  char b[100];
  memcpy(b, key, kn);
  memcpy(b + kn, kGuid, sizeof kGuid - 1);
  uint8_t h[20];
  sha1(b, kn + sizeof kGuid - 1, h);
  return base64_kodieren(h, 20, out, 29) == 28;
}

int kopf_lesen(const uint8_t* p, size_t n, Rahmen& r) {
  if (n < 2) return 0;
  if (p[0] & 0x70) return -1;  // RSV1-3: keine Erweiterungen ausgehandelt
  r = Rahmen{};
  r.fin = p[0] & 0x80;
  r.op = p[0] & 0x0F;
  bool steuer = r.op & 0x8;
  if (!(r.op <= kBinaer || r.op == kSchliessen || r.op == kPing || r.op == kPong)) return -1;
  r.maskiert = p[1] & 0x80;
  uint64_t l = p[1] & 0x7F;
  size_t k = 2;
  if (l == 126) {
    if (n < 4) return 0;
    l = uint64_t(p[2]) << 8 | p[3];
    k = 4;
  } else if (l == 127) {
    if (n < 10) return 0;
    if (p[2] & 0x80) return -1;
    l = 0;
    for (int i = 0; i < 8; ++i) l = l << 8 | p[2 + i];
    k = 10;
  }
  if (steuer && (l > 125 || !r.fin)) return -1;
  if (r.maskiert) {
    if (n < k + 4) return 0;
    memcpy(r.maske, p + k, 4);
    k += 4;
  }
  r.laenge = l;
  r.kopf = k;
  return 1;
}

void entmaskieren(uint8_t* p, size_t n, const uint8_t maske[4], uint64_t pos) {
  for (size_t i = 0; i < n; ++i) p[i] ^= maske[(pos + i) & 3];
}

size_t kopf_bauen(uint8_t out[10], uint8_t op, uint64_t laenge) {
  out[0] = uint8_t(0x80 | (op & 0x0F));
  if (laenge < 126) {
    out[1] = uint8_t(laenge);
    return 2;
  }
  if (laenge < 65536) {
    out[1] = 126;
    out[2] = uint8_t(laenge >> 8);
    out[3] = uint8_t(laenge);
    return 4;
  }
  out[1] = 127;
  for (int i = 0; i < 8; ++i) out[2 + i] = uint8_t(laenge >> (56 - 8 * i));
  return 10;
}

bool url_zerlegen(const char* url, Url& u) {
  u = Url{};
  if (!url) return false;
  const char* h;
  if (!strncmp(url, "wss://", 6)) u.tls = true, h = url + 6;
  else if (!strncmp(url, "ws://", 5)) h = url + 5;
  else return false;
  const char* ende = h + strcspn(h, "/?#");  // Ende der Autoritaet
  const char* hs = h;
  const char* he;
  const char* rest;
  bool v6 = *h == '[';
  if (v6) {
    hs = h + 1;
    he = static_cast<const char*>(memchr(hs, ']', static_cast<size_t>(ende - hs)));
    if (!he) return false;
    rest = he + 1;
  } else {
    he = static_cast<const char*>(memchr(hs, ':', static_cast<size_t>(ende - hs)));
    if (!he) he = ende;
    rest = he;
  }
  size_t hl = static_cast<size_t>(he - hs);
  if (!hl || hl >= sizeof u.host) return false;
  memcpy(u.host, hs, hl);
  u.host[hl] = 0;
  snprintf(u.host_kopf, sizeof u.host_kopf, v6 ? "[%s]" : "%s", u.host);
  u.port = u.tls ? 443 : 80;
  if (rest < ende) {
    if (*rest != ':' || rest + 1 == ende) return false;
    unsigned long p = 0;
    for (const char* c = rest + 1; c < ende; ++c) {
      if (*c < '0' || *c > '9') return false;
      p = p * 10 + static_cast<unsigned long>(*c - '0');
      if (p > 65535) return false;
    }
    if (!p) return false;
    u.port = static_cast<uint16_t>(p);
    if (u.port != (u.tls ? 443 : 80)) {  // Host-Kopf mit Port, wenn nicht Standard
      size_t k = strlen(u.host_kopf);
      snprintf(u.host_kopf + k, sizeof u.host_kopf - k, ":%u", static_cast<unsigned>(u.port));
    }
  }
  if (*ende == '/') {
    size_t pl = strlen(ende);
    if (pl >= sizeof u.pfad) return false;
    memcpy(u.pfad, ende, pl + 1);
  } else if (*ende == '?') {
    snprintf(u.pfad, sizeof u.pfad, "/%s", ende);
  }
  return true;
}

size_t kopf_ende(const char* p, size_t n) {
  for (size_t i = 3; i < n; ++i)
    if (p[i] == '\n' && p[i - 1] == '\r' && p[i - 2] == '\n' && p[i - 3] == '\r') return i + 1;
  return 0;
}

namespace {
bool gleich_ohne_gross(const char* a, size_t an, const char* b) {
  size_t bn = strlen(b);
  if (an != bn) return false;
  for (size_t i = 0; i < an; ++i)
    if (tolower(static_cast<unsigned char>(a[i])) != tolower(static_cast<unsigned char>(b[i]))) return false;
  return true;
}
bool enthaelt_wort(const char* v, size_t vn, const char* wort) {  // Kommaliste, ohne Gross/Klein
  size_t i = 0;
  while (i < vn) {
    while (i < vn && (v[i] == ' ' || v[i] == ',')) ++i;
    size_t s = i;
    while (i < vn && v[i] != ',') ++i;
    size_t e = i;
    while (e > s && v[e - 1] == ' ') --e;
    if (gleich_ohne_gross(v + s, e - s, wort)) return true;
  }
  return false;
}
bool enthaelt_text(const char* v, size_t vn, const char* t) {  // Teilzeichenkette, ohne Gross/Klein
  size_t tn = strlen(t);
  for (size_t i = 0; i + tn <= vn; ++i)
    if (gleich_ohne_gross(v + i, tn, t)) return true;
  return false;
}
void kopieren(char* ziel, size_t cap, const char* v, size_t vn) {
  size_t k = vn < cap - 1 ? vn : cap - 1;
  memcpy(ziel, v, k);
  ziel[k] = 0;
}
}  // namespace

bool anfrage_lesen(const char* p, size_t n, Anfrage& a) {
  a = Anfrage{};
  size_t ende = kopf_ende(p, n);
  if (!ende) return false;
  // Anfragezeile: METHODE SP ZIEL SP HTTP/1.1
  size_t i = 0;
  while (i < ende && p[i] != ' ') ++i;
  if (i == 0 || i >= sizeof a.methode) return false;
  kopieren(a.methode, sizeof a.methode, p, i);
  size_t s = ++i;
  while (i < ende && p[i] != ' ' && p[i] != '?') ++i;
  if (i == s || i - s >= sizeof a.pfad || p[s] != '/') return false;
  kopieren(a.pfad, sizeof a.pfad, p + s, i - s);
  while (i < ende && p[i] != '\n') ++i;
  ++i;
  bool up = false, conn = false, ver = false;
  while (i + 1 < ende) {
    size_t zs = i;
    while (i < ende && p[i] != '\n') ++i;
    size_t ze = i > zs && p[i - 1] == '\r' ? i - 1 : i;
    ++i;
    if (ze == zs) break;  // Leerzeile
    size_t d = zs;
    while (d < ze && p[d] != ':') ++d;
    if (d == ze) return false;
    size_t vs = d + 1;
    while (vs < ze && p[vs] == ' ') ++vs;
    const char* name = p + zs;
    size_t nn = d - zs;
    const char* v = p + vs;
    size_t vn = ze - vs;
    if (gleich_ohne_gross(name, nn, "upgrade")) up = enthaelt_wort(v, vn, "websocket");
    else if (gleich_ohne_gross(name, nn, "connection")) conn = enthaelt_wort(v, vn, "upgrade");
    else if (gleich_ohne_gross(name, nn, "sec-websocket-version")) ver = vn == 2 && v[0] == '1' && v[1] == '3';
    else if (gleich_ohne_gross(name, nn, "sec-websocket-key")) kopieren(a.key, sizeof a.key, v, vn);
    else if (gleich_ohne_gross(name, nn, "host")) kopieren(a.host, sizeof a.host, v, vn);
    else if (gleich_ohne_gross(name, nn, "origin")) kopieren(a.origin, sizeof a.origin, v, vn);
    else if (gleich_ohne_gross(name, nn, "accept")) {
      a.will_nostr = enthaelt_text(v, vn, "application/nostr+json");
      a.will_html = enthaelt_text(v, vn, "text/html");
    }
  }
  a.upgrade = up && conn && ver && a.key[0] && !strcmp(a.methode, "GET");
  return true;
}

bool herkunft_eigen(const Anfrage& a, bool tls) {
  if (!a.origin[0]) return true;
  const char* schema = tls ? "https://" : "http://";
  size_t sn = strlen(schema);
  if (strncmp(a.origin, schema, sn) != 0 || !a.host[0]) return false;
  const char* o = a.origin + sn;
  size_t on = strlen(o), hn = strlen(a.host);
  return on == hn && gleich_ohne_gross(o, on, a.host);
}

}  // namespace ws
}  // namespace bcon
