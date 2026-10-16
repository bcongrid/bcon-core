#include "acme.h"

#include <stdio.h>
#include <string.h>

#include "json_lite.h"
#include "sha256.h"

namespace bcon {
namespace acme {

size_t b64url(const uint8_t* p, size_t n, char* out, size_t cap) {
  static const char k[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
  size_t soll = (n * 4 + 2) / 3;
  if (cap < soll + 1) {
    if (cap) out[0] = 0;
    return 0;
  }
  size_t o = 0;
  size_t i = 0;
  for (; i + 3 <= n; i += 3) {
    uint32_t v = (uint32_t(p[i]) << 16) | (uint32_t(p[i + 1]) << 8) | p[i + 2];
    out[o++] = k[v >> 18];
    out[o++] = k[(v >> 12) & 63];
    out[o++] = k[(v >> 6) & 63];
    out[o++] = k[v & 63];
  }
  if (n - i == 1) {
    uint32_t v = uint32_t(p[i]) << 16;
    out[o++] = k[v >> 18];
    out[o++] = k[(v >> 12) & 63];
  } else if (n - i == 2) {
    uint32_t v = (uint32_t(p[i]) << 16) | (uint32_t(p[i + 1]) << 8);
    out[o++] = k[v >> 18];
    out[o++] = k[(v >> 12) & 63];
    out[o++] = k[(v >> 6) & 63];
  }
  out[o] = 0;
  return o;
}

size_t jwk_p256(const uint8_t x[32], const uint8_t y[32], char* out, size_t cap) {
  char xs[44], ys[44];
  b64url(x, 32, xs, sizeof xs);
  b64url(y, 32, ys, sizeof ys);
  int n = snprintf(out, cap, "{\"crv\":\"P-256\",\"kty\":\"EC\",\"x\":\"%s\",\"y\":\"%s\"}", xs, ys);
  return n > 0 && size_t(n) < cap ? size_t(n) : 0;
}

void thumbprint(const uint8_t x[32], const uint8_t y[32], char out[44]) {
  char j[128];
  size_t n = jwk_p256(x, y, j, sizeof j);
  uint8_t h[32];
  sha256(j, n, h);
  b64url(h, 32, out, 44);
}

size_t key_auth(const char* token, const char thumb[44], char* out, size_t cap) {
  int n = snprintf(out, cap, "%s.%s", token, thumb);
  return n > 0 && size_t(n) < cap ? size_t(n) : 0;
}

bool token_ok(const char* t) {
  size_t n = strlen(t);
  if (n < 16 || n > 128) return false;
  for (size_t i = 0; i < n; ++i) {
    char c = t[i];
    if (!((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_'))
      return false;
  }
  return true;
}

namespace {
// JSON-Zeichenkette fuer Werte, die wir selbst kennen (URLs, Nonces): Anfuehrungszeichen/Backslash/Steuerzeichen
// kommen dort nicht vor; sicherheitshalber ablehnen statt escapen.
bool sauber(const char* s) {
  for (; *s; ++s)
    if (*s == '"' || *s == '\\' || static_cast<unsigned char>(*s) < 0x20) return false;
  return true;
}
}  // namespace

size_t jws(const Kopf& k, const char* payload, Signierer s, void* ctx, char* out, size_t cap) {
  if (!sauber(k.nonce) || !sauber(k.url) || (k.kid && !sauber(k.kid)) || (!k.kid && !k.jwk)) return 0;
  char kopf[640];
  int kn = k.kid ? snprintf(kopf, sizeof kopf, "{\"alg\":\"ES256\",\"kid\":\"%s\",\"nonce\":\"%s\",\"url\":\"%s\"}",
                            k.kid, k.nonce, k.url)
                 : snprintf(kopf, sizeof kopf, "{\"alg\":\"ES256\",\"jwk\":%s,\"nonce\":\"%s\",\"url\":\"%s\"}", k.jwk,
                            k.nonce, k.url);
  if (kn <= 0 || size_t(kn) >= sizeof kopf) return 0;
  // Aufbau: {"protected":"P","payload":"L","signature":"S"}; P und L stehen direkt im Ausgabepuffer, die
  // signierten Daten "P.L" werden daneben gebaut.
  static const char a[] = "{\"protected\":\"", b[] = "\",\"payload\":\"", c[] = "\",\"signature\":\"", d[] = "\"}";
  size_t pl = strlen(payload);
  size_t p_n = (size_t(kn) * 4 + 2) / 3, l_n = (pl * 4 + 2) / 3;
  size_t gesamt = (sizeof a - 1) + p_n + (sizeof b - 1) + l_n + (sizeof c - 1) + 86 + (sizeof d - 1);
  // signierte Daten liegen hinter dem Ergebnis im selben Puffer
  if (cap < gesamt + 1 + p_n + 1 + l_n + 1) return 0;
  char* o = out;
  memcpy(o, a, sizeof a - 1);
  o += sizeof a - 1;
  char* p_anf = o;
  o += b64url(reinterpret_cast<const uint8_t*>(kopf), size_t(kn), o, cap - size_t(o - out));
  memcpy(o, b, sizeof b - 1);
  o += sizeof b - 1;
  char* l_anf = o;
  o += b64url(reinterpret_cast<const uint8_t*>(payload), pl, o, cap - size_t(o - out));
  // "P.L" hinter das spaetere Ende legen
  char* sd = out + gesamt + 1;
  memcpy(sd, p_anf, p_n);
  sd[p_n] = '.';
  memcpy(sd + p_n + 1, l_anf, l_n);
  uint8_t sig[64];
  if (!s(ctx, reinterpret_cast<const uint8_t*>(sd), p_n + 1 + l_n, sig)) return 0;
  memcpy(o, c, sizeof c - 1);
  o += sizeof c - 1;
  o += b64url(sig, 64, o, 87);
  memcpy(o, d, sizeof d);  // inkl. 0
  o += sizeof d - 1;
  memset(out + gesamt + 1, 0, p_n + 1 + l_n);
  return size_t(o - out);
}

size_t new_order(const char* ip, char* out, size_t cap) {
  if (!sauber(ip)) return 0;
  int n = snprintf(out, cap, "{\"identifiers\":[{\"type\":\"ip\",\"value\":\"%s\"}],\"profile\":\"shortlived\"}", ip);
  return n > 0 && size_t(n) < cap ? size_t(n) : 0;
}

size_t finalize(const uint8_t* csr_der, size_t n, char* out, size_t cap) {
  static const char a[] = "{\"csr\":\"";
  if (cap < sizeof a + 2) return 0;
  memcpy(out, a, sizeof a - 1);
  size_t m = b64url(csr_der, n, out + sizeof a - 1, cap - (sizeof a - 1) - 2);
  if (!m) return 0;
  size_t o = sizeof a - 1 + m;
  out[o++] = '"';
  out[o++] = '}';
  out[o] = 0;
  return o;
}

bool verzeichnis_lesen(const char* j, size_t n, Verzeichnis& v) {
  Slice o{j, n};
  return n && j[0] == '{' && json_text(o, "newNonce", v.new_nonce, sizeof v.new_nonce) &&
         json_text(o, "newAccount", v.new_account, sizeof v.new_account) &&
         json_text(o, "newOrder", v.new_order, sizeof v.new_order);
}

namespace {
Status status_aus(Slice o) {
  char s[16];
  if (!json_text(o, "status", s, sizeof s)) return Status::Unbekannt;
  if (!strcmp(s, "pending")) return Status::Pending;
  if (!strcmp(s, "ready")) return Status::Ready;
  if (!strcmp(s, "processing")) return Status::Processing;
  if (!strcmp(s, "valid")) return Status::Valid;
  if (!strcmp(s, "invalid")) return Status::Invalid;
  return Status::Unbekannt;
}
}  // namespace

Status status_lesen(const char* j, size_t n) {
  if (!n || j[0] != '{') return Status::Unbekannt;
  return status_aus(Slice{j, n});
}

bool auftrag_lesen(const char* j, size_t n, Auftrag& a) {
  if (!n || j[0] != '{') return false;
  Slice o{j, n};
  a = Auftrag{};
  a.status = status_aus(o);
  Slice arr, el[4];
  if (!json_get(o, "authorizations", &arr) || json_array(arr, el, 4) < 1 || !el[0].is_string()) return false;
  int l = json_unescape(el[0], a.authz, sizeof a.authz - 1);  // schliesst nicht ab
  if (l < 0) return false;
  a.authz[l] = 0;
  if (!json_text(o, "finalize", a.finalize, sizeof a.finalize)) return false;
  json_text(o, "certificate", a.zertifikat, sizeof a.zertifikat);  // optional
  return true;
}

bool pruefung_lesen(const char* j, size_t n, Pruefung& p) {
  if (!n || j[0] != '{') return false;
  Slice o{j, n};
  p = Pruefung{};
  p.status = status_aus(o);
  Slice arr, el[8];
  if (!json_get(o, "challenges", &arr)) return false;
  int k = json_array(arr, el, 8);
  for (int i = 0; i < k; ++i) {
    char typ[16];
    if (!json_text(el[i], "type", typ, sizeof typ) || strcmp(typ, "http-01")) continue;
    return json_text(el[i], "url", p.url, sizeof p.url) && json_text(el[i], "token", p.token, sizeof p.token) &&
           token_ok(p.token);
  }
  return false;
}

void problem_lesen(const char* j, size_t n, char* out, size_t cap) {
  if (!cap) return;
  out[0] = 0;
  if (!n || j[0] != '{') return;
  Slice o{j, n};
  char typ[96] = "", det[160] = "";
  json_text(o, "type", typ, sizeof typ);
  json_text(o, "detail", det, sizeof det);
  const char* kurz = strrchr(typ, ':');  // urn:ietf:params:acme:error:rateLimited -> rateLimited
  snprintf(out, cap, "%s: %s", kurz ? kurz + 1 : typ, det);
}

uint32_t wartezeit_s(uint32_t f) {
  if (f == 0) return 0;
  uint32_t h = f >= 6 ? 24 : (1u << (f - 1));
  return (h > 24 ? 24 : h) * 3600;
}

}  // namespace acme
}  // namespace bcon
