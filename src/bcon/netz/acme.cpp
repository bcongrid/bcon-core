#include "acme.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "../daten/json_lite.h"
#include "../krypto/sha256.h"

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

size_t san_ip(const uint8_t* ip, size_t ip_n, uint8_t out[20]) {
  if (ip_n != 4 && ip_n != 16) return 0;
  out[0] = 0x30;                         // SEQUENCE (GeneralNames)
  out[1] = static_cast<uint8_t>(2 + ip_n);
  out[2] = 0x87;                         // [7] IMPLICIT iPAddress
  out[3] = static_cast<uint8_t>(ip_n);
  memcpy(out + 4, ip, ip_n);
  return 4 + ip_n;
}

int64_t unix_zeit(int j, int mo, int t, int h, int mi, int s) {
  // Tage seit 1970-01-01 (Howard Hinnant, days_from_civil)
  j -= mo <= 2;
  int64_t era = (j >= 0 ? j : j - 399) / 400;
  int64_t yoe = j - era * 400;
  int64_t doy = (153 * (mo + (mo > 2 ? -3 : 9)) + 2) / 5 + t - 1;
  int64_t doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
  int64_t tage = era * 146097 + doe - 719468;
  return tage * 86400 + h * 3600 + mi * 60 + s;
}

bool http_datum(const char* s, int64_t& t) {
  static const char* kMon[] = {"Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"};
  char wt[4], mon[4], gmt[4];
  int tag, jahr, h, mi, se;
  if (sscanf(s, "%3s, %d %3s %d %d:%d:%d %3s", wt, &tag, mon, &jahr, &h, &mi, &se, gmt) != 8) return false;
  if (strcmp(gmt, "GMT") || tag < 1 || tag > 31 || jahr < 2000 || h > 23 || mi > 59 || se > 60) return false;
  for (int m = 0; m < 12; ++m)
    if (!strcmp(mon, kMon[m])) {
      t = unix_zeit(jahr, m + 1, tag, h, mi, se);
      return true;
    }
  return false;
}

namespace {
bool name_ist(const char* z, size_t n, const char* name) {
  size_t k = strlen(name);
  if (n != k) return false;
  for (size_t i = 0; i < n; ++i) {
    char a = z[i], b = name[i];
    if (a >= 'A' && a <= 'Z') a = static_cast<char>(a - 'A' + 'a');
    if (b >= 'A' && b <= 'Z') b = static_cast<char>(b - 'A' + 'a');
    if (a != b) return false;
  }
  return true;
}
}  // namespace

bool antwort_lesen(char* puf, size_t n, Antwort& a) {
  a = Antwort{};
  char* ende = puf + n;
  char* z = puf;
  char* zl = static_cast<char*>(memchr(z, '\n', n));
  if (!zl || sscanf(z, "HTTP/1.%*d %d", &a.status) != 1 || a.status < 100 || a.status > 599) return false;
  bool chunked = false;
  long laenge = -1;
  z = zl + 1;
  for (;;) {
    zl = static_cast<char*>(memchr(z, '\n', size_t(ende - z)));
    if (!zl) return false;  // Kopf unvollstaendig
    char* ze = zl;
    if (ze > z && ze[-1] == '\r') --ze;
    if (ze == z) {  // Leerzeile: Kopfende
      z = zl + 1;
      break;
    }
    char* dp = static_cast<char*>(memchr(z, ':', size_t(ze - z)));
    if (dp) {
      char* w = dp + 1;
      while (w < ze && (*w == ' ' || *w == '\t')) ++w;
      *ze = 0;  // Wert abschliessen (ueberschreibt \r oder \n)
      size_t nn = size_t(dp - z);
      if (name_ist(z, nn, "replay-nonce")) a.nonce = w;
      else if (name_ist(z, nn, "location")) a.location = w;
      else if (name_ist(z, nn, "date")) a.datum = w;
      else if (name_ist(z, nn, "content-type")) a.typ = w;
      else if (name_ist(z, nn, "content-length")) laenge = strtol(w, nullptr, 10);
      else if (name_ist(z, nn, "transfer-encoding")) chunked = strstr(w, "chunked") != nullptr;
    }
    z = zl + 1;
  }
  a.rumpf = z;
  if (!chunked) {
    size_t da = size_t(ende - z);
    a.rumpf_n = (laenge >= 0 && size_t(laenge) < da) ? size_t(laenge) : da;
  } else {  // Chunks an Ort und Stelle zusammenschieben
    char* lies = z;
    char* schreib = z;
    for (;;) {
      char* nl = static_cast<char*>(memchr(lies, '\n', size_t(ende - lies)));
      if (!nl) break;
      unsigned long k = strtoul(lies, nullptr, 16);
      lies = nl + 1;
      if (k == 0 || k > size_t(ende - lies)) break;
      memmove(schreib, lies, k);
      schreib += k;
      lies += k;
      if (lies < ende && *lies == '\r') ++lies;
      if (lies < ende && *lies == '\n') ++lies;
    }
    a.rumpf_n = size_t(schreib - z);
  }
  a.rumpf[a.rumpf_n] = 0;  // Vertrag: puf hat n+1 Byte
  return true;
}

uint32_t wartezeit_s(uint32_t f) {
  if (f == 0) return 0;
  uint32_t h = f >= 6 ? 24 : (1u << (f - 1));
  return (h > 24 ? 24 : h) * 3600;
}

bool faellig(bool vorhanden, int64_t bis, int64_t jetzt) {
  return !vorhanden || (jetzt && bis - jetzt < kErneuernS);
}

void log_eintragen(uint32_t log[kLogN], int64_t jetzt) {
  if (jetzt <= 0) return;
  for (int i = kLogN - 1; i > 0; --i) log[i] = log[i - 1];
  log[0] = static_cast<uint32_t>(jetzt);
}

int log_woche(const uint32_t log[kLogN], int64_t jetzt) {
  int n = 0;
  for (int i = 0; i < kLogN; ++i)
    if (log[i] && jetzt - static_cast<int64_t>(log[i]) < 7 * 86400) ++n;
  return n;
}

Erneuern erneuern_pruefen(int64_t bis, int64_t jetzt, bool prod, const uint32_t log[kLogN], int* in_woche) {
  int n = prod && jetzt ? log_woche(log, jetzt) : 0;
  if (in_woche) *in_woche = n;
  if (!bis) return Erneuern::KeinZert;
  if (!jetzt) return Erneuern::UhrUnbekannt;
  if (bis - jetzt > kLaufzeitS - 86400) return Erneuern::ZuJung;
  if (n >= kLogN) return Erneuern::Grenze;
  return Erneuern::Ja;
}

}  // namespace acme
}  // namespace bcon
