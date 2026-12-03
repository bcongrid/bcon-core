#include "nostr_event.h"

#include <stdio.h>
#include <string.h>

#include "../daten/json_lite.h"
#include "../krypto/schnorr.h"
#include "../krypto/sha256.h"

namespace bcon {

namespace {

// Schreibt wahlweise in einen Puffer und/oder in einen SHA-256 (fuer die ID im selben Durchlauf).
class Ziel {
 public:
  Ziel(char* out, size_t cap, Sha256* h) : out_(out), cap_(cap), h_(h) {}
  void put(const char* s, size_t k) {
    if (h_) h_->update(s, k);
    if (out_ && n_ + k < cap_) memcpy(out_ + n_, s, k);
    n_ += k;
  }
  void put(const char* s) { put(s, strlen(s)); }
  void hex(const uint8_t* b, size_t k) {
    static const char z[] = "0123456789abcdef";
    char t[2];
    for (size_t i = 0; i < k; ++i) {
      t[0] = z[b[i] >> 4];
      t[1] = z[b[i] & 15];
      put(t, 2);
    }
  }
  void zahl(uint32_t v) {
    char t[12];
    int k = snprintf(t, sizeof t, "%lu", (unsigned long)v);
    put(t, (size_t)k);
  }
  // NIP-01: nur \" \\ \n \r \t \b \f maskieren, alles andere unveraendert (wie nostr_kompakt)
  void text(const char* s) { text(s, strlen(s)); }
  void text(const char* s, size_t k) {
    put("\"", 1);
    size_t a = 0;
    for (size_t i = 0; i < k; ++i) {
      const char* e = nullptr;
      switch (s[i]) {
        case '"': e = "\\\""; break;
        case '\\': e = "\\\\"; break;
        case '\n': e = "\\n"; break;
        case '\r': e = "\\r"; break;
        case '\t': e = "\\t"; break;
        case '\b': e = "\\b"; break;
        case '\f': e = "\\f"; break;
        default: break;
      }
      if (e) {
        put(s + a, i - a);
        put(e);
        a = i + 1;
      }
    }
    put(s + a, k - a);
    put("\"", 1);
  }
  size_t laenge() const { return n_; }
  bool passt() const { return n_ < cap_; }

 private:
  char* out_;
  size_t cap_, n_ = 0;
  Sha256* h_;
};

bool tags_gueltig(const NostrEvent& e) {
  for (size_t t = 0; t < e.ntags; ++t) {
    if (e.tags[t].n > 4) return false;
    for (uint8_t w = 0; w < e.tags[t].n; ++w)
      if (!e.tags[t].w[w]) return false;
  }
  return e.content != nullptr;
}

void tags_schreiben(const NostrEvent& e, Ziel& z) {
  z.put("[", 1);
  for (size_t t = 0; t < e.ntags; ++t) {
    if (t) z.put(",", 1);
    z.put("[", 1);
    for (uint8_t w = 0; w < e.tags[t].n; ++w) {
      if (w) z.put(",", 1);
      z.text(e.tags[t].w[w]);
    }
    z.put("]", 1);
  }
  z.put("]", 1);
}

}  // namespace

void nostr_id(const uint8_t pubkey[32], const NostrEvent& e, uint8_t id[32]) {
  Sha256 h;
  Ziel z(nullptr, 0, &h);
  z.put("[0,\"", 4);
  z.hex(pubkey, 32);
  z.put("\",", 2);
  z.zahl(e.created_at);
  z.put(",", 1);
  z.zahl(e.kind);
  z.put(",", 1);
  tags_schreiben(e, z);
  z.put(",", 1);
  z.text(e.content ? e.content : "");
  z.put("]", 1);
  h.final(id);
}

namespace {
int hexwert(char c) {
  return c >= '0' && c <= '9' ? c - '0' : c >= 'a' && c <= 'f' ? c - 'a' + 10 : c >= 'A' && c <= 'F' ? c - 'A' + 10 : -1;
}
bool json_text_hash(Slice v, Ziel& z, char* tmp, size_t cap) {
  if (!v.is_string()) return false;
  int l = json_unescape(v, tmp, cap);
  if (l < 0) return false;
  z.text(tmp, static_cast<size_t>(l));
  return true;
}
}  // namespace

bool nostr_id_json(const char* json, size_t n, char* tmp, size_t tmp_cap, uint8_t id[32]) {
  Slice ev{json, n}, v, tags, content;
  uint8_t pk[32];
  uint32_t created = 0, kind = 0;
  if (!json_get(ev, "pubkey", &v) || v.n != 66 || v.p[0] != '"') return false;
  for (int i = 0; i < 32; ++i) {
    int a = hexwert(v.p[1 + 2 * i]), b = hexwert(v.p[2 + 2 * i]);
    if (a < 0 || b < 0) return false;
    pk[i] = static_cast<uint8_t>(a << 4 | b);
  }
  if (!json_get(ev, "created_at", &v) || !json_u32(v, &created)) return false;
  if (!json_get(ev, "kind", &v) || !json_u32(v, &kind)) return false;
  if (!json_get(ev, "tags", &tags) || !tags.n || tags.p[0] != '[') return false;
  if (!json_get(ev, "content", &content) || !content.is_string()) return false;
  Slice t[100], w[16];
  int nt = json_array(tags, t, 100);
  if (nt < 0 || nt > 100) return false;
  Sha256 h;
  Ziel z(nullptr, 0, &h);
  z.put("[0,\"", 4);
  z.hex(pk, 32);
  z.put("\",", 2);
  z.zahl(created);
  z.put(",", 1);
  z.zahl(kind);
  z.put(",[", 2);
  for (int i = 0; i < nt; ++i) {
    if (!t[i].n || t[i].p[0] != '[') return false;
    int nw = json_array(t[i], w, 16);
    if (nw < 0 || nw > 16) return false;
    z.put(i ? ",[" : "[", i ? 2 : 1);
    for (int j = 0; j < nw; ++j) {
      if (j) z.put(",", 1);
      if (!json_text_hash(w[j], z, tmp, tmp_cap)) return false;
    }
    z.put("]", 1);
  }
  z.put("],", 2);
  if (!json_text_hash(content, z, tmp, tmp_cap)) return false;
  z.put("]", 1);
  h.final(id);
  return true;
}

size_t nostr_event_bauen(const uint8_t sk[32], const NostrEvent& e, const uint8_t* aux32, char* out, size_t cap,
                         uint8_t id_out[32]) {
  if (!out || !cap || !tags_gueltig(e)) return 0;
  // Schluessel: x-only aus sk (Signatur ueber eine Null-Nachricht liefert pk; danach die echte Signatur)
  uint8_t pk[32], sig[64], id[32];
  uint8_t null32[32] = {};
  if (!schnorr_signieren(sk, null32, nullptr, sig, pk)) return 0;
  nostr_id(pk, e, id);
  if (!schnorr_signieren(sk, id, aux32, sig)) return 0;
  return nostr_event_schreiben(pk, sig, e, out, cap, id_out);
}

size_t nostr_event_schreiben(const uint8_t pk[32], const uint8_t sig[64], const NostrEvent& e, char* out,
                             size_t cap, uint8_t id_out[32]) {
  if (!out || !cap || !tags_gueltig(e)) return 0;
  uint8_t id[32];
  nostr_id(pk, e, id);
  Ziel z(out, cap, nullptr);
  z.put("{\"id\":\"");
  z.hex(id, 32);
  z.put("\",\"pubkey\":\"");
  z.hex(pk, 32);
  z.put("\",\"created_at\":");
  z.zahl(e.created_at);
  z.put(",\"kind\":");
  z.zahl(e.kind);
  z.put(",\"tags\":");
  tags_schreiben(e, z);
  z.put(",\"content\":");
  z.text(e.content);
  z.put(",\"sig\":\"");
  z.hex(sig, 64);
  z.put("\"}");
  if (!z.passt()) return 0;
  out[z.laenge()] = 0;
  if (id_out) memcpy(id_out, id, 32);
  return z.laenge();
}

size_t nostr_text(const char* s, char* out, size_t cap) {
  Ziel z(out, out ? cap : 0, nullptr);
  z.text(s ? s : "");
  if (!out) return z.laenge();
  if (!z.passt()) return 0;
  out[z.laenge()] = 0;
  return z.laenge();
}

void nostr_hex32(const uint8_t b[32], char out[65]) {
  static const char z[] = "0123456789abcdef";
  for (int i = 0; i < 32; ++i) {
    out[2 * i] = z[b[i] >> 4];
    out[2 * i + 1] = z[b[i] & 15];
  }
  out[64] = 0;
}

namespace {
// Hex-Zeichenkette (genau 2*n Zeichen in Anfuehrungszeichen) nach n Byte
bool hexfeld(Slice v, uint8_t* out, size_t n) {
  if (v.n != 2 * n + 2 || v.p[0] != '"' || v.p[v.n - 1] != '"') return false;
  for (size_t i = 0; i < n; ++i) {
    int a = hexwert(v.p[1 + 2 * i]), b = hexwert(v.p[2 + 2 * i]);
    if (a < 0 || b < 0) return false;
    out[i] = static_cast<uint8_t>(a << 4 | b);
  }
  return true;
}
}  // namespace

bool nostr_event_pruefen(const char* json, size_t n, char* tmp, size_t tmp_cap, NostrKopf* kopf) {
  Slice ev{json, n}, v;
  uint8_t id[32], id_ang[32], pk[32], sig[64];
  uint32_t created = 0, kind = 0;
  if (!json_get(ev, "id", &v) || !hexfeld(v, id_ang, 32)) return false;
  if (!json_get(ev, "pubkey", &v) || !hexfeld(v, pk, 32)) return false;
  if (!json_get(ev, "sig", &v) || !hexfeld(v, sig, 64)) return false;
  if (!json_get(ev, "created_at", &v) || !json_u32(v, &created)) return false;
  if (!json_get(ev, "kind", &v) || !json_u32(v, &kind)) return false;
  if (!nostr_id_json(json, n, tmp, tmp_cap, id)) return false;
  if (memcmp(id, id_ang, 32) != 0) return false;
  if (!schnorr_pruefen(pk, id, sig)) return false;
  if (kopf) {
    memcpy(kopf->id, id, 32);
    memcpy(kopf->pubkey, pk, 32);
    kopf->created_at = created;
    kopf->kind = kind;
  }
  return true;
}

}  // namespace bcon
