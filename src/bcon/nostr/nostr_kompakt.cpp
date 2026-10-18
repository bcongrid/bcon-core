#include "nostr_kompakt.h"

#include <stdio.h>
#include <string.h>

#include "../daten/json_lite.h"
#include "../krypto/sha256.h"

namespace bcon {

namespace {

constexpr size_t kMaxTags = 255, kMaxWerte = 16, kWertMax = 4096;

int hexwert(char c) {
  if (c >= '0' && c <= '9') return c - '0';
  if (c >= 'a' && c <= 'f') return c - 'a' + 10;
  if (c >= 'A' && c <= 'F') return c - 'A' + 10;
  return -1;
}

// 64 Zeichen kleingeschriebenes Hex? (Grossbuchstaben bleiben String, damit die Rueckwandlung bytegenau ist)
bool hex64klein(const char* s, size_t n) {
  if (n != 64) return false;
  for (size_t i = 0; i < 64; ++i)
    if (!((s[i] >= '0' && s[i] <= '9') || (s[i] >= 'a' && s[i] <= 'f'))) return false;
  return true;
}

bool hexBin(Slice s, uint8_t* out, size_t n) {
  if (!s.is_string() || s.n != 2 * n + 2) return false;
  for (size_t i = 0; i < n; ++i) {
    int a = hexwert(s.p[1 + 2 * i]), b = hexwert(s.p[2 + 2 * i]);
    if (a < 0 || b < 0) return false;
    out[i] = static_cast<uint8_t>(a << 4 | b);
  }
  return true;
}

class Schreiber {
 public:
  Schreiber(uint8_t* p, size_t cap) : p_(p), cap_(cap) {}
  void b(uint8_t v) {
    if (n_ < cap_) p_[n_] = v;
    ++n_;
  }
  void bytes(const void* s, size_t k) {
    if (n_ + k <= cap_) memcpy(p_ + n_, s, k);
    n_ += k;
  }
  void u32(uint32_t v) {
    for (int i = 0; i < 4; ++i) b(static_cast<uint8_t>(v >> (8 * i)));
  }
  void varint(uint32_t v) {
    do {
      b(static_cast<uint8_t>((v & 0x7F) | (v > 0x7F ? 0x80 : 0)));
      v >>= 7;
    } while (v);
  }
  size_t ende() const { return n_ <= cap_ ? n_ : 0; }

 private:
  uint8_t* p_;
  size_t cap_, n_ = 0;
};

class Leser {
 public:
  Leser(const uint8_t* p, size_t n) : p_(p), n_(n) {}
  bool ok() const { return ok_; }
  const uint8_t* nimm(size_t k) {
    if (!ok_ || i_ + k > n_) {
      ok_ = false;
      return nullptr;
    }
    const uint8_t* r = p_ + i_;
    i_ += k;
    return r;
  }
  uint8_t b() {
    const uint8_t* r = nimm(1);
    return r ? *r : 0;
  }
  uint32_t u32() {
    const uint8_t* r = nimm(4);
    return r ? (uint32_t)r[0] | (uint32_t)r[1] << 8 | (uint32_t)r[2] << 16 | (uint32_t)r[3] << 24 : 0;
  }
  uint32_t varint() {
    uint32_t v = 0;
    for (int s = 0; s < 35; s += 7) {
      uint8_t x = b();
      v |= (uint32_t)(x & 0x7F) << s;
      if (!(x & 0x80)) return v;
    }
    ok_ = false;
    return 0;
  }
  bool fertig() const { return ok_ && i_ == n_; }

 private:
  const uint8_t* p_;
  size_t n_, i_ = 0;
  bool ok_ = true;
};

// Ziel fuer JSON-Text: Puffer (mit Ueberlaufmerker) und/oder SHA-256
class Ziel {
 public:
  Ziel(char* out, size_t cap, Sha256* h) : out_(out), cap_(cap), h_(h) {}
  void put(const char* s, size_t k) {
    if (out_) {
      if (n_ + k < cap_) memcpy(out_ + n_, s, k);
    }
    if (h_) h_->update(s, k);
    n_ += k;
  }
  void put(const char* s) { put(s, strlen(s)); }
  void hex(const uint8_t* b, size_t k) {
    static const char* z = "0123456789abcdef";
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
  // NIP-01: nur \" \\ \n \r \t \b \f escapen, alles andere unveraendert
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
  bool passt() const { return !out_ || n_ < cap_; }

 private:
  char* out_;
  size_t cap_, n_ = 0;
  Sha256* h_;
};

// Tags aus dem Leser als JSON-Array schreiben: [[..],..]
bool tags(Leser& l, Ziel& z) {
  uint8_t nt = l.b();
  z.put("[", 1);
  for (uint8_t t = 0; t < nt && l.ok(); ++t) {
    if (t) z.put(",", 1);
    z.put("[", 1);
    uint8_t nw = l.b();
    for (uint8_t w = 0; w < nw && l.ok(); ++w) {
      if (w) z.put(",", 1);
      uint8_t h = l.b();
      if (h == 0x80) {
        const uint8_t* b = l.nimm(32);
        if (!b) return false;
        z.put("\"", 1);
        z.hex(b, 32);
        z.put("\"", 1);
      } else {
        size_t k = h;
        if (h == 0x81) {
          const uint8_t* lb = l.nimm(2);
          if (!lb) return false;
          k = lb[0] | lb[1] << 8;
        } else if (h > 0x81) {
          return false;
        }
        const uint8_t* s = l.nimm(k);
        if (!s) return false;
        z.text(reinterpret_cast<const char*>(s), k);
      }
    }
    z.put("]", 1);
  }
  z.put("]", 1);
  return l.ok();
}

// Inhalt als JSON-String; danach muss der Leser am Ende sein
bool inhalt(Leser& l, Ziel& z) {
  uint32_t cl = l.varint();
  const uint8_t* c = l.nimm(cl);
  if (!c) return false;
  z.text(reinterpret_cast<const char*>(c), cl);
  return l.fertig();
}

// Leser hinter den festen Kopf setzen (Version, id, pubkey, sig, created_at, kind)
bool kopfUeberspringen(Leser& l) {
  l.nimm(1 + 32 + 32 + 64 + 4);
  l.varint();
  return l.ok();
}

}  // namespace

size_t kompakt_aus_json(const char* json, size_t n, uint8_t* out, size_t cap) {
  Slice obj{json, n};
  Slice v;
  uint8_t id[32], pk[32], sig[64];
  uint32_t ca = 0, kind = 0;
  if (!json_get(obj, "id", &v) || !hexBin(v, id, 32)) return 0;
  if (!json_get(obj, "pubkey", &v) || !hexBin(v, pk, 32)) return 0;
  if (!json_get(obj, "sig", &v) || !hexBin(v, sig, 64)) return 0;
  if (!json_get(obj, "created_at", &v) || !json_u32(v, &ca)) return 0;
  if (!json_get(obj, "kind", &v) || !json_u32(v, &kind)) return 0;
  Schreiber s(out, cap);
  s.b(kKompaktVersion);
  s.bytes(id, 32);
  s.bytes(pk, 32);
  s.bytes(sig, 64);
  s.u32(ca);
  s.varint(kind);
  static Slice tags[kMaxTags];
  static char wert[kWertMax];
  Slice ta;
  int nt = json_get(obj, "tags", &ta) ? json_array(ta, tags, kMaxTags) : -1;
  if (nt < 0 || (size_t)nt >= kMaxTags) return 0;  // kaputt oder mehr als 254 Tags
  s.b(static_cast<uint8_t>(nt));
  for (int t = 0; t < nt; ++t) {
    Slice werte[kMaxWerte];
    int nw = json_array(tags[t], werte, kMaxWerte);
    if (nw < 0 || (size_t)nw >= kMaxWerte) return 0;
    s.b(static_cast<uint8_t>(nw));
    for (int w = 0; w < nw; ++w) {
      int k = json_unescape(werte[w], wert, sizeof wert);
      if (k < 0 || k > 0xFFFF) return 0;
      if (hex64klein(wert, (size_t)k)) {
        uint8_t bin[32];
        for (int i = 0; i < 32; ++i) bin[i] = static_cast<uint8_t>(hexwert(wert[2 * i]) << 4 | hexwert(wert[2 * i + 1]));
        s.b(0x80);
        s.bytes(bin, 32);
      } else if (k < 0x80) {
        s.b(static_cast<uint8_t>(k));
        s.bytes(wert, (size_t)k);
      } else {
        s.b(0x81);
        s.b(static_cast<uint8_t>(k));
        s.b(static_cast<uint8_t>(k >> 8));
        s.bytes(wert, (size_t)k);
      }
    }
  }
  if (!json_get(obj, "content", &v)) return 0;
  // Inhalt kann laenger als ein Tag-Wert sein: in den Ausgabepuffer hinter das Ende entpacken, dann verschieben
  size_t vor = s.ende();
  if (!vor || vor + 5 >= cap) return 0;
  int cl = json_unescape(v, reinterpret_cast<char*>(out) + vor + 5, cap - vor - 5);
  if (cl < 0) return 0;
  uint8_t vi[5];
  size_t vn = 0;
  uint32_t x = static_cast<uint32_t>(cl);
  do {
    vi[vn++] = static_cast<uint8_t>((x & 0x7F) | (x > 0x7F ? 0x80 : 0));
    x >>= 7;
  } while (x);
  memmove(out + vor + vn, out + vor + 5, (size_t)cl);
  memcpy(out + vor, vi, vn);
  return vor + vn + (size_t)cl;
}

bool kompakt_kopf(const uint8_t* p, size_t n, KompaktKopf& k) {
  Leser l(p, n);
  if (l.b() != kKompaktVersion) return false;
  k.id = l.nimm(32);
  k.pubkey = l.nimm(32);
  k.sig = l.nimm(64);
  k.created_at = l.u32();
  k.kind = l.varint();
  return l.ok();
}

size_t json_aus_kompakt(const uint8_t* p, size_t n, char* out, size_t cap) {
  KompaktKopf k;
  if (!kompakt_kopf(p, n, k)) return 0;
  Leser l(p, n);
  kopfUeberspringen(l);
  Ziel z(out, cap, nullptr);
  z.put("{\"id\":\"");
  z.hex(k.id, 32);
  z.put("\",\"pubkey\":\"");
  z.hex(k.pubkey, 32);
  z.put("\",\"created_at\":");
  z.zahl(k.created_at);
  z.put(",\"kind\":");
  z.zahl(k.kind);
  z.put(",\"tags\":");
  if (!tags(l, z)) return 0;
  z.put(",\"content\":");
  if (!inhalt(l, z)) return 0;
  z.put(",\"sig\":\"");
  z.hex(k.sig, 64);
  z.put("\"}");
  if (!z.passt()) return 0;
  out[z.laenge()] = 0;
  return z.laenge();
}

bool kompakt_id_pruefen(const uint8_t* p, size_t n, uint8_t id_out[32]) {
  KompaktKopf k;
  if (!kompakt_kopf(p, n, k)) return false;
  Leser l(p, n);
  kopfUeberspringen(l);
  Sha256 h;
  Ziel z(nullptr, 0, &h);  // [0,"pubkey",created_at,kind,tags,"content"] (NIP-01)
  z.put("[0,\"");
  z.hex(k.pubkey, 32);
  z.put("\",");
  z.zahl(k.created_at);
  z.put(",");
  z.zahl(k.kind);
  z.put(",");
  if (!tags(l, z)) return false;
  z.put(",");
  if (!inhalt(l, z)) return false;
  z.put("]");
  h.final(id_out);
  return memcmp(id_out, k.id, 32) == 0;
}

}  // namespace bcon
