#include "pinnwand_nostr.h"

#include <stdio.h>
#include <string.h>

#include "../krypto/schnorr.h"
#include "json_lite.h"

namespace bcon {
namespace pinnwand {

namespace {

// Zeichenkette in den Puffer legen; nullptr, wenn kein Platz
const char* ablegen(EventBau& b, const char* s, size_t n) {
  if (b.pn + n + 1 > sizeof b.puf) return nullptr;
  char* d = b.puf + b.pn;
  memcpy(d, s, n);
  d[n] = 0;
  b.pn += n + 1;
  return d;
}
const char* ablegen(EventBau& b, const char* s) { return ablegen(b, s, strlen(s)); }

const char* hex(EventBau& b, const uint8_t* p, size_t n) {
  static const char z[] = "0123456789abcdef";
  char t[65];
  if (n > 32) return nullptr;
  for (size_t i = 0; i < n; i++) {
    t[2 * i] = z[p[i] >> 4];
    t[2 * i + 1] = z[p[i] & 15];
  }
  return ablegen(b, t, 2 * n);
}

const char* zahl(EventBau& b, uint32_t v) {
  char t[12];
  int k = snprintf(t, sizeof t, "%lu", (unsigned long)v);
  return ablegen(b, t, (size_t)k);
}

// Tag mit n Werten; false, wenn einer fehlt (Puffer voll) oder die Tag-Liste voll ist
bool tag(EventBau& b, uint8_t n, const char* a, const char* c = nullptr, const char* d = nullptr) {
  const char* w[3] = {a, c, d};
  if (b.e.ntags >= EventBau::kTags || n < 1 || n > 3) return false;
  for (uint8_t i = 0; i < n; i++)
    if (!w[i]) return false;
  NostrTag& t = b.tags[b.e.ntags++];
  for (uint8_t i = 0; i < n; i++) t.w[i] = w[i];
  t.n = n;
  return true;
}

void beginnen(EventBau& b, uint32_t kind, uint32_t created_at) {
  b.pn = 0;
  b.e = NostrEvent();
  b.e.kind = kind;
  b.e.created_at = created_at;
  b.e.tags = b.tags;
  b.e.ntags = 0;
  b.e.content = "";
}

}  // namespace

bool bau_eintrag(const Eintrag& e, uint32_t created_at, uint32_t ablauf, EventBau& b) {
  const Art* a = absicht(e.absicht);
  const Art* s = sachgebiet(e.sach);
  if (!a || !s || !created_at || !ablauf) return false;   // ohne expiration nimmt das Relay nichts an
  beginnen(b, e.absicht == kVermisst ? kArtVermisst : kArtEintrag, created_at);
  bool ok = tag(b, 2, "absicht", a->wort);
  if (e.sach != kKeins) ok = ok && tag(b, 2, "sachgebiet", s->wort);
  if (e.ziel) {
    static const char* const land[] = {"DE", "AT", "CH"};
    uint8_t l = (uint8_t)(e.ziel >> 14);
    if (l > 2) return false;
    char r[8];
    snprintf(r, sizeof r, "%s%04u", land[l], (unsigned)(e.ziel & 0x3FFF));
    ok = ok && tag(b, 2, "L", "bcon.plz");
    for (size_t k = 2; k <= 6; k++) ok = ok && tag(b, 3, "l", ablegen(b, r, k), "bcon.plz");
  }
  ok = ok && tag(b, 2, "expiration", zahl(b, ablauf));
  ok = ok && tag(b, 3, "ursprung", hex(b, e.ursprung, 6), zahl(b, e.nr));
  static const uint8_t null4[4] = {};
  if (memcmp(e.hash, null4, 4)) ok = ok && tag(b, 2, "hash", hex(b, e.hash, 4));
  if (e.name[0]) ok = ok && tag(b, 2, "name", ablegen(b, e.name));
  const char* c = ablegen(b, e.text ? e.text : "", e.text ? e.text_n : 0);
  if (!ok || !c || strlen(c) != (e.text ? e.text_n : 0u)) return false;  // Null im Text: nicht darstellbar
  b.e.content = c;
  return true;
}

bool bau_folge(const Folge& f, uint32_t created_at, EventBau& b) {
  if (!created_at || f.art < kPlus1 || f.art > kWeg) return false;
  beginnen(b, f.art == kWeg ? kArtWeg : kArtFolge, created_at);
  static const char* const stand[] = {"", "plus1", "erledigt", "weg"};
  bool ok = true;
  if (f.hat_bezug) ok = tag(b, 2, "e", hex(b, f.bezug_id, 32));
  ok = ok && tag(b, 3, "ursprung", hex(b, f.ursprung, 6), zahl(b, f.nr));
  ok = ok && tag(b, 2, "stand", stand[f.art]);
  if (f.art != kPlus1) ok = ok && tag(b, 2, "geheimnis", hex(b, f.geheimnis, 8));
  ok = ok && tag(b, 3, "von", hex(b, f.von, 6), zahl(b, f.von_nr));
  return ok;
}

bool bau_checkin(const Checkin& c, uint32_t created_at, uint32_t ablauf, EventBau& b) {
  if (!created_at || !ablauf || c.status > kHilfe || c.plz > 99999 || !c.name[0]) return false;
  beginnen(b, kArtCheckin, created_at);
  char d[32];
  char u[13];
  for (int i = 0; i < 6; i++) snprintf(u + 2 * i, 3, "%02x", c.ursprung[i]);
  snprintf(d, sizeof d, "%05lu-%s-%lu", (unsigned long)c.plz, u, (unsigned long)c.nr);
  bool ok = tag(b, 2, "d", ablegen(b, d));
  ok = ok && tag(b, 2, "status", c.status == kHilfe ? "hilfe" : "ok");
  ok = ok && tag(b, 3, "ursprung", hex(b, c.ursprung, 6), zahl(b, c.nr));
  ok = ok && tag(b, 2, "expiration", zahl(b, ablauf));
  const char* n = ablegen(b, c.name);
  if (!ok || !n) return false;
  b.e.content = n;
  return true;
}

namespace {
int nibble(char c) {
  if (c >= '0' && c <= '9') return c - '0';
  if (c >= 'a' && c <= 'f') return c - 'a' + 10;
  return -1;  // nur Kleinbuchstaben (NIP-01)
}
bool hex_lesen(const char* s, uint8_t* out, size_t n) {
  if (strlen(s) != 2 * n) return false;
  for (size_t i = 0; i < n; i++) {
    int a = nibble(s[2 * i]), b = nibble(s[2 * i + 1]);
    if (a < 0 || b < 0) return false;
    out[i] = (uint8_t)(a << 4 | b);
  }
  return true;
}
bool zahl_lesen(const char* s, size_t max_ziffern, uint32_t& v) {
  size_t k = 0;
  uint64_t x = 0;
  for (; s[k]; k++) {
    if (s[k] < '0' || s[k] > '9' || k >= max_ziffern) return false;
    x = x * 10 + (uint64_t)(s[k] - '0');
  }
  if (!k || x > 0xFFFFFFFFull) return false;
  v = (uint32_t)x;
  return true;
}
bool text_von(Slice v, char* out, size_t cap) {
  if (!v.is_string()) return false;
  int k = json_unescape(v, out, cap - 1);
  if (k < 0) return false;
  out[k] = 0;
  return strlen(out) == (size_t)k;  // keine Null im Text
}
}  // namespace

bool aus_event(const char* json, size_t n, AusEvent& a, char* text, size_t text_cap, EventBau& b) {
  a = AusEvent();
  Slice obj, v, tags;
  obj.p = json;
  obj.n = n;
  uint32_t kind = 0, ca = 0;
  char t[132];
  if (!json_get(obj, "kind", &v) || !json_u32(v, &kind) || !json_get(obj, "created_at", &v) || !json_u32(v, &ca))
    return false;
  if (kind != kArtEintrag && kind != kArtVermisst && kind != kArtCheckin) return false;
  if (!json_text(obj, "pubkey", t, sizeof t) || !hex_lesen(t, a.s.pubkey, 32)) return false;
  if (!json_text(obj, "sig", t, sizeof t) || !hex_lesen(t, a.s.sig, 64)) return false;
  if (!json_get(obj, "content", &v) || !text_von(v, text, text_cap)) return false;
  if (!json_get(obj, "tags", &tags)) return false;
  Slice tl[EventBau::kTags + 1];
  int nt = json_array(tags, tl, EventBau::kTags + 1);
  if (nt < 0 || nt > (int)EventBau::kTags) return false;
  uint32_t ablauf = 0, nr = 0, plz = 0;
  uint8_t urs[6] = {};
  bool hat_urs = false, hat_d = false;
  int status = -1;
  Eintrag& e = a.e;
  for (int i = 0; i < nt; i++) {
    Slice w[4];
    char w0[16], w1[kNameMax * 4 + 1], w2[16];
    int k = json_array(tl[i], w, 4);
    if (k < 1 || k > 3 || !text_von(w[0], w0, sizeof w0)) return false;
    w1[0] = w2[0] = 0;
    if (k >= 2 && !text_von(w[1], w1, sizeof w1)) return false;
    if (k >= 3 && !text_von(w[2], w2, sizeof w2)) return false;
    if (!strcmp(w0, "absicht") && k == 2) {
      const Art* x = absicht_wort(w1);
      if (!x) return false;
      e.absicht = x->code;
    } else if (!strcmp(w0, "sachgebiet") && k == 2) {
      const Art* x = sachgebiet_wort(w1);
      if (!x) return false;
      e.sach = x->code;
    } else if (!strcmp(w0, "l") && k == 3 && !strcmp(w2, "bcon.plz") && strlen(w1) == 6) {
      static const char* const land[] = {"DE", "AT", "CH"};
      uint32_t p4;
      int l = -1;
      for (int j = 0; j < 3; j++)
        if (!strncmp(w1, land[j], 2)) l = j;
      if (l < 0 || !zahl_lesen(w1 + 2, 4, p4)) return false;
      e.ziel = (uint16_t)((uint32_t)l << 14 | p4);
    } else if (!strcmp(w0, "expiration") && k == 2) {
      if (!zahl_lesen(w1, 10, ablauf)) return false;
    } else if (!strcmp(w0, "ursprung") && k == 3) {
      if (!hex_lesen(w1, urs, 6) || !zahl_lesen(w2, 10, nr)) return false;
      hat_urs = true;
    } else if (!strcmp(w0, "hash") && k == 2) {
      if (!hex_lesen(w1, e.hash, 4)) return false;
    } else if (!strcmp(w0, "name") && k == 2) {
      if (strlen(w1) > kNameMax) return false;
      strcpy(e.name, w1);
    } else if (!strcmp(w0, "d") && k == 2) {
      char p5[6];
      memcpy(p5, w1, 5);
      p5[5] = 0;
      if (strlen(w1) < 6 || w1[5] != '-' || !zahl_lesen(p5, 5, plz)) return false;
      hat_d = true;
    } else if (!strcmp(w0, "status") && k == 2) {
      status = !strcmp(w1, "ok") ? kOk : !strcmp(w1, "hilfe") ? kHilfe : -1;
      if (status < 0) return false;
    }
    // sonst (L, l-Stufen): nur ueber den Neubau geprueft
  }
  if (!hat_urs || !ablauf || !ca) return false;
  a.s.nr = nr;
  a.s.created_at = ca;
  a.s.ablauf = ablauf;
  if (kind == kArtCheckin) {
    Checkin& c = a.c;
    if (!hat_d || status < 0 || strlen(text) > kNameMax) return false;
    memcpy(c.ursprung, urs, 6);
    c.nr = nr;
    c.plz = plz;
    c.status = (uint8_t)status;
    strcpy(c.name, text);
    a.s.art = kCheckinR;
    if (!bau_checkin(c, ca, ablauf, b) || !siegel_pruefen(b, c.ursprung, a.s)) return false;
  } else {
    memcpy(e.ursprung, urs, 6);
    e.nr = nr;
    e.zeit = ca;
    uint32_t h = (ablauf > ca) ? (ablauf - ca + 3599) / 3600 : 0;
    e.rest_h = (uint16_t)(h > 0xFFFF ? 0xFFFF : h);
    e.text = text;
    e.text_n = (uint16_t)strlen(text);
    a.s.art = kEintragR;
    if (!bau_eintrag(e, ca, ablauf, b) || !siegel_pruefen(b, e.ursprung, a.s)) return false;
  }
  if (b.e.ntags != (size_t)nt) return false;  // zusaetzliche Tags: nicht das b:con-Format
  nostr_id(a.s.pubkey, b.e, a.id);
  a.art = a.s.art;
  return true;
}

bool zeit_siegeln(const uint8_t sk[32], uint64_t zeit_ms, uint8_t guete, uint8_t stufe, Zeit& z) {
  uint8_t pk33[33];
  if (!pubkey33(sk, pk33)) return false;
  z.zeit_ms = zeit_ms;
  z.guete = guete;
  z.stufe = stufe;
  memcpy(z.ursprung, pk33 + 1, 6);
  uint8_t h[32];
  zeit_nachricht(z, h);
  return schnorr_signieren(sk, h, nullptr, z.sig);
}

bool zeit_pruefen(const Zeit& z, const uint8_t pk[32]) {
  if (memcmp(pk, z.ursprung, 6)) return false;
  uint8_t h[32];
  zeit_nachricht(z, h);
  return schnorr_pruefen(pk, h, z.sig);
}

bool siegeln(const uint8_t sk[32], const EventBau& b, const uint8_t ursprung[6], uint32_t nr, uint8_t art,
             uint32_t ablauf, const uint8_t* aux32, Siegel& s) {
  uint8_t pk33[33];
  if (!pubkey33(sk, pk33)) return false;
  if (memcmp(pk33 + 1, ursprung, 6)) return false;  // Ursprung passt nicht zum Schluessel
  memcpy(s.pubkey, pk33 + 1, 32);
  s.nr = nr;
  s.art = art;
  s.created_at = b.e.created_at;
  s.ablauf = ablauf;
  uint8_t id[32];
  nostr_id(s.pubkey, b.e, id);
  return schnorr_signieren(sk, id, aux32, s.sig);
}

bool siegel_pruefen(const EventBau& b, const uint8_t ursprung[6], const Siegel& s) {
  if (memcmp(s.pubkey, ursprung, 6) || s.created_at != b.e.created_at) return false;
  uint8_t id[32];
  nostr_id(s.pubkey, b.e, id);
  return schnorr_pruefen(s.pubkey, id, s.sig);
}

size_t event_json(const EventBau& b, const uint8_t ursprung[6], const Siegel& s, char* out, size_t cap,
                  uint8_t id_out[32]) {
  if (!siegel_pruefen(b, ursprung, s)) return 0;
  return nostr_event_schreiben(s.pubkey, s.sig, b.e, out, cap, id_out);
}

}  // namespace pinnwand
}  // namespace bcon
