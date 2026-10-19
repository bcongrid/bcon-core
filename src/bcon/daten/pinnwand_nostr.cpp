#include "pinnwand_nostr.h"

#include <stdio.h>
#include <string.h>

#include "../krypto/schnorr.h"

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
