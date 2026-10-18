#include "webui.h"

#include <stdio.h>
#include <string.h>

#include "../krypto/chachapoly.h"  // nullen
#include "../daten/json_lite.h"

namespace bcon {
namespace webui {

void Aus::roh(const char* s) {
  while (*s) {
    if (p >= e) {
      ok = false;
      break;
    }
    *p++ = *s++;
  }
  *p = 0;
}

void Aus::str(const char* s) {
  roh("\"");
  for (; *s; ++s) {
    unsigned char c = static_cast<unsigned char>(*s);
    char t[8] = {static_cast<char>(c), 0};
    if (c == '"' || c == '\\') {
      t[0] = '\\';
      t[1] = static_cast<char>(c);
      t[2] = 0;
    } else if (c < 0x20) {
      snprintf(t, sizeof t, "\\u%04x", c);
    }
    roh(t);
  }
  roh("\"");
}

void Aus::zahl(long v) {
  char t[24];
  snprintf(t, sizeof t, "%ld", v);
  roh(t);
}

void Aus::komma() {
  if (!erstes) roh(",");
  erstes = false;
}

void Aus::paar(const char* name, const char* wert) {
  komma();
  roh("[");
  str(name);
  roh(",");
  str(wert);
  roh("]");
}

namespace {

// Stringfeld lesen (mit Nullabschluss, siehe json_text).
bool feld(Slice obj, const char* k, char* out, size_t cap) { return json_text(obj, k, out, cap); }

bool zeit_vor(uint32_t a, uint32_t b) { return static_cast<int32_t>(a - b) < 0; }

}  // namespace

void Kern::begin(const Geraet& g, uint32_t jetzt) {
  g_ = g;
  start_ = jetzt;
  h_ = passwort::Hash{};
  if (g_.hash_laden && !g_.hash_laden(g_.ctx, h_)) h_ = passwort::Hash{};
}

Kern::Sitzung* Kern::finden(int id) {
  for (auto& s : s_)
    if (s.id == id) return &s;
  return nullptr;
}
const Kern::Sitzung* Kern::finden(int id) const {
  for (auto& s : s_)
    if (s.id == id) return &s;
  return nullptr;
}

void Kern::offen(int id, bool lokal, bool sicher) {
  Sitzung* s = finden(id);
  if (!s) s = finden(-1);
  if (!s) return;  // mehr Sitzungen als der Server Verbindungen hat - kommt nicht vor
  *s = Sitzung{};
  s->id = id;
  s->lokal = lokal;
  s->sicher = sicher;
}

void Kern::zu(int id) {
  if (Sitzung* s = finden(id)) *s = Sitzung{};
}

bool Kern::angemeldet(int id) const {
  const Sitzung* s = finden(id);
  return s && s->an;
}

uint32_t Kern::erst_rest(uint32_t jetzt) const {
  if (passwort::gesetzt(h_)) return 0;
  uint32_t vergangen = jetzt - start_;
  return vergangen < g_.erstfenster_ms ? (g_.erstfenster_ms - vergangen + 999) / 1000 : 0;
}

void Kern::info(const Sitzung& s, uint32_t jetzt, Aus& a) {
  // Von aussen vor der Anmeldung weder Geraetename noch Erstfenster (17.10.2026: Scanner finden IP-Zertifikate in
  // den CT-Logs und rufen die Seite auf).
  const bool zeigen = s.lokal || s.an;
  a.roh("{\"t\":\"info\",\"name\":");
  a.str(zeigen ? g_.name : "");
  a.roh(passwort::gesetzt(h_) ? ",\"pw\":true" : ",\"pw\":false");
  a.roh(",\"erst\":");
  a.zahl(s.lokal ? static_cast<long>(erst_rest(jetzt)) : 0L);
  a.roh(s.lokal ? ",\"lokal\":true" : ",\"lokal\":false");
  a.roh(s.sicher ? ",\"sicher\":true" : ",\"sicher\":false");
  a.roh(s.an ? ",\"an\":true}" : ",\"an\":false}");
}

bool Kern::bremse(uint32_t jetzt, Aus& a, const char* t) {
  if (!zeit_vor(jetzt, sperre_bis_)) return false;
  a.roh("{\"t\":");
  a.str(t);
  a.roh(",\"ok\":false,\"warte\":");
  a.zahl(static_cast<long>((sperre_bis_ - jetzt + 999) / 1000));
  a.roh(",\"text\":\"zu viele Fehlversuche - bitte warten\"}");
  return true;
}

void Kern::fehlschlag(uint32_t jetzt) {
  ++fehl_;
  if (fehl_ < 3) return;
  uint32_t s = fehl_ - 3 < 6 ? (5u << (fehl_ - 3)) : 300u;
  if (s > 300) s = 300;
  sperre_bis_ = jetzt + s * 1000;
}

size_t Kern::nachricht(int id, const char* p, size_t n, uint32_t jetzt, char* out, size_t cap) {
  Aus a(out, cap);
  Sitzung* s = finden(id);
  if (!s || !cap) return 0;
  Slice obj{p, n};
  if (n < 2 || p[0] != '{' || json_value_len(p, n) != n) return 0;
  char t[12];
  if (!feld(obj, "t", t, sizeof t)) return 0;

  auto antwort = [&](const char* typ, bool ok, const char* text) {
    a.roh("{\"t\":");
    a.str(typ);
    a.roh(ok ? ",\"ok\":true,\"text\":" : ",\"ok\":false,\"text\":");
    a.str(text);
    a.roh("}");
  };
  auto ende = [&]() -> size_t { return a.ok ? static_cast<size_t>(a.p - out) : 0; };

  if (!strcmp(t, "hallo")) {
    info(*s, jetzt, a);
    return ende();
  }
  if (!strcmp(t, "abmelden")) {
    s->an = false;
    info(*s, jetzt, a);
    return ende();
  }
  if (!strcmp(t, "anmelden")) {
    if (!s->lokal && !s->sicher) {
      antwort(t, false, "Anmelden nur im Heimnetz oder ueber https");
      return ende();
    }
    if (bremse(jetzt, a, t)) return ende();
    char pw[passwort::kMaxLaenge + 1];
    bool ok = feld(obj, "pw", pw, sizeof pw) && passwort::pruefen(pw, h_);
    nullen(pw, sizeof pw);
    if (!ok) {
      fehlschlag(jetzt);
      if (!bremse(jetzt, a, t)) antwort(t, false, "Passwort falsch");
      return ende();
    }
    fehl_ = 0;
    s->an = true;
    antwort(t, true, "angemeldet");
    return ende();
  }
  if (!strcmp(t, "erstpw")) {
    if (!s->lokal) {
      antwort(t, false, "erstes Passwort nur aus dem Heimnetz");
    } else if (passwort::gesetzt(h_)) {
      antwort(t, false, "Passwort ist schon gesetzt");
    } else if (!erst_rest(jetzt)) {
      antwort(t, false, "Erstfenster abgelaufen - Geraet neu starten");
    } else {
      char pw[passwort::kMaxLaenge + 1];
      uint8_t salz[16];
      passwort::Hash h;
      bool ok = feld(obj, "pw", pw, sizeof pw) && g_.zufall && (g_.zufall(salz, 16), true) &&
                passwort::setzen(pw, salz, h, g_.runden);
      nullen(pw, sizeof pw);
      if (!ok) {
        antwort(t, false, "mindestens 10, hoechstens 64 Zeichen");
      } else if (g_.hash_speichern && !g_.hash_speichern(g_.ctx, h)) {
        antwort(t, false, "Speichern fehlgeschlagen");
      } else {
        h_ = h;
        s->an = true;
        antwort(t, true, "Passwort gesetzt, angemeldet");
      }
    }
    return ende();
  }
  if (!strcmp(t, "zustand")) {
    if (!s->lokal && !s->an) {
      antwort(t, false, "Anmeldung noetig");
      return ende();
    }
    a.roh("{\"t\":\"zustand\",\"f\":[");
    if (g_.zustand) g_.zustand(g_.ctx, a);
    a.roh("]}");
    return ende();
  }
  // ab hier nur angemeldet
  if (!s->an) {
    antwort(t, false, "Anmeldung noetig");
    return ende();
  }
  if (!strcmp(t, "kons")) {
    char b[128];
    if (!feld(obj, "b", b, sizeof b)) {
      antwort(t, false, "Befehl fehlt oder zu lang");
      return ende();
    }
    if (!g_.konsole) {
      antwort(t, false, "Konsole nicht verfuegbar");
      return ende();
    }
    a.roh("{\"t\":\"kons\",\"ok\":");
    char* ok_stelle = a.p;
    a.roh("false,\"text\":");
    bool ok = g_.konsole(g_.ctx, b, a);
    a.roh("}");
    if (ok && a.ok) memcpy(ok_stelle, "true ", 5);  // "false" -> "true " (gleiche Laenge; Leerzeichen ist gueltiges JSON)
    return ende();
  }
  if (!strcmp(t, "proto")) {
    Slice v;
    uint32_t ab = 0;
    if (json_get(obj, "ab", &v)) json_u32(v, &ab);
    if (!g_.protokoll) {
      antwort(t, false, "Protokoll nicht verfuegbar");
      return ende();
    }
    a.roh("{\"t\":\"proto\",");
    g_.protokoll(g_.ctx, ab, a);
    a.roh("}");
    return ende();
  }
  if (!strcmp(t, "einst")) {
    a.roh("{\"t\":\"einst\",\"f\":[");
    if (g_.einstellungen) g_.einstellungen(g_.ctx, a);
    a.roh("]}");
    return ende();
  }
  if (!strcmp(t, "setzen")) {
    char k[24], v[128], text[96] = "";
    if (!feld(obj, "k", k, sizeof k) || !feld(obj, "v", v, sizeof v)) {
      antwort(t, false, "Feld fehlt");
      return ende();
    }
    bool ok = g_.setzen && g_.setzen(g_.ctx, k, v, text, sizeof text);
    a.roh("{\"t\":\"setzen\",\"k\":");
    a.str(k);
    a.roh(ok ? ",\"ok\":true,\"text\":" : ",\"ok\":false,\"text\":");
    a.str(text[0] ? text : (ok ? "uebernommen" : "abgelehnt"));
    a.roh("}");
    return ende();
  }
  if (!strcmp(t, "pwneu")) {
    if (bremse(jetzt, a, t)) return ende();
    char alt[passwort::kMaxLaenge + 1], neu[passwort::kMaxLaenge + 1];
    uint8_t salz[16];
    passwort::Hash h;
    bool alt_ok = feld(obj, "alt", alt, sizeof alt) && passwort::pruefen(alt, h_);
    bool neu_ok = alt_ok && feld(obj, "neu", neu, sizeof neu) && g_.zufall && (g_.zufall(salz, 16), true) &&
                  passwort::setzen(neu, salz, h, g_.runden);
    nullen(alt, sizeof alt);
    nullen(neu, sizeof neu);
    if (!alt_ok) {
      fehlschlag(jetzt);
      if (!bremse(jetzt, a, t)) antwort(t, false, "altes Passwort falsch");
    } else if (!neu_ok) {
      antwort(t, false, "neues Passwort: mindestens 10, hoechstens 64 Zeichen");
    } else if (g_.hash_speichern && !g_.hash_speichern(g_.ctx, h)) {
      antwort(t, false, "Speichern fehlgeschlagen");
    } else {
      h_ = h;
      for (auto& x : s_)  // andere Sitzungen abmelden
        if (x.id != id) x.an = false;
      antwort(t, true, "Passwort geaendert");
    }
    return ende();
  }
  antwort(t, false, "unbekannt");
  return ende();
}

}  // namespace webui
}  // namespace bcon
