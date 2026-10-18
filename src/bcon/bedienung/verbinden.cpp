#include "verbinden.h"

#include <stdio.h>
#include <string.h>

#include "../krypto/schnorr.h"
#include "../krypto/sha256.h"

namespace bcon {
namespace verbinden {
namespace {

const char kZeichen[] = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789";  // 32 Zeichen, ohne 0/O und 1/I

bool kurz_ok(const char* k, char out[kKurzMax + 1]) {
  size_t n = k ? strlen(k) : 0;
  if (n < static_cast<size_t>(kKurzMin) || n > static_cast<size_t>(kKurzMax)) return false;
  for (size_t i = 0; i < n; ++i) {
    char c = k[i];
    if (c >= 'A' && c <= 'F') c = static_cast<char>(c - 'A' + 'a');
    if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) return false;
    out[i] = c;
  }
  out[n] = 0;
  return true;
}

bool code_gleich(const char* a, const char* b) {
  for (int i = 0; i < kCode; ++i) {
    char x = a[i], y = b[i];
    if (x >= 'a' && x <= 'z') x = static_cast<char>(x - 'a' + 'A');
    if (x != y || !y) return false;
  }
  return a[kCode] == 0;
}

}  // namespace

void nachricht(Zweck z, const char* code, uint32_t knoten, uint8_t out[32]) {
  const char* d = z == Zweck::Koppeln ? "bcon-koppeln1" : "bcon-verbinde1";
  static const uint8_t kNull = 0;
  uint8_t k[4] = {static_cast<uint8_t>(knoten), static_cast<uint8_t>(knoten >> 8), static_cast<uint8_t>(knoten >> 16),
                  static_cast<uint8_t>(knoten >> 24)};
  Sha256 h;
  h.update(d, strlen(d));
  h.update(&kNull, 1);
  h.update(code, strlen(code));
  h.update(&kNull, 1);
  h.update(k, 4);
  h.final(out);
}

void Tabelle::aufraeumen(uint32_t jetzt) {
  for (auto& o : o_)
    if (o.belegt && jetzt - o.seit >= kGueltigMs) o = Offen{};
}

int Tabelle::offene() const {
  int n = 0;
  for (auto& o : o_) n += o.belegt;
  return n;
}

bool Tabelle::anfrage(Zweck z, uint32_t knoten, bool pki, bool admin, const char* kurz, uint32_t jetzt,
                      void (*zufall)(uint8_t*, size_t), char* antwort, size_t cap) {
  const char* wort = z == Zweck::Koppeln ? "KOPPELN" : "VERBINDE";
  if (!pki) {
    snprintf(antwort, cap, "%s nur als verschluesselte DM (PKI)", wort);
    return false;
  }
  if (z == Zweck::Koppeln && !admin) {
    snprintf(antwort, cap, "KOPPELN nur vom Admin-Geraet des Betreibers");
    return false;
  }
  char k[kKurzMax + 1];
  if (!kurz_ok(kurz, k)) {
    snprintf(antwort, cap, "%s <Kennung>: 8-64 Hex-Zeichen", wort);
    return false;
  }
  if (!zufall) {
    snprintf(antwort, cap, "kein Zufall verfuegbar");
    return false;
  }
  aufraeumen(jetzt);
  Offen* frei = nullptr;
  for (auto& o : o_)
    if (o.belegt && o.knoten == knoten && o.zweck == z) frei = &o;  // neue Anfrage ersetzt die alte
  if (!frei)
    for (auto& o : o_)
      if (!o.belegt) {
        frei = &o;
        break;
      }
  if (!frei) {
    snprintf(antwort, cap, "zu viele offene Anfragen - in 10 min erneut");
    return false;
  }
  *frei = Offen{};
  frei->belegt = true;
  frei->zweck = z;
  frei->knoten = knoten;
  frei->seit = jetzt;
  memcpy(frei->kurz, k, sizeof k);
  uint8_t r[kCode];
  zufall(r, sizeof r);
  for (int i = 0; i < kCode; ++i) frei->code[i] = kZeichen[r[i] & 31];
  frei->code[kCode] = 0;
  if (z == Zweck::Koppeln)
    snprintf(antwort, cap, "Code %s (10 min): am Relay in der bcon-app als OP bestaetigen", frei->code);
  else
    snprintf(antwort, cap, "Code %s (10 min): in der bcon-app bestaetigen", frei->code);
  return true;
}

bool Tabelle::bestaetigen(Zweck z, uint32_t knoten, const char* code, const uint8_t pk[32], const uint8_t sig[64],
                          const op::Liste* ops, uint32_t jetzt, char* text, size_t cap) {
  aufraeumen(jetzt);
  Offen* o = nullptr;
  for (auto& x : o_)
    if (x.belegt && x.knoten == knoten && x.zweck == z) o = &x;
  if (!o) {
    snprintf(text, cap, "keine offene Anfrage (abgelaufen?)");
    return false;
  }
  uint8_t m[32];
  nachricht(z, o->code, knoten, m);
  bool code_ok = code && code_gleich(code, o->code);
  bool sig_ok = code_ok && schnorr_pruefen(pk, m, sig);
  bool wer_ok = false;
  if (z == Zweck::Verbinden) {
    char h[65];
    op::hex_schreiben(pk, 32, h);
    wer_ok = !strncmp(h, o->kurz, strlen(o->kurz));  // Kennung aus der DM = Anfang dieses Schluessels
  } else {
    wer_ok = ops && op::enthalten(*ops, pk);
  }
  if (!code_ok || !sig_ok || !wer_ok) {
    if (++o->fehl >= 3) *o = Offen{};  // nach 3 Fehlern neu anfragen
    snprintf(text, cap, !code_ok ? "Code falsch" : !wer_ok ? (z == Zweck::Koppeln ? "kein OP-Schluessel" : "Schluessel passt nicht zur Kennung") : "Signatur falsch");
    return false;
  }
  if (z == Zweck::Koppeln) {
    memcpy(s_.relay, o->kurz, sizeof s_.relay);
    *o = Offen{};
    snprintf(text, cap, "gekoppelt mit Relay %.16s", s_.relay);
    return true;
  }
  Eintrag* e = nullptr;
  for (int i = 0; i < s_.n; ++i)
    if (s_.e[i].knoten == knoten) e = &s_.e[i];  // hoechstens ein Schluessel je Knoten: ersetzen
  if (!e) {
    if (s_.n >= kMax) {
      snprintf(text, cap, "Verknuepfungen voll (%d)", kMax);
      return false;
    }
    e = &s_.e[s_.n++];
  }
  e->knoten = knoten;
  memcpy(e->pk, pk, 32);
  *o = Offen{};
  snprintf(text, cap, "verknuepft: !%08lx", static_cast<unsigned long>(knoten));
  return true;
}

bool Tabelle::trennen(uint32_t knoten, bool pki, char* antwort, size_t cap) {
  if (!pki) {
    snprintf(antwort, cap, "TRENNE nur als verschluesselte DM (PKI)");
    return false;
  }
  for (int i = 0; i < s_.n; ++i)
    if (s_.e[i].knoten == knoten) {
      memmove(&s_.e[i], &s_.e[i + 1], static_cast<size_t>(s_.n - i - 1) * sizeof(Eintrag));
      --s_.n;
      memset(&s_.e[s_.n], 0, sizeof(Eintrag));
      snprintf(antwort, cap, "Verknuepfung geloest");
      return true;
    }
  snprintf(antwort, cap, "keine Verknuepfung vorhanden");
  return false;
}

const uint8_t* Tabelle::schluessel(uint32_t knoten) const {
  for (int i = 0; i < s_.n; ++i)
    if (s_.e[i].knoten == knoten) return s_.e[i].pk;
  return nullptr;
}

}  // namespace verbinden
}  // namespace bcon
