#include "dm_befehl.h"

#include <string.h>

namespace bcon {
namespace dm {

namespace {

bool leer(char c) { return c == ' ' || c == '\t' || c == '\n' || c == '\r'; }
bool satzzeichen(char c) { return c == '.' || c == '!' || c == '?' || c == ',' || c == ';' || c == ':'; }
char klein(char c) { return c >= 'A' && c <= 'Z' ? static_cast<char>(c - 'A' + 'a') : c; }

char* trim(char* s) {
  while (leer(*s)) ++s;
  size_t n = strlen(s);
  while (n && leer(s[n - 1])) s[--n] = 0;
  return s;
}

// Satzzeichen am Ende eines Wortes abschneiden ("14." -> "14", "anna," -> "anna").
void ohne_satzzeichen(char* s) {
  size_t n = strlen(s);
  while (n && (satzzeichen(s[n - 1]) || leer(s[n - 1]))) s[--n] = 0;
}

// Erstes Wort abtrennen: *s zeigt danach auf den Rest (ohne fuehrende Leerzeichen).
char* wort(char** s) {
  char* w = *s;
  char* p = w;
  while (*p && !leer(*p)) ++p;
  if (*p) *p++ = 0;
  while (leer(*p)) ++p;
  *s = p;
  return w;
}

// Kleinschreibung in place, auch AE/OE/UE (UTF-8 C3 84/96/9C -> C3 A4/B6/BC).
void klein_utf8(char* s) {
  for (unsigned char* p = reinterpret_cast<unsigned char*>(s); *p; ++p) {
    if (*p >= 'A' && *p <= 'Z') *p = static_cast<unsigned char>(*p - 'A' + 'a');
    else if (*p == 0xC3 && (p[1] == 0x84 || p[1] == 0x96 || p[1] == 0x9C)) {
      p[1] = static_cast<unsigned char>(p[1] + 0x20);
      ++p;
    }
  }
}

bool ziffern(const char* s) {
  if (!*s) return false;
  for (; *s; ++s)
    if (*s < '0' || *s > '9') return false;
  return true;
}

uint32_t zahl(const char* s) {
  uint32_t v = 0;
  for (; *s >= '0' && *s <= '9'; ++s) v = v * 10 + static_cast<uint32_t>(*s - '0');
  return v;
}

// Zahl als ganzes Wort (Satzzeichen dahinter erlaubt); 0 = keine.
uint32_t zahl_wort(char* w) {
  ohne_satzzeichen(w);
  return ziffern(w) ? zahl(w) : 0;
}

bool eines(const char* w, const char* const* liste) {
  for (; *liste; ++liste)
    if (!strcmp(w, *liste)) return true;
  return false;
}

const char* const kMail[] = {"m", "mail", "mails", "post", nullptr};
const char* const kLies[] = {"lies", "lesen", "read", nullptr};
const char* const kAntw[] = {"a", "antwort", "antworte", "antworten", "reply", "re", nullptr};
const char* const kLoesch[] = {"x", "l\xC3\xB6sch", "l\xC3\xB6schen", "loesch", "loeschen", "losch",
                               "del", "delete", "rm", nullptr};
const char* const kHilfe[] = {"hilfe", "help", "h", nullptr};
const char* const kAlle[] = {"alle", "all", nullptr};
const char* const kThemen[] = {"themen", "topics", "liste", nullptr};

// "#t Rest" bzw. "# t Rest" (Autokorrektur setzt gern ein Leerzeichen): Thema abtrennen.
char* thema(char** s) {
  char* p = *s;
  if (*p == '#') ++p;
  while (leer(*p)) ++p;
  *s = p;
  char* t = wort(s);
  ohne_satzzeichen(t);
  klein_utf8(t);
  return t;
}

// "vor N" am Anfang? Dann N, sonst 0.
uint32_t vor(char* rest) {
  char tmp[24];
  size_t n = strlen(rest);
  if (n >= sizeof tmp) return 0;
  memcpy(tmp, rest, n + 1);
  char* p = tmp;
  char* w = wort(&p);
  klein_utf8(w);
  if (strcmp(w, "vor") && strcmp(w, "before")) return 0;
  char* z = wort(&p);
  if (*p) return 0;
  return zahl_wort(z);
}

bool name_ende(char c) { return !c || leer(c) || c == ',' || c == ';' || c == ':' || c == '?' || c == '!'; }

// Empfaenger aufnehmen (ohne Doppelte, Gross/Klein egal); mehr als kMaxEmpf -> zu_viele.
// false, wenn w kein Name ist (leer, zu lang, nur Ziffern wie in "@ 10 Uhr").
bool empf_dazu(Befehl& b, const char* w, size_t n) {
  while (n && w[n - 1] == '.') --n;  // "@anna." am Satzende; "anna@bcon-b0b1.DE10115" bleibt ganz
  if (!n || n >= kEmpfLaenge) return false;
  bool nur_ziffern = true;
  for (size_t i = 0; i < n; ++i) nur_ziffern &= w[i] >= '0' && w[i] <= '9';
  if (nur_ziffern) return false;
  for (size_t i = 0; i < b.n_empf; ++i) {
    const char* e = b.empf[i];
    size_t k = 0;
    while (k < n && e[k] && klein(e[k]) == klein(w[k])) ++k;
    if (k == n && !e[k]) return true;
  }
  if (b.n_empf >= kMaxEmpf) {
    b.zu_viele = true;
    return true;
  }
  memcpy(b.empf[b.n_empf], w, n);
  b.empf[b.n_empf][n] = 0;
  ++b.n_empf;
  return true;
}

// Alle @ am Wortanfang im Text als Empfaenger sammeln, der Text bleibt unveraendert (Konzept §14).
// Liefert true, wenn mindestens ein @-Name gefunden wurde.
bool empf_im_text(Befehl& b, const char* s) {
  bool gefunden = false;
  for (const char* p = s; *p; ++p) {
    if (*p != '@' || (p > s && !leer(p[-1]) && p[-1] != '(')) continue;
    const char* q = p + 1;
    while (*q == ' ') ++q;  // "@ maik" gilt wie "@maik"
    const char* w = q;
    if (*q == '!') ++q;  // @!0000000b (Knoten-ID aus der @-Liste der App)
    while (!name_ende(*q)) ++q;
    gefunden |= empf_dazu(b, w, static_cast<size_t>(q - w));
    p = q - 1;
  }
  return gefunden;
}

Befehl wortbefehl(char* s);

}  // namespace

Befehl zerlegen(char* eingabe) {
  Befehl b;
  char* s = trim(eingabe);
  if (!*s) return b;

  if (*s == '!') {  // Betreiber
    ++s;
    while (leer(*s)) ++s;
    char* w = wort(&s);
    ohne_satzzeichen(w);
    klein_utf8(w);
    b.art = Art::Betreiber;
    b.name = w;
    b.text = s;
    return b;
  }

  if (*s == '@') {  // Mail
    ++s;
    while (leer(*s)) ++s;
    char* w = wort(&s);
    size_t n = strlen(w);
    while (n && (w[n - 1] == ',' || w[n - 1] == ':' || w[n - 1] == ';')) w[--n] = 0;
    if (!n && !*s) {  // "@" allein: wer war heute da (wie "#" = Themenliste)
      b.art = Art::Wer;
      return b;
    }
    if (n > 1 && w[n - 1] == '?' && !*s) {  // "@anna?": wann war anna zuletzt da
      while (n && w[n - 1] == '?') w[--n] = 0;
      b.art = Art::Gesehen;
      b.name = w;
      return b;
    }
    while (n && (w[n - 1] == '?' || w[n - 1] == '!')) w[--n] = 0;  // "@anna? kommst du"
    b.art = Art::Mail;
    b.name = w;
    empf_dazu(b, w, n);
    // weitere Empfaenger vorn: "@anna @ben Text"
    while (*s == '@') {
      ++s;
      while (*s == ' ') ++s;
      char* w2 = wort(&s);
      size_t n2 = strlen(w2);
      while (n2 && (w2[n2 - 1] == ',' || w2[n2 - 1] == ':' || w2[n2 - 1] == ';' || w2[n2 - 1] == '?')) w2[--n2] = 0;
      empf_dazu(b, w2, n2);
    }
    b.text = s;
    empf_im_text(b, s);  // "@anna Treffen um 10 @ben kommt auch"
    return b;
  }

  if (*s == '#') {  // Themen
    char* r = s + 1;
    while (leer(*r) || satzzeichen(*r)) ++r;
    if (!*r) {
      b.art = Art::ThemenListe;
      return b;
    }
    char* rest = s;
    b.name = thema(&rest);
    // "# Themen" steht so in den Hinweisen (Gruss, ?): Themenliste, kein Thema "themen" (Fund 09.10. am Handy)
    if (!*rest && eines(b.name, kThemen)) {
      b.art = Art::ThemenListe;
      b.name = "";
      return b;
    }
    if (!*rest) {
      b.art = Art::ThemaNeueste;
    } else if (uint32_t v = vor(rest)) {
      b.art = Art::ThemaNeueste;
      b.vor = v;
    } else {
      // nur eine Zahl (Satzzeichen erlaubt) = lesen; alles andere = neuer Eintrag (auch "12 schoene Kakteen")
      char tmp[16];
      size_t n = strlen(rest);
      if (n < sizeof tmp) {
        memcpy(tmp, rest, n + 1);
        if (uint32_t nr = zahl_wort(tmp)) {
          b.art = Art::ThemaLesen;
          b.nr = nr;
          return b;
        }
      }
      b.art = Art::ThemaSchreiben;
      b.text = rest;
    }
    return b;
  }

  if (*s == '?') {
    char* r = s + 1;
    while (*r == '?' || leer(*r)) ++r;
    ohne_satzzeichen(r);
    klein_utf8(r);
    b.art = *r ? Art::Hilfe : Art::Lage;
    b.name = r;
    return b;
  }

  // Befehlswort; ohne Befehl, aber mit @-Namen im Text: Mail an diese (Konzept §14, "jedes @ ist Empfaenger")
  char kopie[256];
  bool mit_at = false;
  {
    Befehl probe;
    mit_at = empf_im_text(probe, s) && strlen(s) < sizeof kopie;
  }
  if (mit_at) memcpy(kopie, s, strlen(s) + 1);
  b = wortbefehl(s);
  if (b.art == Art::Unbekannt && mit_at) {
    memcpy(s, kopie, strlen(kopie) + 1);  // wortbefehl hat Trennstellen gesetzt
    b = Befehl{};
    b.art = Art::Mail;
    b.text = s;
    empf_im_text(b, s);
  }
  return b;
}

namespace {

Befehl wortbefehl(char* s) {
  Befehl b;
  char* rest = s;
  char* w = wort(&rest);
  ohne_satzzeichen(w);
  if (!*w) {  // nur Satzzeichen
    b.art = Art::Unbekannt;
    return b;
  }
  if (ziffern(w) && !*rest) {
    b.art = Art::MailLesen;
    b.nr = zahl(w);
    return b;
  }
  klein_utf8(w);

  if (eines(w, kMail)) {
    if (!*rest) {
      b.art = Art::MailListe;
    } else if (uint32_t v = vor(rest)) {
      b.art = Art::MailListe;
      b.alle = true;
      b.vor = v;
    } else {
      char* a = wort(&rest);
      ohne_satzzeichen(a);
      klein_utf8(a);
      if (eines(a, kAlle)) {
        b.art = Art::MailListe;
        b.alle = true;
        if (uint32_t v2 = vor(rest)) b.vor = v2;
      } else if (ziffern(a)) {
        b.art = Art::MailLesen;
        b.nr = zahl(a);
      } else {
        b.art = Art::Unbekannt;
      }
    }
    return b;
  }
  if (eines(w, kLies)) {
    b.art = Art::MailLesen;
    b.nr = zahl_wort(wort(&rest));
    return b;
  }
  if (eines(w, kAntw)) {
    if (*rest == '#') {
      b.art = Art::ThemaAntwort;
      b.name = thema(&rest);
      b.nr = zahl_wort(wort(&rest));
    } else {
      b.art = Art::MailAntwort;
      b.nr = zahl_wort(wort(&rest));
    }
    b.text = rest;
    return b;
  }
  if (eines(w, kLoesch)) {
    if (*rest == '#') {
      b.art = Art::ThemaLoeschen;
      b.name = thema(&rest);
    } else {
      b.art = Art::MailLoeschen;
    }
    b.nr = zahl_wort(wort(&rest));
    return b;
  }
  if (eines(w, kThemen) && !*rest) {
    b.art = Art::ThemenListe;
    return b;
  }
  if (eines(w, kHilfe)) {
    ohne_satzzeichen(rest);
    klein_utf8(rest);
    b.art = *rest ? Art::Hilfe : Art::Lage;
    b.name = rest;
    return b;
  }
  if (!strcmp(w, "still") || !strcmp(w, "quiet") || !strcmp(w, "leise")) {
    b.art = Art::Still;
    return b;
  }
  if (!strcmp(w, "laut") || !strcmp(w, "loud")) {
    b.art = Art::Laut;
    return b;
  }
  if (!strcmp(w, "info")) {
    b.art = Art::Info;
    return b;
  }
  if (!strcmp(w, "sprache") || !strcmp(w, "language") || !strcmp(w, "lang")) {
    ohne_satzzeichen(rest);
    klein_utf8(rest);
    b.art = Art::Sprache;
    b.name = rest;
    return b;
  }
  if (!strcmp(w, "regeln") || !strcmp(w, "rules")) {
    b.art = Art::Regeln;
    return b;
  }
  if (!strcmp(w, "datenschutz") || !strcmp(w, "privacy")) {
    b.art = Art::Datenschutz;
    return b;
  }
  if (!strcmp(w, "ping")) {
    b.art = Art::Ping;
    return b;
  }
  if (!strcmp(w, "nah") || !strcmp(w, "near")) {
    b.art = Art::Nah;
    return b;
  }
  if (!strcmp(w, "unsichtbar") || !strcmp(w, "invisible")) {
    b.art = Art::Unsichtbar;
    return b;
  }
  if (!strcmp(w, "sichtbar") || !strcmp(w, "visible")) {
    b.art = Art::Sichtbar;
    return b;
  }
  // Uebersetzer (Konzept bcon-mail §16/§17): Kennung als naechstes Wort, Gross/Klein bleibt (prueft verbinden.h)
  if (!strcmp(w, "verbinde") || !strcmp(w, "verbinden") || !strcmp(w, "link")) {
    ohne_satzzeichen(rest);
    b.art = Art::Verbinde;
    b.name = wort(&rest);
    return b;
  }
  if (!strcmp(w, "trenne") || !strcmp(w, "trennen") || !strcmp(w, "unlink")) {
    b.art = Art::Trenne;
    return b;
  }
  if (!strcmp(w, "koppeln") || !strcmp(w, "koppel") || !strcmp(w, "pair")) {
    ohne_satzzeichen(rest);
    b.art = Art::Koppeln;
    b.name = wort(&rest);
    return b;
  }
  b.art = Art::Unbekannt;
  return b;
}

}  // namespace

unsigned abstand(const char* a, const char* b, unsigned max) {
  size_t na = strlen(a), nb = strlen(b);
  if (na > 31 || nb > 31) return max + 1;
  if ((na > nb ? na - nb : nb - na) > max) return max + 1;
  unsigned prev[32], cur[32];
  for (size_t j = 0; j <= nb; ++j) prev[j] = static_cast<unsigned>(j);
  for (size_t i = 1; i <= na; ++i) {
    cur[0] = static_cast<unsigned>(i);
    unsigned zeilen_min = cur[0];
    for (size_t j = 1; j <= nb; ++j) {
      unsigned k = klein(a[i - 1]) == klein(b[j - 1]) ? 0 : 1;
      unsigned v = prev[j - 1] + k;
      if (prev[j] + 1 < v) v = prev[j] + 1;
      if (cur[j - 1] + 1 < v) v = cur[j - 1] + 1;
      cur[j] = v;
      if (v < zeilen_min) zeilen_min = v;
    }
    if (zeilen_min > max) return max + 1;
    memcpy(prev, cur, sizeof(unsigned) * (nb + 1));
  }
  return prev[nb] > max ? max + 1 : prev[nb];
}

const char* art_name(Art a) {
  static const char* const k[] = {"Leer",         "Mail",          "MailListe",    "MailLesen",   "MailAntwort",
                                  "MailLoeschen", "ThemenListe",   "ThemaNeueste", "ThemaLesen",  "ThemaSchreiben",
                                  "ThemaAntwort", "ThemaLoeschen", "Lage",
                                  "Hilfe",        "Still",         "Laut",         "Info",        "Sprache",
                                  "Regeln",       "Datenschutz",   "Ping",         "Betreiber",   "Unbekannt",
                                  "Wer",          "Gesehen",       "Nah",          "Unsichtbar",  "Sichtbar",
                                  "Verbinde",     "Trenne",        "Koppeln"};
  size_t i = static_cast<size_t>(a);
  return i < sizeof k / sizeof k[0] ? k[i] : "?";
}

}  // namespace dm
}  // namespace bcon
