// bcon_core/webui: Web-Oberflaeche fuer bcon-Geraete, Protokollkern (Apache-2.0), 15.10.2026. Portabel.
// Die Seite (webui_seite.h, geraeteunabhaengig) spricht ueber EINE WebSocket-Verbindung kleine JSON-Nachrichten;
// nach dem Anmelden gilt die Verbindung als Sitzung (keine Cookies, keine Formulare). Das Geraet liefert nur
// Zustand und Einstellungen als JSON-Listen und nimmt Aenderungen an (Rueckrufe in Geraet).
//
// Nachrichten (Seite -> Geraet, Feld "t"):
//   hallo                     -> info {name, pw (gesetzt?), erst (Sekunden im Erstfenster), lokal, sicher, an}
//   anmelden {pw}             -> anmelden {ok, warte?, text?}
//   erstpw {pw}               -> erstpw {ok, text}   nur ohne Passwort, im Erstfenster, nur aus dem Heimnetz
//   zustand                   -> zustand {f:[[Name,Wert],...]}   aus dem Heimnetz oder angemeldet
//   einst                     -> einst {f:[{k,n,typ,v,w?,h?},...]} angemeldet
//   setzen {k,v}              -> setzen {k, ok, text}             angemeldet
//   pwneu {alt,neu}           -> pwneu {ok, text}                 angemeldet
//   abmelden                  -> info
//   kons {b}                  -> kons {ok, text}                  angemeldet; fester Befehlssatz des Geraets
//   proto {ab}                -> proto {ab, bis, text}            angemeldet; Protokollzeilen ab Nummer ab
// OP-Anmeldung per Signatur (18.10.2026, op_anmeldung.h): info enthaelt zusaetzlich "op" (OP-Schluessel vorhanden)
// und "nonce" (64 hex, Einmal-Zahl dieser Sitzung; nach jedem Versuch neu).
//   anmelden {pk, sig}        -> anmelden {ok, ...}   sig = BIP-340 ueber op::nachricht(nonce, "anmelden"), pk in der Liste
//   erstop {pk, sig}          -> erstop {ok, text}    erster OP-Schluessel: nur aus dem Heimnetz, im Erstfenster, nur wenn
//                                                     weder Passwort noch OP-Schluessel gesetzt; sig ueber Zweck "erstop"
//   opliste                   -> opliste {ops:[hex]}  angemeldet
//   opneu {pk} / opweg {pk}   -> {ok, text}           angemeldet; hoechstens op::kMax; der letzte Zugang bleibt
// Geraeteeigene Nachrichten OHNE Anmeldung (18.10.2026): Geraet::frei bekommt jede sonst unbekannte Nachricht vor
// der Anmeldepruefung und prueft selbst (z. B. Funknoten "verbinden" mit Signatur). Antwort {t, ok, text}.
// Regeln: Anmelden ueber Klartext (ws://) nur aus dem Heimnetz (netz::lokal), ueber wss:// von ueberall.
// Fehlversuche bremsen alle Verbindungen gemeinsam: ab dem 3. Fehler 5 s, dann doppelt, hoechstens 300 s.
#pragma once
#include <stddef.h>
#include <stdint.h>

#include "../krypto/passwort.h"
#include "op_anmeldung.h"

namespace bcon {
namespace webui {

// Kleiner JSON-Schreiber fuer die Rueckrufe des Geraets. ok wird false, wenn der Platz nicht reicht.
struct Aus {
  char* p;
  char* e;
  bool ok = true;
  Aus(char* buf, size_t cap) : p(buf), e(buf + (cap ? cap - 1 : 0)) {
    if (cap) *p = 0;
  }
  void roh(const char* s);
  void str(const char* s);  // mit Anfuehrungszeichen und Escapes
  void zahl(long v);
  // Bequem: ["Name","Wert"] fuer Zustandslisten (mit Komma davor, ausser beim ersten Eintrag)
  void paar(const char* name, const char* wert);
  bool erstes = true;
  void komma();
};

struct Geraet {
  void* ctx = nullptr;
  const char* name = "bcon";
  // Liste ohne eckige Klammern schreiben (Kern setzt [ ] drum), z. B. mit a.paar("Laufzeit","3 h").
  void (*zustand)(void* ctx, Aus& a) = nullptr;
  // Einstellungsfelder ohne eckige Klammern: {"k":"welt","n":"Weltmodus","typ":"wahl","v":"an","w":["an","aus"]}
  // typ: wahl (w = Werte), text, zahl, schalter ("an"/"aus"), knopf (v = Beschriftung). h = Hilfetext.
  void (*einstellungen)(void* ctx, Aus& a) = nullptr;
  // Aenderung uebernehmen. text: kurze Rueckmeldung fuer die Seite.
  bool (*setzen)(void* ctx, const char* k, const char* v, char* text, size_t cap) = nullptr;
  bool (*hash_laden)(void* ctx, passwort::Hash& h) = nullptr;
  bool (*hash_speichern)(void* ctx, const passwort::Hash& h) = nullptr;
  void (*zufall)(uint8_t* p, size_t n) = nullptr;
  // Fernkonsole (16.10.2026): Befehl ausfuehren und genau EINEN String mit a.str(text) schreiben. false = Fehler
  // (Text erklaert ihn). Nur feste Befehle des Geraets, kein nachgeladener Code (das bleibt signierten Skripten).
  bool (*konsole)(void* ctx, const char* befehl, Aus& a) = nullptr;
  // Protokoll ab Zeilennummer ab: Felder schreiben "ab":n,"bis":m,"text":"..." (bis = naechste Nummer zum Abholen).
  void (*protokoll)(void* ctx, uint32_t ab, Aus& a) = nullptr;
  // OP-Schluessel (18.10.2026). Ohne diese Rueckrufe ist die Anmeldung per Signatur aus.
  bool (*ops_laden)(void* ctx, op::Liste& l) = nullptr;
  bool (*ops_speichern)(void* ctx, const op::Liste& l) = nullptr;
  // Nachricht ohne Anmeldung (Typ t, ganzes JSON p/n). -1 = nicht meine (weiter wie bisher), 0 = abgelehnt,
  // 1 = erledigt; text: Rueckmeldung. Das Geraet muss selbst pruefen (Signatur o. Ae.), der Kern bremst nicht.
  int (*frei)(void* ctx, const char* t, const char* p, size_t n, char* text, size_t cap) = nullptr;
  uint32_t erstfenster_ms = 600000;  // erstes Passwort nur so lange nach dem Start
  uint32_t runden = passwort::kRunden;
};

constexpr int kMaxSitzungen = 12;

class Kern {
 public:
  void begin(const Geraet& g, uint32_t jetzt_ms);
  void offen(int id, bool lokal, bool sicher);
  void zu(int id);
  // Bearbeitet eine Nachricht; schreibt die Antwort nach out (Laenge zurueck, 0 = keine Antwort).
  size_t nachricht(int id, const char* p, size_t n, uint32_t jetzt_ms, char* out, size_t cap);
  bool angemeldet(int id) const;
  uint32_t fehlversuche() const { return fehl_; }

 private:
  struct Sitzung {
    int id = -1;
    bool lokal = false, sicher = false, an = false;
    bool nonce_ok = false;
    uint8_t nonce[op::kNonce] = {};
  };
  void neue_nonce(Sitzung& s);
  bool ops_an() const { return g_.ops_laden && g_.ops_speichern; }
  Sitzung* finden(int id);
  const Sitzung* finden(int id) const;
  void info(const Sitzung& s, uint32_t jetzt, Aus& a);
  uint32_t erst_rest(uint32_t jetzt) const;
  bool bremse(uint32_t jetzt, Aus& a, const char* t);
  void fehlschlag(uint32_t jetzt);

  Geraet g_;
  passwort::Hash h_;
  op::Liste ops_;
  uint32_t start_ = 0, sperre_bis_ = 0, fehl_ = 0;
  Sitzung s_[kMaxSitzungen];
};

}  // namespace webui
}  // namespace bcon
