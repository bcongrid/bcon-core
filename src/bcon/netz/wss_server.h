// bcon_core/wss_server: schlanker wss://- und ws://-Server direkt auf mbedTLS/lwIP (Geraeteteil, Apache-2.0), 15.10.2026.
// Ersetzt die fremde Bibliothek esp32_https_server, die auf dem Funknoten bei abgebrochenen Verbindungen
// abstuerzte. Grundsaetze:
//   - eigener Task, alle Sockets nicht blockierend; ein haengender Client haelt niemanden auf
//   - jede Verbindung hat genau einen Zustand (TLS-Handshake -> HTTP-Kopf -> WebSocket -> zu) mit Zeitlimit
//   - Schliessen geschieht an genau EINER Stelle (zu()), Rueckrufe sehen nie eine halb geschlossene Verbindung
//   - volle Tabelle oder zu wenig Speicher: sofort annehmen und schliessen statt warten lassen
//   - erlaubte Herkunft (Origin) fuer WebSocket pruefbar; einfache HTTP-Antworten (z. B. Dateien der App)
// Rueckrufe laufen im Server-Task. senden()/schliessen() duerfen auch aus anderen Tasks gerufen werden.
#pragma once
#include <stddef.h>
#include <stdint.h>

#include "ws.h"

namespace bcon {
namespace wss {

struct HttpAntwort {
  int status = 404;
  const char* typ = "text/plain; charset=utf-8";
  const uint8_t* daten = nullptr;
  size_t laenge = 0;
  const char* zusatz = nullptr;  // weitere Kopfzeilen, je mit "\r\n" abgeschlossen (z. B. Content-Encoding)
};

struct Konfig {
  // Zertifikat und Schluessel: PEM (mit abschliessender Null, Laenge inkl. Null) oder DER.
  // Ohne Zertifikat (nullptr) kein TLS-Port - dann nur port_http.
  const uint8_t* zert = nullptr;
  size_t zert_n = 0;
  const uint8_t* schluessel = nullptr;
  size_t schluessel_n = 0;
  uint16_t port = 443;
  // Zusaetzlicher Klartext-Port (0 = aus), gleiche Rueckrufe: Web-Oberflaeche im Heimnetz, ACME-HTTP-01-Pruefung.
  // Ob eine Verbindung verschluesselt ist, sagt sicher(id).
  uint16_t port_http = 0;
  int max_verbindungen = 6;          // hoechstens kMax
  size_t puffer = 4096;              // Empfangspuffer je Verbindung (groesste Nachricht + Kopf)
  bool puffer_psram = true;          // Puffer bevorzugt im PSRAM (falls vorhanden)
  uint32_t handshake_ms = 8000;      // TLS-Handshake + HTTP-Kopf
  uint32_t ruhe_ms = 300000;         // WebSocket ohne Verkehr -> zu (die App schickt Pings)
  size_t reserve_intern = 40000;     // neue Verbindung nur, wenn intern so viel frei ist
  // Verbindungen von aussen (nicht netz::lokal): hoechstens so viele gleichzeitig (0 = keine eigene Grenze), damit
  // Scanner nicht alle Plaetze belegen, und hoechstens fremd_je_min neue je Absendernetz und Minute (0 = aus,
  // bcon/fremdbremse.h).
  int fremd_plaetze = 0;
  uint8_t fremd_je_min = 0;
  const char* const* herkunft = nullptr;  // erlaubte Origins fuer WebSocket, nullptr-terminiert; nullptr = alle
  // true: zusaetzlich die eigene Seite (Origin == http(s)://Host) und Werkzeuge ohne Origin erlauben, alles andere
  // ablehnen - Pflicht, sobald ueber den WebSocket etwas Schuetzenswertes geht (Web-Oberflaeche).
  bool herkunft_eigen = false;
  // Ausgangsring je WebSocket-Verbindung (bcon/netz/ausgang.h), 0 = aus (wie bisher: senden() schreibt blockierend,
  // hoechstens 2 s Stillstand). > 0: senden() legt den ganzen Rahmen ab und kehrt sofort zurueck (false = Ring voll,
  // die Verbindung bleibt offen); der Server-Task schreibt nicht blockierend weiter. Bleibt der Ring laenger als
  // ausgang_frist_ms ohne Fortschritt, wird nur diese Verbindung geschlossen. Belegt im PSRAM, falls vorhanden.
  size_t ausgang = 0;
  uint32_t ausgang_frist_ms = 10000;
  uint32_t task_stapel = 10240;
  int task_kern = 0;
  void* ctx = nullptr;
  void (*offen)(void* ctx, int id) = nullptr;
  void (*nachricht)(void* ctx, int id, const uint8_t* p, size_t n, bool text) = nullptr;
  void (*zu)(void* ctx, int id) = nullptr;
  // Anfrage ohne Upgrade beantworten (z. B. Dateien der App). nullptr oder false -> 404.
  bool (*http)(void* ctx, const ws::Anfrage& a, HttpAntwort& antwort) = nullptr;
};

constexpr int kMax = 12;

struct Stand {
  int offen = 0;        // Verbindungen in irgendeinem Zustand
  int websocket = 0;    // davon im WebSocket-Zustand
  uint32_t gesamt = 0, abgelehnt = 0, zeitlimit = 0, tls_fehler = 0, protokoll_fehler = 0, nachrichten = 0;
  uint32_t fremd = 0;     // angenommene Verbindungen von aussen
  uint32_t gebremst = 0;  // von aussen abgewiesen (Bremse je Netz oder keine freien Fremd-Plaetze)
  uint32_t ring_voll = 0;  // senden() abgewiesen, weil der Ausgangsring voll war
  uint32_t stau = 0;       // Verbindungen geschlossen, weil der Ring zu lange nicht weiterkam
  uint32_t sendefehler = 0;  // Verbindungen geschlossen wegen Sendefehler (Ring)
  int letzter_sendefehler = 0;  // Rueckgabe von lwip_send/mbedtls_ssl_write bzw. errno (Diagnose)
};

#ifdef ESP_PLATFORM
bool start(const Konfig& k);
// Nachricht an eine WebSocket-Verbindung (id aus offen()). false: keine solche Verbindung oder Sendefehler, mit
// Ausgangsring auch: Ring voll (dann spaeter erneut versuchen, siehe frei()).
bool senden(int id, const uint8_t* p, size_t n, bool text);
// Freier Platz im Ausgangsring dieser Verbindung (Bytes fuer Rahmenkopf + Inhalt); ohne Ring SIZE_MAX, ohne
// Verbindung 0.
size_t frei(int id);
// grund: WebSocket-Close-Code (1000 normal, 1002 Protokoll, 1003 falscher Datentyp, 1008 Richtlinie)
void schliessen(int id, uint16_t grund = 1000);
// Neues Zertifikat ohne Neustart (z. B. ACME-Erneuerung). PEM (mit 0, Laenge inkl. 0) oder DER; mbedTLS kopiert,
// die Puffer duerfen danach frei werden. Laufende Verbindungen behalten das alte. Ohne bisheriges Zertifikat
// wird der TLS-Port (Konfig::port) jetzt geoeffnet. false: Zertifikat/Schluessel ungueltig oder der freie Satz
// ist noch vom vorletzten Zertifikat belegt (spaeter erneut versuchen).
bool zert_setzen(const uint8_t* zert, size_t zert_n, const uint8_t* schluessel, size_t schluessel_n);
bool sicher(int id);  // WebSocket-Verbindung ueber TLS?
bool lokal(int id);   // Gegenstelle im Heimnetz (private IPv4, fe80::, ULA, eigenes /64)?
// Pfad der Upgrade-Anfrage (ohne Query, hoechstens 15 Zeichen), z. B. pfad_ist(id, "/b") in offen().
bool pfad_ist(int id, const char* pfad);
// Server-Sperre (rekursiv) von aussen: mehrere Schritte am Stueck, z. B. verschluesseln + senden() in fester
// Reihenfolge (Noise-Zaehler). Rueckrufe laufen schon unter dieser Sperre. Sperrfolge: diese Sperre vor eigenen.
void sperren();
void freigeben();
Stand stand();
#endif

}  // namespace wss
}  // namespace bcon
