// bcon_core/captive: Captive-Portal-Weiche, klein und unabhaengig vom Webserver (Apache-2.0).
// Wissen aus der b:con-box (box_web.cpp, Nutzer-Idee 09.06.): Jedes Geraet bekommt beim ERSTEN Kontakt das
// Portal-Pop-up (niederschwellig, geraeteunabhaengig, ohne User-Agent-Raten). Ein paar Sekunden spaeter meldet
// die Box auf die Pruefadressen "alles ok" im Format des jeweiligen Betriebssystems -> das OS erkennt kein
// Captive mehr, trennt NICHT, und die WLAN-Verbindung zum AP bleibt (E-Reader, b:con-board, MQTT-Geraete).
// Pruefadressen: /generate_204, /gen_204 (Android/Chrome), /hotspot-detect.html, /library/test/success.html
// (Apple), /connecttest.txt, /ncsi.txt (Windows), /success.txt (Firefox).
// Fremder Host (DNS leitet alles auf die AP-IP um) -> im Fenster Umleitung aufs Portal, danach 204.
// Zusatz: /.well-known/captive-portal nach RFC 8908 (eigentlich nur ueber HTTPS gedacht; hier Bonus) und
// DHCP-Option 114 (RFC 8910, Portal-URL schon bei der Adressvergabe), siehe Geraete-Teil.
//
// Portabler Teil (kein Arduino): entscheide() + Fenster, nativ getestet. Das Projekt haengt ihn in seinen
// Webserver (onNotFound und die Pruefadressen) und schickt die Antwort selbst:
//   auto a = captive::entscheide(url, host, "192.168.4.1", nullptr, client_ip, millis(), fenster);
//   kPortal -> 302 auf die Portal-URL; kErfolg -> a.code/a.typ/a.text; kApi -> rfc8908(); kNormal -> eigene Seite.
#pragma once
#include <stddef.h>
#include <stdint.h>

namespace bcon {
namespace captive {

constexpr uint32_t kFensterStandard = 8000;  // ms, wie die Box (CAPTIVE_PORTAL_WINDOW)
constexpr size_t kMaxClients = 16;            // gemerkte Client-IPs (Ringpuffer; Box: 10)
constexpr const char* kApiPfad = "/.well-known/captive-portal";
constexpr const char* kApiTyp = "application/captive+json";

enum class Art : uint8_t {
  kNormal,  // gehoert der eigenen Webseite
  kPortal,  // 302 auf die Portal-URL (die kennt das Projekt)
  kErfolg,  // "alles ok" fuer das OS: code/typ/text senden
  kApi      // RFC-8908-JSON (rfc8908(), Content-Type kApiTyp); captive sagt, ob noch im Fenster
};

struct Antwort {
  Art art = Art::kNormal;
  int code = 0;              // 302, 204 oder 200
  const char* typ = "";      // Content-Type (kErfolg/kApi)
  const char* text = "";     // Rumpf (kErfolg); 204 = leer
  bool captive = false;      // nur kApi
};

// Zeitfenster je Client-IP: in den ersten dauer_ms nach dem ersten Kontakt Portal, danach "alles ok".
// Feste Groesse; ist die Tabelle voll, wird der aelteste Eintrag ueberschrieben (der Client bekommt dann
// beim naechsten Kontakt noch einmal das Pop-up - harmlos).
class Fenster {
 public:
  explicit Fenster(uint32_t dauer_ms = kFensterStandard) : dauer_(dauer_ms) {}
  // true = Portal zeigen. Neuer Client wird gemerkt (erster Kontakt = jetzt).
  bool portal(uint32_t ip, uint32_t jetzt_ms);
  // Nur nachsehen, ohne zu merken: true = bekannt und noch im Fenster.
  bool im_fenster(uint32_t ip, uint32_t jetzt_ms) const;
  void dauer(uint32_t ms) { dauer_ = ms; }
  uint32_t dauer() const { return dauer_; }
  size_t anzahl() const { return n_; }
  void leeren() { n_ = schreib_ = 0; }

 private:
  struct Eintrag {
    uint32_t ip;
    uint32_t erst_ms;
  };
  int finden(uint32_t ip) const;
  Eintrag e_[kMaxClients];
  size_t n_ = 0, schreib_ = 0;
  uint32_t dauer_;
};

// Ist pfad (ohne Query) eine bekannte Pruefadresse? Liefert dann die "alles ok"-Antwort (art = kErfolg).
bool pruefadresse(const char* pfad, Antwort* ok = nullptr);

// Die Weiche. pfad = URL-Pfad (Query "?..." wird ignoriert), host = Host-Header (nullptr/"" = keiner),
// eigen_ip = eigene Adresse als Text ("192.168.4.1"), eigen_name = optionaler Name ("bcon.local", nullptr = keiner).
// Host mit Port ("192.168.4.1:80") gilt als eigener Host; Namen ohne Gross/Klein-Unterschied.
Antwort entscheide(const char* pfad, const char* host, const char* eigen_ip, const char* eigen_name,
                   uint32_t client_ip, uint32_t jetzt_ms, Fenster& f);

// RFC 8908: {"captive":true,"user-portal-url":"http://192.168.4.1/"} (ohne URL, wenn url leer).
// Liefert die Laenge oder 0 (Puffer zu klein oder URL mit '"' bzw. '\\' oder Steuerzeichen).
size_t rfc8908(const char* url, bool captive, char* out, size_t cap);

#ifdef ESP_PLATFORM
// ---- Geraete-Teil ----
// DNS-Umleitung: jede Anfrage (Port 53, "*") bekommt ip (die AP-Adresse). Arduino-DNSServer (AsyncUDP).
bool dns_start(const uint8_t ip[4]);
void dns_stop();
void dns_loop();   // beim AsyncUDP-DNSServer ohne Wirkung; fuer aeltere Kerne trotzdem im loop aufrufen
bool dns_aktiv();
// DHCP-Option 114 (RFC 8910) am AP setzen: Portal-URL schon bei der Adressvergabe (Android 11+, iOS 14+).
// Nach ap_start() aufrufen; der DHCP-Server wird dafuer kurz gestoppt und wieder gestartet. Die URL wird
// kopiert (hoechstens 127 Zeichen) und bleibt gesetzt, bis das AP-Netif neu angelegt wird (Entfernen bietet
// ESP-IDF nicht an). false = nicht verfuegbar, URL leer/zu lang oder Fehler. Verfuegbar ab ESP-IDF 5.x (ESP_NETIF_CAPTIVEPORTAL_URI); sonst immer false.
bool dhcp_portal_url(const char* url);
#endif

}  // namespace captive
}  // namespace bcon
