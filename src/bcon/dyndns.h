// bcon_core/dyndns: Dynamic-DNS-Client fuer alle ESP32 (Apache-2.0), 15.10.2026.
// Funktion nach dem Vorbild des No-IP DUC 3.3 (Apache-2.0; nur das Verhalten uebernommen, kein Code):
// eigene Adressen feststellen -> bei Aenderung beim Dienst melden -> Antwort auswerten -> bei dauerhaften Fehlern
// (falsche Anmeldung, Name unbekannt, Sperre) nicht weiter melden, bei Stoerungen mit wachsender Wartezeit.
// Dienste: deSEC (dedyn.io, empfohlen), No-IP, DuckDNS, dynv6 und ein eigener dyndns2-Server.
// Portabler Teil hier (am PC getestet): Anfrage bauen, Antwort lesen, Planer. Geraeteteil (esp_tls mit
// Zertifikatsbuendel, eigener Task) unter ESP_PLATFORM - laeuft auf C3, S3, C6, klassischem ESP32.
#pragma once
#include <stddef.h>
#include <stdint.h>

namespace bcon {
namespace dyndns {

enum class Dienst : uint8_t { Desec, NoIp, DuckDns, Dynv6, Eigen };

// Zugangsdaten kommen vom Projekt (Einstellungen); dieser Baustein speichert nichts dauerhaft.
struct Zugang {
  Dienst dienst = Dienst::Desec;
  char name[64] = "";      // voller Name, z. B. "bcon-xyz.dedyn.io" (DuckDNS: nur "bcon-xyz")
  char benutzer[64] = "";  // No-IP/eigener Server: Benutzer; deSEC: leer (= name); DuckDNS/dynv6: leer
  char geheim[96] = "";    // Passwort bzw. Token
  char url[96] = "";       // nur Dienst::Eigen: z. B. "https://dyn.example.org/nic/update"
};

// Zu meldende Adressen. Leer = nicht melden. v4 = "auto": der Dienst nimmt die Absenderadresse der Anfrage
// (praktisch hinter einer FRITZ!Box, deren oeffentliche IPv4 das Geraet selbst nicht kennt).
struct Adressen {
  char v4[16] = "";
  char v6[46] = "";
  bool gleich(const Adressen& o) const;
};

struct Anfrage {
  bool tls = true;
  char host[64] = "";
  uint16_t port = 443;
  char ziel[384] = "";  // Pfad mit Query
  char auth[200] = "";  // Wert fuer "Authorization:" oder leer
};

// false: Zugang unvollstaendig/ungueltig (Name mit unerlaubten Zeichen, Adresse ungueltig, kein Ziel)
bool anfrage_bauen(const Zugang& z, const Adressen& a, Anfrage& q);

enum class Ergebnis : uint8_t {
  Geaendert,        // good / OK / addresses updated
  Unveraendert,     // nochg / addresses unchanged
  AnmeldungFalsch,  // badauth, 401  -> dauerhaft
  NameUnbekannt,    // nohost, notfqdn, numhost, 404 -> dauerhaft
  Gesperrt,         // abuse, badagent, !donator, 403 -> dauerhaft
  Stoerung,         // 911, dnserr, 5xx, 429
  Unbekannt,        // unbekannte Antwort
  Verbindung,       // keine Verbindung/TLS-Fehler (vom Geraeteteil gesetzt)
};

Ergebnis antwort_lesen(Dienst d, int http_status, const char* rumpf);
bool dauerhaft(Ergebnis e);
const char* text(Ergebnis e);

// Planer: wann wird gemeldet? Bei geaenderter Adresse, nach Fehlern mit Wartezeit (wie No-IP DUC:
// +0, +5 min, +10 min, +1 h, dann +1 Tag), und als Auffrischung (bei v4 "auto" oefter, weil das Geraet die
// Aenderung nicht selbst sieht). Nach einem dauerhaften Fehler nie wieder, bis zuruecksetzen().
class Planer {
 public:
  explicit Planer(uint32_t pruef_s = 300, uint32_t auffrischen_s = 86400, uint32_t auto_auffrischen_s = 1800)
      : pruef_(pruef_s), auffr_(auffrischen_s), auto_auffr_(auto_auffrischen_s) {}
  bool faellig(uint32_t jetzt_s, const Adressen& aktuell) const;
  void ergebnis(uint32_t jetzt_s, Ergebnis e, const Adressen& gemeldet);
  void zuruecksetzen();
  bool gestoppt() const { return gestoppt_; }
  Ergebnis letztes() const { return letztes_; }
  uint8_t versuche() const { return versuch_; }
  const Adressen& gemeldet() const { return gemeldet_; }

 private:
  uint32_t pruef_, auffr_, auto_auffr_;
  Adressen gemeldet_;
  bool je_gemeldet_ = false;
  uint32_t zuletzt_ok_ = 0, naechster_ = 0;
  uint8_t versuch_ = 0;
  bool gestoppt_ = false;
  Ergebnis letztes_ = Ergebnis::Unbekannt;
};

#ifdef ESP_PLATFORM
struct Konfig {
  void* ctx = nullptr;
  // Zugang holen (aus den Einstellungen). false = kein Dienst eingerichtet.
  bool (*zugang)(void* ctx, Zugang& z) = nullptr;
  // Adressen feststellen. nullptr = Standard: v4 "auto", v6 = globale IPv6 der WLAN-Schnittstelle.
  void (*adressen)(void* ctx, Adressen& a) = nullptr;
  // Meldung fuer Log/Status (optional)
  void (*meldung)(void* ctx, Ergebnis e, const Adressen& a) = nullptr;
  uint32_t pruef_s = 300;   // wie No-IP DUC; minimal 120
  uint32_t task_stapel = 6144;
};
bool start(const Konfig& k);
void neu_versuchen();  // nach geaenderten Zugangsdaten: Sperre aufheben, gleich pruefen
// Oeffentliche IPv4 erfragen (HTTPS, deSEC checkipv4.dedyn.io, ohne Anmeldung). Blockiert bis 10 s.
bool oeffentliche_v4(char out[16]);
struct Stand {
  bool an = false, gestoppt = false;
  Ergebnis letztes = Ergebnis::Unbekannt;
  uint8_t versuche = 0;
  uint32_t meldungen = 0;
  Adressen gemeldet;
};
Stand stand();
#endif

}  // namespace dyndns
}  // namespace bcon
