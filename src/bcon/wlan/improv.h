// bcon_core/improv: Improv Wi-Fi ueber die serielle Konsole (USB), Apache-2.0.
// Spezifikation: https://www.improv-wifi.com/serial/ ; Pruefsumme und Zeilenende wie die Referenz (ESPHome):
//   Paket = "IMPROV" | Version 1 | Typ | Laenge | Daten | Pruefsumme (Summe aller Bytes davor, mod 256) | '\n'
// Typen: 1 aktueller Zustand, 2 Fehler, 3 RPC-Befehl (Client -> Geraet), 4 RPC-Ergebnis (Geraet -> Client).
// Damit kann ein Browser (ESP Web Tools, improv-wifi.com) oder der bcon-Flasher nach dem Flashen ueber das
// USB-Kabel das WLAN eintragen: das Passwort geht nicht durch die Luft, und nur wer das Geraet am Kabel hat,
// kann es setzen.
//
// Dieser Teil ist portabel (kein Arduino): Zerleger und Kodierer, nativ getestet. Das Projekt verbindet ihn mit
// Konsole, WLAN und Einstellungen (Rueckrufe in ImprovGeraet).
#pragma once
#include <stddef.h>
#include <stdint.h>

namespace bcon {
namespace improv {

constexpr uint8_t kVersion = 1;
enum Typ : uint8_t { kZustand = 1, kFehler = 2, kRpc = 3, kErgebnis = 4 };
enum Zustand : uint8_t { kGestoppt = 0, kBereit = 2, kVerbindet = 3, kVerbunden = 4 };
enum Fehler : uint8_t {
  kKeinFehler = 0,
  kUngueltig = 1,
  kUnbekannt = 2,
  kKeineVerbindung = 3,
  kHostname = 5,
  kSonstiger = 0xFF
};
enum Befehl : uint8_t {
  kWlanSetzen = 1,
  kZustandHolen = 2,
  kGeraeteInfo = 3,
  kWlanListe = 4,
  kHostnameBef = 5,
  kGeraeteName = 6,
  kNetzZustand = 7
};

constexpr size_t kMaxDaten = 255;
constexpr size_t kMaxPaket = 6 + 3 + kMaxDaten + 2;  // Kopf, Daten, Pruefsumme, '\n'

// Zerlegt den Byte-Strom der Konsole. Jedes Byte zuerst hier hinein: true = gehoert zu einem Improv-Paket
// (nicht an die Textkonsole weitergeben). Bricht ein angefangenes "IMPROV" ab, gibt zurueckgehaltene() die
// geschluckten Bytes zurueck, damit die Textkonsole nichts verliert.
class Zerleger {
 public:
  // Ergebnis von byte(): 0 = gehoert nicht dazu, 1 = verbraucht (Paket noch nicht fertig),
  // 2 = Paket fertig und gueltig (typ()/daten()/laenge()), 3 = Paket fertig, aber Pruefsumme/Version falsch.
  int byte(uint8_t b);
  uint8_t typ() const { return buf_[7]; }
  const uint8_t* daten() const { return buf_ + 9; }
  uint8_t laenge() const { return buf_[8]; }
  // Bytes, die als moeglicher Paketanfang zurueckgehalten und dann verworfen wurden (fuer die Textkonsole).
  size_t zurueckgehaltene(const uint8_t*& p) const {
    p = halt_;
    return halt_n_;
  }
  void reset() { n_ = 0; }

 private:
  uint8_t buf_[6 + 3 + kMaxDaten + 1];
  size_t n_ = 0;
  uint8_t halt_[6];
  size_t halt_n_ = 0;
};

// Paket kodieren: liefert die Laenge (inkl. Pruefsumme und '\n') oder 0, wenn cap nicht reicht.
size_t paket(uint8_t typ, const uint8_t* daten, size_t n, uint8_t* out, size_t cap);
// RPC-Ergebnis: Befehl, Gesamtlaenge, dann je Text Laengenbyte + Bytes. Liefert Paketlaenge oder 0.
size_t ergebnis(uint8_t befehl, const char* const* texte, size_t anzahl, uint8_t* out, size_t cap);

// RPC "WLAN setzen" zerlegen (Daten eines kRpc-Pakets). false bei falschem Aufbau. ssid/pass nullterminiert.
bool wlan_lesen(const uint8_t* d, size_t n, char* ssid, size_t ssid_cap, char* pass, size_t pass_cap);

// Geraeteseite: Ablauf nach Spezifikation. Das Projekt liefert die Rueckrufe; senden() schreibt Bytes auf
// dieselbe serielle Verbindung. Nicht blockierend: loop() regelmaessig aufrufen (Zeitablauf der Verbindung).
struct Rueckrufe {
  void (*senden)(const uint8_t* p, size_t n) = nullptr;
  // Zugang uebernehmen und Verbindung beginnen (true = Versuch laeuft). Speichern erst nach Erfolg (verbunden()).
  bool (*wlan_beginnen)(const char* ssid, const char* pass) = nullptr;
  // Laufender Versuch: 1 = verbunden, 0 = noch nicht, -1 = gescheitert.
  int (*wlan_stand)() = nullptr;
  // Nach Erfolg: Zugang dauerhaft speichern (true = gespeichert).
  bool (*wlan_speichern)(const char* ssid, const char* pass) = nullptr;
  // Bei Abbruch/Zeitablauf: vorherigen Zustand wiederherstellen.
  void (*wlan_zurueck)() = nullptr;
  bool (*ist_verbunden)() = nullptr;     // schon im WLAN (fuer "Zustand holen")
  // URL der Weboberflaeche (leer = keine), z. B. "http://192.0.2.119/"
  void (*url)(char* out, size_t cap) = nullptr;
  // Geraeteinfo: Firmware, Version, Chip, Geraetename
  const char* firmware = "bcon";
  const char* version = "";
  const char* chip = "ESP32-C3";
  const char* (*name)() = nullptr;
  // WLAN-Liste: n Netze liefern (ssid, rssi, mit Passwort); i < anzahl. Darf blockieren (Suche).
  int (*liste)() = nullptr;
  bool (*listeneintrag)(int i, char* ssid, size_t cap, int* rssi, bool* auth) = nullptr;
  uint32_t (*millis)() = nullptr;
  uint32_t zeitlimit_ms = 30000;         // Verbindungsversuch
};

// NICHT MEHRFACH AUFRUFBAR (03.12.2026): sende_ergebnis() nutzt einen statischen Paketpuffer – ein Objekt,
// ein Task (die serielle Konsole).
class Geraet {
 public:
  void begin(const Rueckrufe& r) { r_ = r; }
  // Ein Byte von der Konsole: true = gehoerte zu Improv (nicht an die Textkonsole).
  bool byte(uint8_t b);
  void loop();
  Zustand zustand() const { return zustand_; }
  // Fuer die Textkonsole: bei Abbruch eines vermeintlichen Paketanfangs die Bytes zurueckholen.
  const Zerleger& zerleger() const { return z_; }

 private:
  void sende_zustand(Zustand s);
  void sende_fehler(Fehler f);
  void sende_ergebnis(uint8_t befehl, const char* const* t, size_t n);
  void rpc(const uint8_t* d, size_t n);
  Rueckrufe r_;
  Zerleger z_;
  Zustand zustand_ = kBereit;
  bool versuch_ = false;
  uint32_t start_ = 0;
  char ssid_[33] = "", pass_[65] = "";
};

}  // namespace improv
}  // namespace bcon
