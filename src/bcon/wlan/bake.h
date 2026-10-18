// bcon_core/bake: Statusbake im WLAN-Beacon (Vendor-IE), Apache-2.0.
// Spezifikation: ESP-NOW-ALPHA1.0 docs/spec-vendor-ie.md (Entwurf). Jede Station sendet ihren AP-Beacon ohnehin;
// darin steckt ein winziges Statuspaket in einem herstellerspezifischen Informationselement (Element-ID 221).
// Andere Geraete lesen es passiv beim Scannen - ohne Verbindung, ohne dass verbundene Handys rausfliegen
// (anders als beim SSID-Wechsel-Trick). Nur "wer ist da + grober Zustand"; Inhalte bleiben bei ESP-NOW.
//
// IE = DD | Laenge | OUI(3) | vendor_type(1) | Nutzlast
// Nutzlast Version 1 (11 Byte fest + hoechstens 20 Byte Text = hoechstens 31 Byte, Ziel der Spec < 32):
//   0      ver      Protokoll-Version (1); vendor_type traegt dieselbe Zahl (Spec: vendor_type = Version)
//   1      status   0 normal, 1 info, 2 Warnung aktiv (kein Notrufsystem; Festlegung 18.10.2026)
//   2..6   region   Leitregion aus bcon/region, Land + hoechstens 3 PLZ-Stellen ("DE101"), mit 0 aufgefuellt;
//                   leer = alles 0. (Die Spec schlug 2 Ziffern vor; Land + 3 Stellen passt zu den Nostr-Labels.)
//   7..8   zaehler  z. B. Anzahl Beitraege (uint16, little-endian)
//   9      peers    bekannte Nachbarn
//   10     flags    Bit0 Gateway online, Bit1 Kuriermodus, Bit2 LongRange, Rest frei (0 senden, beim Lesen egal)
//   11..   text     optionaler Kurztext (ASCII, ohne Nullbyte), Laenge ergibt sich aus der IE-Laenge
//
// Portabler Teil (kein Arduino): kodieren/lesen + Tabelle "gesehene Baken", nativ getestet.
// Geraete-Teil: setzen ueber esp_wifi_set_vendor_ie, Empfang ueber esp_wifi_set_vendor_ie_cb.
#pragma once
#include <stddef.h>
#include <stdint.h>

#include "../nostr/region.h"

namespace bcon {
namespace bake {

// PLATZHALTER-OUI aus der Spec ("ESP", 0x45 0x53 0x50) - ist NICHT bei der IEEE registriert und gehoert uns nicht.
// Vor dem Feldeinsatz durch eine eigene/registrierte OUI (oder eine CID) ersetzen; alle Geraete muessen dieselbe
// verwenden, sonst sehen sie sich nicht.
constexpr uint8_t kOui[3] = {0x45, 0x53, 0x50};  // PLATZHALTER
constexpr uint8_t kVersion = 1;
constexpr uint8_t kVendorTyp = kVersion;  // Spec: vendor_type = Protokoll-Version

constexpr uint8_t kElementId = 0xDD;   // 221, herstellerspezifisch
constexpr size_t kRegionMax = 5;       // Land + 3 Stellen
constexpr size_t kTextMax = 20;
constexpr size_t kFest = 11;           // feste Nutzlast
constexpr size_t kNutzMax = kFest + kTextMax;   // 31
constexpr size_t kIeMax = 2 + 4 + kNutzMax;     // 37 Byte mit Kopf

enum Status : uint8_t { kNormal = 0, kInfo = 1, kWarnung = 2 };
enum Flag : uint8_t { kGateway = 0x01, kKurier = 0x02, kLongRange = 0x04 };

struct Paket {
  uint8_t status = kNormal;
  // Beim Kodieren darf die volle Region stehen ("DE10115", "de-10115"); gesendet wird Land + 3 Stellen.
  // Nach lesen(): "" oder hoechstens kRegionMax Zeichen, z. B. "DE101".
  char region[region::kMax + 1] = "";
  uint16_t zaehler = 0;
  uint8_t peers = 0;
  uint8_t flags = 0;
  char text[kTextMax + 1] = "";      // druckbares ASCII
};

// Ganzes IE (ab 0xDD) bauen, direkt fuer esp_wifi_set_vendor_ie. Region wird ueber region::normalisieren
// geprueft und auf Land + 3 Stellen gekuerzt (ungueltig -> leer); Text wird nach kTextMax abgeschnitten, Zeichen
// ausserhalb 0x20..0x7E werden zu '?'. Liefert die Laenge oder 0 (cap zu klein, Status > 2).
size_t kodieren(const Paket& p, uint8_t* out, size_t cap);

// IE lesen (ab 0xDD; n = verfuegbare Bytes). false bei zu kurz, Laengenfeld ueber n hinaus, fremder OUI,
// falschem vendor_type/Version, unbekanntem Status, ungueltiger Region oder Nutzlast > kNutzMax.
// Text wird bereinigt (wie beim Kodieren), damit Anzeige/JSON sicher bleibt.
bool lesen(const uint8_t* ie, size_t n, Paket& p);
// Nur der Schnelltest fuer Rueckrufe: Element-ID, Mindestlaenge, OUI und vendor_type.
bool ist_unsere(const uint8_t* ie, size_t n);

// Tabelle der gesehenen Baken (feste Groesse). Gleiche MAC wird aktualisiert; ist sie voll, ersetzt ein neuer
// Sender den am laengsten nicht gehoerten Eintrag. Nicht threadsicher (der Geraete-Teil sperrt selbst).
constexpr size_t kMaxGesehen = 8;
struct Gesehen {
  uint8_t mac[6];
  int8_t rssi;
  uint32_t zuletzt_ms;
  Paket paket;
};
class Tabelle {
 public:
  void eintragen(const uint8_t mac[6], int rssi, uint32_t jetzt_ms, const Paket& p);
  // Eintraege, die laenger als max_alter_ms nicht gehoert wurden, entfernen. Liefert die Anzahl entfernter;
  // max_alter_ms = 0 entfernt nichts.
  size_t aufraeumen(uint32_t jetzt_ms, uint32_t max_alter_ms);
  size_t anzahl() const { return n_; }
  const Gesehen& operator[](size_t i) const { return e_[i]; }
  void leeren() { n_ = 0; }

 private:
  Gesehen e_[kMaxGesehen];
  size_t n_ = 0;
};

#ifdef ESP_PLATFORM
// ---- Geraete-Teil ----
// Eigene Bake in den AP-Beacon setzen (WIFI_VND_IE_TYPE_BEACON, WIFI_VND_IE_ID_0). Unveraendert -> nichts tun;
// sonst altes IE entfernen und neues setzen. Wirkt nur, solange der AP laeuft (Beacons sendet nur der AP);
// nach einem AP-Neustart erneut aufrufen (bake_setzen merkt sich nichts ueber den AP hinweg: zwingen = true).
bool bake_setzen(const Paket& p, bool zwingen = false);
void bake_aus();
// Empfang einschalten: Rueckruf fuer Vendor-IEs (Beacons und Probe-Antworten) mit OUI-Filter; Ergebnis in der
// Tabelle. Der Treiber liefert die IEs nur von Rahmen, die er gerade auswertet (Scan, oder Beacons des AP, mit
// dem die Station verbunden ist) - darum bake_scan_einmal().
bool bake_empfang_an();
void bake_empfang_aus();
// Einen PASSIVEN Scan auf dem AKTUELLEN Kanal anstossen (kein Kanalwechsel, kein Sondieren; ESP-NOW und der
// eigene AP bleiben auf dem Kanal). Nicht blockierend; Ergebnis kommt ueber den Rueckruf in die Tabelle.
// dauer_ms = Lauschzeit (Beacons kommen typisch alle ~100 ms; 120-300 ms reichen). false, wenn der Treiber
// ablehnt (z. B. Station verbindet gerade, schon ein Scan laeuft). Die Ergebnisliste des Treibers wird nach dem
// Scan verworfen (die Arduino-WiFi-Klasse ignoriert fremd gestartete Scans). Taktung macht das Projekt
// (Spec: alle 30-60 s, nicht dauernd) - ein eigener Scan-Planer folgt spaeter.
bool bake_scan_einmal(uint16_t dauer_ms = 200);
// Kopie der Tabelle unter Sperre (Aufrufer-Thread). Liefert die Anzahl kopierter Eintraege.
size_t bake_gesehen(Gesehen* out, size_t max, uint32_t max_alter_ms = 0);
#endif

}  // namespace bake
}  // namespace bcon
