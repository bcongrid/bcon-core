// bcon_core/cfg: Einstellungspartition bcon_cfg (8 kB) fuer alle bcon-Geraete (Apache-2.0).
//
// Format BCFG v1 (bytegleich zu bcon-mbs lib/mbs_core/src/cfgblob.* und bcon-flasher/bconflash/cfgblob.py):
// zwei Haelften zu je einem Flash-Sektor (4 kB). Jede Haelfte:
//   0  u32  Magic "BCFG"
//   4  u8   Formatversion (1), 3 Byte 0
//   8  u32  Schreibzaehler (hoeher = neuer)
//   12 u16  Laenge der Daten, 2 Byte 0
//   16 u32  CRC32 (wie zlib.crc32) ueber die Daten
//   20 ...  Daten: TLV (u8 Tag, u8 Laenge, Wert); unbekannte Tags werden uebersprungen
// Gueltig ist die Haelfte mit richtiger Magic/Version/CRC und hoeherem Zaehler. Geschrieben wird immer die
// andere (aeltere) Haelfte; faellt dabei der Strom aus, bleibt die bisherige gueltig. Alles little-endian.
//
// Anders als mbs (feste Struktur Settings) ist Cfg generisch: Das Projekt legt seine Tags selbst fest und liest
// bzw. setzt einzelne Werte. Tags, die das Projekt nicht kennt, bleiben beim Speichern unveraendert erhalten.
// Vergebene Tags (gemeinsam, damit Flasher und Setup-Web sie verstehen):
//   1 WLAN-Name, 2 WLAN-Passwort, 3 Knoten-Host, 4 Knoten-Port, 5/6/7 Passwort (Salz/Hash/Iterationen),
//   8 Geraetename, 9 Flags, 10-15 weitere WLAN-Zugaenge/Hotspot/Betriebsart, 16 Region, 17 Namenszusatz (mbs)
//   64-79 b:con-box (siehe box.h im Box-Projekt)
// Der Kodierteil laeuft auch am PC (Tests); Partitionszugriff nur auf dem Geraet (ESP_PLATFORM).
#pragma once
#include <stddef.h>
#include <stdint.h>

namespace bcon {

constexpr uint32_t kCfgMagic = 0x47464342;  // Bytes "BCFG"
constexpr uint8_t kCfgVersion = 1;
constexpr size_t kCfgHalf = 4096;
constexpr size_t kCfgHeader = 20;
constexpr size_t kCfgData = kCfgHalf - kCfgHeader;

// CRC32 wie zlib.crc32 (reflektiert, Polynom 0xEDB88320).
uint32_t cfg_crc32(const uint8_t* data, size_t len);

class Cfg {
 public:
  // --- Kodierung (auch am PC) ---
  // Haelfte pruefen und uebernehmen; false bei falscher Magic/Version/Laenge/CRC (Inhalt bleibt dann leer).
  bool decode(const uint8_t* half, size_t len);
  // Die gueltige, neuere der beiden Haelften uebernehmen: 0 oder 1, -1 wenn keine gueltig ist.
  int pick(const uint8_t* a, const uint8_t* b, size_t len);
  // Rueckkehr (WLAN-Probezeit, wifi_sta): die gueltige, AELTERE Haelfte uebernehmen. Nur wenn beide Haelften
  // gueltig sind: 0 oder 1 (Index der aelteren), sonst -1 und der Inhalt bleibt unveraendert. Danach gilt
  // counter() = Zaehler der neueren Haelfte, und commit() schreibt in die NEUERE Haelfte (Zaehler + 1): die
  // aeltere bleibt erhalten, falls beim Schreiben der Strom ausfaellt. aelter_zaehler: Zaehler der aelteren.
  int pick_older(const uint8_t* a, const uint8_t* b, size_t len, uint32_t* aelter_zaehler = nullptr);
  // Aktuellen Inhalt als Haelfte mit Zaehler counter() + 1 kodieren (out: kCfgHalf Byte, Rest 0xFF).
  bool encode(uint8_t* out, size_t cap) const;

  // --- Werte ---
  // Zeiger auf den Wert (nicht nullterminiert) bzw. nullptr; len = Laenge.
  const uint8_t* get(uint8_t tag, size_t& len) const;
  bool has(uint8_t tag) const;
  // Text in out (nullterminiert, gekuerzt auf cap - 1); false, wenn der Tag fehlt (out = "").
  bool get_str(uint8_t tag, char* out, size_t cap) const;
  uint32_t get_u32(uint8_t tag, uint32_t def = 0) const;  // 1, 2 oder 4 Byte little-endian
  // Setzen; leerer Text bzw. len 0 entfernt den Tag. false, wenn der Platz nicht reicht oder len > 255.
  bool set(uint8_t tag, const void* v, size_t len);
  bool set_str(uint8_t tag, const char* s);
  bool set_u16(uint8_t tag, uint16_t v);
  bool set_u32(uint8_t tag, uint32_t v);
  void remove(uint8_t tag);
  void clear();

  uint32_t counter() const { return counter_; }
  size_t used() const { return len_; }
  bool valid() const { return valid_; }  // aus einer gueltigen Haelfte geladen bzw. gespeichert

#ifdef ESP_PLATFORM
  // --- Partition (Typ data, Untertyp 0x40, Name bcon_cfg) ---
  // Liest beide Haelften. false: Partition fehlt (alte Tabelle) oder Lesefehler. Ohne gueltige Haelfte
  // ist der Inhalt leer, valid() = false, begin() aber true.
  bool begin(const char* label = "bcon_cfg");
  bool present() const { return part_ != nullptr; }
  // Schreibt die aeltere Haelfte (Zaehler + 1). Danach valid() = true.
  bool commit();
  // Beide Haelften loeschen (Werkszustand). Inhalt danach leer.
  bool erase();
  // Zum Stand vor der letzten Aenderung zurueckkehren: die aeltere gueltige Haelfte wird als neue Haelfte
  // geschrieben (Zaehler + 1, Ziel ist die bisher neuere Haelfte). false, wenn es keine aeltere gueltige Haelfte
  // gibt (z. B. nach der Ersteinrichtung) oder beim Schreibfehler. Mit gut: nur, wenn die aeltere Haelfte genau
  // diesen Zaehler traegt (sonst ist sie nicht der erwartete Stand). Inhalt danach = zurueckgeholter Stand.
  bool rueckkehr();
  bool rueckkehr(uint32_t gut);
#endif

 private:
  long find(uint8_t tag) const;  // Position des TLV oder -1
  uint8_t data_[kCfgData];
  size_t len_ = 0;
  uint32_t counter_ = 0;
  int half_ = -1;  // zuletzt gueltige Haelfte
  bool valid_ = false;
#ifdef ESP_PLATFORM
  const void* part_ = nullptr;
#endif
};

}  // namespace bcon
