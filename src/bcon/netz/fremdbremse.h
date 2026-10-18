// Bremse fuer neue Verbindungen von aussen (17.10.2026): je Absendernetz hoechstens n neue Verbindungen pro Minute.
// Netz = IPv4-Adresse bzw. IPv6-/56 (ein Anschluss bekommt meist ein /56 oder /48, nicht nur eine Adresse).
// Feste Tabelle (kTabelle Eintraege), kein Heap; die Adressen selbst werden nicht gespeichert, nur ein 8-Byte-Netzteil,
// und nur fuer hoechstens eine Minute benutzt. Reine Logik ohne Plattform -> nativ testbar (test/test_fremdbremse).
#pragma once
#include <stddef.h>
#include <stdint.h>

namespace bcon {
namespace fremdbremse {

constexpr int kTabelle = 16;
constexpr uint32_t kFensterMs = 60000;

class Bremse {
 public:
  // je_min = 0: Bremse aus (alles erlaubt)
  explicit Bremse(uint8_t je_min = 0) : je_min_(je_min) {}
  void setzen(uint8_t je_min) { je_min_ = je_min; }
  // ip: 16 Byte, IPv4 als ::ffff:a.b.c.d (netz::v4_abbilden). true = Verbindung annehmen.
  bool erlaubt(const uint8_t ip[16], uint32_t jetzt_ms);
  uint32_t gebremst() const { return gebremst_; }

 private:
  struct Eintrag {
    uint8_t netz[8];
    uint8_t n;
    bool belegt;
    uint32_t seit;
  };
  Eintrag e_[kTabelle] = {};
  uint8_t je_min_;
  uint32_t gebremst_ = 0;
};

// 8-Byte-Schluessel des Absendernetzes (IPv4: ff ff a b c d 00 00, IPv6: erste 7 Byte = /56, dann 00)
void netz_von(const uint8_t ip[16], uint8_t out[8]);

}  // namespace fremdbremse
}  // namespace bcon
