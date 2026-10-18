// Verknuepfen LoRa-Knoten <-> bcon-Schluessel als Zwei-Faktor-Nachweis (18.10.2026, Konzept bcon-mail §16/§17).
// Fuer den Uebersetzer im Funknoten: Besitz des eigenen LoRa-Geraets (DM-Befehl, nur PKI-verschluesselt) +
// Besitz des bcon-Schluessels (signierte Bestaetigung aus der App).
//
//   1. LoRa-Geraet -> Funknoten:  VERBINDE <kurz>   (kurz = Anfang des bcon-Schluessels in Hex, 8..64 Zeichen)
//      Antwort: Einmal-Code (6 Zeichen, 10 min gueltig)
//   2. App -> Funknoten:          pk (32 B) + sig = BIP-340 ueber nachricht("bcon-verbinde1", code, knoten)
//      pk muss mit <kurz> beginnen. Danach: knoten -> pk gespeichert (hoechstens ein Schluessel je Knoten).
//   TRENNE (vom Knoten, PKI) oder trennen() aus der App/OP: Verknuepfung weg.
//   KOPPELN <relay> (nur vom Admin-Geraet des OP, PKI): gleicher Ablauf, bestaetigt mit einem OP-Schluessel ueber
//   nachricht("bcon-koppeln1", code, knoten); Ergebnis = Relay-Kennung als Partner des Funknotens.
//
// Reine Logik ohne Plattform (Zeit, Zufall und Speicher kommen von aussen); nativ getestet (test/test_verbinden).
#pragma once
#include <stddef.h>
#include <stdint.h>

#include "op_anmeldung.h"

namespace bcon {
namespace verbinden {

constexpr int kMax = 64;                 // Verknuepfungen je Funknoten
constexpr int kOffen = 4;                // gleichzeitig offene Anfragen
constexpr uint32_t kGueltigMs = 600000;  // Einmal-Code 10 min
constexpr int kCode = 6;
constexpr int kKurzMin = 8, kKurzMax = 64;

enum class Zweck : uint8_t { Verbinden = 1, Koppeln = 2 };

struct Eintrag {
  uint32_t knoten;  // LoRa-Knotennummer (Meshtastic NodeNum)
  uint8_t pk[32];   // bcon-Schluessel (x-only)
};

struct Speicher {  // als Blob ablegbar (Funknoten: NVS)
  uint16_t n = 0;
  Eintrag e[kMax] = {};
  char relay[kKurzMax + 1] = "";  // gekoppeltes Relay (Kennung), leer = keins
};

void nachricht(Zweck z, const char* code, uint32_t knoten, uint8_t out[32]);

class Tabelle {
 public:
  explicit Tabelle(Speicher& s) : s_(s) {}

  // DM-Befehl VERBINDE/KOPPELN vom LoRa-Knoten. pki: kam die DM PKI-verschluesselt? admin (nur Koppeln): ist der
  // Absender als Admin eingetragen? antwort: Text fuer die Rueck-DM. true = Code ausgegeben.
  bool anfrage(Zweck z, uint32_t knoten, bool pki, bool admin, const char* kurz, uint32_t jetzt,
               void (*zufall)(uint8_t*, size_t), char* antwort, size_t cap);
  // Bestaetigung aus der App. Verbinden: pk ist der Nutzerschluessel. Koppeln: pk muss in ops stehen.
  // true = gespeichert (aufrufer speichert s_ danach). text: Rueckmeldung.
  bool bestaetigen(Zweck z, uint32_t knoten, const char* code, const uint8_t pk[32], const uint8_t sig[64],
                   const op::Liste* ops, uint32_t jetzt, char* text, size_t cap);
  // DM-Befehl TRENNE vom Knoten (nur PKI) bzw. aus der App/OP (pki = true setzen). true = entfernt.
  bool trennen(uint32_t knoten, bool pki, char* antwort, size_t cap);

  const uint8_t* schluessel(uint32_t knoten) const;  // verknuepfter Schluessel oder nullptr
  int offene() const;

 private:
  struct Offen {
    bool belegt = false;
    Zweck zweck = Zweck::Verbinden;
    uint32_t knoten = 0, seit = 0;
    char kurz[kKurzMax + 1] = "";
    char code[kCode + 1] = "";
    uint8_t fehl = 0;
  };
  Speicher& s_;
  Offen o_[kOffen];
  void aufraeumen(uint32_t jetzt);
};

}  // namespace verbinden
}  // namespace bcon
