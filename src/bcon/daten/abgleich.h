// bcon_core/abgleich: sparsamer Abgleich nach NDN State Vector Sync (Apache-2.0), 18.10.2026.
// Freigabe der Nutzerin 18.10. („Hallo nach SVS … bauen, testen, ggf. bcon-core“). Vorbild: NDN State Vector Sync
// (named-data.github.io/StateVectorSync), uebertragen auf den Box-Bus (ESP-NOW) und – mit anderen Parametern –
// auf LoRa-DMs zwischen Funknoten.
//
// Takt nach Trickle (RFC 6206): Abschnitt I zwischen trickle_min und trickle_max. Zu einem Zufallszeitpunkt in der
// zweiten Haelfte von I wird ein Hallo gesendet, ausser es wurden in I schon trickle_k gleiche Hallos gehoert.
// Ende von I ohne Abweichung: I verdoppeln. Abweichung oder eigener neuer Eintrag: I = trickle_min.
// Ruhezustand kostet damit fast nichts; bei Neuem reagiert der Bus sofort.
//
// Idee: Jedes Geraet kennt seine Vektoruhr (je Ursprung hoechste Nummer). Statt der ganzen Uhr geht im Hallo nur
// eine Pruefsumme (plus bis zu 3 zuletzt geaenderte Eintraege). Gleiche Summe -> Schweigen (Ruhezustand).
// Andere Summe -> nach Zufallswartezeit die ganze Uhr als Anfrage senden, ausser ein anderer hat in der Zeit
// schon dieselbe Uhr gesendet. Auf eine Anfrage liefern alle nach, was der Fragende nicht hat; vor jedem Rahmen
// kurze Zufallswartezeit, und was ein anderer inzwischen gesendet hat, wird ausgelassen.
//
// Rahmen Version 2 (Version 1 bleibt fuer die Umstellung lesbar, alte Empfaenger ignorieren Version 2):
//   bH: 'b' 'H' 2 | absender 6 | summe u32 | anzahl u8 | k u8 | k x (ursprung 6 | nr u32)          k <= 3
//   bS: 'b' 'S' 2 | absender 6 | teil u8 | teile u8 | n u8 | n x (ursprung 6 | nr u32)             n <= 20
// summe = Summe (mod 2^32) von kennung_key(ursprung, nr) ueber alle Eintraege mit nr > 0 (Reihenfolge egal).
// Kein Heap, kein Arduino: native testbar.
#pragma once
#include <stddef.h>
#include <stdint.h>

#include "pinnwand.h"

namespace bcon {
namespace pinnwand {

constexpr uint8_t kVersion2 = 2;
constexpr int kUhrJeRahmen = 20;
constexpr int kHalloNeuMax = 3;

uint32_t uhr_summe(const Uhr& u);

struct Hallo {
  uint8_t absender[6] = {};
  uint32_t summe = 0;
  uint8_t anzahl = 0;
  uint8_t k = 0;
  Uhr::E neu[kHalloNeuMax];
};
size_t hallo2_kodieren(const Hallo& h, uint8_t* out, size_t cap);
bool hallo2_lesen(const uint8_t* p, size_t n, Hallo& h);

uint8_t anfrage2_teile(const Uhr& u);  // mindestens 1
size_t anfrage2_kodieren(const uint8_t absender[6], const Uhr& u, uint8_t teil, uint8_t* out, size_t cap);
bool anfrage2_lesen(const uint8_t* p, size_t n, uint8_t absender[6], uint8_t* teil, uint8_t* teile, Uhr& teiluhr);

// Parameter: Box-Bus (ESP-NOW) mit den Vorgaben; LoRa z. B. trickle_min 2 min, trickle_max 60 min, Wartezeiten in s.
struct AbgleichParams {
  uint32_t trickle_min_ms = 15000;     // kuerzester Abschnitt (nach Abweichung / Neuem)
  uint32_t trickle_max_ms = 120000;    // laengster Abschnitt (Ruhe)
  uint8_t trickle_k = 1;               // so viele gleiche Hallos im Abschnitt -> selbst schweigen
  uint32_t neu_min_ms = 1000;          // eigener neuer Eintrag: Hallo nach 1..2 s (gebuendelt)
  uint32_t neu_max_ms = 2000;
  uint16_t anfrage_warte_ms = 200;     // vor eigener Anfrage 0..x ms warten (Unterdrueckung)
  uint16_t liefer_warte_ms = 100;      // vor dem Nachliefern 0..x ms warten (Unterdrueckung)
  uint16_t abstand_ms = 30;            // zwischen Nachliefer-Rahmen
  int max_rahmen = 30;                 // Nachliefer-Rahmen je Anfrage
  uint32_t sammel_ms = 2000;           // Teile einer Anfrage so lange zusammensetzen
};

struct AbgleichStats {
  uint32_t hallo_tx = 0, hallo_rx = 0, gleich = 0;        // gleich: Summe stimmte, nichts zu tun
  uint32_t geschwiegen = 0;                               // Trickle: eigenes Hallo unterdrueckt
  uint32_t anfrage_tx = 0, anfrage_rx = 0, unterdrueckt = 0;  // unterdrueckt: eigene Anfrage nicht noetig
  uint32_t ausgelassen = 0;                               // Nachliefern: ein anderer war schneller
};

class Abgleich {
 public:
  using UhrFn = void (*)(Uhr& u, void* ctx);
  using SendFn = void (*)(const uint8_t* p, size_t n, void* ctx);
  using RandFn = uint32_t (*)();

  // ich: eigener Ursprung (6 B); quelle: Ablage fuers Nachliefern (siegel() optional), senden: Funk
  void begin(const uint8_t ich[6], const AbgleichParams& p, UhrFn uhr, SendFn senden, const Lieferquelle& quelle,
             void* ctx, uint32_t jetzt, RandFn rnd = nullptr);
  void set_params(const AbgleichParams& p) { p_ = p; }
  void nachbarn(int n) { nachbarn_ = n; }   // nur Anzeige (Trickle braucht keine Nachbarzahl)
  uint32_t abschnitt_ms() const { return abschnitt_; }
  void neu_lokal(uint32_t jetzt);  // eigener neuer Eintrag
  // jeder empfangene Rahmen; bH/bS Version 2 wertet der Abgleich aus, bP merkt er fuer die Unterdrueckung
  void empfangen(const uint8_t* p, size_t n, uint32_t jetzt);
  void loop(uint32_t jetzt);
  const AbgleichStats& stats() const { return st_; }
  const Nachliefern& nachliefern() const { return nl_; }

 private:
  uint32_t zufall(uint32_t max);
  void hallo_senden(uint32_t jetzt);
  void anfrage_senden();
  void abschnitt_beginnen(uint32_t jetzt);
  void abweichung(uint32_t jetzt);   // Trickle zuruecksetzen

  AbgleichParams p_;
  uint8_t ich_[6] = {};
  UhrFn uhr_ = nullptr;
  SendFn senden_ = nullptr;
  void* ctx_ = nullptr;
  RandFn rnd_ = nullptr;
  Nachliefern nl_;
  int nachbarn_ = 0;
  uint32_t naechstes_hallo_ = 0;   // Sendezeitpunkt t im Abschnitt
  uint32_t abschnitt_ = 0, abschnitt_ende_ = 0;
  uint8_t gehoert_gleich_ = 0;
  bool gesendet_ = false;
  bool anfrage_geplant_ = false;
  uint32_t anfrage_um_ = 0;
  Uhr vorher_;  // Uhr beim letzten Hallo (geaenderte Eintraege finden)
  struct Sammler {
    bool belegt = false;
    uint8_t absender[6];
    uint8_t teile = 0, da = 0;  // da: Bitmaske empfangener Teile (bis 8)
    uint32_t seit = 0;
    Uhr uhr;
  } sammler_[2];
  AbgleichStats st_;
};

}  // namespace pinnwand
}  // namespace bcon
