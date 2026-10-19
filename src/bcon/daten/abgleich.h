// bcon_core/abgleich: sparsamer Abgleich nach NDN State Vector Sync mit Trickle-Takt (Apache-2.0), 18.10.2026.
// Freigaben der Nutzerin 18.10. (SVS „bauen, testen“; Schritt 2: Lueckenschluss, Verdraengung ab 64 Urspruengen,
// Mengenbremse, keine Rueckwaertskompatibilitaet, LoRa-Grenzen). Vorbild: NDN State Vector Sync
// (named-data.github.io/StateVectorSync), Trickle (RFC 6206). Fuer den Box-Bus (ESP-NOW) und – mit anderen
// Parametern – fuer LoRa-DMs zwischen Funknoten.
//
// Buchfuehrung (UhrBuch): je Ursprung „lueckenlos bis“ (hoechste Nummer, bis zu der alles da ist) plus ein Bitfeld
// der 64 Nummern darueber. Das Projekt meldet jeden abgelegten Eintrag mit merke() – beim Start aus der Ablage in
// beliebiger Reihenfolge, danach bei jedem neuen. In Uhr, Hallo und Summe zaehlt nur „lueckenlos bis“; eine Luecke
// sieht der Nachbar also als „fehlt“ und liefert nach. Ist der Eintrag nirgends mehr zu bekommen (abgelaufen,
// zurueckgezogen), wird die Luecke nach luecke_ms geschlossen, damit die Summen zur Ruhe kommen.
//
// Verdraengung (gemeinsame Regel, sonst stimmen die Summen nie): Hat ein Geraet mehr als 64 Urspruenge, zaehlen fuer
// Uhr und Summe nur die 64 mit dem neuesten Eintrag (zeit des Eintrags, absteigend; bei Gleichstand der kleinere
// Ursprung nach Bytes). Urspruenge, deren neuester Eintrag aelter als max_alter_s ist, fallen ganz heraus (nur mit
// bekannter Uhrzeit). Gleicher Bestand -> ueberall dieselbe Auswahl.
//
// Takt (Trickle): Abschnitt I zwischen trickle_min und trickle_max; Hallo zu einem Zufallszeitpunkt in der zweiten
// Haelfte, ausser es wurden schon trickle_k gleiche Hallos gehoert. Ende von I ohne Abweichung: verdoppeln.
// Abweichung oder eigener neuer Eintrag: I = trickle_min.
//
// Ablauf: Hallo traegt nur die Pruefsumme (+ bis 3 geaenderte Eintraege). Gleich -> Schweigen. Verschieden -> nach
// Zufallswartezeit die ganze Uhr als Anfrage, ausser ein anderer hat schon dieselbe gesendet. Auf eine Anfrage
// liefern alle nach, was fehlt; vor jedem Rahmen Wartezeit, was ein anderer schon sendete, wird ausgelassen.
// Mengenbremse je Absender (gegen gefaelschte Anfragen und Hallo-Fluten) und Rahmen-Budget je Minute.
//
// Rahmen (Version 2, Version 1 entfaellt):
//   bH: 'b' 'H' 2 | absender 6 | summe u32 | anzahl u8 | k u8 | k x (ursprung 6 | nr u32)          k <= 3
//   bS: 'b' 'S' 2 | absender 6 | teil u8 | teile u8 | n u8 | n x (ursprung 6 | nr u32)             n <= 20
// summe = Summe (mod 2^32) von kennung_key(ursprung, lueckenlos_bis) ueber die Uhr (Reihenfolge egal).
// Kein Heap, kein Arduino: native testbar.
#pragma once
#include <stddef.h>
#include <stdint.h>

#include "pinnwand.h"

namespace bcon {
namespace pinnwand {

constexpr int kUhrJeRahmen = 20;
constexpr int kHalloNeuMax = 3;

uint32_t uhr_summe(const Uhr& u);

// ── Buchfuehrung je Ursprung ────────────────────────────────
class UhrBuch {
 public:
  static constexpr int kMax = 80;  // gemerkte Urspruenge (in der Uhr hoechstens Uhr::kMax = 64)
  // Eintrag (ursprung, nr) liegt vor; zeit = Erstellung (Unix-s, 0 unbekannt). jetzt_ms fuer die Lueckenfrist.
  void merke(const uint8_t u[6], uint32_t nr, uint32_t zeit, uint32_t jetzt_ms);
  uint32_t lueckenlos(const uint8_t u[6]) const;  // 0 = unbekannt
  bool hat(const uint8_t u[6], uint32_t nr) const;
  // Uhr nach der gemeinsamen Verdraengungsregel (jetzt_unix 0 = Alter unbekannt, nichts faellt wegen Alter heraus)
  void uhr(Uhr& out, uint32_t jetzt_unix, uint32_t max_alter_s) const;
  // Luecken, die seit frist_ms offen sind, schliessen; liefert die Zahl geschlossener Luecken
  int luecken_schliessen(uint32_t jetzt_ms, uint32_t frist_ms);
  int anzahl() const { return n_; }
  int offene_luecken() const;
  // Seit dem letzten Aufruf geaenderte Urspruenge (hoechstens max, fuer das Hallo); setzt die Merker zurueck
  int geaenderte_holen(Uhr::E* out, int max);

 private:
  struct E {
    uint8_t u[6];
    uint32_t bis;
    uint64_t bits;  // Bit i = Nummer bis + 2 + i vorhanden (bis + 1 fehlt, sonst waere bis groesser)
    uint32_t zeit;
    uint32_t luecke_seit;  // 0 = keine Luecke
    bool geaendert;        // lueckenlos-bis ist seit dem letzten Hallo gewachsen
  };
  E* finden(const uint8_t u[6]);
  const E* finden(const uint8_t u[6]) const;
  E e_[kMax];
  int n_ = 0;
};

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

// Parameter: Vorgaben fuer den Box-Bus (ESP-NOW). LoRa (Funknoten-DMs): lora_params().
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
  bool unterdruecken = true;           // aus bei LoRa-DMs (kein Dritter hoert mit)
  uint32_t sammel_ms = 2000;           // Teile einer Anfrage so lange zusammensetzen
  uint32_t luecke_ms = 600000;         // offene Luecke nach 10 min schliessen (Eintrag nirgends mehr da)
  uint32_t max_alter_s = 7 * 86400;    // Ursprung ohne Eintrag juenger als 7 Tage zaehlt nicht (Verdraengung)
  uint32_t bremse_anfrage_ms = 60000;  // je Absender dieselbe Anfrage (gleiche Uhr) hoechstens einmal je Minute
  uint32_t bremse_hallo_ms = 5000;     // je Absender hoechstens eine Hallo-Reaktion je 5 s
  int budget_je_min = 120;             // Nachliefer-Rahmen je Minute insgesamt (0 = ohne)
};
AbgleichParams lora_params();          // LoRa-DM: Takt 2..60 min, 4 Rahmen je Anfrage, ohne Unterdrueckung

struct AbgleichStats {
  uint32_t hallo_tx = 0, hallo_rx = 0, gleich = 0;            // gleich: Summe stimmte, nichts zu tun
  uint32_t geschwiegen = 0;                                   // Trickle: eigenes Hallo unterdrueckt
  uint32_t anfrage_tx = 0, anfrage_rx = 0, unterdrueckt = 0;  // unterdrueckt: eigene Anfrage nicht noetig
  uint32_t ausgelassen = 0;                                   // Nachliefern: ein anderer war schneller
  uint32_t gebremst = 0;                                      // Mengenbremse/Budget griff
  uint32_t luecken_zu = 0;                                    // Luecken nach Frist geschlossen
};

class Abgleich {
 public:
  using SendFn = void (*)(const uint8_t* p, size_t n, void* ctx);
  using RandFn = uint32_t (*)();
  using UnixFn = uint32_t (*)();  // Unix-Sekunden oder 0

  // ich: eigener Ursprung; buch: Buchfuehrung des Projekts (merke() bei jedem abgelegten Eintrag, auch eigenen);
  // quelle: Ablage fuers Nachliefern (siegel() optional); senden: Funk; unix: Uhrzeit fuer die Verdraengung
  void begin(const uint8_t ich[6], const AbgleichParams& p, UhrBuch* buch, SendFn senden, const Lieferquelle& quelle,
             void* ctx, uint32_t jetzt, RandFn rnd = nullptr, UnixFn unix = nullptr);
  void set_params(const AbgleichParams& p);
  void nachbarn(int n) { nachbarn_ = n; }  // nur Anzeige
  uint32_t abschnitt_ms() const { return abschnitt_; }
  void neu_lokal(uint32_t jetzt);  // eigener neuer Eintrag (nach buch->merke)
  // jeder empfangene Rahmen; bH/bS wertet der Abgleich aus, bP merkt er fuer die Unterdrueckung
  void empfangen(const uint8_t* p, size_t n, uint32_t jetzt);
  void loop(uint32_t jetzt);
  void eigene_uhr(Uhr& u) const;  // Uhr nach Verdraengungsregel (fuer Anzeige/Diagnose)
  const AbgleichStats& stats() const { return st_; }
  const Nachliefern& nachliefern() const { return nl_; }

 private:
  uint32_t zufall(uint32_t max);
  void hallo_senden(uint32_t jetzt);
  void anfrage_senden();
  void abschnitt_beginnen(uint32_t jetzt);
  void abweichung(uint32_t jetzt);
  bool bremse(const uint8_t absender[6], bool anfrage, uint32_t summe, uint32_t jetzt);  // true = gebremst
  void anfrage_verarbeiten(const uint8_t absender[6], const Uhr& uhr, uint32_t jetzt);

  AbgleichParams p_;
  uint8_t ich_[6] = {};
  UhrBuch* buch_ = nullptr;
  SendFn senden_ = nullptr;
  void* ctx_ = nullptr;
  RandFn rnd_ = nullptr;
  UnixFn unix_ = nullptr;
  Nachliefern nl_;
  int nachbarn_ = 0;
  uint32_t naechstes_hallo_ = 0;
  uint32_t abschnitt_ = 0, abschnitt_ende_ = 0;
  uint8_t gehoert_gleich_ = 0;
  bool gesendet_ = false;
  bool anfrage_geplant_ = false;
  uint32_t anfrage_um_ = 0;
  uint32_t luecken_pruefung_ = 0;
  // Mehrteilige Anfragen (ab 21 Urspruengen) zusammensetzen; einteilige gehen ohne Sammler (RAM sparen)
  struct Sammler {
    bool belegt = false;
    uint8_t absender[6];
    uint8_t teile = 0, da = 0;
    uint32_t seit = 0;
    Uhr uhr;
  } sammler_;
  struct Bremse {
    uint8_t u[6];
    uint32_t anfrage, hallo, summe;  // summe: Uhr der zuletzt beantworteten Anfrage
    bool belegt;
  } bremse_[16] = {};
  uint8_t bremse_n_ = 0;
  AbgleichStats st_;
};

}  // namespace pinnwand
}  // namespace bcon
