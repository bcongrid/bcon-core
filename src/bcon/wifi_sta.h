// bcon_core/wifi_sta: WLAN-Station mit bis zu drei Zugaengen und Rueckfall-Hotspot (Apache-2.0).
// Herkunft: bcon-mbs wifi_mgr (A22, Planer-Auftrag Vertraeglichkeit B.2/B.3), projektneutral gemacht fuer
// AUFTRAG_Relay-C3_Bauplan R0.2 (Station und Relay nutzen denselben Baustein).
//
// Automatisch (fest() == 0): beim Start zuerst der zuletzt genutzte Zugang (NVS "wifi"/"last"); ohne Verbindung
// nach 20 s Suche, die bekannten Zugaenge werden nach Signalstaerke probiert. Im Betrieb nach 60 s ohne
// Verbindung dieselbe Suche. Gewechselt wird nur bei Verbindungsverlust.
// Fest (fest() == 1..3): nur dieser Zugang.
// Rueckfall-Hotspot <ap_praefix>-XXXX (WPA2) nach 10 min ohne jede Verbindung; nur mit gesetztem Schluessel
// (mindestens 8 Zeichen). Abgeschaltet, sobald ein Zugang wieder verbunden ist.
// Kanal folgen: ESP-NOW laeuft auf dem Kanal des Funkteils; verbindet die Station mit einem Router, wandert er.
// kanal_neu() meldet jeden Wechsel (z. B. damit die ESP-NOW-Schicht Peers und Rundrufe nachfuehrt).
// Laendercode DE (Kanaele 1-13). Nur auf dem Geraet (ESP_PLATFORM).
#pragma once
#include <stdint.h>

namespace bcon {

constexpr int kStaSlots = 3;

struct StaZugaenge {
  const char* (*ssid)(int i) = nullptr;   // Zugang 1..kStaSlots, "" = leer
  const char* (*pass)(int i) = nullptr;
  int (*fest)() = nullptr;                // 0/nullptr = automatisch, sonst nur dieser Zugang
  const char* (*ap_pass)() = nullptr;     // Schluessel des Rueckfall-Hotspots (< 8 Zeichen: kein Hotspot)
  const char* hostname = "bcon";
  const char* ap_praefix = "bcon";        // SSID des Hotspots: <ap_praefix>-XXXX (MAC)
  bool ps_aus = false;                    // Modem-Sleep aus (ESP-NOW-Empfang, Server); kostet Waerme
  void (*kanal_neu)(uint8_t kanal) = nullptr;
};

// Startet die Station und wartet hoechstens 20 s auf den ersten Zugang (Schluessel, Uhrzeit brauchen das Netz).
void sta_begin(const StaZugaenge& z);
void sta_loop();                 // Zustandsmaschine, nicht blockierend

int sta_slot();                  // verbundener Zugang 1..3, 0 = keiner
bool sta_ap_active();
bool sta_testing();              // Probe eines Zugangs laeuft
const char* sta_state();         // "verbindet", "sucht", "verbunden", "wartet"
const char* sta_reason();        // letzter Trennungsgrund als Text ("" = keiner)
uint8_t sta_kanal();             // aktueller Kanal des Funkteils
// Zugang jetzt probieren; ohne Verbindung nach 60 s zurueck zum vorherigen. false: Zugang leer.
bool sta_test(int slot);

}  // namespace bcon
