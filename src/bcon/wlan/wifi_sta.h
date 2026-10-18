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
//
// WLAN-Probezeit mit Rueckkehr (14.10.2026): Nach einer Aenderung der Zugaenge startet das Projekt
// sta_probe_starten(zaehler) mit dem Einstellungszaehler NACH dem Speichern. Die Probe steht im NVS
// (Namensraum "bwprobe": geprueft = Zaehler, gut = Zaehler des Stands davor, Frist) und gilt daher auch ueber
// einen Neustart (cfg apply). Ablauf in sta_loop():
//   - Bestanden: eine NACH dem Probebeginn (bzw. nach dem Neustart) aufgebaute Verbindung haelt 30 s.
//     Eine Verbindung von vor der Aenderung zaehlt nicht (sie nutzt noch die alten Werte); solange sie haelt,
//     ruht die Probe.
//   - Rueckkehr: Frist (Standard 3 min) ohne Verbindung abgelaufen, gemessen ab Probebeginn/Neustart bzw. ab dem
//     letzten Verbindungsverlust. Nur wenn der aktuelle Zaehler noch genau der gepruefte ist; dann ruft
//     sta_loop z.rueckkehr(gut) (Projekt schreibt den Stand davor als neue Haelfte) und startet neu.
//     Gab es seither weitere Aenderungen, wird nur protokolliert. Ohne vorherigen Stand (Rueckruf liefert
//     false, z. B. nach der Ersteinrichtung): keine Rueckkehr, Rueckfall-Hotspot wie bisher.
// Kette von Aenderungen (z. B. "cfg set ssid1", dann "cfg set wpw1"): eine neue Probe waehrend einer laufenden
// behaelt gut, also den Stand vor der ersten Aenderung. Damit dieser Stand erhalten bleibt, schreibt das Projekt
// waehrend einer Probe in die ungepruefte Haelfte (sta_probe_aktiv()/sta_probe_gut(), siehe bcon-mbs config.cpp).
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
  // Probezeit: aktueller Einstellungszaehler und Rueckkehr zum Stand mit Zaehler gut (true = geschrieben).
  // Ohne diese Rueckrufe wird eine Probe nur protokolliert und beendet.
  uint32_t (*zaehler)() = nullptr;
  bool (*rueckkehr)(uint32_t gut) = nullptr;
};

constexpr uint32_t kStaProbeFrist = 180000;  // Standardfrist der Probezeit (3 min)
constexpr uint32_t kStaProbeHalten = 30000;  // so lange muss eine neue Verbindung halten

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

// Probezeit starten (nach dem Speichern einer WLAN-Aenderung; zaehler = neuer Einstellungszaehler, frist_ms 0 =
// kStaProbeFrist). Laeuft schon eine Probe, bleibt deren gut-Zaehler (Stand vor der ersten Aenderung).
// Darf aus einem anderen Task gerufen werden (Web); NVS-Zugriff ist dort erlaubt.
void sta_probe_starten(uint32_t zaehler, uint32_t frist_ms = 0);
bool sta_probe_aktiv();
void sta_probe_beenden();        // Probe verwerfen (z. B. Einstellungen geloescht, Werkszustand)
uint32_t sta_probe_gut();        // Zaehler des Stands vor der Aenderung (nur bei sta_probe_aktiv())
// Sekunden bis zur naechsten Entscheidung (-1 = keine Probe): ohne Verbindung bis zur Rueckkehr, mit neuer
// Verbindung bis "bestanden", mit alter Verbindung die volle Frist (ruht).
int32_t sta_probe_rest_s();
const char* sta_probe_zustand(); // "" keine, "wartet" (ohne Verbindung), "haelt" (neue Verbindung), "ruht"

}  // namespace bcon
