// bcon_core/ap: SoftAP und AP_STA fuer bcon-Geraete (Apache-2.0).
// Wissen aus der b:con-box (seit v1.9.39 im Feld, Regeln der Nutzerin):
//   - AP_STA + ESP-NOW gleichzeitig: Modem-Sleep AUS (setSleep(false)), sonst verschlaeft die Station Beacons
//     (Trennen/Flattern) und ESP-NOW verliert Rahmen. Kostet Waerme.
//   - Der AP muss den Kanal der Station nehmen (ein Funkteil). Ist die Station auf einem anderen Kanal als das
//     Mesh, entsteht eine Kanal-Insel (siehe espnow_channel_island()).
//   - AP aus mit softAPdisconnect(false): Das Funkteil bleibt an, ESP-NOW und STA laufen weiter.
//   - Auto-Hotspot: AP aus, solange die Station verbunden ist; an, sobald sie weg ist (15 s entprellt).
//   - hoechstens 8 Clients (Box), versteckte SSID moeglich, WPA2 optional (8+ Zeichen).
// Die STA-Seite (Zugaenge, Wiederverbinden, Fehlertexte) liegt in wifi_util bzw. im Projekt (mbs wifi_mgr).
// Nur auf dem Geraet (ESP_PLATFORM).
#pragma once
#include <stdint.h>

namespace bcon {

struct ApConfig {
  const char* ssid = "bcon";
  const char* pass = nullptr;  // nullptr/"" = offen; sonst WPA2 (mindestens 8 Zeichen)
  uint8_t channel = 1;         // gilt nur, solange die Station nicht verbunden ist
  bool hidden = false;
  uint8_t max_clients = 8;
  uint8_t ip[4] = {0, 0, 0, 0};  // 0.0.0.0 = Arduino-Standard (192.168.4.1); Gateway = IP, Netz /24
};

// WIFI_AP_STA, Modem-Sleep aus (Pflicht bei AP+STA+ESP-NOW).
void ap_sta_mesh_mode();
// AP starten bzw. mit neuen Werten neu starten. Kanal: der der Station, falls verbunden, sonst cfg.channel.
bool ap_start(const ApConfig& cfg);
bool ap_restart();         // mit den zuletzt gesetzten Werten
void ap_stop();            // softAPdisconnect(false): Funk bleibt fuer ESP-NOW/STA an
bool ap_active();
bool ap_hidden();
uint8_t ap_channel();      // Kanal, auf dem der AP gestartet wurde
uint8_t ap_clients();
// Auto-Hotspot, im loop aufrufen. enabled = false: nichts tun. Rueckgabe: true, wenn umgeschaltet wurde.
bool ap_auto_loop(bool enabled, uint32_t debounce_ms = 15000);

}  // namespace bcon
