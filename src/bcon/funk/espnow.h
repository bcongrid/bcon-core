// bcon_core/espnow: ESP-NOW-Funkschicht fuer bcon-Geraete (Apache-2.0).
// Wissen aus der b:con-box (Empfang Callback -> Queue -> loop seit Langem im Feld; LR-Option; Kurier-Profil).
//
//   - Empfang: Der Callback laeuft im WLAN-Task (nicht im ISR). Er legt den Rahmen nur in eine Queue fester
//     Groesse (xQueueSend, Wartezeit 0) und zaehlt Ueberlaeufe. Verarbeitet wird im loop: espnow_poll().
//   - Senden mit Statusrueckmeldung als Zaehler (ok/fehlgeschlagen), dazu Fehler beim Aufruf.
//   - Broadcast-Peer auf dem Mesh-Kanal; Kanal lesen; Kanal-Insel-Erkennung: Ist die Station mit einem AP auf
//     einem anderen Kanal verbunden, wandert das Funkteil (und damit ESP-NOW) dorthin, die Box hoert ihr Mesh
//     nicht mehr. Abhilfe ist Betrieb (Tower fest auf Kanal 1), der Kern meldet es.
//   - LR (Long Range, 250 kbit/s): erst nach Neustart wirksam und muss netzweit gleich sein, sonst einseitige
//     Verbindungen. Handys am AP sind nicht betroffen (LR nur auf der STA-Schnittstelle).
//   - Profile: ein Profil setzt mehrere Werte auf einmal (Box: "normal" und "Kurier").
//   - Allhoeren (18.10.2026, Option, Standard aus; Vorbild bcon-talk funkweg): Die STA-Schnittstelle empfaengt ab
//     Start b/g/n UND LR, gesendet wird je nach Einstellung normal (802.11b 1 Mbit/s) oder LR (250 kbit/s), Baken
//     und Hallos auf Wunsch in beiden Arten (espnow_send_beide). Der Hotspot (AP) bleibt b/g/n fuer die Handys.
//     Je empfangenem Rahmen liefert der Kern Rate und Signalart (Protokoll, ob LR oder normal ankam).
// Kein String, keine Heap-Anforderung ausser der Queue in espnow_begin(). Nur auf dem Geraet (ESP_PLATFORM).
#pragma once
#include <stddef.h>
#include <stdint.h>

#include "flood.h"

namespace bcon {

constexpr size_t kEspNowMaxLen = 250;  // ESP-NOW v1: hoechstens 250 Byte Nutzdaten

struct EspNowFrame {
  uint8_t mac[6];
  int8_t rssi;
  uint8_t rate;      // rx_ctrl->rate (Rohwert des Treibers; Auswertung LR/normal im Allhoeren-Test)
  uint8_t sig_mode;  // rx_ctrl->sig_mode: 0 = 802.11b/g (und LR), 1 = HT (11n), 3 = VHT
  int8_t rauschen;   // rx_ctrl->noise_floor (dBm), SNR = rssi - rauschen
  uint8_t len;
  uint8_t data[kEspNowMaxLen];
};

struct EspNowConfig {
  uint8_t channel = 1;     // Mesh-Kanal (Box: 1); 0 = aktueller Kanal (folgt dem AP der STA, Funkbruecke)
  uint8_t queue_len = 10;  // Empfangs-Queue (Box: 10)
  bool long_range = false; // WIFI_PROTOCOL_LR auf der STA + Rate LORA_250K fuer Broadcast
  bool allhoeren = false;  // STA empfaengt b/g/n + LR ab Start; Senden: long_range ? LR : 802.11b 1 Mbit/s
};

struct EspNowStats {
  uint32_t rx;          // empfangen und eingereiht
  uint32_t rx_overflow; // Queue voll, verworfen
  uint32_t rx_bad;      // Laenge 0 oder > 250
  uint32_t tx;          // esp_now_send aufgerufen
  uint32_t tx_err;      // Aufruf scheiterte (z. B. ESP_ERR_ESPNOW_NO_MEM)
  uint32_t tx_ok;       // Rueckmeldung erfolgreich (bei Broadcast: gesendet)
  uint32_t tx_fail;     // Rueckmeldung fehlgeschlagen
};

// Nach WiFi.mode(...) aufrufen. Legt Queue, Callbacks und Broadcast-Peer an.
bool espnow_begin(const EspNowConfig& c = EspNowConfig());
bool espnow_poll(EspNowFrame& f);  // einen Rahmen abholen (loop); false = leer
// Senden; mac = nullptr: Broadcast. Unbekannte Unicast-Peers werden angelegt.
bool espnow_send(const uint8_t* data, size_t len, const uint8_t* mac = nullptr);
bool espnow_add_peer(const uint8_t mac[6]);
EspNowStats espnow_stats();
uint8_t espnow_channel();  // aktueller Kanal des Funkteils
// true, wenn die Station verbunden ist und ihr Kanal vom Mesh-Kanal abweicht (sta_channel optional).
// Bei channel 0 gilt die Kanalregel: Insel, wenn der AP nicht auf kKanalMesh (1) steht.
bool espnow_channel_island(uint8_t* sta_channel = nullptr);
bool espnow_long_range();
// Allhoeren: Sendeart zur Laufzeit umschalten (lr = true: 250 kbit/s LR, sonst 802.11b 1 Mbit/s), ohne Neustart.
void espnow_sende_lr(bool lr);
// Broadcast in beiden Arten (zuerst in der eingestellten, dann in der anderen; wartet kurz auf die Rueckmeldung).
bool espnow_send_beide(const uint8_t* data, size_t len);

// Parameterprofil: Funkparameter, die zusammen umgeschaltet werden. Werte der Box als Vorgaben.
struct MeshProfile {
  const char* name;
  FloodParams flood;
  uint32_t hello_ms;         // Bake/HELLO-Intervall
  uint32_t sync_cooldown_ms; // Mindestabstand zwischen Nachforderungen
  uint16_t sync_max;         // hoechstens so viele Eintraege je Nachforderung
  uint16_t resync_max;       // hoechstens so viele Eintraege je HELLO-Antwort
};
// Box "normal": stationaer, weit fluten (TTL 7), HELLO 15 s, Cooldown 60 s, 30 je Sync, 10 je HELLO.
extern const MeshProfile kProfileNormal;
// Box "Kurier": mobil, schnell tauschen, kaum fluten (TTL 1), HELLO 5 s, Cooldown 10 s, 170 je Sync, 50 je HELLO.
extern const MeshProfile kProfileKurier;

}  // namespace bcon
