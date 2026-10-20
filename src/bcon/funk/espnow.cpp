#include "espnow.h"
#include "kanaele.h"

namespace bcon {

// Profile (auch am PC verfuegbar, z. B. fuer Simulationen)
const MeshProfile kProfileNormal = {"normal", {7, 50, 200, 2}, 15000, 60000, 30, 10};
const MeshProfile kProfileKurier = {"kurier", {1, 50, 200, 2}, 5000, 10000, 170, 50};

}  // namespace bcon

#ifdef ESP_PLATFORM
#include <esp_now.h>
#include <esp_wifi.h>
#include <freertos/FreeRTOS.h>
#include <freertos/queue.h>
#include <string.h>

namespace bcon {

namespace {
QueueHandle_t g_q = nullptr;
bool g_gestartet = false;  // espnow_begin erfolgreich (vorher kein esp_now_send: Absturz, T-Beam ohne ESP-NOW)
EspNowConfig g_cfg;
volatile uint32_t g_rx = 0, g_ovf = 0, g_bad = 0, g_tx = 0, g_txerr = 0, g_ok = 0, g_fail = 0;
const uint8_t kBcast[6] = {0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF};

// Laeuft im WLAN-Task: nur einreihen, nichts verarbeiten.
void on_recv(const esp_now_recv_info_t* info, const uint8_t* data, int len) {
  if (len <= 0 || len > static_cast<int>(kEspNowMaxLen)) {
    g_bad = g_bad + 1;
    return;
  }
  EspNowFrame f;
  memcpy(f.mac, info->src_addr, 6);
  f.rssi = info->rx_ctrl ? static_cast<int8_t>(info->rx_ctrl->rssi) : 0;
  f.rate = info->rx_ctrl ? static_cast<uint8_t>(info->rx_ctrl->rate) : 0;
  f.sig_mode = info->rx_ctrl ? static_cast<uint8_t>(info->rx_ctrl->sig_mode) : 0;
  f.rauschen = info->rx_ctrl ? static_cast<int8_t>(info->rx_ctrl->noise_floor) : 0;
  f.len = static_cast<uint8_t>(len);
  memcpy(f.data, data, len);
  if (xQueueSend(g_q, &f, 0) == pdTRUE)
    g_rx = g_rx + 1;
  else
    g_ovf = g_ovf + 1;
}

void on_sent(const esp_now_send_info_t*, esp_now_send_status_t status) {
  if (status == ESP_NOW_SEND_SUCCESS)
    g_ok = g_ok + 1;
  else
    g_fail = g_fail + 1;
}

bool add_peer(const uint8_t mac[6]) {
  if (esp_now_is_peer_exist(mac)) return true;
  esp_now_peer_info_t pi = {};
  memcpy(pi.peer_addr, mac, 6);
  pi.channel = g_cfg.channel;
  pi.encrypt = false;
  return esp_now_add_peer(&pi) == ESP_OK;
}

// Broadcast-Rate: LR 250 kbit/s oder 802.11b 1 Mbit/s (Allhoeren)
void bcast_rate(bool lr) {
  esp_now_rate_config_t rc = {};
  rc.phymode = lr ? WIFI_PHY_MODE_LR : WIFI_PHY_MODE_11B;
  rc.rate = lr ? WIFI_PHY_RATE_LORA_250K : WIFI_PHY_RATE_1M_L;
  rc.ersu = false;
  rc.dcm = false;
  esp_now_set_peer_rate_config(kBcast, &rc);
}

void warten(uint32_t vorher) {
  for (int i = 0; i < 30 && g_ok + g_fail == vorher; ++i) vTaskDelay(1);
}
bool g_sende_lr = false;
}  // namespace

bool espnow_begin(const EspNowConfig& c) {
  g_cfg = c;
  if (!g_q) g_q = xQueueCreate(c.queue_len, sizeof(EspNowFrame));
  if (!g_q || esp_now_init() != ESP_OK) return false;
  esp_now_register_recv_cb(on_recv);
  esp_now_register_send_cb(on_sent);
  if (!add_peer(kBcast)) return false;
  g_gestartet = true;
  if (c.allhoeren) {
    // Hotspot bleibt b/g/n (Handys), die STA (ESP-NOW) hoert b/g/n UND LR
    esp_wifi_set_protocol(WIFI_IF_AP, WIFI_PROTOCOL_11B | WIFI_PROTOCOL_11G | WIFI_PROTOCOL_11N);
    esp_wifi_set_protocol(WIFI_IF_STA, WIFI_PROTOCOL_11B | WIFI_PROTOCOL_11G | WIFI_PROTOCOL_11N | WIFI_PROTOCOL_LR);
    g_sende_lr = c.long_range;
    bcast_rate(g_sende_lr);
  } else if (c.long_range) {
    esp_wifi_set_protocol(WIFI_IF_STA, WIFI_PROTOCOL_11B | WIFI_PROTOCOL_11G | WIFI_PROTOCOL_11N | WIFI_PROTOCOL_LR);
    esp_now_rate_config_t rc = {};
    rc.phymode = WIFI_PHY_MODE_LR;
    rc.rate = WIFI_PHY_RATE_LORA_250K;
    rc.ersu = false;
    rc.dcm = false;
    esp_now_set_peer_rate_config(kBcast, &rc);
  }
  return true;
}

bool espnow_poll(EspNowFrame& f) { return g_q && xQueueReceive(g_q, &f, 0) == pdTRUE; }

bool espnow_add_peer(const uint8_t mac[6]) { return add_peer(mac); }

bool espnow_send(const uint8_t* data, size_t len, const uint8_t* mac) {
  if (!g_gestartet || !len || len > kEspNowMaxLen) return false;
  const uint8_t* to = mac ? mac : kBcast;
  if (mac && !add_peer(mac)) {
    g_txerr = g_txerr + 1;
    return false;
  }
  g_tx = g_tx + 1;
  if (esp_now_send(to, data, len) != ESP_OK) {
    g_txerr = g_txerr + 1;
    return false;
  }
  return true;
}

EspNowStats espnow_stats() { return {g_rx, g_ovf, g_bad, g_tx, g_txerr, g_ok, g_fail}; }

uint8_t espnow_channel() {
  uint8_t ch = 0;
  wifi_second_chan_t sec;
  esp_wifi_get_channel(&ch, &sec);
  return ch;
}

bool espnow_channel_island(uint8_t* sta_channel) {
  wifi_ap_record_t ap;
  if (esp_wifi_sta_get_ap_info(&ap) != ESP_OK) return false;  // STA nicht verbunden
  if (sta_channel) *sta_channel = ap.primary;
  return ap.primary != (g_cfg.channel ? g_cfg.channel : kKanalMesh);  // 0 = aktueller Kanal: Kanalregel
}

bool espnow_long_range() { return g_cfg.allhoeren ? g_sende_lr : g_cfg.long_range; }

void espnow_sende_lr(bool lr) {
  g_sende_lr = lr;
  bcast_rate(lr);
}

bool espnow_send_beide(const uint8_t* data, size_t len) {
  if (!g_gestartet) return false;
  if (!g_cfg.allhoeren) return espnow_send(data, len);
  uint32_t v = g_ok + g_fail;
  bool ok = espnow_send(data, len);  // zuerst in der eingestellten Art
  warten(v);
  bcast_rate(!g_sende_lr);
  v = g_ok + g_fail;
  ok = espnow_send(data, len) && ok;  // dann in der anderen
  warten(v);
  bcast_rate(g_sende_lr);
  return ok;
}

}  // namespace bcon

#endif
