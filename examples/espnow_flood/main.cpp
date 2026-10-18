// Beispiel bcon-core: ESP-NOW-Funkschicht + gesteuertes Fluten (Abnahme: 2 C3 tauschen, 3 C3 in Kette fluten).
//
// Jeder Knoten sendet alle 10 s einen Rahmen [Ursprung u32][Nummer u32][Hops u8][Text]. Empfangene neue Rahmen
// werden ausgegeben und mit Hops + 1 weitergeleitet (TTL 7, Jitter 50-200 ms, K = 2). Alle 30 s Zaehler.
// Kette testen: Knoten so weit auseinander stellen, dass A nur B und B nur C hoert (oder LR aus, Sendeleistung
// klein: WiFi.setTxPower(WIFI_POWER_2dBm)).
#include <Arduino.h>
#include <WiFi.h>
#include <esp_mac.h>
#include <string.h>

#include <bcon/wlan/ap.h>
#include <bcon/funk/espnow.h>
#include <bcon/funk/flood.h>
#include <bcon/system/heapwatch.h>
#include <bcon/netz/tls_mem.h>
#include <bcon/wlan/wifi_util.h>

namespace {
bcon::Flood g_flood;
uint32_t g_me = 0, g_seq = 0;

void radio_send(const uint8_t* d, size_t n, void*) { bcon::espnow_send(d, n); }

void send_own() {
  uint8_t f[64];
  ++g_seq;
  memcpy(f, &g_me, 4);
  memcpy(f + 4, &g_seq, 4);
  f[8] = 0;
  int n = snprintf(reinterpret_cast<char*>(f + 9), sizeof f - 9, "hallo %lu", (unsigned long)g_seq);
  g_flood.note_own(g_me, g_seq);
  bcon::espnow_send(f, 9 + n);
}
}  // namespace

void setup() {
  bcon::wifi_static_buffers();
  bcon::tls_mem_install();
  bcon::heapwatch_begin(0);
  Serial.begin(115200);
  delay(1500);
  bcon::ap_sta_mesh_mode();
  bcon::wifi_country_de();
  uint8_t mac[6];
  esp_read_mac(mac, ESP_MAC_WIFI_STA);
  g_me = (uint32_t)mac[2] << 24 | (uint32_t)mac[3] << 16 | (uint32_t)mac[4] << 8 | mac[5];
  bcon::espnow_begin();
  g_flood.begin(8, bcon::kEspNowMaxLen, 256, bcon::kProfileNormal.flood, radio_send, nullptr);
  Serial.printf("[bsp] Knoten %08lX, Kanal %u\n", (unsigned long)g_me, bcon::espnow_channel());
}

void loop() {
  bcon::EspNowFrame f;
  while (bcon::espnow_poll(f)) {
    if (f.len < 9) continue;
    bcon::FloodMsg m{};
    memcpy(&m.origin, f.data, 4);
    memcpy(&m.seq, f.data + 4, 4);
    m.hops = f.data[8];
    m.data = f.data;
    m.len = f.len;
    uint8_t rel[bcon::kEspNowMaxLen];
    memcpy(rel, f.data, f.len);
    rel[8] = m.hops + 1;
    if (g_flood.on_receive(m, rel, f.len, millis()) == bcon::Flood::kFresh)
      Serial.printf("[bsp] neu von %08lX #%lu hops=%u rssi=%d: %.*s\n", (unsigned long)m.origin,
                    (unsigned long)m.seq, m.hops, f.rssi, (int)(f.len - 9), (const char*)f.data + 9);
  }
  g_flood.loop(millis());
  bcon::heapwatch_loop();
  static uint32_t t_send = 0, t_stat = 0;
  if (millis() - t_send > 10000) {
    t_send = millis();
    send_own();
  }
  if (millis() - t_stat > 30000) {
    t_stat = millis();
    bcon::EspNowStats e = bcon::espnow_stats();
    const bcon::FloodStats& s = g_flood.stats();
    Serial.printf("[bsp] rx %lu ovf %lu tx %lu ok %lu fail %lu | neu %lu dup %lu weiter %lu unterdr %lu ttl %lu voll %lu | "
                  "Heap %u\n",
                  (unsigned long)e.rx, (unsigned long)e.rx_overflow, (unsigned long)e.tx, (unsigned long)e.tx_ok,
                  (unsigned long)e.tx_fail, (unsigned long)s.fresh, (unsigned long)s.duplicates,
                  (unsigned long)s.relayed, (unsigned long)s.suppressed, (unsigned long)s.ttl_end,
                  (unsigned long)s.full, (unsigned)ESP.getFreeHeap());
  }
}
