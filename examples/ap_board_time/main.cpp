// Beispiel bcon-core: AP_STA mit gleichzeitigem ESP-NOW, Kanal-Insel-Warnung, Board-Betrieb, Systemzeit.
//
// Abnahme "ap": AP auf Kanal 1 + ESP-NOW. Optional STA: unten STA_SSID/STA_PASS setzen. Haengt die Station an
// einem AP auf einem anderen Kanal, erscheint alle 10 s die Kanal-Insel-Warnung. Auto-Hotspot schaltet den AP
// 15 s nach Verbindung aus und 15 s nach Verlust wieder an.
// BOOT-Taste in der ersten Minute 10 s halten: Ruecksetz-Rueckruf + Neustart. Serielle Eingabe "r": Neustart
// vormerken (wie aus einem Webhandler).
#include <Arduino.h>
#include <WiFi.h>

#include <bcon/wlan/ap.h>
#include <bcon/system/board.h>
#include <bcon/funk/espnow.h>
#include <bcon/system/systime.h>
#include <bcon/netz/tls_mem.h>
#include <bcon/wlan/wifi_util.h>

#ifndef STA_SSID
#define STA_SSID ""  // z. B. -DSTA_SSID=\"bcon-tower\" -DSTA_PASS=\"...\"
#define STA_PASS ""
#endif

namespace {
void on_reset() { Serial.println("[bsp] Ruecksetzen (hier: Einstellungen loeschen)"); }
}  // namespace

void setup() {
  bcon::wifi_static_buffers();
  bcon::tls_mem_install();
  Serial.begin(115200);
  delay(1500);
  bcon::ap_sta_mesh_mode();
  bcon::wifi_country_de();
  bcon::wifi_reason_track();
  bcon::ApConfig ap;
  ap.ssid = "bcon-core-ap";
  ap.ip[0] = 192, ap.ip[1] = 168, ap.ip[2] = 112, ap.ip[3] = 1;
  bcon::ap_start(ap);
  bcon::espnow_begin();
  if (STA_SSID[0]) WiFi.begin(STA_SSID, STA_PASS);
  bcon::board_reset_button(9, on_reset);
  bcon::time_tz_de();
  Serial.printf("[bsp] AP %s Kanal %u\n", bcon::ap_active() ? "an" : "AUS", bcon::ap_channel());
}

void loop() {
  bcon::board_loop();
  if (bcon::ap_auto_loop(STA_SSID[0] != 0))
    Serial.printf("[bsp] Auto-Hotspot: AP %s\n", bcon::ap_active() ? "an" : "aus");
  if (Serial.available() && Serial.read() == 'r') bcon::board_restart_request(1000);
  static uint32_t t = 0;
  static uint32_t boot_stamp = millis();
  if (millis() - t > 10000) {
    t = millis();
    uint8_t sta_ch = 0;
    bool island = bcon::espnow_channel_island(&sta_ch);
    char hhmm[8];
    bcon::time_fmt_hhmm(boot_stamp, millis(), hhmm, sizeof hhmm);
    Serial.printf("[bsp] Kanal %u%s, Clients %u, STA %s (%s), %.1f °C, Uhr %s (%s), Start: %s\n",
                  bcon::espnow_channel(), island ? " KANAL-INSEL" : "", bcon::ap_clients(),
                  WiFi.status() == WL_CONNECTED ? "verbunden" : "aus", bcon::wifi_reason(), bcon::board_temp_c(),
                  bcon::time_valid() ? "gueltig" : "fehlt", bcon::time_source_name(bcon::time_source()), hhmm);
    if (island)
      Serial.printf("[bsp] WARNUNG: STA auf Kanal %u, Mesh auf %u -> ESP-NOW hoert das Mesh nicht\n", sta_ch, 1);
  }
}
