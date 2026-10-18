#include "ap.h"

#ifdef ESP_PLATFORM
#include <Arduino.h>
#include <WiFi.h>
#include <string.h>

namespace bcon {

namespace {
ApConfig g_cfg;
char g_ssid[33] = "", g_pass[65] = "";
bool g_active = false, g_have_cfg = false;
uint8_t g_ch = 0;
}  // namespace

void ap_sta_mesh_mode() {
  WiFi.mode(WIFI_AP_STA);
  WiFi.setSleep(false);
}

bool ap_start(const ApConfig& cfg) {
  // Zeiger des Aufrufers nicht behalten: SSID/Schluessel kopieren
  snprintf(g_ssid, sizeof g_ssid, "%s", cfg.ssid ? cfg.ssid : "bcon");
  snprintf(g_pass, sizeof g_pass, "%s", cfg.pass ? cfg.pass : "");
  g_cfg = cfg;
  g_cfg.ssid = g_ssid;
  g_cfg.pass = g_pass;
  g_have_cfg = true;
  return ap_restart();
}

bool ap_restart() {
  if (!g_have_cfg) return false;
  int ch = WiFi.status() == WL_CONNECTED ? WiFi.channel() : g_cfg.channel;  // ein Funkteil: STA-Kanal gilt
  if (ch < 1 || ch > 13) ch = g_cfg.channel ? g_cfg.channel : 1;
  if (g_cfg.ip[0]) {
    IPAddress ip(g_cfg.ip[0], g_cfg.ip[1], g_cfg.ip[2], g_cfg.ip[3]);
    WiFi.softAPConfig(ip, ip, IPAddress(255, 255, 255, 0));
  }
  const char* pass = strlen(g_pass) >= 8 ? g_pass : "";
  g_active = WiFi.softAP(g_ssid, pass, ch, g_cfg.hidden ? 1 : 0, g_cfg.max_clients);
  g_ch = static_cast<uint8_t>(ch);
  return g_active;
}

void ap_stop() {
  WiFi.softAPdisconnect(false);
  g_active = false;
}

bool ap_active() { return g_active; }
bool ap_hidden() { return g_cfg.hidden; }
uint8_t ap_channel() { return g_ch; }
uint8_t ap_clients() { return g_active ? WiFi.softAPgetStationNum() : 0; }

bool ap_auto_loop(bool enabled, uint32_t debounce_ms) {
  static uint32_t since = 0;
  static bool last = false;
  if (!enabled) return false;
  bool sta = WiFi.status() == WL_CONNECTED;
  if (sta != last) {
    last = sta;
    since = millis();
  }
  if (millis() - since <= debounce_ms) return false;
  bool want = !sta;  // STA an -> AP aus; STA weg -> AP an
  if (want == g_active) return false;
  if (want)
    ap_restart();
  else
    ap_stop();
  return true;
}

}  // namespace bcon

#endif
