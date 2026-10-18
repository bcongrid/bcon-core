#include "wifi_util.h"

#ifdef ESP_PLATFORM
#include <Arduino.h>
#include <Preferences.h>
#include <WiFi.h>
#include <esp_netif.h>
#include <esp_wifi.h>
#include <string.h>

namespace bcon {

namespace {
volatile uint8_t g_reason = 0;
volatile uint32_t g_disc = 0;

void on_disconnect(arduino_event_id_t, arduino_event_info_t info) {
  uint8_t r = info.wifi_sta_disconnected.reason;
  if (r == WIFI_REASON_AUTH_LEAVE || r == WIFI_REASON_ASSOC_LEAVE || r == WIFI_REASON_STA_LEAVING) return;
  g_reason = r;
  g_disc = g_disc + 1;
}

void on_connect(arduino_event_id_t, arduino_event_info_t) { g_reason = 0; }
}  // namespace

void wifi_static_buffers() { WiFi.useStaticBuffers(true); }

void wifi_country_de() { esp_wifi_set_country_code("DE", true); }

void wifi_reason_track() {
  WiFi.onEvent(on_disconnect, ARDUINO_EVENT_WIFI_STA_DISCONNECTED);
  WiFi.onEvent(on_connect, ARDUINO_EVENT_WIFI_STA_GOT_IP);
}

uint8_t wifi_reason_code() { return g_reason; }
uint32_t wifi_disconnects() { return g_disc; }
const char* wifi_reason() { return wifi_reason_text(g_reason); }

const char* wifi_reason_text(uint8_t code) {
  switch (code) {
    case 0: return "";
    case WIFI_REASON_NO_AP_FOUND: return "Netz nicht gefunden (nur 5 GHz? ausser Reichweite?)";
    case WIFI_REASON_AUTH_FAIL:
    case WIFI_REASON_4WAY_HANDSHAKE_TIMEOUT:
    case WIFI_REASON_HANDSHAKE_TIMEOUT:
    case WIFI_REASON_MIC_FAILURE: return "Passwort falsch";
    case WIFI_REASON_NO_AP_FOUND_W_COMPATIBLE_SECURITY:
    case WIFI_REASON_NO_AP_FOUND_IN_AUTHMODE_THRESHOLD: return "Sicherheitsmodus nicht unterstuetzt";
    case WIFI_REASON_NO_AP_FOUND_IN_RSSI_THRESHOLD: return "Signal zu schwach";
    case WIFI_REASON_ASSOC_FAIL:
    case WIFI_REASON_ASSOC_TOOMANY:
    case WIFI_REASON_AUTH_EXPIRE:
    case WIFI_REASON_CONNECTION_FAIL: return "Verbindung abgelehnt";
    case WIFI_REASON_BEACON_TIMEOUT: return "Verbindung abgerissen (Signal)";
    default: {
      static char t[24];
      snprintf(t, sizeof t, "Grund %u", static_cast<unsigned>(code));
      return t;
    }
  }
}

bool wifi_fix_get(const char* prefix, WifiFix& f) {
  Preferences p;
  if (!p.begin("bwifi", true)) return false;
  bool ok = p.getBytes("fix", &f, sizeof f) == sizeof f;
  p.end();
  if (!ok) return false;
  f.ssid[sizeof f.ssid - 1] = 0;
  if (!f.ssid[0] || f.channel < 1 || f.channel > 13) return false;
  return !prefix || strncmp(f.ssid, prefix, strlen(prefix)) == 0;
}

bool wifi_fix_store_current() {
  if (WiFi.status() != WL_CONNECTED) return false;
  WifiFix n = {};
  snprintf(n.ssid, sizeof n.ssid, "%s", WiFi.SSID().c_str());
  const uint8_t* b = WiFi.BSSID();
  if (!b) return false;
  memcpy(n.bssid, b, 6);
  n.channel = static_cast<uint8_t>(WiFi.channel());
  WifiFix old;
  if (wifi_fix_get(nullptr, old) && memcmp(&old, &n, sizeof n) == 0) return true;
  Preferences p;
  if (!p.begin("bwifi", false)) return false;
  p.putBytes("fix", &n, sizeof n);
  p.end();
  return true;
}

void wifi_fix_clear() {
  Preferences p;
  if (p.begin("bwifi", false)) {
    p.remove("fix");
    p.end();
  }
}

void wifi_begin_fix(const WifiFix& f, const char* pass) { WiFi.begin(f.ssid, pass, f.channel, f.bssid); }

bool wifi_dns_reparieren() {
  esp_netif_t* nif = esp_netif_get_handle_from_ifkey("WIFI_STA_DEF");
  if (!nif) return false;
  esp_netif_dns_info_t haupt, ersatz;
  if (esp_netif_get_dns_info(nif, ESP_NETIF_DNS_MAIN, &haupt) != ESP_OK) return false;
  if (haupt.ip.type != ESP_IPADDR_TYPE_V6) return false;
  // Gemessen am Relay: Die FRITZ!Box meldet eine ULA (fd00::/8), lwIP erreicht sie ohne eigene ULA-Adresse
  // nicht; link-lokale (fe80::) gehen ohne Schnittstellenangabe ebenso wenig. Darum: gibt es einen IPv4-Server,
  // kommt er immer nach vorn - er loest auch AAAA-Namen auf, es geht nichts verloren.
  // Ersatz: ein IPv4-Server aus dem zweiten Eintrag; ist der leer (der IPv6-Server hat den DHCP-Eintrag
  // verdraengt), das IPv4-Gateway - Heimrouter wie die FRITZ!Box beantworten DNS selbst.
  bool ok = esp_netif_get_dns_info(nif, ESP_NETIF_DNS_BACKUP, &ersatz) == ESP_OK &&
            ersatz.ip.type == ESP_IPADDR_TYPE_V4 && ersatz.ip.u_addr.ip4.addr != 0;
  if (!ok) {
    esp_netif_ip_info_t ip;
    if (esp_netif_get_ip_info(nif, &ip) != ESP_OK || ip.gw.addr == 0) return false;
    ersatz = {};
    ersatz.ip.type = ESP_IPADDR_TYPE_V4;
    ersatz.ip.u_addr.ip4 = ip.gw;
  }
  return esp_netif_set_dns_info(nif, ESP_NETIF_DNS_MAIN, &ersatz) == ESP_OK;
}

}  // namespace bcon

#endif
