#include "wifi_sta.h"

#ifdef ESP_PLATFORM
#include <Arduino.h>
#include <Preferences.h>
#include <WiFi.h>
#include <esp_wifi.h>
#include <string.h>

#include "wifi_util.h"

namespace bcon {

namespace {

constexpr uint32_t kTryMs = 20000;         // ein Zugang bekommt 20 s
constexpr uint32_t kLostMs = 60000;        // im Betrieb: so lange darf die eigene Wiederverbindung probieren
constexpr uint32_t kApAfterMs = 600000;    // Rueckfall-Hotspot nach 10 min ohne Verbindung
constexpr uint32_t kRescanMs = 120000;     // ohne Treffer: erneut suchen
constexpr uint32_t kTestMs = 60000;        // Probe eines neuen Zugangs

enum class St : uint8_t { Connecting, Scanning, Connected, Waiting };

StaZugaenge g_z;
St g_st = St::Waiting;
int g_cur = 0;                 // Zugang, mit dem gerade verbunden bzw. probiert wird
int g_cand[kStaSlots];         // Kandidaten nach Signalstaerke (Suche)
int g_ncand = 0, g_icand = 0;
uint32_t g_t0 = 0;             // Beginn des aktuellen Zustands
uint32_t g_limit = kTryMs;     // Wartezeit im Zustand Connecting
uint32_t g_offline_since = 0;  // seit wann ohne Verbindung (0 = verbunden)
bool g_ap = false;
int g_test_prev = 0;           // >0: Probe laeuft, danach zurueck zu diesem Zugang
uint32_t g_test_t0 = 0;
volatile int g_req_test = 0;   // Probe angefordert (anderer Task), ausgefuehrt in sta_loop
uint8_t g_kanal = 0;

const char* ssid(int i) { return g_z.ssid ? g_z.ssid(i) : ""; }
const char* pass(int i) { return g_z.pass ? g_z.pass(i) : ""; }
int fest() { return g_z.fest ? g_z.fest() : 0; }
const char* ap_pass() { return g_z.ap_pass ? g_z.ap_pass() : ""; }
bool usable(int i) { return i >= 1 && i <= kStaSlots && ssid(i) && ssid(i)[0]; }

int load_last() {
  Preferences p;
  int v = 0;
  if (p.begin("wifi", true)) {
    v = p.getUChar("last", 0);
    p.end();
  }
  return v;
}

void save_last(int i) {
  if (load_last() == i) return;
  Preferences p;
  if (p.begin("wifi", false)) {
    p.putUChar("last", static_cast<uint8_t>(i));
    p.end();
  }
}

void connect(int i) {
  g_cur = i;
  g_st = St::Connecting;
  g_t0 = millis();
  g_limit = kTryMs;
  WiFi.disconnect(false, false);
  WiFi.begin(ssid(i), pass(i));
  Serial.printf("[wifi] verbinde Zugang %d: %s\n", i, ssid(i));
}

void start_scan() {
  g_st = St::Scanning;
  g_t0 = millis();
  WiFi.disconnect(false, false);
  WiFi.scanNetworks(true, false);
}

// Naechster Kandidat aus der Suche, sonst warten und spaeter erneut suchen.
void next_candidate() {
  if (g_icand < g_ncand) {
    connect(g_cand[g_icand++]);
    return;
  }
  g_st = St::Waiting;
  g_t0 = millis();
}

void ap_on() {
  if (g_ap || strlen(ap_pass()) < 8) return;
  uint8_t mac[6];
  WiFi.macAddress(mac);
  char ap[40];
  snprintf(ap, sizeof ap, "%s-%02X%02X", g_z.ap_praefix, mac[4], mac[5]);
  WiFi.mode(WIFI_AP_STA);
  g_ap = WiFi.softAP(ap, ap_pass());
  Serial.printf("[wifi] kein Zugang erreichbar: Rueckfall-Hotspot %s %s (192.168.4.1)\n", ap, g_ap ? "an" : "FEHLER");
}

void ap_off() {
  if (!g_ap) return;
  WiFi.softAPdisconnect(true);
  WiFi.mode(WIFI_STA);
  g_ap = false;
  Serial.println("[wifi] Rueckfall-Hotspot aus");
}

void kanal_pruefen() {
  uint8_t ch = 0;
  wifi_second_chan_t sec;
  if (esp_wifi_get_channel(&ch, &sec) != ESP_OK || !ch || ch == g_kanal) return;
  uint8_t alt = g_kanal;
  g_kanal = ch;
  if (alt) Serial.printf("[wifi] Kanal %u -> %u\n", alt, ch);
  if (g_z.kanal_neu) g_z.kanal_neu(ch);
}

}  // namespace

void sta_begin(const StaZugaenge& z) {
  g_z = z;
  WiFi.setHostname(g_z.hostname);
  WiFi.mode(WIFI_STA);
  wifi_country_de();
  WiFi.setAutoReconnect(true);
  if (g_z.ps_aus) WiFi.setSleep(false);
  wifi_reason_track();
  g_offline_since = millis() | 1;
  int first = usable(fest()) ? fest() : usable(load_last()) ? load_last() : 0;
  for (int i = 1; !first && i <= kStaSlots; ++i)
    if (usable(i)) first = i;
  if (!first) {
    Serial.println("[wifi] kein Zugang eingetragen");
    kanal_pruefen();
    return;
  }
  connect(first);
  while (WiFi.status() != WL_CONNECTED && millis() - g_t0 < kTryMs) delay(100);
  sta_loop();
}

void sta_loop() {
  kanal_pruefen();
  if (int req = g_req_test) {
    g_req_test = 0;
    if (!g_test_prev) g_test_prev = usable(g_cur) ? g_cur : req;
    g_test_t0 = millis();
    connect(req);
    return;
  }
  uint32_t now = millis();
  bool up = WiFi.status() == WL_CONNECTED;

  if (up && g_st != St::Connected) {
    g_st = St::Connected;
    g_offline_since = 0;
    g_test_prev = 0;
    save_last(g_cur);
    Serial.printf("[wifi] verbunden Zugang %d %s, %s RSSI %d\n", g_cur, ssid(g_cur), WiFi.localIP().toString().c_str(),
                  WiFi.RSSI());
    ap_off();
    return;
  }
  if (!up && g_st == St::Connected) {
    g_st = St::Connecting;  // Treiber verbindet selbst wieder; nach kLostMs uebernehmen wir
    g_t0 = now;
    g_limit = kLostMs;
    g_ncand = g_icand = 0;
    g_offline_since = now | 1;
    Serial.printf("[wifi] Verbindung verloren (%s)\n", sta_reason());
  }
  if (up) return;

  if (!g_ap && g_offline_since && now - g_offline_since > kApAfterMs) ap_on();

  // Probe eines Zugangs gescheitert: zurueck zum vorherigen
  if (g_test_prev && now - g_test_t0 > kTestMs) {
    int back = g_test_prev;
    g_test_prev = 0;
    Serial.printf("[wifi] Probe Zugang %d ohne Verbindung (%s), zurueck zu %d\n", g_cur, sta_reason(), back);
    connect(back);
    return;
  }
  if (g_test_prev) return;

  int fixed = usable(fest()) ? fest() : 0;
  switch (g_st) {
    case St::Connecting: {
      if (now - g_t0 < g_limit) return;
      if (fixed) {
        connect(fixed);
      } else if (g_icand > 0 && g_icand < g_ncand) {
        next_candidate();
      } else {
        start_scan();
      }
      return;
    }
    case St::Scanning: {
      int n = WiFi.scanComplete();
      if (n == WIFI_SCAN_RUNNING && now - g_t0 < 15000) return;
      g_ncand = g_icand = 0;
      int rssi[kStaSlots];
      for (int k = 0; k < n; ++k)
        for (int i = 1; i <= kStaSlots; ++i) {
          if (!usable(i) || WiFi.SSID(k) != ssid(i)) continue;
          bool seen = false;
          for (int j = 0; j < g_ncand; ++j) seen |= g_cand[j] == i;
          if (seen) continue;
          int r = WiFi.RSSI(k), pos = g_ncand++;
          while (pos > 0 && rssi[pos - 1] < r) {
            g_cand[pos] = g_cand[pos - 1];
            rssi[pos] = rssi[pos - 1];
            --pos;
          }
          g_cand[pos] = i;
          rssi[pos] = r;
        }
      WiFi.scanDelete();
      Serial.printf("[wifi] Suche: %d bekannte Zugaenge in Reichweite\n", g_ncand);
      next_candidate();
      return;
    }
    case St::Waiting:
      if (now - g_t0 > (g_ap ? kRescanMs : kTryMs)) start_scan();
      return;
    case St::Connected:
      return;
  }
}

int sta_slot() { return WiFi.status() == WL_CONNECTED ? g_cur : 0; }
bool sta_ap_active() { return g_ap; }
bool sta_testing() { return g_test_prev != 0; }
uint8_t sta_kanal() { return g_kanal; }

const char* sta_state() {
  static const char* const kSt[] = {"verbindet", "sucht", "verbunden", "wartet"};
  return kSt[static_cast<int>(g_st)];
}

const char* sta_reason() { return wifi_reason(); }

bool sta_test(int slot) {
  if (!usable(slot)) return false;
  g_req_test = slot;
  return true;
}

}  // namespace bcon
#endif
