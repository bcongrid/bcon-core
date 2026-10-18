#include "bake.h"

#include <string.h>

#include "../nostr/region.h"

namespace bcon {
namespace bake {

namespace {

char sauber(uint8_t c) { return (c >= 0x20 && c <= 0x7E) ? static_cast<char>(c) : '?'; }

}  // namespace

bool ist_unsere(const uint8_t* ie, size_t n) {
  if (!ie || n < 6 || ie[0] != kElementId || ie[1] < 4 || static_cast<size_t>(ie[1]) + 2 > n) return false;
  return memcmp(ie + 2, kOui, 3) == 0 && ie[5] == kVendorTyp;
}

size_t kodieren(const Paket& p, uint8_t* out, size_t cap) {
  if (!out || p.status > kWarnung) return 0;
  // Region: pruefen und auf Land + 3 Stellen kuerzen (Personen-Stufe, Ortung grob halten)
  char reg[region::kMax + 1] = "";
  char kurz[kRegionMax + 1] = "";
  if (p.region[0] && region::normalisieren(p.region, reg, sizeof reg))
    region::kuerzen(reg, kRegionMax - 2, kurz, sizeof kurz);
  size_t tn = strnlen(p.text, sizeof p.text);
  if (tn > kTextMax) tn = kTextMax;
  size_t nutz = kFest + tn;
  size_t len = 2 + 4 + nutz;
  if (cap < len) return 0;
  uint8_t* o = out;
  *o++ = kElementId;
  *o++ = static_cast<uint8_t>(4 + nutz);
  memcpy(o, kOui, 3);
  o += 3;
  *o++ = kVendorTyp;
  *o++ = kVersion;
  *o++ = p.status;
  memset(o, 0, kRegionMax);
  memcpy(o, kurz, strlen(kurz));
  o += kRegionMax;
  *o++ = static_cast<uint8_t>(p.zaehler & 0xFF);
  *o++ = static_cast<uint8_t>(p.zaehler >> 8);
  *o++ = p.peers;
  *o++ = p.flags;
  for (size_t i = 0; i < tn; ++i) *o++ = static_cast<uint8_t>(sauber(static_cast<uint8_t>(p.text[i])));
  return len;
}

bool lesen(const uint8_t* ie, size_t n, Paket& p) {
  if (!ist_unsere(ie, n)) return false;
  size_t nutz = static_cast<size_t>(ie[1]) - 4;
  const uint8_t* d = ie + 6;
  if (nutz < kFest || nutz > kNutzMax || d[0] != kVersion || d[1] > kWarnung) return false;
  // Region: Zeichen bis zum ersten Nullbyte, danach nur noch Nullbytes; leer oder gueltige Region
  char reg[kRegionMax + 1];
  size_t rn = 0;
  while (rn < kRegionMax && d[2 + rn]) {
    reg[rn] = static_cast<char>(d[2 + rn]);
    ++rn;
  }
  reg[rn] = 0;
  for (size_t i = rn; i < kRegionMax; ++i)
    if (d[2 + i]) return false;
  if (rn && !region::gueltig(reg, rn)) return false;
  Paket q;
  q.status = d[1];
  memcpy(q.region, reg, rn + 1);
  q.zaehler = static_cast<uint16_t>(d[7] | (d[8] << 8));
  q.peers = d[9];
  q.flags = d[10];
  size_t tn = nutz - kFest;
  for (size_t i = 0; i < tn; ++i) q.text[i] = sauber(d[kFest + i]);
  q.text[tn] = 0;
  p = q;
  return true;
}

void Tabelle::eintragen(const uint8_t mac[6], int rssi, uint32_t jetzt_ms, const Paket& p) {
  size_t i = 0;
  while (i < n_ && memcmp(e_[i].mac, mac, 6) != 0) ++i;
  if (i == n_) {
    if (n_ < kMaxGesehen) {
      ++n_;
    } else {  // voll: den am laengsten nicht gehoerten ersetzen (Alter ueberlauffest als Differenz)
      i = 0;
      for (size_t k = 1; k < n_; ++k)
        if (jetzt_ms - e_[k].zuletzt_ms > jetzt_ms - e_[i].zuletzt_ms) i = k;
    }
    memcpy(e_[i].mac, mac, 6);
  }
  if (rssi < -128) rssi = -128;
  if (rssi > 127) rssi = 127;
  e_[i].rssi = static_cast<int8_t>(rssi);
  e_[i].zuletzt_ms = jetzt_ms;
  e_[i].paket = p;
}

size_t Tabelle::aufraeumen(uint32_t jetzt_ms, uint32_t max_alter_ms) {
  if (!max_alter_ms) return 0;
  size_t w = 0, weg = 0;
  for (size_t i = 0; i < n_; ++i) {
    if (jetzt_ms - e_[i].zuletzt_ms > max_alter_ms) {
      ++weg;
      continue;
    }
    if (w != i) e_[w] = e_[i];
    ++w;
  }
  n_ = w;
  return weg;
}

}  // namespace bake
}  // namespace bcon

#ifdef ESP_PLATFORM
#include <Arduino.h>
#include <WiFi.h>
#include <esp_wifi.h>
#include <freertos/FreeRTOS.h>

namespace bcon {
namespace bake {

namespace {
portMUX_TYPE g_mux = portMUX_INITIALIZER_UNLOCKED;
// Tabelle erst bei Gebrauch: als globales Objekt haelt der Konstruktor sie (420 B) in jeder Firmware, die bake
// nur mitlinkt (gemessen im Relay 14.10.). Als lokale static nur, wenn Empfang/Abfrage wirklich benutzt werden.
Tabelle& tab() {
  static Tabelle t;
  return t;
}
uint8_t g_ie[kIeMax];  // zuletzt gesetztes IE (der Treiber bekommt einen Zeiger; Puffer bleibt gueltig)
size_t g_ie_n = 0;
volatile bool g_scan = false;
bool g_ereignis = false;

// Laeuft in der WLAN-Task: kurz halten, nur filtern, lesen und eintragen.
void rueckruf(void*, wifi_vendor_ie_type_t typ, const uint8_t sa[6], const vendor_ie_data_t* ie, int rssi) {
  if (typ != WIFI_VND_IE_TYPE_BEACON && typ != WIFI_VND_IE_TYPE_PROBE_RESP) return;
  if (!ie || !sa) return;
  const uint8_t* b = reinterpret_cast<const uint8_t*>(ie);
  size_t n = 2 + static_cast<size_t>(ie->length);
  Paket p;
  if (!lesen(b, n, p)) return;
  uint32_t t = millis();
  Tabelle& tb = tab();  // statische Initialisierung nie unter der Sperre
  portENTER_CRITICAL(&g_mux);
  tb.eintragen(sa, rssi, t, p);
  portEXIT_CRITICAL(&g_mux);
}

// Nach unserem Scan die Ergebnisliste des Treibers freigeben (Arduino holt sie bei fremden Scans nicht ab).
void scan_fertig(arduino_event_id_t, arduino_event_info_t) {
  if (!g_scan) return;
  g_scan = false;
  esp_wifi_clear_ap_list();
}
}  // namespace

bool bake_setzen(const Paket& p, bool zwingen) {
  uint8_t neu[kIeMax];
  size_t n = kodieren(p, neu, sizeof neu);
  if (!n) return false;
  if (!zwingen && n == g_ie_n && memcmp(neu, g_ie, n) == 0) return true;  // unveraendert
  bake_aus();
  memcpy(g_ie, neu, n);
  // Beacon (passives Lauschen) UND Probe-Antwort: wer aktiv sucht (Handys, Windows, andere ESP), bekommt nur die
  // Probe-Antwort zu sehen - gemessen 14.10. mit tools/bake_lesen.ps1: ohne sie war die Bake unsichtbar.
  if (esp_wifi_set_vendor_ie(true, WIFI_VND_IE_TYPE_BEACON, WIFI_VND_IE_ID_0, g_ie) != ESP_OK) return false;
  g_ie_n = n;
  esp_wifi_set_vendor_ie(true, WIFI_VND_IE_TYPE_PROBE_RESP, WIFI_VND_IE_ID_0, g_ie);
  return true;
}

void bake_aus() {
  if (!g_ie_n) return;
  esp_wifi_set_vendor_ie(false, WIFI_VND_IE_TYPE_BEACON, WIFI_VND_IE_ID_0, nullptr);
  esp_wifi_set_vendor_ie(false, WIFI_VND_IE_TYPE_PROBE_RESP, WIFI_VND_IE_ID_0, nullptr);
  g_ie_n = 0;
}

bool bake_empfang_an() {
  tab();  // anlegen, bevor der Rueckruf (WLAN-Task, unter Sperre) sie braucht
  if (!g_ereignis) {
    WiFi.onEvent(scan_fertig, ARDUINO_EVENT_WIFI_SCAN_DONE);
    g_ereignis = true;
  }
  return esp_wifi_set_vendor_ie_cb(rueckruf, nullptr) == ESP_OK;
}

void bake_empfang_aus() { esp_wifi_set_vendor_ie_cb(nullptr, nullptr); }

bool bake_scan_einmal(uint16_t dauer_ms) {
  uint8_t kanal = 0;
  wifi_second_chan_t zweit;
  if (esp_wifi_get_channel(&kanal, &zweit) != ESP_OK || !kanal) return false;
  wifi_scan_config_t c = {};
  c.channel = kanal;  // nur der aktuelle Kanal: kein Kanalwechsel weg vom Mesh
  c.show_hidden = true;
  c.scan_type = WIFI_SCAN_TYPE_PASSIVE;  // nur lauschen, keine Probe-Anfragen senden
  c.scan_time.passive = dauer_ms;
  g_scan = true;
  if (esp_wifi_scan_start(&c, false) != ESP_OK) {
    g_scan = false;
    return false;
  }
  return true;
}

size_t bake_gesehen(Gesehen* out, size_t max, uint32_t max_alter_ms) {
  uint32_t t = millis();
  size_t k = 0;
  Tabelle& tb = tab();
  portENTER_CRITICAL(&g_mux);
  tb.aufraeumen(t, max_alter_ms);
  for (; out && k < max && k < tb.anzahl(); ++k) out[k] = tb[k];
  portEXIT_CRITICAL(&g_mux);
  return k;
}

}  // namespace bake
}  // namespace bcon
#endif
