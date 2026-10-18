#include "captive.h"

#include <stdio.h>
#include <string.h>

namespace bcon {
namespace captive {

namespace {

constexpr const char* kApple = "<HTML><HEAD><TITLE>Success</TITLE></HEAD><BODY>Success</BODY></HTML>";

struct Pruef {
  const char* pfad;
  int code;
  const char* typ;
  const char* text;
};

// Antworten, die das jeweilige OS als "Internet da" erkennt (Formate wie die Box).
const Pruef kPruef[] = {
    {"/generate_204", 204, "text/plain", ""},  // Android, Chrome
    {"/gen_204", 204, "text/plain", ""},
    {"/hotspot-detect.html", 200, "text/html", kApple},  // Apple
    {"/library/test/success.html", 200, "text/html", kApple},
    {"/connecttest.txt", 200, "text/plain", "Microsoft Connect Test"},  // Windows 10/11
    {"/ncsi.txt", 200, "text/plain", "Microsoft NCSI"},                // Windows aelter
    {"/success.txt", 200, "text/plain", "success"},                    // Firefox
};

// Laenge des Pfads ohne Query/Fragment.
size_t pfad_len(const char* p) {
  size_t n = 0;
  while (p[n] && p[n] != '?' && p[n] != '#') ++n;
  return n;
}

bool gleich_pfad(const char* p, size_t n, const char* soll) { return strlen(soll) == n && memcmp(p, soll, n) == 0; }

char klein(char c) { return c >= 'A' && c <= 'Z' ? static_cast<char>(c + 32) : c; }

// host == soll (ohne Gross/Klein), wahlweise mit ":port" dahinter.
bool host_passt(const char* host, const char* soll) {
  if (!soll || !*soll) return false;
  size_t i = 0;
  for (; soll[i]; ++i)
    if (klein(host[i]) != klein(soll[i])) return false;  // host[i] == 0 faellt hier auch heraus
  return host[i] == 0 || host[i] == ':';
}

Antwort erfolg_leer() {
  Antwort a;
  a.art = Art::kErfolg;
  a.code = 204;
  a.typ = "text/plain";
  a.text = "";
  return a;
}

Antwort portal_antwort() {
  Antwort a;
  a.art = Art::kPortal;
  a.code = 302;
  return a;
}

}  // namespace

int Fenster::finden(uint32_t ip) const {
  for (size_t i = 0; i < n_; ++i)
    if (e_[i].ip == ip) return static_cast<int>(i);
  return -1;
}

bool Fenster::im_fenster(uint32_t ip, uint32_t jetzt_ms) const {
  int i = finden(ip);
  return i >= 0 && jetzt_ms - e_[i].erst_ms < dauer_;  // ueberlauffest (uint32-Differenz)
}

bool Fenster::portal(uint32_t ip, uint32_t jetzt_ms) {
  int i = finden(ip);
  if (i >= 0) return jetzt_ms - e_[i].erst_ms < dauer_;
  // neuer Client: merken (Ringpuffer, aeltester faellt heraus) und Portal zeigen
  e_[schreib_] = {ip, jetzt_ms};
  schreib_ = (schreib_ + 1) % kMaxClients;
  if (n_ < kMaxClients) ++n_;
  return true;
}

bool pruefadresse(const char* pfad, Antwort* ok) {
  if (!pfad) return false;
  size_t n = pfad_len(pfad);
  for (const Pruef& p : kPruef) {
    if (!gleich_pfad(pfad, n, p.pfad)) continue;
    if (ok) {
      ok->art = Art::kErfolg;
      ok->code = p.code;
      ok->typ = p.typ;
      ok->text = p.text;
      ok->captive = false;
    }
    return true;
  }
  return false;
}

Antwort entscheide(const char* pfad, const char* host, const char* eigen_ip, const char* eigen_name,
                   uint32_t client_ip, uint32_t jetzt_ms, Fenster& f) {
  if (!pfad) pfad = "";
  Antwort ok;
  if (pruefadresse(pfad, &ok)) return f.portal(client_ip, jetzt_ms) ? portal_antwort() : ok;
  if (gleich_pfad(pfad, pfad_len(pfad), kApiPfad)) {
    // RFC 8908: Abfrage durch das OS zaehlt wie ein erster Kontakt (Fenster beginnt).
    Antwort a;
    a.art = Art::kApi;
    a.code = 200;
    a.typ = kApiTyp;
    a.captive = f.portal(client_ip, jetzt_ms);
    return a;
  }
  // Fremder Host: kam ueber die DNS-Umleitung (Handy fragt irgendeine Seite an).
  if (host && *host && !host_passt(host, eigen_ip) && !host_passt(host, eigen_name))
    return f.portal(client_ip, jetzt_ms) ? portal_antwort() : erfolg_leer();  // 204: Verbindung haelt
  Antwort a;  // eigene Webseite
  return a;
}

size_t rfc8908(const char* url, bool captive, char* out, size_t cap) {
  if (!out || !cap) return 0;
  out[0] = 0;
  if (url)
    for (const char* p = url; *p; ++p)
      if (*p == '"' || *p == '\\' || static_cast<unsigned char>(*p) < 0x20) return 0;  // kein JSON-Einschleusen
  int k = (url && *url) ? snprintf(out, cap, "{\"captive\":%s,\"user-portal-url\":\"%s\"}", captive ? "true" : "false", url)
                        : snprintf(out, cap, "{\"captive\":%s}", captive ? "true" : "false");
  if (k < 0 || static_cast<size_t>(k) >= cap) {
    out[0] = 0;
    return 0;
  }
  return static_cast<size_t>(k);
}

}  // namespace captive
}  // namespace bcon

#ifdef ESP_PLATFORM
#include <Arduino.h>
#include <DNSServer.h>
#include <esp_idf_version.h>
#include <esp_netif.h>

namespace bcon {
namespace captive {

namespace {
DNSServer* g_dns = nullptr;
char g_url[128];  // muss leben, solange der DHCP-Server laeuft (esp_netif kopiert nur den Zeiger)
}  // namespace

bool dns_start(const uint8_t ip[4]) {
  if (!ip) return false;
  if (!g_dns) g_dns = new DNSServer();
  g_dns->stop();
  g_dns->setErrorReplyCode(DNSReplyCode::NoError);
  return g_dns->start(53, "*", IPAddress(ip[0], ip[1], ip[2], ip[3]));
}

void dns_stop() {
  if (!g_dns) return;
  g_dns->stop();
  delete g_dns;
  g_dns = nullptr;
}

void dns_loop() {
  if (g_dns) g_dns->processNextRequest();
}

bool dns_aktiv() { return g_dns != nullptr; }

bool dhcp_portal_url(const char* url) {
#if ESP_IDF_VERSION >= ESP_IDF_VERSION_VAL(5, 0, 0)
  if (!url || !*url || strlen(url) >= sizeof g_url) return false;
  esp_netif_t* nif = esp_netif_get_handle_from_ifkey("WIFI_AP_DEF");
  if (!nif) return false;
  // Optionen lassen sich nur bei gestopptem DHCP-Server setzen.
  esp_netif_dhcp_status_t st = ESP_NETIF_DHCP_INIT;
  esp_netif_dhcps_get_status(nif, &st);
  bool lief = st == ESP_NETIF_DHCP_STARTED;
  if (lief) esp_netif_dhcps_stop(nif);
  snprintf(g_url, sizeof g_url, "%s", url);
  esp_err_t e = esp_netif_dhcps_option(nif, ESP_NETIF_OP_SET, ESP_NETIF_CAPTIVEPORTAL_URI, g_url, strlen(g_url));
  if (lief) esp_netif_dhcps_start(nif);
  return e == ESP_OK;
#else
  (void)url;
  return false;  // aeltere ESP-IDF: keine Option 114
#endif
}

}  // namespace captive
}  // namespace bcon
#endif
