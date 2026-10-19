#include "aussen.h"

#include <stdio.h>
#include <string.h>

#include "../krypto/hmac.h"

#ifdef ESP_PLATFORM
#include <esp_netif.h>
#include <esp_netif_net_stack.h>
#include <freertos/FreeRTOS.h>
#include <lwip/netif.h>
#include <lwip/inet.h>
#include <lwip/sockets.h>
#endif

namespace bcon {
namespace aussen {

void iid_aus_geheimnis(const uint8_t geheim[32], uint8_t iid[8]) {
  static const char kInfo[] = "bcon-ipv6-v1";
  uint8_t h[32];
  hmac_sha256(geheim, 32, kInfo, sizeof kInfo - 1, h);
  memcpy(iid, h, 8);
  memset(h, 0, sizeof h);
  iid[0] &= static_cast<uint8_t>(~0x02);  // u-Bit 0: lokal vergeben
  if (!(iid[0] | iid[1] | iid[2] | iid[3] | iid[4] | iid[5] | iid[6] | iid[7]))
    iid[7] = 1;  // ::0 waere die Subnet-Router-Anycast-Adresse
}

void iid_text(const uint8_t iid[8], char* out, size_t cap) {
  snprintf(out, cap, "::%x:%x:%x:%x", (iid[0] << 8) | iid[1], (iid[2] << 8) | iid[3], (iid[4] << 8) | iid[5],
           (iid[6] << 8) | iid[7]);
}

#ifdef ESP_PLATFORM
namespace {

uint8_t g_iid[8];
bool g_bereit = false;
const char* g_netif = "WIFI_STA_DEF";
portMUX_TYPE g_mux = portMUX_INITIALIZER_UNLOCKED;
uint8_t g_adr[16];  // zuletzt angelegte Adresse (unter g_mux)
bool g_adr_ok = false;

esp_netif_t* nif() { return esp_netif_get_handle_from_ifkey(g_netif); }

bool ist_global(const esp_ip6_addr_t& a) {
  const uint8_t* b = reinterpret_cast<const uint8_t*>(a.addr);
  return (b[0] & 0xE0) == 0x20;  // 2000::/3
}

}  // namespace

void start(const uint8_t geheim[32], const char* netif) {
  g_netif = netif;
  iid_aus_geheimnis(geheim, g_iid);
  g_bereit = true;
}

bool tick(char* meldung, size_t cap) {
  esp_netif_t* n = nif();
  if (!g_bereit || !n) return false;
  // Praefix aus einer SLAAC-Adresse, bevorzugt (preferred) vor veraltet (deprecated): Nach einem Praefixwechsel
  // behaelt lwIP die alte SLAAC-Adresse bis zum Ende ihrer Gueltigkeit und die selbst angelegte abgeleitete Adresse
  // fuer immer. Frueher nahm tick() das Praefix der vorhandenen abgeleiteten Adresse -> blieb beim alten Praefix
  // haengen, bis zum Neustart (Relay 19.10.2026: af5a:b400 statt afb4:3e00, von aussen nicht erreichbar).
  struct netif* ln = static_cast<struct netif*>(esp_netif_get_netif_impl(n));
  if (!ln) return false;
  const uint8_t* praefix = nullptr;
  const uint8_t* abgeleitet = nullptr;
  bool bevorzugt = false;
  for (int i = 0; i < LWIP_IPV6_NUM_ADDRESSES; ++i) {
    uint8_t st = netif_ip6_addr_state(ln, i);
    if (!ip6_addr_isvalid(st)) continue;
    const uint8_t* b = reinterpret_cast<const uint8_t*>(netif_ip6_addr(ln, i)->addr);
    if ((b[0] & 0xE0) != 0x20) continue;  // nur global (2000::/3)
    if (!memcmp(b + 8, g_iid, 8)) {
      abgeleitet = b;
      continue;
    }
    bool p = ip6_addr_ispreferred(st);
    if (!praefix || (p && !bevorzugt)) praefix = b, bevorzugt = p;
  }
  if (!praefix) praefix = abgeleitet;  // ohne SLAAC: vorhandene abgeleitete Adresse behalten
  if (!praefix) {
    portENTER_CRITICAL(&g_mux);
    g_adr_ok = false;
    portEXIT_CRITICAL(&g_mux);
    return false;
  }
  bool schon = abgeleitet && !memcmp(abgeleitet, praefix, 8);
  if (abgeleitet && !schon) {  // Praefixwechsel: alte abgeleitete Adresse entfernen
    esp_ip6_addr_t a = {};
    memcpy(a.addr, abgeleitet, 16);
    esp_netif_remove_ip6_address(n, &a);
  }
  uint8_t ziel[16];
  memcpy(ziel, praefix, 8);
  memcpy(ziel + 8, g_iid, 8);
  bool etwas = false;
  if (!schon) {
    esp_ip6_addr_t a = {};
    memcpy(a.addr, ziel, 16);
    esp_err_t e = esp_netif_add_ip6_address(n, a, true);
    char t[48];
    inet_ntop(AF_INET6, ziel, t, sizeof t);
    if (e == ESP_OK)
      snprintf(meldung, cap, "Adresse nach aussen %s angelegt", t);
    else
      snprintf(meldung, cap, "%s nicht angelegt (%s)", t, esp_err_to_name(e));
    if (e != ESP_OK) return true;
    etwas = true;
  }
  portENTER_CRITICAL(&g_mux);
  memcpy(g_adr, ziel, 16);
  g_adr_ok = true;
  portEXIT_CRITICAL(&g_mux);
  return etwas;
}

bool aktuell(char out[48], uint8_t bin[16], bool slaac) {
  if (slaac) {
    esp_netif_t* n = nif();
    esp_ip6_addr_t alle[CONFIG_LWIP_IPV6_NUM_ADDRESSES];
    int k = n ? esp_netif_get_all_ip6(n, alle) : 0;
    for (int i = 0; i < k; ++i) {
      const uint8_t* b = reinterpret_cast<const uint8_t*>(alle[i].addr);
      if (ist_global(alle[i]) && (!g_bereit || memcmp(b + 8, g_iid, 8))) {
        memcpy(bin, b, 16);
        return inet_ntop(AF_INET6, bin, out, 48) != nullptr;
      }
    }
    return false;
  }
  portENTER_CRITICAL(&g_mux);
  bool ok = g_adr_ok;
  if (ok) memcpy(bin, g_adr, 16);
  portEXIT_CRITICAL(&g_mux);
  return ok && inet_ntop(AF_INET6, bin, out, 48) != nullptr;
}

void interface_id(char* out, size_t cap) {
  if (!g_bereit) {
    snprintf(out, cap, "-");
    return;
  }
  iid_text(g_iid, out, cap);
}
#endif

}  // namespace aussen
}  // namespace bcon
