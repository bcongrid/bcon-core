#include "dyndns.h"

#include <stdio.h>
#include <string.h>

#include "base64.h"

namespace bcon {
namespace dyndns {

namespace {

bool name_ok(const char* n) {  // Rechnername: a-z A-Z 0-9 . -  (kein Leerzeichen, keine Steuerzeichen)
  if (!*n) return false;
  for (const char* p = n; *p; ++p) {
    char c = *p;
    if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '.' || c == '-'))
      return false;
  }
  return true;
}

bool v4_ok(const char* s) {
  if (!strcmp(s, "auto")) return true;
  int teile = 0, zahl = -1;
  for (const char* p = s;; ++p) {
    if (*p >= '0' && *p <= '9') {
      zahl = (zahl < 0 ? 0 : zahl) * 10 + (*p - '0');
      if (zahl > 255) return false;
    } else if (*p == '.' || !*p) {
      if (zahl < 0) return false;
      ++teile;
      zahl = -1;
      if (!*p) break;
    } else {
      return false;
    }
  }
  return teile == 4;
}

bool v6_ok(const char* s) {  // grob: Hexziffern und ':' (genau pruefen tut der Dienst)
  size_t n = strlen(s);
  if (n < 2 || n > 45) return false;
  int dp = 0;
  for (const char* p = s; *p; ++p) {
    char c = *p;
    if (c == ':') ++dp;
    else if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F') || c == '.')) return false;
  }
  return dp >= 2;
}

// Benutzername fuer Basic Auth: ':' als %3A (wie No-IP DUC, RFC 7617 erlaubt keinen ':' im Benutzer)
void basic(const char* user, const char* pass, char* out, size_t cap) {
  char roh[170];
  size_t k = 0;
  for (const char* p = user; *p && k + 4 < sizeof roh; ++p) {
    if (*p == ':') {
      memcpy(roh + k, "%3A", 3);
      k += 3;
    } else {
      roh[k++] = *p;
    }
  }
  roh[k++] = ':';
  for (const char* p = pass; *p && k + 1 < sizeof roh; ++p) roh[k++] = *p;
  int n = snprintf(out, cap, "Basic ");
  base64_kodieren(reinterpret_cast<const uint8_t*>(roh), k, out + n, cap - static_cast<size_t>(n));
}

// Query-Wert: nur unbedenkliche Zeichen roh, alles andere %XX
size_t anhaengen(char* z, size_t cap, size_t k, const char* s) {
  static const char* kH = "0123456789ABCDEF";
  for (const char* p = s; *p && k + 4 < cap; ++p) {
    unsigned char c = static_cast<unsigned char>(*p);
    if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '.' || c == '-' ||
        c == '_' || c == '~' || c == ':' || c == ',') {
      z[k++] = static_cast<char>(c);
    } else {
      z[k++] = '%';
      z[k++] = kH[c >> 4];
      z[k++] = kH[c & 15];
    }
  }
  z[k] = 0;
  return k;
}

size_t teil(char* z, size_t cap, size_t k, const char* name, const char* wert) {
  k = anhaengen(z, cap, k, name);  // Name ist fest und unbedenklich
  if (k + 1 < cap) z[k++] = '=';
  return anhaengen(z, cap, k, wert);
}
size_t und(char* z, size_t cap, size_t k) {
  if (k + 1 < cap) z[k++] = '&';
  z[k] = 0;
  return k;
}

bool beginnt(const char* s, const char* p) { return !strncmp(s, p, strlen(p)); }

}  // namespace

bool Adressen::gleich(const Adressen& o) const { return !strcmp(v4, o.v4) && !strcmp(v6, o.v6); }

bool anfrage_bauen(const Zugang& z, const Adressen& a, Anfrage& q) {
  q = Anfrage{};
  if (!name_ok(z.name)) return false;
  if (a.v4[0] && !v4_ok(a.v4)) return false;
  if (a.v6[0] && !v6_ok(a.v6)) return false;
  if (!a.v4[0] && !a.v6[0]) return false;
  bool v4_auto = !strcmp(a.v4, "auto");
  char* t = q.ziel;
  const size_t cap = sizeof q.ziel;
  size_t k = 0;
  switch (z.dienst) {
    case Dienst::Desec:
      // https://update.dedyn.io/?hostname=..&myipv4=..&myipv6=..  Basic: Name + Token
      // Weggelassene Familie: "preserve" (bestehenden Eintrag lassen); v4 "auto": Parameter weglassen ->
      // deSEC nimmt die Absenderadresse.
      if (!z.geheim[0]) return false;
      snprintf(q.host, sizeof q.host, "update.dedyn.io");
      k = static_cast<size_t>(snprintf(t, cap, "/?"));
      k = teil(t, cap, k, "hostname", z.name);
      if (!v4_auto) k = teil(t, cap, und(t, cap, k), "myipv4", a.v4[0] ? a.v4 : "preserve");
      k = teil(t, cap, und(t, cap, k), "myipv6", a.v6[0] ? a.v6 : "preserve");
      basic(z.benutzer[0] ? z.benutzer : z.name, z.geheim, q.auth, sizeof q.auth);
      return true;
    case Dienst::NoIp:
      // https://dynupdate.no-ip.com/nic/update?hostname=..&myip=..&myipv6=..  Basic: Benutzer + Passwort
      if (!z.benutzer[0] || !z.geheim[0]) return false;
      snprintf(q.host, sizeof q.host, "dynupdate.no-ip.com");
      k = static_cast<size_t>(snprintf(t, cap, "/nic/update?"));
      k = teil(t, cap, k, "hostname", z.name);
      if (a.v4[0] && !v4_auto) k = teil(t, cap, und(t, cap, k), "myip", a.v4);
      if (a.v6[0]) k = teil(t, cap, und(t, cap, k), "myipv6", a.v6);
      basic(z.benutzer, z.geheim, q.auth, sizeof q.auth);
      return true;
    case Dienst::DuckDns:
      // https://www.duckdns.org/update?domains=..&token=..&ip=..&ipv6=..  (ip leer = Absenderadresse)
      if (!z.geheim[0]) return false;
      snprintf(q.host, sizeof q.host, "www.duckdns.org");
      k = static_cast<size_t>(snprintf(t, cap, "/update?"));
      k = teil(t, cap, k, "domains", z.name);
      k = teil(t, cap, und(t, cap, k), "token", z.geheim);
      k = teil(t, cap, und(t, cap, k), "ip", v4_auto ? "" : a.v4);
      if (a.v6[0]) k = teil(t, cap, und(t, cap, k), "ipv6", a.v6);
      return true;
    case Dienst::Dynv6:
      // https://dynv6.com/api/update?hostname=..&token=..&ipv4=..&ipv6=..  (ipv4=auto erlaubt)
      if (!z.geheim[0]) return false;
      snprintf(q.host, sizeof q.host, "dynv6.com");
      k = static_cast<size_t>(snprintf(t, cap, "/api/update?"));
      k = teil(t, cap, k, "hostname", z.name);
      k = teil(t, cap, und(t, cap, k), "token", z.geheim);
      if (a.v4[0]) k = teil(t, cap, und(t, cap, k), "ipv4", a.v4);
      if (a.v6[0]) k = teil(t, cap, und(t, cap, k), "ipv6", a.v6);
      return true;
    case Dienst::Eigen: {
      // eigener dyndns2-Server: http(s)://host[:port]/pfad  + hostname/myip/myipv6, Basic
      const char* u = z.url;
      if (beginnt(u, "https://")) q.tls = true, u += 8, q.port = 443;
      else if (beginnt(u, "http://")) q.tls = false, u += 7, q.port = 80;
      else return false;
      size_t hn = strcspn(u, ":/");
      if (!hn || hn >= sizeof q.host) return false;
      memcpy(q.host, u, hn);
      q.host[hn] = 0;
      if (!name_ok(q.host)) return false;
      u += hn;
      if (*u == ':') {
        unsigned p = 0;
        for (++u; *u >= '0' && *u <= '9'; ++u) p = p * 10 + static_cast<unsigned>(*u - '0');
        if (!p || p > 65535) return false;
        q.port = static_cast<uint16_t>(p);
      }
      const char* pfad = *u == '/' ? u : "/nic/update";
      k = static_cast<size_t>(snprintf(t, cap, "%s%s", pfad, strchr(pfad, '?') ? "&" : "?"));
      k = teil(t, cap, k, "hostname", z.name);
      if (a.v4[0] && !v4_auto) k = teil(t, cap, und(t, cap, k), "myip", a.v4);
      if (a.v6[0]) k = teil(t, cap, und(t, cap, k), "myipv6", a.v6);
      if (z.benutzer[0] || z.geheim[0]) basic(z.benutzer, z.geheim, q.auth, sizeof q.auth);
      return true;
    }
  }
  return false;
}

Ergebnis antwort_lesen(Dienst d, int status, const char* r) {
  if (!r) r = "";
  while (*r == ' ' || *r == '\r' || *r == '\n') ++r;
  if (status == 401) return Ergebnis::AnmeldungFalsch;
  if (status == 403) return Ergebnis::Gesperrt;
  if (status == 404) return Ergebnis::NameUnbekannt;
  if (status == 429 || status >= 500) return Ergebnis::Stoerung;
  if (status != 200) return Ergebnis::Unbekannt;
  if (d == Dienst::DuckDns) {
    if (beginnt(r, "OK")) return Ergebnis::Geaendert;  // DuckDNS unterscheidet nicht
    if (beginnt(r, "KO")) return Ergebnis::AnmeldungFalsch;
    return Ergebnis::Unbekannt;
  }
  if (d == Dienst::Dynv6) {
    if (beginnt(r, "addresses updated")) return Ergebnis::Geaendert;
    if (beginnt(r, "addresses unchanged")) return Ergebnis::Unveraendert;
    if (beginnt(r, "invalid authentication token")) return Ergebnis::AnmeldungFalsch;
    return Ergebnis::Unbekannt;
  }
  // dyndns2 (deSEC, No-IP, eigener Server)
  if (beginnt(r, "good")) return Ergebnis::Geaendert;
  if (beginnt(r, "nochg")) return Ergebnis::Unveraendert;
  if (beginnt(r, "badauth")) return Ergebnis::AnmeldungFalsch;
  if (beginnt(r, "nohost") || beginnt(r, "notfqdn") || beginnt(r, "numhost")) return Ergebnis::NameUnbekannt;
  if (beginnt(r, "abuse") || beginnt(r, "badagent") || beginnt(r, "!donator")) return Ergebnis::Gesperrt;
  if (beginnt(r, "911") || beginnt(r, "dnserr")) return Ergebnis::Stoerung;
  return Ergebnis::Unbekannt;
}

bool dauerhaft(Ergebnis e) {
  return e == Ergebnis::AnmeldungFalsch || e == Ergebnis::NameUnbekannt || e == Ergebnis::Gesperrt;
}

const char* text(Ergebnis e) {
  switch (e) {
    case Ergebnis::Geaendert: return "gemeldet";
    case Ergebnis::Unveraendert: return "unveraendert";
    case Ergebnis::AnmeldungFalsch: return "Anmeldung falsch";
    case Ergebnis::NameUnbekannt: return "Name unbekannt";
    case Ergebnis::Gesperrt: return "gesperrt";
    case Ergebnis::Stoerung: return "Stoerung beim Dienst";
    case Ergebnis::Unbekannt: return "unbekannte Antwort";
    case Ergebnis::Verbindung: return "keine Verbindung";
  }
  return "?";
}

bool Planer::faellig(uint32_t jetzt, const Adressen& a) const {
  if (gestoppt_) return false;
  if (!a.v4[0] && !a.v6[0]) return false;
  if (versuch_ > 0) return static_cast<int32_t>(jetzt - naechster_) >= 0;  // Fehlerpause
  if (!je_gemeldet_ || !a.gleich(gemeldet_)) return true;
  uint32_t auffr = !strcmp(a.v4, "auto") ? auto_auffr_ : auffr_;
  return jetzt - zuletzt_ok_ >= auffr;
}

void Planer::ergebnis(uint32_t jetzt, Ergebnis e, const Adressen& a) {
  letztes_ = e;
  if (e == Ergebnis::Geaendert || e == Ergebnis::Unveraendert) {
    gemeldet_ = a;
    je_gemeldet_ = true;
    zuletzt_ok_ = jetzt;
    versuch_ = 0;
    return;
  }
  if (dauerhaft(e)) {
    gestoppt_ = true;  // wie No-IP DUC: nicht weiter anfragen, bis die Zugangsdaten geaendert sind
    return;
  }
  if (versuch_ < 255) ++versuch_;
  static const uint32_t kZusatz[] = {0, 0, 300, 600, 3600};
  uint32_t zusatz = versuch_ < 5 ? kZusatz[versuch_] : 86400;
  naechster_ = jetzt + pruef_ + zusatz;
}

void Planer::zuruecksetzen() {
  gestoppt_ = false;
  versuch_ = 0;
  je_gemeldet_ = false;
  letztes_ = Ergebnis::Unbekannt;
}

}  // namespace dyndns
}  // namespace bcon

// ================================================================ Geraeteteil (alle ESP32)
#ifdef ESP_PLATFORM
#include <esp_crt_bundle.h>
#include <esp_netif.h>
#include <esp_tls.h>
#include <freertos/FreeRTOS.h>
#include <freertos/task.h>
#include <lwip/netdb.h>
#include <lwip/sockets.h>

namespace bcon {
namespace dyndns {
namespace {

Konfig g_k;
Planer* g_p = nullptr;
volatile bool g_neu = false;
Stand g_st;
portMUX_TYPE g_mux = portMUX_INITIALIZER_UNLOCKED;

uint32_t sek() { return static_cast<uint32_t>(xTaskGetTickCount() / configTICK_RATE_HZ); }

// Globale IPv6 der WLAN-Schnittstelle (SLAAC), sonst leer
void standard_adressen(void*, Adressen& a) {
  snprintf(a.v4, sizeof a.v4, "auto");
  a.v6[0] = 0;
  esp_netif_t* nif = esp_netif_get_handle_from_ifkey("WIFI_STA_DEF");
  if (!nif || !esp_netif_is_netif_up(nif)) {
    a.v4[0] = 0;
    return;
  }
  esp_ip6_addr_t ip6[LWIP_IPV6_NUM_ADDRESSES];
  int n = esp_netif_get_all_ip6(nif, ip6);
  for (int i = 0; i < n; ++i)
    if (esp_netif_ip6_get_addr_type(&ip6[i]) == ESP_IP6_ADDR_IS_GLOBAL) {
      snprintf(a.v6, sizeof a.v6, IPV6STR, IPV62STR(ip6[i]));
      break;
    }
}

// Eine Anfrage (Connection: close). Liefert den HTTP-Status oder -1; Rumpf in r (abgeschnitten, Null am Ende).
int abrufen(const Anfrage& q, char* r, size_t cap) {
  char kopf[700];
  int kn = snprintf(kopf, sizeof kopf,
                    "GET %s HTTP/1.1\r\nHost: %s\r\nUser-Agent: bcon-dyndns/1.0 esp32\r\n%s%s%sConnection: close\r\n\r\n",
                    q.ziel, q.host, q.auth[0] ? "Authorization: " : "", q.auth, q.auth[0] ? "\r\n" : "");
  if (kn <= 0 || kn >= static_cast<int>(sizeof kopf)) return -1;
  static char puf[1024];
  size_t n = 0;
  if (q.tls) {
    esp_tls_cfg_t cfg = {};
    cfg.crt_bundle_attach = esp_crt_bundle_attach;  // Wurzelzertifikate des Frameworks
    cfg.timeout_ms = 10000;
    esp_tls_t* t = esp_tls_init();
    if (!t) return -1;
    if (esp_tls_conn_new_sync(q.host, strlen(q.host), q.port, &cfg, t) != 1) {
      esp_tls_conn_destroy(t);
      return -1;
    }
    size_t w = 0;
    while (w < static_cast<size_t>(kn)) {
      int r2 = esp_tls_conn_write(t, kopf + w, static_cast<size_t>(kn) - w);
      if (r2 > 0) w += static_cast<size_t>(r2);
      else if (r2 != ESP_TLS_ERR_SSL_WANT_READ && r2 != ESP_TLS_ERR_SSL_WANT_WRITE) break;
    }
    for (int r2; n + 1 < sizeof puf && (r2 = esp_tls_conn_read(t, puf + n, sizeof puf - 1 - n)) != 0;) {
      if (r2 > 0) n += static_cast<size_t>(r2);
      else if (r2 != ESP_TLS_ERR_SSL_WANT_READ && r2 != ESP_TLS_ERR_SSL_WANT_WRITE) break;
    }
    esp_tls_conn_destroy(t);
  } else {
    addrinfo h = {}, *ai = nullptr;
    h.ai_socktype = SOCK_STREAM;
    char port[8];
    snprintf(port, sizeof port, "%u", q.port);
    if (lwip_getaddrinfo(q.host, port, &h, &ai) != 0 || !ai) return -1;
    int fd = lwip_socket(ai->ai_family, SOCK_STREAM, IPPROTO_TCP);
    timeval tv = {10, 0};
    lwip_setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
    lwip_setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof tv);
    bool ok = fd >= 0 && lwip_connect(fd, ai->ai_addr, ai->ai_addrlen) == 0 && lwip_send(fd, kopf, kn, 0) == kn;
    lwip_freeaddrinfo(ai);
    for (int r2; ok && n + 1 < sizeof puf && (r2 = lwip_recv(fd, puf + n, sizeof puf - 1 - n, 0)) > 0;)
      n += static_cast<size_t>(r2);
    if (fd >= 0) lwip_close(fd);
    if (!ok) return -1;
  }
  puf[n] = 0;
  int status = -1;
  if (sscanf(puf, "HTTP/1.%*d %d", &status) != 1) return -1;
  const char* rumpf = strstr(puf, "\r\n\r\n");
  snprintf(r, cap, "%s", rumpf ? rumpf + 4 : "");
  return status;
}

void task(void*) {
  vTaskDelay(pdMS_TO_TICKS(15000));  // nach dem Start erst WLAN/SLAAC abwarten
  for (;;) {
    if (g_neu) {
      g_neu = false;
      g_p->zuruecksetzen();
    }
    Zugang z;
    Adressen a;
    if (g_k.zugang && g_k.zugang(g_k.ctx, z)) {
      if (g_k.adressen) g_k.adressen(g_k.ctx, a);
      else standard_adressen(nullptr, a);
      uint32_t t = sek();
      if (g_p->faellig(t, a)) {
        Anfrage q;
        Ergebnis e = Ergebnis::Unbekannt;
        if (!anfrage_bauen(z, a, q)) {
          e = Ergebnis::NameUnbekannt;  // Zugang unvollstaendig: nicht immer wieder versuchen
        } else {
          char rumpf[160];
          int st = abrufen(q, rumpf, sizeof rumpf);
          e = st < 0 ? Ergebnis::Verbindung : antwort_lesen(z.dienst, st, rumpf);
        }
        g_p->ergebnis(t, e, a);
        portENTER_CRITICAL(&g_mux);
        g_st.letztes = e;
        g_st.gestoppt = g_p->gestoppt();
        g_st.versuche = g_p->versuche();
        g_st.gemeldet = g_p->gemeldet();
        ++g_st.meldungen;
        portEXIT_CRITICAL(&g_mux);
        if (g_k.meldung) g_k.meldung(g_k.ctx, e, a);
      }
    }
    vTaskDelay(pdMS_TO_TICKS(30000));
  }
}

}  // namespace

bool start(const Konfig& k) {
  if (g_p) return true;
  g_k = k;
  if (g_k.pruef_s < 120) g_k.pruef_s = 120;  // wie No-IP DUC: nicht oefter als alle 2 min
  g_p = new Planer(g_k.pruef_s);
  g_st.an = true;
  return xTaskCreate(task, "bcon-dyndns", g_k.task_stapel, nullptr, 2, nullptr) == pdPASS;
}

void neu_versuchen() { g_neu = true; }

bool oeffentliche_v4(char out[16]) {
  Anfrage q;
  snprintf(q.host, sizeof q.host, "checkipv4.dedyn.io");
  snprintf(q.ziel, sizeof q.ziel, "/");
  char r[64];
  int st = abrufen(q, r, sizeof r);
  if (st != 200) return false;
  size_t n = strcspn(r, " \r\n");
  if (n == 0 || n > 15) return false;
  r[n] = 0;
  if (!v4_ok(r) || !strcmp(r, "auto")) return false;
  memcpy(out, r, n + 1);
  return true;
}

Stand stand() {
  portENTER_CRITICAL(&g_mux);
  Stand s = g_st;
  portEXIT_CRITICAL(&g_mux);
  return s;
}

}  // namespace dyndns
}  // namespace bcon
#endif
