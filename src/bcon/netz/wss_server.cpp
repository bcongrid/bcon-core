#include "wss_server.h"

#ifdef ESP_PLATFORM
#include <errno.h>
#include <esp_heap_caps.h>
#include <esp_netif.h>
#include <freertos/FreeRTOS.h>
#include <freertos/semphr.h>
#include <freertos/task.h>
#include <lwip/sockets.h>
#include <mbedtls/ctr_drbg.h>
#include <mbedtls/entropy.h>
#include <mbedtls/error.h>
#include <mbedtls/net_sockets.h>
#include <mbedtls/pk.h>
#include <mbedtls/ssl.h>
#include <mbedtls/x509_crt.h>
#include <netinet/tcp.h>
#include <stdio.h>
#include <string.h>

#include <new>

#include "ausgang.h"
#include "fremdbremse.h"
#include "netz.h"

namespace bcon {
namespace wss {
namespace {

enum class Z : uint8_t { Frei, Handshake, Kopf, Ws, };

struct Verb {
  Z z = Z::Frei;
  int fd = -1;
  uint8_t gen = 0;
  mbedtls_ssl_context ssl;
  bool ssl_an = false;
  bool tls = false;  // false: Klartext (Port fuer das Heimnetz / ACME-Pruefung)
  bool lokal = false;  // Gegenstelle im Heimnetz (netz::lokal); die Adresse selbst wird nicht gespeichert
  int8_t satz = -1;    // benutzter TLS-Satz (g_satz)
  uint8_t* puf = nullptr;
  size_t n = 0;
  uint32_t t0 = 0, aktiv = 0;
  // Ausgangsring (nur mit Konfig::ausgang > 0, ab dem WebSocket-Zustand)
  uint8_t* aus_puf = nullptr;
  Ausgang aus;
  size_t tls_offen = 0;    // mbedTLS: nach WANT_WRITE mit genau diesen Bytes fortsetzen
  uint32_t stau_seit = 0;  // seit wann der Ring nicht weiterkommt (0 = kein Stau)
  char pfad[16] = "";      // Pfad der Upgrade-Anfrage (ohne Query, gekuerzt), z. B. "/" oder "/b"
};

Konfig g_k;
// Tabellen erst in start() anlegen (wie weg/bake): Verb und Satz haben Felder mit Startwerten UND nicht vorbelegte
// mbedTLS-Strukturen -> globaler Konstruktor -> blieben trotz --gc-sections im Image jedes Geraets, das bcon-core
// einbindet (Box C3: g_v = 2976 B .bss, ohne den Server je zu nutzen; gefunden 16.10.2026).
Verb* g_v = nullptr;  // kMax Eintraege
Stand g_st;
fremdbremse::Bremse* g_bremse = nullptr;  // erst in start() (siehe g_v)
int g_lauscher = -1;       // TLS
int g_lauscher_http = -1;  // Klartext
SemaphoreHandle_t g_mux = nullptr;
// Zwei TLS-Saetze (Zertifikat + Schluessel + Konfiguration): zert_setzen() baut den freien Satz auf, neue
// Verbindungen nehmen den aktiven, laufende behalten ihren; ein alter Satz wird frei, wenn ihn niemand mehr nutzt.
struct Satz {
  mbedtls_ssl_config conf;
  mbedtls_x509_crt crt;
  mbedtls_pk_context pk;
  bool an = false;
  int nutzer = 0;
};
Satz* g_satz = nullptr;  // 2 Eintraege
int g_aktiv = -1;
bool g_zufall_an = false;
mbedtls_entropy_context g_ent;
mbedtls_ctr_drbg_context g_drbg;

uint32_t jetzt() { return xTaskGetTickCount() * portTICK_PERIOD_MS; }
int id_von(int i) { return (g_v[i].gen << 4) | i; }
int slot_von(int id) {
  int i = id & 0xF;
  if (!g_v || i >= kMax || g_v[i].z != Z::Ws || g_v[i].gen != ((id >> 4) & 0xFF)) return -1;
  return i;
}

int bio_senden(void* c, const unsigned char* b, size_t n) {
  int r = lwip_send(static_cast<int>(reinterpret_cast<intptr_t>(c)), b, n, 0);
  if (r >= 0) return r;
  // ENOMEM: lwIP hat gerade keine Puffer frei (kein Fehler der Verbindung) -> spaeter erneut wie bei EAGAIN
  return (errno == EAGAIN || errno == EWOULDBLOCK || errno == ENOMEM) ? MBEDTLS_ERR_SSL_WANT_WRITE
                                                                       : MBEDTLS_ERR_NET_SEND_FAILED;
}
int bio_lesen(void* c, unsigned char* b, size_t n) {
  int r = lwip_recv(static_cast<int>(reinterpret_cast<intptr_t>(c)), b, n, 0);
  if (r > 0) return r;
  if (r == 0) return MBEDTLS_ERR_NET_CONN_RESET;
  return (errno == EAGAIN || errno == EWOULDBLOCK) ? MBEDTLS_ERR_SSL_WANT_READ : MBEDTLS_ERR_NET_RECV_FAILED;
}

void satz_freigeben(Satz& s) {
  mbedtls_ssl_config_free(&s.conf);
  mbedtls_x509_crt_free(&s.crt);
  mbedtls_pk_free(&s.pk);
  s.an = false;
  s.nutzer = 0;
}

void satz_loslassen(int i) {
  if (i < 0 || i > 1) return;
  if (--g_satz[i].nutzer <= 0 && i != g_aktiv && g_satz[i].an) satz_freigeben(g_satz[i]);
}

// Die EINE Stelle, an der eine Verbindung endet. Rueckruf zu() nur fuer WebSocket-Verbindungen.
void zu(int i) {
  Verb& v = g_v[i];
  if (v.z == Z::Frei) return;
  bool war_ws = v.z == Z::Ws;
  int id = id_von(i);
  v.z = Z::Frei;  // ab hier ist die Verbindung fuer senden() unsichtbar
  if (v.ssl_an) {
    mbedtls_ssl_close_notify(&v.ssl);  // nur ein Versuch, nicht blockierend
    mbedtls_ssl_free(&v.ssl);
    v.ssl_an = false;
    satz_loslassen(v.satz);
    v.satz = -1;
  }
  if (v.fd >= 0) lwip_close(v.fd);
  v.fd = -1;
  if (v.puf) heap_caps_free(v.puf);
  v.puf = nullptr;
  v.n = 0;
  if (v.aus_puf) heap_caps_free(v.aus_puf);  // was noch im Ring liegt, geht verloren
  v.aus_puf = nullptr;
  v.aus.init(nullptr, 0);
  v.tls_offen = 0;
  v.stau_seit = 0;
  v.pfad[0] = 0;
  --g_st.offen;
  if (war_ws) {
    --g_st.websocket;
    if (g_k.zu) g_k.zu(g_k.ctx, id);
  }
}

// Alles schreiben (nicht blockierender Socket: kurz warten, hoechstens 2 s)
bool schreiben(Verb& v, const uint8_t* p, size_t n) {
  uint32_t t0 = jetzt();
  while (n) {
    void* fd = reinterpret_cast<void*>(static_cast<intptr_t>(v.fd));
    int r = v.tls ? mbedtls_ssl_write(&v.ssl, p, n) : bio_senden(fd, p, n);
    if (r > 0) {
      p += r;
      n -= static_cast<size_t>(r);
      t0 = jetzt();  // Frist gilt fuer Stillstand, nicht fuer die ganze Antwort (App-Dateien ~160 KB)
      continue;
    }
    if ((r != MBEDTLS_ERR_SSL_WANT_WRITE && r != MBEDTLS_ERR_SSL_WANT_READ) || jetzt() - t0 > 2000) return false;
    vTaskDelay(1);
  }
  return true;
}

size_t kopf_laenge(size_t n) { return n < 126 ? 2 : n < 65536 ? 4 : 10; }

// Hoechstens so viel je Schreibaufruf aus dem Ring (18.10.: mit Aufrufen bis ~60 KB brach die Verbindung nach dem
// Ablegen grosser Antworten ab, Verdacht ENOMEM). 2 KB passen in den TCP-Sendepuffer (S3: 5 744 B) und in einen TLS-Datensatz.
constexpr size_t kSchreibStueck = 2048;

// Ausgangsring nicht blockierend weiterschreiben. false = Sendefehler (Verbindung beenden).
bool ausgeben(Verb& v) {
  while (!v.aus.leer()) {
    size_t len;
    const uint8_t* q = v.aus.lesbar(len);
    if (len > kSchreibStueck) len = kSchreibStueck;  // kleine Stuecke: grosse Schreibaufrufe liefen in ENOMEM
    if (v.tls_offen) len = v.tls_offen;  // angefangener TLS-Datensatz: dieselben Bytes noch einmal anbieten
    int r = v.tls ? mbedtls_ssl_write(&v.ssl, q, len)
                  : bio_senden(reinterpret_cast<void*>(static_cast<intptr_t>(v.fd)), q, len);
    if (r > 0) {
      v.aus.verbrauchen(static_cast<size_t>(r));
      v.tls_offen = 0;
      v.stau_seit = 0;
      continue;
    }
    if (r == MBEDTLS_ERR_SSL_WANT_WRITE || r == MBEDTLS_ERR_SSL_WANT_READ) {
      if (v.tls) v.tls_offen = len;
      if (!v.stau_seit) v.stau_seit = jetzt() | 1;
      return true;  // spaeter weiter (Server-Task)
    }
    ++g_st.sendefehler;
    g_st.letzter_sendefehler = v.tls ? r : -errno;
    return false;
  }
  v.stau_seit = 0;
  return true;
}

// Mit Ausgangsring geht ALLES ueber den Ring (auch Pong/Schliessen), sonst wuerde ein direkter mbedtls_ssl_write
// einen angefangenen Datensatz stoeren. false: Ring voll oder Sendefehler.
bool rahmen_senden(Verb& v, uint8_t op, const uint8_t* p, size_t n) {
  uint8_t k[10];
  size_t kn = ws::kopf_bauen(k, op, n);
  if (v.aus_puf) return v.aus.ablegen(k, kn, p, n) && ausgeben(v);
  return schreiben(v, k, kn) && (!n || schreiben(v, p, n));
}

void http_antworten(Verb& v, const ws::Anfrage& a) {
  HttpAntwort an;
  bool ok = g_k.http && g_k.http(g_k.ctx, a, an);
  if (!ok) {
    static const uint8_t kNicht[] = "nicht gefunden\n";
    an = HttpAntwort{};
    an.daten = kNicht;
    an.laenge = sizeof kNicht - 1;
  }
  char kopf[256];
  int kn = snprintf(kopf, sizeof kopf,
                    "HTTP/1.1 %d %s\r\nContent-Type: %s\r\nContent-Length: %u\r\nConnection: close\r\n%s\r\n",
                    an.status, an.status == 200 ? "OK" : an.status == 404 ? "Not Found" : "Status", an.typ,
                    (unsigned)an.laenge, an.zusatz ? an.zusatz : "");
  if (kn > 0 && schreiben(v, reinterpret_cast<const uint8_t*>(kopf), static_cast<size_t>(kn)) && an.laenge)
    schreiben(v, an.daten, an.laenge);
}

bool herkunft_ok(const ws::Anfrage& a, bool tls) {
  if (!g_k.herkunft && !g_k.herkunft_eigen) return true;
  if (g_k.herkunft_eigen && ws::herkunft_eigen(a, tls)) return true;
  if (g_k.herkunft)
    for (const char* const* h = g_k.herkunft; *h; ++h)
      if (!strcmp(*h, a.origin)) return true;
  return false;
}

// Empfangene Klartextbytes nach v.puf lesen. -1 = Verbindung beenden.
int lesen(Verb& v) {
  if (v.n >= g_k.puffer) return -1;  // Puffer voll und nichts Verwertbares: zu grosse Nachricht
  int r = v.tls ? mbedtls_ssl_read(&v.ssl, v.puf + v.n, g_k.puffer - v.n)
                : bio_lesen(reinterpret_cast<void*>(static_cast<intptr_t>(v.fd)), v.puf + v.n, g_k.puffer - v.n);
  if (r > 0) {
    v.n += static_cast<size_t>(r);
    v.aktiv = jetzt();
    return r;
  }
  if (r == MBEDTLS_ERR_SSL_WANT_READ || r == MBEDTLS_ERR_SSL_WANT_WRITE) return 0;
  return -1;  // Abbruch, close_notify, Fehler
}

void kopf_bearbeiten(int i) {
  Verb& v = g_v[i];
  size_t e = ws::kopf_ende(reinterpret_cast<const char*>(v.puf), v.n);
  if (!e) return;  // weiter sammeln (Zeitlimit greift)
  ws::Anfrage a;
  if (!ws::anfrage_lesen(reinterpret_cast<const char*>(v.puf), e, a)) {
    ++g_st.protokoll_fehler;
    return zu(i);
  }
  a.lokal = v.lokal;
  a.sicher = v.tls;
  if (!a.upgrade) {
    http_antworten(v, a);
    return zu(i);
  }
  if (!herkunft_ok(a, v.tls)) {
    static const char kVerb[] = "HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
    schreiben(v, reinterpret_cast<const uint8_t*>(kVerb), sizeof kVerb - 1);
    ++g_st.protokoll_fehler;
    return zu(i);
  }
  char acc[29];
  if (!ws::accept_wert(a.key, acc)) return zu(i);
  char ant[160];
  int n = snprintf(ant, sizeof ant,
                   "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
                   "Sec-WebSocket-Accept: %s\r\n\r\n",
                   acc);
  if (!schreiben(v, reinterpret_cast<const uint8_t*>(ant), static_cast<size_t>(n))) return zu(i);
  if (g_k.ausgang) {  // Ausgangsring erst jetzt (nur WebSocket-Verbindungen brauchen ihn)
    uint32_t caps = MALLOC_CAP_8BIT | (g_k.puffer_psram ? MALLOC_CAP_SPIRAM : MALLOC_CAP_INTERNAL);
    v.aus_puf = static_cast<uint8_t*>(heap_caps_malloc(g_k.ausgang, caps));
    if (!v.aus_puf) v.aus_puf = static_cast<uint8_t*>(heap_caps_malloc(g_k.ausgang, MALLOC_CAP_8BIT | MALLOC_CAP_INTERNAL));
    if (!v.aus_puf) {
      ++g_st.abgelehnt;
      return zu(i);
    }
    v.aus.init(v.aus_puf, g_k.ausgang);
  }
  // Rest hinter dem Kopf (schon ein erster Rahmen) behalten
  memmove(v.puf, v.puf + e, v.n - e);
  v.n -= e;
  size_t pl = strcspn(a.pfad, "?#");
  if (pl >= sizeof v.pfad) pl = sizeof v.pfad - 1;
  memcpy(v.pfad, a.pfad, pl);
  v.pfad[pl] = 0;
  v.z = Z::Ws;
  v.aktiv = jetzt();
  ++g_st.websocket;
  if (g_k.offen) g_k.offen(g_k.ctx, id_von(i));
}

void rahmen_bearbeiten(int i) {
  for (;;) {
    Verb& v = g_v[i];
    if (v.z != Z::Ws) return;  // ein Rueckruf kann schliessen
    ws::Rahmen r;
    int k = ws::kopf_lesen(v.puf, v.n, r);
    if (k < 0 || (k > 0 && !r.maskiert)) {  // Client-Rahmen muessen maskiert sein
      ++g_st.protokoll_fehler;
      uint8_t code[2] = {0x03, 0xEA};  // 1002 Protokollfehler
      rahmen_senden(v, ws::kSchliessen, code, 2);
      return zu(i);
    }
    if (k == 0) return;
    if (r.kopf + r.laenge > g_k.puffer) {
      uint8_t code[2] = {0x03, 0xF1};  // 1009 zu gross
      rahmen_senden(v, ws::kSchliessen, code, 2);
      ++g_st.protokoll_fehler;
      return zu(i);
    }
    size_t ganz = r.kopf + static_cast<size_t>(r.laenge);
    if (v.n < ganz) return;
    uint8_t* nutz = v.puf + r.kopf;
    size_t nn = static_cast<size_t>(r.laenge);
    ws::entmaskieren(nutz, nn, r.maske);
    switch (r.op) {
      case ws::kText:
      case ws::kBinaer:
        if (!r.fin) {  // Fragmentierung unterstuetzen wir nicht (App schickt kleine Nachrichten am Stueck)
          uint8_t code[2] = {0x03, 0xEB};  // 1003
          rahmen_senden(v, ws::kSchliessen, code, 2);
          ++g_st.protokoll_fehler;
          return zu(i);
        }
        ++g_st.nachrichten;
        if (g_k.nachricht) g_k.nachricht(g_k.ctx, id_von(i), nutz, nn, r.op == ws::kText);
        break;
      case ws::kPing:
        rahmen_senden(v, ws::kPong, nutz, nn);
        break;
      case ws::kSchliessen:
        rahmen_senden(v, ws::kSchliessen, nutz, nn < 2 ? nn : 2);
        return zu(i);
      case ws::kPong:
        break;
      default:  // Fortsetzungsrahmen ohne Anfang
        ++g_st.protokoll_fehler;
        return zu(i);
    }
    if (g_v[i].z != Z::Ws) return;  // im Rueckruf geschlossen
    memmove(v.puf, v.puf + ganz, v.n - ganz);
    v.n -= ganz;
  }
}

bool gegenstelle_lokal(const sockaddr_storage& a, uint8_t ip[16]) {
  if (a.ss_family == AF_INET) {
    netz::v4_abbilden(reinterpret_cast<const sockaddr_in&>(a).sin_addr.s_addr, ip);
  } else if (a.ss_family == AF_INET6) {
    memcpy(ip, &reinterpret_cast<const sockaddr_in6&>(a).sin6_addr, 16);
  } else {
    return false;
  }
  uint8_t eigen[LWIP_IPV6_NUM_ADDRESSES][16];
  int n = 0;
  esp_netif_t* nif = esp_netif_get_handle_from_ifkey("WIFI_STA_DEF");
  if (nif) {
    esp_ip6_addr_t e[LWIP_IPV6_NUM_ADDRESSES];
    n = esp_netif_get_all_ip6(nif, e);
    for (int i = 0; i < n; ++i) memcpy(eigen[i], e[i].addr, 16);
  }
  return netz::lokal(ip, eigen, n);
}

void annehmen(int lauscher, bool tls) {
  if (lauscher < 0) return;
  for (;;) {
    sockaddr_storage a = {};
    socklen_t al = sizeof a;
    int fd = lwip_accept(lauscher, reinterpret_cast<sockaddr*>(&a), &al);
    if (fd < 0) return;
    uint8_t ip[16] = {};
    bool lokal = gegenstelle_lokal(a, ip);
    if (!lokal) {  // von aussen: Bremse je Netz und eigene Hoechstzahl
      int fremde = 0;
      for (int i = 0; i < kMax; ++i)
        if (g_v[i].z != Z::Frei && !g_v[i].lokal) ++fremde;
      if ((g_k.fremd_plaetze && fremde >= g_k.fremd_plaetze) || (g_bremse && !g_bremse->erlaubt(ip, jetzt()))) {
        lwip_close(fd);
        ++g_st.gebremst;
        continue;
      }
    }
    int frei = -1;
    for (int i = 0; i < g_k.max_verbindungen && i < kMax; ++i)
      if (g_v[i].z == Z::Frei) {
        frei = i;
        break;
      }
    if (frei < 0 || heap_caps_get_free_size(MALLOC_CAP_INTERNAL) < g_k.reserve_intern) {
      lwip_close(fd);  // sofort zu statt warten lassen
      ++g_st.abgelehnt;
      continue;
    }
    Verb& v = g_v[frei];
    uint32_t caps = MALLOC_CAP_8BIT | (g_k.puffer_psram ? MALLOC_CAP_SPIRAM : MALLOC_CAP_INTERNAL);
    v.puf = static_cast<uint8_t*>(heap_caps_malloc(g_k.puffer, caps));
    if (!v.puf) v.puf = static_cast<uint8_t*>(heap_caps_malloc(g_k.puffer, MALLOC_CAP_8BIT | MALLOC_CAP_INTERNAL));
    if (!v.puf) {
      lwip_close(fd);
      ++g_st.abgelehnt;
      continue;
    }
    int an = 1;
    lwip_ioctl(fd, FIONBIO, &an);
    lwip_setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &an, sizeof an);
    v.tls = tls;
    v.lokal = lokal;
    if (!lokal) ++g_st.fremd;
    if (tls) {
      mbedtls_ssl_init(&v.ssl);
      if (g_aktiv < 0 || mbedtls_ssl_setup(&v.ssl, &g_satz[g_aktiv].conf) != 0) {
        mbedtls_ssl_free(&v.ssl);
        heap_caps_free(v.puf);
        v.puf = nullptr;
        lwip_close(fd);
        ++g_st.tls_fehler;
        continue;
      }
      mbedtls_ssl_set_bio(&v.ssl, reinterpret_cast<void*>(static_cast<intptr_t>(fd)), bio_senden, bio_lesen, nullptr);
      v.ssl_an = true;
      v.satz = static_cast<int8_t>(g_aktiv);
      ++g_satz[g_aktiv].nutzer;
    }
    v.fd = fd;
    v.n = 0;
    ++v.gen;
    v.t0 = v.aktiv = jetzt();
    v.z = tls ? Z::Handshake : Z::Kopf;
    ++g_st.offen;
    ++g_st.gesamt;
  }
}

void schritt(int i) {
  Verb& v = g_v[i];
  uint32_t t = jetzt();
  switch (v.z) {
    case Z::Frei:
      return;
    case Z::Handshake: {
      if (t - v.t0 > g_k.handshake_ms) {
        ++g_st.zeitlimit;
        return zu(i);
      }
      int r = mbedtls_ssl_handshake(&v.ssl);
      if (r == 0) {
        v.z = Z::Kopf;
        return;
      }
      if (r != MBEDTLS_ERR_SSL_WANT_READ && r != MBEDTLS_ERR_SSL_WANT_WRITE) {
        ++g_st.tls_fehler;
        return zu(i);
      }
      return;
    }
    case Z::Kopf:
      if (t - v.t0 > g_k.handshake_ms) {
        ++g_st.zeitlimit;
        return zu(i);
      }
      if (lesen(v) < 0) return zu(i);
      return kopf_bearbeiten(i);
    case Z::Ws:
      if (t - v.aktiv > g_k.ruhe_ms) {
        ++g_st.zeitlimit;
        return zu(i);
      }
      if (v.aus_puf) {
        if (!ausgeben(v)) return zu(i);
        // frische Zeit und vorzeichenbehaftet: t stammt von vor ausgeben(), stau_seit kann danach liegen (18.10.:
        // t - stau_seit lief als uint32 ueber, Verbindungen wurden nach ~100 ms statt nach der Frist geschlossen)
        if (v.stau_seit && static_cast<int32_t>(jetzt() - v.stau_seit) > static_cast<int32_t>(g_k.ausgang_frist_ms)) {
          ++g_st.stau;
          return zu(i);
        }
      }
      if (lesen(v) < 0) return zu(i);
      return rahmen_bearbeiten(i);
  }
}

void task(void*) {
  for (;;) {
    xSemaphoreTakeRecursive(g_mux, portMAX_DELAY);
    annehmen(g_lauscher, true);
    annehmen(g_lauscher_http, false);
    for (int i = 0; i < kMax; ++i) schritt(i);
    xSemaphoreGiveRecursive(g_mux);
    vTaskDelay(pdMS_TO_TICKS(5));
  }
}

int lauschen(uint16_t port) {
  int fd = lwip_socket(AF_INET6, SOCK_STREAM, IPPROTO_TCP);  // ohne IPV6_V6ONLY: v4 und v6
  if (fd < 0) return -1;
  sockaddr_in6 a = {};
  a.sin6_family = AF_INET6;
  a.sin6_port = htons(port);
  a.sin6_addr = in6addr_any;
  int an = 1;
  lwip_setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &an, sizeof an);
  if (lwip_bind(fd, reinterpret_cast<sockaddr*>(&a), sizeof a) == 0 && lwip_listen(fd, 4) == 0 &&
      lwip_ioctl(fd, FIONBIO, &an) == 0)
    return fd;
  lwip_close(fd);
  return -1;
}

bool zufall_einrichten() {
  if (g_zufall_an) return true;
  mbedtls_entropy_init(&g_ent);
  mbedtls_ctr_drbg_init(&g_drbg);
  static const char kPers[] = "bcon-wss";
  g_zufall_an = mbedtls_ctr_drbg_seed(&g_drbg, mbedtls_entropy_func, &g_ent,
                                      reinterpret_cast<const unsigned char*>(kPers), sizeof kPers - 1) == 0;
  return g_zufall_an;
}

// Satz s aus Zertifikat und Schluessel aufbauen. false: Satz bleibt aus.
bool satz_bauen(Satz& s, const uint8_t* zert, size_t zert_n, const uint8_t* schl, size_t schl_n) {
  mbedtls_ssl_config_init(&s.conf);
  mbedtls_x509_crt_init(&s.crt);
  mbedtls_pk_init(&s.pk);
  s.an = true;  // ab hier freigeben noetig
  s.nutzer = 0;
  bool ok = zufall_einrichten() && mbedtls_x509_crt_parse(&s.crt, zert, zert_n) == 0 &&
            mbedtls_pk_parse_key(&s.pk, schl, schl_n, nullptr, 0, mbedtls_ctr_drbg_random, &g_drbg) == 0 &&
            mbedtls_ssl_config_defaults(&s.conf, MBEDTLS_SSL_IS_SERVER, MBEDTLS_SSL_TRANSPORT_STREAM,
                                        MBEDTLS_SSL_PRESET_DEFAULT) == 0;
  if (ok) {
    mbedtls_ssl_conf_rng(&s.conf, mbedtls_ctr_drbg_random, &g_drbg);
    ok = mbedtls_ssl_conf_own_cert(&s.conf, &s.crt, &s.pk) == 0;
  }
  if (!ok) satz_freigeben(s);
  return ok;
}

// Neues Zertifikat aktivieren (Aufrufer haelt g_mux oder der Server laeuft noch nicht).
bool zert_aktivieren(const uint8_t* zert, size_t zert_n, const uint8_t* schl, size_t schl_n) {
  int frei = g_aktiv == 0 ? 1 : 0;
  if (g_satz[frei].an) {
    if (g_satz[frei].nutzer > 0) return false;  // noch Verbindungen vom vorletzten Zertifikat
    satz_freigeben(g_satz[frei]);
  }
  if (!satz_bauen(g_satz[frei], zert, zert_n, schl, schl_n)) return false;
  int alt = g_aktiv;
  g_aktiv = frei;
  if (alt >= 0 && g_satz[alt].an && g_satz[alt].nutzer <= 0) satz_freigeben(g_satz[alt]);
  if (g_lauscher < 0) g_lauscher = lauschen(g_k.port);  // erstes Zertifikat: TLS-Port jetzt oeffnen
  return g_lauscher >= 0;
}

}  // namespace

bool start(const Konfig& k) {
  if (g_mux) return true;
  if (!g_v) g_v = new (std::nothrow) Verb[kMax];
  if (!g_satz) g_satz = new (std::nothrow) Satz[2];
  if (!g_bremse) g_bremse = new (std::nothrow) fremdbremse::Bremse;
  if (!g_v || !g_satz || !g_bremse) return false;
  g_bremse->setzen(k.fremd_je_min);
  g_k = k;
  if (g_k.max_verbindungen > kMax) g_k.max_verbindungen = kMax;
  bool tls = false;
  if (k.zert && k.schluessel) {
    if (!zert_aktivieren(k.zert, k.zert_n, k.schluessel, k.schluessel_n)) return false;
    tls = true;
  }
  if (k.port_http) {
    g_lauscher_http = lauschen(k.port_http);
    if (g_lauscher_http < 0 && !tls) return false;
  }
  if (g_lauscher < 0 && g_lauscher_http < 0 && !k.port) return false;
  g_mux = xSemaphoreCreateRecursiveMutex();
  xTaskCreatePinnedToCore(task, "bcon-wss", k.task_stapel, nullptr, 3, nullptr, k.task_kern);
  return true;
}

bool zert_setzen(const uint8_t* zert, size_t zert_n, const uint8_t* schluessel, size_t schluessel_n) {
  if (!g_mux) return false;
  xSemaphoreTakeRecursive(g_mux, portMAX_DELAY);
  bool ok = zert_aktivieren(zert, zert_n, schluessel, schluessel_n);
  xSemaphoreGiveRecursive(g_mux);
  return ok;
}

bool sicher(int id) {
  int i = slot_von(id);
  return i >= 0 && g_v[i].tls;
}

bool lokal(int id) {
  int i = slot_von(id);
  return i >= 0 && g_v[i].lokal;
}

bool senden(int id, const uint8_t* p, size_t n, bool text) {
  if (!g_mux) return false;
  xSemaphoreTakeRecursive(g_mux, portMAX_DELAY);
  int i = slot_von(id);
  bool ok = false;
  if (i >= 0) {
    Verb& v = g_v[i];
    if (v.aus_puf && v.aus.frei() < kopf_laenge(n) + n) {
      ++g_st.ring_voll;  // Verbindung bleibt offen, der Aufrufer versucht es spaeter (frei())
    } else {
      ok = rahmen_senden(v, text ? ws::kText : ws::kBinaer, p, n);
      if (!ok) zu(i);
    }
  }
  xSemaphoreGiveRecursive(g_mux);
  return ok;
}

size_t frei(int id) {
  if (!g_mux) return 0;
  xSemaphoreTakeRecursive(g_mux, portMAX_DELAY);
  int i = slot_von(id);
  size_t f = 0;
  if (i >= 0) {
    if (!g_v[i].aus_puf) f = SIZE_MAX;
    else f = g_v[i].aus.frei() > 10 ? g_v[i].aus.frei() - 10 : 0;  // Rahmenkopf abgezogen
  }
  xSemaphoreGiveRecursive(g_mux);
  return f;
}

void schliessen(int id, uint16_t grund) {
  if (!g_mux) return;
  xSemaphoreTakeRecursive(g_mux, portMAX_DELAY);
  int i = slot_von(id);
  if (i >= 0) {
    uint8_t code[2] = {static_cast<uint8_t>(grund >> 8), static_cast<uint8_t>(grund)};
    rahmen_senden(g_v[i], ws::kSchliessen, code, 2);
    zu(i);
  }
  xSemaphoreGiveRecursive(g_mux);
}

bool pfad_ist(int id, const char* pfad) {
  int i = slot_von(id);
  return i >= 0 && !strcmp(g_v[i].pfad, pfad);
}

void sperren() {
  if (g_mux) xSemaphoreTakeRecursive(g_mux, portMAX_DELAY);
}

void freigeben() {
  if (g_mux) xSemaphoreGiveRecursive(g_mux);
}

Stand stand() { return g_st; }

}  // namespace wss
}  // namespace bcon
#endif
