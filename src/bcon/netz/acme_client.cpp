// bcon_core/acme_client: ACME-Geraeteteil (siehe acme_client.h).
#ifdef ESP_PLATFORM
#include "acme_client.h"

#include <esp_heap_caps.h>
#include <esp_timer.h>
#include <freertos/FreeRTOS.h>
#include <freertos/task.h>
#include <mbedtls/ctr_drbg.h>
#include <mbedtls/ecdsa.h>
#include <mbedtls/entropy.h>
#include <mbedtls/oid.h>
#include <mbedtls/pk.h>
#include <mbedtls/rsa.h>
#include <mbedtls/x509_crt.h>
#include <mbedtls/x509_csr.h>
#include <stdarg.h>
#include <stdio.h>
#include <string.h>

#include "../krypto/sha256.h"
#include "acme.h"

namespace bcon {
namespace acme_client {
namespace {

const char* kStaging = "https://acme-staging-v02.api.letsencrypt.org/directory";
const char* kProduktiv = "https://acme-v02.api.letsencrypt.org/directory";
constexpr size_t kPuf = 16384;  // Antwortpuffer (Zertifikatskette ~3-5 KB)

Config g_c;
bool g_gestartet = false;
portMUX_TYPE g_mux = portMUX_INITIALIZER_UNLOCKED;
volatile bool g_pruefen = false;
volatile bool g_fehl_null = false;  // Knopf "jetzt pruefen": Fehlerzaehler zuruecksetzen
volatile bool g_erneuern = false;   // Knopf "jetzt erneuern" (Bedingungen in jetzt_erneuern geprueft)
int64_t g_bis = 0;                  // Ablauf des aktiven Zertifikats (Unix), unter g_mux
volatile uint32_t g_abrufe = 0;     // Abrufe von /.well-known/acme-challenge/ (erreicht uns Let's Encrypt?)
volatile uint32_t g_treffer = 0;    // davon mit passendem Token beantwortet
char g_token[129] = "";             // offene HTTP-01-Pruefung (Task schreibt, Server-Task liest)
char g_keyauth[200] = "";
char g_text[240] = "startet";
bool g_nur_netz = false;  // letzter Fehlschlag: Let's Encrypt gar nicht erreicht (zaehlt nicht fuer die Wartezeit)
int64_t g_zeit_unix = 0;  // Uhr aus dem Date-Kopf zum Zeitpunkt g_zeit_ms
uint32_t g_zeit_ms = 0;

mbedtls_entropy_context g_ent;
mbedtls_ctr_drbg_context g_drbg;
mbedtls_pk_context g_konto;  // Kontoschluessel P-256 in Einzelteilen fuer ES256
mbedtls_ecp_group g_grp;
mbedtls_mpi g_d;
mbedtls_ecp_point g_q;
uint8_t g_x[32], g_y[32];
char g_jwk[160], g_thumb[44] = "";

char* g_puf = nullptr;  // Antworten
char* g_jws = nullptr;  // Anfragen
char g_nonce[96] = "";
char g_netzfehler[160] = "";  // letzter Grund, warum eine Anfrage scheiterte (DNS/TLS)

uint32_t ms() { return static_cast<uint32_t>(esp_timer_get_time() / 1000); }

void text(const char* fmt, ...) {
  char t[sizeof g_text];
  va_list ap;
  va_start(ap, fmt);
  vsnprintf(t, sizeof t, fmt, ap);
  va_end(ap);
  portENTER_CRITICAL(&g_mux);
  memcpy(g_text, t, sizeof g_text);
  portEXIT_CRITICAL(&g_mux);
  if (g_c.log) g_c.log(t, g_c.ctx);
}

int64_t jetzt_unix() {
  int64_t t = g_c.uhr ? g_c.uhr(g_c.ctx) : 0;
  if (t > 1700000000) return t;
  return g_zeit_unix ? g_zeit_unix + static_cast<int64_t>((ms() - g_zeit_ms) / 1000) : 0;
}

// Ablage (Rueckrufe; vor start() gibt es keine)
bool a_flag(const char* k) { return g_c.ablage.flag && g_c.ablage.flag(k, g_c.ctx); }
void a_flag_setzen(const char* k, bool v) {
  if (g_c.ablage.flag_setzen) g_c.ablage.flag_setzen(k, v, g_c.ctx);
}
uint32_t a_zahl(const char* k) { return g_c.ablage.zahl ? g_c.ablage.zahl(k, g_c.ctx) : 0; }
void a_zahl_setzen(const char* k, uint32_t v) {
  if (g_c.ablage.zahl_setzen) g_c.ablage.zahl_setzen(k, v, g_c.ctx);
}
size_t a_text(const char* k, char* out, size_t cap) {
  out[0] = 0;
  size_t n = g_c.ablage.text ? g_c.ablage.text(k, out, cap, g_c.ctx) : 0;
  if (n >= cap) n = 0;
  out[n] = 0;
  return n;
}
bool a_text_setzen(const char* k, const char* v) { return g_c.ablage.text_setzen && g_c.ablage.text_setzen(k, v, g_c.ctx); }
size_t a_daten(const char* k, void* out, size_t cap) { return g_c.ablage.daten ? g_c.ablage.daten(k, out, cap, g_c.ctx) : 0; }
bool a_daten_setzen(const char* k, const void* v, size_t n) {
  return g_c.ablage.daten_setzen && g_c.ablage.daten_setzen(k, v, n, g_c.ctx);
}
void a_loeschen(const char* k) {
  if (g_c.ablage.loeschen) g_c.ablage.loeschen(k, g_c.ctx);
}

// ------------------------------------------------------------ HTTPS
struct Url {
  char host[96];
  char pfad[224];
};

bool url_zerlegen(const char* u, Url& o) {
  if (strncmp(u, "https://", 8)) return false;
  const char *h = u + 8, *s = strchr(h, '/');
  size_t hn = s ? static_cast<size_t>(s - h) : strlen(h);
  if (!hn || hn >= sizeof o.host || strlen(s ? s : "/") >= sizeof o.pfad) return false;
  memcpy(o.host, h, hn);
  o.host[hn] = 0;
  snprintf(o.pfad, sizeof o.pfad, "%s", s ? s : "/");
  return true;
}

// Anfrage senden, Antwort nach g_puf, zerlegt in a. Merkt Replay-Nonce und Uhrzeit. false = kein Statuskopf.
bool anfrage(const char* methode, const char* url, const char* rumpf, acme::Antwort& a) {
  Url u;
  if (!url_zerlegen(url, u)) return false;
  size_t rn = rumpf ? strlen(rumpf) : 0;
  char kopf[480], laenge[40] = "";
  if (rumpf) snprintf(laenge, sizeof laenge, "Content-Length: %u\r\n", static_cast<unsigned>(rn));
  int kn = snprintf(kopf, sizeof kopf,
                    "%s %s HTTP/1.1\r\nHost: %s\r\nUser-Agent: %s\r\nAccept: */*\r\nConnection: close\r\n%s%s\r\n",
                    methode, u.pfad, u.host, g_c.agent, rumpf ? "Content-Type: application/jose+json\r\n" : "", laenge);
  if (kn <= 0 || static_cast<size_t>(kn) >= sizeof kopf) return false;
  g_netzfehler[0] = 0;
  int n = g_c.https(u.host, kopf, static_cast<size_t>(kn), rumpf, rn, g_puf, kPuf - 1, jetzt_unix(), g_netzfehler,
                    sizeof g_netzfehler, g_c.ctx);
  if (n <= 0) {
    if (!g_netzfehler[0]) snprintf(g_netzfehler, sizeof g_netzfehler, "keine Antwort von %s", u.host);
    return false;
  }
  g_puf[n] = 0;
  if (!acme::antwort_lesen(g_puf, static_cast<size_t>(n), a)) return false;
  if (a.nonce[0]) snprintf(g_nonce, sizeof g_nonce, "%s", a.nonce);
  int64_t d;
  if (a.datum[0] && acme::http_datum(a.datum, d)) {
    g_zeit_unix = d;
    g_zeit_ms = ms();
  }
  return true;
}

// ------------------------------------------------------------ Schluessel
bool signieren(void*, const uint8_t* daten, size_t n, uint8_t sig[64]) {
  uint8_t h[32];
  sha256(daten, n, h);
  mbedtls_mpi r, s;
  mbedtls_mpi_init(&r);
  mbedtls_mpi_init(&s);
  bool ok = mbedtls_ecdsa_sign(&g_grp, &r, &s, &g_d, h, 32, mbedtls_ctr_drbg_random, &g_drbg) == 0 &&
            mbedtls_mpi_write_binary(&r, sig, 32) == 0 && mbedtls_mpi_write_binary(&s, sig + 32, 32) == 0;
  mbedtls_mpi_free(&r);
  mbedtls_mpi_free(&s);
  return ok;
}

bool p256_neu(mbedtls_pk_context& pk) {
  mbedtls_pk_init(&pk);
  return mbedtls_pk_setup(&pk, mbedtls_pk_info_from_type(MBEDTLS_PK_ECKEY)) == 0 &&
         mbedtls_ecp_gen_key(MBEDTLS_ECP_DP_SECP256R1, mbedtls_pk_ec(pk), mbedtls_ctr_drbg_random, &g_drbg) == 0;
}

bool konto_schluessel() {
  static char pem[400];
  size_t n = a_text("konto", pem, sizeof pem);
  mbedtls_pk_init(&g_konto);
  bool ok = n && mbedtls_pk_parse_key(&g_konto, reinterpret_cast<const unsigned char*>(pem), n + 1, nullptr, 0,
                                      mbedtls_ctr_drbg_random, &g_drbg) == 0;
  if (!ok) {
    mbedtls_pk_free(&g_konto);
    if (!p256_neu(g_konto) || mbedtls_pk_write_key_pem(&g_konto, reinterpret_cast<unsigned char*>(pem), sizeof pem) != 0)
      return false;
    a_text_setzen("konto", pem);
    a_loeschen("kid_s");  // neues Konto: alte Konto-URLs gelten nicht mehr
    a_loeschen("kid_p");
  }
  memset(pem, 0, sizeof pem);
  mbedtls_ecp_group_init(&g_grp);
  mbedtls_mpi_init(&g_d);
  mbedtls_ecp_point_init(&g_q);
  uint8_t pub[65];
  size_t pn = 0;
  if (mbedtls_ecp_export(mbedtls_pk_ec(g_konto), &g_grp, &g_d, &g_q) != 0 ||
      mbedtls_ecp_point_write_binary(&g_grp, &g_q, MBEDTLS_ECP_PF_UNCOMPRESSED, &pn, pub, sizeof pub) != 0 || pn != 65)
    return false;
  memcpy(g_x, pub + 1, 32);
  memcpy(g_y, pub + 33, 32);
  acme::jwk_p256(g_x, g_y, g_jwk, sizeof g_jwk);
  acme::thumbprint(g_x, g_y, g_thumb);
  return true;
}

// ------------------------------------------------------------ Bestellen
// POST mit JWS; bei badNonce einmal mit frischer Nonce wiederholen.
bool post(const char* url, const char* payload, const char* kid, acme::Antwort& a, const char* nonce_url) {
  for (int versuch = 0; versuch < 2; ++versuch) {
    if (!g_nonce[0]) {
      acme::Antwort na;
      if (!anfrage("HEAD", nonce_url, nullptr, na) || !g_nonce[0]) return false;
    }
    char nonce[96];
    snprintf(nonce, sizeof nonce, "%s", g_nonce);
    g_nonce[0] = 0;  // jede Nonce nur einmal
    acme::Kopf k;
    k.nonce = nonce;
    k.url = url;
    k.kid = kid;
    k.jwk = kid ? nullptr : g_jwk;
    if (!acme::jws(k, payload, signieren, nullptr, g_jws, kPuf)) return false;
    if (!anfrage("POST", url, g_jws, a)) return false;
    if (a.status == 400 && strstr(a.rumpf, "badNonce")) continue;
    return true;
  }
  return false;
}

void problem(const char* wo, const acme::Antwort& a) {
  char t[100];
  acme::problem_lesen(a.rumpf, a.rumpf_n, t, sizeof t);
  text("%s: HTTP %d %s", wo, a.status, t);
}

// Zertifikatsschluessel erzeugen (RSA-2048 oder P-256)
bool zert_schluessel(mbedtls_pk_context& ck) {
  if (g_c.schluessel == Schluessel::P256) return p256_neu(ck);
  mbedtls_pk_init(&ck);
  return mbedtls_pk_setup(&ck, mbedtls_pk_info_from_type(MBEDTLS_PK_RSA)) == 0 &&
         mbedtls_rsa_gen_key(mbedtls_pk_rsa(ck), mbedtls_ctr_drbg_random, &g_drbg, 2048, 65537) == 0;
}

bool bestellen(const char* ip, const uint8_t ipbin[16], bool prod) {
  const char* dir_url = prod ? kProduktiv : kStaging;
  acme::Antwort a;
  acme::Verzeichnis dir;
  if (!anfrage("GET", dir_url, nullptr, a) || a.status != 200 || !acme::verzeichnis_lesen(a.rumpf, a.rumpf_n, dir)) {
    text("Verzeichnis nicht erreichbar (HTTP %d) %s", a.status, g_netzfehler);
    g_nur_netz = a.status == 0;  // gar keine Antwort: Netz/TLS, nicht Let's Encrypt
    return false;
  }
  g_nonce[0] = 0;
  // Konto
  const char* kid_name = prod ? "kid_p" : "kid_s";
  char kid[160];
  if (!a_text(kid_name, kid, sizeof kid)) {
    text("lege Konto an");
    if (!post(dir.new_account, "{\"termsOfServiceAgreed\":true}", nullptr, a, dir.new_nonce) ||
        (a.status != 200 && a.status != 201) || !a.location[0] || strlen(a.location) >= sizeof kid) {
      problem("Konto", a);
      return false;
    }
    snprintf(kid, sizeof kid, "%s", a.location);
    a_text_setzen(kid_name, kid);
  }
  // Auftrag
  char nutz[200];
  acme::new_order(ip, nutz, sizeof nutz);
  if (!post(dir.new_order, nutz, kid, a, dir.new_nonce) || a.status != 201 || !a.location[0]) {
    problem("Auftrag", a);
    return false;
  }
  char auftrag_url[160];
  snprintf(auftrag_url, sizeof auftrag_url, "%s", a.location);
  acme::Auftrag auf;
  if (!acme::auftrag_lesen(a.rumpf, a.rumpf_n, auf)) {
    text("Auftrag unlesbar");
    return false;
  }
  // Pruefung (HTTP-01)
  if (!post(auf.authz, "", kid, a, dir.new_nonce) || a.status != 200) {
    problem("Authorization", a);
    return false;
  }
  acme::Pruefung pr;
  if (!acme::pruefung_lesen(a.rumpf, a.rumpf_n, pr)) {
    text("keine http-01-Pruefung angeboten");
    return false;
  }
  if (pr.status != acme::Status::Valid) {
    char ka[200];
    acme::key_auth(pr.token, g_thumb, ka, sizeof ka);
    portENTER_CRITICAL(&g_mux);
    snprintf(g_token, sizeof g_token, "%s", pr.token);
    snprintf(g_keyauth, sizeof g_keyauth, "%s", ka);
    portEXIT_CRITICAL(&g_mux);
    text("Pruefung laeuft (http://[%s]/.well-known/acme-challenge/...)", ip);
    bool ok = post(pr.url, "{}", kid, a, dir.new_nonce) && a.status == 200;
    acme::Status st = acme::Status::Pending;
    uint32_t treffer0 = g_treffer;
    // bis 3 min: Let's Encrypt prueft von mehreren Standorten; ohne Antwort warten die Pruefer ihr Zeitlimit ab
    for (int i = 0; ok && i < 60 && (st == acme::Status::Pending || st == acme::Status::Processing); ++i) {
      vTaskDelay(pdMS_TO_TICKS(3000));
      ok = post(auf.authz, "", kid, a, dir.new_nonce) && a.status == 200;
      if (ok) st = acme::status_lesen(a.rumpf, a.rumpf_n);
    }
    portENTER_CRITICAL(&g_mux);
    g_token[0] = 0;
    g_keyauth[0] = 0;
    portEXIT_CRITICAL(&g_mux);
    if (!ok || st != acme::Status::Valid) {
      // Grund steht in challenges[].error; kurz: Port 80 per IPv6 von aussen nicht erreichbar?
      char t[140] = "";
      const char* e = ok ? strstr(a.rumpf, "\"detail\"") : nullptr;
      if (e) {
        e = strchr(e + 8, '"');
        if (e) snprintf(t, sizeof t, "%s", e + 1);
        char* q = strchr(t, '"');
        if (q) *q = 0;
      } else if (!ok) {
        snprintf(t, sizeof t, "Abfrage HTTP %d %s", a.status, g_netzfehler);
      }
      text("Pruefung fehlgeschlagen (%s), Abrufe beim %s: %lu - %s", st == acme::Status::Invalid ? "ungueltig" : "Zeit",
           g_c.geraet, static_cast<unsigned long>(g_treffer - treffer0), t);
      return false;
    }
  }
  // Zertifikatsschluessel und CSR
  text("erzeuge %s-Schluessel und CSR", g_c.schluessel == Schluessel::P256 ? "P-256" : "RSA");
  mbedtls_pk_context ck;
  if (!zert_schluessel(ck)) {
    mbedtls_pk_free(&ck);
    text("Schluessel fehlgeschlagen");
    return false;
  }
  static uint8_t csr_puf[1024];
  uint8_t san[20];
  size_t sn = acme::san_ip(ipbin, 16, san);
  mbedtls_x509write_csr csr;
  mbedtls_x509write_csr_init(&csr);
  mbedtls_x509write_csr_set_md_alg(&csr, MBEDTLS_MD_SHA256);
  mbedtls_x509write_csr_set_key(&csr, &ck);
  int r = mbedtls_x509write_csr_set_extension(&csr, MBEDTLS_OID_SUBJECT_ALT_NAME,
                                              MBEDTLS_OID_SIZE(MBEDTLS_OID_SUBJECT_ALT_NAME), 0, san, sn);
  int csr_n = r == 0 ? mbedtls_x509write_csr_der(&csr, csr_puf, sizeof csr_puf, mbedtls_ctr_drbg_random, &g_drbg) : r;
  mbedtls_x509write_csr_free(&csr);
  if (csr_n <= 0) {
    mbedtls_pk_free(&ck);
    text("CSR fehlgeschlagen (%d)", csr_n);
    return false;
  }
  char fin[1500];
  acme::finalize(csr_puf + sizeof csr_puf - csr_n, static_cast<size_t>(csr_n), fin, sizeof fin);
  if (!post(auf.finalize, fin, kid, a, dir.new_nonce) || a.status != 200) {
    mbedtls_pk_free(&ck);
    problem("Finalize", a);
    return false;
  }
  acme::auftrag_lesen(a.rumpf, a.rumpf_n, auf);
  for (int i = 0; i < 20 && auf.status != acme::Status::Valid && auf.status != acme::Status::Invalid; ++i) {
    vTaskDelay(pdMS_TO_TICKS(2000));
    if (post(auftrag_url, "", kid, a, dir.new_nonce) && a.status == 200) acme::auftrag_lesen(a.rumpf, a.rumpf_n, auf);
  }
  if (auf.status != acme::Status::Valid || !auf.zertifikat[0]) {
    mbedtls_pk_free(&ck);
    text("Auftrag nicht gueltig geworden");
    return false;
  }
  // Zertifikat holen
  if (!post(auf.zertifikat, "", kid, a, dir.new_nonce) || a.status != 200 ||
      !strstr(a.rumpf, "-----BEGIN CERTIFICATE-----")) {
    mbedtls_pk_free(&ck);
    problem("Zertifikat", a);
    return false;
  }
  static char schl_pem[2048];  // RSA-2048 als PEM ~1,7 KB, P-256 ~230 B
  bool kok = mbedtls_pk_write_key_pem(&ck, reinterpret_cast<unsigned char*>(schl_pem), sizeof schl_pem) == 0;
  mbedtls_pk_free(&ck);
  if (!kok) {
    text("Schluessel nicht speicherbar");
    return false;
  }
  bool gespeichert = a.rumpf_n + 1 <= g_c.zert_max && a_daten_setzen("zert", a.rumpf, a.rumpf_n + 1) &&
                     a_daten_setzen("zschl", schl_pem, strlen(schl_pem) + 1);
  memset(schl_pem, 0, sizeof schl_pem);
  if (!gespeichert) {
    text("Zertifikat erhalten, aber Speichern fehlgeschlagen (%u B)", static_cast<unsigned>(a.rumpf_n));
    return false;
  }
  if (!a_text_setzen("ip", ip)) {
    text("Ablage: IP nicht speicherbar");
    return false;
  }
  a_flag_setzen("zprod", prod);
  return true;
}

// Gespeichertes Zertifikat: Restlaufzeit bestimmen und ggf. aktivieren. false = keins (oder unbrauchbar), grund sagt warum.
bool gespeichertes(const char* ip, bool prod, int64_t& bis, bool aktivieren, char* grund = nullptr, size_t gcap = 0) {
  auto warum = [&](const char* t, int code) {
    if (grund && gcap) snprintf(grund, gcap, "%s (%d)", t, code);
    return false;
  };
  char gip[48];
  a_text("ip", gip, sizeof gip);
  if (strcmp(gip, ip) || a_flag("zprod") != prod) return warum("andere IP/Umgebung", 0);
  char* z = static_cast<char*>(heap_caps_malloc(g_c.zert_max + 1, MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT));
  char* k = static_cast<char*>(heap_caps_malloc(2049, MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT));
  size_t zn = z ? a_daten("zert", z, g_c.zert_max) : 0, sn = k ? a_daten("zschl", k, 2048) : 0;
  bool ok = zn && sn;
  if (!ok) warum("Ablage leer", 0);
  if (ok) {
    // PEM fuer mbedTLS: Laenge inkl. abschliessender 0
    if (z[zn - 1]) z[zn++] = 0;
    if (k[sn - 1]) k[sn++] = 0;
    mbedtls_x509_crt c;
    mbedtls_x509_crt_init(&c);
    int r = mbedtls_x509_crt_parse(&c, reinterpret_cast<const unsigned char*>(z), zn);
    ok = r == 0;
    if (ok) {
      const mbedtls_x509_time& t = c.valid_to;
      bis = acme::unix_zeit(t.year, t.mon, t.day, t.hour, t.min, t.sec);
    } else {
      warum("Kette unlesbar", r);
    }
    mbedtls_x509_crt_free(&c);
    if (ok && aktivieren &&
        !g_c.aktivieren(reinterpret_cast<const uint8_t*>(z), zn, reinterpret_cast<const uint8_t*>(k), sn, g_c.ctx))
      ok = warum("Server nimmt Zertifikat nicht", 0);
  }
  if (z) heap_caps_free(z);
  if (k) {
    memset(k, 0, 2049);
    heap_caps_free(k);
  }
  return ok;
}

void zlog_lesen(uint32_t t[acme::kLogN]) {
  memset(t, 0, sizeof(uint32_t) * acme::kLogN);
  a_daten("zlog", t, sizeof(uint32_t) * acme::kLogN);
}

void task(void*) {
  vTaskDelay(pdMS_TO_TICKS(g_c.start_verzug_ms));
  mbedtls_entropy_init(&g_ent);
  mbedtls_ctr_drbg_init(&g_drbg);
  static const char kPers[] = "bcon-acme";
  if (mbedtls_ctr_drbg_seed(&g_drbg, mbedtls_entropy_func, &g_ent, reinterpret_cast<const unsigned char*>(kPers),
                            sizeof kPers - 1)) {
    text("Zufall nicht verfuegbar");
    vTaskDelete(nullptr);
  }
  g_puf = static_cast<char*>(heap_caps_malloc(kPuf, MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT));
  g_jws = static_cast<char*>(heap_caps_malloc(kPuf, MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT));
  if (!g_puf || !g_jws || !konto_schluessel()) {
    text("Speicher/Kontoschluessel fehlt");
    vTaskDelete(nullptr);
  }
  // Fehlschlaege ueberleben einen Neustart (sonst neuer Versuch nach jedem Neustart)
  uint32_t fehl = a_zahl("fehl"), warte_bis_ms = 0;
  if (fehl) {
    warte_bis_ms = ms() + acme::wartezeit_s(fehl) * 1000;
    text("wartet nach %lu Fehlschlaegen %lu min (\"jetzt pruefen\" geht sofort)", static_cast<unsigned long>(fehl),
         static_cast<unsigned long>(acme::wartezeit_s(fehl) / 60));
  }
  bool aktiv_geladen = false;
  char aktiv_ip[48] = "";
  for (;;) {
    char ip[48];
    uint8_t ipbin[16];
    bool prod = a_flag("prod");
    if (!zugestimmt()) {
      text("wartet auf Zustimmung zu den Let's-Encrypt-Bedingungen");
    } else if (!g_c.adresse(ip, ipbin, g_c.ctx)) {
      text("keine globale IPv6 nach aussen");
      warte_bis_ms = ms() + 15000;  // Adresse nach aussen kommt erst kurz nach dem WLAN: bald erneut
    } else {
      int64_t bis = 0;
      bool neu_laden = !aktiv_geladen || strcmp(aktiv_ip, ip);  // gespeichertes einmal je IP/Umgebung aktivieren
      bool vorhanden = gespeichertes(ip, prod, bis, neu_laden);
      if (vorhanden && neu_laden) {
        aktiv_geladen = true;
        snprintf(aktiv_ip, sizeof aktiv_ip, "%s", ip);
      }
      int64_t jetzt = jetzt_unix();
      if (!jetzt && vorhanden) {  // Uhr holen (Date-Kopf), ohne etwas zu bestellen
        acme::Antwort a;
        anfrage("GET", prod ? kProduktiv : kStaging, nullptr, a);
        jetzt = jetzt_unix();
      }
      portENTER_CRITICAL(&g_mux);
      g_bis = vorhanden ? bis : 0;
      portEXIT_CRITICAL(&g_mux);
      // "jetzt pruefen" (auch Zustimmung/Umgebung) hebt nur die Wartezeit auf; bestellt wird nur, wenn faellig.
      bool faellig = acme::faellig(vorhanden, bis, jetzt) || g_erneuern;
      bool manuell = g_pruefen;
      g_pruefen = false;  // Anstoss verbraucht, auch wenn nichts faellig ist
      if (faellig) g_erneuern = false;
      if (g_fehl_null) {
        g_fehl_null = false;
        fehl = 0;
        a_zahl_setzen("fehl", 0);
      }
      if (faellig && (manuell || static_cast<int32_t>(ms() - warte_bis_ms) >= 0)) {
        text("bestelle %s fuer %s", prod ? "produktives Zertifikat" : "Staging-Zertifikat", ip);
        g_nur_netz = false;
        char grund[80] = "";
        bool bestellt = bestellen(ip, ipbin, prod);
        if (bestellt && gespeichertes(ip, prod, bis, true, grund, sizeof grund)) {
          if (prod) {
            uint32_t t[acme::kLogN];
            zlog_lesen(t);
            acme::log_eintragen(t, jetzt_unix());
            a_daten_setzen("zlog", t, sizeof t);
          }
          portENTER_CRITICAL(&g_mux);
          g_bis = bis;
          portEXIT_CRITICAL(&g_mux);
          fehl = 0;
          a_zahl_setzen("fehl", 0);
          aktiv_geladen = true;
          snprintf(aktiv_ip, sizeof aktiv_ip, "%s", ip);
          text("neues %s aktiv, gueltig noch %ld h", prod ? "produktives Zertifikat" : "Staging-Zertifikat",
               static_cast<long>((bis - jetzt_unix()) / 3600));
        } else {
          if (bestellt) text("Zertifikat erhalten, aber nicht aktiviert: %s", grund);
          uint32_t w;
          if (g_nur_netz) {
            w = 600;  // Let's Encrypt nicht erreicht: keine Grenze betroffen, in 10 min erneut
          } else {
            ++fehl;
            a_zahl_setzen("fehl", fehl);
            w = acme::wartezeit_s(fehl);
          }
          warte_bis_ms = ms() + w * 1000;
          char t[sizeof g_text];
          portENTER_CRITICAL(&g_mux);
          memcpy(t, g_text, sizeof t);
          portEXIT_CRITICAL(&g_mux);
          text("%s - naechster Versuch in %lu min", t, static_cast<unsigned long>(w / 60));
        }
      } else if (vorhanden && !faellig) {
        text("%s aktiv fuer %s, gueltig noch %ld h", prod ? "produktives Zertifikat" : "Staging-Zertifikat", ip,
             jetzt ? static_cast<long>((bis - jetzt) / 3600) : -1L);
      }
    }
    // hoechstens 1 h schlafen; frueher wach bei Anstoss oder wenn eine kuerzere Wartezeit um ist
    for (int i = 0; i < 360 && !g_pruefen; ++i) {
      vTaskDelay(pdMS_TO_TICKS(10000));
      if (warte_bis_ms && static_cast<int32_t>(ms() - warte_bis_ms) >= 0) {
        warte_bis_ms = 0;
        break;
      }
    }
  }
}

}  // namespace

bool start(const Config& c) {
  if (g_gestartet) return true;
  if (!c.https || !c.adresse || !c.aktivieren || !c.ablage.flag || !c.ablage.text || !c.ablage.daten) return false;
  g_c = c;
  g_gestartet = true;
  // Prioritaet = Leerlauf-Task: TLS-Pruefung und Schluesselerzeugung rechnen sekundenlang; mit hoeherer Prioritaet
  // bekam der Leerlauf-Task keine Zeit -> Task-Watchdog -> Neustart (16.10. am Funknoten B gesehen).
  return xTaskCreatePinnedToCore(task, "bcon-acme", g_c.stapel, nullptr, tskIDLE_PRIORITY, nullptr, g_c.kern) == pdPASS;
}

bool http01(const char* pfad, char* out, size_t cap, size_t& n) {
  static const char kPre[] = "/.well-known/acme-challenge/";
  if (strncmp(pfad, kPre, sizeof kPre - 1)) return false;
  bool ok = false;
  portENTER_CRITICAL(&g_mux);
  g_abrufe = g_abrufe + 1;
  if (g_token[0] && !strcmp(pfad + sizeof kPre - 1, g_token)) {
    n = strlen(g_keyauth);
    ok = n < cap;
    if (ok) {
      memcpy(out, g_keyauth, n + 1);
      g_treffer = g_treffer + 1;
    }
  }
  portEXIT_CRITICAL(&g_mux);
  return ok;
}

void zustand(char* out, size_t cap) {
  portENTER_CRITICAL(&g_mux);
  snprintf(out, cap, "%s (Pruefabrufe %lu/%lu)", g_text, static_cast<unsigned long>(g_treffer),
           static_cast<unsigned long>(g_abrufe));
  portEXIT_CRITICAL(&g_mux);
}

void fingerabdruck(char* out, size_t cap) { snprintf(out, cap, "%s", g_thumb[0] ? g_thumb : "(noch nicht erzeugt)"); }

bool zugestimmt() { return a_flag("tos"); }

void zustimmen(bool ja) {
  a_flag_setzen("tos", ja);
  g_pruefen = ja;
}

bool produktiv() { return a_flag("prod"); }

void produktiv_setzen(bool ja) {
  a_flag_setzen("prod", ja);
  g_pruefen = true;
}

void jetzt_pruefen() {
  g_fehl_null = true;
  g_pruefen = true;
}

bool jetzt_erneuern(char* t, size_t cap) {
  if (!zugestimmt()) {
    snprintf(t, cap, "erst den Let's-Encrypt-Bedingungen zustimmen");
    return false;
  }
  portENTER_CRITICAL(&g_mux);
  int64_t bis = g_bis;
  portEXIT_CRITICAL(&g_mux);
  int64_t j = jetzt_unix();
  uint32_t log[acme::kLogN];
  zlog_lesen(log);
  int n = 0;
  switch (acme::erneuern_pruefen(bis, j, produktiv(), log, &n)) {
    case acme::Erneuern::KeinZert:
      jetzt_pruefen();
      snprintf(t, cap, "kein aktives Zertifikat - bestellt jetzt");
      return true;
    case acme::Erneuern::UhrUnbekannt:
      snprintf(t, cap, "Uhrzeit noch unbekannt - bitte in einer Minute erneut");
      return false;
    case acme::Erneuern::ZuJung:
      snprintf(t, cap, "Zertifikat ist juenger als 24 h (noch %ld h gueltig) - nicht noetig",
               static_cast<long>((bis - j) / 3600));
      return false;
    case acme::Erneuern::Grenze:
      snprintf(t, cap, "schon %d Zertifikate in 7 Tagen (Grenze von Let's Encrypt: 5) - automatische Erneuerung reicht", n);
      return false;
    case acme::Erneuern::Ja:
      break;
  }
  g_fehl_null = true;
  g_erneuern = true;
  g_pruefen = true;
  snprintf(t, cap, "Erneuerung angestossen (noch %ld h gueltig)", static_cast<long>((bis - j) / 3600));
  return true;
}

}  // namespace acme_client
}  // namespace bcon
#endif
