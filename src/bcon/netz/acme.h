// bcon_core/acme: ACME (RFC 8555) fuer IP-Zertifikate (RFC 8738, Let's Encrypt Profil "shortlived", 160 h),
// portabler Teil (Apache-2.0), 16.10.2026. Nur was ohne Netz und ohne P-256 geht: base64url, JWK und Thumbprint
// (RFC 7638), Key-Authorization fuer HTTP-01, JWS-Rahmen (flattened, ES256; die Signatur liefert der Aufrufer),
// Anfragen (newOrder, CSR-Huelle) und Antworten zerlegen. Der Geraeteteil (HTTPS, mbedTLS P-256, CSR, Speicher)
// liegt in acme_client.h.
#pragma once
#include <stddef.h>
#include <stdint.h>

namespace bcon {
namespace acme {

// base64url ohne Auffuellung. Liefert die Laenge (ohne 0) oder 0, wenn cap nicht reicht. Schliesst mit 0 ab.
size_t b64url(const uint8_t* p, size_t n, char* out, size_t cap);

// JWK eines P-256-Schluessels in kanonischer Form (RFC 7638: crv, kty, x, y; ohne Leerzeichen).
size_t jwk_p256(const uint8_t x[32], const uint8_t y[32], char* out, size_t cap);
// JWK-Thumbprint: base64url(SHA-256(kanonisches JWK)), immer 43 Zeichen + 0.
void thumbprint(const uint8_t x[32], const uint8_t y[32], char out[44]);
// HTTP-01: Antwort auf /.well-known/acme-challenge/<token> ist token "." thumbprint.
size_t key_auth(const char* token, const char thumb[44], char* out, size_t cap);
// Token aus der Challenge: nur base64url-Zeichen, 16..128 lang (schuetzt den Pfad, RFC 8555 §8.1).
bool token_ok(const char* t);

// Signierer: ES256 ueber "protected.payload" (ASCII), Ergebnis r||s je 32 Byte. false bei Fehler.
using Signierer = bool (*)(void* ctx, const uint8_t* daten, size_t n, uint8_t sig[64]);

// JWS (flattened JSON). Kopf: jwk (beim Konto anlegen) ODER kid (Konto-URL). payload "" = POST-as-GET.
struct Kopf {
  const char* nonce = "";
  const char* url = "";
  const char* kid = nullptr;  // gesetzt -> "kid", sonst jwk
  const char* jwk = nullptr;
};
size_t jws(const Kopf& k, const char* payload, Signierer s, void* ctx, char* out, size_t cap);

// Nutzlasten
size_t new_order(const char* ip, char* out, size_t cap);  // {"identifiers":[{"type":"ip","value":ip}],"profile":"shortlived"}
size_t finalize(const uint8_t* csr_der, size_t n, char* out, size_t cap);  // {"csr":"<b64url>"}

// Antworten zerlegen (JSON-Text). Felder werden mit 0 abgeschlossen; false = Feld fehlt oder zu lang.
struct Verzeichnis {
  char new_nonce[96], new_account[96], new_order[96];
};
bool verzeichnis_lesen(const char* j, size_t n, Verzeichnis& v);

enum class Status : uint8_t { Unbekannt, Pending, Ready, Processing, Valid, Invalid };
Status status_lesen(const char* j, size_t n);

struct Auftrag {
  Status status = Status::Unbekannt;
  char authz[160] = "";     // erste (einzige) Authorization
  char finalize[160] = "";
  char zertifikat[160] = "";  // erst bei "valid"
};
bool auftrag_lesen(const char* j, size_t n, Auftrag& a);

struct Pruefung {           // HTTP-01-Challenge aus einer Authorization
  Status status = Status::Unbekannt;  // Status der Authorization
  char url[160] = "";
  char token[129] = "";
};
bool pruefung_lesen(const char* j, size_t n, Pruefung& p);

// Fehlertext aus einem Problem-Dokument (RFC 7807): "type: detail", gekuerzt.
void problem_lesen(const char* j, size_t n, char* out, size_t cap);

// subjectAltName-Wert (DER) mit genau einer IP: 30 L 87 n <ip>. ip_n 4 oder 16. Liefert Laenge (8 / 20) oder 0.
// Selbst gebaut, weil mbedTLS 3.6 beim CSR-Schreiben laut Doku keine IP-SANs kann.
size_t san_ip(const uint8_t* ip, size_t ip_n, uint8_t out[20]);

// Zeit: B hat keine eigene Uhr -> Date-Kopf der ACME-Antworten. Unix-Sekunden (UTC).
int64_t unix_zeit(int jahr, int monat, int tag, int std, int min, int sek);
bool http_datum(const char* s, int64_t& t);  // "Thu, 16 Oct 2026 10:00:00 GMT"

// HTTP/1.1-Antwort im Puffer zerlegen (Puffer wird veraendert: Chunked-Rumpf wird an Ort und Stelle
// zusammengesetzt, Kopfwerte und Rumpf mit 0 abgeschlossen; puf muss n+1 Byte haben).
// false: kein gueltiger Statuskopf oder Kopf unvollstaendig.
struct Antwort {
  int status = 0;
  const char* nonce = "";     // Replay-Nonce
  const char* location = "";  // Location
  const char* datum = "";     // Date
  const char* typ = "";       // Content-Type
  char* rumpf = nullptr;
  size_t rumpf_n = 0;
};
bool antwort_lesen(char* puf, size_t n, Antwort& a);

// Wartezeit nach einem Fehlschlag (Zaehler ab 1): 1 h, 2 h, 4 h ... hoechstens 24 h. Schuetzt die
// Let's-Encrypt-Grenzen (5 fehlgeschlagene Pruefungen je Stunde, 5 Zertifikate je Satz und Woche).
uint32_t wartezeit_s(uint32_t fehlschlaege);

// Regeln des Geraeteteils (acme_client), 19.10.2026 hierher gezogen, damit sie nativ testbar sind.
constexpr int64_t kErneuernS = 3 * 86400;   // weniger als 3 Tage uebrig -> neu bestellen
constexpr int64_t kLaufzeitS = 160 * 3600;  // Profil shortlived
constexpr int kLogN = 4;                    // gemerkte produktive Ausstellungen (Grenze 5 gleiche je Woche)

// Neu bestellen? Kein passendes Zertifikat, oder weniger als 3 Tage uebrig (jetzt 0 = Uhr unbekannt: nur ohne Zert).
bool faellig(bool vorhanden, int64_t bis, int64_t jetzt);

// Vorzeitig erneuern (Knopf): nur wenn das Zertifikat aelter als 24 h ist und (produktiv) in den letzten 7 Tagen
// weniger als kLogN geholt wurden. in_woche (optional): Zahl der produktiven Ausstellungen der letzten 7 Tage.
enum class Erneuern : uint8_t { Ja, KeinZert, UhrUnbekannt, ZuJung, Grenze };
Erneuern erneuern_pruefen(int64_t bis, int64_t jetzt, bool prod, const uint32_t log[kLogN], int* in_woche = nullptr);
void log_eintragen(uint32_t log[kLogN], int64_t jetzt);  // neueste vorn, aelteste faellt heraus
int log_woche(const uint32_t log[kLogN], int64_t jetzt);

}  // namespace acme
}  // namespace bcon
