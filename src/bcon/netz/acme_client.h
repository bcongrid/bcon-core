// bcon_core/acme_client: ACME-Geraeteteil fuer IP-Zertifikate (Apache-2.0), 19.10.2026 aus Funknoten
// (bcon-mesh acme_geraet.*) und Relay (bcon-relay acme_relay.*) zusammengefuehrt. Portabler Teil (JWS, Antworten,
// SAN, Zeit, Regeln): acme.h. Nur ESP-IDF/FreeRTOS + mbedTLS, kein Arduino.
//
// NICHT MEHRFACH AUFRUFBAR (03.12.2026): Kontoschluessel, CSR und Schluessel-PEM liegen in statischen Puffern;
// der ACME-Ablauf laeuft in genau einem Task (so in Funkbruecke und Relay).
//
// Let's Encrypt, Profil "shortlived" (160 h), HTTP-01 ueber Port 80 des eigenen Servers, fuer die Adresse nach
// aussen (aussen.h). Ohne Zustimmung der Betreiberin zu den Let's-Encrypt-Bedingungen passiert nichts. Umgebung
// "staging" ist voreingestellt, "produktiv" stellt die Betreiberin um. Neu bestellen, wenn kein passendes Zertifikat
// da ist, die Adresse sich geaendert hat oder weniger als 3 Tage bleiben. Fehlschlaege: 1 h, 2 h ... hoechstens 24 h
// (ueberleben einen Neustart); Let's Encrypt gar nicht erreicht: 10 min. Vorzeitig erneuern nur nach 24 h und unter
// der Wochengrenze (acme::erneuern_pruefen).
//
// Was sich je Geraet unterscheidet, kommt ueber Rueckrufe:
//   https       Transport (Funknoten: BearSSL wegen P-384, Rueckfall Durchreiche; Relay: esp_tls mit Buendel)
//   ablage      Speicher; Schluessel: flag tos/prod/zprod, zahl fehl, text konto/kid_s/kid_p/ip, daten zlog/zert/zschl
//               (zert = PEM-Kette bis zert_max, zschl = PEM-Schluessel; z. B. Dateien bzw. KV statt NVS)
//   adresse     Adresse nach aussen (meist aussen::aktuell)
//   uhr         Unix-Sekunden, falls bekannt (NTP); sonst nimmt der Baustein den Date-Kopf der ACME-Antworten
//   aktivieren  neue Kette + Schluessel in den eigenen TLS-Server laden
//   log         Klartextzeilen fuers Geraete-Log (optional)
// Zertifikatsschluessel: RSA-2048 (Funknoten: das gekuerzte mbedTLS kann die ECDSA-Kette mit SHA-384 nicht lesen)
// oder ECDSA P-256 (kleiner, schneller Handschlag). Der Kontoschluessel ist immer P-256 (ES256).
#pragma once
#include <stddef.h>
#include <stdint.h>

namespace bcon {
namespace acme_client {

struct Ablage {
  bool (*flag)(const char* key, void* ctx) = nullptr;
  void (*flag_setzen)(const char* key, bool v, void* ctx) = nullptr;
  uint32_t (*zahl)(const char* key, void* ctx) = nullptr;
  void (*zahl_setzen)(const char* key, uint32_t v, void* ctx) = nullptr;
  size_t (*text)(const char* key, char* out, size_t cap, void* ctx) = nullptr;  // Laenge ohne 0, 0 = fehlt
  bool (*text_setzen)(const char* key, const char* v, void* ctx) = nullptr;
  size_t (*daten)(const char* key, void* out, size_t cap, void* ctx) = nullptr;  // gelesene Laenge, 0 = fehlt
  bool (*daten_setzen)(const char* key, const void* v, size_t n, void* ctx) = nullptr;
  void (*loeschen)(const char* key, void* ctx) = nullptr;
};

// Eine HTTPS-Anfrage an host:443 mit fertigem Kopf (und Rumpf). Rohe Antwort nach puf (hoechstens cap Byte),
// Rueckgabe Laenge, <= 0 = Fehler (Grund in fehler). unix_jetzt: fuer die Zertifikatspruefung, 0 = unbekannt.
using Https = int (*)(const char* host, const char* kopf, size_t kopf_n, const char* rumpf, size_t rumpf_n, char* puf,
                      size_t cap, int64_t unix_jetzt, char* fehler, size_t fehler_cap, void* ctx);

enum class Schluessel : uint8_t { Rsa2048, P256 };

struct Config {
  Ablage ablage;
  Https https = nullptr;
  bool (*adresse)(char out[48], uint8_t bin[16], void* ctx) = nullptr;
  int64_t (*uhr)(void* ctx) = nullptr;  // optional
  bool (*aktivieren)(const uint8_t* zert, size_t zn, const uint8_t* schl, size_t sn, void* ctx) = nullptr;
  void (*log)(const char* text, void* ctx) = nullptr;  // optional
  void* ctx = nullptr;
  Schluessel schluessel = Schluessel::P256;
  const char* agent = "bcon-acme/1.0 esp32";  // User-Agent
  const char* geraet = "Geraet";              // in Meldungen: "Abrufe beim <geraet>"
  size_t zert_max = 8192;                     // groesste Kette (PEM)
  uint32_t start_verzug_ms = 20000;           // WLAN, SLAAC, Adresse nach aussen, NTP abwarten
  int kern = 0;                               // Task-Kern (Prioritaet = Leerlauf: Schluessel/TLS rechnen lange)
  uint32_t stapel = 16384;
};

bool start(const Config& c);  // startet den Task einmal; c muss nicht weiterleben (wird kopiert)

// HTTP-01: Antwort fuer den Pfad /.well-known/acme-challenge/<token>. false = kein passender offener Token.
bool http01(const char* pfad, char* out, size_t cap, size_t& n);

// Fuer Oberflaeche/Konsole (aus jedem Task)
void zustand(char* out, size_t cap);        // eine Zeile Klartext
void fingerabdruck(char* out, size_t cap);  // JWK-Thumbprint des Kontoschluessels
bool zugestimmt();
void zustimmen(bool ja);
bool produktiv();
void produktiv_setzen(bool ja);  // Wechsel loest eine neue Bestellung aus
void jetzt_pruefen();            // Wartezeit aufheben (bestellt nur, wenn faellig)
// Vorzeitig erneuern (Knopf): false = abgelehnt, Grund in text.
bool jetzt_erneuern(char* text, size_t cap);

}  // namespace acme_client
}  // namespace bcon
