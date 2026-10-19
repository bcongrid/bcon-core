// bcon_core/aussen: IPv6-Adresse nach aussen ohne MAC (Apache-2.0), 19.10.2026 aus Funknoten (aussenadresse.*) und
// Relay (aussen.*) zusammengefuehrt; Konzept Knotenzugang, Variante B.
// Die SLAAC-Adresse enthaelt die MAC (EUI-64) und stuende mit jedem Zertifikat in den oeffentlichen CT-Logs: Geraet
// weltweit wiedererkennbar, Hardware ablesbar. Darum legt das Geraet zusaetzlich eine Adresse mit fester, zufaellig
// wirkender Interface-ID an:
//   iid = HMAC-SHA-256(geheimnis, "bcon-ipv6-v1")[0..8], u-Bit (0x02 im ersten Byte) = 0
// geheimnis: 32 B Zufall des Geraets; laden und speichern macht das Projekt (z. B. NVS), damit der Baustein keinen
// Speicher kennt. Ohne das Geheimnis laesst sich die ID nicht ausrechnen, auch nicht aus oeffentlichen Schluesseln.
// Diese Adresse nimmt das Geraet fuer Zertifikat, Anzeige und Freigabe im Router (die Interface-ID bleibt bei
// Praefixwechseln gleich). Die SLAAC-Adresse bleibt fuers Heimnetz bestehen.
//
// Reiner Teil (iid_aus_geheimnis, iid_text) portabel und nativ getestet; Geraeteteil (esp_netif) nur mit ESP_PLATFORM.
#pragma once
#include <stddef.h>
#include <stdint.h>

namespace bcon {
namespace aussen {

void iid_aus_geheimnis(const uint8_t geheim[32], uint8_t iid[8]);
void iid_text(const uint8_t iid[8], char* out, size_t cap);  // "::1234:5678:9abc:def0" (fuer die FRITZ!Box)

#ifdef ESP_PLATFORM
// Interface-ID aus dem Geheimnis berechnen (das Geheimnis wird nicht behalten). netif: Schluessel der
// Schnittstelle, Standard die WLAN-Station.
void start(const uint8_t geheim[32], const char* netif = "WIFI_STA_DEF");
// Regelmaessig aufrufen (alle paar Sekunden): Adresse zum aktuellen Praefix anlegen, alte entfernen.
// true = etwas ist passiert (angelegt bzw. Fehler), Klartext in meldung (fuer das Log des Projekts).
bool tick(char* meldung, size_t cap);
// Adresse nach aussen: abgeleitet, bzw. mit slaac = true die SLAAC-Adresse (alte Art). false = keine globale IPv6.
bool aktuell(char out[48], uint8_t bin[16], bool slaac = false);
void interface_id(char* out, size_t cap);  // "-" vor start()
#endif

}  // namespace aussen
}  // namespace bcon
