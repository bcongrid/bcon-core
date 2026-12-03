// bcon_core/wifi: WLAN-Bausteine fuer bcon-Geraete (Apache-2.0).
// Herkunft: bcon-mbs (main.cpp useStaticBuffers, wifi_mgr.cpp Laendercode/Fehlertexte), projektneutral.
//
//   wifi_static_buffers()  VOR dem ersten WiFi.mode() aufrufen. Arduino setzt beim WLAN-Start sonst feste
//                          32 dynamische RX- und TX-Puffer; damit gilt WIFI_INIT_CONFIG_DEFAULT() aus dem
//                          sdkconfig (vorgebautes Arduino-ESP32 3.3 fuer C3: RX 5 statisch + 12 dynamisch,
//                          TX 16). mbs mass unter Last sonst bis zu 51 kB Treiberpuffer (06.10.2026).
//   wifi_country_de()      NACH dem WLAN-Start: Laendercode DE (Kanaele 1-13, EU-Sendeleistung).
//   wifi_reason_*()        letzter Trennungsgrund der Station als Code und Klartext.
//   WifiFix                gemerkter Zugangspunkt (BSSID + Kanal) fuer Wiederverbinden ohne Kanalsuche.
// Nur auf dem Geraet (ESP_PLATFORM).
#pragma once
#include <stdint.h>

namespace bcon {

void wifi_static_buffers();
void wifi_country_de();

// Trennungsgruende mitschreiben (Ereignis ARDUINO_EVENT_WIFI_STA_DISCONNECTED). Eigenes Verlassen
// (Wechsel, Abschalten) wird uebergangen, damit es den eigentlichen Fehler nicht verdeckt.
void wifi_reason_track();
uint8_t wifi_reason_code();             // 0 = keiner seit dem letzten Verbinden
const char* wifi_reason();              // Klartext zum letzten Grund ("" = keiner)
// Rueckgabe bei unbekanntem Code: statischer Puffer, gilt bis zum naechsten Aufruf (nicht mehrfach aufrufbar).
const char* wifi_reason_text(uint8_t code);
uint32_t wifi_disconnects();            // Trennungen seit Start (ohne eigenes Verlassen)

// Gemerkter Zugangspunkt (NVS-Namensraum "bwifi"): nach erfolgreicher Verbindung speichern, beim
// naechsten Start direkt mit BSSID und Kanal verbinden (kein Scan, schneller, kein Kanalwechsel des AP).
struct WifiFix {
  char ssid[33];
  uint8_t bssid[6];
  uint8_t channel;
};
// Liefert den gemerkten Zugang, wenn seine SSID mit prefix beginnt (prefix "" = jeder).
bool wifi_fix_get(const char* prefix, WifiFix& f);
// Aktuelle Verbindung merken (nur schreiben, wenn sich etwas geaendert hat). false: nicht verbunden.
bool wifi_fix_store_current();
void wifi_fix_clear();
// WiFi.begin mit BSSID und Kanal.
void wifi_begin_fix(const WifiFix& f, const char* pass);

// DNS mit IPv6 (15.10.2026 gefunden): Mit WiFi.enableIPv6() setzt die FRITZ!Box per Router-Advertisement ihre
// ULA-Adresse (fd00::/8) als ersten DNS-Server. lwIP erreicht sie ohne eigene ULA-Adresse nicht, jede Aufloesung
// scheitert nach ~7 s (getaddrinfo 202), ein Ausweichen auf den IPv4-Server gibt es nicht.
// Diese Funktion setzt dann den IPv4-Server nach vorn (er loest auch AAAA auf). Regelmaessig aufrufen (RA/DHCP
// kann neu setzen); liefert true, wenn sie etwas geaendert hat.
bool wifi_dns_reparieren();

}  // namespace bcon
