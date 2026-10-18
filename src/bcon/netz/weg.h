// bcon_core/weg: direkte, verschluesselte Wege zwischen b:con-Geraeten ueber UDP (Geraeteteil, Apache-2.0).
// Bringt bcon/loch (Wegesuche, Lochstanzen, Echo) und bcon/noise (BOLT 8, Datagrammvariante) auf einen
// UDP-Socket (loch::kPort, IPv4 + IPv6). Konzept: bcon-mbs docs/umbau/KONZEPT_Verschluesselter_Verbund_Noise §10-12.
//
// Pakete auf dem Port (erste zwei Byte unterscheiden):
//   "bE" Echo (Frage/Antwort, loch.h)       "bL" Wegesuche PING/PONG/RUF (loch.h)
//   "bN" Noise: 3. Byte 1 = Akt 1 (50 B), 2 = Akt 2 (50 B), 3 = Akt 3 (66 B), 4 = Datagramm (noise::dg_*)
// Ablauf je Partner: RUF (ueber ein Relay ausgetauscht, das macht der Aufrufer) -> beide pingen -> direkter Weg
// -> der Partner mit dem kleineren Schluessel ruft Noise an (Akt 1 wird jede Sekunde wiederholt, bis Akt 2 kommt)
// -> verschluesselte Datagramme. Weg verloren -> Sitzung verworfen, ruf_noetig() meldet einen neuen RUF.
// Die Gegenstelle prueft nach Akt 3 den statischen Schluessel gegen die eigene Partnerliste (sonst verworfen).
#pragma once
#include <stddef.h>
#include <stdint.h>

#include "loch.h"
#include "../krypto/noise.h"

namespace bcon {
namespace weg {

constexpr int kMaxPartner = 4;
constexpr size_t kMaxNutz = 400;  // Nutzdaten je Datagramm (bleibt unter ueblichen MTUs)

struct Rueckrufe {
  void* ctx = nullptr;
  // Verschluesselte Nutzdaten eines Partners
  void (*empfangen)(void* ctx, int partner, const uint8_t* p, size_t n) = nullptr;
  // Abgleich im Keepalive (loch.h); optional
  size_t (*abgleich_geben)(void* ctx, int partner, uint8_t* out, size_t cap) = nullptr;
  void (*abgleich_erhalten)(void* ctx, int partner, const uint8_t* p, size_t n) = nullptr;
};

struct Stand {
  loch::Zustand weg = loch::Zustand::Relay;
  bool sitzung = false;      // Noise bereit
  bool anrufer = false;
  uint32_t laufzeit_ms = 0;
  loch::Ort bester;          // fam 0 = keiner
  uint32_t gesendet = 0, empfangen = 0, abgelehnt = 0;
  uint32_t handshake_ms = 0; // Dauer des letzten Handshakes (Akt 1 bis Sitzung)
};

#ifdef ESP_PLATFORM
// s_priv: statischer Schluessel des Geraets (z. B. der Nostr-Schluessel). echo_dienst = Echo-Fragen beantworten
// (Relay). false bei Socket-Fehler.
bool begin(const uint8_t s_priv[32], bool echo_dienst, const Rueckrufe& r);
void loop();  // nicht blockierend: Pakete lesen, Takte (Stanzen, Keepalive, Echo, Handshake-Wiederholung)

const uint8_t* eigener_schluessel();  // 33 B
// Partner anlegen (oder finden). Liefert den Index oder -1 (voll, ungueltig, eigener Schluessel).
int partner(const uint8_t pub33[33]);
int partner_anzahl();
const uint8_t* partner_schluessel(int i);

// Echo-Server (Relay) fuer die beobachtete Adresse; bis zu zwei. Abfrage beim Setzen und dann alle 60 s.
void echo_server(const loch::Ort& o);
const loch::Ort* beobachtet();

// RUF fuer partner bauen (eigene Kandidaten: LAN, IPv6, beobachtet) -> ueber ein Relay versenden.
size_t ruf(int partner, uint8_t* out, size_t cap);
// RUF (oder anderes loch-Paket), das ueber ein Relay kam. Absender aus dem Paket. false: unbekannt/abgelehnt.
bool ruf_empfangen(const uint8_t* p, size_t n);
// true nach Wegverlust: neuen RUF schicken (wird beim Lesen geloescht)
bool ruf_noetig(int partner);

// Verschluesselt an den Partner (nur mit Sitzung). false: kein Weg/keine Sitzung/zu gross.
bool senden(int partner, const uint8_t* m, size_t n);
Stand stand(int partner);
uint32_t echo_antworten();  // als Echo-Dienst beantwortete Fragen
uint32_t fremde_anrufe();   // verworfene Noise-Anrufe von Adressen ohne gueltiges loch-Paket
#endif

}  // namespace weg
}  // namespace bcon
