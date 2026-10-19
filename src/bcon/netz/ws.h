// bcon_core/ws: WebSocket (RFC 6455) und HTTP-Upgrade, portabler Teil (Apache-2.0), 15.10.2026.
// Grundlage fuer den eigenen wss://-Server (bcon/wss_server, Geraeteteil): die fremde Bibliothek
// esp32_https_server stuerzte auf dem Funknoten bei abgebrochenen Verbindungen ab (Haertetest 15.10.).
// Hier nur Rechnen, kein Netz: SHA-1, Sec-WebSocket-Accept, Rahmen lesen/bauen, Upgrade-Anfrage zerlegen.
#pragma once
#include <stddef.h>
#include <stdint.h>

namespace bcon {

// SHA-1 (nur fuer den WebSocket-Handshake; nirgends fuer Sicherheit verwenden)
void sha1(const void* p, size_t n, uint8_t out[20]);

namespace ws {

enum Op : uint8_t { kWeiter = 0x0, kText = 0x1, kBinaer = 0x2, kSchliessen = 0x8, kPing = 0x9, kPong = 0xA };

// Sec-WebSocket-Accept aus dem Client-Schluessel (Base64, 24 Zeichen). out: 28 Zeichen + Null.
bool accept_wert(const char* key, char out[29]);

struct Rahmen {
  bool fin = false;
  uint8_t op = 0;
  bool maskiert = false;
  uint8_t maske[4] = {0, 0, 0, 0};
  uint64_t laenge = 0;  // Nutzlast
  size_t kopf = 0;      // Kopflaenge (2..14)
};

// Kopf eines Rahmens lesen. Liefert 1 = vollstaendiger Kopf in r, 0 = mehr Bytes noetig, -1 = ungueltig
// (reservierte Bits, unbekannter Opcode, Steuerrahmen > 125 Byte oder fragmentiert, 64-Bit-Laenge mit
// gesetztem Hoechstbit).
int kopf_lesen(const uint8_t* p, size_t n, Rahmen& r);

// Maske anwenden (ab Position pos innerhalb der Nutzlast, fuer stueckweises Entmaskieren)
void entmaskieren(uint8_t* p, size_t n, const uint8_t maske[4], uint64_t pos = 0);

// Kopf eines Server-Rahmens (unmaskiert, FIN=1) bauen. Liefert die Kopflaenge (2, 4 oder 10).
size_t kopf_bauen(uint8_t out[10], uint8_t op, uint64_t laenge);

// HTTP-Anfrage (bis einschliesslich Leerzeile) zerlegen. pfad: Ziel ohne Query. Bei Upgrade auf WebSocket
// (Upgrade: websocket, Connection: ...upgrade..., Version 13, Schluessel) ist upgrade = true und key gesetzt.
// false, wenn die Anfrage kaputt oder zu lang ist.
struct Anfrage {
  char methode[8] = "";
  char pfad[96] = "";
  char key[32] = "";
  char host[64] = "";
  char origin[96] = "";
  bool upgrade = false;
  // Accept-Kopf (nur was Server unterscheiden): NIP-11 verlangt application/nostr+json, Browser schicken text/html
  bool will_nostr = false;
  bool will_html = false;
  // vom Server gesetzt (nicht aus dem Kopf): Gegenstelle im Heimnetz, Verbindung ueber TLS
  bool lokal = false;
  bool sicher = false;
};
bool anfrage_lesen(const char* p, size_t n, Anfrage& a);
// Schutz gegen fremde Webseiten (Cross-Site WebSocket Hijacking): true, wenn die Anfrage von der eigenen Seite kommt
// (Origin == http(s)://Host, Gross/klein egal) oder ohne Origin (kein Browser, z. B. Werkzeuge).
bool herkunft_eigen(const Anfrage& a, bool tls);

// Ende des HTTP-Kopfs (Position nach "\r\n\r\n") oder 0, wenn noch nicht vollstaendig.
size_t kopf_ende(const char* p, size_t n);

// ws:// bzw. wss://-Adresse zerlegen (Client). IPv6-Literale in Klammern: wss://[2a02::1]:8443/pfad.
//   host: ohne Klammern (fuer DNS/connect und die Zertifikatspruefung), host_kopf: fuer den Host-Kopf (mit Klammern
//   bei IPv6), port: Standard 80 bzw. 443, pfad: mindestens "/". false: kein ws(s), Host leer/zu lang, Port ungueltig.
struct Url {
  bool tls = false;
  char host[64] = "";
  char host_kopf[68] = "";
  uint16_t port = 0;
  char pfad[96] = "/";
};
bool url_zerlegen(const char* url, Url& u);

}  // namespace ws
}  // namespace bcon
