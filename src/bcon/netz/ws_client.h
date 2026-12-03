// bcon_core/ws_client (aus der Station uebernommen, K9 "ein Kern" 19.10.2026). Nur auf dem Geraet (Arduino/ESP-IDF).
// Schlanker WebSocket-Client (RFC 6455) fuer Nostr-Relays: ws:// ueber TCP, wss:// ueber den
// eigenen mbedTLS-Client (Sitzungswiederaufnahme). Nur Text-Nachrichten, Ping/Pong, Close.
// Empfangspuffer nur waehrend der Verbindung im Heap; groessere Nachrichten werden verworfen.
#pragma once
#include <WiFiClient.h>
#include <stddef.h>
#include <stdint.h>

#include "tls_client.h"

namespace bcon {

class WsClient {
 public:
  ~WsClient() { close(); }
  // url: ws://host[:port]/pfad oder wss://... ; blockiert bis Handshake fertig bzw. Zeitablauf.
  bool open(const char* url, uint32_t timeout_ms);
  void close();
  bool connected() const { return open_; }
  bool send_text(const char* p, size_t n);
  // 1 = Nachricht da (msg/len), 0 = nichts innerhalb timeout_ms, -1 = Verbindung zu
  int poll(uint32_t timeout_ms);
  const char* msg() const { return rx_; }
  size_t len() const { return rx_len_; }
  bool tls() const { return tls_on_; }
  uint32_t handshake_ms() const { return tls_.handshake_ms(); }
  int tls_error() const { return tls_.last_error(); }
  uint32_t dropped = 0;  // zu grosse Nachrichten
  uint16_t close_code = 0;     // Close-Frame der Gegenseite (0 = keiner); zur Diagnose
  int http_status = 0;         // Antwort auf das Upgrade (101 = ok)
  uint32_t retry_after_s = 0;  // bei 429/503: Wartezeit laut Retry-After (R0, AUFTRAG_Relay-C3)
  // Heap-Analyse M6: 4 kB statt 8 kB. Ein BBS-Event ist hoechstens ~2,5 kB JSON (content <= 1 kB,
  // Tags, id/pubkey/sig); Groesseres wird verworfen und in dropped gezaehlt.
  static constexpr size_t kRxCap = 4096;
  // Grosse Ereignisse (03.12.2026, aus TypoRF, dort am S3 geprueft bis 225 kB): beide nur auf Wunsch, vor open().
  // Empfangspuffer ueber kRxCap: im PSRAM, falls vorhanden, sonst im internen Heap (C3: klein halten!).
  void set_rx_cap(size_t c) { rx_cap_ = c < kRxCap ? kRxCap : c; }
  // Groesste ausgehende Textnachricht; ueber 65535 B mit 64-Bit-Laenge (RFC 6455 5.2). Vorgabe wie bisher.
  void set_tx_max(size_t n) { tx_max_ = n; }
  static constexpr size_t kTxMaxVorgabe = 65535;

 private:
  int raw_read(uint8_t* p, size_t n, uint32_t timeout_ms);
  bool read_exact(uint8_t* p, size_t n, uint32_t timeout_ms);
  bool raw_write(const uint8_t* p, size_t n);
  bool send_frame(uint8_t opcode, const uint8_t* p, size_t n);

  TlsClient tls_;
  WiFiClient tcp_;
  bool tls_on_ = false, open_ = false;
  char* rx_ = nullptr;
  size_t rx_len_ = 0;
  size_t rx_cap_ = kRxCap;
  size_t tx_max_ = kTxMaxVorgabe;
};

}  // namespace bcon
