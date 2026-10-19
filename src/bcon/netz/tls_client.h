// bcon_core/tls_client (aus der Station uebernommen, K9 "ein Kern" 19.10.2026; Nutzer: Relay-Abgleich, spaeter talk
// und Station). Nur auf dem Geraet (Arduino/ESP-IDF).
// Schlanker TLS-Client direkt auf mbedTLS (Grundlage fuer Nostr, Konzeptstand 2):
// - Zertifikatspruefung ueber das eingebaute Zertifikatsbuendel des ESP-IDF
// - Sitzungswiederaufnahme (Session-Ticket bzw. -ID): nur der erste Handshake ist voll
// - Zufall direkt aus der Hardware (esp_fill_random), kein CTR-DRBG-Kontext
// Kein Arduino-NetworkClientSecure, kein esp_tls: weniger Schichten, volle Kontrolle ueber den Speicher.
#pragma once
#include <stddef.h>
#include <stdint.h>

namespace bcon {

class TlsClient {
 public:
  TlsClient();
  ~TlsClient();
  // Verbindet und fuehrt den Handshake aus. Eine gespeicherte Sitzung zum selben Host wird
  // wiederaufgenommen. Rueckgabe: true bei Erfolg.
  bool connect(const char* host, uint16_t port, uint32_t timeout_ms);
  int write(const uint8_t* p, size_t n);
  int read(uint8_t* p, size_t n, uint32_t timeout_ms);  // 0 = Zeitablauf, <0 Fehler/Ende
  void close();                                         // Sitzung fuer Wiederaufnahme behalten
  void forget_session();
  bool resumed() const { return resumed_; }
  uint32_t handshake_ms() const { return handshake_ms_; }
  int last_error() const { return err_; }

 private:
  struct Impl;
  Impl* d_;
  bool resumed_ = false;
  uint32_t handshake_ms_ = 0;
  int err_ = 0;
};

}  // namespace bcon
