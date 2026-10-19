#ifdef ARDUINO
#include "tls_client.h"

#include <Arduino.h>
#include <esp_crt_bundle.h>
#include <esp_random.h>
#include <mbedtls/net_sockets.h>
#include <mbedtls/ssl.h>
#include <string.h>

namespace bcon {

namespace {
int hw_rng(void*, unsigned char* out, size_t len) {
  esp_fill_random(out, len);
  return 0;
}
}  // namespace

struct TlsClient::Impl {
  mbedtls_net_context net;
  mbedtls_ssl_context ssl;
  mbedtls_ssl_config conf;
  mbedtls_ssl_session saved;
  bool have_saved = false;
  bool open = false;
  char host[64] = "";
};

TlsClient::TlsClient() : d_(new Impl) { mbedtls_ssl_session_init(&d_->saved); }

TlsClient::~TlsClient() {
  close();
  mbedtls_ssl_session_free(&d_->saved);
  delete d_;
}

void TlsClient::forget_session() {
  mbedtls_ssl_session_free(&d_->saved);
  mbedtls_ssl_session_init(&d_->saved);
  d_->have_saved = false;
}

bool TlsClient::connect(const char* host, uint16_t port, uint32_t timeout_ms) {
  close();
  if (strcmp(d_->host, host) != 0) forget_session();
  snprintf(d_->host, sizeof d_->host, "%s", host);
  mbedtls_net_init(&d_->net);
  mbedtls_ssl_init(&d_->ssl);
  mbedtls_ssl_config_init(&d_->conf);
  d_->open = true;
  resumed_ = false;
  uint32_t t0 = millis();
  char ps[8];
  snprintf(ps, sizeof ps, "%u", port);
  if ((err_ = mbedtls_net_connect(&d_->net, host, ps, MBEDTLS_NET_PROTO_TCP)) != 0 ||
      (err_ = mbedtls_ssl_config_defaults(&d_->conf, MBEDTLS_SSL_IS_CLIENT,
                                          MBEDTLS_SSL_TRANSPORT_STREAM,
                                          MBEDTLS_SSL_PRESET_DEFAULT)) != 0) {
    close();
    return false;
  }
  mbedtls_ssl_conf_authmode(&d_->conf, MBEDTLS_SSL_VERIFY_REQUIRED);
  esp_crt_bundle_attach(&d_->conf);  // Wurzelzertifikate aus dem ESP-IDF-Buendel
  mbedtls_ssl_conf_rng(&d_->conf, hw_rng, nullptr);
  mbedtls_ssl_conf_read_timeout(&d_->conf, timeout_ms);
  mbedtls_ssl_conf_session_tickets(&d_->conf, MBEDTLS_SSL_SESSION_TICKETS_ENABLED);
  // Heap-Analyse M4: AES-GCM zuerst (Hardware-AES des C3), ChaCha nur als Rueckfall; X25519 vor P-256.
  // Der Funnel-Server (Go) waehlt sonst ChaCha20 (Software). Nur ECDHE: Vorwaertsgeheimnis, kleine Hellos.
  static const int kSuites[] = {MBEDTLS_TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
                                MBEDTLS_TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
                                MBEDTLS_TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
                                MBEDTLS_TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
                                MBEDTLS_TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
                                MBEDTLS_TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
                                0};
  mbedtls_ssl_conf_ciphersuites(&d_->conf, kSuites);
  static const uint16_t kGroups[] = {MBEDTLS_SSL_IANA_TLS_GROUP_X25519, MBEDTLS_SSL_IANA_TLS_GROUP_SECP256R1,
                                     MBEDTLS_SSL_IANA_TLS_GROUP_SECP384R1, MBEDTLS_SSL_IANA_TLS_GROUP_NONE};
  mbedtls_ssl_conf_groups(&d_->conf, kGroups);
  if ((err_ = mbedtls_ssl_setup(&d_->ssl, &d_->conf)) != 0 ||
      (err_ = mbedtls_ssl_set_hostname(&d_->ssl, host)) != 0) {
    close();
    return false;
  }
  if (d_->have_saved) mbedtls_ssl_set_session(&d_->ssl, &d_->saved);
  mbedtls_ssl_set_bio(&d_->ssl, &d_->net, mbedtls_net_send, nullptr, mbedtls_net_recv_timeout);
  while ((err_ = mbedtls_ssl_handshake(&d_->ssl)) != 0) {
    if (err_ != MBEDTLS_ERR_SSL_WANT_READ && err_ != MBEDTLS_ERR_SSL_WANT_WRITE) {
      close();
      return false;
    }
    if (millis() - t0 > timeout_ms) {
      close();
      return false;
    }
  }
  handshake_ms_ = millis() - t0;
  // Wiederaufnahme erkennen: gleiche Sitzungs-ID wie die gespeicherte (bzw. Ticket akzeptiert).
  mbedtls_ssl_session now;
  mbedtls_ssl_session_init(&now);
  if (mbedtls_ssl_get_session(&d_->ssl, &now) == 0) {
    // Wiederaufnahme nur, wenn der Server die angebotene Sitzungs-ID zurueckgibt (bei Tickets setzt
    // mbedTLS eine zufaellige ID, die der Server ebenfalls spiegelt). Vorher galt jede zweite Sitzung
    // faelschlich als wiederaufgenommen.
    size_t il = mbedtls_ssl_session_get_id_len(&now);
    resumed_ = d_->have_saved && il > 0 && il == mbedtls_ssl_session_get_id_len(&d_->saved) &&
               !memcmp(*mbedtls_ssl_session_get_id(&now), *mbedtls_ssl_session_get_id(&d_->saved), il);
    mbedtls_ssl_session_free(&d_->saved);
    d_->saved = now;  // Besitz uebernommen
    d_->have_saved = true;
  } else {
    mbedtls_ssl_session_free(&now);
  }
  return true;
}

int TlsClient::write(const uint8_t* p, size_t n) {
  size_t done = 0;
  while (done < n) {
    int r = mbedtls_ssl_write(&d_->ssl, p + done, n - done);
    if (r == MBEDTLS_ERR_SSL_WANT_WRITE || r == MBEDTLS_ERR_SSL_WANT_READ) continue;
    if (r < 0) return err_ = r;
    done += r;
  }
  return static_cast<int>(done);
}

int TlsClient::read(uint8_t* p, size_t n, uint32_t timeout_ms) {
  mbedtls_ssl_conf_read_timeout(&d_->conf, timeout_ms);
  int r = mbedtls_ssl_read(&d_->ssl, p, n);
  if (r == MBEDTLS_ERR_SSL_TIMEOUT || r == MBEDTLS_ERR_SSL_WANT_READ) return 0;
  if (r == MBEDTLS_ERR_SSL_PEER_CLOSE_NOTIFY) return err_ = r, -1;  // Gegenseite schliesst (Diagnose -30848)
  if (r < 0) err_ = r;
  return r;
}

void TlsClient::close() {
  if (!d_->open) return;
  mbedtls_ssl_close_notify(&d_->ssl);
  mbedtls_net_free(&d_->net);
  mbedtls_ssl_free(&d_->ssl);
  mbedtls_ssl_config_free(&d_->conf);
  d_->open = false;
}

}  // namespace bcon
#endif  // ARDUINO
