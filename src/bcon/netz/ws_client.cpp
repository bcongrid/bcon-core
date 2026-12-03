#ifdef ARDUINO
#include "ws_client.h"
#include "ws.h"

#include <Arduino.h>
#include <esp_heap_caps.h>
#include <esp_random.h>
#include <string.h>

namespace bcon {

namespace {

void base64(const uint8_t* in, size_t n, char* out) {
  static const char k[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
  size_t o = 0;
  for (size_t i = 0; i < n; i += 3) {
    uint32_t v = in[i] << 16 | (i + 1 < n ? in[i + 1] << 8 : 0) | (i + 2 < n ? in[i + 2] : 0);
    out[o++] = k[v >> 18 & 63];
    out[o++] = k[v >> 12 & 63];
    out[o++] = i + 1 < n ? k[v >> 6 & 63] : '=';
    out[o++] = i + 2 < n ? k[v & 63] : '=';
  }
  out[o] = 0;
}

}  // namespace

int WsClient::raw_read(uint8_t* p, size_t n, uint32_t timeout_ms) {
  if (tls_on_) return tls_.read(p, n, timeout_ms);
  uint32_t t0 = millis();
  while (true) {
    if (!tcp_.connected() && !tcp_.available()) return -1;
    int a = tcp_.available();
    if (a > 0) return tcp_.read(p, n < static_cast<size_t>(a) ? n : a);
    if (millis() - t0 >= timeout_ms) return 0;
    delay(2);
  }
}

bool WsClient::read_exact(uint8_t* p, size_t n, uint32_t timeout_ms) {
  uint32_t t0 = millis();
  size_t k = 0;
  while (k < n) {
    int r = raw_read(p + k, n - k, 200);
    if (r < 0) return false;
    k += r;
    if (k < n && millis() - t0 > timeout_ms) return false;
  }
  return true;
}

bool WsClient::raw_write(const uint8_t* p, size_t n) {
  if (tls_on_) return tls_.write(p, n) == static_cast<int>(n);
  return tcp_.write(p, n) == n;
}

bool WsClient::open(const char* url, uint32_t timeout_ms) {
  close();
  // Adresse zerlegen ueber bcon-core ws::url_zerlegen (nativ getestet, mit IPv6-Literalen [..], 19.10.2026)
  ws::Url u;
  if (!ws::url_zerlegen(url, u)) return false;
  bool tls = u.tls;
  const char* host = u.host;
  uint16_t port = u.port;
  const char* path = u.pfad;
  tls_on_ = tls;
  if (tls) {
    if (!tls_.connect(host, port, timeout_ms)) return false;
  } else {
    tcp_.setTimeout(timeout_ms / 1000 ? timeout_ms / 1000 : 1);
    if (!tcp_.connect(host, port, timeout_ms)) return false;
    tcp_.setNoDelay(true);
  }
  uint8_t key[16];
  esp_fill_random(key, sizeof key);
  char k64[28];
  base64(key, sizeof key, k64);
  char req[384];
  int n = snprintf(req, sizeof req,
                   "GET %s HTTP/1.1\r\nHost: %s\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
                   "Sec-WebSocket-Key: %s\r\nSec-WebSocket-Version: 13\r\nUser-Agent: bcon-mbs\r\n\r\n",
                   path, u.host_kopf, k64);
  if (n <= 0 || !raw_write(reinterpret_cast<uint8_t*>(req), n)) {
    close();
    return false;
  }
  // Antwortkopf bis \r\n\r\n lesen (hoechstens 1 kB)
  char hdr[1024];
  size_t k = 0;
  uint32_t t0 = millis();
  while (k < sizeof hdr - 1) {
    int r = raw_read(reinterpret_cast<uint8_t*>(hdr + k), 1, 500);
    if (r < 0 || millis() - t0 > timeout_ms) {
      close();
      return false;
    }
    k += r;
    if (k >= 4 && !memcmp(hdr + k - 4, "\r\n\r\n", 4)) break;
  }
  hdr[k] = 0;
  http_status = 0;
  retry_after_s = 0;
  if (!strncmp(hdr, "HTTP/1.", 7) && strlen(hdr) > 12) http_status = atoi(hdr + 9);
  if (http_status == 429 || http_status == 503) {
    // Relay im Sparmodus bzw. ueberlastet: Retry-After (Sekunden) einhalten, ohne Angabe 60 s
    retry_after_s = 60;
    for (char* z = hdr; (z = strchr(z, '\n')) != nullptr; ++z)
      if (!strncasecmp(z + 1, "Retry-After:", 12)) {
        long v = strtol(z + 13, nullptr, 10);
        if (v > 0) retry_after_s = static_cast<uint32_t>(v);
        break;
      }
  }
  if (http_status != 101) {
    Serial.printf("[ws] kein Upgrade: %.60s\n", hdr);
    close();
    return false;
  }
  // Grosser Empfangspuffer (set_rx_cap) bevorzugt im PSRAM; ohne PSRAM (C3) im internen Heap. free() gibt beides frei.
  rx_ = nullptr;
  if (rx_cap_ > kRxCap) rx_ = static_cast<char*>(heap_caps_malloc(rx_cap_ + 1, MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT));
  if (!rx_) rx_ = static_cast<char*>(malloc(rx_cap_ + 1));
  if (!rx_) {
    close();
    return false;
  }
  open_ = true;
  return true;
}

void WsClient::close() {
  if (open_) send_frame(0x8, nullptr, 0);
  open_ = false;
  if (tls_on_) tls_.close(); else tcp_.stop();
  free(rx_);
  rx_ = nullptr;
  rx_len_ = 0;
}

bool WsClient::send_frame(uint8_t opcode, const uint8_t* p, size_t n) {
  uint8_t h[14];
  size_t k = 0;
  h[k++] = 0x80 | opcode;
  if (n < 126) {
    h[k++] = 0x80 | static_cast<uint8_t>(n);
  } else if (n <= 65535) {
    h[k++] = 0x80 | 126;
    h[k++] = static_cast<uint8_t>(n >> 8);
    h[k++] = static_cast<uint8_t>(n);
  } else {  // 64-Bit-Laenge (RFC 6455 5.2), nur nach set_tx_max (03.12.2026)
    h[k++] = 0x80 | 127;
    for (int b = 7; b >= 0; --b) h[k++] = static_cast<uint8_t>(static_cast<uint64_t>(n) >> (8 * b));
  }
  uint8_t mask[4];
  esp_fill_random(mask, 4);
  memcpy(h + k, mask, 4);
  k += 4;
  if (!raw_write(h, k)) return false;
  uint8_t buf[256];
  for (size_t off = 0; off < n; off += sizeof buf) {
    size_t m = n - off < sizeof buf ? n - off : sizeof buf;
    for (size_t i = 0; i < m; ++i) buf[i] = p[off + i] ^ mask[(off + i) & 3];
    if (!raw_write(buf, m)) return false;
  }
  return true;
}

bool WsClient::send_text(const char* p, size_t n) {
  if (!open_ || n > tx_max_) return false;
  bool ok = send_frame(0x1, reinterpret_cast<const uint8_t*>(p), n);
  if (!ok) open_ = false;
  return ok;
}

int WsClient::poll(uint32_t timeout_ms) {
  if (!open_) return -1;
  rx_len_ = 0;
  bool frag = false, skip = false;
  // Obergrenze je Aufruf (M9, Stoer-Relay): eine Ping-Flut oder endlose Fragmente hielten die
  // Hauptschleife sonst beliebig lange fest (gemessen 71 s bei 1000 Pings).
  uint32_t t0 = millis();
  while (true) {
    if (millis() - t0 > timeout_ms + 10000) {
      open_ = false;  // Gegenstelle ueberschwemmt uns: Verbindung aufgeben
      return -1;
    }
    uint8_t h[2];
    int r = raw_read(h, 1, frag ? 3000 : timeout_ms);
    if (r < 0) {
      open_ = false;
      return -1;
    }
    if (r == 0) {
      if (!frag) return 0;
      open_ = false;  // Fragment haengt
      return -1;
    }
    if (!read_exact(h + 1, 1, 3000)) {
      open_ = false;
      return -1;
    }
    uint8_t op = h[0] & 0x0F;
    bool fin = h[0] & 0x80;
    uint64_t len = h[1] & 0x7F;
    uint8_t ext[8];
    if (len == 126) {
      if (!read_exact(ext, 2, 3000)) return open_ = false, -1;
      len = ext[0] << 8 | ext[1];
    } else if (len == 127) {
      if (!read_exact(ext, 8, 3000)) return open_ = false, -1;
      len = 0;
      for (int i = 0; i < 8; ++i) len = len << 8 | ext[i];
    }
    if (len > (rx_cap_ > 256 * 1024 ? rx_cap_ : 256 * 1024)) {  // kein Relay schickt so etwas sinnvoll; verwerfen wuerde ewig dauern
      open_ = false;
      return -1;
    }
    uint8_t mask[4] = {};
    bool masked = h[1] & 0x80;
    if (masked && !read_exact(mask, 4, 3000)) return open_ = false, -1;
    // skip: Rest einer schon verworfenen Nachricht (sonst wuerde ein kleines Endstueck allein geliefert)
    bool keep = (op == 0x8 || op == 0x9 || ((op == 0x1 || op == 0x0) && !skip)) && rx_len_ + len <= rx_cap_;
    // Nutzdaten lesen (oder verwerfen)
    uint8_t tmp[128];
    uint64_t left = len;
    size_t start = rx_len_;
    while (left) {
      size_t m = left < sizeof tmp ? left : sizeof tmp;
      if (keep) {
        m = left < 2048 ? left : 2048;   // direkt in den Empfangspuffer, grosse Nachrichten in groesseren Stuecken
        if (!read_exact(reinterpret_cast<uint8_t*>(rx_ + rx_len_), m, 5000)) return open_ = false, -1;
        rx_len_ += m;
      } else if (!read_exact(tmp, m, 5000) || millis() - t0 > timeout_ms + 10000) {
        return open_ = false, -1;
      }
      left -= m;
    }
    if (masked && keep)
      for (size_t i = start; i < rx_len_; ++i) rx_[i] ^= mask[(i - start) & 3];
    if (op == 0x8) {  // Close
      close_code = rx_len_ - start >= 2 ? (uint8_t)rx_[start] << 8 | (uint8_t)rx_[start + 1] : 1005;
      rx_len_ = start;
      open_ = false;
      return -1;
    }
    if (op == 0x9) {  // Ping -> Pong
      send_frame(0xA, reinterpret_cast<uint8_t*>(rx_ + start), rx_len_ - start);
      rx_len_ = start;
      if (!frag && millis() - t0 >= timeout_ms) return 0;  // beantwortet; Aufrufer kommt wieder dran
      continue;
    }
    if (op == 0xA) {
      if (!frag && millis() - t0 >= timeout_ms) return 0;
      continue;
    }
    if (!keep) {
      if (!skip) ++dropped;
      rx_len_ = 0;
      frag = !fin;
      skip = !fin;
      if (fin) return 0;
      continue;
    }
    if (!fin) {
      frag = true;
      continue;
    }
    rx_[rx_len_] = 0;
    return 1;
  }
}

}  // namespace bcon
#endif  // ARDUINO
