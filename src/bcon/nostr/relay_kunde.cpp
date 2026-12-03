#include "relay_kunde.h"
#include "nostr_event.h"

#include <stdio.h>
#include <string.h>

namespace bcon {
namespace relay {

namespace {
void text_aus(const Slice& v, char* out, size_t cap) {
  out[0] = 0;
  if (!v.is_string() || cap < 2) return;
  int l = json_unescape(v, out, cap - 1);
  if (l < 0) {  // zu lang oder kaputt: gekuerzt roh uebernehmen
    size_t k = v.n - 2 < cap - 1 ? v.n - 2 : cap - 1;
    memcpy(out, v.p + 1, k);
    l = static_cast<int>(k);
  }
  out[l] = 0;
}
bool praefix(const char* s, const char* p) { return !strncmp(s, p, strlen(p)); }
}  // namespace

bool zerlegen(const char* p, size_t n, Nachricht* m) {
  *m = Nachricht();
  while (n && (*p == ' ' || *p == '\n' || *p == '\r' || *p == '\t')) { ++p; --n; }   // JSON erlaubt Leerraum davor
  Slice el[4];
  int k = json_array(Slice{p, n}, el, 4);
  if (k < 2 || !el[0].is_string()) return false;
  if (el[0].eq("EVENT")) {
    if (k < 3 || !el[1].is_string() || !el[2].n || el[2].p[0] != '{') return false;
    m->art = Art::event; m->sub = el[1]; m->ereignis = el[2];
  } else if (el[0].eq("EOSE")) {
    if (!el[1].is_string()) return false;
    m->art = Art::eose; m->sub = el[1];
  } else if (el[0].eq("OK")) {
    if (k < 3 || !el[1].is_string()) return false;
    if (el[2].n == 4 && !memcmp(el[2].p, "true", 4)) m->angenommen = true;
    else if (!(el[2].n == 5 && !memcmp(el[2].p, "false", 5))) return false;
    m->art = Art::ok; m->id = el[1];
    if (k >= 4) text_aus(el[3], m->meldung, sizeof m->meldung);
  } else if (el[0].eq("CLOSED")) {
    if (!el[1].is_string()) return false;
    m->art = Art::closed; m->sub = el[1];
    if (k >= 3) text_aus(el[2], m->meldung, sizeof m->meldung);
  } else if (el[0].eq("NOTICE")) {
    m->art = Art::notice;
    text_aus(el[1], m->meldung, sizeof m->meldung);
  } else if (el[0].eq("AUTH")) {
    if (!el[1].is_string()) return false;
    m->art = Art::auth;
    text_aus(el[1], m->meldung, sizeof m->meldung);
  } else {
    return false;
  }
  return true;
}

Urteil einordnen(bool angenommen, const char* m) {
  if (angenommen) return Urteil::kAngenommen;
  if (!m) m = "";
  if (praefix(m, "duplicate")) return Urteil::kSchonDa;
  if (praefix(m, "rate-limited") || praefix(m, "error")) return Urteil::kSpaeter;
  if (praefix(m, "auth-required")) return Urteil::kAnmelden;
  return Urteil::kAbgelehnt;
}

const char* urteil_name(Urteil u) {
  switch (u) {
    case Urteil::kAngenommen: return "angenommen";
    case Urteil::kSchonDa: return "schon da";
    case Urteil::kSpaeter: return "spaeter";
    case Urteil::kAnmelden: return "anmelden";
    default: return "abgelehnt";
  }
}

size_t req_bauen(const char* sub, const char* const* filter, int n_filter, char* out, size_t cap) {
  if (!out || !cap || !sub) return 0;
  int o = snprintf(out, cap, "[\"REQ\",\"%s\"", sub);
  if (o < 0 || (size_t)o >= cap) return 0;
  for (int i = 0; i < n_filter; ++i) {
    int k = snprintf(out + o, cap - o, ",%s", filter[i]);
    if (k < 0 || (size_t)(o + k) >= cap) return 0;
    o += k;
  }
  if ((size_t)o + 2 > cap) return 0;
  out[o++] = ']';
  out[o] = 0;
  return (size_t)o;
}

size_t auth_bauen(const uint8_t sk[32], const char* relay_url, const char* challenge, uint32_t jetzt,
                  const uint8_t* aux32, char* out, size_t cap, uint8_t* id_out) {
  if (!sk || !relay_url || !challenge || !out || cap < 12) return 0;
  NostrTag t[2] = {{{"relay", relay_url, nullptr, nullptr}, 2}, {{"challenge", challenge, nullptr, nullptr}, 2}};
  NostrEvent e;
  e.created_at = jetzt;
  e.kind = 22242;
  e.tags = t;
  e.ntags = 2;
  e.content = "";
  memcpy(out, "[\"AUTH\",", 8);
  size_t n = nostr_event_bauen(sk, e, aux32, out + 8, cap - 10, id_out);
  if (!n) return 0;
  out[8 + n] = ']';
  out[9 + n] = 0;
  return 9 + n;
}

uint32_t wartezeit_ms(int versuch, uint32_t retry_after_s) {
  if (retry_after_s) return retry_after_s > 3600 ? 3600000u : retry_after_s * 1000u;
  uint32_t w = 2000u * (uint32_t)(versuch < 1 ? 1 : versuch);
  return w > 60000u ? 60000u : w;
}

}  // namespace relay
}  // namespace bcon

#ifdef ARDUINO
#include <Arduino.h>

namespace bcon {
namespace relay {

namespace {
bool id_passt(const Slice& id, const char* id_hex) {
  return !id_hex || (id.n == strlen(id_hex) + 2 && !memcmp(id.p + 1, id_hex, id.n - 2));
}
}  // namespace

Antwort ok_abwarten(WsClient& ws, const char* id_hex, uint32_t timeout_ms) {
  Antwort a;
  a.verbunden = ws.connected();
  uint32_t t0 = millis();
  while (millis() - t0 < timeout_ms) {
    int r = ws.poll(500);
    if (r < 0) { a.verbunden = false; snprintf(a.meldung, sizeof a.meldung, "Verbindung zu"); return a; }
    if (r == 0) continue;
    Nachricht m;
    if (!zerlegen(ws.msg(), ws.len(), &m) || m.art != Art::ok || !id_passt(m.id, id_hex)) continue;
    a.erhalten = true;
    a.angenommen = m.angenommen;
    a.urteil = einordnen(m.angenommen, m.meldung);
    memcpy(a.meldung, m.meldung, sizeof a.meldung);
    return a;
  }
  snprintf(a.meldung, sizeof a.meldung, "keine Antwort");
  return a;
}

Antwort veroeffentlichen(const char* url, const char* nachricht, size_t n, const char* id_hex, uint32_t timeout_ms,
                         size_t tx_max) {
  Antwort a;
  WsClient ws;
  ws.set_tx_max(tx_max);
  if (!ws.open(url, timeout_ms)) {
    a.tls_error = ws.tls_error();
    a.http_status = ws.http_status;
    a.retry_after_s = ws.retry_after_s;
    snprintf(a.meldung, sizeof a.meldung, "keine Verbindung (TLS %d, HTTP %d)", a.tls_error, a.http_status);
    return a;
  }
  if (!ws.send_text(nachricht, n)) {
    snprintf(a.meldung, sizeof a.meldung, "Senden abgebrochen");
    ws.close();
    return a;
  }
  a = ok_abwarten(ws, id_hex, timeout_ms);
  a.verbunden = true;
  ws.close();
  return a;
}

Abfrage abfragen(WsClient& ws, const char* sub, const char* req, size_t req_n, EreignisRueckruf cb, void* arg,
                 uint32_t timeout_ms, int max_ereignisse) {
  Abfrage q;
  if (!ws.send_text(req, req_n)) { q.ereignisse = -1; return q; }
  uint32_t t0 = millis();
  size_t sl = strlen(sub);
  bool weiter = true;
  while (weiter && millis() - t0 < timeout_ms && q.ereignisse < max_ereignisse) {
    int r = ws.poll(1000);
    if (r < 0) { q.ereignisse = q.ereignisse ? q.ereignisse : -1; return q; }
    if (r == 0) continue;
    Nachricht m;
    if (!zerlegen(ws.msg(), ws.len(), &m)) continue;
    bool unser = m.sub.n == sl + 2 && !memcmp(m.sub.p + 1, sub, sl);
    if (m.art == Art::event && unser) {
      q.ereignisse++;
      weiter = cb ? cb(m.ereignis.p, m.ereignis.n, arg) : true;
    } else if (m.art == Art::eose && unser) {
      q.eose = true;
      break;
    } else if (m.art == Art::closed && unser) {
      q.geschlossen = true;
      memcpy(q.meldung, m.meldung, sizeof q.meldung);
      break;
    }
  }
  char zu[80];
  int k = snprintf(zu, sizeof zu, "[\"CLOSE\",\"%s\"]", sub);
  if (k > 0 && (size_t)k < sizeof zu && !q.geschlossen) ws.send_text(zu, (size_t)k);
  return q;
}

}  // namespace relay
}  // namespace bcon
#endif  // ARDUINO
