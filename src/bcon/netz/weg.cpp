#include "weg.h"

#ifdef ESP_PLATFORM
#include <Arduino.h>
#include <WiFi.h>
#include <esp_random.h>
#include <lwip/sockets.h>
#include <string.h>

#include "../krypto/chachapoly.h"
#include "../krypto/schnorr.h"

namespace bcon {
namespace weg {

namespace {

constexpr uint32_t kEchoAbstand = 60000;
constexpr uint32_t kHsAbstand = 1000;
constexpr uint8_t kHsVersuche = 8;
constexpr int kMaxEingehend = 2;
constexpr uint32_t kQuelleGueltig = 60000;  // so lange gilt eine beglaubigte Absenderadresse fuer Akt 1
constexpr uint32_t kAkt1JeSekunde = 4;
constexpr size_t kPuffer = 3 + noise::kDgKopf + kMaxNutz + noise::kTag;

enum class Ns : uint8_t { Kein, Wartet, Bereit };

struct Partner {
  bool belegt = false;
  uint8_t pub[33];
  loch::Weg w;
  noise::Handshake hs;
  noise::Sitzung s;
  Ns ns = Ns::Kein;
  bool anrufer = false;
  loch::Ort ort;             // Gegenstelle der Sitzung
  uint8_t akt1[3 + noise::kAkt12];
  uint32_t hs_ms = 0, hs_t0 = 0;
  uint8_t hs_versuche = 0;
  bool ruf_noetig = false;
  bool war_direkt = false;
  loch::Ort quelle;          // Absender des letzten gueltigen (versiegelten) loch-Pakets dieses Partners
  uint32_t quelle_ms = 0;
  Stand st;
};

struct Eingehend {  // Gegenstellen-Handshake, solange der Anrufer noch unbekannt ist
  bool belegt = false;
  loch::Ort von;
  uint8_t akt1[noise::kAkt12];
  uint8_t akt2[3 + noise::kAkt12];
  noise::Handshake hs;
  uint32_t t0 = 0;
};

int g_sock = -1;
bool g_echo_dienst = false;
uint8_t g_priv[32], g_pub[33];
Rueckrufe g_r;
// Partner- und Anruf-Tabellen (~6 KB) erst bei Gebrauch: als globale Objekte mit Konstruktor laegen sie in jeder
// Firmware, die bcon-core nur mitlinkt (gemessen im Relay 14.10.: +5,4 KB RAM).
struct Tabellen {
  Partner p[kMaxPartner];
  Eingehend ein[kMaxEingehend];
};
Tabellen& T() {
  static Tabellen t;
  return t;
}
loch::Ort g_echo[2];
uint8_t g_echo_txid[8];
uint32_t g_echo_ms = 0, g_echo_n = 0;
loch::Ort g_beob;
uint32_t g_akt1_fenster = 0, g_akt1_n = 0, g_akt1_fremd = 0;

void zufall(uint8_t* p, size_t n) { esp_fill_random(p, n); }

void nach_sockaddr(const loch::Ort& o, sockaddr_in6& a) {
  memset(&a, 0, sizeof a);
  a.sin6_family = AF_INET6;
  a.sin6_port = htons(o.port);
  uint8_t* ip = reinterpret_cast<uint8_t*>(&a.sin6_addr);
  if (o.fam == 4) {
    ip[10] = ip[11] = 0xff;  // v4-gemappt: der Dual-Stack-Socket sendet dann ueber IPv4
    memcpy(ip + 12, o.ip, 4);
  } else {
    memcpy(ip, o.ip, 16);
  }
}

loch::Ort von_sockaddr(const sockaddr_in6& a) {
  loch::Ort o;
  const uint8_t* ip = reinterpret_cast<const uint8_t*>(&a.sin6_addr);
  static const uint8_t kV4[12] = {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff};
  if (memcmp(ip, kV4, 12) == 0) {
    o.fam = 4;
    memcpy(o.ip, ip + 12, 4);
  } else {
    o.fam = 6;
    memcpy(o.ip, ip, 16);
  }
  o.port = ntohs(a.sin6_port);
  return o;
}

void roh_senden(const loch::Ort& z, const uint8_t* p, size_t n) {
  if (g_sock < 0 || !z.gueltig()) return;
  sockaddr_in6 a;
  nach_sockaddr(z, a);
  lwip_sendto(g_sock, p, n, 0, reinterpret_cast<sockaddr*>(&a), sizeof a);
}

void cb_senden(void*, const loch::Ort& z, const uint8_t* p, size_t n) { roh_senden(z, p, n); }

int index_von(void* ctx) { return static_cast<int>(reinterpret_cast<intptr_t>(ctx)); }

size_t cb_geben(void* ctx, uint8_t* out, size_t cap) {
  return g_r.abgleich_geben ? g_r.abgleich_geben(g_r.ctx, index_von(ctx), out, cap) : 0;
}
void cb_erhalten(void* ctx, const uint8_t* p, size_t n) {
  if (g_r.abgleich_erhalten) g_r.abgleich_erhalten(g_r.ctx, index_von(ctx), p, n);
}

int finden(const uint8_t pub[33]) {
  for (int i = 0; i < kMaxPartner; ++i)
    if (T().p[i].belegt && memcmp(T().p[i].pub, pub, 33) == 0) return i;
  return -1;
}

void sitzung_weg(Partner& p) {
  if (p.ns == Ns::Kein) return;
  nullen(&p.s, sizeof p.s);
  nullen(&p.hs, sizeof p.hs);
  p.ns = Ns::Kein;
  p.st.sitzung = false;
}

void anrufen(Partner& p, const loch::Ort& ziel, uint32_t now) {
  uint8_t e[32];
  zufall(e, 32);
  bool ok = noise::anrufer_beginnen(p.hs, g_priv, p.pub, e);
  nullen(e, sizeof e);
  if (!ok) return;
  p.akt1[0] = 'b', p.akt1[1] = 'N', p.akt1[2] = 1;
  if (!noise::akt1_schreiben(p.hs, p.akt1 + 3)) return;
  p.ort = ziel;
  p.ns = Ns::Wartet;
  p.hs_ms = p.hs_t0 = now;
  p.hs_versuche = 1;
  roh_senden(ziel, p.akt1, sizeof p.akt1);
}

void noise_paket(const loch::Ort& von, const uint8_t* d, size_t n, uint32_t now) {
  if (n < 3) return;
  uint8_t t = d[2];
  if (t == 1 && n == 3 + noise::kAkt12) {  // Akt 1: wir sind Gegenstelle
    // Schutz vor Rechenlast (Pruefung 15.10.2026): Akt 1 kostet zwei ECDH (~40 ms auf dem C3). Darum nur von
    // Adressen, von denen in der letzten Minute ein gueltiges, versiegeltes loch-Paket eines Partners kam, und
    // hoechstens kAkt1JeSekunde neue Anrufe je Sekunde. Fremde erreichen die teure Rechnung so nicht.
    bool bekannt = false;
    for (auto& p : T().p)
      bekannt |= p.belegt && p.quelle.gleich(von) && now - p.quelle_ms < kQuelleGueltig;
    if (!bekannt) {
      ++g_akt1_fremd;
      return;
    }
    Eingehend* e = nullptr;
    for (auto& x : T().ein)
      if (x.belegt && x.von.gleich(von)) e = &x;
    if (e && memcmp(e->akt1, d + 3, noise::kAkt12) == 0) {  // Wiederholung: gleiche Antwort noch einmal
      roh_senden(von, e->akt2, sizeof e->akt2);
      return;
    }
    if (!e) {
      if (now - g_akt1_fenster >= 1000) g_akt1_fenster = now, g_akt1_n = 0;
      if (++g_akt1_n > kAkt1JeSekunde) return;
      for (auto& x : T().ein)
        if (!x.belegt || now - x.t0 > 10000) e = &x;
      if (!e) return;  // zu viele gleichzeitige Anrufe
    }
    uint8_t eph[32];
    zufall(eph, 32);
    bool ok = noise::gegenstelle_beginnen(e->hs, g_priv, eph);
    nullen(eph, sizeof eph);
    e->akt2[0] = 'b', e->akt2[1] = 'N', e->akt2[2] = 2;
    if (!ok || !noise::akt1_lesen(e->hs, d + 3) || !noise::akt2_schreiben(e->hs, e->akt2 + 3)) {
      e->belegt = false;
      return;
    }
    e->belegt = true;
    e->von = von;
    e->t0 = now;
    memcpy(e->akt1, d + 3, noise::kAkt12);
    roh_senden(von, e->akt2, sizeof e->akt2);
    return;
  }
  if (t == 2 && n == 3 + noise::kAkt12) {  // Akt 2: wir haben angerufen
    for (auto& p : T().p) {
      if (!p.belegt || p.ns != Ns::Wartet || !p.ort.gleich(von)) continue;
      uint8_t a3[3 + noise::kAkt3] = {'b', 'N', 3};
      if (!noise::akt2_lesen(p.hs, d + 3) || !noise::akt3_schreiben(p.hs, a3 + 3, p.s)) {
        sitzung_weg(p);
        return;
      }
      roh_senden(von, a3, sizeof a3);
      p.ns = Ns::Bereit;
      p.st.sitzung = true;
      p.st.handshake_ms = now - p.hs_t0;
      return;
    }
    return;
  }
  if (t == 3 && n == 3 + noise::kAkt3) {  // Akt 3: Anrufer gibt sich zu erkennen
    for (auto& e : T().ein) {
      if (!e.belegt || !e.von.gleich(von)) continue;
      noise::Sitzung s;
      uint8_t rs[33];
      bool ok = noise::akt3_lesen(e.hs, d + 3, s, rs);
      uint32_t dauer = now - e.t0;
      e.belegt = false;
      int i = ok ? finden(rs) : -1;
      if (i < 0) return;  // nicht in der Partnerliste: verwerfen
      Partner& p = T().p[i];
      p.s = s;
      p.ort = von;
      p.ns = Ns::Bereit;
      p.st.sitzung = true;
      p.st.handshake_ms = dauer;
      nullen(&s, sizeof s);
      return;
    }
    return;
  }
  if (t == 4) {  // Datagramm
    uint8_t m[kMaxNutz];
    for (int i = 0; i < kMaxPartner; ++i) {
      Partner& p = T().p[i];
      if (!p.belegt || p.ns != Ns::Bereit) continue;
      long l = noise::dg_empfangen(p.s, d + 3, n - 3, m, sizeof m);
      if (l < 0) continue;
      p.ort = von;  // Absender kann wechseln (neues NAT-Loch): Antworten dorthin
      ++p.st.empfangen;
      if (g_r.empfangen) g_r.empfangen(g_r.ctx, i, m, static_cast<size_t>(l));
      return;
    }
    for (auto& p : T().p)
      if (p.belegt && p.ns == Ns::Bereit) ++p.st.abgelehnt;
  }
}

void echo_fragen(uint32_t now) {
  g_echo_ms = now;
  zufall(g_echo_txid, 8);
  uint8_t f[loch::kEchoFrage];
  loch::echo_frage(g_echo_txid, f);
  for (auto& e : g_echo)
    if (e.gueltig()) roh_senden(e, f, sizeof f);
}

void eigene_orte(loch::Ort* o, size_t& n) {
  n = 0;
  IPAddress v4 = WiFi.localIP();
  if (v4 != IPAddress(0, 0, 0, 0)) {
    o[n].fam = 4;
    for (int i = 0; i < 4; ++i) o[n].ip[i] = v4[i];
    o[n++].port = loch::kPort;
  }
  IPAddress v6 = WiFi.globalIPv6();
  if (v6.type() == IPv6 && v6 != IPAddress(IPv6)) {
    o[n].fam = 6;
    for (int i = 0; i < 16; ++i) o[n].ip[i] = v6[i];
    o[n++].port = loch::kPort;
  }
  if (g_beob.gueltig()) {
    bool doppelt = false;
    for (size_t i = 0; i < n; ++i) doppelt |= o[i].gleich(g_beob);
    if (!doppelt) o[n++] = g_beob;
  }
}

}  // namespace

bool begin(const uint8_t s_priv[32], bool echo_dienst, const Rueckrufe& r) {
  T();  // Tabellen jetzt anlegen
  if (!pubkey33(s_priv, g_pub)) return false;
  memcpy(g_priv, s_priv, 32);
  g_echo_dienst = echo_dienst;
  g_r = r;
  if (g_sock >= 0) return true;
  g_sock = lwip_socket(AF_INET6, SOCK_DGRAM, IPPROTO_UDP);  // ohne IPV6_V6ONLY: v4 und v6
  if (g_sock < 0) return false;
  sockaddr_in6 a = {};
  a.sin6_family = AF_INET6;
  a.sin6_port = htons(loch::kPort);
  a.sin6_addr = in6addr_any;
  int nb = 1;
  if (lwip_bind(g_sock, reinterpret_cast<sockaddr*>(&a), sizeof a) < 0 || lwip_ioctl(g_sock, FIONBIO, &nb) < 0) {
    lwip_close(g_sock);
    g_sock = -1;
    return false;
  }
  return true;
}

const uint8_t* eigener_schluessel() { return g_pub; }

int partner(const uint8_t pub33[33]) {
  if (memcmp(pub33, g_pub, 33) == 0) return -1;
  int i = finden(pub33);
  if (i >= 0) return i;
  for (i = 0; i < kMaxPartner; ++i) {
    if (T().p[i].belegt) continue;
    Partner& p = T().p[i];
    // Zuruecksetzen ohne Temporaerobjekt (Partner ist ~1,4 KB; siehe loch::Weg::beginnen)
    p.ns = Ns::Kein;
    p.hs_ms = p.hs_t0 = 0;
    p.hs_versuche = 0;
    p.ruf_noetig = p.war_direkt = false;
    p.ort = loch::Ort{};
    p.st = Stand{};
    loch::Rueckrufe r;
    r.ctx = reinterpret_cast<void*>(static_cast<intptr_t>(i));
    r.senden = cb_senden;
    r.zufall = zufall;
    r.abgleich_geben = cb_geben;
    r.abgleich_erhalten = cb_erhalten;
    if (!p.w.beginnen(g_priv, pub33, r)) return -1;
    memcpy(p.pub, pub33, 33);
    p.anrufer = memcmp(g_pub, pub33, 33) < 0;  // kleinerer Schluessel ruft an
    p.st.anrufer = p.anrufer;
    p.belegt = true;
    return i;
  }
  return -1;
}

int partner_anzahl() {
  int n = 0;
  for (auto& p : T().p) n += p.belegt;
  return n;
}

const uint8_t* partner_schluessel(int i) { return i >= 0 && i < kMaxPartner && T().p[i].belegt ? T().p[i].pub : nullptr; }

void echo_server(const loch::Ort& o) {
  if (!o.gueltig()) return;
  for (auto& e : g_echo)
    if (e.gleich(o)) return;
  if (!g_echo[0].gueltig()) g_echo[0] = o;
  else g_echo[1] = o;
  echo_fragen(millis());
}

const loch::Ort* beobachtet() { return g_beob.gueltig() ? &g_beob : nullptr; }

size_t ruf(int i, uint8_t* out, size_t cap) {
  if (i < 0 || i >= kMaxPartner || !T().p[i].belegt) return 0;
  loch::Ort o[3];
  size_t n;
  eigene_orte(o, n);
  return T().p[i].w.ruf_bauen(millis(), o, n, out, cap);
}

bool ruf_empfangen(const uint8_t* p, size_t n) {
  uint8_t pub[33];
  if (!loch::absender(p, n, pub)) return false;
  int i = finden(pub);
  return i >= 0 && T().p[i].w.empfangen(loch::Ort{}, p, n, millis());
}

bool ruf_noetig(int i) {
  if (i < 0 || i >= kMaxPartner || !T().p[i].belegt) return false;
  bool r = T().p[i].ruf_noetig || T().p[i].w.ruf_noetig();
  T().p[i].ruf_noetig = false;
  return r;
}

bool senden(int i, const uint8_t* m, size_t n) {
  if (i < 0 || i >= kMaxPartner || n > kMaxNutz) return false;
  Partner& p = T().p[i];
  if (!p.belegt || p.ns != Ns::Bereit) return false;
  uint8_t b[kPuffer] = {'b', 'N', 4};
  size_t l = noise::dg_senden(p.s, m, n, b + 3, sizeof b - 3);
  if (!l) return false;
  const loch::Ort* z = p.w.bester();
  roh_senden(z ? *z : p.ort, b, 3 + l);
  ++p.st.gesendet;
  return true;
}

Stand stand(int i) {
  if (i < 0 || i >= kMaxPartner || !T().p[i].belegt) return Stand{};
  Partner& p = T().p[i];
  p.st.weg = p.w.zustand();
  p.st.laufzeit_ms = p.w.laufzeit_ms();
  const loch::Ort* b = p.w.bester();
  p.st.bester = b ? *b : loch::Ort{};
  return p.st;
}

uint32_t echo_antworten() { return g_echo_n; }
uint32_t fremde_anrufe() { return g_akt1_fremd; }

void loop() {
  if (g_sock < 0) return;
  uint32_t now = millis();
  for (int k = 0; k < 8; ++k) {
    uint8_t d[kPuffer];
    sockaddr_in6 a = {};
    socklen_t al = sizeof a;
    int n = lwip_recvfrom(g_sock, d, sizeof d, 0, reinterpret_cast<sockaddr*>(&a), &al);
    if (n < 3) break;
    loch::Ort von = von_sockaddr(a);
    if (d[0] != 'b') continue;
    if (d[1] == 'E') {
      uint8_t ant[loch::kEchoAntwort];
      if (d[2] == 1 && g_echo_dienst) {
        size_t m = loch::echo_antwort(von, d, static_cast<size_t>(n), ant);
        if (m) {
          roh_senden(von, ant, m);
          ++g_echo_n;
        }
      } else if (d[2] == 2) {
        loch::Ort o;
        if (loch::echo_lesen(d, static_cast<size_t>(n), g_echo_txid, o)) g_beob = o;
      }
    } else if (d[1] == 'L') {
      uint8_t pub[33];
      int i = loch::absender(d, static_cast<size_t>(n), pub) ? finden(pub) : -1;
      if (i >= 0 && T().p[i].w.empfangen(von, d, static_cast<size_t>(n), now) && von.gueltig()) {
        T().p[i].quelle = von;
        T().p[i].quelle_ms = now;
      }
    } else if (d[1] == 'N') {
      noise_paket(von, d, static_cast<size_t>(n), now);
    }
  }
  if (now - g_echo_ms > kEchoAbstand && (g_echo[0].gueltig() || g_echo[1].gueltig())) echo_fragen(now);
  for (auto& p : T().p) {
    if (!p.belegt) continue;
    p.w.tick(now);
    bool direkt = p.w.zustand() == loch::Zustand::Direkt;
    bool verloren = p.war_direkt && !direkt;  // nur der Uebergang zaehlt: die Gegenstelle kann Akt 3
    p.war_direkt = direkt;                    // bekommen, bevor ihr eigener PING beantwortet ist
    if (verloren && p.ns != Ns::Kein) {       // Weg verloren: Sitzung weg, neuer RUF noetig
      sitzung_weg(p);
      p.ruf_noetig = true;
      continue;
    }
    if (direkt && p.anrufer && p.ns == Ns::Kein) anrufen(p, *p.w.bester(), now);
    if (p.ns == Ns::Wartet && now - p.hs_ms >= kHsAbstand) {
      if (p.hs_versuche >= kHsVersuche) {
        sitzung_weg(p);
      } else {
        p.hs_ms = now;
        ++p.hs_versuche;
        roh_senden(p.ort, p.akt1, sizeof p.akt1);
      }
    }
  }
}

}  // namespace weg
}  // namespace bcon
#endif
