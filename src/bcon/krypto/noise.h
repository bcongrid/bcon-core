// bcon_core/noise: verschluesselter Kanal zwischen b:con-Geraeten nach BOLT #8 (Lightning) –
// Noise_XK_secp256k1_ChaChaPoly_SHA256, Prolog "lightning" (Apache-2.0).
// Konzept: bcon-mbs docs/umbau/KONZEPT_Verschluesselter_Verbund_Noise_2026-10-14.md §5a/§10 (genau ein Muster, keine
// Verhandlung, kein dynamischer Speicher). Spezifikation und Testvektoren: github.com/lightning/bolts 08-transport.md.
//
// Ablauf (XK: der Anrufer kennt den statischen Schluessel der Gegenstelle, sein eigener geht erst in Akt 3 mit):
//   Anrufer:  akt1_schreiben -> (50 B) -> Gegenstelle: akt1_lesen
//   Gegenstelle: akt2_schreiben -> (50 B) -> Anrufer: akt2_lesen
//   Anrufer:  akt3_schreiben -> (66 B) -> Gegenstelle: akt3_lesen (liefert den statischen Schluessel des Anrufers)
// Danach Transport:
//   Strom (BOLT 8, z. B. ueber WebSocket/TCP): je Nachricht verschluesselte Laenge (18 B) + Inhalt (+16 B),
//     Schluesselwechsel alle 1000 Ver-/Entschluesselungen.
//   Datagramm (b:con-Erweiterung fuer UDP/ESP-NOW, wo Pakete fehlen oder vertauscht ankommen): 8-Byte-Zaehler offen
//     vorn (auch als AD), Inhalt + 16 B; Empfaenger mit Wiederholungsfenster (64, wie WireGuard). Eigene, aus der
//     Sitzung abgeleitete Schluessel, damit Strom und Datagramm nie dieselbe Nonce nutzen.
// Schluessel komprimiert (33 B). ECDH = SHA-256 ueber den komprimierten gemeinsamen Punkt (libsecp-Standard).
// Zweites Muster (20.10.2026, bcon-mail SPEZ §4a): Noise_X_secp256k1_ChaChaPoly_SHA256 fuer Einweg-Nachrichten mit
// versiegeltem Absender, gleicher Handschlag-Kern (mische/HKDF/AEAD), eigener Prolog. Siehe x_schreiben/x_lesen.
#pragma once
#include <stddef.h>
#include <stdint.h>

namespace bcon {
namespace noise {

constexpr size_t kAkt12 = 50;
constexpr size_t kAkt3 = 66;
constexpr size_t kKopf = 18;   // Strom: verschluesselte Laenge
constexpr size_t kTag = 16;
constexpr size_t kDgKopf = 8;  // Datagramm: Zaehler
constexpr size_t kMaxNachricht = 65535;

struct Handshake {
  bool anrufer = false;
  uint8_t ck[32], h[32], temp_k[32];
  uint8_t s_priv[32], s_pub[33], e_priv[32], e_pub[33];
  uint8_t rs[33], re[33];
  uint8_t schritt = 0;
};

struct Sitzung {
  uint8_t sk[32], rk[32], sck[32], rck[32];  // Senden/Empfangen + je eigener Kettenschluessel (Schluesselwechsel)
  uint64_t sn = 0, rn = 0;
  // Datagramm
  uint8_t dsk[32], drk[32];
  uint64_t dsn = 0;
  uint64_t dmax = 0;        // hoechster angenommener Zaehler + 1 (0 = noch keiner)
  uint64_t dfenster = 0;    // Bit i: Zaehler (dmax - 1 - i) schon gesehen
  bool bereit = false;
};

// e_priv: fluechtiger Schluessel (32 B Zufall, nur fuer Tests fest). false bei ungueltigen Schluesseln.
bool anrufer_beginnen(Handshake& hs, const uint8_t s_priv[32], const uint8_t rs_pub[33], const uint8_t e_priv[32]);
bool gegenstelle_beginnen(Handshake& hs, const uint8_t s_priv[32], const uint8_t e_priv[32]);

bool akt1_schreiben(Handshake& hs, uint8_t out[kAkt12]);
bool akt1_lesen(Handshake& hs, const uint8_t in[kAkt12]);
bool akt2_schreiben(Handshake& hs, uint8_t out[kAkt12]);
bool akt2_lesen(Handshake& hs, const uint8_t in[kAkt12]);
bool akt3_schreiben(Handshake& hs, uint8_t out[kAkt3], Sitzung& s);
// rs_out: statischer Schluessel des Anrufers (gegen das Roster pruefen!).
bool akt3_lesen(Handshake& hs, const uint8_t in[kAkt3], Sitzung& s, uint8_t rs_out[33]);

// ---- Strom (BOLT 8)
// Liefert kKopf + n + kTag oder 0 (n zu gross, Puffer zu klein).
size_t strom_senden(Sitzung& s, const uint8_t* m, size_t n, uint8_t* out, size_t cap);
// Kopf entschluesseln -> Laenge des folgenden Inhalts (ohne Tag). false: Kanal sofort schliessen.
bool strom_kopf(Sitzung& s, const uint8_t in[kKopf], uint16_t& n);
// Inhalt (n + kTag Byte) entschluesseln. false: Kanal schliessen.
bool strom_inhalt(Sitzung& s, const uint8_t* in, size_t n, uint8_t* out);

// ---- Datagramm (b:con)
size_t dg_senden(Sitzung& s, const uint8_t* m, size_t n, uint8_t* out, size_t cap);  // kDgKopf + n + kTag
// Liefert die Inhaltslaenge oder -1 (falsch, zu kurz, Wiederholung, zu alt). Ein abgelehntes Paket aendert nichts.
long dg_empfangen(Sitzung& s, const uint8_t* in, size_t n, uint8_t* out, size_t cap);

// ---- Muster X (Einweg, keine Antwort): Noise_X_secp256k1_ChaChaPoly_SHA256
//   <- s                    statischer Schluessel des Empfaengers vorab bekannt
//   -> e, es, s, ss         danach die Nutzlast in derselben Nachricht
// Nachricht: e (33) ‖ s des Absenders verschluesselt (33 + 16) ‖ Nutzlast verschluesselt (n + 16).
// Der Prolog bindet Aussenfelder (bcon-mail: "bcon-mail-v1" ‖ Aussenkopf).
constexpr size_t kXZusatz = 33 + 33 + kTag + kTag;  // 98

// e_priv: fluechtiger Schluessel (32 B Zufall, nur fuer Tests fest). Liefert kXZusatz + n oder 0 (ungueltiger Schluessel,
// Puffer zu klein).
size_t x_schreiben(const uint8_t s_priv[32], const uint8_t rs_pub[33], const uint8_t e_priv[32], const uint8_t* prolog,
                   size_t prolog_n, const uint8_t* m, size_t n, uint8_t* out, size_t cap);
// s_priv: eigener Schluessel; sein komprimierter Punkt muss der sein, an den geschrieben wurde. Liefert die Laenge der
// Nutzlast oder -1. Beide Tags werden immer gerechnet; ob der Absender- oder der Nutzlastteil falsch war, ist von aussen
// nicht unterscheidbar. Bei -1 ist out (n - kXZusatz Byte) genullt. rs_out: statischer Schluessel des Absenders.
long x_lesen(const uint8_t s_priv[32], const uint8_t* prolog, size_t prolog_n, const uint8_t* in, size_t n, uint8_t* out,
             size_t cap, uint8_t rs_out[33]);

}  // namespace noise
}  // namespace bcon
