// bcon_core/mail_blob: Umschlag v1 von bcon-mail (SPEZ bcon-mail §4a, Apache-2.0), 20.10.2026.
// Versiegelter Absender nach Noise-Muster X (krypto/noise x_schreiben/x_lesen), ein Kryptopfad mit dem Verbund-Noise.
// Ersetzt die AES-CCM-Vorstufe vom 19.10. (SPEZ §4, ueberholt).
//
// Umschlag v1 (binaer):
//   0  1  version = 0x01
//   1  1  art = 0x01 Mail (0x02 reserviert: LoRa-Gateway)
//   2  4  zeit (u32, Unix-Sekunden, little endian)
//   6  8  ziel = pub_E[0..8] (x-only)
//  14 33  e (Wegwerf-Schluessel, komprimiert)
//  47 49  s des Absenders, verschluesselt (33 + Tag 16)
//  96 n+16 Brief (innen TLV §5), verschluesselt
// Prolog = "bcon-mail-v1" ‖ Aussenkopf (Byte 0..14). Schluessel x-only wie bei Nostr: Empfaenger = lift_x (gerades y);
// der Empfaenger rechnet mit seinem privaten Schluessel fuer gerades y (privkey_gerade).
// Kennung fuer Doppelte: SHA-256(ganzer Umschlag)[0..8].
// Testvektoren: tools/mail_v1_ref.mjs (eigene Noise-X-Umsetzung mit Node/OpenSSL + noble) -> test/test_mail_blob,
// dieselben Vektoren als JSON fuer die App: test/test_mail_blob/mail_v1.vectors.json.
#pragma once
#include <stddef.h>
#include <stdint.h>

namespace bcon {
namespace mail {

constexpr char kProlog[] = "bcon-mail-v1";
constexpr uint8_t kVersion = 1;
constexpr uint8_t kArtMail = 1;
constexpr uint8_t kArtLora = 2;  // reserviert
constexpr size_t kKopf = 14;
constexpr size_t kZusatz = 112;  // Kopf 14 + Noise X 98

struct Kopf {
  uint8_t version = 0, art = 0;
  uint32_t zeit = 0;
  uint8_t ziel[8] = {};
};

// Aussenkopf lesen; false, wenn n < kZusatz oder version != 1.
bool kopf_lesen(const uint8_t* u, size_t n, Kopf& k);
// Pruefung im Relay (SPEZ §4a): version, Mindestlaenge 112, ziel == p[0..8], zeit hoechstens 1 Tag voraus
// (jetzt = 0: Uhr unbekannt, Zeit nicht pruefen). Liefert nullptr oder einen Fehlertext (NIP-01-Praefix).
const char* pruefen(const uint8_t* u, size_t n, const uint8_t p[32], uint32_t jetzt);

// Siegeln: priv_a = Absender, pub_e = Empfaenger (x-only), e_priv = 32 B Zufall (nur in Tests fest).
// Liefert kZusatz + n oder 0 (ungueltiger Schluessel, Puffer zu klein).
size_t versiegeln(const uint8_t priv_a[32], const uint8_t pub_e[32], uint8_t art, uint32_t zeit,
                  const uint8_t e_priv[32], const uint8_t* brief, size_t n, uint8_t* out, size_t cap);
// Oeffnen als Empfaenger: liefert die Brieflaenge oder -1, ohne zu unterscheiden, was falsch war.
// absender: x-only-Schluessel des Absenders (durch ss bewiesen).
long oeffnen(const uint8_t priv_e[32], const uint8_t* u, size_t n, uint8_t* brief, size_t cap, uint8_t absender[32]);

void kennung(const uint8_t* umschlag, size_t n, uint8_t out[8]);

}  // namespace mail
}  // namespace bcon
