// bcon_core/nip44: Nostr-Verschluesselung NIP-44 Version 2 (Apache-2.0).
// Spezifikation: https://github.com/nostr-protocol/nips/blob/master/44.md
//   Unterhaltungsschluessel = HKDF-Extract(salt "nip44-v2", ECDH-x(sk_a, pk_b))
//   Nachrichtenschluessel  = HKDF-Expand(Unterhaltungsschluessel, nonce, 76) -> ChaCha-Schluessel 32, ChaCha-Nonce 12,
//                            HMAC-Schluessel 32
//   Nutzlast = base64(0x02 | nonce 32 | ChaCha20(aufgefuellter Klartext) | HMAC(nonce | Geheimtext))
// Aufgefuellter Klartext = Laenge (u16, big-endian) | Klartext | Nullbytes bis aufgefuellt(Laenge). Klartext 1..65535 B.
// Portabel; Puffer stellt der Aufrufer (kein dynamischer Speicher). Bausteine: schnorr (ECDH), hmac, chachapoly, base64.
#pragma once
#include <stddef.h>
#include <stdint.h>

namespace bcon {
namespace nip44 {

constexpr size_t kMaxKlartext = 65535;

enum Fehler : int {
  kOk = 0,
  kNichtUnterstuetzt = -1,  // Nutzlast beginnt mit '#' (spaetere Version)
  kGroesse = -2,            // Laenge der Nutzlast bzw. der Daten ungueltig
  kBase64 = -3,
  kVersion = -4,            // Version nicht 2
  kMac = -5,                // Pruefsumme falsch
  kAuffuellung = -6,        // Laengenfeld/Auffuellung ungueltig
  kPuffer = -7,             // Puffer des Aufrufers zu klein
};

// Unterhaltungsschluessel; pk als x-only (32 B). false bei ungueltigen Schluesseln.
bool unterhaltungsschluessel(const uint8_t sk[32], const uint8_t pk_xonly[32], uint8_t ck[32]);
void nachrichtenschluessel(const uint8_t ck[32], const uint8_t nonce[32], uint8_t chacha_key[32],
                           uint8_t chacha_nonce[12], uint8_t hmac_key[32]);
// Laenge nach dem Auffuellen (ohne das 2-Byte-Laengenfeld). n >= 1.
size_t aufgefuellt(size_t n);

// Groesse des Arbeitspuffers fuer verschluesseln/entschluesseln bei Klartextlaenge n.
inline size_t arbeit_groesse(size_t n) { return 1 + 32 + 2 + aufgefuellt(n) + 32; }
// Groesse der Nutzlast (Base64-Text ohne Nullbyte) bei Klartextlaenge n.
size_t nutzlast_laenge(size_t n);

// Verschluesseln mit gegebener Nonce (32 B, vom Aufrufer zufaellig). out erhaelt den Base64-Text mit Nullbyte.
// Liefert die Textlaenge oder 0 (Klartext leer/zu lang oder Puffer zu klein).
size_t verschluesseln(const uint8_t ck[32], const uint8_t nonce[32], const uint8_t* pt, size_t n, char* out,
                      size_t cap, uint8_t* arbeit, size_t arbeit_cap);
// Bequem: Nonce aus einer Zufallsquelle (z. B. esp_fill_random) holen.
size_t verschluesseln_zufall(const uint8_t ck[32], void (*zufall)(uint8_t* p, size_t n), const uint8_t* pt, size_t n,
                             char* out, size_t cap, uint8_t* arbeit, size_t arbeit_cap);
// Entschluesseln: Klartextlaenge (>= 1) oder Fehler (< 0). pt ohne Nullbyte. arbeit: mindestens Laenge der
// dekodierten Nutzlast (hoechstens 65603 B; fuer kurze Nachrichten entsprechend weniger).
long entschluesseln(const uint8_t ck[32], const char* nutzlast, size_t len, uint8_t* pt, size_t cap, uint8_t* arbeit,
                    size_t arbeit_cap);

}  // namespace nip44
}  // namespace bcon
