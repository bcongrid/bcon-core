// OP-Anmeldung per Signatur (18.10.2026, Konzept bcon-mail §17): Der OP hat in der bcon-app einen Schluessel
// (secp256k1, x-only wie Nostr). Ein Geraet fuehrt eine OP-Liste (hoechstens kMax). Anmelden = eine frische Einmal-Zahl
// des Geraets mit BIP-340 unterschreiben; der private Schluessel verlaesst die App nie.
//
// Signiert wird SHA-256("bcon-webui-op1" ‖ 0x00 ‖ zweck ‖ 0x00 ‖ nonce[32]), zweck z. B. "anmelden" oder "erstop".
// Die eigene Domaene verhindert, dass eine Signatur als Nostr-Event oder fuer einen anderen Zweck taugt.
// Reine Logik (Liste, Nachricht, Pruefung) ohne Plattform; die Web-Oberflaeche (webui.h) bindet sie ein.
#pragma once
#include <stddef.h>
#include <stdint.h>

namespace bcon {
namespace op {

constexpr int kMax = 3;
constexpr size_t kNonce = 32;

struct Liste {
  uint8_t pk[kMax][32] = {};
  uint8_t n = 0;
};

bool enthalten(const Liste& l, const uint8_t pk[32]);
bool hinzufuegen(Liste& l, const uint8_t pk[32]);  // false: voll oder schon drin
bool entfernen(Liste& l, const uint8_t pk[32]);    // false: nicht drin

void nachricht(const uint8_t nonce[kNonce], const char* zweck, uint8_t out[32]);
bool pruefen(const uint8_t pk[32], const uint8_t nonce[kNonce], const char* zweck, const uint8_t sig[64]);

// Hilfen fuer JSON: 64/128 Hex-Zeichen <-> Bytes. false bei falscher Laenge oder Zeichen.
bool hex_lesen(const char* s, uint8_t* out, size_t n);
void hex_schreiben(const uint8_t* p, size_t n, char* out);  // out: 2n+1

}  // namespace op
}  // namespace bcon
