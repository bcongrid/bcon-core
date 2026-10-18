// bcon_core/passwort: Passwort-Hash fuer Web-Oberflaechen der Geraete (Apache-2.0), 15.10.2026.
// PBKDF2-HMAC-SHA256 (RFC 8018) mit zufaelligem Salz; gespeichert wird nur Salz + Wiederholungen + Hash.
// Pruefen in konstanter Zeit. Portabel (am PC gegen RFC 7914 §11 getestet).
#pragma once
#include <stddef.h>
#include <stdint.h>

namespace bcon {

void pbkdf2_sha256(const uint8_t* pw, size_t pw_n, const uint8_t* salz, size_t salz_n, uint32_t runden, uint8_t* out,
                   size_t out_n);

namespace passwort {

constexpr uint32_t kRunden = 10000;  // ESP32: ~0,2-0,5 s je Anmeldung (bremst Rateversuche nebenbei)
constexpr size_t kMinLaenge = 10, kMaxLaenge = 64;

struct Hash {
  uint8_t salz[16];
  uint32_t runden = 0;  // 0 = kein Passwort gesetzt
  uint8_t wert[32];
};

// salz: 16 Byte Zufall vom Aufrufer (esp_fill_random). false bei unzulaessiger Laenge.
bool setzen(const char* pw, const uint8_t salz[16], Hash& h, uint32_t runden = kRunden);
bool pruefen(const char* pw, const Hash& h);
inline bool gesetzt(const Hash& h) { return h.runden != 0; }

}  // namespace passwort
}  // namespace bcon
