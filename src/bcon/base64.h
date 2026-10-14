// bcon_core/base64: Base64 nach RFC 4648 (Standardalphabet, mit '='-Auffuellung), portabel (Apache-2.0).
#pragma once
#include <stddef.h>
#include <stdint.h>

namespace bcon {

// Laenge des Base64-Textes zu n Bytes (ohne Nullbyte).
inline size_t base64_laenge(size_t n) { return (n + 2) / 3 * 4; }
// Kodieren; schreibt ein Nullbyte. Liefert die Textlaenge oder 0, wenn cap nicht reicht.
size_t base64_kodieren(const uint8_t* in, size_t n, char* out, size_t cap);
// Dekodieren (streng: Laenge Vielfaches von 4, '=' nur am Ende, keine fremden Zeichen). Liefert die Bytezahl
// oder -1 bei ungueltigem Text bzw. zu kleinem Puffer.
long base64_dekodieren(const char* in, size_t n, uint8_t* out, size_t cap);

}  // namespace bcon
