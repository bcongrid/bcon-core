// bcon_core/krypto/schluessel (03.12.2026): Geraeteschluessel (secp256k1, Nostr/BIP-340) erzeugen und pruefen.
// Bisher erzeugte jedes Geraet seinen Schluessel selbst (Tafel Nr. 28: "Zufall", "Schwachschluessel-Pruefung").
// Hier gemeinsam: gueltiger Bereich (0 < sk < n) und eine Plausibilitaetspruefung gegen einen kaputten
// Zufallsgenerator (lauter gleiche Bytes, Wiederholmuster, zu wenig verschiedene Werte). Die Pruefung ersetzt keine
// gute Zufallsquelle, sie faengt nur grobe Fehler ab (Fehlalarm bei echtem Zufall: Schranke etwa 2^-51; dann
// wird einfach neu gezogen).
//
// Zufall auf dem ESP32: esp_fill_random ERST NACH dem Start von WLAN/Funk (vorher nur Pseudozufall aus dem Bootloader).
// Ablegen (NVS, cfg-Partition …) und Sichern (nsec, siehe nostr/nip19) bleiben Sache des Geraets.
#pragma once
#include <stddef.h>
#include <stdint.h>

namespace bcon {

// true, wenn sk ein gueltiger und plausibler privater Schluessel ist.
bool schluessel_gueltig(const uint8_t sk[32]);

// Neuen Schluessel erzeugen: zufall(puffer, n) fuellt Zufallsbytes. Bis zu 8 Versuche, sonst false (Zufallsquelle
// kaputt – nicht still weitermachen!). pk (x-only, 32 B) darf nullptr sein.
bool schluessel_erzeugen(void (*zufall)(uint8_t* p, size_t n), uint8_t sk[32], uint8_t* pk);

// x-only-Schluessel (32 B) zu sk; false bei ungueltigem sk.
bool schluessel_oeffentlich(const uint8_t sk[32], uint8_t pk[32]);

}  // namespace bcon
