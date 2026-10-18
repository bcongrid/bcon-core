// bcon_core/zeit: Zeitstempel fuer millis()-Vergleiche (Apache-2.0).
// Muster im Code: "0 = nicht gesetzt", darum wurde ein Stempel mit "millis() | 1" gemerkt. Das liegt bei geradem
// millis() aber 1 ms IN DER ZUKUNFT: eine Pruefung "now - t > frist" in derselben Millisekunde ergibt -1, als
// uint32_t ueber 4 Milliarden - die Frist gilt sofort als abgelaufen. Gefunden 14.10.2026 an der WLAN-Probezeit
// (Rueckkehr mit Neustart direkt nach dem Start einer Probe ohne Verbindung) und am Rueckfall-Hotspot
// (bei Verbindungsverlust sofort an statt nach 10 min).
// stempel(t): nie 0 und nie spaeter als t - fuer t == 0 die Millisekunde davor.
#pragma once
#include <stdint.h>

namespace bcon {

inline uint32_t stempel(uint32_t t) { return t ? t : 0xFFFFFFFFu; }

}  // namespace bcon
