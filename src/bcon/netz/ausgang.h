// bcon_core/ausgang: Ausgangsring je Verbindung (portabel, Apache-2.0), 18.10.2026.
// Fuer wss_server: senden() legt einen ganzen WebSocket-Rahmen ab (ganz oder gar nicht) und kehrt sofort zurueck;
// der Server-Task schreibt spaeter nicht blockierend weiter. So haelt eine haengende Verbindung (voller
// TCP-Sendepuffer, Wiederholung im schwachen WLAN) die anderen nicht mehr auf (gemessen am Relay-S3: 1,7-2,8 s).
// Kein eigener Speicher: den Puffer stellt der Aufrufer (z. B. PSRAM).
#pragma once
#include <stddef.h>
#include <stdint.h>
#include <string.h>

namespace bcon {

struct Ausgang {
  uint8_t* p = nullptr;
  size_t cap = 0;
  size_t kopf = 0;  // Leseposition
  size_t n = 0;     // belegte Bytes

  void init(uint8_t* puffer, size_t groesse) {
    p = puffer;
    cap = groesse;
    kopf = n = 0;
  }
  size_t frei() const { return cap - n; }
  bool leer() const { return n == 0; }

  // Mehrere Stuecke zusammen ablegen (z. B. Rahmenkopf + Inhalt): ganz oder gar nicht.
  bool ablegen(const uint8_t* a, size_t an, const uint8_t* b = nullptr, size_t bn = 0) {
    if (!p || an + bn > frei()) return false;
    stueck(a, an);
    stueck(b, bn);
    return true;
  }

  // Zusammenhaengender lesbarer Bereich ab der Leseposition (kann kuerzer als n sein, wenn der Ring umbricht).
  const uint8_t* lesbar(size_t& len) const {
    size_t bis_ende = cap - kopf;
    len = n < bis_ende ? n : bis_ende;
    return p + kopf;
  }

  void verbrauchen(size_t k) {
    if (k > n) k = n;
    kopf = (kopf + k) % (cap ? cap : 1);
    n -= k;
    if (!n) kopf = 0;  // leer: vorn anfangen, dann bleiben Rahmen moeglichst am Stueck
  }

 private:
  void stueck(const uint8_t* s, size_t l) {
    if (!l) return;
    size_t ende = (kopf + n) % cap;
    size_t erst = cap - ende < l ? cap - ende : l;
    memcpy(p + ende, s, erst);
    if (l > erst) memcpy(p, s + erst, l - erst);
    n += l;
  }
};

}  // namespace bcon
