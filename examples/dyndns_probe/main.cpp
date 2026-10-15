// Beispiel/Bauprobe bcon/dyndns (15.10.2026): baut fuer C3, S3, C6 und den klassischen ESP32 gleich.
// Zeigt die Einbindung: Zugang aus den eigenen Einstellungen liefern, start(), Stand ausgeben.
// Ohne eingetragenen Zugang meldet der Baustein nichts (zugang() liefert false).
#include <Arduino.h>
#include <WiFi.h>

#include "bcon/dyndns.h"

namespace {
bool zugang(void*, bcon::dyndns::Zugang& z) {
  // Im echten Projekt aus den Einstellungen (z. B. bcon_cfg). Hier: kein Dienst eingerichtet.
  (void)z;
  return false;
}
void meldung(void*, bcon::dyndns::Ergebnis e, const bcon::dyndns::Adressen& a) {
  Serial.printf("[dyndns] %s (v4 %s, v6 %s)\n", bcon::dyndns::text(e), a.v4, a.v6);
}
}  // namespace

void setup() {
  Serial.begin(115200);
  bcon::dyndns::Konfig k;
  k.zugang = zugang;
  k.meldung = meldung;
  bcon::dyndns::start(k);
}

void loop() {
  static uint32_t t = 0;
  if (millis() - t > 60000) {
    t = millis();
    bcon::dyndns::Stand s = bcon::dyndns::stand();
    Serial.printf("[dyndns] an %d, letztes %s, gestoppt %d\n", s.an, bcon::dyndns::text(s.letztes), s.gestoppt);
  }
  delay(100);
}
