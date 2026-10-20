// bcon_core/zeitdienst: "Nano-NTP" über ws/wss bzw. Nostr, mit signierter Antwort (Idee wie Roughtime).
//
// Frage (Gerät -> Zeitgeber):   nonce (8 B, Zufall) | t1
// Antwort (Zeitgeber -> Gerät): nonce | t1 | t2 | t3 | stufe | pk (32 B) | sig (64 B)
//   t1 = Sendezeit der Frage (Uhr des Geräts), t2 = Empfang, t3 = Antwort (Uhr des Zeitgebers), alles Unix-Millisekunden.
//   stufe = Abstand zur echten Uhr (0 = GPS/Internet-NTP selbst, 1 = davon geholt, ...), wie das NTP-"stratum".
//   sig = BIP-340 über SHA-256("BCZ1" | nonce | t1 | t2 | t3 | stufe) mit dem Geräteschlüssel des Zeitgebers.
// Gerät: Abweichung = ((t2 - t1) + (t3 - t4)) / 2, Laufzeit = (t4 - t1) - (t3 - t2), wie NTP.
// Mehrere Zeitgeber, nur zugelassene Schlüssel, Median, Ausreißer verwerfen; ohne mindestens kMinQuellen gültige
// Antworten wird die Uhr nicht gestellt.
// Herkunft: Spike bcon-mbs tools/spike_zeit (04bcba9, Test 12/12), nach bcon-core 20.10.2026 (KONZEPT_Pinnwand_gemeinsam
// §13). Transport: Frage/Antwort binaer (kFrage/kAntwort), z. B. im Relay als ws-Text ["BCZ", <hex>].
#pragma once
#include <stddef.h>
#include <stdint.h>

namespace bcon {
namespace zeit {

constexpr size_t kFrage = 8 + 8;  // nonce | t1
constexpr size_t kAntwort = 8 + 8 + 8 + 8 + 1 + 32 + 64;  // 129 B binär
constexpr uint8_t kStufeMax = 8;          // schlechtere Zeitgeber werden nicht genommen
constexpr int64_t kLaufzeitMax = 2000;    // ms: längere Wege sind zu ungenau
constexpr size_t kMinQuellen = 3;
constexpr int64_t kAusreisser = 1000;     // ms Abstand zum Median

struct Frage {
  uint8_t nonce[8];
  int64_t t1;
};

struct Antwort {
  uint8_t nonce[8];
  int64_t t1, t2, t3;
  uint8_t stufe;
  uint8_t pk[32];
  uint8_t sig[64];
};

// Zeitgeber: Antwort bauen und signieren (sk = Geräteschlüssel). t2/t3 aus seiner Uhr.
bool antworten(const Frage& f, int64_t t2, int64_t t3, uint8_t stufe, const uint8_t sk[32], Antwort& a);

// Binärform (für ESP-NOW/ws-Binärrahmen)
void frage_kodieren(const Frage& f, uint8_t out[kFrage]);
bool frage_dekodieren(const uint8_t* p, size_t n, Frage& f);
void kodieren(const Antwort& a, uint8_t out[kAntwort]);
bool dekodieren(const uint8_t* p, size_t n, Antwort& a);

struct Probe {
  int64_t abweichung;  // ms, so viel geht die eigene Uhr nach (+) bzw. vor (-)
  int64_t laufzeit;    // ms Hin + Rück
  uint8_t stufe;
};

// Antwort prüfen: Nonce/t1 passen zur Frage, Schlüssel zugelassen, Signatur gültig, Stufe und Laufzeit ok.
// t4 = Empfangszeit (Uhr des Geräts). 0 = ok, sonst Fehlercode (Text in fehler).
int pruefen(const Frage& f, const Antwort& a, int64_t t4, const uint8_t (*zugelassen)[32], size_t n_zug, Probe& p,
            char* fehler, size_t cap);

// Aus gültigen Proben (je Zeitgeber eine) die Abweichung bestimmen. false = zu wenige übereinstimmende Quellen.
// stufe_out = beste Stufe + 1 (eigene Stufe als künftiger Zeitgeber).
bool auswerten(const Probe* p, size_t n, int64_t& abweichung_out, uint8_t& stufe_out, size_t* genutzt = nullptr);

}  // namespace zeit
}  // namespace bcon
