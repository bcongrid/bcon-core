// bcon_core/daten/testlauf: b:con-weiter Testmodus (Tafel Nr. 27, Nutzerin 20.10.2026 "ja bauen", Apache-2.0).
// Ein Schalter fuer alle Geraete: Testlauf-Start bM (signiert vom Testleiter), LoRa-Pruefrahmen bL und ein gemeinsames
// Satzformat fuer die Aufzeichnung (CSV). Portabel, nativ getestet (test_testlauf). Abgestimmt mit Box und Relay.
//
// bM, 90 B:  'b' 'M' | 1 | kennung u32 LE | start u32 LE (Unix-s) | dauer_min u16 LE (0 = Stopp) | arten u8 |
//            region 6 B ASCII-Praefix (z. B. "DE1011", "DE10", mit 0 aufgefuellt; leer = alle) | ursprung 6 | sig 64
//   sig = BIP-340 mit dem Geraeteschluessel des Testleiters ueber SHA-256("BCM0" | Bytes 3..25). ursprung = erste 6 B
//   des Schluessels; der Empfaenger prueft gegen seine Liste zugelassener Testleiter.
//   Annahme: Region des Geraets beginnt mit dem Praefix; mit Uhr: start hoechstens 10 min alt und hoechstens 1 min
//   voraus, Ende = start + dauer; ohne Uhr (Box unterwegs): Ende = Empfang + dauer (monotone Uhr). Dauer hoechstens
//   12 h. Stopp (dauer 0) gilt fuer dieselbe kennung desselben Ursprungs. Jedes Geraet gibt jedes neue bM genau einmal
//   weiter (ESP-NOW beide Arten, LoRa Region-Kanal hop 2). Nostr: Art 34440 "Testlauf", ersetzbar mit d = kennung,
//   expiration = Auto-Aus, signiert von der Testleiterin (Relay).
// bL, 24 B:  'b' 'L' | 1 | kennung u32 | absender 6 | nr u16 | partner 6 | p_snr int8 (Viertel-dB) |
//            p_rssi int8 dBm (127 = keiner) | p_n u8 (gehoerte bL vom Partner seit Start, bleibt bei 255)
//   Region-Kanal hop 0, alle 60 s +- 10 s, nur bei Messart kArtLora; nur Funkbruecke und T-Beam.
// Messsatz (CSV je Gegenstelle und Weg, alle 5 s):
//   zeit_ms,mono_ms,start,kennung,geraet,gegen,weg,rx,erwartet,rssi,snr,p_rssi,p_quote,lat_e7,lon_e7
//   zeit_ms leer ohne Uhr (spaeter aus bZ bzw. Handy-Zeit nachrechenbar), mono_ms = Betriebszeit, start =
//   Einschalt-Nummer; weg n = ESP-NOW normal, l = LR, o = LoRa; geraet/gegen 12 hex; unbekannte Felder leer.
//   Abgabe ans Relay als CSV-Stuecke bis 2 KB beim Besuch (nur angemeldet und freigeschaltet).
// Testeintraege (Simulation im Testlauf): Name "Test <kennung hex>", Absicht info, rest_h 1, Text beginnt mit
//   "[T<kennung hex>]" (testeintrag_text), damit Relay und App sie erkennen und ausblenden.
#pragma once
#include <stddef.h>
#include <stdint.h>

namespace bcon {
namespace testlauf {

constexpr size_t kStartLen = 90;
constexpr size_t kLoraLen = 24;
constexpr size_t kRegionLen = 6;
constexpr uint8_t kArtFunktest = 1, kArtLora = 2, kArtSim = 4, kArtLog = 8;
constexpr uint32_t kAlterMaxS = 600;  // Start hoechstens 10 min alt
constexpr uint32_t kVorausMaxS = 60;
constexpr uint16_t kDauerMaxMin = 12 * 60;
constexpr int8_t kRssiKeiner = 127;
constexpr uint16_t kNostrArt = 34440;

struct Start {
  uint32_t kennung = 0;
  uint32_t start = 0;      // Unix-s (0 = ohne Uhr gestartet)
  uint16_t dauer_min = 0;  // 0 = Stopp
  uint8_t arten = 0;
  char region[kRegionLen + 1] = {};  // Praefix, "" = alle
  uint8_t ursprung[6] = {};
  uint8_t sig[64] = {};
};
size_t start_kodieren(const Start& s, uint8_t* out, size_t cap);
bool start_lesen(const uint8_t* p, size_t n, Start& s);
void start_nachricht(const Start& s, uint8_t hash[32]);
bool start_siegeln(const uint8_t sk[32], Start& s);  // setzt ursprung und sig
bool start_pruefen(const Start& s, const uint8_t pk[32]);

struct Lora {
  uint32_t kennung = 0;
  uint8_t absender[6] = {};
  uint16_t nr = 0;
  uint8_t partner[6] = {};
  int8_t p_snr4 = 0;
  int8_t p_rssi = kRssiKeiner;
  uint8_t p_n = 0;
};
size_t lora_kodieren(const Lora& l, uint8_t* out, size_t cap);
bool lora_lesen(const uint8_t* p, size_t n, Lora& l);

// Zustand eines Geraets: hoechstens ein laufender Testlauf; merkt sich gesehene bM fuer das einmalige Weitergeben.
class Testlauf {
 public:
  enum Ergebnis : uint8_t { kAbgelehnt = 0, kNeu = 1, kBekannt = 2 };
  // region: eigene Region (z. B. "DE1011") bzw. "" (dann gilt jeder Start); bekannt: Signatur mit einem zugelassenen
  // Testleiter-Schluessel geprueft (start_pruefen); jetzt_unix 0 = ohne Uhr; mono_ms = monotone Uhr des Geraets
  Ergebnis annehmen(const Start& s, bool bekannt, uint32_t jetzt_unix, uint64_t mono_ms, const char* region);
  bool aktiv(uint64_t mono_ms) const { return ende_mono_ && mono_ms < ende_mono_ && mono_ms >= beginn_mono_; }
  uint8_t arten(uint64_t mono_ms) const { return aktiv(mono_ms) ? s_.arten : 0; }
  uint32_t kennung() const { return s_.kennung; }
  uint64_t ende_mono() const { return ende_mono_; }
  const Start& start() const { return s_; }
  void stoppen() { ende_mono_ = 0; }

 private:
  struct Gesehen {
    uint8_t u[6];
    uint32_t kennung;
    uint16_t dauer;
  };
  static constexpr int kGesehen = 8;
  Gesehen g_[kGesehen] = {};
  int gn_ = 0;
  Start s_;
  uint64_t beginn_mono_ = 0, ende_mono_ = 0;
};

// Text eines Testeintrags: "[T<kennung hex>] <text>"
size_t testeintrag_text(uint32_t kennung, const char* text, char* out, size_t cap);
bool ist_testeintrag(const char* text, uint32_t* kennung = nullptr);

// Messsatz fuer die Aufzeichnung
struct Messsatz {
  uint64_t zeit_ms = 0;  // 0 = ohne Uhr (leer)
  uint64_t mono_ms = 0;
  uint32_t start = 0;    // Einschalt-Nummer
  uint32_t kennung = 0;
  uint8_t geraet[6] = {};
  uint8_t gegen[6] = {};
  char weg = 'n';                  // n, l, o
  int32_t rx = -1, erwartet = -1;  // -1 = leer
  int16_t rssi = kRssiKeiner, snr4 = kRssiKeiner, p_rssi = kRssiKeiner;
  int16_t p_quote = -1;  // 0..100, -1 = leer
  int32_t lat_e7 = 0, lon_e7 = 0;
  bool hat_ort = false;
};
const char* messsatz_kopf();  // ohne Zeilenende
size_t messsatz_csv(const Messsatz& m, char* out, size_t cap);  // mit '\n'; 0 = zu klein

}  // namespace testlauf
}  // namespace bcon
