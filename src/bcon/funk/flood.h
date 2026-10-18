// bcon_core/espnow/flood: gesteuertes Fluten ohne Zielwissen (Apache-2.0).
// Wissen aus der b:con-box (v1.9.40, im Feld seit 09.06.2026): Relay-Puffer 8, Jitter 50-200 ms,
// Gegenzaehl-Unterdrueckung K = 2 ("ab K gehoerten Duplikaten Relay sparen", Stadt dicht / Land duenn), TTL 7.
//
// Formatneutral: Das Projekt erkennt einen Rahmen (Ursprung, Nummer, Hops) und baut die Weiterleitungs-
// Bytes selbst (z. B. mit Hops + 1). Flood entscheidet, ob, wann und ob doch nicht weitergeleitet wird:
//   - neu und hops < ttl und Filter (Routing des Projekts) sagt ja  -> mit Zufallsverzoegerung einplanen
//   - Duplikat, waehrend die eigene Weiterleitung noch wartet         -> zaehlen, ab K verwerfen
//   - Duplikat sonst                                                   -> ignorieren
// Dedup ueber (Ursprung, Nummer) mit einer FpTable (RAM-Ring, neueste zuerst).
// Kein Heap im Normalpfad (Puffer einmal in begin()), kein delay, kein Arduino: native testbar.
#pragma once
#include <stddef.h>
#include <stdint.h>

#include "../daten/store.h"  // FpTable

namespace bcon {

struct FloodParams {
  uint8_t ttl = 7;               // weiterleiten, solange hops < ttl (hops = bisherige Weiterleitungen)
  uint16_t jitter_min_ms = 50;   // Zufallsverzoegerung vor dem Weiterleiten
  uint16_t jitter_max_ms = 200;
  uint8_t dup_k = 2;             // so viele gehoerte Duplikate unterdruecken die eigene Weiterleitung (0 = nie)
  // Option (18.10.2026, Standard aus, bestehende Nutzer unveraendert): Wartezeit nach Empfangsstaerke statt reinem
  // Zufall (Prinzip wie Meshtastic, nachgebaut): schwacher Empfang (weit weg) wartet kurz, starker (nah) lange.
  // So leitet der Weiteste zuerst weiter, die Nahen hoeren ihn und sparen (dup_k). Braucht FloodMsg::rssi.
  bool rssi_staffel = false;
  int8_t rssi_stark = -40;    // ab hier (und staerker) volle Wartezeit jitter_max_ms
  int8_t rssi_schwach = -90;  // bis hier (und schwaecher) minimale Wartezeit jitter_min_ms
  int8_t rssi_schwelle = 0;   // 0 = aus; sonst: staerker als dieser Wert empfangen -> gar nicht weiterleiten
};

struct FloodStats {
  uint32_t received = 0;    // on_receive gesamt
  uint32_t fresh = 0;       // davon neu (an die Anwendung)
  uint32_t duplicates = 0;  // davon Duplikate
  uint32_t scheduled = 0;   // zur Weiterleitung eingeplant
  uint32_t relayed = 0;     // tatsaechlich gesendet
  uint32_t suppressed = 0;  // wegen K Duplikaten verworfen
  uint32_t filtered = 0;    // Filter (Routing) sagte nein
  uint32_t ttl_end = 0;     // hops >= ttl
  uint32_t nah = 0;         // wegen rssi_schwelle nicht weitergeleitet (Absender ganz nah)
  uint32_t full = 0;        // Relay-Puffer voll
};

// Was das Projekt ueber einen empfangenen Rahmen weiss (fuer den Filter).
struct FloodMsg {
  uint32_t origin;  // Ursprung (z. B. Hash der Absender-ID)
  uint32_t seq;     // Nummer beim Ursprung (0 = keine; dann Hash des Inhalts verwenden)
  uint8_t hops;
  const uint8_t* data;  // empfangene Bytes (nur waehrend des Aufrufs gueltig)
  size_t len;
  int8_t rssi = 0;      // Empfangsstaerke in dBm, 0 = unbekannt (dann wie ohne Option)
};

class Flood {
 public:
  using SendFn = void (*)(const uint8_t* data, size_t len, void* ctx);
  using FilterFn = bool (*)(const FloodMsg& m, void* ctx);  // true = weiterleiten (Routing des Projekts)
  using RandFn = uint32_t (*)();

  ~Flood();
  // slots: Relay-Puffer (Box 8), max_frame: groesster Rahmen (ESP-NOW 250), dedup: Eintraege der FpTable.
  bool begin(size_t slots, size_t max_frame, size_t dedup, const FloodParams& p, SendFn send, void* ctx,
             RandFn rnd = nullptr);
  void set_params(const FloodParams& p) { p_ = p; }
  const FloodParams& params() const { return p_; }
  void set_filter(FilterFn f, void* ctx) { filter_ = f, filter_ctx_ = ctx; }

  enum Result : uint8_t { kFresh, kDuplicate };
  // Empfangenen Rahmen melden. relay/relay_len: Bytes fuer die Weiterleitung (vom Projekt gebaut, z. B. mit
  // hops + 1); nullptr = nicht weiterleiten. kFresh: an die Anwendung geben.
  Result on_receive(const FloodMsg& m, const uint8_t* relay, size_t relay_len, uint32_t now_ms);
  // Eigenen Rahmen merken (eigene Sendung soll als Echo nicht noch einmal ankommen und weitergeleitet werden).
  void note_own(uint32_t origin, uint32_t seq);
  bool seen(uint32_t origin, uint32_t seq) const;
  void loop(uint32_t now_ms);  // faellige Weiterleitungen senden (nicht blockierend)

  size_t pending() const;
  const FloodStats& stats() const { return st_; }
  void reset_stats() { st_ = FloodStats(); }
  static uint32_t key(uint32_t origin, uint32_t seq);  // Dedup-Hash (nie 0)

 private:
  struct Slot {
    uint32_t origin, seq, send_at;
    uint16_t len;
    uint8_t dups;
    bool used;
  };
  Slot* slots_ = nullptr;
  uint8_t* buf_ = nullptr;
  size_t nslots_ = 0, max_frame_ = 0;
  FpTable fp_;
  FloodParams p_;
  FloodStats st_;
  SendFn send_ = nullptr;
  void* ctx_ = nullptr;
  FilterFn filter_ = nullptr;
  void* filter_ctx_ = nullptr;
  RandFn rnd_ = nullptr;
};

}  // namespace bcon
