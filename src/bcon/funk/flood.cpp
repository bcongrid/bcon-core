#include "flood.h"

#include <stdlib.h>
#include <string.h>

#ifdef ESP_PLATFORM
#include <esp_random.h>
#endif

namespace bcon {

namespace {
uint32_t default_rand() {
#ifdef ESP_PLATFORM
  return esp_random();
#else
  return static_cast<uint32_t>(rand());
#endif
}
struct SeqArg {
  uint32_t seq;
};
bool same_seq(uint32_t ref, void* arg) { return ref == static_cast<SeqArg*>(arg)->seq; }
}  // namespace

Flood::~Flood() {
  free(slots_);
  free(buf_);
}

uint32_t Flood::key(uint32_t origin, uint32_t seq) {
  // FNV-1a ueber 8 Byte
  uint32_t h = 2166136261u;
  uint32_t v[2] = {origin, seq};
  const uint8_t* b = reinterpret_cast<const uint8_t*>(v);
  for (int i = 0; i < 8; ++i) h = (h ^ b[i]) * 16777619u;
  return h ? h : 1;
}

bool Flood::begin(size_t slots, size_t max_frame, size_t dedup, const FloodParams& p, SendFn send, void* ctx,
                  RandFn rnd) {
  free(slots_);
  free(buf_);
  slots_ = static_cast<Slot*>(calloc(slots, sizeof(Slot)));
  buf_ = static_cast<uint8_t*>(malloc(slots * max_frame));
  if (!slots_ || !buf_ || !fp_.begin(dedup)) return false;
  nslots_ = slots;
  max_frame_ = max_frame;
  p_ = p;
  send_ = send;
  ctx_ = ctx;
  rnd_ = rnd ? rnd : default_rand;
  st_ = FloodStats();
  return true;
}

bool Flood::seen(uint32_t origin, uint32_t seq) const {
  SeqArg a{seq};
  return fp_.find(key(origin, seq), same_seq, &a);
}

void Flood::note_own(uint32_t origin, uint32_t seq) {
  if (!seen(origin, seq)) fp_.add(key(origin, seq), seq);
}

Flood::Result Flood::on_receive(const FloodMsg& m, const uint8_t* relay, size_t relay_len, uint32_t now_ms) {
  ++st_.received;
  if (seen(m.origin, m.seq)) {
    ++st_.duplicates;
    // Gegenzaehl-Unterdrueckung: wartet unsere Weiterleitung noch, zaehlt jedes gehoerte Duplikat.
    for (size_t i = 0; i < nslots_; ++i) {
      Slot& s = slots_[i];
      if (s.used && s.origin == m.origin && s.seq == m.seq) {
        if (p_.dup_k && ++s.dups >= p_.dup_k) {
          s.used = false;
          ++st_.suppressed;
        }
        break;
      }
    }
    return kDuplicate;
  }
  fp_.add(key(m.origin, m.seq), m.seq);
  ++st_.fresh;
  if (!relay || !relay_len) return kFresh;
  if (m.hops >= p_.ttl) {
    ++st_.ttl_end;
    return kFresh;
  }
  if (filter_ && !filter_(m, filter_ctx_)) {
    ++st_.filtered;
    return kFresh;
  }
  if (p_.rssi_schwelle && m.rssi && m.rssi > p_.rssi_schwelle) {
    ++st_.nah;
    return kFresh;
  }
  if (relay_len > max_frame_) relay_len = max_frame_;
  for (size_t i = 0; i < nslots_; ++i) {
    Slot& s = slots_[i];
    if (s.used) continue;
    uint32_t span = p_.jitter_max_ms > p_.jitter_min_ms ? p_.jitter_max_ms - p_.jitter_min_ms : 0;
    uint32_t warte = span ? rnd_() % (span + 1) : 0;
    if (p_.rssi_staffel && m.rssi && p_.rssi_stark > p_.rssi_schwach) {
      // Anteil 0 (schwach/weit) .. 1 (stark/nah) der Spanne, dazu Zufall bis 1/8 der Spanne gegen Gleichstand
      int32_t r = m.rssi < p_.rssi_schwach ? p_.rssi_schwach : (m.rssi > p_.rssi_stark ? p_.rssi_stark : m.rssi);
      uint32_t teil = (uint32_t)(r - p_.rssi_schwach) * span / (uint32_t)(p_.rssi_stark - p_.rssi_schwach);
      uint32_t streu = span / 8;
      warte = teil + (streu ? rnd_() % (streu + 1) : 0);
      if (warte > span) warte = span;
    }
    s = {m.origin, m.seq, now_ms + p_.jitter_min_ms + warte, static_cast<uint16_t>(relay_len), 0, true};
    memcpy(buf_ + i * max_frame_, relay, relay_len);
    ++st_.scheduled;
    return kFresh;
  }
  ++st_.full;
  return kFresh;
}

void Flood::loop(uint32_t now_ms) {
  for (size_t i = 0; i < nslots_; ++i) {
    Slot& s = slots_[i];
    if (!s.used || static_cast<int32_t>(now_ms - s.send_at) < 0) continue;
    s.used = false;
    ++st_.relayed;
    if (send_) send_(buf_ + i * max_frame_, s.len, ctx_);
  }
}

size_t Flood::pending() const {
  size_t n = 0;
  for (size_t i = 0; i < nslots_; ++i) n += slots_[i].used;
  return n;
}

}  // namespace bcon
