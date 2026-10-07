#include "systime.h"

#include <stdio.h>
#include <stdlib.h>
#include <sys/time.h>

namespace bcon {

const char* const kTzDe = "CET-1CEST,M3.5.0,M10.5.0/3";

namespace {
constexpr time_t kMinValid = 1704067200;  // 2024-01-01T00:00:00Z
TimeSource g_src = kTimeNone;
}  // namespace

void time_tz_de() {
  setenv("TZ", kTzDe, 1);
  tzset();
}

bool time_valid() { return time(nullptr) >= kMinValid; }

bool time_set_unix(uint32_t unix_s, TimeSource src) {
  if (static_cast<time_t>(unix_s) < kMinValid) return false;
  timeval tv = {static_cast<time_t>(unix_s), 0};
  if (settimeofday(&tv, nullptr) != 0) return false;
  g_src = src;
  return true;
}

TimeSource time_source() {
  if (g_src == kTimeNone && time_valid()) return kTimeNtp;  // NTP setzt die Uhr ohne uns
  return g_src;
}

const char* time_source_name(TimeSource s) {
  static const char* n[] = {"keine", "ntp", "hub", "modem", "browser", "mesh", "partner", "manuell"};
  return s <= kTimeManual ? n[s] : "?";
}

uint32_t time_at_ms(uint32_t stamp_ms, uint32_t now_ms, uint32_t now_unix) {
  if (static_cast<time_t>(now_unix) < kMinValid) return 0;
  uint32_t age_s = (now_ms - stamp_ms) / 1000;  // Ueberlauf-fest (unsigned)
  return now_unix > age_s ? now_unix - age_s : 0;
}

size_t time_fmt_hhmm(uint32_t stamp_ms, uint32_t now_ms, char* out, size_t cap) {
  if (!cap) return 0;
  uint32_t t = time_at_ms(stamp_ms, now_ms, static_cast<uint32_t>(time(nullptr)));
  if (t) {
    time_t tt = t;
    struct tm lt;
    localtime_r(&tt, &lt);
    return strftime(out, cap, "%H:%M", &lt);
  }
  int n = snprintf(out, cap, "%lum", static_cast<unsigned long>((now_ms - stamp_ms) / 60000));
  return n < 0 ? 0 : (static_cast<size_t>(n) < cap ? n : cap - 1);
}

}  // namespace bcon
