#include "heapwatch.h"

#ifdef ESP_PLATFORM
#include <Arduino.h>
#include <esp_attr.h>
#include <esp_heap_caps.h>
#include <freertos/FreeRTOS.h>
#include <string.h>

namespace bcon {

namespace {

constexpr uint32_t kMagic = 0x48574332;  // "HWC2" (Kern), mbs schrieb "HWC1"
constexpr size_t kEntries = 128;

struct Entry {
  uint32_t t;     // Sekunden seit Start
  uint32_t a;
  uint16_t b;     // Bloecke in 16 B bzw. Anzahl/Bits je nach Art
  uint8_t kind;
  uint8_t ctx;    // Bit 0-5 Kontext, Bit 6 Projektmerkmal, Bit 7 Webanfrage aktiv
};

struct Ring {
  uint32_t magic;
  uint32_t head, count, boots;
  Entry e[kEntries];
};

RTC_NOINIT_ATTR Ring g;
portMUX_TYPE g_mux = portMUX_INITIALIZER_UNLOCKED;
volatile uint8_t g_ctx = 0;
volatile bool g_bit6 = false;
volatile int g_web = 0;
uint32_t g_logged_min = 0, g_snap_s = 0, g_pic_free = 0;
uint8_t g_variant = 0;
const char* const* g_names = nullptr;
uint8_t g_nnames = 0;
void (*g_on_min)(uint32_t) = nullptr;
constexpr uint32_t kCaps = MALLOC_CAP_INTERNAL | MALLOC_CAP_8BIT;

uint8_t flags() { return (g_ctx & 0x3f) | (g_bit6 ? 0x40 : 0) | (g_web > 0 ? 0x80 : 0); }

void add_raw(uint8_t kind, uint32_t a, uint32_t b) {
  portENTER_CRITICAL_SAFE(&g_mux);
  Entry& x = g.e[g.head];
  x.t = static_cast<uint32_t>(millis() / 1000);
  x.a = a;
  x.b = static_cast<uint16_t>(b > 0xffff ? 0xffff : b);
  x.kind = kind;
  x.ctx = flags();
  g.head = (g.head + 1) % kEntries;
  if (g.count < kEntries) ++g.count;
  portEXIT_CRITICAL_SAFE(&g_mux);
}

// Wird vom Heap gerufen, wenn eine Anforderung scheitert (beliebiger Task, kein ISR). Gleiche Groesse in
// derselben Sekunde wird nur gezaehlt, damit Schuebe von WLAN-Fehlschlaegen den Ring nicht fuellen.
uint32_t g_fail_size = 0, g_fail_t = 0, g_fail_n = 0;
void on_alloc_failed(size_t size, uint32_t, const char*) {
  uint32_t t = millis() / 1000;
  portENTER_CRITICAL_SAFE(&g_mux);
  bool same = g.count && g_fail_size == size && t - g_fail_t <= 1 &&
              g.e[(g.head + kEntries - 1) % kEntries].kind == kHkFail;
  if (same) {
    Entry& x = g.e[(g.head + kEntries - 1) % kEntries];
    x.b = static_cast<uint16_t>(++g_fail_n);
    g_fail_t = t;
  }
  portEXIT_CRITICAL_SAFE(&g_mux);
  if (same) return;
  g_fail_size = size;
  g_fail_t = t;
  g_fail_n = 1;
  add_raw(kHkFail, size, 1);
}

// Belegungsbild: belegte Bloecke nach Groesse zaehlen (ohne Heap: feste Tabelle auf dem Stack).
struct SizeCount {
  uint16_t size, n;
};
constexpr int kSizes = 64;
struct Pic {
  SizeCount c[kSizes];
  int used;
  uint32_t blocks, other_n, other_bytes;
};
bool walk_cb(walker_heap_into_t, walker_block_info_t b, void* u) {
  if (!b.used) return true;
  Pic& p = *static_cast<Pic*>(u);
  ++p.blocks;
  uint16_t sz = static_cast<uint16_t>(b.size > 0xffff ? 0xffff : b.size);
  for (int i = 0; i < p.used; ++i)
    if (p.c[i].size == sz) return ++p.c[i].n, true;
  if (p.used < kSizes) {
    p.c[p.used++] = {sz, 1};
  } else {
    ++p.other_n;
    p.other_bytes += b.size;
  }
  return true;
}

const char* ctx_name(uint8_t c) {
  c &= 0x3f;
  if (c == 0) return "idle";
  return c < g_nnames && g_names[c] ? g_names[c] : "?";
}

const char* kind_name(uint8_t k) {
  switch (k) {
    case kHkBoot: return "start";
    case kHkMin: return "minimum";
    case kHkFail: return "FEHLGESCHLAGEN";
    case kHkSession: return "sitzung";
    case kHkSnap: return "stunde";
    case kHkTls: return "davon-tls";
    case kHkPic: return "BILD";
    case kHkBlk: return "bloecke";
    default: return "?";
  }
}

}  // namespace

void heapwatch_names(const char* const* ctx_names, uint8_t n) {
  g_names = ctx_names;
  g_nnames = n;
}

void heapwatch_begin(uint32_t reset_reason) {
  if (g.magic != kMagic || g.head >= kEntries || g.count > kEntries) {
    memset(&g, 0, sizeof g);
    g.magic = kMagic;
  }
  ++g.boots;
  add_raw(kHkBoot, reset_reason, g.boots);
  heap_caps_register_failed_alloc_callback(on_alloc_failed);
  g_logged_min = heap_caps_get_minimum_free_size(kCaps);
}

void heapwatch_ctx(uint8_t c) {
  heapwatch_loop();  // ein Minimum der bisherigen Phase zuerst dieser zuordnen
  g_ctx = c;
}

void heapwatch_web(bool begin) {
  portENTER_CRITICAL_SAFE(&g_mux);
  g_web += begin ? 1 : -1;
  if (g_web < 0) g_web = 0;
  portEXIT_CRITICAL_SAFE(&g_mux);
}

void heapwatch_bit6(bool on) { g_bit6 = on; }

void heapwatch_on_min(void (*cb)(uint32_t)) { g_on_min = cb; }

void heapwatch_loop() {
  // Neues Minimum: der Heap fuehrt es selbst (auch fuer andere Tasks); zugeordnet wird es dem, was gerade
  // laeuft. Erst ab 512 Byte unter dem zuletzt protokollierten, damit der Ring nicht vollaeuft.
  uint32_t m = heap_caps_get_minimum_free_size(kCaps);
  if (m + 512 < g_logged_min) {
    g_logged_min = m;
    add_raw(kHkMin, m, heap_caps_get_largest_free_block(kCaps) / 16);
    if (g_on_min) g_on_min(m);
  }
  uint32_t s = millis() / 1000;
  if (s - g_snap_s >= 3600) {
    g_snap_s = s;
    add_raw(kHkSnap, heap_caps_get_free_size(kCaps), heap_caps_get_largest_free_block(kCaps) / 16);
  }
}

void heapwatch_pressure() {
  uint32_t f = heap_caps_get_free_size(kCaps);
  if (f >= 20000 || (g_pic_free && f + 3000 > g_pic_free)) return;
  g_pic_free = f;
  Pic p;
  memset(&p, 0, sizeof p);
  heap_caps_walk(kCaps, walk_cb, &p);
  add_raw(kHkPic, f, p.blocks);
  for (int k = 0; k < 8; ++k) {  // die 8 groessten Posten (Groesse x Anzahl)
    int best = -1;
    for (int i = 0; i < p.used; ++i)
      if (p.c[i].n && (best < 0 || uint32_t(p.c[i].size) * p.c[i].n > uint32_t(p.c[best].size) * p.c[best].n))
        best = i;
    if (best < 0) break;
    add_raw(kHkBlk, p.c[best].size, p.c[best].n);
    p.c[best].n = 0;
  }
  if (p.other_n) add_raw(kHkBlk, p.other_bytes, p.other_n | 0x8000);
}

void heapwatch_pressure_reset() { g_pic_free = 0; }

void heapwatch_add(uint8_t kind, uint32_t a, uint32_t b) { add_raw(kind, a, b); }

void heapwatch_variant(uint8_t v) { g_variant = v; }

uint32_t heapwatch_boots() { return g.boots; }

void heapwatch_clear() {
  portENTER_CRITICAL_SAFE(&g_mux);
  g.head = g.count = 0;
  portEXIT_CRITICAL_SAFE(&g_mux);
  g_logged_min = heap_caps_get_minimum_free_size(kCaps);
}

void heapwatch_json(String& o) {
  o += "{\"boots\":" + String(g.boots) + ",\"now_s\":" + String(millis() / 1000);
  o += ",\"free\":" + String(heap_caps_get_free_size(kCaps)) +
       ",\"min\":" + String(heap_caps_get_minimum_free_size(kCaps));
  o += ",\"block\":" + String(heap_caps_get_largest_free_block(kCaps));
  o += ",\"variant\":" + String(g_variant) + ",\"e\":[";
  for (uint32_t i = 0; i < g.count; ++i) {
    const Entry& x = g.e[(g.head + kEntries - g.count + i) % kEntries];
    if (i) o += ',';
    o += "[" + String(x.t) + ",\"" + kind_name(x.kind) + "\"," + String(x.a) + ",";
    bool raw_b = x.kind == kHkPic || x.kind == kHkBlk || x.kind == kHkFail || x.kind == kHkBoot ||
                 x.kind == kHkSession;
    o += String(raw_b ? x.b : x.b * 16);
    o += ",\"" + String(ctx_name(x.ctx)) + (x.ctx & 0x40 ? "+b6" : "") + (x.ctx & 0x80 ? "+web" : "") + "\"]";
  }
  o += "]}";
}

void heapwatch_print() {
  String o;
  heapwatch_json(o);
  Serial.println(o);
}

}  // namespace bcon

#else  // PC: leer

namespace bcon {
void heapwatch_names(const char* const*, uint8_t) {}
void heapwatch_begin(uint32_t) {}
void heapwatch_ctx(uint8_t) {}
void heapwatch_web(bool) {}
void heapwatch_bit6(bool) {}
void heapwatch_loop() {}
void heapwatch_on_min(void (*)(uint32_t)) {}
void heapwatch_pressure() {}
void heapwatch_pressure_reset() {}
void heapwatch_add(uint8_t, uint32_t, uint32_t) {}
void heapwatch_variant(uint8_t) {}
void heapwatch_clear() {}
uint32_t heapwatch_boots() { return 0; }
}  // namespace bcon

#endif
