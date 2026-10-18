#include "tls_mem.h"

#ifdef ESP_PLATFORM
#include <sdkconfig.h>
#endif

#if defined(ESP_PLATFORM) && defined(CONFIG_MBEDTLS_CUSTOM_MEM_ALLOC)
#include <esp_heap_caps.h>
#include <mbedtls/platform.h>
#include <stdint.h>

namespace {
volatile size_t g_cur = 0, g_peak = 0, g_min_free = SIZE_MAX, g_count = 0;
constexpr uint32_t kCaps = MALLOC_CAP_INTERNAL | MALLOC_CAP_8BIT;
}  // namespace

extern "C" void* esp_mbedtls_mem_calloc(size_t n, size_t size) {
  void* p = heap_caps_calloc(n, size, kCaps);
  if (p) {
    g_cur += heap_caps_get_allocated_size(p);
    if (g_cur > g_peak) g_peak = g_cur;
    g_count = g_count + 1;
  }
  size_t f = heap_caps_get_free_size(kCaps);
  if (f < g_min_free) g_min_free = f;
  return p;
}

extern "C" void esp_mbedtls_mem_free(void* p) {
  if (!p) return;
  size_t s = heap_caps_get_allocated_size(p);
  g_cur = g_cur >= s ? g_cur - s : 0;
  heap_caps_free(p);
}

namespace bcon {
void tls_mem_install() { mbedtls_platform_set_calloc_free(esp_mbedtls_mem_calloc, esp_mbedtls_mem_free); }
void tls_mem_reset_stats() {
  g_peak = g_cur;
  g_min_free = heap_caps_get_free_size(kCaps);
  g_count = 0;
}
TlsMemStats tls_mem_stats() { return {g_cur, g_peak, g_min_free, g_count}; }
}  // namespace bcon

#else  // PC oder ohne eigenen Allocator: leer

namespace bcon {
void tls_mem_install() {}
void tls_mem_reset_stats() {}
TlsMemStats tls_mem_stats() { return {0, 0, 0, 0}; }
}  // namespace bcon

#endif
