// bcon_core/tls_psram (aus Relay und Funknoten zusammengefuehrt, K9 "ein Kern" 19.10.2026): mbedTLS-Speicher ab
// 1 KB in den PSRAM, nur mit -DTLS_PSRAM (S3 mit PSRAM). Das fertige ESP32-Framework ruft
// esp_mbedtls_mem_calloc/free (CONFIG_MBEDTLS_INTERNAL_MEM_ALLOC); diese Definitionen ersetzen die aus der
// Bibliothek, ohne Hybrid-Build. Eigene C-Datei, weil die Framework-Kopfdatei esp_mem.h die Funktionen ohne
// extern "C" deklariert (Konflikt in C++).
#ifdef TLS_PSRAM
#include <esp_heap_caps.h>
#include <stddef.h>

void* esp_mbedtls_mem_calloc(size_t n, size_t size) {
  if (n * size >= 1024) {
    void* p = heap_caps_calloc(n, size, MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
    if (p) return p;
  }
  return heap_caps_calloc(n, size, MALLOC_CAP_INTERNAL | MALLOC_CAP_8BIT);
}

void esp_mbedtls_mem_free(void* p) { heap_caps_free(p); }
#endif
