// bcon_core/heap: Speicher-Allocator fuer mbedTLS (Apache-2.0). Herkunft: bcon-mbs src/tls_mem.*.
//
// Pflicht, sobald das Projekt die gemeinsame sdkconfig-Vorlage mit CONFIG_MBEDTLS_CUSTOM_MEM_ALLOC=y nutzt
// (alle C3-Projekte bauen gleich, damit sich die Projekte das Hybrid-Framework teilen). Alle mbedTLS-Nutzer
// laufen hierueber, auch die WPA-Anmeldung im WLAN. tls_mem_install() frueh in setup(), vor dem WLAN.
// Zaehler: aktueller und hoechster mbedTLS-Bedarf, niedrigster freier Heap seit dem Zuruecksetzen.
#pragma once
#include <stddef.h>

namespace bcon {

struct TlsMemStats {
  size_t current, peak, min_free, allocs;
};

void tls_mem_install();
void tls_mem_reset_stats();
TlsMemStats tls_mem_stats();

}  // namespace bcon
