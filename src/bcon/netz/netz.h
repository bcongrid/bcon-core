// bcon_core/netz: Adressen einordnen (Apache-2.0), 15.10.2026. Portabel.
// Heimnetz-Pruefung fuer Web-Oberflaechen: Anmelden ueber Klartext-HTTP nur von hier.
#pragma once
#include <stdint.h>

namespace bcon {
namespace netz {

// a: IPv6-Adresse (IPv4 als ::ffff:a.b.c.d). Lokal sind: private IPv4 (10/8, 172.16/12, 192.168/16),
// link-lokale (169.254/16, fe80::/10), ULA (fc00::/7), Loopback, und globale IPv6 im selben /64 wie
// eine der eigenen Adressen (eigen, n Stueck) - so stehen Heimgeraete mit oeffentlicher IPv6 im LAN.
bool lokal(const uint8_t a[16], const uint8_t (*eigen)[16], int n);
void v4_abbilden(uint32_t v4_netz, uint8_t a[16]);  // v4 in Netzreihenfolge (wie in sockaddr_in) -> ::ffff:

}  // namespace netz
}  // namespace bcon
