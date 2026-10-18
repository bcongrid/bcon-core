// bcon_core/heap: Heap-Waechter mit kleinem Protokoll im RTC-Speicher (Apache-2.0).
// Herkunft: bcon-mbs src/heapwatch.* (Analyse des Heap-Problems bei wss://, 06.10.2026), projektneutral gemacht.
//
// Kostet keinen Heap, uebersteht Absturz und Neustart (RTC_NOINIT). Ausgelesen wird erst nach dem Test
// (JSON fuer eine Webroute, Konsole), damit die Messung nicht durch Zugriffe von aussen verfaelscht wird.
//
// Eintraege: Start, neues Heap-Minimum (mit dem Kontext, der gerade laeuft), fehlgeschlagene
// Speicheranforderung (Groesse), stuendlicher Schnappschuss, Belegungsbild bei knappem Heap, dazu
// projekteigene Eintraege (Sitzung, TLS) ueber heapwatch_add().
// Nur auf dem Geraet (ESP_PLATFORM); am PC sind alle Aufrufe leer.
#pragma once
#include <stddef.h>
#include <stdint.h>

#ifdef ARDUINO
#include <WString.h>
#endif

namespace bcon {

enum HeapKind : uint8_t {
  kHkBoot = 1,     // a = Reset-Grund, b = Startzaehler
  kHkMin = 2,      // a = neues Minimum, b = groesster freier Block
  kHkFail = 3,     // a = angeforderte Groesse, b = Anzahl in derselben Sekunde
  kHkSession = 4,  // projekteigen: a = Minimum der Sitzung, b = Bits (siehe Projekt)
  kHkSnap = 5,     // stuendlich: a = frei, b = groesster Block
  kHkTls = 6,      // projekteigen: a = TLS aktuell, b = TLS-Spitze
  kHkPic = 7,      // Belegungsbild: a = frei, b = belegte Bloecke, danach bis zu 8 kHkBlk
  kHkBlk = 8,      // a = Blockgroesse, b = Anzahl
};

// Kontext der Hauptschleife (6 Bit, 0 = idle). Die Namen gibt das Projekt vor (Index = Kontext).
void heapwatch_names(const char* const* ctx_names, uint8_t n);
void heapwatch_begin(uint32_t reset_reason);
void heapwatch_ctx(uint8_t c);         // Hauptschleife: was laeuft gerade
void heapwatch_web(bool begin);        // Webanfrage beginnt/endet (AsyncTCP-Task), Bit 7
void heapwatch_bit6(bool on);          // projekteigenes Merkmal (mbs: Knotenabruf), Bit 6
void heapwatch_loop();                 // neues Minimum erkennen, stuendlicher Schnappschuss
// Nach jedem neuen Minimum (z. B. mbs: TLS-Belegung eintragen).
void heapwatch_on_min(void (*cb)(uint32_t min_free));
// Bei knappem Heap (< 20 kB) einmal je 3 kB tieferem Stand ein Belegungsbild.
void heapwatch_pressure();
void heapwatch_pressure_reset();       // naechstes Bild wieder zulassen (z. B. neue Sitzung)
void heapwatch_add(uint8_t kind, uint32_t a, uint32_t b);
void heapwatch_variant(uint8_t v);     // Testvariante, steht im JSON ("variant")
void heapwatch_clear();
uint32_t heapwatch_boots();
#ifdef ARDUINO
// {"boots":n,"now_s":..,"free":..,"min":..,"block":..,"variant":v,"e":[[t,"art",a,b,"kontext"],..]}
void heapwatch_json(String& o);
void heapwatch_print();
#endif

}  // namespace bcon
