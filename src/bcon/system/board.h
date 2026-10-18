// bcon_core/board: Board-Betrieb (Apache-2.0).
//   - Chip-Temperatur (Die-Temperatur, liegt ~20-40 °C ueber der Umgebung).
//   - Neustart vormerken und im loop ausfuehren: Webhandler (AsyncTCP-Task) duerfen nicht blockieren
//     (Gegenbeispiel Box v1.9.43: delay(250); ESP.restart() im POST-Handler).
//   - Reset-Taste nach mbs-Art: BOOT (C3: GPIO9) nur in der ersten Minute nach dem Start gehalten loest aus.
//     Beim Einschalten gehalten startet der C3 den ROM-Download-Modus, daher erst danach. Spaeter wirkt die
//     Taste nicht mehr (Box v1.9.43: jederzeit, zu leicht ausloesbar).
// Nur auf dem Geraet (ESP_PLATFORM).
#pragma once
#include <stdint.h>

namespace bcon {

float board_temp_c();
void board_restart_request(uint32_t delay_ms = 500);  // aus jedem Task erlaubt
bool board_restart_pending();
// Reset-Taste einrichten: on_reset wird im loop gerufen (z. B. Einstellungen loeschen), danach Neustart.
void board_reset_button(uint8_t pin, void (*on_reset)(), uint32_t hold_ms = 10000, uint32_t window_ms = 60000);
void board_loop();  // vorgemerkten Neustart ausfuehren, Reset-Taste pruefen

}  // namespace bcon
