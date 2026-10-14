#include "board.h"
#include "zeit.h"

#ifdef ESP_PLATFORM
#include <Arduino.h>

namespace bcon {

namespace {
volatile uint32_t g_restart_at = 0;  // 0 = nichts vorgemerkt
int g_pin = -1;
void (*g_on_reset)() = nullptr;
uint32_t g_hold = 10000, g_window = 60000, g_down = 0;
}  // namespace

float board_temp_c() { return temperatureRead(); }

void board_restart_request(uint32_t delay_ms) { g_restart_at = (millis() + delay_ms) | 1; }

bool board_restart_pending() { return g_restart_at != 0; }

void board_reset_button(uint8_t pin, void (*on_reset)(), uint32_t hold_ms, uint32_t window_ms) {
  g_pin = pin;
  g_on_reset = on_reset;
  g_hold = hold_ms;
  g_window = window_ms;
  pinMode(pin, INPUT_PULLUP);
}

void board_loop() {
  if (g_restart_at && static_cast<int32_t>(millis() - g_restart_at) >= 0) {
    Serial.println("[board] vorgemerkter Neustart");
    Serial.flush();
    ESP.restart();
  }
  if (g_pin < 0 || millis() > g_window + g_hold) return;  // nur in der ersten Minute (plus Haltezeit)
  if (digitalRead(g_pin) == LOW) {
    if (!g_down) {
      g_down = bcon::stempel(millis());
      Serial.printf("[board] Taste gedrueckt: %lu s halten setzt zurueck\n", (unsigned long)(g_hold / 1000));
    } else if (millis() - g_down > g_hold) {
      Serial.println("[board] Taste gehalten: Zuruecksetzen, Neustart");
      if (g_on_reset) g_on_reset();
      delay(200);
      ESP.restart();
    }
  } else {
    g_down = 0;
  }
}

}  // namespace bcon

#endif
