#!/usr/bin/env python3
"""Prueft-Vektor fuer test/test_cfg: zwei bcon_cfg-Haelften, kodiert vom bcon-flasher (bconflash/cfgblob.py).

  python tools/cfg_vector.py ../bcon-flasher > test/test_cfg/vector.h

Haelfte A (Zaehler 7) und B (Zaehler 8, ein Wert geaendert); der Test erwartet, dass bcon::Cfg B waehlt,
alle Werte liest und B nach unveraendertem Neu-Kodieren bytegleich zu encode_half(.., 9) des Flashers ist.
"""
import sys

sys.path.insert(0, sys.argv[1] if len(sys.argv) > 1 else "../bcon-flasher")
from bconflash.cfgblob import Settings, encode_half  # noqa: E402

s = Settings(ssid="Heim äö", wifi_pass="geheim123", name="box-test", flags=1,
             extra=[(64, b"10.0.0.1"), (65, (1883).to_bytes(2, "little")), (66, b"bcon"), (68, b"1234")])
a = encode_half(s, 7)
s.extra[3] = (68, b"98765")
b = encode_half(s, 8)
c = encode_half(s, 9)


def arr(name, data):
    used = len(data.rstrip(b"\xff")) + 4
    body = ",".join(f"0x{x:02x}" for x in data[:used])
    return f"static const uint8_t {name}[] = {{{body}}};  // Rest 0xFF\n"


print("// erzeugt von tools/cfg_vector.py aus bcon-flasher/bconflash/cfgblob.py - nicht von Hand aendern")
print("#pragma once")
print("#include <stdint.h>")
print(arr("kHalfA", a) + arr("kHalfB", b) + arr("kHalfB9", c))
