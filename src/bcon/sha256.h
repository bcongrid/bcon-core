// SHA-256 (FIPS 180-4), portabel und ohne Abhaengigkeiten (PC-Tests, Codec). Auf dem ESP32 ist mbedtls mit
// Hardwarebeschleunigung schneller; dieser Baustein ist fuer Stellen gedacht, die auch am PC laufen muessen.
#pragma once
#include <stddef.h>
#include <stdint.h>

namespace bcon {

class Sha256 {
 public:
  Sha256() { reset(); }
  void reset();
  void update(const void* p, size_t n);
  void final(uint8_t out[32]);

 private:
  void block(const uint8_t* b);
  uint32_t h_[8];
  uint8_t buf_[64];
  uint64_t len_ = 0;
  size_t n_ = 0;
};

void sha256(const void* p, size_t n, uint8_t out[32]);

}  // namespace bcon
