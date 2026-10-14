#include "cfg.h"

#include <string.h>

#ifdef ESP_PLATFORM
#include <esp_partition.h>
#include <stdlib.h>
#endif

namespace bcon {

namespace {

uint16_t get_u16(const uint8_t* p) { return p[0] | (p[1] << 8); }
uint32_t get_le32(const uint8_t* p) {
  return p[0] | (p[1] << 8) | (p[2] << 16) | (static_cast<uint32_t>(p[3]) << 24);
}
void put_u16(uint8_t* p, uint16_t v) {
  p[0] = v & 0xff;
  p[1] = v >> 8;
}
void put_u32(uint8_t* p, uint32_t v) {
  for (int i = 0; i < 4; ++i) p[i] = (v >> (8 * i)) & 0xff;
}

// Haelfte pruefen: Datenlaenge oder -1
long check(const uint8_t* h, size_t len, uint32_t& counter) {
  if (len < kCfgHeader || get_le32(h) != kCfgMagic || h[4] != kCfgVersion) return -1;
  size_t n = get_u16(h + 12);
  if (n > kCfgData || kCfgHeader + n > len) return -1;
  if (cfg_crc32(h + kCfgHeader, n) != get_le32(h + 16)) return -1;
  counter = get_le32(h + 8);
  return static_cast<long>(n);
}

}  // namespace

uint32_t cfg_crc32(const uint8_t* data, size_t len) {
  uint32_t c = 0xffffffff;
  for (size_t i = 0; i < len; ++i) {
    c ^= data[i];
    for (int k = 0; k < 8; ++k) c = (c >> 1) ^ (0xEDB88320u & (0u - (c & 1)));
  }
  return ~c;
}

bool Cfg::decode(const uint8_t* half, size_t len) {
  uint32_t ctr = 0;
  long n = check(half, len, ctr);
  if (n < 0) return false;
  // TLV-Kette pruefen: ein abgeschnittener Eintrag macht die Haelfte ungueltig (wie der Flasher)
  size_t pos = 0;
  const uint8_t* d = half + kCfgHeader;
  while (pos < static_cast<size_t>(n)) {
    if (pos + 2 > static_cast<size_t>(n) || pos + 2 + d[pos + 1] > static_cast<size_t>(n)) return false;
    pos += 2 + d[pos + 1];
  }
  memcpy(data_, d, n);
  len_ = n;
  counter_ = ctr;
  valid_ = true;
  return true;
}

int Cfg::pick(const uint8_t* a, const uint8_t* b, size_t len) {
  uint32_t ca = 0, cb = 0;
  bool va = check(a, len, ca) >= 0, vb = check(b, len, cb) >= 0;
  int first = va && vb ? (cb > ca ? 1 : 0) : vb ? 1 : 0;
  for (int i = 0; i < 2; ++i) {
    int h = i ? 1 - first : first;
    if ((h ? vb : va) && decode(h ? b : a, len)) return half_ = h;
  }
  clear();
  counter_ = va || vb ? (ca > cb ? ca : cb) : 0;  // naechstes Schreiben bleibt oberhalb kaputter Haelften
  return half_ = -1;
}

int Cfg::pick_older(const uint8_t* a, const uint8_t* b, size_t len, uint32_t* aelter_zaehler) {
  uint32_t ca = 0, cb = 0;
  if (check(a, len, ca) < 0 || check(b, len, cb) < 0) return -1;
  int newer = cb > ca ? 1 : 0;  // wie pick(): bei gleichem Zaehler gilt a als neuer
  int older = 1 - newer;
  uint32_t cn = newer ? cb : ca, co = older ? cb : ca;
  if (!decode(older ? b : a, len)) return -1;  // TLV-Kette kaputt: Inhalt bleibt (decode kopiert erst am Ende)
  counter_ = cn;      // naechstes Schreiben liegt oberhalb beider Haelften
  half_ = older;      // commit() schreibt in die andere, also die neuere Haelfte
  if (aelter_zaehler) *aelter_zaehler = co;
  return older;
}

bool Cfg::encode(uint8_t* out, size_t cap) const {
  if (cap < kCfgHalf) return false;
  memset(out, 0xff, kCfgHalf);
  put_u32(out, kCfgMagic);
  out[4] = kCfgVersion;
  out[5] = out[6] = out[7] = 0;
  put_u32(out + 8, counter_ + 1);
  put_u16(out + 12, static_cast<uint16_t>(len_));
  out[14] = out[15] = 0;
  memcpy(out + kCfgHeader, data_, len_);
  put_u32(out + 16, cfg_crc32(out + kCfgHeader, len_));
  return true;
}

long Cfg::find(uint8_t tag) const {
  for (size_t pos = 0; pos + 2 <= len_; pos += 2 + data_[pos + 1])
    if (data_[pos] == tag) return static_cast<long>(pos);
  return -1;
}

const uint8_t* Cfg::get(uint8_t tag, size_t& len) const {
  long p = find(tag);
  if (p < 0) {
    len = 0;
    return nullptr;
  }
  len = data_[p + 1];
  return data_ + p + 2;
}

bool Cfg::has(uint8_t tag) const { return find(tag) >= 0; }

bool Cfg::get_str(uint8_t tag, char* out, size_t cap) const {
  size_t n;
  const uint8_t* v = get(tag, n);
  if (!cap) return false;
  if (!v) {
    out[0] = 0;
    return false;
  }
  if (n >= cap) n = cap - 1;
  memcpy(out, v, n);
  out[n] = 0;
  return true;
}

uint32_t Cfg::get_u32(uint8_t tag, uint32_t def) const {
  size_t n;
  const uint8_t* v = get(tag, n);
  if (!v) return def;
  if (n == 1) return v[0];
  if (n == 2) return get_u16(v);
  if (n == 4) return get_le32(v);
  return def;
}

void Cfg::remove(uint8_t tag) {
  long p = find(tag);
  if (p < 0) return;
  size_t n = 2 + data_[p + 1];
  memmove(data_ + p, data_ + p + n, len_ - p - n);
  len_ -= n;
}

bool Cfg::set(uint8_t tag, const void* v, size_t len) {
  if (len > 255) return false;
  long p = find(tag);
  size_t old = p < 0 ? 0 : 2 + data_[p + 1];
  if (len && len_ - old + 2 + len > kCfgData) return false;
  remove(tag);  // neu ans Ende (Reihenfolge ist egal)
  if (!len) return true;
  data_[len_++] = tag;
  data_[len_++] = static_cast<uint8_t>(len);
  memcpy(data_ + len_, v, len);
  len_ += len;
  return true;
}

bool Cfg::set_str(uint8_t tag, const char* s) { return set(tag, s, s ? strlen(s) : 0); }

bool Cfg::set_u16(uint8_t tag, uint16_t v) {
  uint8_t b[2];
  put_u16(b, v);
  return set(tag, b, 2);
}

bool Cfg::set_u32(uint8_t tag, uint32_t v) {
  uint8_t b[4];
  put_u32(b, v);
  return set(tag, b, 4);
}

void Cfg::clear() {
  len_ = 0;
  valid_ = false;
}

#ifdef ESP_PLATFORM
namespace {
constexpr uint8_t kCfgSubtype = 0x40;  // partitions*.csv: bcon_cfg, data, 0x40
}

bool Cfg::begin(const char* label) {
  part_ = esp_partition_find_first(ESP_PARTITION_TYPE_DATA, static_cast<esp_partition_subtype_t>(kCfgSubtype), label);
  clear();
  counter_ = 0;
  half_ = -1;
  if (!part_) return false;
  // zwei Haelften lesen (2 x 4 kB voruebergehend auf dem Heap, nur beim Start)
  uint8_t* buf = static_cast<uint8_t*>(malloc(2 * kCfgHalf));
  bool ok = buf && esp_partition_read(static_cast<const esp_partition_t*>(part_), 0, buf, 2 * kCfgHalf) == ESP_OK;
  if (ok) pick(buf, buf + kCfgHalf, kCfgHalf);
  free(buf);
  return ok;
}

bool Cfg::commit() {
  if (!part_) return false;
  auto* p = static_cast<const esp_partition_t*>(part_);
  uint8_t* buf = static_cast<uint8_t*>(malloc(kCfgHalf));
  if (!buf) return false;
  int target = half_ == 0 ? 1 : 0;
  encode(buf, kCfgHalf);
  bool ok = esp_partition_erase_range(p, target * kCfgHalf, kCfgHalf) == ESP_OK &&
            esp_partition_write(p, target * kCfgHalf, buf, kCfgHalf) == ESP_OK;
  free(buf);
  if (ok) {
    ++counter_;
    half_ = target;
    valid_ = true;
  }
  return ok;
}

bool Cfg::rueckkehr() { return rueckkehr(0xffffffffu); }

bool Cfg::rueckkehr(uint32_t gut) {
  if (!part_) return false;
  uint8_t* buf = static_cast<uint8_t*>(malloc(2 * kCfgHalf));
  if (!buf) return false;
  bool ok = esp_partition_read(static_cast<const esp_partition_t*>(part_), 0, buf, 2 * kCfgHalf) == ESP_OK;
  uint32_t co = 0;
  // erst in eine Kopie waehlen: passt der Zaehler nicht, bleibt der aktuelle Inhalt unberuehrt
  Cfg* t = ok ? new Cfg() : nullptr;
  ok = t && t->pick_older(buf, buf + kCfgHalf, kCfgHalf, &co) >= 0 && (gut == 0xffffffffu || co == gut);
  free(buf);
  if (ok) {
    memcpy(data_, t->data_, t->len_);
    len_ = t->len_;
    counter_ = t->counter_;
    half_ = t->half_;
    valid_ = true;
    ok = commit();
  }
  delete t;
  return ok;
}

bool Cfg::erase() {
  clear();
  counter_ = 0;
  half_ = -1;
  return part_ && esp_partition_erase_range(static_cast<const esp_partition_t*>(part_), 0, 2 * kCfgHalf) == ESP_OK;
}
#endif

}  // namespace bcon
