#include "json_lite.h"

#include <string.h>

namespace bcon {

namespace {

size_t skip_ws(const char* s, size_t n, size_t i) {
  while (i < n && (s[i] == ' ' || s[i] == '\n' || s[i] == '\r' || s[i] == '\t')) ++i;
  return i;
}

size_t string_len(const char* s, size_t n) {
  if (!n || s[0] != '"') return 0;
  for (size_t i = 1; i < n; ++i) {
    if (s[i] == '\\') {
      ++i;
      continue;
    }
    if (s[i] == '"') return i + 1;
  }
  return 0;
}

int hexv(char c) {
  if (c >= '0' && c <= '9') return c - '0';
  if (c >= 'a' && c <= 'f') return c - 'a' + 10;
  if (c >= 'A' && c <= 'F') return c - 'A' + 10;
  return -1;
}

}  // namespace

size_t json_value_len(const char* s, size_t n) {
  if (!n) return 0;
  if (s[0] == '"') return string_len(s, n);
  if (s[0] == '[' || s[0] == '{') {
    int depth = 0;
    for (size_t i = 0; i < n; ++i) {
      char c = s[i];
      if (c == '"') {
        size_t k = string_len(s + i, n - i);
        if (!k) return 0;
        i += k - 1;
      } else if (c == '[' || c == '{') {
        ++depth;
      } else if (c == ']' || c == '}') {
        if (--depth == 0) return i + 1;
      }
    }
    return 0;
  }
  size_t i = 0;  // Zahl, true, false, null
  while (i < n && s[i] != ',' && s[i] != ']' && s[i] != '}' && s[i] != ' ' && s[i] != '\n') ++i;
  return i;
}

int json_array(Slice arr, Slice* out, size_t max) {
  if (!arr.n || arr.p[0] != '[') return -1;
  size_t i = skip_ws(arr.p, arr.n, 1), k = 0;
  if (i < arr.n && arr.p[i] == ']') return 0;
  while (i < arr.n) {
    size_t len = json_value_len(arr.p + i, arr.n - i);
    if (!len) return -1;
    if (k < max) out[k] = {arr.p + i, len};
    ++k;
    i = skip_ws(arr.p, arr.n, i + len);
    if (i < arr.n && arr.p[i] == ',') {
      i = skip_ws(arr.p, arr.n, i + 1);
      continue;
    }
    if (i < arr.n && arr.p[i] == ']') return static_cast<int>(k < max ? k : max);
    return -1;
  }
  return -1;
}

bool json_get(Slice obj, const char* key, Slice* val) {
  if (!obj.n || obj.p[0] != '{') return false;
  size_t kl = strlen(key);
  size_t i = skip_ws(obj.p, obj.n, 1);
  while (i < obj.n && obj.p[i] == '"') {
    size_t len = string_len(obj.p + i, obj.n - i);
    if (!len) return false;
    bool match = len == kl + 2 && memcmp(obj.p + i + 1, key, kl) == 0;
    i = skip_ws(obj.p, obj.n, i + len);
    if (i >= obj.n || obj.p[i] != ':') return false;
    i = skip_ws(obj.p, obj.n, i + 1);
    size_t vl = json_value_len(obj.p + i, obj.n - i);
    if (!vl) return false;
    if (match) {
      *val = {obj.p + i, vl};
      return true;
    }
    i = skip_ws(obj.p, obj.n, i + vl);
    if (i < obj.n && obj.p[i] == ',') i = skip_ws(obj.p, obj.n, i + 1);
  }
  return false;
}

int json_unescape(Slice str, char* out, size_t cap) {
  if (!str.is_string()) return -1;
  size_t k = 0;
  for (size_t i = 1; i + 1 < str.n; ++i) {
    char c = str.p[i];
    uint32_t cp;
    if (c != '\\') {
      if (k + 1 > cap) return -1;
      out[k++] = c;
      continue;
    }
    if (++i >= str.n - 1) return -1;
    switch (str.p[i]) {
      case 'n': cp = '\n'; break;
      case 'r': cp = '\r'; break;
      case 't': cp = '\t'; break;
      case 'b': cp = '\b'; break;
      case 'f': cp = '\f'; break;
      case '/': cp = '/'; break;
      case '\\': cp = '\\'; break;
      case '"': cp = '"'; break;
      case 'u': {
        if (i + 4 >= str.n) return -1;
        cp = 0;
        for (int j = 1; j <= 4; ++j) {
          int h = hexv(str.p[i + j]);
          if (h < 0) return -1;
          cp = cp << 4 | h;
        }
        i += 4;
        if (cp >= 0xD800 && cp < 0xDC00 && i + 6 < str.n - 1 && str.p[i + 1] == '\\' && str.p[i + 2] == 'u') {
          uint32_t lo = 0;
          for (int j = 3; j <= 6; ++j) {
            int h = hexv(str.p[i + j]);
            if (h < 0) return -1;
            lo = lo << 4 | h;
          }
          if (lo >= 0xDC00 && lo < 0xE000) {
            cp = 0x10000 + ((cp - 0xD800) << 10) + (lo - 0xDC00);
            i += 6;
          }
        }
        break;
      }
      default: return -1;
    }
    // UTF-8
    uint8_t b[4];
    size_t m;
    if (cp < 0x80) { b[0] = cp; m = 1; }
    else if (cp < 0x800) { b[0] = 0xC0 | cp >> 6; b[1] = 0x80 | (cp & 0x3F); m = 2; }
    else if (cp < 0x10000) { b[0] = 0xE0 | cp >> 12; b[1] = 0x80 | (cp >> 6 & 0x3F); b[2] = 0x80 | (cp & 0x3F); m = 3; }
    else { b[0] = 0xF0 | cp >> 18; b[1] = 0x80 | (cp >> 12 & 0x3F); b[2] = 0x80 | (cp >> 6 & 0x3F); b[3] = 0x80 | (cp & 0x3F); m = 4; }
    if (k + m > cap) return -1;
    memcpy(out + k, b, m);
    k += m;
  }
  return static_cast<int>(k);
}

bool json_u32(Slice v, uint32_t* out) {
  if (!v.n) return false;
  uint64_t x = 0;
  for (size_t i = 0; i < v.n; ++i) {
    if (v.p[i] < '0' || v.p[i] > '9') return false;
    x = x * 10 + (v.p[i] - '0');
    if (x > 0xFFFFFFFFull) return false;
  }
  *out = static_cast<uint32_t>(x);
  return true;
}

bool Slice::eq(const char* s) const {
  size_t l = strlen(s);
  return is_string() && n == l + 2 && memcmp(p + 1, s, l) == 0;
}

bool json_text(Slice obj, const char* key, char* out, size_t cap) {
  Slice v;
  if (cap == 0 || !json_get(obj, key, &v) || !v.is_string()) return false;
  int n = json_unescape(v, out, cap - 1);
  if (n < 0) return false;
  out[n] = 0;
  return true;
}

}  // namespace bcon
