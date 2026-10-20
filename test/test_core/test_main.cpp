// Kern-Tests am PC (pio test -e native in WSL, oder tools/msvc_test.bat unter Windows): bcon_core ohne mbs-Code.
//   store: TopicLog, Kv (FlashDB im Dateimodus unter .pio/bcst), FpTable
//   json:  json_lite gegen JSONTestSuite (falls vorhanden) und Mutations-Fuzzer (A13), mit ASan/UBSan
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unity.h>

#include <filesystem>
#include <string>
#include <vector>

#include <bcon/daten/json_lite.h>
#include <bcon/daten/store.h>

using namespace bcon;

namespace {

namespace fs = std::filesystem;

std::string dir(const char* name) {
  fs::path d = fs::path(".pio") / "bcst" / name;  // relativ und kurz: where hat 48 Zeichen
  std::error_code ec;
  fs::remove_all(d, ec);
  fs::create_directories(d, ec);
  return d.generic_string();
}

struct Rec {
  uint32_t num;
  char text[40];
};

// ---------------------------------------------------------------- TopicLog

void test_topiclog_append_read_each() {
  std::string d = dir("t1");
  TopicLog t;
  TEST_ASSERT_TRUE(t.open("t1", d.c_str(), 64, 64 * 1024));
  TEST_ASSERT_EQUAL_UINT32(0, t.last());
  for (uint32_t i = 1; i <= 100; ++i) {
    Rec r{i, {}};
    snprintf(r.text, sizeof r.text, "Eintrag %u", (unsigned)i);
    uint32_t num = 0;
    TEST_ASSERT_TRUE(t.append(&r, sizeof r, &num));
    TEST_ASSERT_EQUAL_UINT32(i, num);
  }
  Rec back{};
  bool del = true;
  TEST_ASSERT_EQUAL(sizeof back, t.read(42, &back, sizeof back, &del));
  TEST_ASSERT_FALSE(del);
  TEST_ASSERT_EQUAL_UINT32(42, back.num);
  TEST_ASSERT_EQUAL_STRING("Eintrag 42", back.text);
  TEST_ASSERT_EQUAL(0, t.read(101, &back, sizeof back));
  // Bereich vorwaerts und rueckwaerts
  struct Ctx {
    uint32_t seen[20];
    size_t n;
  } c{{}, 0};
  uint8_t buf[64];
  t.each(10, 19, false, buf, sizeof buf, [](uint32_t num, const uint8_t*, size_t, bool, void* a) {
    Ctx& c = *static_cast<Ctx*>(a);
    c.seen[c.n++] = num;
    return false;
  }, &c);
  TEST_ASSERT_EQUAL(10, c.n);
  TEST_ASSERT_EQUAL_UINT32(10, c.seen[0]);
  TEST_ASSERT_EQUAL_UINT32(19, c.seen[9]);
  c.n = 0;
  t.each(0, 0, true, buf, sizeof buf, [](uint32_t num, const uint8_t*, size_t, bool, void* a) {
    Ctx& c = *static_cast<Ctx*>(a);
    c.seen[c.n++] = num;
    return c.n >= 3;
  }, &c);
  TEST_ASSERT_EQUAL(3, c.n);
  TEST_ASSERT_EQUAL_UINT32(100, c.seen[0]);
  TEST_ASSERT_EQUAL_UINT32(98, c.seen[2]);
  // loeschen, zaehlen
  TEST_ASSERT_TRUE(t.mark_deleted(50));
  TEST_ASSERT_FALSE(t.mark_deleted(50));  // nur einmal
  TEST_ASSERT_EQUAL(99, t.count(1, 100));
  TEST_ASSERT_EQUAL(sizeof back, t.read(50, &back, sizeof back, &del));
  TEST_ASSERT_TRUE(del);
  // markieren ("gelesen"): nur einmal, zaehlt weiter mit, danach loeschbar; geloeschte nicht markierbar
  bool mk = false;
  TEST_ASSERT_TRUE(t.mark(60));
  TEST_ASSERT_FALSE(t.mark(60));
  TEST_ASSERT_FALSE(t.mark(50));
  TEST_ASSERT_EQUAL(99, t.count(1, 100));
  TEST_ASSERT_EQUAL(sizeof back, t.read(60, &back, sizeof back, &del, &mk));
  TEST_ASSERT_TRUE(mk);
  TEST_ASSERT_FALSE(del);
  TEST_ASSERT_TRUE(t.mark(61));
  TEST_ASSERT_TRUE(t.mark_deleted(61));
  TEST_ASSERT_EQUAL(98, t.count(1, 100));
  struct St {
    uint8_t s[4];
  } st{};
  t.each_stand(59, 62, false, buf, sizeof buf, [](uint32_t num, const uint8_t*, size_t, TopicLog::Stand s, void* a) {
    static_cast<St*>(a)->s[num - 59] = s;
    return false;
  }, &st);
  TEST_ASSERT_EQUAL(TopicLog::kNeu, st.s[0]);
  TEST_ASSERT_EQUAL(TopicLog::kMarkiert, st.s[1]);
  TEST_ASSERT_EQUAL(TopicLog::kGeloescht, st.s[2]);
  TEST_ASSERT_EQUAL(TopicLog::kNeu, st.s[3]);
  // eigene Nummer: nur aufsteigend
  TEST_ASSERT_FALSE(t.append_at(100, &back, sizeof back));
  TEST_ASSERT_TRUE(t.append_at(500, &back, sizeof back));
  TEST_ASSERT_EQUAL_UINT32(500, t.last());
  t.close();
  // Neu oeffnen: Stand bleibt
  TopicLog u;
  TEST_ASSERT_TRUE(u.open("t1", d.c_str(), 64, 64 * 1024));
  TEST_ASSERT_EQUAL_UINT32(500, u.last());
  TEST_ASSERT_EQUAL_UINT32(1, u.first());
  TEST_ASSERT_EQUAL(99, u.count(0, 0));  // 50 und 61 geloescht, 500 dazu
  bool mk2 = false;
  TEST_ASSERT_EQUAL(sizeof back, u.read(60, &back, sizeof back, nullptr, &mk2));
  TEST_ASSERT_TRUE(mk2);  // Markierung bleibt nach dem Neuoeffnen
  u.close();
}

void test_topiclog_rollover() {
  std::string d = dir("t2");
  TopicLog t;
  TEST_ASSERT_TRUE(t.open("t2", d.c_str(), 200, 32 * 1024));  // 8 Sektoren
  uint8_t blob[200];
  memset(blob, 0x5A, sizeof blob);
  size_t cap = t.capacity();
  TEST_MESSAGE((std::string("Kapazitaet 32 kB / 200 B: ") + std::to_string(cap)).c_str());
  for (uint32_t i = 0; i < cap * 3; ++i) TEST_ASSERT_TRUE(t.append(blob, sizeof blob));
  TEST_ASSERT_EQUAL_UINT32(cap * 3, t.last());
  uint32_t f = t.first();
  TEST_ASSERT_GREATER_THAN(1, f);           // Aelteste per Rollover weg
  TEST_ASSERT_LESS_OR_EQUAL(cap, t.count(0, 0));
  TEST_ASSERT_EQUAL(0, t.read(1, blob, sizeof blob));
  TEST_ASSERT_EQUAL(sizeof blob, t.read(t.last(), blob, sizeof blob));
  // format: Bereich leer (Dateimodus: Sektordateien entfernt), danach wieder beschreibbar
  TEST_ASSERT_TRUE(t.format());
  TEST_ASSERT_EQUAL_UINT32(0, t.last());
  TEST_ASSERT_EQUAL(0, t.count(0, 0));
  TEST_ASSERT_TRUE(t.append(blob, sizeof blob));
  TEST_ASSERT_EQUAL_UINT32(1, t.last());
  t.close();
}

// Dateimodus: beim Sektorwechsel darf kein Datei-Handle verloren gehen (FlashDB-Dateicache, Fehler bei
// FDB_FILE_CACHE_TABLE_SIZE=1 auf dem T-Beam, 20.10.2026). Unter Windows die Zahl offener Dateien klein halten,
// dann scheitert ein Leck nach wenigen Wechseln. Einmal mit Standardgroesse, einmal mit CL=/DFDB_FILE_CACHE_TABLE_SIZE=1.
void test_topiclog_dateien_kein_leck() {
#ifdef _WIN32
  int alt = _getmaxstdio();
  TEST_ASSERT_TRUE(_setmaxstdio(32) == 32);
#endif
  std::string d = dir("t3");
  TopicLog t;
  TEST_ASSERT_TRUE(t.open("t3", d.c_str(), 200, 32 * 1024));  // 8 Sektoren
  uint8_t blob[200];
  memset(blob, 0x33, sizeof blob);
  size_t cap = t.capacity();
  for (uint32_t i = 0; i < cap * 6; ++i) TEST_ASSERT_TRUE(t.append(blob, sizeof blob));  // ~48 Sektorwechsel
  for (int r = 0; r < 20; ++r) {  // jeder Durchlauf liest ueber alle Sektoren
    uint32_t n = 0;
    t.each(t.first(), t.last(), false, blob, sizeof blob,
           [](uint32_t, const uint8_t*, size_t, bool, void* a) {
             ++*static_cast<uint32_t*>(a);
             return false;
           },
           &n);
    TEST_ASSERT_GREATER_THAN(0, n);
  }
  TEST_ASSERT_TRUE(t.append(blob, sizeof blob));
  TEST_ASSERT_EQUAL(sizeof blob, t.read(t.last(), blob, sizeof blob));
  t.close();
#ifdef _WIN32
  _setmaxstdio(alt);
#endif
}

// ---------------------------------------------------------------- Kv

void test_kv_basic_and_prefix() {
  std::string d = dir("kv");
  Kv kv;
  TEST_ASSERT_TRUE(kv.open("kv", d.c_str(), 32 * 1024));
  TEST_ASSERT_TRUE(kv.set("u:0001", "alpha", 6));
  TEST_ASSERT_TRUE(kv.set("u:0002", "beta", 5));
  TEST_ASSERT_TRUE(kv.set("p:x", "pin", 4));
  char buf[16] = {};
  TEST_ASSERT_EQUAL(6, kv.get("u:0001", buf, sizeof buf));
  TEST_ASSERT_EQUAL_STRING("alpha", buf);
  memset(buf, 0, sizeof buf);
  TEST_ASSERT_EQUAL(2, kv.get("u:0001", buf, 2));  // nur der Anfang
  TEST_ASSERT_EQUAL_STRING("al", buf);
  TEST_ASSERT_EQUAL(0, kv.get("fehlt", buf, sizeof buf));
  int n = 0;
  uint8_t vb[8];
  kv.each("u:", vb, sizeof vb, [](const char* key, const uint8_t*, size_t, size_t full, void* a) {
    TEST_ASSERT_EQUAL(0, strncmp(key, "u:", 2));
    TEST_ASSERT_GREATER_THAN(0, full);
    ++*static_cast<int*>(a);
    return false;
  }, &n);
  TEST_ASSERT_EQUAL(2, n);
  TEST_ASSERT_TRUE(kv.del("u:0001"));
  TEST_ASSERT_EQUAL(0, kv.get("u:0001", buf, sizeof buf));
  // Ueberschreiben vieler Werte: Speicherbereinigung (GC) muss Platz schaffen
  char v[100];
  for (int round = 0; round < 40; ++round)
    for (int k = 0; k < 20; ++k) {
      char key[12];
      snprintf(key, sizeof key, "n:%02d", k);
      memset(v, 'a' + round % 26, sizeof v);
      TEST_ASSERT_TRUE(kv.set(key, v, sizeof v));
    }
  TEST_ASSERT_EQUAL(sizeof v, kv.get("n:07", v, sizeof v));
  TEST_ASSERT_EQUAL('a' + 39 % 26, v[0]);
  kv.close();
  Kv k2;
  TEST_ASSERT_TRUE(k2.open("kv", d.c_str(), 32 * 1024));
  TEST_ASSERT_EQUAL(5, k2.get("u:0002", buf, sizeof buf));
  k2.close();
}

// ---------------------------------------------------------------- FpTable

void test_fptable_ring_and_find() {
  FpTable f;
  TEST_ASSERT_TRUE(f.begin(4));
  TEST_ASSERT_EQUAL(32, f.bytes());
  f.add(7, 100);
  f.add(9, 200);
  f.add(7, 300);  // gleicher Hash, neuerer Ort
  struct Ctx {
    uint32_t refs[4];
    int n;
  } c{{}, 0};
  f.find(7, [](uint32_t ref, void* a) {
    Ctx& c = *static_cast<Ctx*>(a);
    c.refs[c.n++] = ref;
    return false;
  }, &c);
  TEST_ASSERT_EQUAL(2, c.n);
  TEST_ASSERT_EQUAL_UINT32(300, c.refs[0]);  // neueste zuerst
  for (uint32_t i = 0; i < 4; ++i) f.add(1000 + i, i);  // Ring laeuft ueber
  TEST_ASSERT_EQUAL(4, f.size());
  c.n = 0;
  TEST_ASSERT_FALSE(f.find(7, [](uint32_t, void*) { return true; }, &c));
  uint8_t id[8] = {0, 0, 0, 0, 0, 0, 0, 0};
  TEST_ASSERT_NOT_EQUAL(0, FpTable::hash8(id));
}

// ---------------------------------------------------------------- json_lite

void test_json_basics() {
  const char* m = "[\"EVENT\",\"sub\",{\"id\":\"ab\",\"kind\":1,\"tags\":[[\"t\",\"x\"]],\"content\":\"a\\u00e4\\ud83d\\udce1\"}]";
  Slice items[3];
  TEST_ASSERT_EQUAL(3, json_array(Slice{m, strlen(m)}, items, 3));
  TEST_ASSERT_TRUE(items[0].eq("EVENT"));
  Slice v;
  TEST_ASSERT_TRUE(json_get(items[2], "kind", &v));
  uint32_t k = 0;
  TEST_ASSERT_TRUE(json_u32(v, &k));
  TEST_ASSERT_EQUAL_UINT32(1, k);
  TEST_ASSERT_TRUE(json_get(items[2], "content", &v));
  char out[16];
  int l = json_unescape(v, out, sizeof out);
  TEST_ASSERT_EQUAL(7, l);
  TEST_ASSERT_EQUAL_MEMORY("a\xC3\xA4\xF0\x9F\x93\xA1", out, 7);
  // kaputte Eingaben: kein Absturz, Fehler
  TEST_ASSERT_EQUAL(-1, json_array(Slice{"[\"a\",", 5}, items, 3));
  TEST_ASSERT_EQUAL(0, json_value_len("\"abc\\", 5));
  TEST_ASSERT_EQUAL(-1, json_unescape(Slice{"\"\\u12\"", 6}, out, sizeof out));
  TEST_ASSERT_FALSE(json_u32(Slice{"-1", 2}, &k));
  TEST_ASSERT_FALSE(json_u32(Slice{"99999999999", 11}, &k));
}

// Eine Eingabe durch alle Lesefunktionen schicken (ASan/UBSan melden Fehler). Auch fuer libFuzzer.
void fuzz_one(const uint8_t* data, size_t len) {
  // Kopie ohne Nullterminator am Ende: ASan erkennt Lesen hinter dem Puffer
  std::vector<char> buf(data, data + len);
  const char* p = buf.data();
  size_t n = buf.size();
  json_value_len(p, n);
  Slice items[8];
  int k = json_array(Slice{p, n}, items, 8);
  for (int i = 0; i < k && i < 8; ++i) {
    char out[64];
    json_unescape(items[i], out, sizeof out);
    uint32_t u;
    json_u32(items[i], &u);
    Slice v;
    json_get(items[i], "id", &v);
    json_get(items[i], "tags", &v);
    Slice sub[4];
    json_array(items[i], sub, 4);
    items[i].eq("EVENT");
  }
  Slice v;
  json_get(Slice{p, n}, "content", &v);
  char out[16];
  json_unescape(Slice{p, n}, out, sizeof out);
}

std::vector<std::string> g_corpus;

void load_suite() {
  const char* d = getenv("JSONTESTSUITE");
  if (!d) d = "/tmp/JSONTestSuite/test_parsing";
  std::error_code ec;
  for (const auto& e : fs::directory_iterator(d, ec)) {
    std::string name = e.path().filename().string();
    if (name[0] == '.') continue;
    FILE* f = fopen(e.path().string().c_str(), "rb");
    if (!f) continue;
    std::string s;
    char b[4096];
    size_t r;
    while ((r = fread(b, 1, sizeof b, f)) > 0) s.append(b, r);
    fclose(f);
    g_corpus.push_back(name + '\0' + s);
  }
}

void test_json_testsuite() {
  if (g_corpus.empty()) {
    TEST_IGNORE_MESSAGE("JSONTestSuite nicht gefunden (JSONTESTSUITE=/pfad/test_parsing)");
    return;
  }
  int y = 0, y_ok = 0, n = 0, n_rej = 0, other = 0;
  for (const std::string& c : g_corpus) {
    size_t z = c.find('\0');
    std::string name = c.substr(0, z), data = c.substr(z + 1);
    fuzz_one(reinterpret_cast<const uint8_t*>(data.data()), data.size());
    // json_lite ist ein Ueberflieger (kein Validierer): gezaehlt wird, ob ein Wert erkannt wird
    size_t i = 0;
    while (i < data.size() && (data[i] == ' ' || data[i] == '\n' || data[i] == '\r' || data[i] == '\t')) ++i;
    size_t vl = json_value_len(data.data() + i, data.size() - i);
    if (name[0] == 'y') {
      ++y;
      y_ok += vl > 0;
    } else if (name[0] == 'n') {
      ++n;
      n_rej += vl == 0;
    } else {
      ++other;
    }
  }
  char msg[160];
  snprintf(msg, sizeof msg, "JSONTestSuite: %d Dateien; y erkannt %d/%d; n abgelehnt %d/%d; i %d; ohne Speicherfehler",
           (int)g_corpus.size(), y_ok, y, n_rej, n, other);
  TEST_MESSAGE(msg);
  printf("ERGEBNIS %s\n", msg);
}

void test_json_fuzz() {
  // Startmenge: Suite + typische Relay-Nachrichten
  std::vector<std::string> seeds;
  for (const std::string& c : g_corpus) seeds.push_back(c.substr(c.find('\0') + 1));
  seeds.push_back("[\"EVENT\",\"mbs\",{\"id\":\"00\",\"pubkey\":\"11\",\"created_at\":1790000000,\"kind\":1,"
                  "\"tags\":[[\"mbs\",\"7\",\"01\"],[\"i\",\"mbs:0011223344556677\"],[\"e\",\"aa\",\"\",\"reply\"]],"
                  "\"content\":\"Hallo \\\"Welt\\\" \\u00e4\\n\",\"sig\":\"22\"}]");
  seeds.push_back("[\"OK\",\"abcd\",true,\"duplicate: schon da\"]");
  seeds.push_back("[\"AUTH\",\"challenge\"]");
  seeds.push_back("[\"EOSE\",\"mbs\"]");
  seeds.push_back("[[[[[[[[[[[[[[[[[[[[\"tief\"]]]]]]]]]]]]]]]]]]]");
  uint32_t rnd = 0x1234567;  // feste Startzahl: wiederholbar
  auto next = [&rnd] {
    rnd ^= rnd << 13;
    rnd ^= rnd >> 17;
    rnd ^= rnd << 5;
    return rnd;
  };
  const char kTok[] = "[]{}\",:\\u0123456789abcdefnulltruefalse \n\t";
  long iters = 200000;
  if (const char* e = getenv("FUZZ_ITERS")) iters = atol(e);
  for (long it = 0; it < iters; ++it) {
    std::string s = seeds[next() % seeds.size()];
    int muts = 1 + next() % 6;
    for (int m = 0; m < muts; ++m) {
      size_t pos = s.empty() ? 0 : next() % (s.size() + 1);
      switch (next() % 6) {
        case 0: if (!s.empty() && pos < s.size()) s[pos] = static_cast<char>(next()); break;
        case 1: s.insert(pos, 1, kTok[next() % (sizeof kTok - 1)]); break;
        case 2: if (pos < s.size()) s.erase(pos, 1 + next() % 8); break;
        case 3: s = s.substr(0, pos); break;
        case 4: if (!s.empty()) { size_t a = next() % s.size(), b = 1 + next() % 16; s.insert(pos, s.substr(a, b)); } break;
        case 5: s.insert(pos, "\\u"); break;
      }
      if (s.size() > 8192) s.resize(8192);
    }
    fuzz_one(reinterpret_cast<const uint8_t*>(s.data()), s.size());
  }
  char msg[96];
  snprintf(msg, sizeof msg, "Fuzzer: %ld Eingaben aus %d Startwerten ohne Speicherfehler", iters, (int)seeds.size());
  TEST_MESSAGE(msg);
  printf("ERGEBNIS %s\n", msg);
}

}  // namespace

void setUp() {}
void tearDown() {}

// json_text: Nullabschluss auch in vorab vollgeschriebenem Puffer (am Geraet 15.10. gefunden: "hallo" + Stapelreste)
void test_json_text() {
  const char* j = "{\"t\":\"hallo\",\"n\":5,\"e\":\"\\u00e4\",\"l\":\"0123456789\"}";
  Slice o{j, strlen(j)};
  char out[12];
  memset(out, 0x7f, sizeof out);
  TEST_ASSERT_TRUE(json_text(o, "t", out, sizeof out));
  TEST_ASSERT_EQUAL_STRING("hallo", out);
  memset(out, 0x7f, sizeof out);
  TEST_ASSERT_TRUE(json_text(o, "e", out, sizeof out));
  TEST_ASSERT_EQUAL_STRING("\xc3\xa4", out);  // JSON ä -> UTF-8 ä
  TEST_ASSERT_FALSE(json_text(o, "n", out, sizeof out));       // keine Zeichenkette
  TEST_ASSERT_FALSE(json_text(o, "fehlt", out, sizeof out));
  TEST_ASSERT_TRUE(json_text(o, "l", out, 11));                // 10 Zeichen + 0 passen genau
  TEST_ASSERT_EQUAL_STRING("0123456789", out);
  TEST_ASSERT_FALSE(json_text(o, "l", out, 10));               // eins zu wenig
  TEST_ASSERT_FALSE(json_text(o, "t", out, 0));
}

int main() {
  load_suite();
  UNITY_BEGIN();
  RUN_TEST(test_json_text);
  RUN_TEST(test_topiclog_append_read_each);
  RUN_TEST(test_topiclog_rollover);
  RUN_TEST(test_topiclog_dateien_kein_leck);
  RUN_TEST(test_kv_basic_and_prefix);
  RUN_TEST(test_fptable_ring_and_find);
  RUN_TEST(test_json_basics);
  RUN_TEST(test_json_testsuite);
  RUN_TEST(test_json_fuzz);
  return UNITY_END();
}
