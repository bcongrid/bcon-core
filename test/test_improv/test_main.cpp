// Kern-Test improv: Paketkodierung (Pruefsumme, '\n'), Zerleger (Byte fuer Byte, Abbruch eines Pseudo-Anfangs,
// falsche Pruefsumme), RPC-Ablauf der Geraeteseite (WLAN setzen -> verbindet -> verbunden/Zeitablauf, Info, Liste).
#include <string.h>
#include <unity.h>

#include <bcon/wlan/improv.h>

using namespace bcon::improv;

void setUp() {}
void tearDown() {}

// ---------------------------------------------------------------- Kodierung

void test_paket_pruefsumme() {
  uint8_t d = kBereit, p[32];
  size_t n = paket(kZustand, &d, 1, p, sizeof p);
  TEST_ASSERT_EQUAL(12, n);
  TEST_ASSERT_EQUAL_MEMORY("IMPROV", p, 6);
  TEST_ASSERT_EQUAL(1, p[6]);
  TEST_ASSERT_EQUAL(kZustand, p[7]);
  TEST_ASSERT_EQUAL(1, p[8]);
  TEST_ASSERT_EQUAL(kBereit, p[9]);
  uint8_t s = 0;
  for (int i = 0; i < 10; ++i) s = (uint8_t)(s + p[i]);
  TEST_ASSERT_EQUAL(s, p[10]);
  TEST_ASSERT_EQUAL('\n', p[11]);
  TEST_ASSERT_EQUAL(0, paket(kZustand, &d, 1, p, 11));  // zu klein
}

void test_ergebnis_texte() {
  uint8_t p[64];
  const char* t[2] = {"ab", "xyz"};
  size_t n = ergebnis(kGeraeteInfo, t, 2, p, sizeof p);
  // Daten: Befehl, Gesamtlaenge 7 (1+2+1+3), 2 'a' 'b' 3 'x' 'y' 'z'
  TEST_ASSERT_EQUAL(11 + 9, n);
  TEST_ASSERT_EQUAL(kErgebnis, p[7]);
  TEST_ASSERT_EQUAL(9, p[8]);
  const uint8_t erw[9] = {kGeraeteInfo, 7, 2, 'a', 'b', 3, 'x', 'y', 'z'};
  TEST_ASSERT_EQUAL_MEMORY(erw, p + 9, 9);
  // leere Liste (Ende der WLAN-Liste)
  n = ergebnis(kWlanListe, nullptr, 0, p, sizeof p);
  TEST_ASSERT_EQUAL(13, n);
  TEST_ASSERT_EQUAL(kWlanListe, p[9]);
  TEST_ASSERT_EQUAL(0, p[10]);
}

// RPC-Paket wie ein Client: Befehl, Laenge, Daten
static size_t rpc_paket(uint8_t befehl, const uint8_t* d, size_t n, uint8_t* out) {
  uint8_t b[260];
  b[0] = befehl;
  b[1] = (uint8_t)n;
  if (n) memcpy(b + 2, d, n);
  return paket(kRpc, b, n + 2, out, 300);
}

static size_t wlan_daten(const char* ssid, const char* pass, uint8_t* d) {
  size_t ls = strlen(ssid), lp = strlen(pass);
  d[0] = (uint8_t)ls;
  memcpy(d + 1, ssid, ls);
  d[1 + ls] = (uint8_t)lp;
  memcpy(d + 2 + ls, pass, lp);
  return 2 + ls + lp;
}

void test_wlan_lesen_beispiel_der_spezifikation() {
  uint8_t d[64];
  size_t n = wlan_daten("MyWirelessAP", "mysecurepassword", d);
  TEST_ASSERT_EQUAL(0x1E, n);  // wie im Beispiel der Spezifikation: 01 1E 0C ... 10 ...
  char s[33], p[65];
  TEST_ASSERT_TRUE(wlan_lesen(d, n, s, sizeof s, p, sizeof p));
  TEST_ASSERT_EQUAL_STRING("MyWirelessAP", s);
  TEST_ASSERT_EQUAL_STRING("mysecurepassword", p);
  TEST_ASSERT_FALSE(wlan_lesen(d, n - 1, s, sizeof s, p, sizeof p));  // zu kurz
  TEST_ASSERT_FALSE(wlan_lesen(d, n, s, 5, p, sizeof p));             // SSID passt nicht
  d[0] = 0;
  TEST_ASSERT_FALSE(wlan_lesen(d, n, s, sizeof s, p, sizeof p));      // leere SSID
}

// ---------------------------------------------------------------- Zerleger

void test_zerleger_ganzes_paket_und_text_daneben() {
  Zerleger z;
  // Text der Konsole geht durch (0)
  const char* text = "info\n";
  for (const char* c = text; *c; ++c) TEST_ASSERT_EQUAL(0, z.byte((uint8_t)*c));
  uint8_t p[300];
  size_t n = rpc_paket(kGeraeteInfo, nullptr, 0, p);
  for (size_t i = 0; i + 2 < n; ++i) TEST_ASSERT_EQUAL(1, z.byte(p[i]));
  TEST_ASSERT_EQUAL(2, z.byte(p[n - 2]));  // Pruefsumme
  TEST_ASSERT_EQUAL(kRpc, z.typ());
  TEST_ASSERT_EQUAL(2, z.laenge());
  TEST_ASSERT_EQUAL(kGeraeteInfo, z.daten()[0]);
  TEST_ASSERT_EQUAL(0, z.byte('\n'));  // Zeilenende danach gehoert der Konsole (leere Zeile)
}

void test_zerleger_abbruch_gibt_bytes_zurueck() {
  Zerleger z;
  const uint8_t* h;
  TEST_ASSERT_EQUAL(1, z.byte('I'));
  TEST_ASSERT_EQUAL(1, z.byte('M'));
  TEST_ASSERT_EQUAL(0, z.byte('x'));  // "IMx": kein Paket
  TEST_ASSERT_EQUAL(2, z.zurueckgehaltene(h));
  TEST_ASSERT_EQUAL_MEMORY("IM", h, 2);
  // "II": das zweite I beginnt neu
  TEST_ASSERT_EQUAL(1, z.byte('I'));
  TEST_ASSERT_EQUAL(1, z.byte('I'));
  TEST_ASSERT_EQUAL(1, z.zurueckgehaltene(h));
  TEST_ASSERT_EQUAL('I', h[0]);
}

void test_zerleger_falsche_pruefsumme() {
  Zerleger z;
  uint8_t p[300];
  size_t n = rpc_paket(kZustandHolen, nullptr, 0, p);
  p[n - 2] ^= 0x55;
  int r = 0;
  for (size_t i = 0; i + 1 < n; ++i) r = z.byte(p[i]);
  TEST_ASSERT_EQUAL(3, r);
}

// ---------------------------------------------------------------- Geraeteseite

static uint8_t g_aus[4096];
static size_t g_aus_n = 0;
static int g_stand = 0;
static uint32_t g_ms = 0;
static bool g_gespeichert = false, g_zurueck = false, g_verbunden = false;
static char g_ssid[33];

static void senden(const uint8_t* p, size_t n) {
  if (g_aus_n + n <= sizeof g_aus) memcpy(g_aus + g_aus_n, p, n), g_aus_n += n;
}
static bool beginnen(const char* s, const char*) {
  strcpy(g_ssid, s);
  return true;
}
static int stand() { return g_stand; }
static bool speichern(const char*, const char*) { return g_gespeichert = true; }
static void zurueck() { g_zurueck = true; }
static bool verbunden() { return g_verbunden; }
static void url(char* o, size_t cap) { strncpy(o, "http://192.168.1.5/", cap); }
static const char* name() { return "bcon-mbs"; }
static int liste() { return 2; }
static bool eintrag(int i, char* s, size_t cap, int* r, bool* a) {
  strncpy(s, i ? "Gast" : "FRITZ!Box", cap);
  *r = i ? -80 : -50;
  *a = i == 0;
  return true;
}
static uint32_t ms() { return g_ms; }

// Ausgabe in Pakete zerlegen: Anzahl Pakete, letztes in typ/daten
struct Gesehen {
  int pakete = 0;
  uint8_t typ[32];
  uint8_t erstes[32];  // erstes Datenbyte je Paket
};
static Gesehen auswerten() {
  Gesehen g;
  Zerleger z;
  for (size_t i = 0; i < g_aus_n; ++i) {
    if (z.byte(g_aus[i]) == 2 && g.pakete < 32) {
      g.typ[g.pakete] = z.typ();
      g.erstes[g.pakete] = z.laenge() ? z.daten()[0] : 0;
      ++g.pakete;
    }
  }
  return g;
}

static Geraet neues_geraet() {
  g_aus_n = 0, g_stand = 0, g_ms = 0, g_gespeichert = g_zurueck = g_verbunden = false;
  Rueckrufe r;
  r.senden = senden;
  r.wlan_beginnen = beginnen;
  r.wlan_stand = stand;
  r.wlan_speichern = speichern;
  r.wlan_zurueck = zurueck;
  r.ist_verbunden = verbunden;
  r.url = url;
  r.name = name;
  r.liste = liste;
  r.listeneintrag = eintrag;
  r.millis = ms;
  r.version = "0.6.0";
  Geraet g;
  g.begin(r);
  return g;
}

static void einspielen(Geraet& g, const uint8_t* p, size_t n) {
  for (size_t i = 0; i < n; ++i) g.byte(p[i]);
}

void test_wlan_setzen_erfolg() {
  Geraet g = neues_geraet();
  uint8_t d[80], p[300];
  size_t n = rpc_paket(kWlanSetzen, d, wlan_daten("FRITZ!Box", "geheim123", d), p);
  einspielen(g, p, n);
  TEST_ASSERT_EQUAL_STRING("FRITZ!Box", g_ssid);
  TEST_ASSERT_EQUAL(kVerbindet, g.zustand());
  g_ms = 5000;
  g.loop();  // noch nicht verbunden
  TEST_ASSERT_FALSE(g_gespeichert);
  g_stand = 1;
  g.loop();
  TEST_ASSERT_TRUE(g_gespeichert);
  TEST_ASSERT_EQUAL(kVerbunden, g.zustand());
  Gesehen s = auswerten();
  // Fehler 0, Zustand verbindet, Zustand verbunden, Ergebnis mit URL
  TEST_ASSERT_EQUAL(4, s.pakete);
  TEST_ASSERT_EQUAL(kFehler, s.typ[0]);
  TEST_ASSERT_EQUAL(kKeinFehler, s.erstes[0]);
  TEST_ASSERT_EQUAL(kZustand, s.typ[1]);
  TEST_ASSERT_EQUAL(kVerbindet, s.erstes[1]);
  TEST_ASSERT_EQUAL(kVerbunden, s.erstes[2]);
  TEST_ASSERT_EQUAL(kErgebnis, s.typ[3]);
  TEST_ASSERT_EQUAL(kWlanSetzen, s.erstes[3]);
}

void test_wlan_setzen_zeitablauf_stellt_zurueck() {
  Geraet g = neues_geraet();
  uint8_t d[80], p[300];
  size_t n = rpc_paket(kWlanSetzen, d, wlan_daten("Falsch", "xxxxxxxx", d), p);
  einspielen(g, p, n);
  g_ms = 31000;
  g.loop();
  TEST_ASSERT_TRUE(g_zurueck);
  TEST_ASSERT_FALSE(g_gespeichert);
  TEST_ASSERT_EQUAL(kBereit, g.zustand());
  Gesehen s = auswerten();
  TEST_ASSERT_EQUAL(kFehler, s.typ[s.pakete - 2]);
  TEST_ASSERT_EQUAL(kKeineVerbindung, s.erstes[s.pakete - 2]);
  TEST_ASSERT_EQUAL(kBereit, s.erstes[s.pakete - 1]);
}

void test_info_liste_unbekannt() {
  Geraet g = neues_geraet();
  uint8_t p[300];
  einspielen(g, p, rpc_paket(kGeraeteInfo, nullptr, 0, p));
  einspielen(g, p, rpc_paket(kWlanListe, nullptr, 0, p));
  einspielen(g, p, rpc_paket(0x42, nullptr, 0, p));
  Gesehen s = auswerten();
  // Info: Fehler0 + Ergebnis; Liste: Fehler0 + 2 Eintraege + Ende; unbekannt: Fehler 2
  TEST_ASSERT_EQUAL(7, s.pakete);
  TEST_ASSERT_EQUAL(kErgebnis, s.typ[1]);
  TEST_ASSERT_EQUAL(kGeraeteInfo, s.erstes[1]);
  TEST_ASSERT_EQUAL(kWlanListe, s.erstes[3]);
  TEST_ASSERT_EQUAL(kWlanListe, s.erstes[5]);
  TEST_ASSERT_EQUAL(kFehler, s.typ[6]);
  TEST_ASSERT_EQUAL(kUnbekannt, s.erstes[6]);
}

void test_zustand_wenn_schon_verbunden() {
  Geraet g = neues_geraet();
  g_verbunden = true;
  uint8_t p[300];
  einspielen(g, p, rpc_paket(kZustandHolen, nullptr, 0, p));
  Gesehen s = auswerten();
  TEST_ASSERT_EQUAL(3, s.pakete);  // Fehler 0, Zustand verbunden, Ergebnis URL
  TEST_ASSERT_EQUAL(kVerbunden, s.erstes[1]);
  TEST_ASSERT_EQUAL(kErgebnis, s.typ[2]);
}

int main(int, char**) {
  UNITY_BEGIN();
  RUN_TEST(test_paket_pruefsumme);
  RUN_TEST(test_ergebnis_texte);
  RUN_TEST(test_wlan_lesen_beispiel_der_spezifikation);
  RUN_TEST(test_zerleger_ganzes_paket_und_text_daneben);
  RUN_TEST(test_zerleger_abbruch_gibt_bytes_zurueck);
  RUN_TEST(test_zerleger_falsche_pruefsumme);
  RUN_TEST(test_wlan_setzen_erfolg);
  RUN_TEST(test_wlan_setzen_zeitablauf_stellt_zurueck);
  RUN_TEST(test_info_liste_unbekannt);
  RUN_TEST(test_zustand_wenn_schon_verbunden);
  return UNITY_END();
}
