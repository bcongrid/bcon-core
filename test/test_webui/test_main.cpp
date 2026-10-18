// Kern-Test webui: Erstpasswort (Fenster, Heimnetz), Anmelden (Klartext nur lokal), Bremse, Rechte, Setzen,
// Passwortwechsel, kaputte Nachrichten, nichts preisgeben von aussen.
#include <stdio.h>
#include <string.h>
#include <unity.h>

#include <bcon/bedienung/webui.h>
#include <bcon/krypto/schnorr.h>

using namespace bcon;

static passwort::Hash g_gespeichert;
static int g_speichern = 0;
static char g_k[24], g_v[128];

static void zustand(void*, webui::Aus& a) {
  a.paar("Laufzeit", "3 h");
  a.paar("Name \"x\"", "a\\b");
}
static void einst(void*, webui::Aus& a) { a.roh("{\"k\":\"welt\",\"n\":\"Welt\",\"typ\":\"schalter\",\"v\":\"an\"}"); }
static bool setzen(void*, const char* k, const char* v, char* text, size_t cap) {
  snprintf(g_k, sizeof g_k, "%s", k);
  snprintf(g_v, sizeof g_v, "%s", v);
  if (!strcmp(v, "boese")) {
    snprintf(text, cap, "Wert ungueltig");
    return false;
  }
  return true;
}
static bool laden(void*, passwort::Hash& h) {
  h = g_gespeichert;
  return true;
}
static bool speichern(void*, const passwort::Hash& h) {
  g_gespeichert = h;
  ++g_speichern;
  return true;
}
static void zufall(uint8_t* p, size_t n) {
  for (size_t i = 0; i < n; ++i) p[i] = uint8_t(i * 7 + 1);
}

static char g_befehl[128];
static bool konsole(void*, const char* b, webui::Aus& a) {
  snprintf(g_befehl, sizeof g_befehl, "%s", b);
  if (!strcmp(b, "fehler")) {
    a.str("unbekannter Befehl");
    return false;
  }
  a.str("Zeile 1\nZeile \"2\"");
  return true;
}
static void protokoll(void*, uint32_t ab, webui::Aus& a) {
  a.roh("\"ab\":");
  a.zahl(long(ab));
  a.roh(",\"bis\":");
  a.zahl(long(ab + 2));
  a.roh(",\"text\":");
  a.str("a\nb\n");
}

static webui::Kern k;
static char out[2048];

static const char* tx(int id, const char* m, uint32_t t) {
  size_t n = k.nachricht(id, m, strlen(m), t, out, sizeof out);
  out[n] = 0;
  return out;
}

void setUp() {
  g_gespeichert = passwort::Hash{};
  g_speichern = 0;
  webui::Geraet g;
  g.name = "Funknoten B";
  g.zustand = zustand;
  g.einstellungen = einst;
  g.setzen = setzen;
  g.hash_laden = laden;
  g.hash_speichern = speichern;
  g.zufall = zufall;
  g.konsole = konsole;
  g.protokoll = protokoll;
  g.runden = 2;  // Test schnell
  k = webui::Kern{};
  k.begin(g, 1000);
  k.offen(17, true, false);   // Heimnetz, Klartext
  k.offen(33, false, false);  // Internet, Klartext
  k.offen(49, false, true);   // Internet, TLS
}
void tearDown() {}

void test_hallo_und_erstpw() {
  TEST_ASSERT_EQUAL_STRING(
      "{\"t\":\"info\",\"name\":\"Funknoten B\",\"pw\":false,\"erst\":600,\"lokal\":true,\"sicher\":false,\"op\":false,\"an\":false}",
      tx(17, "{\"t\":\"hallo\"}", 1000));
  TEST_ASSERT_NOT_NULL(strstr(tx(33, "{\"t\":\"erstpw\",\"pw\":\"geheim-1234\"}", 2000), "nur aus dem Heimnetz"));
  TEST_ASSERT_NOT_NULL(strstr(tx(49, "{\"t\":\"erstpw\",\"pw\":\"geheim-1234\"}", 2000), "nur aus dem Heimnetz"));
  TEST_ASSERT_NOT_NULL(strstr(tx(17, "{\"t\":\"erstpw\",\"pw\":\"kurz\"}", 2000), "mindestens 10"));
  TEST_ASSERT_EQUAL(0, g_speichern);
  TEST_ASSERT_NOT_NULL(strstr(tx(17, "{\"t\":\"erstpw\",\"pw\":\"geheim-1234\"}", 2000), "\"ok\":true"));
  TEST_ASSERT_EQUAL(1, g_speichern);
  TEST_ASSERT_TRUE(k.angemeldet(17));
  TEST_ASSERT_NOT_NULL(strstr(tx(17, "{\"t\":\"erstpw\",\"pw\":\"anderes-pw-99\"}", 3000), "schon gesetzt"));
  TEST_ASSERT_NOT_NULL(strstr(tx(17, "{\"t\":\"hallo\"}", 3000), "\"pw\":true,\"erst\":0"));
}

// 17.10.2026: von aussen vor der Anmeldung weder Name noch Erstfenster; nach der Anmeldung (TLS) wieder mit Name
void test_hallo_von_aussen() {
  TEST_ASSERT_EQUAL_STRING(
      "{\"t\":\"info\",\"name\":\"\",\"pw\":false,\"erst\":0,\"lokal\":false,\"sicher\":false,\"op\":false,\"an\":false}",
      tx(33, "{\"t\":\"hallo\"}", 1000));
  TEST_ASSERT_EQUAL_STRING(
      "{\"t\":\"info\",\"name\":\"\",\"pw\":false,\"erst\":0,\"lokal\":false,\"sicher\":true,\"op\":false,\"an\":false}",
      tx(49, "{\"t\":\"hallo\"}", 1000));
  tx(17, "{\"t\":\"erstpw\",\"pw\":\"geheim-1234\"}", 2000);
  TEST_ASSERT_NOT_NULL(strstr(tx(49, "{\"t\":\"anmelden\",\"pw\":\"geheim-1234\"}", 3000), "\"ok\":true"));
  TEST_ASSERT_NOT_NULL(strstr(tx(49, "{\"t\":\"hallo\"}", 3000), "\"name\":\"Funknoten B\""));
  TEST_ASSERT_NOT_NULL(strstr(tx(33, "{\"t\":\"hallo\"}", 3000), "\"name\":\"\""));
}

void test_erstfenster_abgelaufen() {
  TEST_ASSERT_NOT_NULL(strstr(tx(17, "{\"t\":\"hallo\"}", 600000), "\"erst\":1,"));
  TEST_ASSERT_NOT_NULL(strstr(tx(17, "{\"t\":\"erstpw\",\"pw\":\"geheim-1234\"}", 601000), "abgelaufen"));
  TEST_ASSERT_EQUAL(0, g_speichern);
}

void test_anmelden_und_rechte() {
  tx(17, "{\"t\":\"erstpw\",\"pw\":\"geheim-1234\"}", 2000);
  // Zustand: lokal ohne Anmeldung ja, Internet nein
  TEST_ASSERT_EQUAL_STRING("{\"t\":\"zustand\",\"f\":[[\"Laufzeit\",\"3 h\"],[\"Name \\\"x\\\"\",\"a\\\\b\"]]}",
                           tx(17, "{\"t\":\"zustand\"}", 3000));
  TEST_ASSERT_NOT_NULL(strstr(tx(33, "{\"t\":\"zustand\"}", 3000), "Anmeldung noetig"));
  TEST_ASSERT_NOT_NULL(strstr(tx(49, "{\"t\":\"einst\"}", 3000), "Anmeldung noetig"));
  // Klartext aus dem Internet: Anmelden verweigert, auch mit richtigem Passwort (ohne Fehlerzaehlung)
  TEST_ASSERT_NOT_NULL(strstr(tx(33, "{\"t\":\"anmelden\",\"pw\":\"geheim-1234\"}", 3000), "nur im Heimnetz"));
  TEST_ASSERT_FALSE(k.angemeldet(33));
  TEST_ASSERT_EQUAL(0, k.fehlversuche());
  // TLS aus dem Internet: ja
  TEST_ASSERT_NOT_NULL(strstr(tx(49, "{\"t\":\"anmelden\",\"pw\":\"geheim-1234\"}", 3000), "\"ok\":true"));
  TEST_ASSERT_TRUE(k.angemeldet(49));
  TEST_ASSERT_EQUAL_STRING("{\"t\":\"einst\",\"f\":[{\"k\":\"welt\",\"n\":\"Welt\",\"typ\":\"schalter\",\"v\":\"an\"}]}",
                           tx(49, "{\"t\":\"einst\"}", 3000));
  TEST_ASSERT_NOT_NULL(strstr(tx(49, "{\"t\":\"setzen\",\"k\":\"welt\",\"v\":\"aus\"}", 3000), "\"ok\":true"));
  TEST_ASSERT_EQUAL_STRING("welt", g_k);
  TEST_ASSERT_EQUAL_STRING("aus", g_v);
  TEST_ASSERT_EQUAL_STRING("{\"t\":\"setzen\",\"k\":\"welt\",\"ok\":false,\"text\":\"Wert ungueltig\"}",
                           tx(49, "{\"t\":\"setzen\",\"k\":\"welt\",\"v\":\"boese\"}", 3000));
  // Abmelden und Verbindungsende
  tx(49, "{\"t\":\"abmelden\"}", 3000);
  TEST_ASSERT_FALSE(k.angemeldet(49));
  k.zu(17);
  TEST_ASSERT_FALSE(k.angemeldet(17));
  TEST_ASSERT_EQUAL(0, k.nachricht(17, "{\"t\":\"hallo\"}", 13, 3000, out, sizeof out));
}

void test_bremse() {
  tx(17, "{\"t\":\"erstpw\",\"pw\":\"geheim-1234\"}", 2000);
  tx(17, "{\"t\":\"abmelden\"}", 2000);
  TEST_ASSERT_NOT_NULL(strstr(tx(17, "{\"t\":\"anmelden\",\"pw\":\"falsch-0001\"}", 10000), "Passwort falsch"));
  TEST_ASSERT_NOT_NULL(strstr(tx(17, "{\"t\":\"anmelden\",\"pw\":\"falsch-0002\"}", 10000), "Passwort falsch"));
  TEST_ASSERT_NOT_NULL(strstr(tx(17, "{\"t\":\"anmelden\",\"pw\":\"falsch-0003\"}", 10000), "\"warte\":5"));
  // gesperrt: auch das richtige Passwort wird nicht geprueft, auch nicht ueber eine andere Verbindung
  TEST_ASSERT_NOT_NULL(strstr(tx(49, "{\"t\":\"anmelden\",\"pw\":\"geheim-1234\"}", 12000), "\"warte\":3"));
  TEST_ASSERT_FALSE(k.angemeldet(49));
  TEST_ASSERT_NOT_NULL(strstr(tx(17, "{\"t\":\"anmelden\",\"pw\":\"falsch-0004\"}", 15000), "\"warte\":10"));
  TEST_ASSERT_NOT_NULL(strstr(tx(17, "{\"t\":\"anmelden\",\"pw\":\"geheim-1234\"}", 25000), "\"ok\":true"));
  TEST_ASSERT_EQUAL(0, k.fehlversuche());
}

void test_bremse_obergrenze() {
  tx(17, "{\"t\":\"erstpw\",\"pw\":\"geheim-1234\"}", 2000);
  uint32_t t = 10000;
  for (int i = 0; i < 20; ++i) {
    tx(17, "{\"t\":\"anmelden\",\"pw\":\"falsch-xxxx\"}", t);
    t += 400000;
  }
  TEST_ASSERT_NOT_NULL(strstr(tx(17, "{\"t\":\"anmelden\",\"pw\":\"falsch-xxxx\"}", t), "\"warte\":300"));
}

void test_pwneu() {
  tx(17, "{\"t\":\"erstpw\",\"pw\":\"geheim-1234\"}", 2000);
  tx(49, "{\"t\":\"anmelden\",\"pw\":\"geheim-1234\"}", 2000);
  TEST_ASSERT_NOT_NULL(
      strstr(tx(17, "{\"t\":\"pwneu\",\"alt\":\"geheim-1234\",\"neu\":\"kurz\"}", 3000), "neues Passwort"));
  TEST_ASSERT_NOT_NULL(
      strstr(tx(17, "{\"t\":\"pwneu\",\"alt\":\"x-falsch-xx\",\"neu\":\"neues-pw-5678\"}", 3000), "altes"));
  TEST_ASSERT_NOT_NULL(
      strstr(tx(17, "{\"t\":\"pwneu\",\"alt\":\"geheim-1234\",\"neu\":\"neues-pw-5678\"}", 3000), "\"ok\":true"));
  TEST_ASSERT_TRUE(k.angemeldet(17));
  TEST_ASSERT_FALSE(k.angemeldet(49));  // andere Sitzungen abgemeldet
  TEST_ASSERT_TRUE(passwort::pruefen("neues-pw-5678", g_gespeichert));
  TEST_ASSERT_NOT_NULL(strstr(tx(49, "{\"t\":\"anmelden\",\"pw\":\"geheim-1234\"}", 3000), "falsch"));
}

void test_kaputt() {
  const char* boese[] = {"",          "{",   "[]", "{\"t\":1}", "{\"t\":\"hallo\"", "{\"t\":\"hallo\"}x",
                         "nix", "{\"t\":\"sehr-langer-typ-name\"}"};
  for (const char* m : boese) TEST_ASSERT_EQUAL_MESSAGE(0, k.nachricht(17, m, strlen(m), 2000, out, sizeof out), m);
  TEST_ASSERT_NOT_NULL(strstr(tx(17, "{\"t\":\"bla\"}", 2000), "Anmeldung noetig"));
  TEST_ASSERT_EQUAL(0, k.nachricht(99, "{\"t\":\"hallo\"}", 13, 2000, out, sizeof out));  // unbekannte Verbindung
  // zu kleiner Ausgabepuffer: keine halbe Antwort
  TEST_ASSERT_EQUAL(0, k.nachricht(17, "{\"t\":\"zustand\"}", 15, 2000, out, 20));
}

void test_konsole_protokoll() {
  // ohne Anmeldung: nichts (auch nicht aus dem Heimnetz)
  TEST_ASSERT_NOT_NULL(strstr(tx(17, "{\"t\":\"kons\",\"b\":\"zustand\"}", 2000), "Anmeldung noetig"));
  TEST_ASSERT_NOT_NULL(strstr(tx(17, "{\"t\":\"proto\",\"ab\":0}", 2000), "Anmeldung noetig"));
  tx(17, "{\"t\":\"erstpw\",\"pw\":\"geheim-1234\"}", 2000);
  TEST_ASSERT_EQUAL_STRING("{\"t\":\"kons\",\"ok\":true ,\"text\":\"Zeile 1\\u000aZeile \\\"2\\\"\"}",
                           tx(17, "{\"t\":\"kons\",\"b\":\"zustand\"}", 2000));
  TEST_ASSERT_EQUAL_STRING("zustand", g_befehl);
  TEST_ASSERT_EQUAL_STRING("{\"t\":\"kons\",\"ok\":false,\"text\":\"unbekannter Befehl\"}",
                           tx(17, "{\"t\":\"kons\",\"b\":\"fehler\"}", 2000));
  TEST_ASSERT_NOT_NULL(strstr(tx(17, "{\"t\":\"kons\"}", 2000), "Befehl fehlt"));
  char lang[300] = "{\"t\":\"kons\",\"b\":\"";
  memset(lang + strlen(lang), 'x', 200);
  strcpy(lang + strlen(lang), "\"}");
  TEST_ASSERT_NOT_NULL(strstr(tx(17, lang, 2000), "zu lang"));
  TEST_ASSERT_EQUAL_STRING("{\"t\":\"proto\",\"ab\":42,\"bis\":44,\"text\":\"a\\u000ab\\u000a\"}",
                           tx(17, "{\"t\":\"proto\",\"ab\":42}", 2000));
  TEST_ASSERT_EQUAL_STRING("{\"t\":\"proto\",\"ab\":0,\"bis\":2,\"text\":\"a\\u000ab\\u000a\"}",
                           tx(17, "{\"t\":\"proto\"}", 2000));
  // zu kleiner Puffer: keine halbe Antwort
  TEST_ASSERT_EQUAL(0, k.nachricht(17, "{\"t\":\"kons\",\"b\":\"zustand\"}", 26, 2000, out, 30));
}


// ---------------------------------------------------------------- OP-Anmeldung per Signatur (18.10.2026)
static op::Liste g_ops;
static int g_ops_speichern = 0;
static bool ops_laden(void*, op::Liste& l) {
  l = g_ops;
  return true;
}
static bool ops_speichern(void*, const op::Liste& l) {
  g_ops = l;
  ++g_ops_speichern;
  return true;
}
static webui::Kern k2;
static void zufall_wechselnd(uint8_t* p, size_t n) {  // jede Einmal-Zahl anders (wie im Geraet)
  static uint32_t z = 1;
  for (size_t i = 0; i < n; ++i) z = z * 1103515245u + 12345u, p[i] = uint8_t(z >> 16);
}

static void op_start() {
  g_ops = op::Liste{};
  g_ops_speichern = 0;
  g_gespeichert = passwort::Hash{};
  webui::Geraet g;
  g.name = "Funknoten B";
  g.hash_laden = laden;
  g.hash_speichern = speichern;
  g.ops_laden = ops_laden;
  g.ops_speichern = ops_speichern;
  g.zufall = zufall_wechselnd;
  g.runden = 2;
  k2 = webui::Kern{};
  k2.begin(g, 1000);
  k2.offen(17, true, false);   // Heimnetz
  k2.offen(33, false, false);  // Internet, Klartext
  k2.offen(49, false, true);   // Internet, TLS
}

static const char* tx2(int id, const char* m, uint32_t t) {
  size_t n = k2.nachricht(id, m, strlen(m), t, out, sizeof out);
  out[n] = 0;
  return out;
}

// Einmal-Zahl aus der info-Antwort holen
static bool nonce_von(int id, uint32_t t, uint8_t nonce[32]) {
  const char* r = tx2(id, "{\"t\":\"hallo\"}", t);
  const char* p = strstr(r, "\"nonce\":\"");
  if (!p) return false;
  char h[65];
  memcpy(h, p + 9, 64);
  h[64] = 0;
  return op::hex_lesen(h, nonce, 32);
}

// {"t":"<t>","pk":"..","sig":".."} mit Signatur ueber die aktuelle Einmal-Zahl der Sitzung
static const char* signiert(int id, const char* t, const char* zweck, uint8_t sk_z, uint32_t zeit) {
  uint8_t nonce[32], sk[32] = {}, m[32], aux[32] = {}, sig[64], pk[32];
  sk[31] = sk_z;
  TEST_ASSERT_TRUE(nonce_von(id, zeit, nonce));
  op::nachricht(nonce, zweck, m);
  TEST_ASSERT_TRUE(schnorr_signieren(sk, m, aux, sig, pk));
  static char msg[320];
  char pkh[65], sigh[129];
  op::hex_schreiben(pk, 32, pkh);
  op::hex_schreiben(sig, 64, sigh);
  snprintf(msg, sizeof msg, "{\"t\":\"%s\",\"pk\":\"%s\",\"sig\":\"%s\"}", t, pkh, sigh);
  return tx2(id, msg, zeit);
}

static void pk_hex(uint8_t sk_z, char out[65]) {
  uint8_t sk[32] = {}, m[32] = {}, aux[32] = {}, sig[64], pk[32];
  sk[31] = sk_z;
  schnorr_signieren(sk, m, aux, sig, pk);
  op::hex_schreiben(pk, 32, out);
}

void test_op_erst_und_anmelden() {
  op_start();
  TEST_ASSERT_NOT_NULL(strstr(tx2(17, "{\"t\":\"hallo\"}", 1000), "\"nonce\":\""));
  // erster OP-Schluessel nur aus dem Heimnetz
  TEST_ASSERT_NOT_NULL(strstr(signiert(49, "erstop", "erstop", 7, 2000), "nur aus dem Heimnetz"));
  // falscher Zweck -> abgelehnt
  TEST_ASSERT_NOT_NULL(strstr(signiert(17, "erstop", "anmelden", 7, 2000), "ungueltig"));
  TEST_ASSERT_EQUAL(0, g_ops_speichern);
  TEST_ASSERT_NOT_NULL(strstr(signiert(17, "erstop", "erstop", 7, 2000), "\"ok\":true"));
  TEST_ASSERT_EQUAL(1, g_ops_speichern);
  TEST_ASSERT_TRUE(k2.angemeldet(17));
  TEST_ASSERT_NOT_NULL(strstr(tx2(17, "{\"t\":\"hallo\"}", 2100), "\"op\":true"));
  // danach weder zweiter erstop noch erstpw
  TEST_ASSERT_NOT_NULL(strstr(signiert(17, "erstop", "erstop", 9, 2200), "schon eingerichtet"));
  TEST_ASSERT_NOT_NULL(strstr(tx2(17, "{\"t\":\"erstpw\",\"pw\":\"geheim-1234\"}", 2200), "schon eingerichtet"));
  // Anmelden mit Schluessel: Klartext von aussen nein, TLS von aussen ja
  TEST_ASSERT_NOT_NULL(strstr(signiert(33, "anmelden", "anmelden", 7, 3000), "nur im Heimnetz"));
  TEST_ASSERT_NOT_NULL(strstr(signiert(49, "anmelden", "anmelden", 7, 3000), "\"ok\":true"));
  TEST_ASSERT_TRUE(k2.angemeldet(49));
  TEST_ASSERT_NOT_NULL(strstr(tx2(49, "{\"t\":\"hallo\"}", 3000), "\"name\":\"Funknoten B\""));
}

void test_op_wiederholung_und_fremd() {
  op_start();
  signiert(17, "erstop", "erstop", 7, 2000);
  // fremder Schluessel -> Fehlversuch
  TEST_ASSERT_NOT_NULL(strstr(signiert(49, "anmelden", "anmelden", 9, 3000), "Signatur falsch"));
  TEST_ASSERT_FALSE(k2.angemeldet(49));
  TEST_ASSERT_EQUAL(1, k2.fehlversuche());
  // Wiederholung einer schon benutzten Signatur: Einmal-Zahl ist neu -> abgelehnt
  uint8_t nonce[32], sk[32] = {}, m[32], aux[32] = {}, sig[64], pk[32];
  sk[31] = 7;
  TEST_ASSERT_TRUE(nonce_von(49, 3100, nonce));
  op::nachricht(nonce, "anmelden", m);
  schnorr_signieren(sk, m, aux, sig, pk);
  char pkh[65], sigh[129], msg[320];
  op::hex_schreiben(pk, 32, pkh);
  op::hex_schreiben(sig, 64, sigh);
  snprintf(msg, sizeof msg, "{\"t\":\"anmelden\",\"pk\":\"%s\",\"sig\":\"%s\"}", pkh, sigh);
  TEST_ASSERT_NOT_NULL(strstr(tx2(49, msg, 3200), "\"ok\":true"));
  tx2(49, "{\"t\":\"abmelden\"}", 3300);
  TEST_ASSERT_NOT_NULL(strstr(tx2(49, msg, 3400), "Signatur falsch"));  // gleiche Nachricht noch einmal
  TEST_ASSERT_FALSE(k2.angemeldet(49));
  // kaputte Felder
  TEST_ASSERT_NOT_NULL(strstr(tx2(49, "{\"t\":\"anmelden\",\"pk\":\"zz\",\"sig\":\"00\"}", 3500), "\"ok\":false"));
}

void test_op_verwalten() {
  op_start();
  signiert(17, "erstop", "erstop", 7, 2000);
  char a[65], b[65], c[65], d[65], msg[128];
  pk_hex(7, a), pk_hex(9, b), pk_hex(11, c), pk_hex(13, d);
  snprintf(msg, sizeof msg, "{\"t\":\"opneu\",\"pk\":\"%s\"}", b);
  TEST_ASSERT_NOT_NULL(strstr(tx2(17, msg, 3000), "\"ok\":true"));
  TEST_ASSERT_NOT_NULL(strstr(tx2(17, msg, 3000), "schon eingetragen"));
  snprintf(msg, sizeof msg, "{\"t\":\"opneu\",\"pk\":\"%s\"}", c);
  TEST_ASSERT_NOT_NULL(strstr(tx2(17, msg, 3000), "\"ok\":true"));
  snprintf(msg, sizeof msg, "{\"t\":\"opneu\",\"pk\":\"%s\"}", d);
  TEST_ASSERT_NOT_NULL(strstr(tx2(17, msg, 3000), "hoechstens 3"));
  TEST_ASSERT_NOT_NULL(strstr(tx2(17, "{\"t\":\"opliste\"}", 3000), b));
  // zweiter Schluessel kann sich anmelden
  TEST_ASSERT_NOT_NULL(strstr(signiert(49, "anmelden", "anmelden", 9, 3100), "\"ok\":true"));
  // entfernen bis auf den letzten; den letzten nicht ohne Passwort
  snprintf(msg, sizeof msg, "{\"t\":\"opweg\",\"pk\":\"%s\"}", b);
  TEST_ASSERT_NOT_NULL(strstr(tx2(17, msg, 3200), "\"ok\":true"));
  snprintf(msg, sizeof msg, "{\"t\":\"opweg\",\"pk\":\"%s\"}", c);
  TEST_ASSERT_NOT_NULL(strstr(tx2(17, msg, 3200), "\"ok\":true"));
  snprintf(msg, sizeof msg, "{\"t\":\"opweg\",\"pk\":\"%s\"}", a);
  TEST_ASSERT_NOT_NULL(strstr(tx2(17, msg, 3200), "letzter Zugang"));
  // Passwort nachtragen ohne altes (nur OP eingerichtet), danach darf der letzte Schluessel weg
  TEST_ASSERT_NOT_NULL(strstr(tx2(17, "{\"t\":\"pwneu\",\"neu\":\"geheim-1234\"}", 3300), "\"ok\":true"));
  TEST_ASSERT_NOT_NULL(strstr(tx2(17, msg, 3400), "\"ok\":true"));
  TEST_ASSERT_EQUAL(0, g_ops.n);
  // nicht angemeldet: Verwaltung gesperrt
  TEST_ASSERT_NOT_NULL(strstr(tx2(33, "{\"t\":\"opliste\"}", 3500), "Anmeldung noetig"));
}

void test_op_ohne_rueckrufe() {
  // Geraet ohne OP-Rueckrufe (setUp-Kern k): kein nonce, erstop abgelehnt
  TEST_ASSERT_NULL(strstr(tx(17, "{\"t\":\"hallo\"}", 1000), "nonce"));
  TEST_ASSERT_NOT_NULL(strstr(tx(17, "{\"t\":\"erstop\",\"pk\":\"00\",\"sig\":\"00\"}", 1000), "nicht unterstuetzt"));
}

// Geraeteeigene Nachricht ohne Anmeldung (Geraet::frei)
static int frei(void*, const char* t, const char* p, size_t n, char* text, size_t cap) {
  if (strcmp(t, "verbinden")) return -1;
  bool gut = strstr(p, "\"sig\":\"gut\"") && n > 0;
  snprintf(text, cap, gut ? "verknuepft" : "Signatur falsch");
  return gut ? 1 : 0;
}

void test_frei_ohne_anmeldung() {
  webui::Geraet g;
  g.name = "x";
  g.frei = frei;
  g.zufall = zufall;
  g.runden = 2;
  webui::Kern k3;
  k3.begin(g, 1000);
  k3.offen(33, false, false);  // Internet, Klartext, nicht angemeldet
  char o[256];
  const char* m = "{\"t\":\"verbinden\",\"sig\":\"gut\"}";
  size_t r = k3.nachricht(33, m, strlen(m), 2000, o, sizeof o);
  o[r] = 0;
  TEST_ASSERT_EQUAL_STRING("{\"t\":\"verbinden\",\"ok\":true,\"text\":\"verknuepft\"}", o);
  m = "{\"t\":\"verbinden\",\"sig\":\"boese\"}";
  r = k3.nachricht(33, m, strlen(m), 2000, o, sizeof o);
  o[r] = 0;
  TEST_ASSERT_NOT_NULL(strstr(o, "\"ok\":false"));
  TEST_ASSERT_EQUAL(0, k3.fehlversuche());  // keine gemeinsame Bremse (sonst sperrt Fremdes die OP-Anmeldung)
  // andere Nachrichten bleiben geschuetzt
  m = "{\"t\":\"einst\"}";
  r = k3.nachricht(33, m, strlen(m), 2000, o, sizeof o);
  o[r] = 0;
  TEST_ASSERT_NOT_NULL(strstr(o, "Anmeldung noetig"));
}

int main() {
  UNITY_BEGIN();
  RUN_TEST(test_hallo_und_erstpw);
  RUN_TEST(test_hallo_von_aussen);
  RUN_TEST(test_erstfenster_abgelaufen);
  RUN_TEST(test_anmelden_und_rechte);
  RUN_TEST(test_bremse);
  RUN_TEST(test_bremse_obergrenze);
  RUN_TEST(test_pwneu);
  RUN_TEST(test_kaputt);
  RUN_TEST(test_konsole_protokoll);
  RUN_TEST(test_op_erst_und_anmelden);
  RUN_TEST(test_op_wiederholung_und_fremd);
  RUN_TEST(test_op_verwalten);
  RUN_TEST(test_op_ohne_rueckrufe);
  RUN_TEST(test_frei_ohne_anmeldung);
  return UNITY_END();
}
