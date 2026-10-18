// Kern-Test bake: Vendor-IE-Statusbake kodieren/lesen, Grenzfaelle, fremde OUI/Version, Tabelle gesehener Baken.
#include <string.h>
#include <unity.h>

#include <bcon/wlan/bake.h>

using namespace bcon::bake;

void setUp() {}
void tearDown() {}

static Paket beispiel() {
  Paket p;
  p.status = kWarnung;
  strcpy(p.region, "DE10115");  // wird auf DE101 gekuerzt
  p.zaehler = 0xBEEF;
  p.peers = 7;
  p.flags = kGateway | kLongRange;
  strcpy(p.text, "Strom weg");
  return p;
}

void test_rundreise() {
  uint8_t ie[kIeMax];
  size_t n = kodieren(beispiel(), ie, sizeof ie);
  TEST_ASSERT_EQUAL(2 + 4 + kFest + 9, n);
  TEST_ASSERT_EQUAL_HEX8(0xDD, ie[0]);
  TEST_ASSERT_EQUAL(n - 2, ie[1]);
  TEST_ASSERT_EQUAL_HEX8(0x45, ie[2]);
  TEST_ASSERT_EQUAL_HEX8(0x53, ie[3]);
  TEST_ASSERT_EQUAL_HEX8(0x50, ie[4]);
  TEST_ASSERT_EQUAL(kVendorTyp, ie[5]);
  TEST_ASSERT_EQUAL(1, ie[6]);
  TEST_ASSERT_EQUAL_HEX8(0xEF, ie[6 + 7]);  // little-endian
  TEST_ASSERT_EQUAL_HEX8(0xBE, ie[6 + 8]);
  Paket q;
  TEST_ASSERT_TRUE(lesen(ie, n, q));
  TEST_ASSERT_EQUAL(kWarnung, q.status);
  TEST_ASSERT_EQUAL_STRING("DE101", q.region);
  TEST_ASSERT_EQUAL_HEX16(0xBEEF, q.zaehler);
  TEST_ASSERT_EQUAL(7, q.peers);
  TEST_ASSERT_EQUAL(kGateway | kLongRange, q.flags);
  TEST_ASSERT_EQUAL_STRING("Strom weg", q.text);
  TEST_ASSERT_TRUE(ist_unsere(ie, n));
}

void test_minimal_und_maximal() {
  uint8_t ie[kIeMax];
  Paket leer;
  size_t n = kodieren(leer, ie, sizeof ie);
  TEST_ASSERT_EQUAL(2 + 4 + kFest, n);
  Paket q;
  strcpy(q.text, "alt");
  TEST_ASSERT_TRUE(lesen(ie, n, q));
  TEST_ASSERT_EQUAL_STRING("", q.region);
  TEST_ASSERT_EQUAL_STRING("", q.text);
  TEST_ASSERT_EQUAL(0, q.zaehler);
  // langer Text wird auf kTextMax gekuerzt, Steuerzeichen -> '?'
  Paket p;
  strcpy(p.text, "12345678901234567890");
  p.text[3] = '\n';
  n = kodieren(p, ie, sizeof ie);
  TEST_ASSERT_EQUAL(kIeMax, n);
  TEST_ASSERT_TRUE(n - 2 - 4 < 32);  // Ziel der Spec: Nutzlast < 32 Byte
  TEST_ASSERT_TRUE(lesen(ie, n, q));
  TEST_ASSERT_EQUAL_STRING("123?5678901234567890", q.text);
  // Puffer zu klein
  TEST_ASSERT_EQUAL(0, kodieren(p, ie, kIeMax - 1));
  TEST_ASSERT_EQUAL(0, kodieren(p, nullptr, 0));
}

void test_region() {
  uint8_t ie[kIeMax];
  Paket p, q;
  const char* ein[] = {"10115", "de-101", "AT1010", "IE", "DE1"};
  const char* soll[] = {"DE101", "DE101", "AT101", "IE", "DE1"};
  for (size_t i = 0; i < 5; ++i) {
    strcpy(p.region, ein[i]);
    size_t n = kodieren(p, ie, sizeof ie);
    TEST_ASSERT_TRUE(lesen(ie, n, q));
    TEST_ASSERT_EQUAL_STRING(soll[i], q.region);
  }
  strcpy(p.region, "x\"1");  // ungueltig -> leer
  size_t n = kodieren(p, ie, sizeof ie);
  TEST_ASSERT_TRUE(lesen(ie, n, q));
  TEST_ASSERT_EQUAL_STRING("", q.region);
  // von Hand verdorbene Region im Paket wird abgelehnt
  strcpy(p.region, "DE101");
  n = kodieren(p, ie, sizeof ie);
  ie[6 + 2] = 'd';  // Kleinbuchstabe
  TEST_ASSERT_FALSE(lesen(ie, n, q));
  n = kodieren(p, ie, sizeof ie);
  ie[6 + 4] = 0;  // Luecke: "DE\0" + "61"
  TEST_ASSERT_FALSE(lesen(ie, n, q));
  n = kodieren(p, ie, sizeof ie);
  ie[6 + 3] = '"';
  TEST_ASSERT_FALSE(lesen(ie, n, q));
}

void test_status() {
  uint8_t ie[kIeMax];
  Paket p;
  p.status = 3;
  TEST_ASSERT_EQUAL(0, kodieren(p, ie, sizeof ie));
  p.status = kInfo;
  size_t n = kodieren(p, ie, sizeof ie);
  ie[6 + 1] = 3;  // unbekannter Status von fremdem Sender
  Paket q;
  TEST_ASSERT_FALSE(lesen(ie, n, q));
}

void test_falsche_oui_version() {
  uint8_t ie[kIeMax];
  size_t n = kodieren(beispiel(), ie, sizeof ie);
  Paket q;
  uint8_t t[kIeMax];
  memcpy(t, ie, n);
  t[0] = 0xDE;  // andere Element-ID
  TEST_ASSERT_FALSE(lesen(t, n, q));
  memcpy(t, ie, n);
  t[4] = 0x51;  // fremde OUI
  TEST_ASSERT_FALSE(lesen(t, n, q));
  TEST_ASSERT_FALSE(ist_unsere(t, n));
  memcpy(t, ie, n);
  t[5] = 2;  // anderer vendor_type
  TEST_ASSERT_FALSE(lesen(t, n, q));
  memcpy(t, ie, n);
  t[6] = 2;  // andere Version in der Nutzlast
  TEST_ASSERT_FALSE(lesen(t, n, q));
  // q bleibt bei Fehlern unveraendert
  Paket alt;
  strcpy(alt.text, "unberuehrt");
  TEST_ASSERT_FALSE(lesen(t, n, alt));
  TEST_ASSERT_EQUAL_STRING("unberuehrt", alt.text);
}

void test_kaputt_und_zu_kurz() {
  uint8_t ie[kIeMax];
  size_t n = kodieren(beispiel(), ie, sizeof ie);
  Paket q;
  TEST_ASSERT_FALSE(lesen(nullptr, n, q));
  for (size_t k = 0; k < n; ++k) TEST_ASSERT_FALSE(lesen(ie, k, q));  // jede Kuerzung: Laengenfeld zeigt ueber n
  // Laengenfeld zu klein fuer die feste Nutzlast
  uint8_t t[kIeMax];
  memcpy(t, ie, n);
  t[1] = 4 + kFest - 1;
  TEST_ASSERT_FALSE(lesen(t, n, q));
  t[1] = 3;  // unter dem Kopf
  TEST_ASSERT_FALSE(lesen(t, n, q));
  // Nutzlast zu lang (fremde/kaputte Sender): abgelehnt, kein Ueberlauf von q.text
  uint8_t gross[64];
  memset(gross, 'A', sizeof gross);
  memcpy(gross, ie, 2 + 4 + kFest);
  gross[1] = static_cast<uint8_t>(sizeof gross - 2);
  TEST_ASSERT_FALSE(lesen(gross, sizeof gross, q));
  // Laengenfeld 255 bei kurzem Puffer
  memcpy(t, ie, n);
  t[1] = 255;
  TEST_ASSERT_FALSE(lesen(t, n, q));
  // laengerer Puffer als das IE (Treiber liefert evtl. mehr): IE-Laenge zaehlt
  uint8_t mehr[kIeMax + 8];
  memset(mehr, 0x7F, sizeof mehr);
  memcpy(mehr, ie, n);
  TEST_ASSERT_TRUE(lesen(mehr, sizeof mehr, q));
  TEST_ASSERT_EQUAL_STRING("Strom weg", q.text);
}

void test_tabelle() {
  Tabelle t;
  Paket p;
  uint8_t mac[6] = {1, 2, 3, 4, 5, 0};
  for (uint8_t i = 0; i < kMaxGesehen; ++i) {
    mac[5] = i;
    p.peers = i;
    t.eintragen(mac, -50 - i, 1000 + i, p);
  }
  TEST_ASSERT_EQUAL(kMaxGesehen, t.anzahl());
  // gleiche MAC: aktualisieren
  mac[5] = 0;
  p.peers = 99;
  t.eintragen(mac, -40, 2000, p);
  TEST_ASSERT_EQUAL(kMaxGesehen, t.anzahl());
  TEST_ASSERT_EQUAL(99, t[0].paket.peers);
  TEST_ASSERT_EQUAL(-40, t[0].rssi);
  // voll: neuer Sender ersetzt den am laengsten nicht gehoerten (MAC ...01, Zeit 1001)
  mac[5] = 0x55;
  t.eintragen(mac, -300, 2100, p);  // RSSI wird begrenzt
  TEST_ASSERT_EQUAL(kMaxGesehen, t.anzahl());
  TEST_ASSERT_EQUAL(0x55, t[1].mac[5]);
  TEST_ASSERT_EQUAL(-128, t[1].rssi);
  // aufraeumen: alles aelter als 500 ms bei 2200 -> nur 2000 und 2100 bleiben
  TEST_ASSERT_EQUAL(0, t.aufraeumen(2200, 0));
  TEST_ASSERT_EQUAL(kMaxGesehen - 2, t.aufraeumen(2200, 500));
  TEST_ASSERT_EQUAL(2, t.anzahl());
  TEST_ASSERT_EQUAL(0, t[0].mac[5]);
  TEST_ASSERT_EQUAL(0x55, t[1].mac[5]);
  t.leeren();
  TEST_ASSERT_EQUAL(0, t.anzahl());
}

int main() {
  UNITY_BEGIN();
  RUN_TEST(test_rundreise);
  RUN_TEST(test_minimal_und_maximal);
  RUN_TEST(test_region);
  RUN_TEST(test_status);
  RUN_TEST(test_falsche_oui_version);
  RUN_TEST(test_kaputt_und_zu_kurz);
  RUN_TEST(test_tabelle);
  return UNITY_END();
}
