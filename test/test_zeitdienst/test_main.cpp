// Kern-Test zeitdienst (aus dem Spike bcon-mbs tools/spike_zeit 04bcba9): Rechnung wie NTP, Signatur, Zulassung,
// Wiedereinspielen, Ausreisser, Mindestzahl, Binaerform der Frage. Eigene Pruefausgabe (kein Unity-Lauf).
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "bcon/system/zeitdienst.h"

using namespace bcon::zeit;

extern "C" void setUp() {}  // fuer unity.c aus tools/msvc_test.bat
extern "C" void tearDown() {}

static int ok_n, fail_n;
static void pruef(const char* name, bool ok, const char* info = "") {
  printf("%s %s%s%s\n", ok ? "OK  " : "FAIL", name, *info ? "  | " : "", info);
  ok ? ++ok_n : ++fail_n;
}

struct Geber {
  uint8_t sk[32];
  uint8_t pk[32];
  int64_t uhr_fehler;  // ms, so falsch geht seine Uhr gegenueber der Wahrheit
  uint8_t stufe;
};

static int64_t g_wahr = 1792130000000LL;  // "wahre" Unix-ms (Oktober 2026)
static uint32_t g_n;

// eine Abfrage simulieren: eigene Uhr geht um eigen_fehler falsch; hin/rueck = Netzlaufzeiten
static int abfrage(const Geber& g, int64_t eigen_fehler, int hin, int rueck, int bearbeitung,
                   const uint8_t (*zug)[32], size_t nz, Probe& p, char* f, Antwort* aus = nullptr) {
  Frage q;
  ++g_n;
  for (int i = 0; i < 8; ++i) q.nonce[i] = static_cast<uint8_t>(g_n >> (i % 4 * 8) ^ i);
  q.t1 = g_wahr + eigen_fehler;
  int64_t t2 = g_wahr + hin + g.uhr_fehler;
  int64_t t3 = t2 + bearbeitung;
  Antwort a;
  antworten(q, t2, t3, g.stufe, g.sk, a);
  uint8_t bin[kAntwort];
  kodieren(a, bin);
  Antwort b;
  dekodieren(bin, sizeof bin, b);
  if (aus) *aus = b;
  int64_t t4 = g_wahr + hin + bearbeitung + rueck + eigen_fehler;
  g_wahr += hin + bearbeitung + rueck + 50;
  return pruefen(q, b, t4, zug, nz, p, f, 96);
}

int main() {
  Geber g[5];
  uint8_t zug[5][32];
  for (int i = 0; i < 5; ++i) {
    for (int k = 0; k < 32; ++k) g[i].sk[k] = static_cast<uint8_t>(i * 40 + k + 1);
    Frage q = {};
    Antwort a;
    antworten(q, 0, 0, 0, g[i].sk, a);
    memcpy(g[i].pk, a.pk, 32);
    memcpy(zug[i], a.pk, 32);
    g[i].uhr_fehler = 0;
    g[i].stufe = 1;
  }
  char f[96], info[160];
  Probe p;

  // 1. Rechnung: eigene Uhr geht 5 s nach, symmetrische Laufzeit 40 ms -> Abweichung +5000
  int rc = abfrage(g[0], -5000, 40, 40, 2, zug, 5, p, f);
  snprintf(info, sizeof info, "Abweichung %lld ms, Laufzeit %lld ms", (long long)p.abweichung, (long long)p.laufzeit);
  pruef("NTP-Rechnung symmetrisch", rc == 0 && p.abweichung == 5000 && p.laufzeit == 80, info);
  // asymmetrisch 10/150 ms: Fehler hoechstens halbe Differenz (70 ms)
  rc = abfrage(g[0], -5000, 10, 150, 2, zug, 5, p, f);
  snprintf(info, sizeof info, "Abweichung %lld ms (Fehler %lld)", (long long)p.abweichung, (long long)(p.abweichung - 5000));
  pruef("NTP-Rechnung asymmetrisch, Fehler <= halbe Differenz", rc == 0 && llabs(p.abweichung - 5000) <= 70, info);

  // 2. Schutz
  Antwort a;
  Frage q = {{1, 2, 3, 4, 5, 6, 7, 8}, g_wahr};
  antworten(q, g_wahr + 20, g_wahr + 21, 1, g[1].sk, a);
  a.t2 += 3600000, a.t3 += 3600000;  // Zeit nachtraeglich verfaelscht (Laufzeit bleibt plausibel)
  rc = pruefen(q, a, g_wahr + 40, zug, 5, p, f, sizeof f);
  pruef("verfaelschte Zeit: Signatur ungueltig", rc == 6, f);
  antworten(q, g_wahr + 20, g_wahr + 21, 1, g[1].sk, a);
  rc = pruefen(q, a, g_wahr + 40, zug + 2, 3, p, f, sizeof f);
  pruef("Zeitgeber nicht zugelassen", rc == 2, f);
  Frage q2 = q;
  q2.nonce[0] ^= 1;
  rc = pruefen(q2, a, g_wahr + 40, zug, 5, p, f, sizeof f);
  pruef("alte Antwort wieder eingespielt (andere Frage)", rc == 1, f);
  antworten(q, g_wahr + 20, g_wahr + 21, kStufeMax, g[1].sk, a);
  rc = pruefen(q, a, g_wahr + 40, zug, 5, p, f, sizeof f);
  pruef("Stufe zu schlecht", rc == 3, f);
  antworten(q, g_wahr + 20, g_wahr + 21, 1, g[1].sk, a);
  rc = pruefen(q, a, g_wahr + 5000, zug, 5, p, f, sizeof f);
  pruef("Laufzeit zu lang", rc == 5, f);
  uint8_t kurz[10] = {};
  pruef("kaputte Binaerform abgelehnt", !dekodieren(kurz, sizeof kurz, a));

  // 3. Auswertung: 4 ehrliche (+-30 ms Uhrfehler), 1 Luegner (+1 h)
  g[1].uhr_fehler = 25, g[2].uhr_fehler = -30, g[3].uhr_fehler = 10, g[4].uhr_fehler = 3600000;
  g[2].stufe = 0;
  Probe ps[5];
  for (int i = 0; i < 5; ++i) abfrage(g[i], -5000, 20 + 5 * i, 25 + 5 * i, 1, zug, 5, ps[i], f);
  int64_t abw;
  uint8_t st;
  size_t genutzt;
  bool ok = auswerten(ps, 5, abw, st, &genutzt);
  snprintf(info, sizeof info, "Abweichung %lld ms, genutzt %u von 5, eigene Stufe %u", (long long)abw,
           (unsigned)genutzt, st);
  pruef("Luegner (+1 h) wird verworfen, Ergebnis nah an 5000", ok && genutzt == 4 && llabs(abw - 5000) <= 40 && st == 1,
        info);
  ok = auswerten(ps, 2, abw, st);
  pruef("zu wenige Quellen: Uhr wird nicht gestellt", !ok);
  Probe drei[3] = {ps[0], ps[1], ps[4]};  // 2 ehrliche + Luegner
  ok = auswerten(drei, 3, abw, st, &genutzt);
  snprintf(info, sizeof info, "genutzt %u", (unsigned)genutzt);
  pruef("2 ehrliche + 1 Luegner: keine Entscheidung", !ok, info);
  // Mehrheit luegt einheitlich -> wird uebernommen (Grenze des Verfahrens, daher nur zugelassene Zeitgeber)
  Probe vier[4] = {ps[4], ps[4], ps[4], ps[0]};
  ok = auswerten(vier, 4, abw, st);
  snprintf(info, sizeof info, "Abweichung %lld ms", (long long)abw);
  pruef("Grenze: Mehrheit der Zeitgeber luegt -> deren Zeit (bekannt, dokumentiert)", ok && abw > 3000000, info);

  {
    Frage f{{1, 2, 3, 4, 5, 6, 7, 8}, -1234567890123LL}, g;
    uint8_t b[kFrage];
    frage_kodieren(f, b);
    bool ok2 = frage_dekodieren(b, sizeof b, g) && !memcmp(f.nonce, g.nonce, 8) && f.t1 == g.t1 &&
               !frage_dekodieren(b, sizeof b - 1, g);
    pruef("Frage binaer hin und zurueck, falsche Laenge abgelehnt", ok2);
  }
  printf("\nAntwort binaer: %u Byte\n%d/%d bestanden\n", (unsigned)kAntwort, ok_n, ok_n + fail_n);
  return fail_n;
}
