// Zerleger fuer die DM-Bedienung (KONZEPT_Ein-Ausgabe_DM-Bedienung_2026-10-09): gemeinsam fuer station
// (bcon-mbs) und mesh-Mailbox (bcon-mesh). Ohne Zustand, ohne Arduino: nur Text rein, Befehl raus.
//
//   @name Text        Mail          m | m alle | m vor 9 | m 14 | 14   Mail-Liste / lesen
//   a 14 Text         Antwort       x 14                               Mail loeschen
//   # | #t | #t vor 9 | #t 12 | #t Text | a #t 12 Text | x #t 12       Themen
//   ? | ? mail | still | laut | info | sprache en | !befehl Rest
//   @ (wer war da) | @name? (zuletzt da) | nah | unsichtbar | sichtbar | @op Text (Mail an den Betreiber)
//   verbinde <kennung> | trenne | koppeln <relay>   (Uebersetzer LoRa <-> bcon)
//
// @-Regel (Konzept §14): im b:con-DM ist jedes @ am Wortanfang ein Mail-Empfaenger, egal wo im Text, hoechstens
// 3; "@ maik" = "@maik". Text ohne @ ist nie eine Mail (Befehl oder Hilfe). In Befehlen (#thema, a, x, !) bleibt
// ein @ Text. Kein abo per DM (Konzept §12).
//
// Gross/Klein egal, Satzzeichen hinter Befehlen egal, lange und englische Formen gelten mit.
// Namen und Texte zeigen in den (veraenderten) Eingabepuffer.
#pragma once
#include <stddef.h>
#include <stdint.h>

namespace bcon {
namespace dm {

enum class Art : uint8_t {
  Leer,
  Mail,           // @name Text (text leer = "Text fehlt")
  MailListe,      // m (neue) | m alle | m vor N
  MailLesen,      // m N | N | lies N
  MailAntwort,    // a N Text
  MailLoeschen,   // x N
  ThemenListe,    // #
  ThemaNeueste,   // #t | #t vor N
  ThemaLesen,     // #t N
  ThemaSchreiben, // #t Text
  ThemaAntwort,   // a #t N Text
  ThemaLoeschen,  // x #t N
  Lage,           // ?
  Hilfe,          // ? bereich (name = bereich)
  Still,
  Laut,
  Info,
  Sprache,        // name = de | en (leer = Anzeige)
  Regeln,         // Zusatz: regeln (Betreibertext)
  Datenschutz,    // Zusatz: datenschutz
  Ping,           // Zusatz: ping (Empfang pruefen)
  Betreiber,      // !wort Rest (name = wort, klein)
  Unbekannt,      // kein Befehl: Hinweis hoechstens alle 10 min
  // b:con-Zusaetze (Nutzerin 09.10. abends): ueber @ und wenige Woerter statt WER/GESEHEN?/BBS?/HEARING?
  Wer,            // @ allein: wer war heute da
  Gesehen,        // @name? : wann war name zuletzt da (name ohne ?)
  Nah,            // nah: Stationen und direkt gehoerte Knoten in der Naehe
  Unsichtbar,     // bei @ und @name? nicht erscheinen
  Sichtbar,
  // Uebersetzer LoRa <-> bcon (Konzept bcon-mail §16/§17, 18.10.2026): name = Kennung (Hex)
  Verbinde,       // verbinde <bcon-kennung>  (nur PKI-DM, Antwort: Einmal-Code)
  Trenne,         // trenne
  Koppeln,        // koppeln <relay-kennung>  (nur vom Admin-Geraet)
};

constexpr size_t kMaxEmpf = 3;      // Empfaenger je Mail (Konzept §14)
constexpr size_t kEmpfLaenge = 24;  // Name, !knoten-id oder name@bcon-xxxx[.DE10115]

struct Befehl {
  Art art = Art::Leer;
  const char* name = "";  // Person (ohne @, bei Mail der erste vorn), Thema (ohne #), Bereich, Sprache, Betreiber-Wort
  const char* text = "";  // freier Text (Mail, Eintrag, Antwort, Betreiber-Rest)
  uint32_t nr = 0;        // Mail- bzw. Eintragsnummer (0 = fehlt)
  uint32_t vor = 0;       // Blaettern: nur Nummern < vor (0 = neueste)
  bool alle = false;      // m alle
  // Mail: alle Empfaenger in Reihenfolge, ohne Doppelte (Gross/Klein egal). @ mitten im Text bleibt im Text stehen.
  char empf[kMaxEmpf][kEmpfLaenge] = {};
  uint8_t n_empf = 0;
  bool zu_viele = false;  // mehr als kMaxEmpf verschiedene Empfaenger
};

// Zerlegt eine DM. eingabe wird veraendert (Trennstellen, Kleinschreibung der Befehlswoerter).
Befehl zerlegen(char* eingabe);

// Abstand zweier Namen (Levenshtein, ASCII ohne Gross/Klein); hoechstens max+1 (Abbruch).
// Fuer "Meintest du anna?" (Konzept §4).
unsigned abstand(const char* a, const char* b, unsigned max = 2);

const char* art_name(Art a);  // fuer Tests und Logs

}  // namespace dm
}  // namespace bcon
