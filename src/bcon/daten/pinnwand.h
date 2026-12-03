// bcon_core/pinnwand: gemeinsame Pinnwand am Box-Bus (Apache-2.0), 18.10.2026.
// Konzept: bcon-mbs docs/umbau/KONZEPT_Pinnwand_gemeinsam_2026-10-18.md (Box, Funknoten, Telefonzelle, App).
// Ersetzt die Textrahmen POST/CKIN/HELLO/SREQ der b:con-box (bis 2.1.0); nicht rueckwaertskompatibel
// (Festlegung der Nutzerin 18.10.: "alles noch im Dev-Modus").
//
// Inhalt:
//   - Listen: Absicht und Sachgebiet mit Code, Wort (zugleich Nostr-Tag-Wert), Symbol (UTF-8), Ablauf
//   - Binaerrahmen fuer ESP-NOW (<= 250 B, ohne Signatur):
//       "bP" Eintrag   (Nostr Art 4434)        "bF" Folge +1/erledigt/weg (Art 4435 bzw. 5)
//       "bC" Check-in  (Art 34431)             "bH" Hallo / "bS" Nachliefern-Anfrage (nur Bus, mit Vektoruhr)
//       "bQ" Siegel: Signatur des Ursprungs fuer das daraus gebaute Nostr-Event (pinnwand_nostr.h)
//   - Vektoruhr (je Ursprung hoechste Nummer) und Nachliefern (Antworten zeitversetzt, ein Rahmen je Aufruf)
// Kein Heap, kein Arduino: native testbar.
//
// Rahmen (little endian), Kopf immer: 'b' Kennbuchstabe | u8 Version (1)
//   bP: ursprung 6 | nr u32 | hops u8 | ziel u16 | absicht u8 | sach u8 | rest_h u16 | zeit u32 | hash 4 | frei 3 (0) |
//       name: u8 Laenge (<= 32) + Bytes | text: Rest des Rahmens (UTF-8, ohne Null)      Kopf 32 B + Name
//   bF: ursprung 6 | nr u32 (Bezug: Eintrag) | art u8 | von 6 | von_nr u32 | geheimnis 8               32 B
//       [ | bezug_id 32 ]  Nostr-Event-ID des Eintrags (fuer ["e",..], NIP-09), dann 64 B
//   bC: ursprung 6 | nr u32 | plz u32 (0 = keine) | status u8 | name: u8 Laenge (<= 32) + Bytes
//   bH/bS: Version 2, siehe abgleich.h
//   bQ: pubkey 32 | nr u32 | art u8 ('P' Eintrag, 'C' Check-in, 'F' Folge) | created_at u32 | ablauf u32 | sig 64  112 B
// Felder:
//   ursprung   erste 6 B des x-only-Schluessels des erzeugenden Geraets (Box, Funknoten, Telefonzelle), NICHT die
//              MAC (sie ginge sonst als Tag oeffentlich auf Nostr; Festlegung 18.10.); mit nr die Kennung fuer Doppelte
//   nr         je Ursprung fortlaufend ab 1 (Eintraege und Check-ins zaehlen getrennt)
//   hops       bisherige Weiterleitungen (0 = direkt), Weiterleiter setzt +1
//   ziel       Ziel-PLZ gepackt: (Land << 14) | PLZ4, Land 0 = DE, 1 = AT, 2 = CH; 0 = an alle
//   rest_h     Restlaufzeit in Stunden ab Empfang (0 = ohne Ablauf); geraeteunabhaengig, braucht keine Uhr
//   zeit       Unix-Sekunden der Erstellung, 0 = unbekannt
//   hash       erste 4 B von SHA-256(geheimnis) des Verfassers, 0 = nicht zuruecknehmbar
//   geheimnis  8 B; bF mit art erledigt/weg gilt nur, wenn hash(geheimnis) zum Eintrag passt
//
// Nostr (Uebersetzung durch Telefonzelle/Funknoten, Box-Eintraege signiert der Bote), 1:1:
//   Art 4434, content = text, created_at = zeit (0: Empfangszeit des Boten)
//     ["absicht", wort] ["sachgebiet", wort] (nur wenn sach) ["L","bcon.plz"] ["l", <plz-praefix>, "bcon.plz"] je
//     Stufe (nur wenn ziel) ["expiration", created_at + rest_h*3600] (nur wenn rest_h) ["ursprung", <12 hex>, <nr>]
//     ["hash", <8 hex>] (nur wenn gesetzt) ["name", name]
//   Art 4435: ["e", <id des Eintrags>] bzw. ["ursprung", <12 hex>, <nr>] des Bezugs, ["stand", "plus1"|"erledigt"],
//     ["geheimnis", <16 hex>]; art weg = Art 5 (NIP-09) mit denselben Tags
//   Art 34431: ["d", <plz>] ["status", "ok"|"hilfe"] ["ursprung", <12 hex>, <nr>], content = Vorname
#pragma once
#include <stddef.h>
#include <stdint.h>

namespace bcon {
namespace pinnwand {

constexpr uint8_t kVersion = 1;
constexpr uint8_t kVersion2 = 2;   // bH/bS (abgleich.h)
constexpr size_t kRahmenMax = 250;  // ESP-NOW v1
constexpr size_t kNameMax = 32;
constexpr size_t kKopfEintrag = 32;  // ohne Name

// ── Listen ──────────────────────────────────────────────────
enum Absicht : uint8_t { kSuche = 1, kBiete = 2, kInfo = 3, kTreff = 4, kChat = 5, kVermisst = 6, kAbsichtEnde };
enum Sachgebiet : uint8_t {
  kKeins = 0, kUnterkunft = 1, kTransport = 2, kNahrung = 3, kWasser = 4, kStrom = 5, kMedizin = 6, kSachEnde
};

struct Art {
  uint8_t code;
  const char* wort;    // klein, ohne Umlaut; zugleich Wert im Nostr-Tag
  const char* symbol;  // UTF-8
  uint16_t ablauf_h;   // Standard-Restlaufzeit (0 = ohne)
};
const Art* absicht(uint8_t code);     // nullptr = unbekannt
const Art* sachgebiet(uint8_t code);  // nullptr = unbekannt; 0 = kKeins hat einen Eintrag ohne Symbol
const Art* absicht_wort(const char* wort);
const Art* sachgebiet_wort(const char* wort);
// Alte Box-Typen (chat suche biete treff info unterkunft transport nahrung vermisst) abbilden.
// Sachgebiets-Typen werden zu Absicht info + Sachgebiet. false = unbekannt (dann chat, kKeins).
bool aus_typ(const char* typ, uint8_t* absicht_out, uint8_t* sach_out);
// Fuer die Anzeige alter Art: Sachgebiet-Wort, falls gesetzt, sonst Absicht-Wort.
const char* als_typ(uint8_t absicht, uint8_t sach);

// ── Rahmen ──────────────────────────────────────────────────
enum RahmenTyp : uint8_t {
  kKeinRahmen = 0, kEintragR = 'P', kFolgeR = 'F', kCheckinR = 'C', kHalloR = 'H', kAnfrageR = 'S', kSiegelR = 'Q',
  kFunktestR = 'X', kZeitR = 'Z'
};
RahmenTyp rahmen_typ(const uint8_t* p, size_t n);  // 'b' + bekannter Buchstabe + Version 1

struct Eintrag {
  uint8_t ursprung[6] = {};
  uint32_t nr = 0;
  uint8_t hops = 0;
  uint16_t ziel = 0;
  uint8_t absicht = kChat;
  uint8_t sach = kKeins;
  uint16_t rest_h = 0;
  uint32_t zeit = 0;
  uint8_t hash[4] = {};
  char name[kNameMax + 1] = {};
  const char* text = nullptr;  // beim Lesen: Zeiger in den Rahmen (nicht nullterminiert)
  uint16_t text_n = 0;
};
// Kodieren; text wird UTF-8-sicher gekuerzt, wenn er nicht passt. Liefert die Laenge oder 0.
size_t eintrag_kodieren(const Eintrag& e, uint8_t* out, size_t cap);
bool eintrag_lesen(const uint8_t* p, size_t n, Eintrag& e);
// hops im fertigen Rahmen erhoehen (Weiterleiten ohne neu zu kodieren); false = kein Eintrag
bool eintrag_hops_setzen(uint8_t* p, size_t n, uint8_t hops);

enum FolgeArt : uint8_t { kPlus1 = 1, kErledigt = 2, kWeg = 3 };
struct Folge {
  uint8_t ursprung[6] = {};  // Bezug: Eintrag (ursprung, nr)
  uint32_t nr = 0;
  uint8_t art = kPlus1;
  uint8_t von[6] = {};  // wer die Folge erzeugt (Kennung fuer Doppelte: von, von_nr)
  uint32_t von_nr = 0;
  uint8_t geheimnis[8] = {};  // bei erledigt/weg Pflicht, bei +1 Nullen
  bool hat_bezug = false;     // Event-ID des Eintrags bekannt (aus seinem Siegel gebaut)
  uint8_t bezug_id[32] = {};
};
size_t folge_kodieren(const Folge& f, uint8_t* out, size_t cap);
bool folge_lesen(const uint8_t* p, size_t n, Folge& f);
// hash = erste 4 B von SHA-256(geheimnis 8 B)
void geheimnis_hash(const uint8_t geheimnis[8], uint8_t hash[4]);
bool folge_berechtigt(const Folge& f, const uint8_t hash_des_eintrags[4]);  // +1 immer; erledigt/weg nur mit Hash

enum CheckinStatus : uint8_t { kOk = 0, kHilfe = 1 };
struct Checkin {
  uint8_t ursprung[6] = {};
  uint32_t nr = 0;
  uint32_t plz = 0;
  uint8_t status = kOk;
  char name[kNameMax + 1] = {};
};
size_t checkin_kodieren(const Checkin& c, uint8_t* out, size_t cap);
bool checkin_lesen(const uint8_t* p, size_t n, Checkin& c);

// Funktest (Feldtest 20.10.2026, Tafel Nr. 21): 1 Rahmen je Sekunde in beiden Arten (normal + LR); der Empfaenger
// trennt die Arten an der Empfangsrate und zaehlt je Absender (Quote, rssi). Wird nie weitergeleitet.
//   'b' 'X' | Version 1 | absender 6 | nr u32 LE | tx_dbm int8 (127 = unbekannt)
//   | partner 6 (zuletzt gehoerter bX-Absender, 0 = keiner) | p_rssi int8 (127 = keiner) | p_quote u8 (0..100 %,
//     255 = unbekannt; die bessere der beiden Arten seit Beginn) | p_lr u8 (Bit0 normal, Bit1 LR in den letzten 5 s)
//   = 23 B. Rueckrichtung (Wunsch mesh 20.10.): die Box unterwegs sieht, wie gut der Dachknoten sie hoert.
constexpr size_t kFunktestLen = 23;
constexpr int8_t kTxUnbekannt = 127;
constexpr uint8_t kQuoteUnbekannt = 255;
struct Funktest {
  uint8_t absender[6] = {};
  uint32_t nr = 0;
  int8_t tx_dbm = kTxUnbekannt;
  uint8_t partner[6] = {};
  int8_t p_rssi = kTxUnbekannt;
  uint8_t p_quote = kQuoteUnbekannt;
  uint8_t p_lr = 0;
};
size_t funktest_kodieren(const Funktest& f, uint8_t* out, size_t cap);
bool funktest_lesen(const uint8_t* p, size_t n, Funktest& f);

// Zeit im Verbund (Konzept Pinnwand §13, Tafel Nr. 25, 20.10.2026). Rundruf von Geraeten mit eigener Primaerquelle
// (NTP ueber Uplink, GPS, RDS) alle 60 s, nie weitergeleitet; wer die Zeit nur aus bZ hat, sendet keinen.
//   'b' 'Z' | Version 1 | zeit_ms u64 LE | guete | stufe | ursprung 6 | sig 64   = 83 B (passt in LoRa)
//   sig = BIP-340 mit dem Geraeteschluessel ueber SHA-256("BCZ0" | zeit_ms | guete | stufe | ursprung)
//   (pinnwand_nostr: zeit_siegeln/zeit_pruefen). Der volle Schluessel steht nicht im Rahmen: der Empfaenger prueft
//   gegen seine Liste zugelassener Zeitgeber (ursprung = erste 6 B des Schluessels).
// Grenze: ein Rundruf hat keine Nonce; ein wiederholter alter bZ ist gueltig signiert. Abhilfe: frische Proben
// (10 min), Einigkeit mehrerer Quellen, bei laufender eigener Uhr nur kleine Korrekturen (Aufrufer).
constexpr size_t kZeitLen = 83;
enum ZeitGuete : uint8_t { kGueteKeine = 0, kGueteHandy = 1, kGueteMesh = 2, kGueteRds = 3, kGueteNtp = 4, kGueteGps = 5 };
constexpr uint8_t kZeitStufeMax = 8;  // wie zeitdienst::kStufeMax
struct Zeit {
  uint64_t zeit_ms = 0;  // Unix-Millisekunden beim Senden
  uint8_t guete = kGueteKeine;
  uint8_t stufe = 0;     // 0 = GPS bzw. NTP-Server selbst, 1 = direkt davon geholt, ...
  uint8_t ursprung[6] = {};
  uint8_t sig[64] = {};
};
size_t zeit_kodieren(const Zeit& z, uint8_t* out, size_t cap);
bool zeit_lesen(const uint8_t* p, size_t n, Zeit& z);
void zeit_nachricht(const Zeit& z, uint8_t hash[32]);  // SHA-256 ueber den Signaturtext

// Auswahl beim Empfaenger: je Ursprung die neueste Probe der letzten 10 min.
//  (a) ein zugelassener Zeitgeber mit stufe <= 1 genuegt (beste Guete, dann kleinste Stufe, Gleichstand: Median);
//  (b) sonst mindestens 3 zugelassene, die auf 2 s uebereinstimmen (Median, Ausreisser weg);
//  (c) nur wenn fremde_mehrheit: mindestens kFremdeMin verschiedene, auch unbekannte Ursprunge auf 2 s einig
//      (Notloesung ohne Schluesselliste; Signatur dann nicht pruefbar);
//  sonst keine Uhr. Zeiten als monotone Empfaenger-Uhr (ms, z. B. esp_timer), keine 32-Bit-millis.
// Weg (mesh 20.10.): ueber LoRa gekommene bZ (Laufzeit unbestimmt, gemessen -14..+2 s) zaehlen mit Stufe + 1 und
// 10 s Einigkeit, und nur, wenn keine frische ESP-NOW-Probe da ist. Wiederholung: eine Probe, deren zeit_ms nicht
// neuer ist als die zuletzt angenommene desselben Ursprungs, wird verworfen.
enum ZeitWeg : uint8_t { kWegEspNow = 0, kWegLora = 1 };
class Zeitwahl {
 public:
  static constexpr int kProben = 8;
  static constexpr uint64_t kFrischMs = 600000;
  static constexpr int64_t kEinigMs = 2000;
  static constexpr int64_t kEinigLoraMs = 10000;
  static constexpr int kFremdeMin = 3;
  bool fremde_mehrheit = false;
  // bekannt: Signatur mit einem zugelassenen Schluessel geprueft (zeit_pruefen). false = verworfen (Wiederholung)
  bool probe(const Zeit& z, bool bekannt, uint64_t empfang_ms, uint8_t weg = kWegEspNow);
  bool ergebnis(uint64_t jetzt_ms, uint64_t& unix_ms, uint8_t* guete = nullptr, uint8_t* stufe = nullptr,
                int* quellen = nullptr) const;
  int anzahl(uint64_t jetzt_ms) const;  // frische Proben

 private:
  bool waehlen(bool lora, uint64_t jetzt_ms, uint64_t& unix_ms, uint8_t* guete, uint8_t* stufe, int* quellen) const;
  struct P {
    bool belegt = false;
    uint8_t u[6];
    int64_t versatz;  // zeit_ms - empfang_ms
    uint64_t zeit_ms;
    uint8_t guete, stufe;  // stufe ueber LoRa schon + 1
    bool bekannt, lora;
    uint64_t t;
  } p_[kProben];
};

// ── Siegel ──────────────────────────────────────────────────
struct Siegel {
  uint8_t pubkey[32] = {};  // x-only-Schluessel des Ursprungs; ursprung = pubkey[0..6]
  uint32_t nr = 0;          // Bezug: (ursprung, nr) des Eintrags / Check-ins / der Folge (von, von_nr)
  uint8_t art = kEintragR;  // 'P', 'C' oder 'F'
  uint32_t created_at = 0;  // Unix-Sekunden (Pflicht, > 0)
  uint32_t ablauf = 0;      // NIP-40 expiration, 0 = ohne
  uint8_t sig[64] = {};
};
size_t siegel_kodieren(const Siegel& s, uint8_t* out, size_t cap);
bool siegel_lesen(const uint8_t* p, size_t n, Siegel& s);

// ── Vektoruhr, Hallo und Nachliefern-Anfrage ────────────────
struct Uhr {
  static constexpr int kMax = 64;   // im Speicher; je Rahmen hoechstens 20 (bS Version 2 in Teilen, abgleich.h)
  struct E {
    uint8_t u[6];
    uint32_t nr;
  };
  E e[kMax];
  uint8_t n = 0;
  // hoechste bekannte Nummer je Ursprung merken (nur groesser); false = Uhr voll und Ursprung neu
  bool setzen(const uint8_t u[6], uint32_t nr);
  uint32_t wert(const uint8_t u[6]) const;  // 0 = unbekannt
};
// bH/bS: nur noch Version 2 (abgleich.h); Version 1 entfaellt (keine Rueckwaertskompatibilitaet, Nutzerin 18.10.).

// Nachliefern: Antwort auf Hallo/Anfrage. Das Projekt liefert die Eintraege aus seiner Ablage (neueste zuerst,
// Nummern der Ablage von hoechste() abwaerts bis niedrigste()); gesendet wird, was die Gegenstelle laut ihrer Uhr
// noch nicht hat und nicht von ihr selbst stammt. Je loop()-Aufruf hoechstens ein Rahmen je Auftrag.
struct Lieferquelle {
  uint32_t (*hoechste)(void* ctx) = nullptr;
  uint32_t (*niedrigste)(void* ctx) = nullptr;
  // Eintrag num lesen; text in puffer (cap), e.text zeigt darauf. false = nicht (mehr) vorhanden
  bool (*lesen)(uint32_t num, Eintrag& e, char* puffer, size_t cap, void* ctx) = nullptr;
  void (*senden)(const uint8_t* p, size_t n, void* ctx) = nullptr;
  // optional: Siegel zu Eintrag num (true = vorhanden); wird als bQ unmittelbar VOR dem bP gesendet
  bool (*siegel)(uint32_t num, Siegel& s, void* ctx) = nullptr;
  void* ctx = nullptr;
  uint8_t hops_sync = 5;  // hops in gelieferten Rahmen (Box: TTL - 2, damit noch 2 Weiterleitungen gehen)
};

// NICHT MEHRFACH AUFRUFBAR (03.12.2026): loop() nutzt statische Arbeitspuffer (Text, Rahmen). Nur ein
// Nachliefern-Objekt je Geraet und nur aus einem Task bedienen.
class Nachliefern {
 public:
  static constexpr int kAuftraege = 2;   // je Auftrag eine Uhr-Kopie (641 B); RAM sparen (19.10.2026)
  void begin(const Lieferquelle& q) { q_ = q; }
  // Auftrag fuer ziel anlegen bzw. den gleichen (ziel, art) ersetzen. false = alle belegt (verworfen() + 1)
  bool auftrag(const uint8_t ziel[6], const Uhr& uhr, int max_rahmen, uint32_t jetzt, uint32_t start_in_ms,
               uint16_t abstand_ms, RahmenTyp art);
  void loop(uint32_t jetzt);
  uint32_t verworfen() const { return verworfen_; }
  uint32_t gesendet() const { return gesendet_; }
  uint32_t ausgelassen() const { return ausgelassen_; }
  bool aktiv() const;
  // Unterdrueckung: jeden empfangenen Eintrag melden. Was nach dem Start eines Auftrags schon ein anderer
  // gesendet hat, liefert dieser Auftrag nicht noch einmal (Ring der letzten 32 gehoerten Kennungen).
  void gehoert(const uint8_t ursprung[6], uint32_t nr, uint32_t jetzt);
  // Unterdrueckung an/aus (LoRa-DMs: aus, dort hoert kein Dritter mit)
  void unterdruecken(bool an) { unterdruecken_ = an; }
  // Budget: hoechstens so viele Rahmen je Minute ueber alle Auftraege (0 = ohne); darueber wird pausiert
  void budget(int rahmen_je_min) { budget_ = rahmen_je_min; }
  uint32_t gebremst() const { return gebremst_; }

 private:
  struct Auftrag {
    bool belegt = false;
    uint8_t ziel[6];
    Uhr uhr;
    uint32_t cur = 0, low = 0;
    int sent = 0, max = 0;
    uint32_t naechst = 0, start = 0;
    uint16_t abstand = 0;
    RahmenTyp art = kHalloR;
  };
  bool schon_gehoert(uint32_t key, uint32_t seit) const;
  Lieferquelle q_;
  Auftrag a_[kAuftraege];
  struct Gehoert {
    uint32_t key, t;
  } gehoert_[32] = {};
  uint8_t gehoert_n_ = 0;
  uint32_t verworfen_ = 0, gesendet_ = 0, ausgelassen_ = 0, gebremst_ = 0;
  bool unterdruecken_ = true;
  int budget_ = 0, im_fenster_ = 0;
  uint32_t fenster_start_ = 0;
};

// ── Kennung ─────────────────────────────────────────────────
// Eine Kennung fuer alle b:con-Inhalte: (ursprung 6 B, nr u32). Hash fuer FpTable/Flood ueber die 10 Bytes
// (FNV-1a, nie 0) - Box, Funknoten, Relay und talk-Bruecke rechnen gleich.
uint32_t kennung_key(const uint8_t ursprung[6], uint32_t nr);
void ursprung_aus_pubkey(const uint8_t pubkey[32], uint8_t ursprung[6]);

// Hilfen
void mac_text(const uint8_t m[6], char out[18]);  // "AA:BB:CC:DD:EE:FF"
bool mac_lesen(const char* s, uint8_t m[6]);       // akzeptiert mit oder ohne ':'

}  // namespace pinnwand
}  // namespace bcon
