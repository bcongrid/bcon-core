// bcon_core/talk: Sprechfunk (PTT, halbduplex) ueber ESP-NOW und Nostr-Relays (Apache-2.0).
// Konzept: bcon-talk/docs/KONZEPT_talk_2026-10-07.md (§5-7, §10, §15-17); Festlegung 16.10.2026 (Nutzerin):
// Codec2 1600 Standard, kodiert wird im Handy (App), der Server reicht fertige Codec-Rahmen nur weiter.
//
// Codec-neutral: Eine Uebertragung (Taste druecken bis loslassen) besteht aus Kopf, Sprachpaketen und Ende mit
// Schnorr-Signatur ueber den ganzen Strom (Muster M17-Stream-Signatur, Lexikon K09-09). Der Inhalt bleibt hoerbar,
// der Absender ist pruefbar. Keine Heap-Anforderung, kein Arduino: nativ getestet.
//
// ESP-NOW-Rahmen (hoechstens 250 B, little endian):
//   'b' 'T' | Version<<4 | Typ | TTL<<4 | Hops | Ursprung u32 | Strom u16 | Nr u8 | Nutzlast
//   TTL (17.10.2026): so oft darf der Rahmen noch weitergeleitet werden (0..15, 0 = nicht mehr); Hops = bisherige
//   Weiterleitungen (0 = direkt vom Sprecher). Beim Weiterleiten: Hops + 1, TTL = min(TTL - 1, eigene Grenze).
//   Typ 1 Kopf  (Nr 0, zweimal senden): Codec u8 | Flags u8 | Ziel u32 | Zeit u32 | Name 6 B (Base40) |
//                                       Schluessel 32 B (x-only) | Regionlaenge u8 | Region | Gruppe u16
//                                       (Gruppe seit 17.10.2026; aeltere Koepfe ohne Gruppe = 0 bleiben lesbar)
//   Typ 2 Sprache (Nr 1..250): Codec-Rahmen (feste Groesse hintereinander; Opus: je Rahmen Laenge u8 + Bytes)
//   Typ 3 Ende  (Nr 255): Anzahl Sprachpakete u8 | Signatur 64 B
//   Typ 4 Text  (Nr 254, Strom = Nachrichtennummer): Ziel u32 | Flags u8 | Zeit u32 | [Gruppe u16, wenn Flag 0x80] |
//                Name 6 B | Schluessel 32 B | Textlaenge u16 | Text (UTF-8) |
//                Signatur 64 B ueber SHA-256("bcon-chat1" | Nutzlast ohne Signatur)
//   Typ 5 Bake  (Nr 253, Strom = Zaehler): Name 6 B | Funkmodus u8 | Kanal u8 | Art u8 |
//                Schluessel 32 B | Signatur 64 B ueber SHA-256("bcon-bake1" | Nutzlast ohne Signatur)   (116 B)
//                Art: Bits 0-2 = 0 Bake, 1 Modus-Ansage, 2 Ruf "wer da", 4 Kanal-Ansage (3 nicht mehr vergeben);
//                Bit 7 = "Papagei, ignorier mich" (signiert, damit kein anderer es fuer einen setzen kann)
//   Typ 6 Steuer (Nr 252, Strom = Kennung): Unterart u8 | Daten (unsigniert; Bedeutung legt das Projekt fest,
//                bcon-talk: Traceroute, Ping, Nachbarliste)
//   Text-Rahmen duerfen mit ESP-NOW v2 bis 1470 B lang sein; Sprachrahmen bleiben <= 250 B (v1-Geraete hoeren mit).
// Ursprung = erste 4 Byte des Schluessels. Weiterleiten: bcon::Flood mit origin = Ursprung, seq = seq_von().
//
// Signatur: BIP-340 ueber SHA-256("bcon-talk1" | Kopf-Nutzlast | je Sprachpaket i = 1..n: i u8 | Laenge u8 | Daten).
//
// Kompaktform einer ganzen Uebertragung (Sprachbox, Nostr):
//   1 | Kopflaenge u8 | Kopf-Nutzlast | n u8 | n x (Laenge u8 | Daten) | Signatur 64 B
//   Fehlende Pakete haben Laenge 0 (dann ist die Signatur nicht pruefbar, das Abspielen fuellt die Luecke).
//
// Nostr: Art 4420 (regulaer, wird gespeichert = Sprachnachricht), Inhalt = Base64 eines Teils der Kompaktform
// (hoechstens kNostrTeil Bytes, damit das Event auch versiegelt unter 3 800 B bleibt, Grenze des C3-Relays).
// Tags: ["talk","<kennung 16 hex>","<teil>","<anzahl>"], ["alt","b:con-Sprechfunk"], offen zusaetzlich die
// PLZ-Labels (bcon/region), versiegelt ["p","<empfaenger>"] und Inhalt mit NIP-44 an den Empfaenger.
#pragma once
#include <stddef.h>
#include <stdint.h>

#include "../krypto/sha256.h"

namespace bcon {
namespace talk {

constexpr uint8_t kVersion = 1;
constexpr size_t kKopfLen = 11;            // Rahmenkopf bis einschliesslich Nr
constexpr size_t kMaxRahmen = 250;         // ESP-NOW v1
constexpr size_t kMaxRahmenV2 = 1470;      // ESP-NOW v2 (nur Text-Rahmen)
constexpr uint8_t kNrText = 254, kNrBake = 253, kNrSteuer = 252;
constexpr uint8_t kTtlStandard = 7, kTtlMax = 15;
constexpr size_t kBakeNutz = 6 + 3 + 32 + 64;
constexpr size_t kTextFest = 4 + 1 + 4 + 2 + 6 + 32 + 2 + 64;  // Nutzlast ohne Text (mit Gruppe)
constexpr size_t kMaxTextV1 = kMaxRahmen - kKopfLen - kTextFest;  // 124
constexpr size_t kMaxSprache = kMaxRahmen - kKopfLen;
constexpr uint8_t kNrKopf = 0, kNrEnde = 255, kMaxPakete = 250;
constexpr size_t kMaxRegion = 12;
constexpr size_t kMaxKopfNutz = 1 + 1 + 4 + 4 + 6 + 32 + 1 + kMaxRegion + 2;  // 63
constexpr uint32_t kNostrArt = 4420;
constexpr size_t kNostrTeil = 1600;
constexpr uint32_t kHoechstdauerMs = 30000;  // §7

enum Typ : uint8_t { kKopf = 1, kSprache = 2, kEnde = 3, kText = 4, kBake = 5, kSteuer = 6 };

enum Flag : uint8_t {
  kVorrang = 0x01,     // Durchsage (Prio 1): darf eine belegte Gruppe unterbrechen; gilt nur von OP-Schluesseln
  kSprachbox = 0x02,   // auch speichern (Gruppenverlauf/Anrufbeantworter)
  kZielGeraet = 0x04,  // Ziel ist ein Geraet (4-Byte-Praefix), sonst eine Sprechgruppe (Base40)
  kZielName = 0x08,    // Ziel ist ein Rufname (ziel = rufname_ziel(name)), privat wie kZielGeraet
  kEcho = 0x10,        // Rueckspielung eines Papageis (Testmodus); wird nie erneut gespiegelt
  kPrioMaske = 0x60,   // Prioritaet in Bit 5-6: 0 normal, 1 Durchsage (setzt zusaetzlich kVorrang)
  kMitGruppe = 0x80,   // nur Text: Gruppe u16 folgt auf die Zeit
};
// Prioritaet 0 oder 1 (18.10.2026: nur noch normal und Durchsage; aeltere Rahmen mit 2/3 gelten als 1)
inline uint8_t prio_von(uint8_t flags) { return (flags & kPrioMaske) ? 1 : 0; }
inline uint8_t mit_prio(uint8_t flags, uint8_t prio) {
  flags = (uint8_t)(flags & ~kPrioMaske);
  return prio ? (uint8_t)(flags | (1 << 5) | kVorrang) : (uint8_t)(flags & ~kVorrang);
}
// Bake-Arten (Bits 0-2 von Bake::art) und Merker (Bit 7)
enum BakeArt : uint8_t { kBakeNormal = 0, kBakeModus = 1, kBakeRuf = 2, kBakeKanal = 4 };  // 3 nicht mehr vergeben
constexpr uint8_t kBakeIgnorieren = 0x80;
// Senden: TTL fuer alle selbst gebauten Rahmen (Vorgabe 7; das Projekt stellt es aus der Einstellung ein)
void ttl_setzen(uint8_t ttl);
uint8_t ttl_eigen();

// Codec-Kennungen. Codec2-Modi nach codec2.h; Rahmenbytes = (Bits + 7) / 8.
enum Codec : uint8_t {
  kCodec2_3200 = 1,
  kCodec2_2400 = 2,
  kCodec2_1600 = 3,  // Standard (16.10.2026)
  kCodec2_1400 = 4,
  kCodec2_1300 = 5,
  kCodec2_1200 = 6,
  kCodec2_700C = 8,  // schlechte Strecken, LoRa
  kOpus8k = 0x20,    // Rahmen variabler Groesse
  kCvsd16 = 0x30,    // Notloesung C3 ohne Handy
};

struct CodecInfo {
  uint8_t id;
  uint16_t rahmen_ms;    // Dauer eines Codec-Rahmens
  uint8_t rahmen_bytes;  // 0 = variabel (Laenge u8 vor jedem Rahmen)
  uint16_t paket_ms;     // Vorgabe fuer ein Sprachpaket auf ESP-NOW
  const char* name;
};
const CodecInfo* codec_info(uint8_t id);  // nullptr = unbekannt (dann nur weiterreichen)

// Base40 nach M17 (0 = Ende, 1-26 A-Z, 27-36 0-9, 37 '-', 38 '/', 39 '.'), Kleinbuchstaben werden gross.
// Erstes Zeichen = niedrigste Stelle. Name bis 9 Zeichen in 6 B, Sprechgruppe bis 6 Zeichen in u32.
bool base40_packen(const char* s, uint64_t& v, size_t max_zeichen);
size_t base40_entpacken(uint64_t v, char* out, size_t cap);  // Laenge ohne Nullbyte
bool gruppe(const char* name, uint32_t& id);                 // "ALLE", "@lage" -> id; '@' am Anfang erlaubt
constexpr uint32_t kGruppeAlle = 1 + 40 * (12 + 40 * (12 + 40 * 5));  // "ALLE"

// Rufname (16.10.2026, Nutzerin): 3-9 Zeichen A-Z, 0-9, '-'; Kleinbuchstaben werden gross. Kein Amateurfunk-
// Rufzeichen (bcon-talk ist kein Amateurfunk) - rufname_wie_afu() erkennt die typische Form nur zum Warnen.
// Im Rahmen steht der Name Base40 in 6 B (bis 9 Zeichen, alte Eintraege bleiben lesbar).
constexpr size_t kRufnameMin = 3, kRufnameMax = 9;
bool rufname_normalisieren(const char* in, char* out, size_t cap);  // false = leer, zu lang, falsches Zeichen
bool rufname_wie_afu(const char* name);  // ^([A-Z]{1,2}|[0-9][A-Z]|[A-Z][0-9])[0-9][A-Z]{1,4}$
// Ziel "@NAME": bis 9 Zeichen passen nicht Base40 in 32 Bit, darum FNV-1a ueber den normalisierten Namen (nie 0).
uint32_t rufname_ziel(const char* name);

struct Kopf {
  uint8_t codec = kCodec2_1600;
  uint8_t flags = 0;
  uint32_t ziel = kGruppeAlle;
  uint32_t zeit = 0;            // Unix-Zeit beim Druecken (0 = unbekannt)
  char name[10] = "";           // Anzeigename, Base40-Zeichen
  uint8_t schluessel[32] = {};  // x-only
  char region[kMaxRegion + 1] = "";
  uint16_t gruppe = 0;          // wie CTCSS: 0 = offen (hoert alles); Weiterleiten ist davon unabhaengig
};
uint32_t ursprung_von(const uint8_t schluessel[32]);
size_t kopf_schreiben(const Kopf& k, uint8_t* out, size_t cap);  // Nutzlast; 0 = ungueltig
bool kopf_lesen(const uint8_t* p, size_t n, Kopf& k);

// Ein empfangener Rahmen (Zeiger in den Puffer des Aufrufers)
struct Rahmen {
  Typ typ;
  uint8_t hops;
  uint8_t ttl;
  uint32_t ursprung;
  uint16_t strom;
  uint8_t nr;
  const uint8_t* nutz;
  size_t n;
};
bool ist_talk(const uint8_t* p, size_t n);  // 'b' 'T' und Version passen
bool rahmen_lesen(const uint8_t* p, size_t n, Rahmen& r);
inline uint32_t seq_von(const Rahmen& r) { return (uint32_t)r.strom << 8 | r.nr; }
// Kopie fuer die Weiterleitung mit Hops + 1 und TTL = min(TTL - 1, ttl_max). Liefert die Laenge oder 0, wenn
// der Rahmen nicht mehr weitergeleitet werden darf (TTL verbraucht). immer = trotzdem, TTL bleibt >= 1.
size_t weiterleitung(const uint8_t* p, size_t n, uint8_t* out, size_t cap, uint8_t ttl_max = kTtlMax,
                     bool immer = false);

// ---- Text (Chat) --------------------------------------------------------------------------------------------
struct Text {
  uint32_t ziel = kGruppeAlle;
  uint8_t flags = 0;            // kVorrang, kZielGeraet, Prioritaet
  uint32_t zeit = 0;
  uint16_t gruppe = 0;
  char name[10] = "";
  uint8_t schluessel[32] = {};  // beim Lesen gesetzt (beim Bauen aus sk)
  const uint8_t* text = nullptr;
  size_t text_n = 0;
};
// Text-Rahmen bauen und signieren. cap begrenzt die Groesse (kMaxRahmen fuer v1, kMaxRahmenV2 fuer v2).
// Liefert die Rahmenlaenge oder 0 (Text leer/zu lang, Name ungueltig, sk ungueltig).
size_t text_bauen(const uint8_t sk[32], const Text& t, uint16_t nummer, uint8_t* out, size_t cap,
                  const uint8_t* aux32 = nullptr);
// Text-Rahmen lesen und pruefen (Signatur, Ursprung = Schluesselpraefix). t.text zeigt in den Rahmen.
bool text_lesen(const Rahmen& r, Text& t);

// ---- Bake (Funkmodus melden / Wechsel ankuendigen) -----------------------------------------------------------
struct Bake {
  char name[10] = "";
  uint8_t modus = 0;     // Bedeutung legt das Projekt fest (bcon-talk: 0 espnow, 1 lr, 2 v2, 3 v2lr)
  uint8_t kanal = 1;
  uint8_t art = 0;       // 0 = regelmaessige Bake, 1 = Ankuendigung eines Wechsels (modus = neuer Modus)
  uint8_t schluessel[32] = {};
};
size_t bake_bauen(const uint8_t sk[32], const Bake& b, uint16_t zaehler, uint8_t* out, size_t cap,
                  const uint8_t* aux32 = nullptr);
bool bake_lesen(const Rahmen& r, Bake& b);  // prueft Signatur und Ursprung

// ---- Steuerrahmen (unsigniert) --------------------------------------------------------------------------------
// ursprung = eigener Ursprung (Schluesselpraefix), kennung = Strom (z. B. Anfrage-Nummer). Liefert die Laenge.
size_t steuer_bauen(uint32_t ursprung, uint8_t unterart, uint16_t kennung, const uint8_t* daten, size_t n,
                    uint8_t* out, size_t cap);

// Laufender Hash fuer die Strom-Signatur
class StromHash {
 public:
  void start(const uint8_t* kopf_nutz, size_t n);
  void paket(uint8_t nr, const uint8_t* d, size_t n);
  void ende(uint8_t out[32]);
 private:
  Sha256 s_;
};

// ---- Senden -------------------------------------------------------------------------------------------------
// Ablauf: beginnen() -> Kopf-Rahmen (zweimal senden); fuer jeden Codec-Rahmen aus der App rahmen() -> ab und zu ein
// volles Sprachpaket; loslassen: rest() (letztes Paket, evtl. 0) und ende() (Ende-Rahmen mit Signatur).
// Optional sammelt der Sender die Kompaktform (fuer Nostr/Sprachbox), wenn ein Puffer gegeben ist.
class Sender {
 public:
  // sk: privater Schluessel; der x-only-Schluessel im Kopf wird daraus gesetzt. Liefert die Kopf-Rahmenlaenge.
  size_t beginnen(const uint8_t sk[32], const Kopf& k, uint16_t strom, uint8_t* out, size_t cap,
                  uint8_t* kompakt = nullptr, size_t kompakt_cap = 0);
  // Einen Codec-Rahmen anfuegen (bei variablem Codec mit Laengenbyte). Liefert die Laenge eines fertigen
  // Sprachpakets in out oder 0 (gesammelt). Nach Hoechstdauer oder Paket 250 nimmt er nichts mehr an (voll()).
  size_t rahmen(const uint8_t* d, size_t n, uint8_t* out, size_t cap);
  size_t rest(uint8_t* out, size_t cap);
  size_t ende(uint8_t* out, size_t cap, const uint8_t* aux32 = nullptr);
  bool aktiv() const { return aktiv_; }
  bool voll() const { return voll_; }
  uint32_t ursprung() const { return ursprung_; }
  uint16_t strom() const { return strom_; }
  uint8_t pakete() const { return nr_; }
  uint32_t dauer_ms() const { return dauer_ms_; }
  size_t kompakt_laenge() const { return k_ok_ ? k_len_ : 0; }  // nach ende(): Kompaktform fertig

 private:
  size_t paket_bauen(uint8_t* out, size_t cap);
  void k_put(const uint8_t* d, size_t n);
  uint8_t sk_[32];
  uint8_t kopf_[kMaxKopfNutz];
  size_t kopf_n_ = 0;
  uint8_t sammel_[kMaxSprache];
  size_t sammel_n_ = 0;
  uint16_t sammel_ms_ = 0;
  const CodecInfo* ci_ = nullptr;
  uint32_t ursprung_ = 0, dauer_ms_ = 0;
  uint16_t strom_ = 0, paket_ms_ = 0;
  uint8_t nr_ = 0;
  bool aktiv_ = false, voll_ = false;
  StromHash h_;
  uint8_t* k_ = nullptr;
  size_t k_cap_ = 0, k_len_ = 0, k_anzahl_pos_ = 0;
  bool k_ok_ = false;
};

// ---- Empfangen ----------------------------------------------------------------------------------------------
// Sammelt bis zu kSlots gleichzeitige Uebertragungen (verschiedene Gruppen/Sprecher), spielt jede mit fester
// Verzoegerung gleichmaessig ab (Jitterpuffer, §17: 0,5-1 s erlaubt) und meldet Luecken. Speicher stellt der
// Aufrufer (je Slot daten_cap Bytes, z. B. 8 KB = 40 s Codec2 1600).
struct Ausgabe {
  int slot;
  uint32_t ursprung;
  uint16_t strom;
  uint8_t nr;             // Sprachpaket 1..n
  const uint8_t* daten;   // nullptr = Luecke (verloren/zu spaet): Rauschen fuellen
  size_t n;
  uint16_t dauer_ms;      // Dauer des Pakets bzw. der Luecke
};
struct Ergebnis {         // nach Abschluss einer Uebertragung
  int slot;
  Kopf kopf;
  bool kopf_da, ende_da;
  uint8_t pakete, fehlend;
  bool signatur_ok;       // nur bei vollstaendigem Strom pruefbar
};
struct EmpfangStats {
  uint32_t rahmen = 0, kaputt = 0, kopf = 0, sprache = 0, ende = 0, zu_spaet = 0, verdraengt = 0, luecken = 0;
  uint32_t fertig = 0, sig_ok = 0, sig_falsch = 0;
};

class Empfang {
 public:
  static constexpr int kSlots = 3;
  // speicher: kSlots * daten_cap Bytes. verzoegerung_ms: ab dem ersten Paket bis zum Abspielen.
  bool begin(uint8_t* speicher, size_t daten_cap, uint16_t verzoegerung_ms = 800, uint32_t stille_ms = 3000);
  // Rahmen (nach Flood::kFresh). Liefert den Slot oder -1 (verworfen).
  int rahmen(const Rahmen& r, uint32_t now_ms);
  // Naechstes faelliges Paket (oder Luecke) ausgeben; false = nichts faellig.
  bool abspielen(uint32_t now_ms, Ausgabe& a);
  // Abgeschlossene Uebertragung abholen (Ende da und alles abgespielt, oder Stille). Danach ist der Slot frei,
  // sobald freigeben() gerufen wurde; vorher kann kompakt() die Kompaktform schreiben (Nostr, Sprachbox).
  bool fertig(uint32_t now_ms, Ergebnis& e);
  size_t kompakt(int slot, uint8_t* out, size_t cap) const;
  void freigeben(int slot);
  // Gruppe/Geraet gerade belegt (ein anderer spricht)? ursprung_aus = eigener Ursprung (zaehlt nicht).
  bool belegt(uint32_t ziel, uint32_t now_ms, uint32_t ursprung_aus = 0) const;
  const EmpfangStats& stats() const { return st_; }

 private:
  struct Slot {
    bool frei = true, kopf_da = false, ende_da = false, gemeldet = false;
    uint32_t ursprung = 0, letzt_ms = 0, start_ms = 0;
    uint16_t strom = 0, paket_ms = 400;
    uint8_t anzahl = 0, gespielt = 0, hoechste = 0;
    Kopf kopf;
    uint8_t kopf_nutz[kMaxKopfNutz];
    uint8_t kopf_n = 0;
    uint8_t sig[64];
    uint16_t off[kMaxPakete + 1];
    uint8_t len[kMaxPakete + 1];
    bool da[kMaxPakete + 1];
    uint8_t* daten = nullptr;
    size_t daten_n = 0;
  };
  int finden(uint32_t u, uint16_t s) const;
  int anlegen(uint32_t u, uint16_t s, uint32_t now);
  bool abgeschlossen(const Slot& s, uint32_t now) const;
  Slot sl_[kSlots];
  size_t cap_ = 0;
  uint16_t verz_ = 800;
  uint32_t stille_ = 3000;
  EmpfangStats st_;
};

// Kompaktform pruefen/lesen (Sprachbox, Nostr-Empfang): Kopf, Paketzahl, Signatur.
struct KompaktInfo {
  Kopf kopf;
  uint8_t pakete = 0, fehlend = 0;
  bool signatur_ok = false;
};
bool kompakt_lesen(const uint8_t* p, size_t n, KompaktInfo& info);
// Sprachpaket i (1..n) aus der Kompaktform; false = nicht vorhanden. d/len zeigen in p.
bool kompakt_paket(const uint8_t* p, size_t n, uint8_t i, const uint8_t*& d, size_t& len);

// ---- Nostr --------------------------------------------------------------------------------------------------
// Kennung einer Uebertragung auf Nostr: erste 8 Byte von SHA-256(Kompaktform). Verraet bei versiegelten Events
// weder Sprecher noch Strom; alle Teile tragen dieselbe Kennung.
inline uint8_t nostr_teile(size_t kompakt_n) { return (uint8_t)((kompakt_n + kNostrTeil - 1) / kNostrTeil); }
uint64_t nostr_kennung(const uint8_t* kompakt, size_t n);
constexpr size_t kNostrArbeit = 6656;  // Arbeitspuffer fuer nostr_event/nostr_teil_lesen
constexpr size_t kNostrEventMax = 3800;
struct NostrTeil {
  const uint8_t* kompakt = nullptr;  // ganze Kompaktform
  size_t kompakt_n = 0;
  uint8_t teil = 0;                  // 0..anzahl-1
  uint32_t zeit = 0;                 // created_at
  const char* region = "";           // offen: Region fuer die PLZ-Labels ("" = keine)
  const uint8_t* an = nullptr;       // versiegelt: x-only-Schluessel des Empfaengers (nullptr = offen)
};
// Signiertes Event-Objekt {"id":..,"pubkey":..,...} fuer ["EVENT", ...]. sk = Schluessel des Servers (der
// Schluessel des Sprechers steckt zusaetzlich in der Kompaktform). zufall fuer aux und NIP-44-Nonce.
// arbeit: mindestens kNostrArbeit. Liefert die Laenge (ohne Nullbyte) oder 0.
size_t nostr_event(const NostrTeil& t, const uint8_t sk[32], void (*zufall)(uint8_t* p, size_t n), char* out,
                   size_t cap, uint8_t* arbeit, size_t arbeit_cap);

struct NostrTeilInfo {
  uint64_t kennung = 0;
  uint8_t teil = 0, anzahl = 0;
  bool versiegelt = false;
};
// Event-Objekt lesen (Art, talk-Tag, Inhalt) und den Teil dekodieren; versiegelte Events nur mit sk_eigen.
// Prueft nicht die Event-Signatur (das tut das Relay bzw. bcon::schnorr_pruefen). Liefert die Bytezahl oder -1.
long nostr_teil_lesen(const char* json, size_t n, const uint8_t* sk_eigen, NostrTeilInfo& info, uint8_t* out,
                      size_t cap, uint8_t* arbeit, size_t arbeit_cap);

// Teile einer Uebertragung wieder zusammensetzen (Reihenfolge beliebig, Duplikate egal).
class NostrSammler {
 public:
  void begin(uint8_t* puffer, size_t cap) { p_ = puffer, cap_ = cap, reset(); }
  void reset() { anzahl_ = 0, maske_ = 0, len_ = 0, kennung_ = 0; }
  // Teil einfuegen (eine andere Kennung beginnt neu). true, wenn alle Teile da sind und die Kennung zum Inhalt
  // passt (dann kompakt()/laenge()).
  bool teil(const NostrTeilInfo& i, const uint8_t* d, size_t n);
  const uint8_t* kompakt() const { return p_; }
  size_t laenge() const { return len_; }
  uint64_t kennung() const { return kennung_; }

 private:
  uint8_t* p_ = nullptr;
  size_t cap_ = 0, len_ = 0;
  uint64_t kennung_ = 0, maske_ = 0;
  uint8_t anzahl_ = 0;
};

}  // namespace talk
}  // namespace bcon
