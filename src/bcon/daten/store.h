// bcon_core/store: Datenablage auf FlashDB fuer bcon-Projekte (Apache-2.0).
//
//   TopicLog  Zeitreihe (FlashDB-TSDB) mit fortlaufender Nummer statt Uhrzeit: anhaengen, nach Nummer
//             lesen, Bereich durchlaufen, zaehlen, als geloescht markieren. Rollover sektorweise.
//   Kv        Schluessel/Wert (FlashDB-KVDB): Bloecke lesen (auch nur den Anfang), schreiben, loeschen,
//             nach Praefix durchlaufen.
//   FpTable   Fingerabdruck-Tabelle im RAM (4 B Hash + 4 B Ort), Ringpuffer: "habe ich das schon?"
//             ohne vollstaendigen Index; Treffer muss der Aufrufer im Flash bestaetigen.
//
// Geraet: FlashDB im FAL-Modus auf der ESP-Partition "flashdb", Aufteilung in include/bcon_fal_table.h.
// PC (native Tests): FlashDB im Dateimodus, "where" ist dann ein Verzeichnis.
// Kein Code aus einem bestimmten Projekt; Kosten siehe doc/store.md.
#pragma once
#include <stddef.h>
#include <stdint.h>

#include <flashdb.h>

namespace bcon {

bool store_init();  // FAL einmal einrichten (Geraet); am PC ohne Wirkung

// Belegung eines Bereichs in Byte. Zeitreihe: Spanne vom aeltesten bis zum aktuellen Sektor
// (wrapped = schon uebergelaufen, dann immer fast voll). KV: gueltige Eintraege inkl. Kopf;
// total ohne den Sektor, den die Speicherbereinigung frei halten muss.
struct Usage {
  uint32_t used = 0, total = 0;
  bool wrapped = false;
};

class TopicLog {
 public:
  // name: Name der Datenbank; where: FAL-Bereich (Geraet) bzw. Verzeichnis (PC).
  // max_blob: groesster Eintrag. pc_size: Groesse im Dateimodus (am Geraet die FAL-Bereichsgroesse).
  bool open(const char* name, const char* where, size_t max_blob, size_t pc_size = 256 * 1024);
  void close();
  bool format();  // Bereich loeschen und neu oeffnen
  bool is_open() const { return open_; }

  uint32_t last() const { return last_; }  // hoechste vergebene Nummer (0 = leer)
  uint32_t first() const;                  // aelteste noch vorhandene Nummer (0 = leer)
  // Anhaengen mit naechster Nummer (last + 1) bzw. mit eigener Nummer (> last).
  bool append(const void* blob, size_t n, uint32_t* num = nullptr);
  bool append_at(uint32_t num, const void* blob, size_t n);
  // Eintrag lesen; Rueckgabe Laenge (0 = fehlt oder halb geschrieben). deleted/marked optional.
  size_t read(uint32_t num, void* buf, size_t cap, bool* deleted = nullptr, bool* marked = nullptr) const;
  // Eintraege mit Nummer in [from, to] durchlaufen, Inhalt jeweils in buf (cap). cb liefert true = Abbruch.
  using Cb = bool (*)(uint32_t num, const uint8_t* blob, size_t n, bool deleted, void* arg);
  void each(uint32_t from, uint32_t to, bool reverse, uint8_t* buf, size_t cap, Cb cb, void* arg) const;
  size_t count(uint32_t from, uint32_t to) const;  // nicht geloeschte in [from, to] (markierte zaehlen mit)
  bool mark_deleted(uint32_t num);
  // Markierung, z. B. "gelesen" (FlashDB-Status USER_STATUS1, 19.10.2026): Stand geht nur vorwaerts,
  // neu -> markiert -> geloescht. false = fehlt, schon markiert oder geloescht.
  bool mark(uint32_t num);
  enum Stand : uint8_t { kNeu = 0, kMarkiert = 1, kGeloescht = 2 };
  using CbStand = bool (*)(uint32_t num, const uint8_t* blob, size_t n, Stand stand, void* arg);
  void each_stand(uint32_t from, uint32_t to, bool reverse, uint8_t* buf, size_t cap, CbStand cb, void* arg) const;
  size_t capacity() const;  // hoechstens so viele Eintraege der Groesse max_blob
  Usage usage() const;

  fdb_tsdb_t raw() { return &db_; }

 private:
  struct fdb_tsdb db_ = {};
  bool open_ = false;
  uint32_t last_ = 0;
  size_t max_blob_ = 0, pc_size_ = 0;
  char name_[16] = "", where_[48] = "";
};

class Kv {
 public:
  bool open(const char* name, const char* where, size_t pc_size = 128 * 1024);
  void close();
  bool format();
  bool is_open() const { return open_; }

  // Wert lesen (hoechstens cap Byte, auch nur den Anfang). Rueckgabe gelesene Laenge, 0 = fehlt.
  size_t get(const char* key, void* buf, size_t cap) const;
  bool set(const char* key, const void* v, size_t n);
  bool del(const char* key);
  // Alle Schluessel mit Praefix; je Eintrag die ersten cap Byte des Werts in buf. cb true = Abbruch.
  using Cb = bool (*)(const char* key, const uint8_t* val, size_t n, size_t full_len, void* arg);
  void each(const char* prefix, uint8_t* buf, size_t cap, Cb cb, void* arg) const;
  Usage usage() const;  // durchlaeuft alle Eintraege (128 KB: einige 10 ms)

  fdb_kvdb_t raw() { return &db_; }

 private:
  struct fdb_kvdb db_ = {};
  bool open_ = false;
  size_t pc_size_ = 0;
  char name_[16] = "", where_[48] = "";
};

class FpTable {
 public:
  ~FpTable();
  bool begin(size_t cap);  // cap Eintraege a 8 B (malloc)
  void clear() { n_ = head_ = 0; }
  void add(uint32_t hash, uint32_t ref);
  // Alle Orte mit diesem Hash, neueste zuerst; cb liefert true = gefunden/Abbruch.
  using Cb = bool (*)(uint32_t ref, void* arg);
  bool find(uint32_t hash, Cb cb, void* arg) const;
  size_t size() const { return n_; }
  size_t capacity() const { return cap_; }
  size_t bytes() const { return cap_ * 8; }
  static uint32_t hash8(const uint8_t* id);  // Hash einer 8-Byte-ID (nie 0)

 private:
  struct E {
    uint32_t h, ref;
  };
  E* e_ = nullptr;
  size_t cap_ = 0, n_ = 0, head_ = 0;
};

}  // namespace bcon
