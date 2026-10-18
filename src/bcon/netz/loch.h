// bcon_core/loch: Wegesuche und Lochstanzen nach DISCO-Art (Tailscale) fuer direkte UDP-Wege zwischen b:con-Geraeten.
// Konzept: bcon-mbs docs/umbau/KONZEPT_Verschluesselter_Verbund_Noise_2026-10-14.md (Lochstanzen, 12/12a).
// Reihenfolge der Wege: IPv6 direkt -> UDP gestanzt -> b:con-Relay -> oeffentliches Relay (wss:443).
//
// Drei Nachrichten, versiegelt mit einem Schluessel aus ECDH der statischen Schluessel (nur echte Roster-Partner
// koennen Wege oeffnen, Absender steht offen vorn, damit der Empfaenger den Partner findet):
//   PING  (direkt an jeden Kandidaten)      txid + Abgleich
//   PONG  (Antwort an die Absenderadresse)  txid + beobachtete Adresse des Pingers (STUN-artig) + Abgleich
//   RUF   (CALL_ME_MAYBE, ueber das Relay)   Folgenummer + eigene Kandidaten -> beide Seiten pingen gleichzeitig
// Der Keepalive (alle 25 s, haelt das NAT-Loch offen) ist ein PING mit Abgleich statt eines leeren Pakets:
// der Aufrufer liefert bis zu kMaxAbgleich Byte (z. B. Versionsstaende von Roster/Status/Relayliste, spaeter eine
// Minisketch-Zusammenfassung) und bekommt die der Gegenseite zurueck.
// Kein Socket, keine Uhr, kein Zufall eingebaut: alles kommt ueber Rueckrufe bzw. now_ms herein (nativ testbar).
#pragma once
#include <stddef.h>
#include <stdint.h>

namespace bcon {
namespace loch {

constexpr size_t kMaxKandidaten = 6;
constexpr size_t kMaxAbgleich = 64;
constexpr size_t kMaxPaket = 200;
constexpr uint32_t kStanzAbstand = 1000;     // waehrend der Suche: PING je Kandidat jede Sekunde
constexpr uint8_t kStanzVersuche = 6;
constexpr uint32_t kKeepalive = 25000;       // unter den ueblichen 30 s UDP-NAT-Zeitlimits
constexpr uint32_t kWegVerloren = 65000;     // so lange ohne PONG -> zurueck aufs Relay

struct Ort {
  uint8_t fam = 0;  // 4, 6; 0 = ueber Relay
  uint8_t ip[16] = {};
  uint16_t port = 0;
  bool gleich(const Ort& o) const;
  bool gueltig() const { return fam == 4 || fam == 6; }
};

struct Rueckrufe {
  void* ctx = nullptr;
  void (*senden)(void* ctx, const Ort& ziel, const uint8_t* p, size_t n) = nullptr;
  void (*zufall)(uint8_t* p, size_t n) = nullptr;
  size_t (*abgleich_geben)(void* ctx, uint8_t* out, size_t cap) = nullptr;           // optional
  void (*abgleich_erhalten)(void* ctx, const uint8_t* p, size_t n) = nullptr;       // optional
};

enum class Zustand : uint8_t { Relay, Suche, Direkt };

// Absender (33 B) eines empfangenen Pakets, um den passenden Weg zu finden. false: kein loch-Paket.
bool absender(const uint8_t* p, size_t n, uint8_t pub33[33]);

// UDP-Echo (STUN-artig, offen wie STUN): ein Relay meldet die Adresse, unter der es das Geraet sieht = der
// oeffentliche Kandidat fuer den RUF. Frage "bE" 1 txid8 + 21 Nullen (32 B), Antwort "bE" 2 txid8 Ort19 (30 B).
constexpr uint16_t kPort = 57001;  // b:con-UDP (Echo und Stanzen); in der FRITZ!Box als UDP freigeben
// Die Frage ist absichtlich groesser als die Antwort (Nullen aufgefuellt, wie STUN/QUIC): mit gefaelschtem
// Absender laesst sich das Echo so nicht als Verstaerker gegen Dritte benutzen (Pruefung 15.10.2026).
constexpr size_t kEchoFrage = 32, kEchoAntwort = 30;
size_t echo_frage(const uint8_t txid[8], uint8_t out[kEchoFrage]);
// Relay: Antwort auf eine Frage bauen (0 = keine Echo-Frage). von = Absender, wie das Relay ihn sieht.
size_t echo_antwort(const Ort& von, const uint8_t* in, size_t n, uint8_t out[kEchoAntwort]);
// Geraet: Antwort pruefen (txid muss passen) und beobachtete Adresse lesen.
bool echo_lesen(const uint8_t* in, size_t n, const uint8_t txid[8], Ort& beobachtet);

class Weg {
 public:
  bool beginnen(const uint8_t s_priv[32], const uint8_t partner_pub33[33], const Rueckrufe& r);
  // Eigene Kandidaten (lokale IPv4/IPv6, beobachtete Adresse) -> RUF-Paket zum Versand ueber das Relay.
  // Startet zugleich die eigene Suche (gleichzeitiges Stanzen). Liefert die Paketlaenge oder 0.
  size_t ruf_bauen(uint32_t now_ms, const Ort* eigene, size_t n, uint8_t* out, size_t cap);
  // Bekannte Kandidaten des Partners ohne RUF eintragen (z. B. aus der Relayliste) und Suche starten.
  void kandidat(const Ort& o, uint32_t now_ms);
  // Paket vom Partner; von = Absenderadresse (fam 0, wenn ueber das Relay). false: abgelehnt.
  bool empfangen(const Ort& von, const uint8_t* p, size_t n, uint32_t now_ms);
  void tick(uint32_t now_ms);

  Zustand zustand() const { return zustand_; }
  // Bester direkter Weg (kleinste Laufzeit) oder nullptr -> Relay benutzen.
  const Ort* bester() const;
  uint32_t laufzeit_ms() const;
  // Eigene Adresse, wie der Partner sie sieht (aus dem letzten PONG). nullptr, solange unbekannt.
  const Ort* beobachtet() const { return beob_.gueltig() ? &beob_ : nullptr; }
  // true nach Wegverlust: der Aufrufer sollte einen neuen RUF ueber das Relay schicken (wird beim Lesen geloescht).
  bool ruf_noetig();

 private:
  struct Kand {
    Ort ort;
    uint8_t txid[8];
    uint32_t ping_ms = 0, pong_ms = 0, rtt = 0;
    uint8_t versuche = 0;
    bool offen = false, bestaetigt = false;
  };
  Kand* finden(const Ort& o);
  Kand* aufnehmen(const Ort& o);
  void pingen(Kand& k, uint32_t now);
  void suche_starten(uint32_t now);
  size_t versiegeln(uint8_t typ, const uint8_t* body, size_t bn, uint8_t* out, size_t cap);
  void senden(const Ort& ziel, uint8_t typ, const uint8_t* body, size_t bn);
  size_t abgleich_anhaengen(uint8_t* b);
  void abgleich_lesen(const uint8_t* b, size_t n);

  uint8_t key_[32] = {};
  uint8_t ich_[33] = {}, partner_[33] = {};
  Rueckrufe r_;
  Kand k_[kMaxKandidaten];
  uint8_t kn_ = 0;
  Zustand zustand_ = Zustand::Relay;
  Ort beob_;
  uint32_t ruf_aus_ = 0, ruf_ein_ = 0;  // Folgenummern gegen Wiedereinspielen
  uint32_t letzter_ka_ = 0;
  bool ruf_noetig_ = false;
  bool bereit_ = false;
};

}  // namespace loch
}  // namespace bcon
