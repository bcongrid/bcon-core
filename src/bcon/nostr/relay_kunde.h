// bcon_core/nostr/relay_kunde (03.12.2026): ein Weg, mit Nostr-Relays zu sprechen (Apache-2.0).
// Bisher bauten Box, Funkbruecke, Relay und TypoRF je eigene Fassungen (Senden + OK lesen, REQ bis EOSE,
// Wiederholen). Eine davon wertete OK-Antworten mit Leerzeichen falsch aus (TypoRF, 03.12.). Deshalb hier gemeinsam:
//
//   Portabel (nativ getestet): Relay-Nachricht zerlegen (EVENT/EOSE/OK/CLOSED/NOTICE/AUTH, JSON mit beliebigem
//   Leerraum), OK-Meldung nach NIP-01 einordnen, REQ bauen, Wartezeit vor dem naechsten Versuch.
//   Geraet (ARDUINO, mit ws_client): auf OK warten, Abfrage bis EOSE mit Rueckruf je Event, einmal veroeffentlichen.
//
// Was eine Einordnung bedeutet, entscheidet das Geraet (die Box wertet "blocked" als erledigt, andere nicht).
// NIP-42 (AUTH) zerlegt der Baustein nur; anmelden muss das Geraet selbst (eigener Schluessel, eigene Regeln).
#pragma once
#include <stddef.h>
#include <stdint.h>

#include "../daten/json_lite.h"

namespace bcon {
namespace relay {

enum class Art : uint8_t { unbekannt, event, eose, ok, closed, notice, auth };

struct Nachricht {
  Art art = Art::unbekannt;
  Slice sub;           // EVENT/EOSE/CLOSED: Abo-Kennung (JSON-String samt Anfuehrungszeichen)
  Slice ereignis;      // EVENT: das Event-Objekt {...}
  Slice id;            // OK: Event-ID (JSON-String)
  bool angenommen = false;   // OK: true/false
  char meldung[96] = "";     // OK/CLOSED/NOTICE: Text (unescapt, gekuerzt); AUTH: Challenge
};

// Eine Textnachricht eines Relays zerlegen. false: kein JSON-Array oder unbekannter Aufbau.
bool zerlegen(const char* p, size_t n, Nachricht* m);

// Einordnung einer OK-Antwort (NIP-01: Praefix der Meldung). Bei angenommen = true immer kAngenommen.
enum class Urteil : uint8_t {
  kAngenommen,     // true
  kSchonDa,        // "duplicate:"
  kSpaeter,        // "rate-limited:", "error:" (Fehler beim Relay) – spaeter erneut
  kAnmelden,       // "auth-required:" – erst NIP-42, dann erneut
  kAbgelehnt,      // "invalid:", "pow:", "blocked:", "restricted:", "mute:" und alles Unbekannte – nicht wiederholen
};
Urteil einordnen(bool angenommen, const char* meldung);
const char* urteil_name(Urteil u);

// ["REQ","<sub>",<filter>...] nach out (mit Nullbyte). filter: fertige JSON-Objekte. 0 = passt nicht.
size_t req_bauen(const char* sub, const char* const* filter, int n_filter, char* out, size_t cap);

// Wartezeit vor Versuch v (1, 2, …): Retry-After hat Vorrang, sonst 2 s * v, hoechstens 60 s.
uint32_t wartezeit_ms(int versuch, uint32_t retry_after_s);

// NIP-42: Antwort auf ["AUTH","<challenge>"] bauen: ["AUTH",{Art 22242, Tags relay + challenge}], signiert mit sk.
// relay_url wie verbunden (z. B. "wss://relay.example/"), jetzt = Unixzeit, aux32 Hilfszufall (darf nullptr sein).
// id_out (32 B, darf nullptr sein) fuer ok_abwarten. Liefert die Laenge (mit Nullbyte abgeschlossen) oder 0.
// Senden: ws.send_text(out, n), dann ok_abwarten(ws, <id hex>, …).
size_t auth_bauen(const uint8_t sk[32], const char* relay_url, const char* challenge, uint32_t jetzt,
                  const uint8_t* aux32, char* out, size_t cap, uint8_t* id_out = nullptr);

}  // namespace relay
}  // namespace bcon

#ifdef ARDUINO
#include "../netz/ws_client.h"

namespace bcon {
namespace relay {

struct Antwort {
  bool verbunden = false;     // Verbindung stand (sonst tls_error/http_status ansehen)
  bool erhalten = false;      // ein OK zu diesem Event kam
  bool angenommen = false;
  Urteil urteil = Urteil::kSpaeter;
  char meldung[96] = "";
  uint32_t retry_after_s = 0;
  int tls_error = 0, http_status = 0;
};

// Auf ["OK",<id>,…] warten (id_hex = nullptr: erstes OK gilt). Andere Nachrichten werden uebergangen.
Antwort ok_abwarten(WsClient& ws, const char* id_hex, uint32_t timeout_ms);

// Einmal veroeffentlichen: verbinden, nachricht (["EVENT",{…}]) senden, auf OK warten, trennen.
// tx_max: groesste Nachricht (ueber 65535 B mit 64-Bit-Laenge, siehe ws_client::set_tx_max).
Antwort veroeffentlichen(const char* url, const char* nachricht, size_t n, const char* id_hex, uint32_t timeout_ms,
                         size_t tx_max = WsClient::kTxMaxVorgabe);

// Abfrage auf offener Verbindung: REQ senden, je EVENT dieses Abos ereignis(obj, n, arg) rufen (false = aufhoeren),
// bis EOSE/CLOSED, Zeitablauf oder max_ereignisse; danach CLOSE. Liefert die Zahl der Events, -1 = Verbindung weg.
struct Abfrage {
  int ereignisse = 0;
  bool eose = false;          // vollstaendig (EOSE erhalten)
  bool geschlossen = false;   // CLOSED vom Relay (meldung)
  char meldung[96] = "";
};
typedef bool (*EreignisRueckruf)(const char* obj, size_t n, void* arg);
Abfrage abfragen(WsClient& ws, const char* sub, const char* req, size_t req_n, EreignisRueckruf cb, void* arg,
                 uint32_t timeout_ms, int max_ereignisse);

}  // namespace relay
}  // namespace bcon
#endif
