#include "improv.h"

#include <stdio.h>
#include <string.h>

namespace bcon {
namespace improv {

namespace {
const uint8_t kKopf[6] = {'I', 'M', 'P', 'R', 'O', 'V'};
}  // namespace

int Zerleger::byte(uint8_t b) {
  halt_n_ = 0;
  if (n_ < 6) {
    if (b == kKopf[n_]) {
      buf_[n_++] = b;
      return 1;
    }
    // vermeintlicher Anfang bricht ab: zurueckgehaltene Bytes an die Textkonsole zurueckgeben
    if (n_) {
      memcpy(halt_, buf_, n_);
      halt_n_ = n_;
      n_ = 0;
      if (b == kKopf[0]) {  // neues Paket beginnt genau hier
        buf_[n_++] = b;
        return 1;
      }
    }
    return 0;
  }
  if (n_ < 9) {  // Version, Typ, Laenge
    buf_[n_++] = b;
    return 1;
  }
  size_t ende = 9 + static_cast<size_t>(buf_[8]);
  if (n_ < ende) {
    buf_[n_++] = b;
    return 1;
  }
  // b ist die Pruefsumme
  uint8_t s = 0;
  for (size_t i = 0; i < ende; ++i) s = static_cast<uint8_t>(s + buf_[i]);
  bool ok = s == b && buf_[6] == kVersion;
  n_ = 0;
  return ok ? 2 : 3;
}

size_t paket(uint8_t typ, const uint8_t* daten, size_t n, uint8_t* out, size_t cap) {
  if (n > kMaxDaten || cap < n + 11) return 0;
  memcpy(out, kKopf, 6);
  out[6] = kVersion;
  out[7] = typ;
  out[8] = static_cast<uint8_t>(n);
  if (n) memcpy(out + 9, daten, n);
  uint8_t s = 0;
  for (size_t i = 0; i < 9 + n; ++i) s = static_cast<uint8_t>(s + out[i]);
  out[9 + n] = s;
  out[10 + n] = '\n';
  return n + 11;
}

size_t ergebnis(uint8_t befehl, const char* const* texte, size_t anzahl, uint8_t* out, size_t cap) {
  uint8_t d[kMaxDaten];
  size_t k = 2;
  for (size_t i = 0; i < anzahl; ++i) {
    const char* t = texte[i] ? texte[i] : "";
    size_t l = strlen(t);
    if (l > 255 || k + 1 + l > kMaxDaten) return 0;
    d[k++] = static_cast<uint8_t>(l);
    memcpy(d + k, t, l);
    k += l;
  }
  d[0] = befehl;
  d[1] = static_cast<uint8_t>(k - 2);
  return paket(kErgebnis, d, k, out, cap);
}

bool wlan_lesen(const uint8_t* d, size_t n, char* ssid, size_t ssid_cap, char* pass, size_t pass_cap) {
  if (n < 1) return false;
  size_t ls = d[0];
  if (1 + ls + 1 > n || ls == 0 || ls >= ssid_cap) return false;
  size_t lp = d[1 + ls];
  if (2 + ls + lp != n || lp >= pass_cap) return false;
  memcpy(ssid, d + 1, ls);
  ssid[ls] = 0;
  memcpy(pass, d + 2 + ls, lp);
  pass[lp] = 0;
  return true;
}

// ---------------------------------------------------------------- Geraet

void Geraet::sende_zustand(Zustand s) {
  uint8_t p[16];
  uint8_t d = s;
  size_t n = paket(kZustand, &d, 1, p, sizeof p);
  if (n && r_.senden) r_.senden(p, n);
}

void Geraet::sende_fehler(Fehler f) {
  uint8_t p[16];
  uint8_t d = f;
  size_t n = paket(kFehler, &d, 1, p, sizeof p);
  if (n && r_.senden) r_.senden(p, n);
}

void Geraet::sende_ergebnis(uint8_t befehl, const char* const* t, size_t anzahl) {
  static uint8_t p[kMaxPaket];
  size_t n = ergebnis(befehl, t, anzahl, p, sizeof p);
  if (!n) return sende_fehler(kSonstiger);
  if (r_.senden) r_.senden(p, n);
}

bool Geraet::byte(uint8_t b) {
  int r = z_.byte(b);
  if (r == 2 && z_.typ() == kRpc) rpc(z_.daten(), z_.laenge());
  else if (r == 2 || r == 3) sende_fehler(kUngueltig);
  return r != 0;
}

void Geraet::rpc(const uint8_t* d, size_t n) {
  if (n < 2 || static_cast<size_t>(d[1]) + 2 > n) return sende_fehler(kUngueltig);
  uint8_t befehl = d[0];
  const uint8_t* daten = d + 2;
  size_t len = d[1];
  char url[96] = "";
  switch (befehl) {
    case kWlanSetzen: {
      char ssid[33], pass[65];
      if (!wlan_lesen(daten, len, ssid, sizeof ssid, pass, sizeof pass)) return sende_fehler(kUngueltig);
      sende_fehler(kKeinFehler);
      if (versuch_ && r_.wlan_zurueck) r_.wlan_zurueck();  // neuer Versuch ersetzt einen laufenden
      if (!r_.wlan_beginnen || !r_.wlan_beginnen(ssid, pass)) {
        memset(pass, 0, sizeof pass);
        return sende_fehler(kKeineVerbindung);
      }
      memcpy(ssid_, ssid, sizeof ssid_);
      memcpy(pass_, pass, sizeof pass_);
      memset(pass, 0, sizeof pass);
      versuch_ = true;
      start_ = r_.millis ? r_.millis() : 0;
      zustand_ = kVerbindet;
      return sende_zustand(kVerbindet);
    }
    case kZustandHolen: {
      sende_fehler(kKeinFehler);
      if (!versuch_ && r_.ist_verbunden && r_.ist_verbunden()) {
        zustand_ = kVerbunden;
        sende_zustand(kVerbunden);
        if (r_.url) r_.url(url, sizeof url);
        const char* t[1] = {url};
        return sende_ergebnis(kWlanSetzen, t, url[0] ? 1 : 0);
      }
      return sende_zustand(zustand_);
    }
    case kGeraeteInfo: {
      sende_fehler(kKeinFehler);
      const char* t[4] = {r_.firmware, r_.version, r_.chip, r_.name ? r_.name() : ""};
      return sende_ergebnis(kGeraeteInfo, t, 4);
    }
    case kWlanListe: {
      sende_fehler(kKeinFehler);
      int anzahl = r_.liste ? r_.liste() : 0;
      for (int i = 0; i < anzahl; ++i) {
        char ssid[33], rssi[8];
        int r = 0;
        bool auth = true;
        if (!r_.listeneintrag || !r_.listeneintrag(i, ssid, sizeof ssid, &r, &auth) || !ssid[0]) continue;
        snprintf(rssi, sizeof rssi, "%d", r);
        const char* t[3] = {ssid, rssi, auth ? "YES" : "NO"};
        sende_ergebnis(kWlanListe, t, 3);
      }
      return sende_ergebnis(kWlanListe, nullptr, 0);  // Ende der Liste
    }
    case kGeraeteName: {
      if (len) return sende_fehler(kUnbekannt);  // Setzen nicht unterstuetzt (Name per Flasher/Konsole)
      sende_fehler(kKeinFehler);
      const char* t[1] = {r_.name ? r_.name() : ""};
      return sende_ergebnis(kGeraeteName, t, 1);
    }
    case kNetzZustand: {
      sende_fehler(kKeinFehler);
      bool online = r_.ist_verbunden && r_.ist_verbunden();
      char flags[4];
      snprintf(flags, sizeof flags, "%u", (unsigned)(0x02 | (online ? 0x01 : 0)));
      if (online && r_.url) r_.url(url, sizeof url);
      const char* t[2] = {flags, url};
      return sende_ergebnis(kNetzZustand, t, online && url[0] ? 2 : 1);
    }
    default:
      return sende_fehler(kUnbekannt);
  }
}

void Geraet::loop() {
  if (!versuch_) return;
  int st = r_.wlan_stand ? r_.wlan_stand() : -1;
  uint32_t jetzt = r_.millis ? r_.millis() : 0;
  if (st == 1) {
    versuch_ = false;
    bool gespeichert = r_.wlan_speichern && r_.wlan_speichern(ssid_, pass_);
    memset(pass_, 0, sizeof pass_);
    if (!gespeichert) {
      zustand_ = kBereit;
      sende_fehler(kSonstiger);
      return sende_zustand(kBereit);
    }
    zustand_ = kVerbunden;
    sende_zustand(kVerbunden);
    char url[96] = "";
    if (r_.url) r_.url(url, sizeof url);
    const char* t[1] = {url};
    return sende_ergebnis(kWlanSetzen, t, url[0] ? 1 : 0);
  }
  if (st < 0 || (r_.millis && jetzt - start_ > r_.zeitlimit_ms)) {
    versuch_ = false;
    memset(pass_, 0, sizeof pass_);
    if (r_.wlan_zurueck) r_.wlan_zurueck();
    zustand_ = kBereit;
    sende_fehler(kKeineVerbindung);
    sende_zustand(kBereit);
  }
}

}  // namespace improv
}  // namespace bcon
