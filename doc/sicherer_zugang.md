# bcon_core: verschlüsselte Wege, wss-Server, Web-Oberfläche, Zertifikat

Stand 16.10.2026. Überblick über die Bausteine, die vom 14. bis 16.10. entstanden sind. Hintergrund, Entscheidungen und Messungen: `bcon-mbs/docs/umbau/KONZEPT_Verschluesselter_Verbund_Noise_2026-10-14.md` (§10 Noise, §11 Lochstanzen, §15/§15a TLS-Messungen C3/S3), `bcon-mbs/docs/umbau/BAUPLAN_Lochstanzen_Verbund_2026-10-14.md`, `bcon-mbs/docs/umbau/PROTOKOLL_Dienste_und_Wege_2026-10-14.md`. Geräteseite des Dachknotens: `bcon-mesh/docs/funknoten/DACHKNOTEN_B.md`.

dyndns liegt seit 16.10.2026 auf dem Zweig `warte/dyndns` (Nutzerin: nur getestete Sachen in bcon-core; dyndns zurückgestellt).

Alle portablen Teile sind am PC getestet (`pio test -e native`, mit AddressSanitizer und UBSan; in WSL: `wsl ~/pio-venv/bin/pio test -e native -f <test>`).

## Übersicht

| Baustein | Dateien | Zweck | Test |
|---|---|---|---|
| Noise | `bcon/noise.*` | (über WebSocket: siehe „Noise über WebSocket“) Noise_XK_secp256k1_ChaChaPoly_SHA256 wie Lightning BOLT #8: Strom (Längenkopf, Schlüsselwechsel alle 1000 Nachrichten) und Datagramm-Variante (Zähler, Wiederholungsfenster 64) | `test_noise` 7/7 |
| Lochstanzen | `bcon/loch.*` | DISCO-Art: PING/PONG/RUF, versiegelt mit HKDF-extract("bcon-loch", ECDH); peer-reflexive Kandidaten, Keepalive 25 s; UDP-Echo (Frage 32 B, Antwort 30 B, Port 57001) | `test_loch` 7/7 |
| Wege | `bcon/weg.*` | ein UDP-Socket für Echo, Lochstanzen und Noise-Datagramme; der kleinere Schlüssel ruft an; Akt 1 nur von beglaubigter Quelle, ≤ 4/s | Gerätetest C3 ↔ PC (Protokoll Dienste und Wege) |
| Zeitstempel | `bcon/zeit.h` | `stempel(t)`: nie 0 (ersetzt `millis()\|1`) | – |
| WebSocket | `bcon/ws.*` | SHA-1, `Sec-WebSocket-Accept`, Rahmen lesen/bauen/entmaskieren, Upgrade-Anfrage zerlegen; `herkunft_eigen()` gegen Cross-Site WebSocket Hijacking | `test_ws` 7/7 |
| wss-Server | `bcon/wss_server.*` | eigener Server direkt auf mbedTLS/lwIP (Gerät), siehe unten | Härtetest am S3 (`bcon-relay/tools/relay/wss_haerte.py`) |
| Passwort | `bcon/passwort.*` | PBKDF2-HMAC-SHA256 (RFC 8018), 10 000 Runden, Salz 16 B, Prüfen in konstanter Zeit | `test_passwort` 3/3 (RFC 7914 §11) |
| Heimnetz | `bcon/netz.*` | Adresse lokal? private IPv4, fe80::/10, fc00::/7, Loopback, gleiches /64 wie eine eigene globale IPv6 | `test_netz` 3/3 |
| Web-Oberfläche | `bcon/webui.*`, `bcon/webui_seite.h`, `web/webui.html` | geräteunabhängige Seite + Protokollkern, siehe unten | `test_webui` 7/7 |
| JSON | `bcon/json_lite.*` | dazu `json_text()`: Stringfeld **mit** Nullabschluss (`json_unescape` schließt nicht ab – am Gerät gefunden 15.10.) | `test_core` |
| ACME | `bcon/acme.*` | portabler Teil für IP-Zertifikate, siehe unten | `test_acme` |
| DNS mit IPv6 | `bcon/wifi_util.*` `wifi_dns_reparieren()` | FRITZ!Box setzt per RA ihre ULA (fd00::) als ersten DNS-Server, lwIP erreicht sie nicht → IPv4-Server bzw. Gateway nach vorn; alle 10 s aufrufen | Gerätetest Relay C3 |

## wss-Server (`bcon/wss_server`)
Ersetzt die Bibliothek esp32_https_server, die auf dem Funknoten bei abgebrochenen Verbindungen abstürzte.
- Eigener Task, alle Sockets nicht blockierend; jede Verbindung hat genau einen Zustand (TLS-Handshake → HTTP-Kopf → WebSocket) mit Zeitlimit; Schließen an genau einer Stelle (`zu()`); volle Tabelle oder zu wenig Speicher → sofort schließen.
- TLS optional (ohne Zertifikat nur Klartext), zusätzlicher Klartext-Port `port_http` (Heimnetz, ACME-Prüfung). `sicher(id)` / `lokal(id)` je Verbindung.
- `herkunft_eigen = true`: WebSocket nur von der eigenen Seite (Origin = http(s)://Host) oder von Werkzeugen ohne Origin.
- `zert_setzen()`: neues Zertifikat **ohne Neustart** (zwei TLS-Sätze; neue Verbindungen nehmen den neuen, laufende behalten den alten, der alte wird frei, wenn ihn niemand mehr nutzt). Ohne bisheriges Zertifikat wird der TLS-Port dann erst geöffnet.
- mbedTLS-Speicher im PSRAM: eigene `esp_mbedtls_mem_calloc/free` in einer C-Datei (`tls_psram.c` im jeweiligen Projekt).
- Messwerte S3 (XIAO, 8 MB PSRAM): je Verbindung ≈ 5 KB intern + ≈ 34 KB PSRAM; Relay-S3 9–11 Verbindungen, Funknoten neben Meshtastic 6 (Grenze: lwIP-Sockets 16). C3: nicht tragbar (1 Verbindung, die zweite → Absturz).
- Härtetest (S3): 9–11 Verbindungen, 50× hart auf/zu, Langsam-Angriff, Müll statt TLS/HTTP, zu große/unmaskierte Rahmen – kein Neustart, Speicher wieder auf Ausgangswert.

## Noise über WebSocket (Pfad `/b`, Bauplan Relay P9)
Abgestimmt zwischen Box- und Relay-Sitzung am 18.10.2026. Weg für Geräte ohne TLS (C3: Box, Station, Funknoten) zum b:con-Relay; Speicherbedarf wenige KB statt ≈ 40 KB für eine wss-Sitzung.
- Verbindung: `ws://<relay>/b` (Upgrade wie gewohnt, `bcon/ws`). Darin nur **Binärrahmen**; ein Textrahmen auf `/b` → Close 1003.
- Handschlag: Noise_XK wie BOLT #8 (`bcon/noise`, Strom-Variante). Akt 1 (50 B), Akt 2 (50 B) und Akt 3 (66 B) je in einem eigenen Binärrahmen. Bleibt ein Akt aus, schließt das Relay nach 10 s (wie die Handschlag-Frist im wss-Server).
- Danach trägt jeder Binärrahmen genau eine Noise-Nachricht (verschlüsselter Längenkopf 18 B + Inhalt + 16 B Tag). Der Inhalt ist eine Nostr-Nachricht als JSON (`EVENT`, `REQ`, `CLOSE`, `EOSE`, `OK`, `NOTICE`), unverändert wie auf `/`.
- Relay-Schlüssel: Der statische Noise-Schlüssel des Relays stammt aus demselben Geheimnis wie sein Nostr-Schlüssel (`relay/sk` im KV). Im Adress-Event bzw. bei der Einrichtung steht der **volle komprimierte Schlüssel (33 B)**, nicht nur x-only – sonst fehlt dem Client das Paritätsbyte für XK.
- Zugang: Die Whitelist am Relay speichert x-only (32 B). Nach Akt 3 vergleicht das Relay `rs[1..33]` (Paritätsbyte ignoriert) mit den Einträgen. Geräte nutzen also für Noise dasselbe Geheimnis wie für Nostr; ein eigener Noise-Schlüssel muss getrennt eingetragen werden. Nicht eingetragen → Close 1008. Auch **Lesen** über `/b` nur für eingetragene Schlüssel; offenes Lesen bleibt auf `/` (ws/wss).
- Größen: Das Relay sendet REQ-Antworten bis 3 800 B Event-JSON plus `["EVENT","<sid>",…]` (bis ≈ 3,9 KB). Clients legen den Empfang auf **mindestens 4 200 B Klartext** aus (4 096 ist zu knapp); senden dürfen sie bis 8 192 B.
- Keepalive: WebSocket-Ping/Pong bleiben unverschlüsselt auf WS-Ebene (kein Inhalt).
- Gegenstellen: Relay-S3 (dritte Server-Hülle neben ws/wss, `wss_server` mit Pfad-Hinweis in `offen()`), Node-Relay am PC zum Testen. Client in bcon-core: noch zu bauen (Box zuerst).

## Web-Oberfläche (`bcon/webui`)
- Seite `web/webui.html` (b:con-Design, hell/dunkel, gzip ≈ 3,5 KB) → `python tools/webui_einbetten.py` → `src/bcon/webui_seite.h` (eingecheckt). Ausliefern mit `Content-Encoding: gzip`.
- Bedienung über **eine** WebSocket-Verbindung mit kleinen JSON-Nachrichten; nach dem Anmelden ist die Verbindung die Sitzung (keine Cookies). Nachrichten: `hallo`, `anmelden`, `erstpw`, `erstop`, `zustand`, `einst`, `setzen`, `pwneu`, `abmelden`, `kons`, `proto`, `opliste`, `opneu`, `opweg` (Einzelheiten im Kopf von `bedienung/webui.h`).
- Das Gerät liefert nur Rückrufe: Zustand als Liste `[Name, Wert]`, Einstellungen als Felder (`wahl`, `text`, `zahl`, `schalter`, `knopf`), `setzen(k, v)`, Passwort-Hash laden/speichern, Zufall.
- Regeln: erstes Passwort nur in den ersten 10 min nach dem Start und nur aus dem Heimnetz; Anmelden über Klartext (ws://) nur aus dem Heimnetz, über wss:// von überall; Zustand ohne Anmeldung nur aus dem Heimnetz; Fehlversuche bremsen alle Verbindungen gemeinsam (ab dem 3. Fehler 5 s, verdoppelt bis 300 s); Passwortwechsel meldet andere Sitzungen ab.

### OP-Anmeldung per Schlüssel (`bcon/bedienung/op_anmeldung`, 18.10.2026)
Für die bcon-app (Konzept bcon-mail §17): Der OP meldet sich mit seinem App-Schlüssel an (secp256k1, x-only wie Nostr), ohne Passwort. Der private Schlüssel verlässt die App nie.
- **Einmal-Zahl:** `info` (Antwort auf `hallo`) enthält `"nonce":"<64 hex>"`, je Sitzung zufällig, nach **jedem** Versuch neu (auch nach Erfolg). Dazu `"op":true|false`, ob OP-Schlüssel eingetragen sind (von außen vor der Anmeldung immer `false`).
- **Signierte Nachricht:** `m = SHA-256("bcon-webui-op1" ‖ 0x00 ‖ zweck ‖ 0x00 ‖ nonce)`, `zweck` = `anmelden` oder `erstop`. Die App unterschreibt `m` mit BIP-340 (Schnorr) und schickt `pk` (64 hex, x-only) und `sig` (128 hex).
  - Testvektor: nonce = 00 01 … 1f, zweck `anmelden` → `m = 221f29ad3e8aecd87772729adb7469339e747b05d79adbeaa01697ed61520ae8`.
- **Nachrichten:**
  - `erstop {pk, sig}`: erster OP-Schlüssel. Nur aus dem Heimnetz, im Erstfenster (10 min nach dem Start), nur wenn weder Passwort noch OP-Schlüssel gesetzt sind. Danach ist die Sitzung angemeldet.
  - `anmelden {pk, sig}`: wie Passwort-Anmeldung (Klartext nur im Heimnetz, wss von überall, gemeinsame Bremse bei Fehlversuchen).
  - `opliste`, `opneu {pk}`, `opweg {pk}`: nur angemeldet. Höchstens 3 Schlüssel. Der letzte Zugang lässt sich nicht entfernen, solange kein Passwort gesetzt ist.
  - `pwneu {neu}` geht ohne `alt`, wenn noch kein Passwort gesetzt ist (nur OP eingerichtet).
- Das Gerät speichert die Liste über die Rückrufe `ops_laden`/`ops_speichern` (Funknoten: NVS `bcon-fk/ops`). Ohne diese Rückrufe ist die Schlüssel-Anmeldung aus.
- Eigene Domäne `bcon-webui-op1`: Die Signatur taugt weder als Nostr-Event noch für einen anderen Zweck.
- Tests: `test_op_anmeldung` 4/4, `test_webui` 13/13 (MSVC/ASan, mit libsecp256k1).

## ACME / IP-Zertifikat (`bcon/acme`, in Arbeit)
- Let's Encrypt stellt IP-Zertifikate (IPv4 und IPv6) nur mit dem Profil **shortlived** aus: 160 h gültig, Prüfung nur über HTTP-01 oder TLS-ALPN-01 (kein DNS-01). Unser Weg: HTTP-01 über `port_http` 80.
- Portabel und getestet: base64url, JWK/Thumbprint (RFC 7638), Key-Authorization, Token-Prüfung (Pfadschutz), JWS (flattened, ES256, Signatur über Rückruf), `newOrder` mit `{"type":"ip"}` und `"profile":"shortlived"`, `finalize`, Antworten zerlegen (Verzeichnis, Auftrag, Authorization, Problem), HTTP-Antwort mit Chunked-Decoding, Zeit aus dem `Date`-Kopf (das Gerät hat keine Uhr), subjectAltName mit IP als DER (mbedTLS 3.6 kann beim CSR-Schreiben laut Doku keine IP-SANs), Wartezeiten nach Fehlschlag 1 h … 24 h (Let's-Encrypt-Grenzen).
- Geräteteil (HTTPS, P-256-Schlüssel, CSR, Speicher, Erneuerung, Übergabe an `wss::zert_setzen`): **noch nicht fertig**. Erst gegen die Staging-Umgebung.
- **Wichtig:** Das Anlegen des ACME-Kontos bedeutet `termsOfServiceAgreed: true` (Subscriber Agreement von Let's Encrypt). Das stimmt die Betreiberin selbst zu, nicht die Firmware stillschweigend.
