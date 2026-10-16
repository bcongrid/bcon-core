# bcon_core: verschlüsselte Wege, wss-Server, Web-Oberfläche, Zertifikat

Stand 16.10.2026. Überblick über die Bausteine, die vom 14. bis 16.10. entstanden sind. Hintergrund, Entscheidungen und Messungen: `bcon-mbs/docs/umbau/KONZEPT_Verschluesselter_Verbund_Noise_2026-10-14.md` (§10 Noise, §11 Lochstanzen, §15/§15a TLS-Messungen C3/S3), `bcon-mbs/docs/umbau/BAUPLAN_Lochstanzen_Verbund_2026-10-14.md`, `bcon-mbs/docs/umbau/PROTOKOLL_Dienste_und_Wege_2026-10-14.md`. Geräteseite des Dachknotens: `bcon-mesh/docs/funknoten/DACHKNOTEN_B.md`.

Alle portablen Teile sind am PC getestet (`pio test -e native`, mit AddressSanitizer und UBSan; in WSL: `wsl ~/pio-venv/bin/pio test -e native -f <test>`).

## Übersicht

| Baustein | Dateien | Zweck | Test |
|---|---|---|---|
| Noise | `bcon/noise.*` | Noise_XK_secp256k1_ChaChaPoly_SHA256 wie Lightning BOLT #8: Strom (Längenkopf, Schlüsselwechsel alle 1000 Nachrichten) und Datagramm-Variante (Zähler, Wiederholungsfenster 64) | `test_noise` 7/7 |
| Lochstanzen | `bcon/loch.*` | DISCO-Art: PING/PONG/RUF, versiegelt mit HKDF-extract("bcon-loch", ECDH); peer-reflexive Kandidaten, Keepalive 25 s; UDP-Echo (Frage 32 B, Antwort 30 B, Port 57001) | `test_loch` 7/7 |
| Wege | `bcon/weg.*` | ein UDP-Socket für Echo, Lochstanzen und Noise-Datagramme; der kleinere Schlüssel ruft an; Akt 1 nur von beglaubigter Quelle, ≤ 4/s | Gerätetest C3 ↔ PC (Protokoll Dienste und Wege) |
| Zeitstempel | `bcon/zeit.h` | `stempel(t)`: nie 0 (ersetzt `millis()\|1`) | – |
| WebSocket | `bcon/ws.*` | SHA-1, `Sec-WebSocket-Accept`, Rahmen lesen/bauen/entmaskieren, Upgrade-Anfrage zerlegen; `herkunft_eigen()` gegen Cross-Site WebSocket Hijacking | `test_ws` 7/7 |
| wss-Server | `bcon/wss_server.*` | eigener Server direkt auf mbedTLS/lwIP (Gerät), siehe unten | Härtetest am S3 (`bcon-mbs/tools/relay/wss_haerte.py`) |
| Passwort | `bcon/passwort.*` | PBKDF2-HMAC-SHA256 (RFC 8018), 10 000 Runden, Salz 16 B, Prüfen in konstanter Zeit | `test_passwort` 3/3 (RFC 7914 §11) |
| Heimnetz | `bcon/netz.*` | Adresse lokal? private IPv4, fe80::/10, fc00::/7, Loopback, gleiches /64 wie eine eigene globale IPv6 | `test_netz` 3/3 |
| Web-Oberfläche | `bcon/webui.*`, `bcon/webui_seite.h`, `web/webui.html` | geräteunabhängige Seite + Protokollkern, siehe unten | `test_webui` 7/7 |
| JSON | `bcon/json_lite.*` | dazu `json_text()`: Stringfeld **mit** Nullabschluss (`json_unescape` schließt nicht ab – am Gerät gefunden 15.10.) | `test_core` |
| ACME | `bcon/acme.*` | portabler Teil für IP-Zertifikate, siehe unten | `test_acme` |
| dyndns | `bcon/dyndns.*` | dyndns2-Client (deSEC, No-IP, DuckDNS, dynv6, eigener), Wartezeiten wie No-IP DUC; im Dachknoten vorerst **nicht** benutzt (Nutzerin 16.10.) | `test_dyndns` 7/7 |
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

## Web-Oberfläche (`bcon/webui`)
- Seite `web/webui.html` (b:con-Design, hell/dunkel, gzip ≈ 3,5 KB) → `python tools/webui_einbetten.py` → `src/bcon/webui_seite.h` (eingecheckt). Ausliefern mit `Content-Encoding: gzip`.
- Bedienung über **eine** WebSocket-Verbindung mit kleinen JSON-Nachrichten; nach dem Anmelden ist die Verbindung die Sitzung (keine Cookies). Nachrichten: `hallo`, `anmelden`, `erstpw`, `zustand`, `einst`, `setzen`, `pwneu`, `abmelden` (Einzelheiten im Kopf von `webui.h`).
- Das Gerät liefert nur Rückrufe: Zustand als Liste `[Name, Wert]`, Einstellungen als Felder (`wahl`, `text`, `zahl`, `schalter`, `knopf`), `setzen(k, v)`, Passwort-Hash laden/speichern, Zufall.
- Regeln: erstes Passwort nur in den ersten 10 min nach dem Start und nur aus dem Heimnetz; Anmelden über Klartext (ws://) nur aus dem Heimnetz, über wss:// von überall; Zustand ohne Anmeldung nur aus dem Heimnetz; Fehlversuche bremsen alle Verbindungen gemeinsam (ab dem 3. Fehler 5 s, verdoppelt bis 300 s); Passwortwechsel meldet andere Sitzungen ab.

## ACME / IP-Zertifikat (`bcon/acme`, in Arbeit)
- Let's Encrypt stellt IP-Zertifikate (IPv4 und IPv6) nur mit dem Profil **shortlived** aus: 160 h gültig, Prüfung nur über HTTP-01 oder TLS-ALPN-01 (kein DNS-01). Unser Weg: HTTP-01 über `port_http` 80.
- Portabel und getestet: base64url, JWK/Thumbprint (RFC 7638), Key-Authorization, Token-Prüfung (Pfadschutz), JWS (flattened, ES256, Signatur über Rückruf), `newOrder` mit `{"type":"ip"}` und `"profile":"shortlived"`, `finalize`, Antworten zerlegen (Verzeichnis, Auftrag, Authorization, Problem), HTTP-Antwort mit Chunked-Decoding, Zeit aus dem `Date`-Kopf (das Gerät hat keine Uhr), subjectAltName mit IP als DER (mbedTLS 3.6 kann beim CSR-Schreiben laut Doku keine IP-SANs), Wartezeiten nach Fehlschlag 1 h … 24 h (Let's-Encrypt-Grenzen).
- Geräteteil (HTTPS, P-256-Schlüssel, CSR, Speicher, Erneuerung, Übergabe an `wss::zert_setzen`): **noch nicht fertig**. Erst gegen die Staging-Umgebung.
- **Wichtig:** Das Anlegen des ACME-Kontos bedeutet `termsOfServiceAgreed: true` (Subscriber Agreement von Let's Encrypt). Das stimmt die Betreiberin selbst zu, nicht die Firmware stillschweigend.
