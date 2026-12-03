# Nostr-Arten im b:con-Verbund (zentrale Liste)

**Regel:** Neue Nummern werden **nur hier** vergeben. Gepflegt von der Konzept-Sitzung (Koordination). Wer eine Nummer braucht, trägt sie als „reserviert“ ein bzw. fragt dort an.
**Bereiche (NIP-01):** 1000–9999 normal (gespeichert), 10000–19999 ersetzbar (eine je Schlüssel), 20000–29999 flüchtig, 30000–39999 ersetzbar mit `d`-Tag.
**Stand:** 20.10.2026 (Lage 34433 festgelegt)

## Standard-Arten, die wir nutzen
| Art | Name | Nutzung bei b:con |
|---|---|---|
| 1 | Notiz | BBS-Themen (Station, läuft aus) |
| 5 | Löschen (NIP-09) | Löschen nach Quittung, Themen |
| 10050 | bevorzugte Postfach-Relays (NIP-17-Liste) | **Heimat-Eintrag** der bcon-Nutzer (nur die Liste, die Mail selbst ist kein NIP-17), SPEZ bcon-mail §3 |
| 22242 | Anmeldung (NIP-42) | Anmeldung an b:con-Relays |
| 1059 | Geschenkpapier (NIP-59) | **nicht verwendet** (Mail ist unser Blob, Festlegung 06.10./18.10.) |

## Eigene Arten
| Art | Name | Bereich | Wer | Grundlage |
|---|---|---|---|---|
| 4401 | **Mail-Blob** (ECDH + HKDF + AES-256-CCM, base64 im content, `["p", Empfänger]`, NIP-40 ≤ 30 Tage) | normal | bcon-mail, Relay, Funknoten | SPEZ bcon-mail §4, MBS_Mail-Blob_Pruefung_2026-10-06 |
| 4420 | talk-Durchsage (offen mit PLZ-Labels oder NIP-44 an ein Gerät; Ablauf ≤ 7 Tage) | normal | talk, App | bcon-core talk, KONZEPT_talk |
| 4421 | Schlüsselangebot (Kontakt/Einladung) | normal | App | bcon-app KONTAKT_EINLADUNG_QR |
| 4422 | Freischaltung (Relay-Schreibrecht) | normal | Relay | Bauplan Relay-S3 |
| 4423 | Chat übers Netz (**alt**, wird durch bcon-mail ersetzt) | normal | App, talk | – |
| 4424 | Adressmeldung Gerät → Netzadresse (versiegelt, Wegwerf-Absender, privat) | normal | Funknoten, Relay | KONZEPT_Knotenzugang |
| 4428 | LoRa-Hinweis „Post für …“ (offen, klein) | normal | Funknoten, Relay | SPEZ bcon-mail §8 |
| 4429 | Abholbeleg (vom Empfänger signiert, Liste der abgeholten Mails) | normal | App, Relay | SPEZ bcon-mail §7 |
| 4430 | Abrufauftrag an fremder Zelle (vom Nutzer signiert, Ablauf 10 min) | normal | App, Relay | SPEZ bcon-mail §6 |
| 4432 | Vermisst | normal | Box, Relay | **reserviert 18.10.** (Vorschlag Relay-Sitzung, Box) |
| 4433 | Warnung | normal | Box, Relay | **reserviert 18.10.** |
| 4434 | **Pinnwand-Eintrag** (content = Text; Tags: Absicht, Sachgebiet, `bcon.plz`-Region, NIP-40-Ablauf, Ursprung + Nummer; Box-Einträge ohne Schlüssel signiert der Bote, Ursprung im Tag) | normal | Box, Funknoten, Telefonzelle, App | **reserviert 18.10.**, KONZEPT_Pinnwand_gemeinsam §11 |
| 4435 | Pinnwand-Folge („+1“ / „erledigt“, `["e", <Eintrag>]`, `["stand", …]`); „zurückgezogen“ = Art 5 | normal | wie 4434 | **reserviert 18.10.** |
| 4436 | **Testprotokoll** (CSV-Stücke bis 2 KB im content, Tags `["test", <kennung hex>]` und `["teil", n, gesamt]`, signiert mit dem Geräteschlüssel, `expiration` = Testende + 7 Tage; Abgabe beim Besuch bzw. über den Boten; Relay nimmt nur von Whitelist-Schlüsseln an) | normal | Box, Funkbrücke, Relay | **reserviert 20.10.** (Testmodus, Tafel 27); bewusst nicht `t` (das ist in Nostr das Hashtag) |
| 14404 | BBS-Meldung (KEY-Advert) | ersetzbar | Station (läuft aus) | bcon-mbs |
| 34420 | LoRa-Postfach-Eintrag (`d` = `mt:!…`/`mc:…`, vom Funknoten signiert) | ersetzbar mit d | Funknoten, Relay | SPEZ bcon-mail §3a (vorläufig) |
| 34440 | **Testlauf** (Nostr-Form von `bM`: `d` = kennung, Inhalt wie bM, signiert von der Betreiberin/Testleiterin, `expiration` = Auto-Aus; Relay nimmt nur von Whitelist-Schlüsseln an) | ersetzbar mit d | Relay, App | **reserviert 20.10.** (Testmodus, Tafel 27) |
| 34424 | **Relay-Adresse** (Adress-Event eines b:con-Relays, `d` = `bcon-relay`, Tags `["r","wss://[ipv6]/"]`, `["r","ws://[ipv6]/"]`, `["noise",<33 B hex>]`, `expiration` +7 Tage; signiert mit dem Relay-Schlüssel = NIP-11 `self`; neu bei Präfixwechsel, sonst alle 24 h; an Partner und 2–3 öffentliche Relays; ohne Freischaltung) | ersetzbar mit d | Relay, App, talk, fremde Dienste | **reserviert 25.10.** (Relay-Bauplan P8) |
| 34431 | Check-in (`d` = `<plz5>-<ursprung>-<nr>`, ≤ 7 Tage; die Box signiert alle Check-ins ihrer Besucher mit einem Schlüssel, mit `d` = PLZ bliebe je Box und PLZ nur der letzte) | ersetzbar mit d | Box, Relay | core `bau_checkin` (4232eef), Box 242e225 (bQ Art 'C' vor bC), Relay nimmt an (Nutzerin 19.10.) |
| 34433 | **Lage** (eine je Box): `d` = PLZ, `expiration` +7 Tage, `L bcon.plz` + `l` DE…DE1011 (alle Stufen), `ort`/`op` nur falls gesetzt, `lage` ≤ 8 × [kategorie, datum, text ≤ 100 B] neueste zuerst, `technik` × 7 [uplink, nachbarn, eintraege, checkins, heap_kb, laufzeit_h, version]; content „Lage b:con-box <plz> …“ | ersetzbar mit d | Box, Relay | Box 65d4c52 („Lageliste + Box-Technik“, Nutzerin 19.10.); Annahme nur mit Freischaltung (angemeldeter Bote) |

## Annahme an b:con-Relays (Entscheidung der Nutzerin 18.10., umgesetzt in bcon-relay)
- **Ohne Freischaltung** (wie 4424): 34424 Relay-Adresse, 4432 Vermisst, 4433 Warnung, 4434 Pinnwand, 4435 Pinnwand-Folge, 34431 Check-in, 5 Löschen.
  - **Pflicht: `expiration`-Tag (NIP-40), höchstens 7 Tage** für 4424, 4432, 4433, 4434, 34431. Ohne Tag antwortet das Relay `OK false "invalid: kind … needs an expiration tag"`.
  - **4435 Pinnwand-Folge:** Ablauf freiwillig, das Relay hält sie höchstens 7 Tage.
  - **5 Löschen (NIP-09):** Ablauf freiwillig; löscht Events desselben pubkey über `e`-Tags, sowie Pinnwand-Einträge über Ursprung + Geheimnis (siehe unten).
  - Mengenbremse 10 je Minute und Verbindung (gemeinsam mit 4424), entfällt für angemeldete Boten auf der Whitelist (NIP-42 oder Noise `/b`) und für Autoren, die selbst auf der Whitelist stehen.
  - **Geklärt (Relay 26/26, 18.10.):** Art 5 mit Ursprung + Geheimnis löscht den 4434/4432 mit gleichem Ursprung, dessen `hash`-Tag = SHA-256(geheimnis)[0..4] ist, auch bei fremdem pubkey (Bote). Die Box setzt zusätzlich ein `e`-Tag für NIP-09.
  - Höchstens 2000 lebende Events je Art, gespeichert höchstens 7 Tage.
- **Mit Freischaltung:** alle anderen Arten, auch 34433 Lage (praktisch nur OP).

## Keine Nostr-Arten (innere Typen im Mail-Blob)
Die Inhaltsarten der Mail stehen **innen** im Blob (SPEZ bcon-mail §5) und sind keine Nostr-Arten: 14 Text, 4425 Sprachnachricht, 4426 Quittung „zugestellt“, 4427 Erreichbar-Anfrage/-Antwort. Die Nummern 4425–4427 werden deshalb **nicht** als Nostr-Arten vergeben, damit es keine Verwechslung gibt.

## Fremd belegt (eigene Projekte außerhalb b:con) – nicht vergeben
| Art | Name | Projekt | Stand |
|---|---|---|---|
| 4270 | Hell-Streifen (Rohwerte u8/base64, `t typorf`/`typorf-cb|afu`, nur mit Freigabe-Ton) | TypoRF (PC und ESP32) | öffentlich in Gebrauch seit 03.12.2026 (Prüfstreifen) |
| 4271 | Ablesung eines Streifens (`e` = Streifen, Text von Hand) | TypoRF | vorläufig |
| 4272 | QSL zu einem Streifen (`e`, `p`, rufname, rapport …) | TypoRF | vorläufig |
| 4273 | Weiterleitungsbitte (nur Idee, nicht umgesetzt) | TypoRF | vorgemerkt |
| 30270 | Lebenszeichen „hört mit“ (`d` = Frequenz, NIP-40 15 min) | TypoRF | in Gebrauch |

## Frei / nicht vergeben
4431 (frei, bewusst, wegen 34431), 4437–4499.

## Box-Bus-Rahmen (ESP-NOW Kanal 1, keine Nostr-Arten)
Kennbuchstaben nach dem Präfix `b`. Neue Rahmen nur hier vergeben.
| Rahmen | Inhalt | Wer | Grundlage |
|---|---|---|---|
| `bP` | Pinnwand-Eintrag (ohne Signatur) | Box, Funknoten, Telefonzelle | bcon-core `daten/pinnwand` (88766e5) |
| `bF` | Pinnwand-Folge (+1/erledigt/zurückgezogen) | wie bP | dto. |
| `bC` | Check-in | wie bP | dto. |
| `bH` | Hallo/Stand (Zustandsvektor bzw. 4-B-Prüfsumme) | alle am Bus | dto., SVS-Vorschlag „Eine Kennung, ein Siegel“ |
| `bS` | Nachliefer-Anfrage | alle am Bus | dto. |
| `bQ` | **Siegel** des Ursprungs: ursprung 6 \| nr u32 \| created_at u32 \| sig 64 (≈ 80 B); Ursprung = erste 6 B des Geräteschlüssels (nicht MAC) | Ursprung (Box, Funknoten für LoRa-Nutzer, Telefonzelle) | **reserviert 18.10.** (Vorschlag Box-Sitzung) |
| `bZ` | **Zeit**, 83 B: 'b' 'Z' / 1 / zeit_ms u64 LE (Unix-ms) / guete u8 / stufe u8 / ursprung 6 / sig 64 (BIP-340 mit Geräteschlüssel über SHA-256("BCZ0" + zeit_ms + guete + stufe + ursprung)); Güte 1 Handy, 2 Mesh, 3 RDS, 4 NTP, 5 GPS; Stufe wie zeitdienst (≤ 8); senden nur mit eigener Primärquelle, ESP-NOW alle 60 ± 10 s beide Arten, LoRa hop_limit 0 alle 15 min, nie weiterleiten; Auswahl pw::Zeitwahl: ein zugelassener mit Stufe ≤ 1, sonst 3 zugelassene auf 2 s einig, optional fremde Mehrheit höchstens Güte Mesh; zeit_ms je Ursprung nur steigend; Grenze: Rundruf ohne Nonce | Box, Funkbrücke, Relay (mit Primärquelle) | core 4aa975a (test_pinnwand 19/19), Box 95721a0 |
| `bT` | talk-Rahmen (Sprache, flüchtig) | talk | bcon-core `talk/talk.*` |
| `bX` | **Funktest** (nur im Funktest-Modus, nie weiterleiten), 23 B: 'b' 'X' \| 1 \| absender 6 \| nr u32 LE \| tx_dbm int8 (127 = unbekannt) \| partner 6 (zuletzt gehörter bX-Absender) \| p_rssi int8 (127 = keiner) \| p_quote u8 (0..100 %, 255 = unbekannt) \| p_lr u8 (Bit0 normal, Bit1 LR, letzte 5 s); 1/s in beiden Arten, Auto-Aus 30 min | Box, Funkbrücke | core de65429 (test_pinnwand 17/17), Box ac37202; mesh baut Gegenseite |
| `bM` | **Testlauf-Start**, 90 B: 'b' 'M' / 1 / kennung u32 LE / start u32 LE (Unix-s) / dauer_min u16 LE (0 = Stopp) / arten u8 (Bit0 bX, Bit1 bL, Bit2 Simulation, Bit3 Aufzeichnung) / region 6 B Präfix (0 = alle) / ursprung 6 / sig 64 (BIP-340, Geräteschlüssel des Testleiters, über SHA-256("BCM0" + Bytes 3..25)); Zulassung Liste „Testleiter“ (≤ 4), start ≤ 10 min alt, ≤ 12 h; jedes neue bM einmal weitergeben (ESP-NOW beide Arten, LoRa Hop 2). Messsatz CSV: zeit_ms,mono_ms,start,kennung,geraet,gegen,weg,rx,erwartet,rssi,snr,p_rssi,p_quote,lat_e7,lon_e7. Testeinträge mit Text „[T<kennung hex>] …“ | Box, Funkbrücke, Relay | core 950d6a5 `daten/testlauf` (test_testlauf 9/9) |
| `bL` | **LoRa-Prüfrahmen** (Entwurf), 24 B: 'b' 'L' / 1 / kennung u32 / absender 6 / nr u16 / partner 6 / p_snr int8 (Viertel-dB) / p_rssi int8 (127 = keiner) / p_n u8; Region-Kanal Hop 0, alle 60 ± 10 s, nur bei Bit1 | Funkbrücke, T-Beam | **Entwurf** |
| `bD` | (Datenkanal, **archiviert**, nicht wiederverwenden) | – | – |
