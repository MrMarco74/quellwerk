<p align="center">
  <img src="docs/bilder/logo-symbol.png" alt="quellwerk-Logo" width="160">
</p>

# quellwerk

Zentraler Datenquellen-Dienst des Heimnetzes: holt jede externe (später auch interne) Datenquelle genau einmal ab, behält sie mit Historie, führt sie zu einer gemeinsamen Sicht zusammen und stellt sie über MCP und API bereit. Alle anderen Werkzeuge (Cyber Sentinel, CyberPulse, Blue-Team-Report-Builder, Cyberlage, optional YADS) sind nur Konsumenten.

Stand: Stufe 1 bis S1-M7 (Datenmodell, Abrufer, Scheduler, Intake, API mit Werkzeugschlüsseln, MCP nur lesend), dazu die Sammelabfrage `/v1/cve` für Referenzdaten. Quellenliste: `docs/quellen.md`. Siehe (interne Entwurfsdoku, nicht im Spiegel).

## Tests mit Datenbank

Die Tests in `crates/speicher/tests/` und `crates/kern/tests/` laufen gegen PostgreSQL 16 mit TimescaleDB und sind ohne `DATABASE_URL` als `#[ignore]` übersprungen:

```sh
docker run -d --name quellwerk-test-db --restart=no -p 127.0.0.1:55432:5432 \
    -e POSTGRES_PASSWORD=testpw timescale/timescaledb:2.32.3-pg16
DATABASE_URL=postgres://postgres:testpw@127.0.0.1:55432/postgres \
    cargo test --workspace -- --include-ignored
docker stop quellwerk-test-db && docker rm quellwerk-test-db
```

## Konfiguration

`/etc/quellwerk/quellwerk.toml` (Pfad über `QUELLWERK_KONFIG` änderbar), Beispiel mit allen 52 Quellen in `deploy/quellwerk.toml`. Prüfen ohne Start: `quellwerk --pruefen`.

### Takt und feste Uhrzeiten

Jede Quelle wird im Takt `takt_s` geholt, gezählt ab dem Beginn des letzten erfolgreichen Abrufs (der Zeitpunkt wandert also mit). Nach einem Fehler wartet der Planer verdoppelnd ab `allgemein.rueckoff_start_s`, höchstens `takt_s`. Nach einem Neustart richtet sich der erste Lauf nach dem letzten Erfolg.

Zusätzlich kann eine Quelle feste Abrufzeiten in UTC haben:

```toml
[quelle.cisa_kev]
takt_s = 86400
uhrzeiten_utc = ["01:00"]   # HH:MM, 00:00 bis 23:59; fehlt/leer = nur Takt
```

- **Fällig** ist die Quelle, wenn der Takt seit dem letzten Erfolg um ist **oder** seit dem letzten Erfolg eine der festen Uhrzeiten verstrichen ist. Der nächste Lauf ist also der frühere Zeitpunkt aus „letzter Erfolg + Takt“ und „nächste feste Uhrzeit nach dem letzten Erfolg“ (über Mitternacht hinweg: liegt die Uhrzeit heute schon zurück, gilt sie morgen).
- **Toleranz:** Ein Erfolg bis zu 60 s vor einer festen Uhrzeit deckt diese mit ab (der Planer schläft auf der Monotonuhr und kann Millisekunden zu früh aufwachen; ohne Toleranz liefe die Quelle kurz danach ein zweites Mal).
- **Fehler:** Es gilt weiter der Rückoff. Eine schon verstrichene Uhrzeit löst keine sofortige Wiederholung aus; ein langer Rückoff endet aber spätestens an der nächsten festen Uhrzeit nach jetzt.
- **Neustart:** Ist während eines Stillstands eine feste Uhrzeit verstrichen, läuft die Quelle sofort nach dem Start.
- Ungültige Angaben (`"1:00"`, `"24:00"`, `"01:00:00"`) lehnt der Dienst beim Laden ab. Die Oberfläche zeigt die Uhrzeiten in der Detailansicht neben dem Soll-Takt; die Ampel rechnet weiter nur mit dem Takt.

In `deploy/quellwerk.toml` haben die Quellen mit langem Takt, die der Wochenbericht von Cyberlage braucht (Bau Montag 04:30 UTC über das Fenster bis Montag 00:00 UTC), `uhrzeiten_utc = ["01:00"]`: cisa_kev, vulncheck_kev, msrc, epss, euvd_exploited, euvd, ubuntu_usn, broadcom_vmsa, vulnrichment, endoflife. Ebenfalls um 01:00 UTC laufen die täglichen Gesamtdateien exploitdb, metasploit, poc_github und nuclei_templates (für SSVC „Exploitation = poc“ und Prüf-Checks je CVE) sowie euvd_kev und hibp_breaches. Die abuse.ch-Quellen threatfox, urlhaus, malwarebazaar und feodo sowie die Kataloge ssvc_certcc, cwe und mitre_attack laufen ebenfalls um 01:00 UTC, ebenso shadowserver und die CSAF-Quellen bsi_wid und csaf_aggregator.

## Zugänge der Quellen

NVD (API-Schlüssel), VulnCheck KEV und Cloudflare Radar (Token), AlienVault OTX und GreyNoise (API-Schlüssel) Shadowserver (Schlüssel und Secret als `<schlüssel>:<secret>`) sowie ThreatFox, URLhaus und MalwareBazaar (ein gemeinsamer abuse.ch Auth-Key, Zugang `abusech`) brauchen Zugangsdaten; ohne Zugang werden alle außer NVD nicht eingeplant und stehen in der Übersicht als „kein Zugang eingetragen“ (NVD läuft ohne Schlüssel mit kleinerem Kontingent), GitHub Security Advisories (Token, optional: ohne läuft `ghsa` mit 50 statt 4000 Anfragen je Stunde; die Advisories sind öffentlich, ein Token ohne zusätzliche Rechte sollte genügen – nicht geprüft). Sie werden in der Web-Oberfläche unter „Zugänge“ (`/zugaenge`) gesetzt, ersetzt und gelöscht und liegen **verschlüsselt in der Datenbank** (Tabelle `quellzugang`, ChaCha20-Poly1305, zufällige Nonce je Wert, Quellkennung als zusätzliche Daten gebunden). Angezeigt, geloggt oder in Fehlertexten genannt wird ein Wert nie.

- **Hauptschlüssel:** `QUELLWERK_ZUGANGSSCHLUESSEL` (64 Hex-Zeichen, z. B. `openssl rand -hex 32`) muss in der Umgebung von Dienst **und** `quellwerk-admin web` stehen, nie in der Datenbank oder im Repository. Ohne ihn sind Setzen und Löschen gesperrt, und der Dienst liest keine Zugänge aus der Datenbank (Warnung im Log). Geht der Schlüssel verloren, sind die Werte unwiederbringlich; dann neu eingeben.
- **Reihenfolge:** Wert aus der Datenbank, sonst die Umgebungsvariable (`QUELLWERK_NVD_API_KEY`, `QUELLWERK_VULNCHECK_TOKEN`, `QUELLWERK_CLOUDFLARE_TOKEN`, `QUELLWERK_GITHUB_TOKEN`, `QUELLWERK_ABUSECH_AUTH_KEY` für ThreatFox, URLhaus und MalwareBazaar, `QUELLWERK_OTX_API_KEY`, `QUELLWERK_GREYNOISE_API_KEY`, `QUELLWERK_SHADOWSERVER_ZUGANG`) wie bisher. Lässt sich ein Wert nicht entschlüsseln (falscher Schlüssel, veränderte Zeile), steht das im Log, die Quelle gilt als nicht gesetzt, und der Dienst startet trotzdem.
- **Neustart nötig:** Der Dienst liest die Zugänge beim Start; Änderungen in der Oberfläche wirken erst nach seinem Neustart.
- **Rechte:** Schreiben nur mit der Eigentümerverbindung (`quellwerk-admin`); die Dienstrolle `quellwerk_dienst` darf `quellzugang` nur lesen (Migration `0009_zugaenge.sql`).

## API und Betrieb

REST/JSON, beschrieben in `docs/api/quellwerk.yaml`; jeder Aufruf braucht `Authorization: Bearer <Werkzeugschlüssel>`. Abschnitt `[api]` der Konfiguration: Adresse und TLS-Dateien (ohne TLS nur Loopback) sowie Grenzen mit sicheren Standardwerten: `kopf_frist_s` (10, TLS-Handshake und Anfragekopf, auch ruhende Keep-alive-Verbindungen), `koerper_frist_s` (30, sonst 408), `max_koerper_bytes` (1 MiB, sonst 413), `anfrage_frist_s` (360, sonst 503; muss über `max_warten_s` liegen) und `max_verbindungen` (256; weitere warten im Backlog).

```sh
quellwerk-admin migrieren                                  # Eigentümerrolle, vor dem Start
quellwerk-admin schluessel anlegen sentinel --rechte lesen,bewerten
quellwerk-admin schluessel rotieren sentinel --uebergang-tage 7
quellwerk-admin schluessel liste | widerrufen <id>
quellwerk-admin frische
```

Referenzdaten für andere Werkzeuge (z. B. YADS): `GET /v1/cve?ids=CVE-…,CVE-…` liefert bis zu 100 CVEs auf einmal mit den jüngsten Sätzen aus `cve_org`, `nvd`, `cisa_kev` und `msrc` sowie dem EPSS-Stand im Feld `epss` (andere Quellen über `quellen=`, VulnCheck nur ausdrücklich), dazu den letzten Erfolg je Quelle und ein `ETag` für `If-None-Match` (304). Unbekannte CVEs stehen mit leerer Liste da; der Konsument fragt sie dann selbst ab. Suche nach Text, Hersteller und Produkt: siehe CVE-Suche; EPSS geblättert oder für genannte CVEs über `GET /v1/epss`. Schlüssel dafür nur mit Recht `lesen`, z. B. `quellwerk-admin schluessel anlegen yads --rechte lesen`.

CVE-Suche: `GET /v1/cve/suche` (Recht `lesen`) sucht im NVD-Bestand und verknüpft alle Filter mit UND: `text` (jedes Wort muss in CVE-ID, Hersteller, Produkt oder englischer Beschreibung vorkommen, `"…"` als Wortfolge), `hersteller`, `produkt`, `stufe`, `min_cvss`, `min_epss`, `kev`, `exploit`, `cwe`, `von`, `bis`; sortiert mit `sort=relevanz|datum|cvss|epss` (Relevanz: exakte CVE-ID zuerst, dann Treffer in Hersteller und Produkt, dann Datum). Beispiel: `?hersteller=fortinet&min_cvss=9&kev=true&von=2026-11-22`. Treffer sind Kurzfassungen, Einzelheiten über `/v1/cve`; Produktversionen prüft die Suche nicht. Grundlage ist die Tabelle `cve_suche`, die derselbe Hintergrundjob wie bei der Wochenzählung alle 15 Minuten nachzieht (`ausstehend` nennt den Rest); EPSS, KEV und Exploit-Quellen kommen erst bei der Abfrage dazu. Entwurf: (interne Entwurfsdoku, nicht im Spiegel).

Produkt und Version: `GET /v1/cve/betroffen?produkt=fortios&version=7.4.3` (Recht `lesen`, MCP `qw_cve_betroffen`) nennt die CVEs, die eine Produktversion betreffen. Ausgewertet werden die CPE-Bereiche der NVD und die `affected`-Angaben der Hersteller im selben Satz; eine CVE zählt, sobald eine der beiden es sagt, `grundlage` nennt den Bereich je Quelle und `widerspruch` den Streitfall. `hersteller` schränkt ein (Angaben ohne Hersteller bleiben enthalten), die Filter der CVE-Suche (ohne `text`) gelten ebenso. CVEs des Produkts ohne auswertbare Versionsangabe zählt `unklar`, `unklare=true` listet sie mit. Ein unbekanntes Produkt ergibt 404 mit ähnlichen Namen. Rückportierte Korrekturen von Distributionen, Plattform, Module und Einstellungen prüft die Suche nicht; keine Treffer sind keine Entwarnung. Weitere Namen eines Produkts stehen in `WEITERE_NAMEN` (`crates/kern/src/cve_betroffen.rs`); ändern sie sich oder die Regeln in `crates/parser/src/versionen.rs`, muss eine Migration `cve_betroffen` und `cve_betroffen_stand` leeren.

Suche über alle Quellen: `GET /v1/suche` (Recht `lesen`, MCP `qw_suche_alle`) sucht einen Begriff in Advisories, Vorfällen und Opfern, Meldungen, Exploits, Regeln und ATT&CK-Techniken. Filter, mit UND verknüpft: `text` (Regeln wie bei der CVE-Suche), `art=advisory|vorfall|meldung|exploit|regel|technik`, `quelle`, `schwere`, `land` (`DE` oder `Deutschland`), `branche`, `gruppe`, `von`, `bis`; `sort=relevanz|datum`. Beispiel: `?art=vorfall&land=DE&von=2026-12-01`. `treffer_je_quelle` zählt die Treffer je Quelle, `cve_suche` nennt bei reiner Text-/Zeitsuche die Zahl der CVEs dazu. Zurückgezogene und veraltete Sätze fehlen, Sätze ohne Datum fallen aus jedem Zeitfilter; Links auf Leakseiten gibt die Suche nicht aus. Welche Felder je Quelle durchsucht werden, steht in `crates/parser/src/suchfelder.rs`; die Tabelle `quellen_suche` zieht derselbe Hintergrundjob nach. Entwurf: (interne Entwurfsdoku, nicht im Spiegel).

IOC-Suche: `GET /v1/ioc?werte=…` (Recht `lesen`, MCP `qw_ioc`) schlägt 1 bis 20 Hashes, IPs, Domains oder URLs (durch Leerzeichen getrennt, auch entschärft wie `hxxp://evil[.]example`) in URLhaus, MalwareBazaar, ThreatFox, Feodo Tracker und OTX nach. `quelle` schränkt ein, `limit` gilt je Wert. `beziehung` sagt, ob der Wert selbst gemeldet ist (`exakt`) oder nur Verwandtes (`host_gemeldet`, `url_auf_host`, `uebergeordnete_domain`, `subdomain`, `imphash`). Kein Treffer heißt nicht harmlos: `grenzen`, `ausstehend` und die Frische der Quellen stehen in der Antwort. Die Tabelle `ioc_suche` zieht derselbe Hintergrundjob nach. Entwurf: (interne Entwurfsdoku, nicht im Spiegel).

Wochenzählung der NVD (z. B. für die Cyberlage): `GET /v1/nvd/wochen?von=JJJJ-MM-TT[&bis=…]` zählt je ISO-Woche (UTC) die veröffentlichten CVEs nach Schwere und Herkunft der Einstufung, nach derselben Regel wie `cyberlage/cve_wochen.py`, und stellt NVDs eigene Wochenzahl (Parametersatz `wochen_aktuell`) daneben (`vollstaendig`). Grundlage ist die Tabelle `nvd_einstufung`, die ein Hintergrundjob alle 15 Minuten aus den neuen NVD-Versionen nachzieht; der erste Lauf nach dem Einführen stuft den ganzen Bestand ein. Die Zahlen sind nur so vollständig wie der NVD-Bestand in quellwerk.

Blättern in `GET /v1/quellen/<q>/aenderungen` und `/liste`: Ist eine Seite voll (`limit` erreicht), steht in der Antwort `naechster_cursor`; die nächste Seite holt man mit denselben Parametern und `cursor=<naechster_cursor>` (bei `/aenderungen` darf `seit` dann fehlen), bis kein Cursor mehr kommt. Nie die letzte Abrufzeit als neues `seit` nehmen: Ein Abruf schreibt viele Sätze mit derselben Abrufzeit, und `seit` ist exklusiv, der Rest dieses Abrufs ginge verloren. Der Cursor merkt sich Abrufzeit und Schlüssel des letzten Satzes. Mit `praefix=` filtert man auf Schlüssel mit diesem Anfang, z. B. `praefix=CVE-`, um bei `nvd` die Zählsätze `quartal:*` zu überspringen.

Inhaltssuche: `GET /v1/quellen/<q>/suche?text=…` (Recht `lesen`) findet Sätze, deren aktueller Stand den Text enthält (Feld `text`, sonst der ganze Inhalt; ohne Groß-/Kleinschreibung, `%` und `_` wörtlich, 3 bis 200 Zeichen). Nur für Quellen mit `suche = true` im Abschnitt `[quelle.<id>]`, sonst 400; freigeschaltet sind `signature_base` (YARA/IOC), `sigmahq` (Sigma), `rss` (Sicherheits-Feeds) und `threatfox` (IOCs, nicht über MCP), z. B. `text=cve-2021-44228` oder `text=log4j`. Treffer nach Schlüssel, `limit` Standard 50, höchstens 500, weiter mit `cursor=<naechster_cursor>`.

Ein neuer Schlüssel wird erzeugt und einmal ausgegeben oder aus `QUELLWERK_NEUER_SCHLUESSEL` übernommen; gespeichert wird nur sein Hash. Der Dienst startet nicht, solange Migrationen fehlen. Protokoll nach stderr, unter journald mit Priorität für den logsink-Weiterleiter; Stufe aus `QUELLWERK_LOG` (Standard `info`). SIGTERM beendet geordnet (`auslauf_s`).

## Oberfläche (Web und Terminal)

Zwei Unterbefehle von `quellwerk-admin` (Entwurf: (interne Entwurfsdoku, nicht im Spiegel)): Übersicht mit Status je Quelle, Quelle im Detail, Intake starten mit Live-Status, Werkzeugschlüssel anlegen/rotieren/widerrufen (Klartext genau einmal). Die Oberfläche braucht Eigentümerrechte an der Datenbank und ist deshalb ein eigener Prozess neben dem Dienst, nie Teil von ihm. Ihren Intake-Schlüssel (`quellwerk-oberflaeche-web` bzw. `-tui`, Rechte `lesen,intake`) legt sie beim Start selbst an, hält ihn nur im Speicher und widerruft ihn beim Beenden.

Speicherbedarf je Quelle: Die Spalten „Platte MB“ (zstd-Dateien der Rohablage, wie abgelegt) und „DB MB“ (Anteil an den komprimierten `rohsatz`-Chunks, `rohsatz_stand`, `rohdatei` und `objekt_quelle`, Indizes und TOAST anteilig; bei `epss` die EPSS-Tabellen) zeigen eine Momentaufnahme. Der Dienst misst sie zehn Minuten nach dem Start und danach alle `vermessen_takt_s` (Standard 6 h) und legt sie in `quelle_speicher` ab; bis zur ersten Messung steht dort „–“. Die Aufteilung der komprimierten Chunks liest die interne Tabelle `<chunk>_compressed` von TimescaleDB (geprüft mit 2.32); ändert sich das bei einem Upgrade, fällt der Test `speicherbedarf_je_quelle_mit_komprimierten_chunks` um.

```sh
quellwerk-admin web --adresse <LAN-IP>:8095 --proxy <PROXY-IP> --hostname <VHOST-NAME>   # nur TLS
quellwerk-admin tui                                                                       # Zeilenmenü, z. B. per ssh
```

Zugriff im Betrieb: die Web-Oberfläche lauscht mit TLS (Zertifikat aus `[api]`) nur auf der LAN-Adresse der Maschine, weist jede Quelladresse außer `--proxy` und jeden anderen `Host` als `--hostname` ab und ist für Menschen **nur über den Reverse-Proxy** erreichbar (`https://<VHOST-NAME>/`). Der Proxy-vhost schützt sie mit HTTP-Basic-Auth, weil die Oberfläche Schlüssel erzeugen kann: ihre Rechte entsprechen denen des Betreibers. Hinweise für den vhost: `Host` durchreichen (`proxy_set_header Host $host`), kein `Referrer-Policy: no-referrer` setzen (bei `no-referrer` senden Browser `Origin: null` mit Formularen, die CSRF-Prüfung lehnt ab; die App setzt selbst `same-origin`). Ausgerollt wird sie von der LabControl-Rolle `svc_quellwerk` als systemd-Dienst `quellwerk-oberflaeche` (flüchtiger Benutzer, gehärtet); die Zugangsdaten des Proxys liegen nicht im Repo.

## Erstbestand aus Cyberlage

```sh
quellwerk-admin import cyberlage --quelle <DIR> [--stand JJJJ-MM-TT] [--ablage /var/lib/quellwerk/roh]
```

Liest unter `<DIR>` `cache/cve_published.json` und `cve_published_seed.json` (CVE.org-Rohsätze, Schlüssel CVE-ID, Inhalt `cveMetadata.datePublished`), `cache/cve_published_quartale.json` (NVD-Rohsätze `quartal:JJJJ-Qn` wie die Zählabfrage) und `kw/JJJJ-WW/mapdata.json` (Bewertungen: Werkzeug `cyberlage`, Gegenstand `cyberlage_woche`/`JJJJ-Www`, Art `wochenergebnis`, Zeitpunkt `summary.stand`, Woche als Grundlage). Stand ist `--stand` oder die Änderungszeit der Dateien; die Dateien landen als Rohdateien mit Herkunft „Import aus Cyberlage, Stand …“ (nur relative Namen). Importsätze tragen die Marke `quellwerk_import`: der nächste echte Abruf legt eine neue Version an, der Import bleibt Historie. Ein Import überschreibt nie einen echten Abruf, ein zweiter Lauf legt nichts doppelt an, die Frische bleibt unberührt. Fehlen die Quellen `cve_org`/`nvd`, legt der Import Platzhalter an, die der Dienst beim Start aus der Konfiguration füllt. Am Ende steht ein Zählabgleich Quelldateien gegen Datenbank (Exit-Code ungleich 0 bei Abweichung).

## Erstbestand Red Hat (Archiv)

Den Erstbestand von `rhel_vex` und `rhel_csaf` holt man nicht über Hunderte Einzelabrufe, sondern einmalig aus dem wöchentlichen Gesamtarchiv von Red Hat (Name in `https://security.access.redhat.com/data/csaf/v2/{vex,advisories}/archive_latest.txt`, z. B. `csaf_vex_2026-12-13.tar.zst`). Zwei Schritte:

```sh
# 1. Entwicklerrechner, ohne Datenbank und ohne Konfiguration des Dienstes
quellwerk-admin archiv redhat --verzeichnis vex|advisories --archiv <csaf_…_JJJJ-MM-TT.tar.zst> \
    --ziel <DIR> [--saetze-je-teil 5000]
# 2. quellwerk-VM, Eigentümerumgebung wie bei import cyberlage
quellwerk-admin import saetze --quelle rhel_vex|rhel_csaf --ordner <DIR> [--stand JJJJ-MM-TT] \
    [--ablage /var/lib/quellwerk/roh]
```

`archiv redhat` liest das Archiv streamend (zstd und ein eigener tar-Leser, ein Dokument zur Zeit im Speicher), zerlegt jedes Dokument mit denselben Parsern wie der Takt (`vex_zerlegen` bzw. `advisory_zerlegen`; nur Pfade, die `pfad_gueltig` besteht) und schreibt `teil-00001.jsonl.zst`, … (je Zeile `schluessel`, `quellzeit`, `inhalt`; höchstens N Sätze und etwa 32 MiB unkomprimiert je Teil) sowie zuletzt `stand.json` (Archiv, Archivdatum, Quelle, Zähler mit ersten Beispielen: übersprungen, Parserfehler, Warnungen, ohne Satz, doppelt). Nicht zerlegbare Dokumente werden gezählt, nicht abgebrochen; ein Schlüssel, der ein zweites Mal vorkommt, behält den ersten Satz. Die Sätze gleichen bis auf die Importmarke genau dem, was der Takt speichert (Test `saetze_gleich_dem_takt`). Das Ziel muss leer sein.

`import saetze` liest `stand.json` (Quelle muss zu `--quelle` passen), Stand ist `--stand` oder das Archivdatum (00:00 UTC). Teil für Teil: Teil-Datei als Rohdatei ablegen (Herkunft `import:redhat_archiv/<archiv>/teil-NNNNN`), Sätze mit der Marke `quellwerk_import` = `{"werkzeug": "redhat_archiv", "stand": …}` in einer Transaktion je Teil schreiben. Es gelten die Regeln von `import cyberlage`: echte Abrufe werden nie überschrieben, ein zweiter Lauf legt nichts doppelt an, die Frische bleibt unberührt, am Ende Zählabgleich (Exit-Code ungleich 0 bei Abweichung).

Gemessen mit dem Archiv vom 13.12.2026: Advisories 33 766 Sätze (30 s, 235 MB Spitzenspeicher, 29 MB Ausgabe), VEX 82 032 Sätze (66 s, 376 MB, 33 MB; größtes Dokument 188 MB), keine Parserfehler. Import je Quelle 25 bis 45 s bei höchstens 370 MB Spitzenspeicher.

## Erstbestand NVD (Vollimport)

Der Takt holt nur Änderungen seit dem letzten Erfolg. Den Vollbestand holt man einmalig in Stücken über den Intake (Schlüssel mit Recht `intake`), je Stück `seiten` Seiten zu 2000 CVEs (Standard 10, höchstens 50) ab `startIndex` `start`:

```sh
for s in $(seq 0 20000 <totalResults>); do
  curl -sk -H "Authorization: Bearer $KEY" -H 'Content-Type: application/json' \
    -d "{\"quelle\":\"nvd\",\"parametersatz\":{\"art\":\"voll\",\"start\":$s,\"seiten\":10}}" \
    https://<host>:8470/v1/intake
done
```

Die Stücke laufen nacheinander in der Warteschlange der Quelle (Anbieterlimit gilt); ein Stück hält seine Seiten bis zum Speichern im Speicher, deshalb nicht größer wählen. Stand je Stück unter `GET /v1/intake/<id>`. Ein Stück jenseits von `totalResults` holt nur eine leere Seite.

## Erstbestand NVD-CPE (CPE-Wörterbuch)

Wie NVD, aber Seiten zu 10 000 CPE-Namen (gut 4,8 MB) und deshalb kleinere Stücke: je Stück `seiten` Seiten (Standard 4, höchstens 5) ab `start`. Ein Stück zu 4 Seiten hält etwa 20 MB roh und 130 MB zerlegt bis zum Speichern. Dezember 2026: 1 900 544 Namen, also 48 Stücke (191 Anfragen, rund 930 MB Rohdaten, bei 50 Anfragen je 30 s nach wenigen Minuten Abrufzeit vor allem Speicherzeit):

```sh
for s in $(seq 0 40000 <totalResults>); do
  curl -sk -H "Authorization: Bearer $KEY" -H 'Content-Type: application/json' \
    -d "{\"quelle\":\"nvd_cpe\",\"parametersatz\":{\"art\":\"voll\",\"start\":$s,\"seiten\":4}}" \
    https://<host>:8470/v1/intake
done
```

Die Reihenfolge der API ist die Anlagereihenfolge (neue Namen kommen hinten dazu), deshalb verschieben sich die Stücke während des Imports kaum; was sich währenddessen ändert, holt der tägliche Takt. Derselbe Lauf schließt auch eine Lücke nach einem Ausfall von mehr als 30 Tagen (unveränderte Sätze schreibt die Ablage nicht neu).

## Erstbestand MSRC

Der Takt holt nur die Dokumente des laufenden und vorigen Monats. Ältere Monate einmalig je Quartal (alle Dokumente mit Ersterscheinen im Quartal, etwa 25 MB je Dokument) oder je Dokument (`{"monat":"2025-Mar"}`):

```sh
for j in $(seq 2016 2026); do for q in 1 2 3 4; do
  curl -sk -H "Authorization: Bearer $KEY" -H 'Content-Type: application/json' \
    -d "{\"quelle\":\"msrc\",\"parametersatz\":{\"quartal\":\"$j-Q$q\"}}" \
    https://<host>:8470/v1/intake
done; done
```

## Erstbestand OSV

Je Ökosystem in Stücken zu `anzahl` Einträgen (Standard 5000, höchstens 10 000) ab `start`; jedes Stück liest die ganze Änderungsliste des Ökosystems (npm 8,9 MB, die übrigen unter 1,2 MB), sortiert die IDs nach Namen (ohne `MAL-…`, außer mit `"mal":true`) und holt je ID eine Datei (im Mittel 3 KB). Die Zahl der IDs steht im Protokoll (`Vollbestand, Stück`, Feld `gesamt`); ein Stück jenseits davon holt nur die Liste. Dezember 2026 ohne MAL: PyPI 15 100, Go 10 250, npm 8 400, Packagist 7 650, Maven 7 350, crates.io 3 300, NuGet 1 300, RubyGems 1 250 (zusammen gut 54 600 Anfragen, bei 20 Anfragen/s knapp eine Stunde):

```sh
for e in PyPI:15100 Go:10250 npm:8400 Packagist:7650 Maven:7350 crates.io:3300 NuGet:1300 RubyGems:1250; do
  for s in $(seq 0 5000 ${e#*:}); do
    curl -sk -H "Authorization: Bearer $KEY" -H 'Content-Type: application/json' \
      -d "{\"quelle\":\"osv\",\"parametersatz\":{\"art\":\"voll\",\"oekosystem\":\"${e%%:*}\",\"start\":$s}}" \
      https://<host>:8470/v1/intake
  done
done
```

Die Zahlen sind Stand 20.12.2026; vor dem Lauf die Zahl aus dem Protokoll des ersten Stücks nehmen. Neue IDs verschieben die Stücke nur nach hinten (doppelt geholt, nicht verloren); was sich währenddessen ändert, holt der Takt. Derselbe Lauf schließt eine Lücke, wenn der Takt an `max` gestoßen ist und der Dienst danach neu gestartet wurde.

## Erstbestand GHSA

Je Quartal nach Veröffentlichung (`published`), 100 Advisories je Seite, Folgeseiten über den Cursor; ein Stück hält höchstens `seiten` Seiten (Standard und Höchstwert 100, je Seite etwa 0,25–0,7 MB, das Stück bleibt bis zum Speichern im Speicher) und scheitert laut, wenn es mehr gäbe. Das älteste geprüfte Advisory ist vom Oktober 2017; Dezember 2026 rund 39 000 insgesamt, also etwa 400 Anfragen (mit Token Minuten, ohne Token bei 50 je Stunde etwa 8 Stunden). Dichtestes Quartal ist 2022-Q2 mit der Massenübernahme im Mai 2022 (gezählt am 20.12.2026: April 322, Mai 5012, Juni 337, also rund 57 Seiten); es passt seit dem 20.12.2026 in ein Stück, die Aufteilung in Wochen unten schadet aber nicht. Mehr als 100 Seiten lassen ein Stück scheitern; die Meldung nennt den Zeitpunkt des letzten geholten Advisories, ab dem ein Stück `{"art":"veroeffentlicht","von":"<Zeitpunkt>","bis":…}` weitermacht.

```sh
for j in $(seq 2017 2026); do
  for q in 1 2 3 4; do
    [ "$j$q" -lt 20174 ] && continue
    if [ "$j-Q$q" = 2022-Q2 ]; then
      for w in $(seq 0 7 90); do
        von=$(date -u -d "2022-04-01 +$w days" +%F); bis=$(date -u -d "2022-04-01 +$((w+6)) days" +%F)
        [ "$bis" \> 2022-06-30 ] && bis=2022-06-30
        p="{\"art\":\"veroeffentlicht\",\"von\":\"$von\",\"bis\":\"$bis\",\"seiten\":100}"
        curl -sk -H "Authorization: Bearer $KEY" -H 'Content-Type: application/json' \
          -d "{\"quelle\":\"ghsa\",\"parametersatz\":$p}" https://<host>:8470/v1/intake
      done
      continue
    fi
    curl -sk -H "Authorization: Bearer $KEY" -H 'Content-Type: application/json' \
      -d "{\"quelle\":\"ghsa\",\"parametersatz\":{\"quartal\":\"$j-Q$q\"}}" \
      https://<host>:8470/v1/intake
  done
done
```

Scheitert ein Stück mit „mehr als … Seiten“, denselben Zeitraum kleiner geteilt nachholen (`art = "veroeffentlicht"`, `von`/`bis` als Tage oder als Zeitpunkte wie `"2022-05-17T00:00:00Z"`, bis zu Stunden). Zurückgezogene Advisories (`withdrawn_at`) sind enthalten.

## MCP (nur lesend)

Sichtbar sind Quellen ohne `mcp = false`; im lokalen Eigenbetrieb (`[allgemein] eigenbetrieb = true`) alle außer den fest gesperrten (`vulncheck_kev`, `shadowserver`). Die Herkunft jeder Antwort nennt die `nutzung` der Quelle (offen, kommerziell, grauzone). Einzelheiten: `docs/quellen.md`, Abschnitt Nutzung.

Eigener schlanker JSON-RPC-Teil (keine zusätzliche Abhängigkeit), zwei Transporte:

- **Streamable HTTP** unter `POST /mcp` am API-Listener, gleiche Anmeldung wie die API (Bearer-Schlüssel mit Recht `lesen`). Antworten als einfaches JSON, kein SSE (`GET /mcp` gibt 405); Aufrufe mit `Origin`-Kopf werden abgelehnt.
- **stdio** für lokale Nutzung: `QUELLWERK_SCHLUESSEL=<Schlüssel> DATABASE_URL=… quellwerk mcp-stdio` (Schlüssel ebenfalls mit Recht `lesen`; startet keine Abrufe, keinen Intake, keine API).

Werkzeuge: `qw_quellen`, `qw_frische`, `qw_objekt` (zusammengeführte Sicht, aktuell oder am Stichtag), `qw_cve` (bis 100 CVEs auf einmal wie `/v1/cve`, mit EPSS; nur freigegebene Quellen), `qw_satz`, `qw_stichtag` (Stand einer Quelle am Stichtag), `qw_aenderungen`, `qw_liste` (Zeitfenster nach Quellzeit), `qw_suche` (Teiltext im aktuellen Stand einer durchsuchbaren Quelle, z. B. Regelwerke; `limit` Standard 20, höchstens 100), `qw_cve_betroffen` (CVEs zu Produkt und Version), `qw_cve_suche` (CVE-Suche wie `/v1/cve/suche`, gleiche Grenzen, nur freigegebene Quellen); `limit` Standard 50, höchstens 500. Jeder Datensatz trägt `herkunft` wie in der API, jedes Ergebnis einen Hinweis, dass die Inhalte externe, nicht vertrauenswürdige Daten sind. Es gibt kein Werkzeug zum Bewerten oder für den Intake; der MCP-Zustand hat weder Planer noch Intake-Buch. Lizenzierte Quellen (`vulncheck_kev`) erscheinen nie über MCP; weitere Quellen lassen sich mit `mcp = false` im Abschnitt `[quelle.<id>]` ausblenden.

**CVE-Verweise.** Sätze mit eigener Kennung (GHSA, OSV, EUVD, USN, RHSA, Cisco, VMSA) werden beim Schreiben über `objekt`/`objekt_quelle` mit den CVEs verknüpft, die sie nennen (nur die CVE-Felder, kein Freitext; Regeln in `crates/speicher/src/verweise.rs`). `qw_objekt` und `/v1/objekt?art=cve` liefern diese Sätze mit; eine Quelle kann mehrere Sätze beitragen. Alpine (Satz je Paket) bleibt bewusst außen vor. Verknüpfte Sätze sind gedeckelt (API 100, MCP 20, jüngste Quellzeit zuerst, dann `abgeschnitten: true`). `/v1/cve` und `qw_cve` nutzen die Verweise nicht, sie treffen nur Sätze mit der CVE als Schlüssel. Für vorhandene Sätze einmalig `quellwerk-admin verweise nachtragen` (wiederholbar).
