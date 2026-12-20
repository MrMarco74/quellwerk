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

`/etc/quellwerk/quellwerk.toml` (Pfad über `QUELLWERK_KONFIG` änderbar), Beispiel mit allen zehn Quellen in `deploy/quellwerk.toml`. Prüfen ohne Start: `quellwerk --pruefen`.

## Zugänge der Quellen

NVD (API-Schlüssel), VulnCheck KEV und Cloudflare Radar (Token) brauchen Zugangsdaten. Sie werden in der Web-Oberfläche unter „Zugänge“ (`/zugaenge`) gesetzt, ersetzt und gelöscht und liegen **verschlüsselt in der Datenbank** (Tabelle `quellzugang`, ChaCha20-Poly1305, zufällige Nonce je Wert, Quellkennung als zusätzliche Daten gebunden). Angezeigt, geloggt oder in Fehlertexten genannt wird ein Wert nie.

- **Hauptschlüssel:** `QUELLWERK_ZUGANGSSCHLUESSEL` (64 Hex-Zeichen, z. B. `openssl rand -hex 32`) muss in der Umgebung von Dienst **und** `quellwerk-admin web` stehen, nie in der Datenbank oder im Repository. Ohne ihn sind Setzen und Löschen gesperrt, und der Dienst liest keine Zugänge aus der Datenbank (Warnung im Log). Geht der Schlüssel verloren, sind die Werte unwiederbringlich; dann neu eingeben.
- **Reihenfolge:** Wert aus der Datenbank, sonst die Umgebungsvariable (`QUELLWERK_NVD_API_KEY`, `QUELLWERK_VULNCHECK_TOKEN`, `QUELLWERK_CLOUDFLARE_TOKEN`) wie bisher. Lässt sich ein Wert nicht entschlüsseln (falscher Schlüssel, veränderte Zeile), steht das im Log, die Quelle gilt als nicht gesetzt, und der Dienst startet trotzdem.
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

Referenzdaten für andere Werkzeuge (z. B. YADS): `GET /v1/cve?ids=CVE-…,CVE-…` liefert bis zu 100 CVEs auf einmal mit den jüngsten Sätzen aus `cve_org`, `nvd` und `cisa_kev` (andere Quellen über `quellen=`, VulnCheck nur ausdrücklich), dazu den letzten Erfolg je Quelle und ein `ETag` für `If-None-Match` (304). Unbekannte CVEs stehen mit leerer Liste da; der Konsument fragt sie dann selbst ab. EPSS und eine Produktsuche bietet quellwerk noch nicht. Schlüssel dafür nur mit Recht `lesen`, z. B. `quellwerk-admin schluessel anlegen yads --rechte lesen`.

Blättern in `GET /v1/quellen/<q>/aenderungen` und `/liste`: Ist eine Seite voll (`limit` erreicht), steht in der Antwort `naechster_cursor`; die nächste Seite holt man mit denselben Parametern und `cursor=<naechster_cursor>` (bei `/aenderungen` darf `seit` dann fehlen), bis kein Cursor mehr kommt. Nie die letzte Abrufzeit als neues `seit` nehmen: Ein Abruf schreibt viele Sätze mit derselben Abrufzeit, und `seit` ist exklusiv, der Rest dieses Abrufs ginge verloren. Der Cursor merkt sich Abrufzeit und Schlüssel des letzten Satzes. Mit `praefix=` filtert man auf Schlüssel mit diesem Anfang, z. B. `praefix=CVE-`, um bei `nvd` die Zählsätze `quartal:*` zu überspringen.

Ein neuer Schlüssel wird erzeugt und einmal ausgegeben oder aus `QUELLWERK_NEUER_SCHLUESSEL` übernommen; gespeichert wird nur sein Hash. Der Dienst startet nicht, solange Migrationen fehlen. Protokoll nach stderr, unter journald mit Priorität für den logsink-Weiterleiter; Stufe aus `QUELLWERK_LOG` (Standard `info`). SIGTERM beendet geordnet (`auslauf_s`).

## Oberfläche (Web und Terminal)

Zwei Unterbefehle von `quellwerk-admin` (Entwurf: (interne Entwurfsdoku, nicht im Spiegel)): Übersicht mit Status je Quelle, Quelle im Detail, Intake starten mit Live-Status, Werkzeugschlüssel anlegen/rotieren/widerrufen (Klartext genau einmal). Die Oberfläche braucht Eigentümerrechte an der Datenbank und ist deshalb ein eigener Prozess neben dem Dienst, nie Teil von ihm. Ihren Intake-Schlüssel (`quellwerk-oberflaeche-web` bzw. `-tui`, Rechte `lesen,intake`) legt sie beim Start selbst an, hält ihn nur im Speicher und widerruft ihn beim Beenden.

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

## MCP (nur lesend)

Eigener schlanker JSON-RPC-Teil (keine zusätzliche Abhängigkeit), zwei Transporte:

- **Streamable HTTP** unter `POST /mcp` am API-Listener, gleiche Anmeldung wie die API (Bearer-Schlüssel mit Recht `lesen`). Antworten als einfaches JSON, kein SSE (`GET /mcp` gibt 405); Aufrufe mit `Origin`-Kopf werden abgelehnt.
- **stdio** für lokale Nutzung: `QUELLWERK_SCHLUESSEL=<Schlüssel> DATABASE_URL=… quellwerk mcp-stdio` (Schlüssel ebenfalls mit Recht `lesen`; startet keine Abrufe, keinen Intake, keine API).

Werkzeuge: `qw_quellen`, `qw_frische`, `qw_objekt` (zusammengeführte Sicht, aktuell oder am Stichtag), `qw_satz`, `qw_stichtag` (Stand einer Quelle am Stichtag), `qw_aenderungen`, `qw_liste` (Zeitfenster nach Quellzeit); `limit` Standard 50, höchstens 500. Jeder Datensatz trägt `herkunft` wie in der API, jedes Ergebnis einen Hinweis, dass die Inhalte externe, nicht vertrauenswürdige Daten sind. Es gibt kein Werkzeug zum Bewerten oder für den Intake; der MCP-Zustand hat weder Planer noch Intake-Buch. Lizenzierte Quellen (`vulncheck_kev`) erscheinen nie über MCP; weitere Quellen lassen sich mit `mcp = false` im Abschnitt `[quelle.<id>]` ausblenden.
