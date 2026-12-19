# Quellen von Scheibe 1

Stand 14.12.2026. Die zehn Quellen, die Cyberlage heute selbst abruft (Entwurf §9 Punkt 1). Endpunkte und Grenzen sind dem heutigen Abruf in Cyberlage entnommen; Werte, die dort nicht belegt sind, stehen als "offen" bzw. "prüfen" da.

- **Quellstufe** nach Sentinel-Spec §7: A Behörde/Hersteller, B anerkannte Datenbank/Forschung, C News/Blogs, D Social Media/Unbekannte, Kennzahlen ohne Stufe. Festgelegt sind dort nur KEV (A), NVD und CVE.org (B, zählen zusammen als **eine** Quelle) und News (C). Alle anderen Einträge sind mit "Vorschlag" markiert.
- **Takt** ist Umsetzer-Spielraum (§12), deshalb durchweg "Vorschlag".
- **Nutzungsbedingungen:** Standard für alle Quellen (§11): nur interne Nutzung durch die eigenen Werkzeuge, keine Weitergabe der Rohdaten nach außen; veröffentlicht werden nur abgeleitete Ergebnisse. Die Spalte nennt nur, was darüber hinaus gilt oder zu prüfen ist.
- **Limits gelten je Anbieter**, nicht je Quelle (§7).

| # | Quelle | URL / Endpunkt | Anbieter | Limit | Takt (Vorschlag) | Quellstufe | Nutzungsbedingungen | Schlüssel |
|---|---|---|---|---|---|---|---|---|
| 1 | CISA KEV | `https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json` (Gesamt-JSON, Feld `vulnerabilities`) | CISA | offen (eine Gesamtdatei, keine dokumentierte Grenze bekannt) | täglich | A | US-Behördenveröffentlichung; Bedingungen prüfen | nein |
| 2 | VulnCheck KEV/XDB | `https://api.vulncheck.com/v3/backup/vulncheck-kev` liefert Metadaten mit einer zeitlich begrenzten Download-Adresse; dort liegt ein ZIP mit einer JSON-Datei (je Eintrag `cve`, `vulncheck_reported_exploitation`, `vulncheck_xdb` mit `date_added`) | VulnCheck | offen (Kontingent laut Konto prüfen) | täglich | B (Vorschlag) | Lizenzierte Quelle: Weitergabe und MCP-Nutzung bis zur Entscheidung vor Phase C ausgeschlossen (§11, M7) | ja (Bearer-Token) |
| 3 | CVE.org | `https://cveawg.mitre.org/api/cve/<CVE-ID>` (Einzelabruf, Feld `cveMetadata.datePublished`) | CVE Program (MITRE) | offen (Cyberlage drosselt selbst auf etwa 5 Abrufe/s) | auf Anforderung und für alle KEV-CVEs nach jedem KEV-Abruf; bekannte CVEs wöchentlich nachprüfen | B (mit NVD zusammen eine Quelle); CNA = Hersteller zählt als A | CVE-Nutzungsbedingungen prüfen | nein |
| 4 | NVD (inkl. Quartalszahlen) | `https://services.nvd.nist.gov/rest/json/cves/2.0` — Einzel-CVE über `cveId=`; Quartalszahl über `resultsPerPage=1&pubStartDate=<von>T00:00:00.000&pubEndDate=<bis>T23:59:59.999`, Feld `totalResults` (Parametersatz je Quartal) | NIST | 5 Anfragen je 30 s ohne Schlüssel, 50 je 30 s mit Schlüssel | Einzel-CVE auf Anforderung; alle 2 h neue und geänderte CVEs (seit dem letzten Erfolg) sowie offene und jüngere Quartale (bis 6 Monate nach Quartalsende), ältere Quartale nicht mehr | B (mit CVE.org zusammen eine Quelle) | NVD-Nutzungshinweis prüfen (Hinweis auf NVD-Herkunft) | ja (API-Schlüssel, ohne Schlüssel nur gedrosselt) |
| 5 | ransomware.live | `https://data.ransomware.live/victims.json` (Gesamtdatei, Feld `discovered` je Opfer) | ransomware.live | höchstens 1 Abruf je 30 min je IP | stündlich (sicher über der Grenze) | C (Vorschlag; Leak-Seiten-Aggregator) | offen | nein |
| 6 | RansomLook | `https://www.ransomlook.io/api/last/<N>` (Cyberlage nutzt `N = 7`, letzte 7 Tage) | RansomLook | offen | alle 6 Stunden | C (Vorschlag; Leak-Seiten-Aggregator) | offen | nein |
| 7 | KonBriefing | `https://konbriefing.com/de-topics/cyber-angriffe.html` (HTML, zerlegt zu Datum, Land, Titel, Links; Plausibilitätsgrenze: weniger als 100 Einträge = Warnung) | KonBriefing Research | offen (inoffizielle Schnittstelle, sparsam abrufen) | täglich | C (Vorschlag; redaktionelle Sammlung) | offen (Webseite, keine API-Bedingungen bekannt) | nein |
| 8 | SEC EDGAR 8-K Item 1.05 | `https://efts.sec.gov/LATEST/search-index` mit `q`, `forms` (8-K und 8-K/A **einzeln**, der kombinierte Filter liefert nur 8-K/A), `dateRange=custom`, `startdt`, `enddt`, `from` (Blättern); ab 2023-12-01; Suchbegriffe als Parametersatz: `"Item 1.05"`, `"Material Cybersecurity Incidents"`, `"cybersecurity incident"`. Dokumente unter `https://www.sec.gov/Archives/edgar/data/...` | U.S. SEC | offen (SEC-Fair-Access-Regeln prüfen; User-Agent mit Kontaktangabe nach SEC-Vorgabe Pflicht; Cyberlage wartet 0,25 s je Seite) | täglich | A (Vorschlag; Pflichtmeldung des betroffenen Unternehmens) | US-Behördendaten; Fair-Access-Regeln prüfen | nein (aber Pflicht-User-Agent) |
| 9 | Cloudflare Radar | `https://api.cloudflare.com/client/v4/radar/attacks/` — feste Parametersätze: `layer7/top/locations/target` und `layer3/top/locations/target` (Woche und Vorwoche, `limit=50`), `layer7/timeseries` und `layer3/timeseries` (52 Wochen, `aggInterval=1w`), `layer7/timeseries` mit `location=DE`, `layer7/summary/industry` (Woche); Zeitraum über `dateStart`/`dateEnd` | Cloudflare | offen (API-Grenzen des Kontos prüfen) | täglich | keine Stufe (Vorschlag; Kennzahl wie EPSS) | Radar-Datenlizenz prüfen (vermutlich nicht kommerziell mit Namensnennung) | ja (Bearer-Token) |
| 10 | News über SearXNG | lokale SearXNG-Instanz, Adresse offen (JSON-Suche); Suchbegriffe als Parametersätze offen | eigener Dienst (Meldungen aus den durchsuchten Quellen) | offen (eigene Instanz; Grenzen der dahinterliegenden Suchmaschinen beachten) | offen (Vorschlag: alle 6 Stunden) | C | Inhalte gehören den jeweiligen Medien; nur Titel, Datum, Link speichern (Vorschlag) | nein |

## Offene Punkte
1. **News über SearXNG (offen):** Cyberlage holt `news_incidents.json` nicht selbst, `analyse.py` liest sie nur optional. Der Abrufer ist seit S1-M5 allgemein gebaut (Instanz über `url`, Suchbegriffe als Parametersätze); ohne `url` wird die Quelle nicht eingeplant. Instanz und Suchbegriffe sind weiter zu klären (Plan, Offen/Risiken 1).
2. **Nutzungsbedingungen** von VulnCheck, CVE.org, NVD, Cloudflare Radar, ransomware.live, RansomLook, KonBriefing und SEC sind vor S1-M4/M5 einzeln nachzulesen und hier einzutragen.
3. **Limits** von CISA, VulnCheck, CVE.org, RansomLook, KonBriefing, SEC und Cloudflare sind in Cyberlage nicht belegt; vor S1-M2 (Token-Bucket je Anbieter) nachlesen.
4. **Quellstufen** mit "Vorschlag" vom Betreiber bestätigen lassen.

## Umsetzung S1-M5 (Lage)
- **ransomware.live:** Gesamtdatei (über 20 MB je Abruf), keine Wiederholung innerhalb eines Abrufs, das Anbieterlimit (1 je 30 min) hält den Abstand. Schlüssel `Gruppe|Titel|discovered` (UTC). Die Rohablage wächst bei stündlichem Takt um mehrere GB in 90 Tagen; Takt oder Aufbewahrung ggf. anpassen.
- **RansomLook:** `{ tage = 7 }` wird zu `/api/last/7`; gleicher Schlüssel wie ransomware.live.
- **KonBriefing:** HTML-Zerleger (html5gum-Tokenizer; Selektor-Pakete scheiden wegen MPL-2.0 aus). Schlüssel ist die Vorfall-`id` der Seite, Quellzeit nur bei tagesgenauem Datum. Kein Vorfall gefunden ist ein Fehler (Seitenaufbau geändert), weniger als `mindestens` (100) eine Warnung.
- **SEC EDGAR:** je Formular und Suchbegriff ein Parametersatz (6), Zeitraum ab letztem Erfolg minus 14 Tage (verzögerte Aufnahme in die Suche), sonst ab 2023-12-01, je Kalenderjahr eine Abfrage, Blättern über `from` bis höchstens 10 000 Treffer. Gespeichert wird nur, was in `items` Item 1.05 nennt; ein Satz je Einreichung (`adsh`). Fair Access: höchstens 10 Anfragen/s, konfiguriert 4/s. Der User-Agent ist je Quelle einstellbar (`user_agent`); der Standard enthält keine Kontaktdaten, die Kontaktangabe trägt der Betreiber ein.
- **Cloudflare Radar:** acht feste Abfragen mit `name`, Fenster enden heute 00:00 UTC; Schlüssel `name|Fensterende`. Token nur aus `QUELLWERK_CLOUDFLARE_TOKEN`, nur als Bearer-Kopf; ohne Token nicht eingeplant.

## Hersteller-Advisories (Phase A, optional)
Entschieden 14.12.2026: eigene Gruppe in Phase A. **Jeder Hersteller ist einzeln aktivierbar, Standard aus** (Schalter je Hersteller in der Konfiguration; ohne Schalter wird nichts eingeplant). Quellstufe A (Hersteller). Bevorzugt CSAF (mit VEX, wo angeboten), sonst der offizielle Feed des Herstellers; reine Webseiten nur, wenn es nichts anderes gibt (inoffiziell, kann brechen). Sperrt ein Hersteller automatische Abrufe, wird das nicht umgangen (ehrlicher User-Agent, keine Browser-Tarnung); dann deckt CERT-Bund WID bzw. NVD/CVE.org den Hersteller ab.

Erreichbarkeit geprüft am 14.12.2026 von einem Heimnetz-Rechner aus (einfacher HTTP-Abruf, ohne Anmeldung).

| Hersteller | Abrufweg | Endpunkt | Geprüft | Hinweis |
|---|---|---|---|---|
| Microsoft | CSAF-Provider (Advisories und VEX), dazu CVRF-API | `https://msrc.microsoft.com/csaf/provider-metadata.json` (Verzeichnisse `/csaf/advisories`, `/csaf/vex`); `https://api.msrc.microsoft.com/cvrf/v3.0/updates` | erreichbar | CyberPulse nutzt heute CVRF v2.0 (Erstbestand) |
| VMware/Broadcom | nur Webseite (Portal mit JavaScript) | `https://support.broadcom.com/web/ecx/security-advisory` | Seite erreichbar, kein Feed und kein CSAF gefunden | prüfen, ob Broadcom eine Schnittstelle anbietet; sonst CERT-Bund WID |
| Adobe | Bulletins (APSB) | `https://helpx.adobe.com/security/security-bulletin.html` | 403 für automatischen Abruf | nicht umgehen; offiziellen Feed prüfen, sonst CERT-Bund WID/NVD |
| SAP | monatlicher Security Patch Day (Webseite) | `https://support.sap.com/en/my-support/knowledge-base/security-notes-news.html` | erreichbar | Hinweise selbst hinter SAP-Login; nur Übersicht und CVE-Liste öffentlich |
| Cisco | RSS, CSAF laut security.txt, openVuln-API | `https://sec.cloudapps.cisco.com/security/center/psirtrss20/CiscoSecurityAdvisory.xml`; CSAF `https://www.cisco.com/.well-known/csaf/provider-metadata.json` | RSS erreichbar; CSAF-Metadaten 403 | openVuln-API braucht Schlüssel (nicht geprüft) |
| Fortinet | RSS (FortiGuard PSIRT) | `https://www.fortiguard.com/rss/ir.xml` | erreichbar | CSAF je Advisory prüfen |
| Palo Alto | CSAF-Publisher, RSS | `https://security.paloaltonetworks.com/.well-known/csaf/provider-metadata.json`; `https://security.paloaltonetworks.com/rss.xml` | erreichbar | |
| Citrix | nur Webseite (Portal mit JavaScript) | `https://support.citrix.com/securitybulletins` | Seite erreichbar, kein Feed gefunden | prüfen; sonst CERT-Bund WID |
| Ivanti | nur Webseite (Forum mit JavaScript) | `https://forums.ivanti.com/` (Security Advisories) | kein Feed und kein CSAF gefunden | prüfen; sonst CERT-Bund WID |
| Oracle | RSS zu Critical Patch Updates und Alerts | `https://www.oracle.com/ocom/groups/public/@otn/documents/webcontent/rss-otn-sec.xml` | erreichbar | CSAF prüfen |
| Atlassian | Webseite (Inhalt als JSON der Seitenverwaltung) | `https://www.atlassian.com/trust/security/advisories` | erreichbar | inoffiziell; offizielle Schnittstelle prüfen |
| Apple | Webseite (Tabelle der Sicherheitsupdates) | `https://support.apple.com/en-us/100100` | erreichbar | inoffiziell, kann brechen |
| Google Chrome | Atom-Feed des Release-Blogs | `https://chromereleases.googleblog.com/feeds/posts/default` | erreichbar | Sicherheitsfixes stehen im Text der Stable-Meldungen |
| Mozilla | GitHub-Repository mit YAML je Advisory | `mozilla/foundation-security-advisories`, Ordner `announce/` | erreichbar | |

Ergänzend über die CSAF-Sammelstelle des BSI (`https://wid.cert-bund.de/.well-known/csaf-aggregator/aggregator.json`) weitere CSAF-Anbieter (u. a. Siemens, Schneider Electric, ABB, Huawei, Red Hat, CISA); von den vierzehn Herstellern oben ist dort keiner gelistet.
