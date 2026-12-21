# Quellen-Kandidaten

Stand: 20.12.2026 (Prüfdatum aller Angaben). Nichts davon ist umgesetzt; die Liste ist eine Sammlung möglicher weiterer Quellen für quellwerk.

**Methode:** Ausgangspunkt war die Liste der vorhandenen Quellen in [quellen.md](quellen.md). Für jeden Kandidaten wurde, wo möglich, die Lizenz bzw. die Nutzungsbedingung an der Primärquelle nachgelesen (Repository-Lizenz, Terms-of-Use-Seite, Projektseite). In der Spalte "Lizenz/Bedingungen" steht dazu:

- **geprüft**: an der Primärquelle am 20.12.2026 gelesen.
- **nicht geprüft**: Angabe aus Vorwissen, vor einer Umsetzung an der Primärquelle nachlesen.
- **unsicher**: Primärquelle gelesen, aber keine eindeutige Aussage gefunden.

**Einordnung:**

- **offen**: freie bzw. offene Lizenz (z. B. CC0, CC BY, MIT, BSD, Etalab) oder gemeinfreie Behördendaten mit klarer Erlaubnis. Abruf, Speicherung und Weiterverarbeitung sind erlaubt; Namensnennung beachten.
- **kommerziell**: Vertrag bzw. Kauf nötig, oder der kostenlose Zugang gilt nur für nicht-kommerzielle bzw. rein interne Nutzung (meist mit Registrierung). Für uns heißt das: interne Nutzung oft möglich, abgeleitete Veröffentlichungen nur nach Prüfung der Bedingungen.
- **Grauzone**: Bedingungen unklar oder nicht gefunden, Scraping nötig, Leak- bzw. Darknet-Daten, Herkunftsland mit Exportbedenken, oder die Bedingungen verbieten Speicherung bzw. Weitergabe. Vor einer Nutzung klären.

**Nutzen** (hoch/mittel/niedrig) bezieht sich auf den Mehrwert gegenüber den schon vorhandenen Quellen.

Hinweis zu OSV: OSV aggregiert laut seiner Ökosystemliste bereits u. a. AlmaLinux, Rocky Linux, SUSE/openSUSE, Wolfi, Chainguard, Bitnami, Mageia und Photon OS (nicht neu geprüft). Solche Kandidaten bringen nur dann Mehrwert, wenn wir das Original-Format (CSAF/VEX, Errata-Details) brauchen.

## 1. Exploit- und PoC-Hinweise

| Quelle | Abruf (URL/API) | Inhalt | Zugang | Lizenz/Bedingungen (geprüft?) | Einordnung | Nutzen |
|---|---|---|---|---|---|---|
| Exploit-DB (Git-Repo) (umgesetzt als `exploitdb`, 20.12.2026) | gitlab.com/exploit-database/exploitdb, Datei files_exploits.csv | Öffentliche Exploits mit Metadaten und CVE-Bezug | frei | Repo als GPL-2.0-or-later ausgewiesen (geprüft); ob das für jede einzelne Exploit-Datei gilt, bleibt offen (unsicher). Für uns reicht die CSV mit Metadaten | offen | hoch |
| Metasploit-Modul-Metadaten (umgesetzt als `metasploit`, 20.12.2026) | github.com/rapid7/metasploit-framework, db/modules_metadata_base.json | Welche CVEs ein fertiges Metasploit-Modul haben, mit Rang und Plattform | frei | BSD-3-Clause (geprüft) | offen | hoch |
| nuclei-templates (umgesetzt als `nuclei_templates`, 20.12.2026) | github.com/projectdiscovery/nuclei-templates, cves.json im Wurzelverzeichnis | CVEs mit fertigem Erkennungs-Template, Schweregrad, Tags | frei | MIT (geprüft) | offen | hoch |
| trickest/cve | github.com/trickest/cve | Automatisch gesammelte PoC-Links je CVE (Markdown je Jahr) | frei | MIT (geprüft) | offen | mittel |
| PoC-in-GitHub (umgesetzt als `poc_github`, 20.12.2026) | github.com/nomi-sec/PoC-in-GitHub | JSON je CVE mit GitHub-Repos, die PoCs enthalten sollen | frei | CC0-1.0 (geprüft). Warnhinweis des Projekts: verlinkter Code ist ungeprüft und kann Schadcode sein; nur Metadaten übernehmen, nie Code laden | offen | mittel |
| inthewild.io | inthewild.io/api/exploited, Exporte, RSS | Exploits und Berichte über Ausnutzung je CVE | frei | Eigene Bedingungen nicht gefunden (Seite antwortete nicht); ein Drittspiegel (github.com/gmatuz/inthewilddb) nennt Apache 2.0, das ist aber nicht die Primärquelle (unsicher) | Grauzone | mittel |
| Zero Day Initiative (ZDI) Advisories | zerodayinitiative.com/advisories, RSS | Veröffentlichte und angekündigte Lücken (Upcoming) mit ZDI-ID und CVE | frei | Nutzungsbedingungen nicht geprüft | Grauzone | mittel |
| Packet Storm | packetstormsecurity.com | Exploits, Advisories, Tools | frei (Web) | Nutzungsbedingungen nicht geprüft; automatischer Abruf vermutlich nur per Scraping | Grauzone | niedrig |
| Sploitus | sploitus.com | Suchmaschine über Exploit-Quellen | frei (Web) | Keine API und keine Bedingungen geprüft; nur per Scraping | Grauzone | niedrig |

## 2. Ausgenutzte Lücken, Behörden- und CERT-Meldungen

| Quelle | Abruf (URL/API) | Inhalt | Zugang | Lizenz/Bedingungen (geprüft?) | Einordnung | Nutzen |
|---|---|---|---|---|---|---|
| CISA Vulnrichment (ADP) (umgesetzt als `vulnrichment`, 20.12.2026) | github.com/cisagov/vulnrichment | SSVC-Entscheidungspunkte (Exploitation, Automatable, Technical Impact), KEV-Kennzeichen, ergänzte CWE und CVSS je CVE | frei | CC0-1.0 (geprüft). Die Daten stecken auch als ADP-Container in CVE-Records, ein eigener Abruf vereinfacht aber die Auswertung | offen | hoch |
| CISA ICS/OT-Advisories (CSAF) (umgesetzt als `cisa_ics_csaf`, Verzeichnis OT, 20.12.2026) | github.com/cisagov/CSAF | ICS- und OT-Advisories als CSAF 2.0, auch weitergereichte Hersteller-CSAF | frei | Im Repo keine Lizenz angegeben (geprüft). Werke von US-Bundesbehörden sind in der Regel gemeinfrei, für weitergereichte Herstellerdateien gilt das nicht sicher (unsicher) | offen | mittel |
| CERT-FR (ANSSI) | cert.cyber.gouv.fr, RSS unter /flux-rss/, API-Hinweis unter /openapi | Avis, Alertes (aktiv ausgenutzt), Bulletins | frei | Licence Ouverte etalab-2.0 laut Fußzeile, außer bei Rechten Dritter (geprüft). Domain ist von cert.ssi.gouv.fr umgezogen | offen | hoch |
| NCSC-NL Advisories | advisories.ncsc.nl, RSS /rss/advisories, CSAF unter /csaf | Advisories mit Einstufung Wahrscheinlichkeit/Schaden, seit Mai 2024 als CSAF | frei | Auf der Startseite keine Lizenz oder Weiterverwendungsregel gefunden (geprüft, unsicher); Servicehinweise unter /service.html nicht gelesen | Grauzone | mittel |
| BSI WID-Kurzinformationen (**umgesetzt als `bsi_wid`**, 20.12.2026; Hersteller aus dem Aggregator als `csaf_aggregator`; RSS als Feed `certbund_wid` der Quelle `rss`) | wid.cert-bund.de (Portal, CSAF-Aggregator schon vermerkt) | Deutschsprachige Kurzinfos mit Risikoeinstufung | frei | Nutzungsbedingungen auf der Portalseite nicht gefunden (unsicher). Der CSAF-Teil ist in quellen.md schon als Sammelstelle erwähnt | Grauzone | mittel |
| JPCERT/CC und JVN iPedia (MyJVN API) | jvndb.jvn.jp/en/apis/ (getVulnOverviewList u. a.) | Japanische Schwachstellen-DB, viele Produkte japanischer Hersteller, JVN-IDs | frei | Nutzungsbedingungen liegen als PDF vor (nur japanisch), Aussage zu Weiterverwendung nicht gefunden (unsicher) | Grauzone | niedrig |
| CERT/CC Vulnerability Notes | kb.cert.org/vuls (VINCE) | Koordinierte Meldungen, oft mehrere Hersteller betroffen | frei | Nutzungsbedingungen nicht geprüft | Grauzone | niedrig |
| Shadowserver-Berichte (umgesetzt als `shadowserver`, 20.12.2026) | shadowserver.org (Network Reporting), Dashboard /statistics/ | Tägliche Berichte über verwundbare und kompromittierte Systeme im eigenen Netz bzw. eigenen Domains, Länderstatistik | kostenlos, nur für Inhaber des Adressraums nach Prüfung | Kostenlos laut Seite (geprüft); Bedingungen für Weitergabe und Dashboard nicht gefunden (unsicher) | Grauzone | mittel |
| GreyNoise Community/Free (umgesetzt als `greynoise`, nur auf Anforderung, 20.12.2026) | api.greynoise.io (Community-Endpunkt) | Ob eine IP massenhaft scannt bzw. eine CVE ausnutzt, Tags je CVE | Schlüssel kostenlos | Freie Nutzung nur für interne Zwecke oder nicht-kommerzielle Forschung; keine Weitergabe, keine abgeleiteten Werke, kein KI-Training (geprüft) | kommerziell | mittel |
| Google Project Zero "0day In the Wild" (umgesetzt als `p0_itw`, 20.12.2026) | Öffentliche Tabelle von Project Zero (Google Sheet), Root-Cause-Analysen | Liste der in freier Wildbahn ausgenutzten 0-Days seit 2014 | frei (Web) | Lizenz nicht geprüft | Grauzone | mittel |
| CIRCL vulnerability-lookup | vulnerability.circl.lu, API mit since=, JSON-Dumps | Aggregation aus rund 100 Quellen, dazu "Sightings" (Erwähnungen in Fediverse, Bluesky, Gists, Telegram) | frei | Software AGPLv3; Daten tragen die Lizenz der jeweiligen Quelle, keine Gesamtlizenz für Dumps; Spiegeln per API-Aufzählung unerwünscht, User-Agent mit Kontakt verlangt (geprüft) | offen | hoch |
| CNNVD / CNVD | cnnvd.org.cn, cnvd.org.cn | Chinesische Schwachstellen-DBs, teils Lücken vor NVD | frei (Web, Registrierung) | Nicht geprüft; Herkunftsland mit Export- und Compliance-Bedenken, Abruf nur per Scraping | Grauzone | niedrig |

## 3. Pakete und Lieferkette

| Quelle | Abruf (URL/API) | Inhalt | Zugang | Lizenz/Bedingungen (geprüft?) | Einordnung | Nutzen |
|---|---|---|---|---|---|---|
| deps.dev (Open Source Insights) | api.deps.dev (HTTP/gRPC), BigQuery-Datensatz | Abhängigkeitsgraphen, Versionen, Scorecard, Advisories aus OSV | frei | Auf docs.deps.dev keine Datenlizenz gefunden (unsicher); aus Vorwissen CC BY 4.0, nicht bestätigt | Grauzone | mittel |
| SUSE CSAF und VEX (Advisories über `csaf_aggregator` mit `herausgeber = "suse"` abrufbar, nicht aktiv) | ftp.suse.com/pub/projects/security/csaf/ und /csaf-vex/ | Advisories und VEX je CVE für SUSE/openSUSE | frei | CC BY 4.0 (geprüft); OVAL-Lizenz nicht angegeben. Advisories teils schon in OSV | offen | mittel |
| Chainguard/Wolfi Security | images.chainguard.dev/security, früher github.com/wolfi-dev/advisories (archiviert) | Untersuchte CVEs je Paket mit Status | frei | Lizenz im Repo nicht benannt (unsicher); laut OSV-Liste dort schon enthalten | Grauzone | niedrig |
| Oracle Linux ELSA | linux.oracle.com/security/oval/ | Errata und OVAL für Oracle Linux | frei | Nicht geprüft | Grauzone | niedrig |
| Amazon Linux ALAS | alas.aws.amazon.com (RSS je Version) | Advisories für Amazon Linux 2 und 2023 | frei | Nicht geprüft | Grauzone | mittel |
| Arch Linux Security Tracker | security.archlinux.org (HTML; JSON-Endpunkt aus Vorwissen /issues/all.json, nicht bestätigt) | Avg/ASA je Paket mit CVE | frei | Keine Lizenz auf der Seite (unsicher) | Grauzone | niedrig |
| Gentoo GLSA | security.gentoo.org/glsa, Git-Repo der GLSA-XML | Gentoo-Advisories | frei | Nicht geprüft | Grauzone | niedrig |
| FreeBSD VuXML | vuxml.freebsd.org (vuln.xml) | Ports- und Basissystem-Lücken | frei | Nicht geprüft (aus Vorwissen BSD-artig) | Grauzone | niedrig |
| Fedora Bodhi | bodhi.fedoraproject.org (REST-API) | Updates mit Sicherheitseinstufung und CVE-Bezug | frei | Nicht geprüft | Grauzone | niedrig |
| AlmaLinux und Rocky Linux Errata | errata.almalinux.org, errata.rockylinux.org (API) | Errata der RHEL-Nachbauten | frei | Nicht geprüft; laut OSV-Liste schon in OSV enthalten | Grauzone | niedrig |
| Sonatype OSS Index | ossindex.sonatype.org (REST, Token) | Schwachstellen je Paket-Koordinate (purl) | Schlüssel kostenlos (Registrierung) | Bedingungsseite leitet auf guide.sonatype.com um und war nicht abrufbar (unsicher) | kommerziell | niedrig |
| Snyk Vulnerability DB | security.snyk.io, API nur mit Vertrag | Kuratierte Paket-Schwachstellen, oft früher als NVD | Kauf | Nicht geprüft; Website ohne offene API | kommerziell | mittel |

## 4. Threat Intelligence, IOCs und Klassifikationen

| Quelle | Abruf (URL/API) | Inhalt | Zugang | Lizenz/Bedingungen (geprüft?) | Einordnung | Nutzen |
|---|---|---|---|---|---|---|
| abuse.ch Feodo Tracker und SSLBL (Feodo umgesetzt als `feodo`, 20.12.2026) | feodotracker.abuse.ch, sslbl.abuse.ch | Botnetz-C2-IPs, bösartige TLS-Zertifikate | frei, Anmeldung bei abuse.ch je nach Plattform | CC0, auch kommerziell (geprüft); Anmeldepflicht für diese beiden nicht eindeutig | offen | mittel |
| abuse.ch URLhaus, MalwareBazaar, ThreatFox (umgesetzt als `urlhaus`, `malwarebazaar`, `threatfox`, 20.12.2026) | urlhaus-api.abuse.ch, mb-api.abuse.ch, threatfox-api.abuse.ch (Auth-Key) | Schad-URLs, Malware-Samples mit Metadaten, IOCs mit Malware-Familie | Schlüssel kostenlos | Fair Use: kostenlos nur für nicht gewinnorientierte Zwecke mit Abfragegrenzen, kommerziell über Spamhaus-Abo; kein KI-Training (geprüft) | kommerziell | mittel |
| AlienVault OTX (LevelBlue) (umgesetzt als `otx`, 20.12.2026) | otx.alienvault.com (DirectConnect-API, Schlüssel) | Pulses mit IOCs, CVE-Bezug, Akteuren | Schlüssel kostenlos | Laut Lizenz (levelblue.com/terms/otx-eula) kostenlos für nicht-kommerzielle Nutzung; volle API-Bedingungen nicht gelesen (teilweise geprüft) | kommerziell | mittel |
| Sekoia AI Threat Watch (umgesetzt als `ai_threat_watch`, 21.12.2026) | ai-threat.watch, JSON Feed `feed.json` | Meldungen zu KI-gestützten Angriffen und Angriffen auf KI-Systeme mit Quelle, Akteuren, Werkzeugen, CVEs und Zuordnung; Zusammenfassungen per LLM | frei | Keine Lizenz genannt (geprüft 21.12.2026) | Grauzone | mittel |
| MISP-Feeds (CIRCL OSINT u. a.) | MISP-Standard-Feedliste, z. B. www.circl.lu/doc/misp/feed-osint/ | IOC-Ereignisse im MISP-Format | frei | Nicht geprüft; je Feed unterschiedlich | Grauzone | mittel |
| MISP-Galaxy und Taxonomien | github.com/MISP/misp-galaxy, github.com/MISP/misp-taxonomies | Akteure, Malware-Familien, Ransomware-Gruppen als Cluster | frei | Nicht geprüft (aus Vorwissen CC0 bzw. BSD) | Grauzone | mittel |
| Spamhaus DROP | spamhaus.org/drop/ (drop_v4.json, drop_v6.json) | Netze, die nicht geroutet werden sollen (gekapert, kriminell) | frei | Kostenlos unabhängig von Größe und Geschäftsart, Namensnennung bei Einbau in Produkte, höchstens einmal pro Stunde bzw. Tag abrufen; EDROP seit 2024 in DROP aufgegangen (geprüft) | offen | mittel |
| Emerging Threats Open | rules.emergingthreats.net/open/ | Suricata/Snort-Regeln, teils mit CVE-Bezug | frei | Gemischt BSD und GPLv2 je SID-Bereich laut Community-Forum; Regeldatei-Header nicht gelesen (unsicher) | offen | niedrig |
| MITRE ATT&CK (STIX) (umgesetzt als `mitre_attack`, 20.12.2026) | github.com/mitre-attack/attack-stix-data | Taktiken, Techniken, Gruppen, Software | frei | Lizenzfrei nutzbar auch kommerziell, Copyright-Hinweis von MITRE mitführen (geprüft) | offen | mittel |
| MITRE CWE und CAPEC (CWE umgesetzt als `cwe`, 20.12.2026; CAPEC offen) | cwe.mitre.org/data/downloads.html, capec.mitre.org/data/downloads.html | Schwächen- und Angriffsmusterkataloge (XML/CSV) | frei | CWE: Terms of Use geprüft 20.12.2026 (gebührenfrei, Copyright-Hinweis mitgeben); CAPEC nicht geprüft | offen | mittel |
| Malpedia (Fraunhofer FKIE) | malpedia.caad.fkie.fraunhofer.de (API) | Malware-Familien, Akteure, YARA-Regeln | teils frei, Vollzugang mit Konto | Nicht geprüft (aus Vorwissen nicht-kommerzielle CC-Lizenz) | kommerziell | niedrig |
| CINS Army List | cinsscore.com/list/ci-badguys.txt | Liste auffälliger IPs | frei | Nicht geprüft | Grauzone | niedrig |
| Tor-Exit-Liste | check.torproject.org/torbulkexitlist | Aktuelle Tor-Exit-IPs | frei | Nicht geprüft | Grauzone | niedrig |

## 5. Ransomware

| Quelle | Abruf (URL/API) | Inhalt | Zugang | Lizenz/Bedingungen (geprüft?) | Einordnung | Nutzen |
|---|---|---|---|---|---|---|
| Ransomwhe.re | ransomwhe.re (Export/API) | Lösegeldzahlungen an bekannte Ransomware-Wallets | frei | Nicht geprüft | Grauzone | niedrig |
| ecrime.ch | ecrime.ch (API) | Opferlisten von Leak-Seiten, Gruppenprofile | Kauf, teils frei | Nicht geprüft; Leak-Seiten-Daten | Grauzone | niedrig |
| Leak-Seiten direkt (Tor) | diverse .onion-Seiten | Primärdaten der Gruppen | frei über Tor | Darknet-Daten mit personenbezogenen Opferangaben; ransomware.live und RansomLook decken das bereits ab | Grauzone | niedrig |

## 6. Kommerzielle Anbieter

| Quelle | Abruf (URL/API) | Inhalt | Zugang | Lizenz/Bedingungen (geprüft?) | Einordnung | Nutzen |
|---|---|---|---|---|---|---|
| Shodan CVEDB | cvedb.shodan.io (/cve, /cves, /cpes, /euvd) | CVE-Details mit EPSS, KEV, CPE, EUVD-IDs, täglich aktualisiert | frei ohne Schlüssel | Kostenlos für nicht-kommerzielle Nutzung, bei Gelderwerb Enterprise-Lizenz (geprüft) | kommerziell | mittel |
| Shodan / Censys (Suche) | api.shodan.io, search.censys.io | Internetweite Dienst- und Versionsdaten, Verbreitung verwundbarer Versionen | Kauf (kleine kostenlose Kontingente) | Nicht geprüft | kommerziell | mittel |
| Vulners | vulners.com (API, Schlüssel) | Aggregierte Schwachstellen, Exploits, Bulletins | Schlüssel kostenlos (100 API-Credits/Monat), sonst Kauf | Preisseite ohne Lizenz- oder Kommerz-Regeln (unsicher) | kommerziell | mittel |
| Rapid7 Vulnerability & Exploit DB (früher AttackerKB; nicht umgesetzt, API abgeschaltet) | rapid7.com/db/ | Bewertungen zu Ausnutzbarkeit, Metasploit-Bezug | Web frei, API nur für Kunden | Öffentliche AttackerKB-Plattform und -API seit 18.08.2026 abgeschaltet, Domain leitet auf rapid7.com/db um (geprüft) | kommerziell | niedrig |
| Flashpoint VulnDB | vulndb.flashpoint.io | Größte kuratierte Schwachstellen-DB, viele Lücken ohne CVE | Kauf | Nicht geprüft | kommerziell | hoch |
| Recorded Future | api.recordedfuture.com | Risikobewertung je CVE, Erwähnungen, Ausnutzung | Kauf | Nicht geprüft | kommerziell | mittel |
| Google Threat Intelligence (Mandiant) | Google TI API | Ausnutzungs- und Akteursdaten je CVE | Kauf | Nicht geprüft | kommerziell | mittel |
| Tenable Plugin-Feed | tenable.com/plugins (Web), Feed nur mit Lizenz | Erkennungs-Plugins je CVE | Kauf (Web-Ansicht frei) | Nicht geprüft; Web-Abruf wäre Scraping | kommerziell | niedrig |
| Qualys KnowledgeBase | Qualys-API (QID-Liste) | Erkennungen je CVE, Patch-Bezug | Kauf | Nicht geprüft | kommerziell | niedrig |
| Wiz Vulnerability Database | Web-Angebot von Wiz (Cloud-Schwachstellen) | Aufbereitete CVEs mit Cloud-Bezug | frei (Web) | Keine API und keine Bedingungen geprüft; nur Scraping | Grauzone | niedrig |
| Wordfence Intelligence | wordfence.com (Vulnerability Data Feed, v3-API) | Schwachstellen in WordPress-Plugins und -Themes | Schlüssel kostenlos | Bedingungen unter wordfence.com/wordfence-intelligence-terms-and-conditions, nicht gelesen | Grauzone | niedrig |

## 7. Kennzahlen

| Quelle | Abruf (URL/API) | Inhalt | Zugang | Lizenz/Bedingungen (geprüft?) | Einordnung | Nutzen |
|---|---|---|---|---|---|---|
| CVE.icu | cve.icu, zugehöriges GitHub-Repo | Auswertungen der CVE-Zahlen nach Jahr, CNA, CWE | frei | Nicht geprüft; Grundlage sind offene CVE-Daten, die wir ohnehin haben | Grauzone | niedrig |
| CVE-Programm-Metriken | cve.org (Metrics-Seite) | Veröffentlichte CVEs je Quartal, CNA-Zahlen | frei | Nicht geprüft; lässt sich auch aus den vorhandenen CVE-Daten selbst ableiten | offen | niedrig |

## Empfehlung: die zehn wertvollsten

1. **CISA Vulnrichment** (offen, CC0): SSVC-Entscheidungspunkte und KEV-Kennzeichen pro CVE, ideale Grundlage für die schon genutzte SSVC-Bewertung.
2. **nuclei-templates cves.json** (offen, MIT): zeigt, für welche CVE es eine fertige Erkennung gibt, und passt zu den vorhandenen Nuclei-Scans.
3. **Metasploit-Modul-Metadaten** (offen, BSD, nicht neu geprüft): ein Metasploit-Modul ist ein starkes Signal für leichte Ausnutzbarkeit.
4. **Exploit-DB files_exploits.csv** (offen, GPL-2.0+): etablierte Exploit-Liste mit CVE-Bezug, nur Metadaten nötig.
5. **CIRCL vulnerability-lookup** (offen je Quelle): Sightings liefern ein frühes Signal, über welche CVE gerade gesprochen wird, und decken viele nationale CERTs ab.
6. **CERT-FR** (offen, Etalab 2.0): klare Lizenz, Alertes markieren aktiv ausgenutzte Lücken, europäische Perspektive neben EUVD.
7. **PoC-in-GitHub** (offen, CC0): breite PoC-Abdeckung als JSON; nur Metadaten, nie Code laden.
8. **NCSC-NL CSAF** (Grauzone, Bedingungen unklar): maschinenlesbare Advisories mit eigener Einstufung; erst Servicehinweise klären.
9. **SUSE CSAF/VEX** (offen, CC BY 4.0): ergänzt die vorhandenen Red-Hat-VEX-Daten um eine zweite Enterprise-Distribution mit VEX.
10. **MITRE ATT&CK und CWE/CAPEC** (offen; ATT&CK und CWE umgesetzt 20.12.2026, dazu SSVC-Tabellen als `ssvc_certcc`): Klassifikationen für Angriffsketten und Berichte, verbinden CVEs mit Techniken.

Nur zur internen Nutzung interessant und nicht für veröffentlichte Ableitungen: GreyNoise (Ausnutzungssignal je CVE), Shodan CVEDB und abuse.ch ThreatFox. Bei Budget wäre Flashpoint VulnDB die wertvollste Kaufquelle (Lücken ohne CVE).

## 8. Hersteller (Wunsch 20.12.2026)

Gewünscht: VMware, Ansible, Citrix, NetScaler, Cisco, Meraki, Fortinet. Endpunkte am 20.12.2026 per HTTP-Abruf geprüft. Der Vergleich mit Format, Abdeckung und Aufwand steht in [quellen.md](quellen.md), Abschnitt "Wunsch-Hersteller". Alle vier Hersteller mit eigener CNA (Cisco, Fortinet, VMware, Citrix) liefern ihre CVE-Texte schon über `cve_org`/`nvd`; der Nutzen bezieht sich auf Advisory-Details (Versionen, Workarounds, Updates).

| Quelle | Abruf (URL/API) | Inhalt | Zugang | Lizenz/Bedingungen (geprüft?) | Einordnung | Nutzen |
|---|---|---|---|---|---|---|
| VMware (Broadcom) VMSA (umgesetzt als `broadcom_vmsa`, 20.12.2026) | POST `support.broadcom.com/web/ecx/security-advisory/-/securityadvisory/getSecurityAdvisoryList`, Segmente `VC`, `VT`, `VA`, `VE` (Broadcom KB 408302) | JSON-Liste der Advisories mit CVEs, Schweregrad, Datum; sortierbar nach `updated`; Historie ab 2007 | frei, ohne Anmeldung | Keine Datenlizenz gefunden, Broadcom-Nutzungsbedingungen nicht gelesen (nicht geprüft). Alter Feed `vmware.com/api/vmsa.html` gibt 404 | Grauzone | hoch |
| Omnissa OMSA (ehemals VMware EUC) | omnissa.com/omnissa-security-response | Advisories zu Horizon und Workspace ONE | frei (Web) | Kein Feed gefunden, Bedingungen nicht gelesen (nicht geprüft) | Grauzone | niedrig |
| Ansible (Red Hat) | schon vorhanden: `rhel_csaf`/`rhel_vex`; upstream `ansible-core` über `osv`/`ghsa` | Ansible Automation Platform in Red Hat CSAF/VEX (Stichprobe CVE-2024-11079) | frei | CC BY 4.0 (geprüft, siehe Anhang) | offen | keiner (abgedeckt) |
| Citrix und NetScaler | support.citrix.com, Bulletin-Liste (CTX-Artikel), eine Quelle für beide | Security Bulletins | frei (Web, JavaScript-Portal) | Kein Feed und kein CSAF gefunden; RSS laut Trust Center, Adresse nicht auffindbar (nicht geprüft) | Grauzone | mittel |
| Cisco PSIRT RSS (umgesetzt als `cisco_psirt`, 20.12.2026) | sec.cloudapps.cisco.com/security/center/psirtrss20/CiscoSecurityAdvisory.xml | letzte 50 Advisories | frei | Bedingungen nicht gelesen (nicht geprüft) | Grauzone | mittel |
| Cisco PSIRT CSAF | www.cisco.com/.well-known/csaf/ | CSAF 2.0 je Advisory, auch Meraki (`cisco-sa-meraki-*`) | frei, aber 403 für automatische Abrufe (ganzer Host, 20.12.) | Nicht lesbar, Sperre wird nicht umgangen (nicht geprüft) | Grauzone | hoch |
| Cisco openVuln-API | apix.cisco.com/security/advisories/v2 | JSON, Filter nach Datum, Produkt, CVE; Link je CSAF; Meraki vermutlich enthalten (nicht geprüft) | kostenloses Konto, OAuth2 | Cisco API License: Nutzung nur "for deployments with Cisco products or services" (geprüft) | kommerziell | hoch |
| Meraki | über Cisco (RSS, CSAF, openVuln) | Meraki-Advisories als cisco-sa-meraki-* | wie Cisco | wie Cisco | wie Cisco | keiner zusätzlich |
| Fortinet PSIRT (umgesetzt als `fortinet_psirt`, 20.12.2026) | RSS filestore.fortinet.com/fortiguard/rss/ir.xml, je Eintrag `csaf:link` | 50 Einträge (etwa sechs Wochen), je Advisory CSAF 2.1; kein provider-metadata.json | frei | TLP:CLEAR im Dokument ist keine Lizenz; Nutzungsbedingungen nicht gefunden (unsicher) | Grauzone | hoch |
| Oracle CPU und Security Alerts (umgesetzt als `oracle_cpu`, 20.12.2026) | RSS www.oracle.com/ocom/groups/public/@otn/documents/webcontent/rss-otn-sec.xml, CSAF je CPU/CSPU ab April 2022 | Critical Patch Updates mit allen CVEs und CVSS; Security Alerts | frei | Bedingungen nicht gelesen (nicht geprüft) | Grauzone | hoch |
| Ivanti Security Advisories (umgesetzt als `ivanti_advisory`, 20.12.2026) | RSS www.ivanti.com/blog/topics/security-advisory/rss | Patch-Tuesday-Beiträge mit CVEs, Produkten, Forum-Links; kein CVSS | frei | Bedingungen nicht gelesen (nicht geprüft) | Grauzone | mittel |
| Palo Alto Networks | CSAF-Verzeichnis security.paloaltonetworks.com/.well-known/csaf/ (provider-metadata.json, nicht in der BSI-Sammelstelle) | CSAF 2.0 je Advisory | frei | Bedingungen nicht gelesen (nicht geprüft) | Grauzone | hoch, über den CSAF-Aggregator |
| SAP Security Patch Day | support.sap.com | Übersicht öffentlich, Hinweise mit Konto | robots.txt sperrt alle außer Googlebot (20.12.) | nicht abrufen | – | nicht gebaut |

### CSAF-Anbieter der Hersteller (geprüft 20.12.2026)

Abgerufen wurden `https://<domain>/.well-known/csaf/provider-metadata.json` (auch `csaf.data.security.<domain>`, löst bei keinem auf) und das Aggregator-Verzeichnis des BSI (`wid.cert-bund.de/.well-known/csaf-aggregator/aggregator.json`, 14 Anbieter, 1 Herausgeber). "Aktiv" heißt: Parametersatz in `deploy/quellwerk.toml` der Quelle `csaf_aggregator` (umgesetzt 20.12.2026).

| Hersteller | CSAF-Anbieter | Im BSI-Aggregator | Liste | Stand |
|---|---|---|---|---|
| Siemens | ja (`cert-portal.siemens.com/productcert/csaf/`) | ja | ROLIE (898 Dokumente, 1,3 MB), `changes.csv` 403 | **aktiv** (`siemens`) |
| Schneider Electric | ja (`www.se.com/.well-known/csaf/`) | ja | Verzeichnis mit `changes.csv` (297) | **aktiv** (`se`) |
| ABB | ja (`psirt.abb.com`) | ja | ROLIE (103), keine `changes.csv` | **aktiv** (`abb`) |
| Palo Alto | ja, `csaf_publisher` | nein | Verzeichnis mit `changes.csv` (570) | **aktiv** (`paloaltonetworks`, direkt über die eingebaute Zusatztabelle) |
| SUSE | ja, `csaf_trusted_provider` | nein | Verzeichnis mit `changes.csv` (47 927, meist Paket-Updates; dazu VEX, nicht gelesen) | eingebaut (`suse`), auskommentiert (Umfang; teils schon in OSV) |
| Cisco | ja laut security.txt | nein | – | 403 für automatische Abrufe (ganzer Host), nicht umgangen; RSS als `cisco_psirt` |
| Microsoft | ja (`msrc.microsoft.com/csaf/`) | nein | – | beim Test 429; abgedeckt durch `msrc` |
| Fortinet | nein (www, fortiguard: 404, zweimal geprüft) | nein | – | CSAF 2.1 nur je Eintrag im RSS (`csaf:link`); eigener Abrufer, hier nicht aktiv |
| Ivanti | nein gefunden (www 403, hub.ivanti.com liefert HTML) | nein | – | eigener Abrufer; mittelbar auch über `bsi_wid` |
| Citrix | nein (404) | nein | – | Webportal, siehe oben |
| SAP | nein (404) | nein | – | Patch Day nur Webseite |
| Oracle | nein (404) | nein | – | eigener Abrufer (RSS mit CSAF-Dokumenten); hier nicht aktiv |
| Juniper | nein (404) | nein | – | |
| HPE | unbekannt (nicht erreichbar, HTTP/2-Fehler) | nein | – | erneut prüfen |
| Dell | nein (302 auf Webseite) | nein | – | |

Im Aggregator stehen außerdem: Red Hat (eigene Quellen, vom Abrufer abgelehnt), BSI (`bsi_wid`), KUNBUS, Nozomi, SICK, Intevation, Open-Xchange, Innomic, Stackable, Hitachi Energy (Herausgeber, gespiegelt); Huawei (Weiterleitung auf HTML) und CISA (403) liefern keine Metadaten. Jeder davon lässt sich mit einer Zeile `{ art = "geaendert", herausgeber = "<kennung>" }` zuschalten.

## Schon geprüft (Hersteller-Advisories)

Weitere Hersteller-Quellen sind als geplante Advisories in [quellen.md](quellen.md) bewertet, Abschnitt "Hersteller-Advisories (Phase A, optional)": Palo Alto CSAF, Oracle RSS, Atlassian, Apple, Google Chrome Releases, Mozilla foundation-security-advisories, Adobe, SAP, Ivanti. VMware/Broadcom, Cisco, Fortinet und Citrix sind am 20.12.2026 neu geprüft (Block 8 oben). Der BSI CERT-Bund CSAF-Aggregator (wid.cert-bund.de) ist dort als Sammelstelle erwähnt.

## Anhang: Lizenzen der vorhandenen Quellen (Stichprobe)

Am 20.12.2026 an der Primärquelle nachgelesen, Einordnung nach derselben Definition wie oben.

| Quelle | Lizenz/Bedingungen (ein Satz) | Fundstelle | Einordnung |
|---|---|---|---|
| CISA KEV | Der Katalog steht unter CC0 1.0 (geprüft). | cisa.gov/sites/default/files/licenses/kev/license.txt | offen |
| NVD (CVE-API, CPE) | Dienste, die die API nutzen, sollen den Hinweis "This product uses the NVD API but is not endorsed or certified by the NVD." gut sichtbar anzeigen; veränderte Inhalte dürfen nicht der NVD zugeschrieben werden. Die Terms-Seite selbst war nicht lesbar, Wortlaut über Suchtreffer und Drittzitate bestätigt (teilweise geprüft). | nvd.nist.gov/developers/terms-of-use | offen |
| CVE.org (CVE Services) | CVE Terms of Use (SPDX cve-tou): MITRE gewährt eine unbefristete, weltweite, kostenlose, unwiderrufliche Urheberrechtslizenz, Copyright-Hinweis mitführen; einzelne CNAs stellen eigene Anteile zusätzlich unter CC BY 4.0 (geprüft über SPDX, die Live-Seite lieferte keinen Text). | cve.org/Legal/TermsOfUse, spdx.org/licenses/cve-tou.html | offen |
| FIRST EPSS | Laut FAQ kostenlos per CSV und API ohne Registrierung, Namensnennung in Publikationen und Produkten erbeten; eine förmliche Lizenz und Aussagen zur kommerziellen Nutzung fehlen (geprüft, unsicher). | first.org/epss/faq | offen |
| Alpine secdb | CC BY-SA 4.0 (geprüft). | secdb.alpinelinux.org/license.txt | offen |
| Red Hat CSAF/VEX | Die Red-Hat-Sicherheitsdaten (CSAF, VEX, OVAL) stehen unter CC BY 4.0, bei Weitergabe Red Hat nennen und auf die Quelle verlinken (geprüft). | access.redhat.com/security/data | offen |
| Ubuntu USN | Das USN-Repository von Canonical steht unter CC BY-SA 4.0; auf ubuntu.com/security/notices selbst nur der allgemeine Copyright-Hinweis von Canonical (geprüft). | github.com/canonical/ubuntu-security-notices | offen |
| Cloudflare Radar | Daten aus API und Downloads stehen unter CC BY-NC 4.0 (nicht kommerziell), eingebettete Grafiken und Bilder unter CC BY 4.0; Ausnahmen per Anfrage an Cloudflare (geprüft über Cloudflare-Seiten in den Suchtreffern). | radar.cloudflare.com/about, developers.cloudflare.com/radar | kommerziell |
| ENISA EUVD | Keine Nutzungsbedingungen oder Lizenz für die EUVD-Daten gefunden; die API-Doku lud nicht, die Daten stammen teils aus Drittquellen (unsicher). | euvd.enisa.europa.eu/apidoc | Grauzone |
| ransomware.live | Kommerzielle Nutzung nur mit vorheriger schriftlicher Erlaubnis, Quellenangabe "Source: Ransomware.live" empfohlen; die Fassungen der Bedingungen widersprechen sich teilweise, MIT gilt nur für den Server-Code (geprüft über Suchtreffer, T&C-Stand 19.08.2026). | ransomware.live/t&c | kommerziell |
| RansomLook | Laut README stehen Website, API-Antworten und Datensätze von ransomlook.io unter CC BY 4.0; der Code ist GPL-3.0 bzw. AGPL (widersprüchlich angegeben) (geprüft). | github.com/RansomLook/RansomLook | offen |

## 9. Erkennungsregeln (umgesetzt 20.12.2026)

Ersatz für die Suche des Blue-Team-Report-Builders in lokalen Kopien von signature-base und Sigma. Umsetzung und Inhaltssuche in [quellen.md](quellen.md#umsetzung-regelwerke-und-inhaltssuche-20122026).

| Quelle | Abruf (URL/API) | Inhalt | Zugang | Lizenz/Bedingungen (geprüft?) | Einordnung | Nutzen |
|---|---|---|---|---|---|---|
| signature-base (umgesetzt als `signature_base`, 20.12.2026) | GitHub-Repo `Neo23x0/signature-base` als Archiv (codeload, etwa 2 MB) | YARA-Regeln (rund 5 900) und IOC-Listen (C2, Hashes, Dateinamen) | frei | Detection Rule License 1.1 (geprüft): Namensnennung bei Weitergabe | offen | hoch: YARA-Abdeckung je CVE für Blue-Team-Berichte |
| SigmaHQ (umgesetzt als `sigmahq`, 20.12.2026) | GitHub-Repo `SigmaHQ/sigma` als Archiv (codeload, etwa 10 MB) | Sigma-Regeln (rund 3 800) mit ATT&CK- und CVE-Tags | frei | Detection Rule License 1.1 (geprüft): Namensnennung bei Weitergabe | offen | hoch: SIEM-Erkennung je CVE und Technik |
