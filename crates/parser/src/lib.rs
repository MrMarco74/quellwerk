//! Reine Parser je Quelle: Bytes rein, Datensätze raus.
//!
//! Kein I/O, keine Uhr; jeder Parser ist tabellengetrieben mit Fixtures testbar.
//! Ein Fehlformat liefert einen Fehler, nie stillschweigend eine leere Liste.
//!
//! - [`cisa_kev`] – CISA-KEV-Gesamtdatei.
//! - [`vulncheck`] – VulnCheck-KEV-Backup (Metadaten und ZIP).
//! - [`cve_org`] – CVE-Datensatz der CVE-Services (JSON 5).
//! - [`nvd`] – NVD-API 2.0 (CVE-Seiten, Zählabfragen).
//! - [`nvd_cpe`] – NVD-CPE-API 2.0 (CPE-Wörterbuch, ein Satz je CPE-Name).
//! - [`cve_sicht`] – Widerspruchsmarke der zusammengeführten Sicht CVE.
//! - [`leakseiten`] – ransomware.live (`victims.json`) und RansomLook (`/api/last/N`).
//! - [`konbriefing`] – KonBriefing-Seite Cyber-Angriffe (HTML).
//! - [`sec_edgar`] – SEC-EDGAR-Volltextsuche, 8-K/8-K/A mit Item 1.05.
//! - [`cloudflare_radar`] – Cloudflare-Radar-Antworten (eine je Abfrage).
//! - [`searxng`] – SearXNG-JSON-Suche (Meldungen: Titel, Datum, Link).
//! - [`epss`] – FIRST-EPSS-Tagesdatei (CSV, gzip); nur aktueller Stand, keine Sätze.
//! - [`msrc`] – MSRC CVRF-API v3.0 (Übersicht und Monatsdokumente, ein Satz je CVE).
//! - [`debian`] – Debian Security Tracker (Gesamtdatei, in Teilen; ein Satz je CVE/TEMP).
//! - [`alpine`] – Alpine secdb (je Zweig und Repo; ein Satz je Paket).
//! - [`osv`] – OSV-Bucket (Änderungsliste je Ökosystem, ein Satz je OSV-Eintrag).
//! - [`ghsa`] – GitHub Security Advisories (REST, ein Satz je GHSA-ID).
//! - [`euvd`] – ENISA EUVD (Suche: ein Satz je EUVD-ID; Liste ausgenutzter Lücken).
//! - [`ubuntu_usn`] – Ubuntu Security Notices (`notices.json`, ein Satz je Notice).
//! - [`cisco_psirt`] – Cisco Security Advisories (RSS, ein Satz je Advisory).
//! - [`broadcom_vmsa`] – VMware-Advisories des Broadcom-Portals (JSON-Liste, ein Satz je Advisory).
//! - [`euvd_kev`] – ENISA EUVD, ausgenutzte Lücken mit Herkunft CISA/EU (ein Satz je CVE).
//! - [`hibp`] – Have I Been Pwned, Leckliste (ein Satz je Datenleck).
//! - [`ezb_betrug`] – EZB, Verluste durch Zahlungsbetrug (CSV, ein Satz je Reihe und Halbjahr).
//! - [`exploitdb`] – Exploit-DB `files_exploits.csv` (ein Satz je EDB-ID).
//! - [`metasploit`] – Metasploit-Modul-Metadaten (ein Satz je Modul).
//! - [`poc_github`] – PoC-in-GitHub als ZIP (ein Satz je CVE mit PoC-Repos).
//! - [`nuclei_templates`] – nuclei-templates `cves.json` (ein Satz je CVE mit Templates).
//! - [`abusech`] – abuse.ch ThreatFox, URLhaus, MalwareBazaar (CSV-Exporte) und Feodo Tracker.
//! - [`ssvc`] – SSVC-Objektregister von CERT/CC (ein Satz je Entscheidungstabelle und Version).
//! - [`cwe`] – MITRE-CWE-Katalog (XML im ZIP, ein Satz je CWE-ID).
//! - [`mitre_attack`] – MITRE ATT&CK (STIX-Bundle, gestreamt; ein Satz je Kennung).
//! - [`fortinet_psirt`] – Fortinet PSIRT (RSS wählt aus, ein Satz je Advisory aus dem CSAF).
//! - [`oracle_cpu`] – Oracle CPU/CSPU (CSAF) und Security Alerts (RSS).
//! - [`ivanti_advisory`] – Ivanti-Sicherheitsmeldungen (Blog-RSS, ein Satz je Beitrag).
//! - [`vulnrichment`] – CISA Vulnrichment (Repo-Archiv, ein Satz je CVE mit SSVC/ADP-CVSS/CWE).
//! - [`p0_itw`] – Project Zero „0day In the Wild“ (CSV, ein Satz je CVE).
//! - [`ai_threat_watch`] – Sekoia AI Threat Watch (JSON Feed, ein Satz je Meldung zu KI-gestützten Angriffen).
//! - [`endoflife`] – endoflife.date (alle Produkte, ein Satz je Produkt mit Zyklen).
//! - [`repology`] – Repology (Pakete eines Projekts, ein Satz je Projekt).
//! - [`tar`] – Streamender TAR-Leser (für Archive wie Vulnrichment).
//! - [`rss`] – beliebige RSS-/Atom-Feeds (ein Satz je Eintrag, nur Metadaten und Kurztext).
//! - [`cisa_csaf`] – CISA-CSAF-Advisories von GitHub (ICS, medizinisch, VA; ein Satz je Advisory).
//! - [`otx`] – AlienVault OTX (abonnierte Pulses, ein Satz je Pulse, Indikatoren gezählt).
//! - [`greynoise`] – GreyNoise Community (IP- bzw. CVE-Abfrage, ein Satz je Abfrage).
//! - [`shadowserver`] – Shadowserver-Berichte (Liste JSON, Berichte CSV, ein Satz je Zeile).
//! - [`csaf`] – CSAF 2.0 allgemein (Aggregator, Anbieter-Metadaten, `changes.csv`, ROLIE; ein Satz je Advisory).
//! - [`advisory_seite`] – einzelne Advisory-Seite auf Anforderung (Text ohne HTML, ein Satz je URL).
//!
//! Quellen mit unsauberen Einzeleinträgen (Leak-Seiten, HTML) liefern eine
//! [`Zerlegung`] mit Warnungen: einzelne unbrauchbare Einträge werden
//! übersprungen und benannt, kein brauchbarer Eintrag ist ein Fehler.

pub mod abusech;
pub mod advisory_seite;
pub mod ai_threat_watch;
pub mod alpine;
pub mod broadcom_vmsa;
pub mod cisa_csaf;
pub mod cisa_kev;
pub mod cisco_psirt;
pub mod cloudflare_radar;
pub mod csaf;
pub mod cve_org;
pub mod cve_sicht;
pub mod cwe;
pub mod cyberlage;
pub mod debian;
pub mod endoflife;
pub mod epss;
pub mod euvd;
pub mod euvd_kev;
pub mod exploitdb;
pub mod ezb_betrug;
pub mod fortinet_psirt;
pub mod ghsa;
pub mod greynoise;
pub mod hersteller_feed;
pub mod hibp;
pub mod ioc;
pub mod ivanti_advisory;
pub mod konbriefing;
pub mod land;
pub mod leakseiten;
pub mod metasploit;
pub mod mitre_attack;
pub mod msrc;
pub mod nuclei_templates;
pub mod nvd;
pub mod nvd_cpe;
pub mod oracle_cpu;
pub mod osv;
pub mod otx;
pub mod p0_itw;
pub mod poc_github;
pub mod redhat_csaf;
pub mod regeln;
pub mod repology;
pub mod rss;
pub mod searxng;
pub mod sec_edgar;
pub mod shadowserver;
pub mod sigmahq;
pub mod signature_base;
pub mod ssvc;
pub mod suchfelder;
pub mod tar;
pub mod ubuntu_usn;
pub mod versionen;
pub mod vulncheck;
pub mod vulnrichment;
mod xml;
pub mod zeit;

use serde_json::Value;
use time::OffsetDateTime;

/// Ein zerlegter Datensatz mit stabilem Schlüssel je Quelle.
#[derive(Debug, Clone, PartialEq)]
pub struct Satz {
    pub schluessel: String,
    /// Zeit laut Quelle (z. B. `dateAdded`, `datePublished`), falls bekannt.
    pub quellzeit: Option<OffsetDateTime>,
    pub inhalt: Value,
}

/// Sätze mit Warnungen (übersprungene Einträge, Plausibilität).
#[derive(Debug, Clone, PartialEq, Default)]
pub struct Zerlegung {
    pub saetze: Vec<Satz>,
    pub warnungen: Vec<String>,
}

/// Höchstens so viele Einzelwarnungen; der Rest wird nur gezählt.
pub(crate) const MAX_WARNUNGEN: usize = 20;

impl Zerlegung {
    pub(crate) fn warnen(&mut self, uebersprungen: &mut usize, text: String) {
        *uebersprungen += 1;
        if self.warnungen.len() < MAX_WARNUNGEN {
            self.warnungen.push(text);
        }
    }

    pub(crate) fn abschliessen(&mut self, wo: &str, uebersprungen: usize) {
        if uebersprungen > MAX_WARNUNGEN {
            self.warnungen.push(format!(
                "{wo}: insgesamt {uebersprungen} Einträge übersprungen"
            ));
        }
    }
}

/// Fehler beim Zerlegen.
#[derive(Debug, Clone, PartialEq, thiserror::Error)]
pub enum ParseFehler {
    #[error("kein gültiges JSON: {0}")]
    Json(String),
    #[error("unerwartetes Format: {0}")]
    Format(String),
    #[error("ZIP: {0}")]
    Zip(String),
}

pub type Ergebnis<T> = Result<T, ParseFehler>;

pub(crate) fn json(bytes: &[u8]) -> Ergebnis<Value> {
    serde_json::from_slice(bytes).map_err(|e| ParseFehler::Json(e.to_string()))
}

pub(crate) fn format(text: impl Into<String>) -> ParseFehler {
    ParseFehler::Format(text.into())
}

/// Prüft eine CVE-ID (`CVE-JJJJ-NNNN…`, mindestens vier Ziffern).
pub fn cve_id_gueltig(id: &str) -> bool {
    let Some(rest) = id.strip_prefix("CVE-") else {
        return false;
    };
    let Some((jahr, nummer)) = rest.split_once('-') else {
        return false;
    };
    jahr.len() == 4
        && jahr.bytes().all(|b| b.is_ascii_digit())
        && nummer.len() >= 4
        && nummer.bytes().all(|b| b.is_ascii_digit())
}

/// Alle CVE-IDs in einem freien Text, sortiert und ohne Doppelte. Kommt auch
/// mit fehlenden Trennzeichen zurecht (`CVE-2007-4572CVE-2007-5191`, so im
/// Broadcom-Bestand); jeder Treffer wird mit [`cve_id_gueltig`] geprüft.
pub fn cves_im_text(text: &str) -> Vec<String> {
    let mut gefunden = std::collections::BTreeSet::new();
    // Ohne Groß-/Kleinschreibung („cve-2024-1234“); ASCII-Großschreibung
    // lässt die Byte-Positionen unverändert.
    let gross = text.to_ascii_uppercase();
    let mut rest = gross.as_str();
    while let Some(pos) = rest.find("CVE-") {
        let ab = &rest[pos + 4..];
        let jahr: String = ab.chars().take_while(char::is_ascii_digit).collect();
        let mut weiter = 4;
        if jahr.len() == 4 && ab[4..].starts_with('-') {
            let nummer: String = ab[5..].chars().take_while(char::is_ascii_digit).collect();
            let id = format!("CVE-{jahr}-{nummer}");
            if cve_id_gueltig(&id) {
                weiter += 5 + nummer.len();
                gefunden.insert(id);
            }
        }
        rest = &rest[pos + weiter..];
    }
    gefunden.into_iter().collect()
}

/// Ersetzt die XML-/HTML-Grundentitäten und numerische Zeichenreferenzen
/// (`&#034;`, `&#x27;`) einmal; Unbekanntes bleibt stehen.
pub(crate) fn entitaeten_ersetzen(text: &str) -> String {
    let mut aus = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(pos) = rest.find('&') {
        aus.push_str(&rest[..pos]);
        rest = &rest[pos..];
        // `;` nur in den nächsten Bytes suchen (Entitäten sind kurz), sonst
        // wird ein Text mit vielen `&` ohne `;` quadratisch.
        let ersatz = rest
            .bytes()
            .take(12)
            .position(|b| b == b';')
            .filter(|&e| e <= 10)
            .and_then(|e| {
                let name = &rest[1..e];
                let zeichen = match name {
                    "lt" => Some('<'),
                    "gt" => Some('>'),
                    "amp" => Some('&'),
                    "quot" => Some('"'),
                    "apos" => Some('\''),
                    _ => name
                        .strip_prefix("#x")
                        .or_else(|| name.strip_prefix("#X"))
                        .and_then(|h| u32::from_str_radix(h, 16).ok())
                        .or_else(|| name.strip_prefix('#').and_then(|d| d.parse().ok()))
                        .and_then(char::from_u32),
                };
                zeichen.map(|z| (z, e))
            });
        match ersatz {
            Some((z, e)) => {
                aus.push(z);
                rest = &rest[e + 1..];
            }
            None => {
                aus.push('&');
                rest = &rest[1..];
            }
        }
    }
    aus.push_str(rest);
    aus
}

/// Liest ein Pflichtfeld als Text.
pub(crate) fn text<'a>(v: &'a Value, feld: &str, wo: &str) -> Ergebnis<&'a str> {
    v.get(feld)
        .and_then(Value::as_str)
        .ok_or_else(|| format(format!("{wo}: Feld '{feld}' fehlt oder ist kein Text")))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cve_ids() {
        for (id, ok) in [
            ("CVE-2024-3400", true),
            ("CVE-2026-140097", true),
            ("CVE-2024-123", false),
            ("cve-2024-3400", false),
            ("CVE-24-3400", false),
            ("CVE-2024-34a0", false),
            ("", false),
        ] {
            assert_eq!(cve_id_gueltig(id), ok, "{id}");
        }
    }

    #[test]
    fn cves_aus_freiem_text() {
        assert_eq!(
            cves_im_text("CVE-2007-5360,CVE-2007-4572CVE-2007-5191, CVE-2007-5360"),
            ["CVE-2007-4572", "CVE-2007-5191", "CVE-2007-5360"]
        );
        assert_eq!(
            cves_im_text("CVE: CVE-2026-113425,CVE-2026-121810"),
            ["CVE-2026-113425", "CVE-2026-121810"]
        );
        for leer in [
            "See CVE list in advisory",
            "",
            "CVE-24-1",
            "CVE-2024-12",
            "xCVE-",
        ] {
            assert!(cves_im_text(leer).is_empty(), "{leer}");
        }
        assert_eq!(cves_im_text("ÄCVE-CVE-2024-3400ö"), ["CVE-2024-3400"]);
        // Groß-/Kleinschreibung egal, Ausgabe immer groß.
        assert_eq!(
            cves_im_text("siehe cve-2024-3400 und Cve-2021-44228"),
            ["CVE-2021-44228", "CVE-2024-3400"]
        );
    }

    #[test]
    fn entitaeten() {
        assert_eq!(
            entitaeten_ersetzen("&lt;a href=&#034;x&#034;&gt;A &amp;amp; B&#x27;&nbsp;&"),
            "<a href=\"x\">A &amp; B'&nbsp;&"
        );
        // Viele `&` ohne `;`: unverändert und linear (1 MB in Millisekunden).
        let viele = "&".repeat(1 << 20);
        let start = std::time::Instant::now();
        assert_eq!(entitaeten_ersetzen(&viele), viele);
        assert!(start.elapsed() < std::time::Duration::from_secs(2));
        assert_eq!(entitaeten_ersetzen("&amp"), "&amp");
        assert_eq!(entitaeten_ersetzen("&#x1F600;!"), "😀!");
    }
}
