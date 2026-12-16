//! Reine Parser je Quelle: Bytes rein, Datensätze raus.
//!
//! Kein I/O, keine Uhr; jeder Parser ist tabellengetrieben mit Fixtures testbar.
//! Ein Fehlformat liefert einen Fehler, nie stillschweigend eine leere Liste.
//!
//! - [`cisa_kev`] – CISA-KEV-Gesamtdatei.
//! - [`vulncheck`] – VulnCheck-KEV-Backup (Metadaten und ZIP).
//! - [`cve_org`] – CVE-Datensatz der CVE-Services (JSON 5).
//! - [`nvd`] – NVD-API 2.0 (CVE-Seiten, Zählabfragen).
//! - [`cve_sicht`] – Widerspruchsmarke der zusammengeführten Sicht CVE.
//! - [`leakseiten`] – ransomware.live (`victims.json`) und RansomLook (`/api/last/N`).
//! - [`konbriefing`] – KonBriefing-Seite Cyber-Angriffe (HTML).
//! - [`sec_edgar`] – SEC-EDGAR-Volltextsuche, 8-K/8-K/A mit Item 1.05.
//! - [`cloudflare_radar`] – Cloudflare-Radar-Antworten (eine je Abfrage).
//! - [`searxng`] – SearXNG-JSON-Suche (Meldungen: Titel, Datum, Link).
//!
//! Quellen mit unsauberen Einzeleinträgen (Leak-Seiten, HTML) liefern eine
//! [`Zerlegung`] mit Warnungen: einzelne unbrauchbare Einträge werden
//! übersprungen und benannt, kein brauchbarer Eintrag ist ein Fehler.

pub mod cisa_kev;
pub mod cloudflare_radar;
pub mod cve_org;
pub mod cve_sicht;
pub mod cyberlage;
pub mod konbriefing;
pub mod leakseiten;
pub mod nvd;
pub mod searxng;
pub mod sec_edgar;
pub mod vulncheck;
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
}
