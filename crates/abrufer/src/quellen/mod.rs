//! Echte Abrufer der Quellen von Scheibe 1: Teil 1 (CVE-Bezug: KEV, CVE.org,
//! NVD, VulnCheck) und Teil 2 (Lage: Leak-Seiten, KonBriefing, SEC, Cloudflare
//! Radar, Meldungen über SearXNG).
//!
//! Jeder Abruf nimmt seine Basisadresse im Konstruktor (Tests zeigen auf einen
//! lokalen Server). Zerlegt wird mit den reinen Parsern aus `parser`.

pub mod cisa_kev;
pub mod cloudflare_radar;
pub mod cve_org;
pub mod konbriefing;
pub mod leakseiten;
pub mod nvd;
pub mod searxng;
pub mod sec_edgar;
pub mod vulncheck;

pub use cisa_kev::CisaKev;
pub use cloudflare_radar::CloudflareRadar;
pub use cve_org::{CveOrg, CveVorrat};
pub use konbriefing::KonBriefing;
pub use leakseiten::{RansomLook, RansomwareLive};
pub use nvd::Nvd;
pub use searxng::Searxng;
pub use sec_edgar::SecEdgar;
pub use vulncheck::VulnCheck;

use crate::{AbrufFehler, Auftrag, Datensatz};

/// Quellen ohne Parameter lehnen Parametersätze ab, statt sie still zu übergehen.
pub(crate) fn ohne_parameter(quelle: &str, auftrag: &Auftrag) -> Result<(), AbrufFehler> {
    match auftrag.parametersatz.as_object() {
        Some(o) if o.is_empty() => Ok(()),
        _ => Err(parameterfehler(quelle, &auftrag.parametersatz)),
    }
}

pub(crate) fn parameterfehler(quelle: &str, p: &serde_json::Value) -> AbrufFehler {
    AbrufFehler::Parametersatz(format!("{quelle}: {p}"))
}

pub(crate) fn datensaetze(
    saetze: parser::Ergebnis<Vec<parser::Satz>>,
) -> Result<Vec<Datensatz>, AbrufFehler> {
    Ok(saetze
        .map_err(|e| AbrufFehler::Zerlegen(e.to_string()))?
        .into_iter()
        .map(|s| Datensatz {
            schluessel: s.schluessel,
            quellzeit: s.quellzeit,
            inhalt: s.inhalt,
        })
        .collect())
}

pub(crate) fn zerlegfehler(e: parser::ParseFehler) -> AbrufFehler {
    AbrufFehler::Zerlegen(e.to_string())
}

/// Sätze einer [`parser::Zerlegung`]; ihre Warnungen gehen ins Protokoll.
pub(crate) fn mit_warnungen(
    quelle: &str,
    zerlegung: parser::Ergebnis<parser::Zerlegung>,
) -> Result<Vec<Datensatz>, AbrufFehler> {
    let z = zerlegung.map_err(zerlegfehler)?;
    for w in &z.warnungen {
        tracing::warn!(quelle, warnung = %w, "Zerlegen");
    }
    datensaetze(Ok(z.saetze))
}

/// Liest eine Zahl aus dem Parametersatz, mit Standard und Grenzen.
pub(crate) fn zahl(
    quelle: &str,
    p: &serde_json::Value,
    feld: &str,
    standard: u64,
    bereich: std::ops::RangeInclusive<u64>,
) -> Result<u64, AbrufFehler> {
    match p.get(feld) {
        None => Ok(standard),
        Some(v) => v.as_u64().filter(|n| bereich.contains(n)).ok_or_else(|| {
            AbrufFehler::Parametersatz(format!(
                "{quelle}: '{feld}' muss eine Zahl in {}..={} sein: {p}",
                bereich.start(),
                bereich.end()
            ))
        }),
    }
}

/// Prüft, dass ein Parametersatz nur bekannte Felder hat.
pub(crate) fn nur_felder(
    quelle: &str,
    p: &serde_json::Value,
    erlaubt: &[&str],
) -> Result<(), AbrufFehler> {
    let o = p.as_object().ok_or_else(|| parameterfehler(quelle, p))?;
    match o.keys().find(|k| !erlaubt.contains(&k.as_str())) {
        Some(k) => Err(AbrufFehler::Parametersatz(format!(
            "{quelle}: unbekanntes Feld '{k}' in {p}"
        ))),
        None => Ok(()),
    }
}
