//! GitHub Security Advisories (`https://api.github.com/advisories`).
//!
//! Eine Listenseite ist ein JSON-Array von Advisories, der Einzelabruf
//! (`/advisories/<GHSA-ID>`) ein Objekt. Je Advisory ein Satz: Schlüssel
//! `ghsa_id`, Quellzeit `updated_at`, Inhalt das Advisory wie geliefert
//! (`cve_id`, `identifiers`, `severity`, `cvss`, `cvss_severities`, `cwes`,
//! `epss`, `vulnerabilities`, `summary`, `description`, `references`,
//! `published_at`, `updated_at`, `withdrawn_at` …) ohne `credits`: das Feld
//! enthält GitHub-Konten echter Personen samt Profiladressen und ist für die
//! Schwachstellenbewertung ohne Nutzen (etwa 13 % der Größe).
//!
//! Die Seite wird typisiert zerlegt (nur `ghsa_id` und `updated_at` sind
//! Pflicht), nicht als ein ganzer Wert.

use serde::Deserialize;
use serde_json::{Map, Value};

use crate::{Ergebnis, ParseFehler, Satz, format, zeit};

/// Felder, die nicht in den Inhalt übernommen werden.
pub const AUSGELASSEN: &[&str] = &["credits"];

#[derive(Deserialize)]
struct Advisory {
    ghsa_id: String,
    updated_at: String,
    #[serde(flatten)]
    rest: Map<String, Value>,
}

fn satz(a: Advisory) -> Ergebnis<Satz> {
    if !a.ghsa_id.starts_with("GHSA-") {
        return Err(format(format!("GHSA: ungültige ID '{}'", a.ghsa_id)));
    }
    let quellzeit = zeit::zeitpunkt(&a.updated_at)?;
    let mut inhalt = a.rest;
    for feld in AUSGELASSEN {
        inhalt.remove(*feld);
    }
    inhalt.insert("ghsa_id".into(), Value::String(a.ghsa_id.clone()));
    inhalt.insert("updated_at".into(), Value::String(a.updated_at));
    Ok(Satz {
        schluessel: a.ghsa_id,
        quellzeit: Some(quellzeit),
        inhalt: Value::Object(inhalt),
    })
}

/// Sätze einer Lieferung (Listenseite oder Einzelabruf). Eine leere Seite
/// oder ein leerer Inhalt (Einzelabruf 404) ergibt keinen Satz.
pub fn zerlegen(bytes: &[u8]) -> Ergebnis<Vec<Satz>> {
    let fehler = |e: serde_json::Error| ParseFehler::Json(format!("GHSA: {e}"));
    match bytes.iter().find(|b| !b.is_ascii_whitespace()) {
        None => Ok(Vec::new()),
        Some(b'[') => serde_json::from_slice::<Vec<Advisory>>(bytes)
            .map_err(fehler)?
            .into_iter()
            .map(satz)
            .collect(),
        Some(_) => Ok(vec![satz(
            serde_json::from_slice::<Advisory>(bytes).map_err(fehler)?,
        )?]),
    }
}
