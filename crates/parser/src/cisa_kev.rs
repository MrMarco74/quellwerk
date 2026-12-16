//! CISA KEV: Gesamtdatei `known_exploited_vulnerabilities.json`.
//!
//! Ein Satz je Eintrag in `vulnerabilities`, Schlüssel `cveID`, Quellzeit
//! `dateAdded` (Datum, 00:00 UTC). Der Katalog ist nie leer: eine leere Liste
//! gilt als Fehlformat.

use serde_json::Value;

use crate::{Ergebnis, Satz, cve_id_gueltig, format, json, text, zeit};

/// Zerlegt die Gesamtdatei.
pub fn zerlegen(bytes: &[u8]) -> Ergebnis<Vec<Satz>> {
    let wurzel = json(bytes)?;
    let liste = wurzel
        .get("vulnerabilities")
        .and_then(Value::as_array)
        .ok_or_else(|| format("CISA KEV: Feld 'vulnerabilities' fehlt oder ist keine Liste"))?;
    if liste.is_empty() {
        return Err(format("CISA KEV: 'vulnerabilities' ist leer"));
    }
    liste
        .iter()
        .enumerate()
        .map(|(i, eintrag)| {
            let wo = format!("CISA KEV Eintrag {i}");
            if !eintrag.is_object() {
                return Err(format(format!("{wo}: kein Objekt")));
            }
            let cve = text(eintrag, "cveID", &wo)?;
            if !cve_id_gueltig(cve) {
                return Err(format(format!("{wo}: ungültige CVE-ID '{cve}'")));
            }
            let quellzeit = zeit::zeitpunkt(text(eintrag, "dateAdded", &wo)?)?;
            Ok(Satz {
                schluessel: cve.to_owned(),
                quellzeit: Some(quellzeit),
                inhalt: eintrag.clone(),
            })
        })
        .collect()
}
