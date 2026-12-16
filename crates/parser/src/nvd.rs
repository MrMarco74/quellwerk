//! NVD-API 2.0 (`/rest/json/cves/2.0`).
//!
//! - CVE-Seite ([`seite`]): ein Satz je Eintrag in `vulnerabilities`, Schlüssel
//!   `cve.id`, Quellzeit `cve.published` (NVD schreibt ohne Versatz, gemeint ist
//!   UTC). Dazu `totalResults`, `startIndex`, `resultsPerPage` für das Blättern.
//!   Eine Seite ohne Treffer ist gültig (z. B. leeres Änderungsfenster).
//! - Zählabfrage ([`zahl`]): `totalResults` eines Zeitraums als ein Satz.

use serde_json::{Value, json as j};
use time::{Date, OffsetDateTime};

use crate::{Ergebnis, Satz, cve_id_gueltig, format, json, text, zeit};

/// Eine Antwortseite.
#[derive(Debug, Clone, PartialEq)]
pub struct Seite {
    pub gesamt: u64,
    pub start: u64,
    pub je_seite: u64,
    pub saetze: Vec<Satz>,
}

fn zahlfeld(wurzel: &Value, feld: &str) -> Ergebnis<u64> {
    wurzel
        .get(feld)
        .and_then(Value::as_u64)
        .ok_or_else(|| format(format!("NVD: Feld '{feld}' fehlt oder ist keine Zahl")))
}

fn kopf(bytes: &[u8]) -> Ergebnis<(Value, u64, u64, u64)> {
    let wurzel = json(bytes)?;
    if wurzel.get("format").and_then(Value::as_str) != Some("NVD_CVE") {
        return Err(format("NVD: 'format' ist nicht NVD_CVE"));
    }
    let gesamt = zahlfeld(&wurzel, "totalResults")?;
    let start = zahlfeld(&wurzel, "startIndex")?;
    let je_seite = zahlfeld(&wurzel, "resultsPerPage")?;
    Ok((wurzel, gesamt, start, je_seite))
}

/// Zerlegt eine CVE-Seite.
pub fn seite(bytes: &[u8]) -> Ergebnis<Seite> {
    let (wurzel, gesamt, start, je_seite) = kopf(bytes)?;
    let liste = wurzel
        .get("vulnerabilities")
        .and_then(Value::as_array)
        .ok_or_else(|| format("NVD: 'vulnerabilities' fehlt oder ist keine Liste"))?;
    if liste.is_empty() && start < gesamt {
        return Err(format(format!(
            "NVD: leere Seite bei startIndex {start}, obwohl totalResults {gesamt}"
        )));
    }
    let saetze = liste
        .iter()
        .enumerate()
        .map(|(i, v)| {
            let wo = format!("NVD Eintrag {i}");
            let cve = v
                .get("cve")
                .filter(|c| c.is_object())
                .ok_or_else(|| format(format!("{wo}: 'cve' fehlt")))?;
            let id = text(cve, "id", &wo)?;
            if !cve_id_gueltig(id) {
                return Err(format(format!("{wo}: ungültige CVE-ID '{id}'")));
            }
            let quellzeit = zeit::zeitpunkt(text(cve, "published", &wo)?)?;
            Ok(Satz {
                schluessel: id.to_owned(),
                quellzeit: Some(quellzeit),
                inhalt: cve.clone(),
            })
        })
        .collect::<Ergebnis<Vec<_>>>()?;
    Ok(Seite {
        gesamt,
        start,
        je_seite,
        saetze,
    })
}

/// Zerlegt eine CVE-Seite in Sätze.
pub fn zerlegen(bytes: &[u8]) -> Ergebnis<Vec<Satz>> {
    Ok(seite(bytes)?.saetze)
}

/// Zählabfrage: `totalResults` für den Zeitraum `von`..=`bis` (Veröffentlichung).
/// Quellzeit ist der Beginn des Zeitraums (Zeitreihe nach Zeitraum).
pub fn zahl(bytes: &[u8], schluessel: &str, von: Date, bis: Date) -> Ergebnis<Satz> {
    let (_, gesamt, _, _) = kopf(bytes)?;
    Ok(Satz {
        schluessel: schluessel.to_owned(),
        quellzeit: Some(OffsetDateTime::new_utc(von, time::Time::MIDNIGHT)),
        inhalt: j!({
            "von": von.to_string(),
            "bis": bis.to_string(),
            "totalResults": gesamt,
        }),
    })
}
