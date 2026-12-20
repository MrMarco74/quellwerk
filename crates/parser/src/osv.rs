//! OSV-Bucket (`osv-vulnerabilities.storage.googleapis.com`).
//!
//! Zwei Dateiarten je Ökosystem:
//! - `<ökosystem>/modified_id.csv`: Änderungsliste ohne Kopfzeile, je Zeile
//!   `<modified>,<OSV-ID>` (RFC 3339, null bis neun Nachkommastellen), neueste
//!   zuerst. Liefert keine Sätze, nur die Liste der zu holenden IDs.
//! - `<ökosystem>/<OSV-ID>.json`: ein OSV-Eintrag (OSV-Schema). Ein Satz:
//!   Schlüssel `id`, Quellzeit `modified`, Inhalt der ganze Eintrag
//!   (schema-treu, unverändert).
//!
//! Die OSV-ID ist über alle Ökosysteme eindeutig: ein Eintrag, der mehrere
//! Ökosysteme betrifft (z. B. GHSA für PyPI, Go und Maven), liegt in jedem
//! Ökosystem-Ordner als dieselbe Datei.

use serde_json::Value;
use time::OffsetDateTime;

use crate::{Ergebnis, Satz, format, json, text, zeit};

/// Präfix der Einträge zu bösartigen Paketen (OpenSSF Malicious Packages).
pub const MAL_PRAEFIX: &str = "MAL-";

/// Eine Zeile der Änderungsliste.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Aenderung {
    pub modified: OffsetDateTime,
    pub id: String,
}

/// Zerlegt (einen Anfang von) `modified_id.csv`. Ist `vollstaendig` falsch,
/// endet der Ausschnitt mitten in der Datei: die letzte Zeile kann abgeschnitten
/// sein und wird verworfen. Leere Zeilen werden übergangen; jede andere
/// unlesbare Zeile ist ein Fehler.
pub fn liste(bytes: &[u8], vollstaendig: bool) -> Ergebnis<Vec<Aenderung>> {
    let text = std::str::from_utf8(bytes).map_err(|e| format(format!("OSV-Liste: {e}")))?;
    let mut zeilen: Vec<&str> = text.split('\n').collect();
    if !vollstaendig {
        // Auch eine vollständige letzte Zeile ohne Zeilenende ist hier nicht
        // sicher zu erkennen; sie kommt im nächsten, größeren Ausschnitt.
        zeilen.pop();
    }
    zeilen
        .into_iter()
        .map(|z| z.trim_end_matches('\r'))
        .filter(|z| !z.is_empty())
        .map(|z| {
            let (zeit_text, id) = z
                .split_once(',')
                .ok_or_else(|| format(format!("OSV-Liste: Zeile ohne Komma: '{z}'")))?;
            if id.is_empty() || id.contains(',') || id.contains('/') {
                return Err(format(format!("OSV-Liste: ungültige ID in '{z}'")));
            }
            Ok(Aenderung {
                modified: zeit::zeitpunkt(zeit_text)?,
                id: id.to_owned(),
            })
        })
        .collect()
}

/// Zerlegt einen OSV-Eintrag in einen Satz.
pub fn eintrag(bytes: &[u8]) -> Ergebnis<Satz> {
    let v: Value = json(bytes)?;
    if !v.is_object() {
        return Err(format("OSV: Eintrag ist kein Objekt"));
    }
    let id = text(&v, "id", "OSV")?.to_owned();
    let quellzeit = zeit::zeitpunkt(text(&v, "modified", &id)?)?;
    Ok(Satz {
        schluessel: id,
        quellzeit: Some(quellzeit),
        inhalt: v,
    })
}

/// Sätze einer Lieferung: ein leerer Inhalt (Eintrag inzwischen verschwunden,
/// 404) ergibt keinen Satz.
pub fn zerlegen(bytes: &[u8]) -> Ergebnis<Vec<Satz>> {
    if bytes.is_empty() {
        return Ok(Vec::new());
    }
    Ok(vec![eintrag(bytes)?])
}
