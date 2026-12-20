//! NVD-CPE-API 2.0 (`/rest/json/cpes/2.0`), das CPE-Wörterbuch der NVD.
//!
//! Ein Satz je Eintrag in `products`: Schlüssel `cpe.cpeName` (CPE 2.3, mit den
//! Maskierungen der Quelle wie `\:` oder `\&`), Quellzeit `cpe.lastModified`
//! (ohne Versatz, gemeint ist UTC), Inhalt das ganze `cpe`-Objekt (`cpeName`,
//! `cpeNameId`, `deprecated`, `deprecatedBy`, `deprecates`, `titles`, `refs`,
//! `created`, `lastModified`). Dazu `totalResults`, `startIndex`,
//! `resultsPerPage` für das Blättern. Eine Seite ohne Treffer ist gültig (leeres
//! Änderungsfenster, Stück jenseits des Bestands).
//!
//! Eine volle Seite hat 10 000 Einträge (gut 4,8 MB); die Objekte werden aus der
//! zerlegten Antwort herausgenommen statt kopiert, damit eine Seite nur einmal
//! im Speicher liegt.

use serde_json::Value;

use crate::nvd::{Seite, kopf_mit_format};
use crate::{Ergebnis, Satz, format, text, zeit};

/// Präfix jedes gültigen CPE-2.3-Namens.
pub const CPE23_PRAEFIX: &str = "cpe:2.3:";

/// Zerlegt eine CPE-Seite.
pub fn seite(bytes: &[u8]) -> Ergebnis<Seite> {
    let (mut wurzel, gesamt, start, je_seite) = kopf_mit_format(bytes, "NVD_CPE")?;
    let liste = wurzel
        .get_mut("products")
        .and_then(Value::as_array_mut)
        .ok_or_else(|| format("NVD-CPE: 'products' fehlt oder ist keine Liste"))?;
    if liste.is_empty() && start < gesamt {
        return Err(format(format!(
            "NVD-CPE: leere Seite bei startIndex {start}, obwohl totalResults {gesamt}"
        )));
    }
    let saetze = liste
        .iter_mut()
        .enumerate()
        .map(|(i, v)| {
            let wo = format!("NVD-CPE Eintrag {i}");
            let cpe = v
                .get_mut("cpe")
                .filter(|c| c.is_object())
                .map(Value::take)
                .ok_or_else(|| format(format!("{wo}: 'cpe' fehlt")))?;
            let name = text(&cpe, "cpeName", &wo)?;
            if !name.starts_with(CPE23_PRAEFIX) {
                return Err(format(format!("{wo}: kein CPE-2.3-Name '{name}'")));
            }
            let schluessel = name.to_owned();
            let quellzeit = zeit::zeitpunkt(text(&cpe, "lastModified", &wo)?)?;
            Ok(Satz {
                schluessel,
                quellzeit: Some(quellzeit),
                inhalt: cpe,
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

/// Zerlegt eine CPE-Seite in Sätze.
pub fn zerlegen(bytes: &[u8]) -> Ergebnis<Vec<Satz>> {
    Ok(seite(bytes)?.saetze)
}
