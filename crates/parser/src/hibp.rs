//! Have I Been Pwned: Liste der Datenlecks (`/api/v3/breaches`).
//!
//! Die Datei ist eine JSON-Liste, ein Eintrag je Leck; 23.12.2026: 1 063
//! Lecks. Es geht nur um die Leckliste (welche Datenarten sind wo
//! abgeflossen), nie um einzelne Adressen.
//!
//! Ein Satz je Leck (Schlüssel `Name`, Quellzeit `ModifiedDate`, sonst
//! `AddedDate`). Inhalt: `name`, `titel`, `domain`, `leckdatum` (Tag),
//! `aufgenommen`, `geaendert` (wie in der Quelle), `anzahl` (Konten),
//! `datenarten` (Werte der Quelle, sortiert), `offenlegung` (Link, nur
//! http/https), `zuschreibung` (`Attribution`) und die Kennzeichen
//! `geprueft`, `erfunden`, `sensibel`, `zurueckgezogen`, `spamliste`,
//! `schadsoftware`, `stealer_log`. Ein fehlendes Kennzeichen ist `null`, nicht
//! `false`. `Description` (HTML-Text) und Logo bleiben weg.
//!
//! Ein Eintrag ohne `Name` oder ohne lesbares `AddedDate` wird mit Warnung
//! übersprungen; kein Satz ist ein Fehler.

use std::collections::{BTreeMap, BTreeSet};

use serde_json::{Value, json};

use crate::{Ergebnis, ParseFehler, Satz, Zerlegung, format, zeit};

/// Nicht leerer Text eines Feldes.
fn text<'a>(e: &'a Value, feld: &str) -> Option<&'a str> {
    e.get(feld)
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|t| !t.is_empty())
}

fn kennzeichen(e: &Value, feld: &str) -> Option<bool> {
    e.get(feld).and_then(Value::as_bool)
}

/// Zerlegt `/api/v3/breaches`.
pub fn zerlegen(bytes: &[u8]) -> Ergebnis<Zerlegung> {
    let liste: Vec<Value> =
        serde_json::from_slice(bytes).map_err(|e| ParseFehler::Json(format!("HIBP: {e}")))?;
    let mut z = Zerlegung::default();
    let mut uebersprungen = 0usize;
    let mut je_name: BTreeMap<String, Satz> = BTreeMap::new();
    for (nr, e) in liste.iter().enumerate() {
        let wo = format!("HIBP Eintrag {}", nr + 1);
        let Some(name) = text(e, "Name") else {
            z.warnen(&mut uebersprungen, format!("{wo}: 'Name' fehlt"));
            continue;
        };
        let Some(aufgenommen) = text(e, "AddedDate").and_then(|t| zeit::zeitpunkt(t).ok()) else {
            z.warnen(
                &mut uebersprungen,
                format!("{wo} ({name}): 'AddedDate' fehlt oder ist unlesbar"),
            );
            continue;
        };
        if je_name.contains_key(name) {
            z.warnen(&mut uebersprungen, format!("{wo}: {name} doppelt"));
            continue;
        }
        let geaendert = text(e, "ModifiedDate").and_then(|t| zeit::zeitpunkt(t).ok());
        let datenarten: BTreeSet<&str> = e
            .get("DataClasses")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .map(str::trim)
            .filter(|d| !d.is_empty())
            .collect();
        let offenlegung = text(e, "DisclosureUrl")
            .filter(|u| u.starts_with("https://") || u.starts_with("http://"));
        je_name.insert(
            name.to_owned(),
            Satz {
                schluessel: name.to_owned(),
                quellzeit: Some(geaendert.unwrap_or(aufgenommen)),
                inhalt: json!({
                    "name": name,
                    "titel": text(e, "Title"),
                    "domain": text(e, "Domain"),
                    "leckdatum": text(e, "BreachDate").filter(|d| zeit::datum(d).is_ok()),
                    "aufgenommen": text(e, "AddedDate"),
                    "geaendert": text(e, "ModifiedDate"),
                    "anzahl": e.get("PwnCount").and_then(Value::as_u64),
                    "datenarten": datenarten,
                    "offenlegung": offenlegung,
                    "zuschreibung": text(e, "Attribution"),
                    "geprueft": kennzeichen(e, "IsVerified"),
                    "erfunden": kennzeichen(e, "IsFabricated"),
                    "sensibel": kennzeichen(e, "IsSensitive"),
                    "zurueckgezogen": kennzeichen(e, "IsRetired"),
                    "spamliste": kennzeichen(e, "IsSpamList"),
                    "schadsoftware": kennzeichen(e, "IsMalware"),
                    "stealer_log": kennzeichen(e, "IsStealerLog"),
                }),
            },
        );
    }
    z.abschliessen("HIBP", uebersprungen);
    if je_name.is_empty() {
        return Err(format("HIBP: kein Leck in der Liste"));
    }
    z.saetze = je_name.into_values().collect();
    Ok(z)
}
