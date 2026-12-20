//! endoflife.date API v1: `GET /api/v1/products/full`, alle Produkte mit
//! ihren Zyklen in einer Antwort (`schema_version`, `generated_at`, `total`,
//! `result`).
//!
//! Ein Satz je Produkt (Schlüssel `name`, z. B. `nginx`, `windows-server`).
//! Inhalt: das Produkt unverändert (`label`, `category`, `aliases`,
//! `identifiers` mit purl/cpe, `releases` je Zyklus mit `releaseDate`,
//! `eolFrom`, `isEol`, `eoasFrom` (Ende des aktiven Supports), `eoesFrom`
//! (Ende des erweiterten Supports), `isMaintained`, `latest` mit neuester
//! Version und Datum …), dazu abgeleitet `neueste_version` (`latest.name` des
//! jüngsten Zyklus) und `zyklen_gepflegt` (Zahl der Zyklen mit
//! `isMaintained`). Quellzeit: das jüngste Datum aus `latest.date` und
//! `releaseDate` der Zyklen (ohne Daten keine Quellzeit).
//!
//! Hinweis: `isEol`, `isMaintained` usw. berechnet die API zum Abrufzeitpunkt;
//! sie wechseln also an den Stichtagen, ohne dass sich die Daten ändern (das
//! ergibt dann eine neue Fassung des Satzes, gewollt).

use serde_json::Value;

use crate::{Ergebnis, Satz, Zerlegung, format, json, zeit};

/// Zerlegt die Gesamtantwort. Fehlt `result`, ist es ein Fehler; einzelne
/// Produkte ohne `name` oder ohne `releases`-Liste werden mit Warnung
/// übersprungen.
pub fn zerlegen(bytes: &[u8]) -> Ergebnis<Zerlegung> {
    let wurzel = json(bytes)?;
    let produkte = wurzel
        .get("result")
        .and_then(Value::as_array)
        .ok_or_else(|| format("endoflife.date: 'result' fehlt oder ist keine Liste"))?;
    let mut z = Zerlegung::default();
    let mut uebersprungen = 0;
    if let Some(total) = wurzel.get("total").and_then(Value::as_u64)
        && total != produkte.len() as u64
    {
        z.warnungen.push(format!(
            "endoflife.date: total {total}, aber {} Produkte",
            produkte.len()
        ));
    }
    for p in produkte {
        let name = p.get("name").and_then(Value::as_str).unwrap_or_default();
        if name.is_empty() || name.len() > 200 {
            z.warnen(
                &mut uebersprungen,
                format!("Produkt ohne brauchbaren Namen: {name:?}"),
            );
            continue;
        }
        let Some(zyklen) = p.get("releases").and_then(Value::as_array) else {
            z.warnen(&mut uebersprungen, format!("{name}: 'releases' fehlt"));
            continue;
        };
        let quellzeit = zyklen
            .iter()
            .flat_map(|r| {
                [
                    r.pointer("/latest/date").and_then(Value::as_str),
                    r.get("releaseDate").and_then(Value::as_str),
                ]
            })
            .flatten()
            .filter_map(|d| zeit::datum(d).ok())
            .max()
            .map(|d| d.midnight().assume_utc());
        let mut inhalt = p.clone();
        if let Some(o) = inhalt.as_object_mut() {
            o.insert(
                "neueste_version".into(),
                zyklen
                    .first()
                    .and_then(|r| r.pointer("/latest/name"))
                    .cloned()
                    .unwrap_or_default(),
            );
            o.insert(
                "zyklen_gepflegt".into(),
                zyklen
                    .iter()
                    .filter(|r| r.get("isMaintained") == Some(&Value::Bool(true)))
                    .count()
                    .into(),
            );
        }
        z.saetze.push(Satz {
            schluessel: name.to_owned(),
            quellzeit,
            inhalt,
        });
    }
    z.abschliessen("endoflife.date", uebersprungen);
    if z.saetze.is_empty() {
        return Err(format("endoflife.date: kein einziges Produkt"));
    }
    Ok(z)
}
