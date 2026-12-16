//! SEC EDGAR Volltextsuche (`efts.sec.gov/LATEST/search-index`), Formulare
//! 8-K und 8-K/A.
//!
//! Eine Antwortseite hat `hits.total.value` (Gesamtzahl der Treffer) und
//! `hits.hits` (Treffer je Dokument einer Einreichung). Behalten wird nur, was
//! in `_source.items` Item 1.05 („Material Cybersecurity Incidents“) nennt;
//! die Suchbegriffe finden auch Einreichungen, die das Thema nur erwähnen.
//! 8-K/A (Nachträge) zählen wie 8-K. Schlüssel ist die Einreichungsnummer
//! (`adsh`, sonst der Teil von `_id` vor `:`), Quellzeit `file_date`. Mehrere
//! Dokumente derselben Einreichung ergeben einen Satz. Der Inhalt nimmt nur
//! Felder der Einreichung, nicht den Suchbegriff (der gleiche Treffer kommt
//! unter mehreren Begriffen).

use std::collections::HashSet;

use serde_json::{Map, Value};

use crate::{Ergebnis, Satz, Zerlegung, format, json, zeit};

/// Item „Material Cybersecurity Incidents“.
pub const ITEM_CYBER: &str = "1.05";

/// Felder der Einreichung, die in den Inhalt übernommen werden.
const FELDER: [&str; 11] = [
    "form",
    "root_forms",
    "file_date",
    "period_ending",
    "display_names",
    "ciks",
    "items",
    "biz_states",
    "biz_locations",
    "inc_states",
    "sics",
];

/// Eine zerlegte Antwortseite.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct Seite {
    /// Treffer insgesamt laut Suche (für das Blättern).
    pub gesamt: u64,
    /// Treffer auf dieser Seite vor dem Filter (Schrittweite für `from`).
    pub treffer: usize,
    /// Treffer ohne Item 1.05.
    pub verworfen: usize,
    pub zerlegung: Zerlegung,
}

/// Nennt der Treffer Item 1.05?
pub fn item_cyber(quelle: &Value) -> bool {
    quelle
        .get("items")
        .and_then(Value::as_array)
        .is_some_and(|items| items.iter().any(|i| i.as_str() == Some(ITEM_CYBER)))
}

/// Zerlegt eine Antwortseite.
pub fn zerlegen(bytes: &[u8]) -> Ergebnis<Seite> {
    let wurzel = json(bytes)?;
    let hits = wurzel
        .get("hits")
        .ok_or_else(|| format("SEC: Feld 'hits' fehlt"))?;
    let gesamt = hits
        .get("total")
        .and_then(|t| t.get("value").or(Some(t)))
        .and_then(Value::as_u64)
        .ok_or_else(|| format("SEC: 'hits.total' fehlt"))?;
    let liste = hits
        .get("hits")
        .and_then(Value::as_array)
        .ok_or_else(|| format("SEC: 'hits.hits' fehlt oder ist keine Liste"))?;
    let mut seite = Seite {
        gesamt,
        treffer: liste.len(),
        ..Seite::default()
    };
    let z = &mut seite.zerlegung;
    let mut uebersprungen = 0;
    let mut gesehen = HashSet::new();
    for (i, treffer) in liste.iter().enumerate() {
        let wo = format!("SEC Treffer {i}");
        let Some(quelle) = treffer.get("_source").filter(|q| q.is_object()) else {
            z.warnen(&mut uebersprungen, format!("{wo}: '_source' fehlt"));
            continue;
        };
        if !item_cyber(quelle) {
            seite.verworfen += 1;
            continue;
        }
        let adsh = quelle
            .get("adsh")
            .and_then(Value::as_str)
            .or_else(|| {
                treffer
                    .get("_id")
                    .and_then(Value::as_str)
                    .and_then(|id| id.split(':').next())
            })
            .map(str::trim)
            .filter(|a| !a.is_empty());
        let Some(adsh) = adsh else {
            z.warnen(
                &mut uebersprungen,
                format!("{wo}: keine Einreichungsnummer"),
            );
            continue;
        };
        if !gesehen.insert(adsh.to_owned()) {
            continue;
        }
        let quellzeit = match quelle.get("file_date").and_then(Value::as_str) {
            Some(d) => match zeit::zeitpunkt(d) {
                Ok(t) => Some(t),
                Err(e) => {
                    z.warnen(&mut uebersprungen, format!("{wo}: file_date: {e}"));
                    continue;
                }
            },
            None => None,
        };
        let mut inhalt = Map::new();
        inhalt.insert("adsh".into(), Value::from(adsh));
        for f in FELDER {
            if let Some(v) = quelle.get(f) {
                inhalt.insert(f.into(), v.clone());
            }
        }
        z.saetze.push(Satz {
            schluessel: adsh.to_owned(),
            quellzeit,
            inhalt: Value::Object(inhalt),
        });
    }
    z.abschliessen("SEC", uebersprungen);
    Ok(seite)
}
