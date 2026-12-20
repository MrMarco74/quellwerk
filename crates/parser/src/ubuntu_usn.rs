//! Ubuntu Security Notices (`https://ubuntu.com/security/notices.json`).
//!
//! Eine Seite hat `notices`, `offset`, `limit` und `total_results`. Ein Satz je
//! Notice, Schlüssel = ID (`USN-9886-1`, Livepatch-Notices `LSN-0123-1`).
//! Quellzeit ist `published` (ohne Versatz = UTC).
//!
//! Der Bestand enthält zu einigen alten Notices eine Altfassung ohne Präfix
//! (`2696-1` neben `USN-2696-1`, `type` leer); sie wird mit Warnung
//! übersprungen, ebenso jede andere ID, die nicht `USN-`/`LSN-` + Nummer ist.
//!
//! Inhalt: die Felder der Quelle unverändert (`id`, `title`, `summary`,
//! `description`, `instructions`, `published`, `type`, `is_hidden`,
//! `references`, `releases`, `release_packages`, `related_notices`), dazu
//! - `cves`: sortierte CVE-IDs ohne Doppelte, aus `cves` (Text oder Objekt mit
//!   `id`) und `cves_ids`,
//! - `cve_prioritaet`: CVE-ID → Ubuntu-Priorität, nur falls die Quelle sie in
//!   `cves[].priority` nennt (heute nicht).
//!
//! Das Original-`cves` steht bewusst nicht im Satz: jedes Objekt trägt
//! `notices_ids`, die Liste aller Notices zur CVE; sie wächst mit jeder neuen
//! Notice, und jede alte Notice bekäme so eine neue Fassung.

use std::collections::{BTreeMap, BTreeSet};

use serde_json::{Map, Value};
use time::OffsetDateTime;

use crate::{Ergebnis, Satz, Zerlegung, format, json, zeit};

/// Kopf einer Seite: für das Blättern nötig.
#[derive(Debug, Clone, PartialEq)]
pub struct Seite {
    pub gesamt: u64,
    pub anzahl: usize,
    /// Ältestes `published` der Seite (ohne lesbare Zeit `None`).
    pub aeltester: Option<OffsetDateTime>,
}

/// Prüft eine Notice-ID: `USN-` oder `LSN-`, dann `Nummer-Nummer`.
pub fn id_gueltig(id: &str) -> bool {
    let Some(rest) = id.strip_prefix("USN-").or_else(|| id.strip_prefix("LSN-")) else {
        return false;
    };
    let Some((a, b)) = rest.split_once('-') else {
        return false;
    };
    let ziffern = |t: &str| !t.is_empty() && t.len() <= 8 && t.bytes().all(|c| c.is_ascii_digit());
    ziffern(a) && ziffern(b)
}

fn liste(wurzel: &Value) -> Ergebnis<&Vec<Value>> {
    wurzel
        .get("notices")
        .and_then(Value::as_array)
        .ok_or_else(|| format("Ubuntu USN: Feld 'notices' fehlt oder ist keine Liste"))
}

/// Kopf einer Seite (Gesamtzahl, Anzahl, ältester Eintrag).
pub fn seite(bytes: &[u8]) -> Ergebnis<Seite> {
    let wurzel = json(bytes)?;
    let notices = liste(&wurzel)?;
    let gesamt = wurzel
        .get("total_results")
        .and_then(Value::as_u64)
        .ok_or_else(|| format("Ubuntu USN: Feld 'total_results' fehlt"))?;
    let aeltester = notices
        .iter()
        .filter_map(|n| n.get("published").and_then(Value::as_str))
        .filter_map(|t| zeit::zeitpunkt(t).ok())
        .min();
    Ok(Seite {
        gesamt,
        anzahl: notices.len(),
        aeltester,
    })
}

const UEBERNOMMEN: [&str; 12] = [
    "id",
    "title",
    "summary",
    "description",
    "instructions",
    "published",
    "type",
    "is_hidden",
    "references",
    "releases",
    "release_packages",
    "related_notices",
];

fn satz(n: &Value, id: &str, quellzeit: OffsetDateTime) -> Satz {
    let mut inhalt = Map::new();
    for feld in UEBERNOMMEN {
        if let Some(w) = n.get(feld) {
            inhalt.insert(feld.to_owned(), w.clone());
        }
    }
    let mut cves = BTreeSet::new();
    let mut prioritaet = BTreeMap::new();
    for c in n
        .get("cves")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        match c {
            Value::String(s) => {
                cves.insert(s.clone());
            }
            Value::Object(o) => {
                if let Some(cid) = o.get("id").and_then(Value::as_str) {
                    cves.insert(cid.to_owned());
                    if let Some(p) = o.get("priority").and_then(Value::as_str) {
                        prioritaet.insert(cid.to_owned(), Value::from(p));
                    }
                }
            }
            _ => {}
        }
    }
    for c in n
        .get("cves_ids")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        if let Some(s) = c.as_str() {
            cves.insert(s.to_owned());
        }
    }
    inhalt.insert(
        "cves".into(),
        Value::Array(cves.into_iter().map(Value::from).collect()),
    );
    if !prioritaet.is_empty() {
        inhalt.insert(
            "cve_prioritaet".into(),
            Value::Object(prioritaet.into_iter().collect()),
        );
    }
    Satz {
        schluessel: id.to_owned(),
        quellzeit: Some(quellzeit),
        inhalt: Value::Object(inhalt),
    }
}

/// Zerlegt eine Seite in Sätze je Notice. Eine leere Seite (jenseits des
/// Bestands) ergibt keine Sätze.
pub fn zerlegen(bytes: &[u8]) -> Ergebnis<Zerlegung> {
    let wurzel = json(bytes)?;
    let notices = liste(&wurzel)?;
    let mut z = Zerlegung::default();
    let wo = "Ubuntu USN";
    let mut uebersprungen = 0;
    for (i, n) in notices.iter().enumerate() {
        let Some(id) = n.get("id").and_then(Value::as_str) else {
            z.warnen(
                &mut uebersprungen,
                format!("{wo} Eintrag {i}: Feld 'id' fehlt"),
            );
            continue;
        };
        if !id_gueltig(id) {
            z.warnen(
                &mut uebersprungen,
                format!("{wo} Eintrag {i}: ID '{id}' ohne USN-/LSN-Präfix, übersprungen"),
            );
            continue;
        }
        let zeit = match n
            .get("published")
            .and_then(Value::as_str)
            .map(zeit::zeitpunkt)
        {
            Some(Ok(t)) => t,
            _ => {
                z.warnen(
                    &mut uebersprungen,
                    format!("{wo} {id}: 'published' fehlt oder ist unlesbar"),
                );
                continue;
            }
        };
        z.saetze.push(satz(n, id, zeit));
    }
    z.abschliessen(wo, uebersprungen);
    Ok(z)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ids() {
        for (id, ok) in [
            ("USN-9886-1", true),
            ("LSN-0123-1", true),
            ("USN-1-1", true),
            ("2696-1", false),
            ("USN-2696", false),
            ("USN-12a-1", false),
            ("DSA-1234-1", false),
            ("USN--1", false),
            ("", false),
        ] {
            assert_eq!(id_gueltig(id), ok, "{id}");
        }
    }
}
