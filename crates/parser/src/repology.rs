//! Repology API v1: `GET /api/v1/project/<projekt>`, die Pakete eines
//! Projekts über alle erfassten Distributionen und Paketquellen.
//!
//! Die Antwort ist eine Liste von Paketen (`repo`, `subrepo`, `srcname`,
//! `binname`, `visiblename`, `version`, `origversion`, `status` wie `newest`,
//! `outdated`, `legacy`, `vulnerable` …). Ein Satz je Projekt (Schlüssel: der
//! angefragte Projektname). Inhalt: `projekt`, `anzahl`, `neueste_version`
//! (Version eines Pakets mit Status `newest`, sonst `null`), `repos` (Zahl
//! verschiedener Paketquellen), `veraltet` und `verwundbar` (Zahl der Pakete
//! mit Status `outdated` bzw. `vulnerable: true`) und `pakete`.
//!
//! Die Betreuerliste (`maintainers`, meist E-Mail-Adressen) wird bewusst
//! verworfen: personenbezogen und für den Zweck (welche Version liegt wo)
//! unnötig. Eine leere Liste heißt „Projekt unbekannt“: kein Satz, eine
//! Warnung.

use std::collections::BTreeSet;

use serde_json::{Map, Value, json};

use crate::{Ergebnis, Satz, Zerlegung, format, json};

/// Mehr Pakete je Projekt werden abgeschnitten (gemeldet).
pub const MAX_PAKETE: usize = 5000;

/// Felder eines Pakets, die übernommen werden.
const FELDER: &[&str] = &[
    "repo",
    "subrepo",
    "srcname",
    "binname",
    "binnames",
    "visiblename",
    "version",
    "origversion",
    "status",
    "vulnerable",
    "summary",
    "licenses",
    "categories",
];

/// Prüft einen Repology-Projektnamen: klein geschrieben, `[a-z0-9._+:-]` und `_`,
/// 1 bis 100 Zeichen, kein `..`, nicht mit `.` oder `-` beginnend. Schützt
/// die URL vor Pfadsprüngen und Umleitungen auf andere API-Teile.
pub fn projekt_gueltig(projekt: &str) -> bool {
    !projekt.is_empty()
        && projekt.len() <= 100
        && !projekt.contains("..")
        && !projekt.starts_with(['.', '-'])
        && projekt
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"._+:-_".contains(&b))
}

/// Zerlegt die Antwort zu `projekt`. Keine Liste ist ein Fehler, eine leere
/// Liste eine Zerlegung ohne Satz mit Warnung.
pub fn zerlegen(projekt: &str, bytes: &[u8]) -> Ergebnis<Zerlegung> {
    if !projekt_gueltig(projekt) {
        return Err(format(format!(
            "Repology: ungültiger Projektname {projekt:?}"
        )));
    }
    let wurzel = json(bytes)?;
    let liste = wurzel
        .as_array()
        .ok_or_else(|| format("Repology: Antwort ist keine Liste"))?;
    let mut z = Zerlegung::default();
    if liste.is_empty() {
        z.warnungen.push(format!(
            "Repology: Projekt {projekt:?} unbekannt (leere Liste)"
        ));
        return Ok(z);
    }
    if liste.len() > MAX_PAKETE {
        z.warnungen.push(format!(
            "Repology: {projekt}: {} Pakete, nur {MAX_PAKETE} übernommen",
            liste.len()
        ));
    }
    let mut pakete = Vec::with_capacity(liste.len().min(MAX_PAKETE));
    let mut repos = BTreeSet::new();
    let (mut veraltet, mut verwundbar) = (0u64, 0u64);
    let mut neueste = Value::Null;
    for p in liste.iter().take(MAX_PAKETE) {
        let Some(o) = p.as_object() else {
            z.warnungen.push("Repology: Paket ist kein Objekt".into());
            continue;
        };
        if let Some(r) = o.get("repo").and_then(Value::as_str) {
            repos.insert(r.to_owned());
        }
        let status = o.get("status").and_then(Value::as_str).unwrap_or_default();
        if status == "outdated" {
            veraltet += 1;
        }
        if o.get("vulnerable") == Some(&Value::Bool(true)) {
            verwundbar += 1;
        }
        if status == "newest" && neueste.is_null() {
            neueste = o.get("version").cloned().unwrap_or_default();
        }
        let auszug: Map<String, Value> = FELDER
            .iter()
            .filter_map(|f| o.get(*f).map(|w| ((*f).to_owned(), w.clone())))
            .collect();
        pakete.push(Value::Object(auszug));
    }
    if pakete.is_empty() {
        return Err(format(format!(
            "Repology: {projekt}: kein brauchbares Paket"
        )));
    }
    z.saetze.push(Satz {
        schluessel: projekt.to_owned(),
        quellzeit: None,
        inhalt: json!({
            "projekt": projekt,
            "anzahl": pakete.len(),
            "neueste_version": neueste,
            "repos": repos.len(),
            "veraltet": veraltet,
            "verwundbar": verwundbar,
            "pakete": pakete,
        }),
    });
    Ok(z)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn projektnamen() {
        for gut in ["zstd", "python:requests", "gtk+", "lib.so-1_2", "openssl"] {
            assert!(projekt_gueltig(gut), "{gut}");
        }
        for schlecht in [
            "", "../x", "a/b", "Zstd", "a b", "..", "a..b", ".x", "-x", "a?b", "a%2f", "a#b",
        ] {
            assert!(!projekt_gueltig(schlecht), "{schlecht}");
        }
        assert!(!projekt_gueltig(&"a".repeat(101)));
        assert!(projekt_gueltig(&"a".repeat(100)));
    }
}
