//! SSVC-Entscheidungstabellen von CERT/CC aus dem Objektregister
//! (`https://raw.githubusercontent.com/CERTCC/SSVC/main/data/json/ssvc_object_registry.json`).
//!
//! Das Register (Dezember 2026 rund 1,1 MB) enthält alle Entscheidungspunkte
//! und -tabellen des Projekts, je Namensraum (`ssvc`, `cisa`, `cvss`),
//! Schlüssel und Version: `types.DecisionTable.namespaces.<ns>.keys.<key>
//! .versions.<version>.obj`. Jede Tabelle nennt ihre Entscheidungspunkte
//! vollständig (Name, Definition, Werte mit Kurzschlüssel) und die Zuordnung
//! als Liste von Zeilen `{Punkt-ID: Wertschlüssel, …, Ergebnis-ID: Wertschlüssel}`.
//!
//! Ein Satz je Tabelle und Version, Schlüssel `<namespace>:<key>:<version>`
//! (etwa `cisa:DT_CO:2.0.3`, CISA Coordinator, oder `cisa:DT_BOD2604:1.0.0`,
//! BOD 26-04). Inhalt:
//! - `id` (= Schlüssel), `namespace`, `key`, `version`, `name`, `definition`,
//! - `datei`: Stamm der gleichnamigen CSV im Projekt (`data/csv/<ns>/<datei>.csv`,
//!   etwa `cisa_coordinator_2_0_3`), aus Name und Version abgeleitet,
//! - `ergebnis`: ID des Ergebnis-Entscheidungspunkts,
//! - `spalten`: IDs der Spalten in der Reihenfolge der CSV (Eingaben, zuletzt
//!   das Ergebnis), `kopf`: die Spaltenköpfe der CSV ohne `row`
//!   (`Exploitation v1.1.0`, bei fremdem Namensraum mit `(cisa)`),
//! - `zeilen`: je Zeile die Werte wie in der CSV (Wertnamen klein geschrieben,
//!   etwa `["active", "yes", "total", "high", "act"]`); damit ist die CSV
//!   ohne zweiten Abruf nachgebaut,
//! - `zuordnung`: die Zeilen wie im Register (Wertschlüssel je Punkt-ID),
//! - `entscheidungspunkte`: in Spaltenreihenfolge `{id, namespace, key,
//!   version, name, definition, werte: [{key, name, definition}]}`.
//!
//! Die Spaltenreihenfolge steckt nur in der Schlüsselreihenfolge der
//! Zuordnungszeilen (die Punktliste ist anders sortiert, bei BOD 26-04
//! geprüft); darum werden die Zeilen geordnet gelesen. Eine Tabelle, deren
//! Zeilen andere Spalten oder unbekannte Werte nennen, wird mit Warnung
//! übersprungen. Keine Tabelle ist ein Fehler. Das Feld `generatedAt` des
//! Registers ändert sich bei jeder Erzeugung und bleibt draußen.

use std::collections::BTreeMap;
use std::fmt;

use serde::de::{Deserializer, MapAccess, Visitor};
use serde::{Deserialize, de};
use serde_json::{Value, json};

use crate::{Ergebnis, ParseFehler, Satz, Zerlegung, format};

#[derive(Deserialize)]
struct Register {
    types: Typen,
}

#[derive(Deserialize)]
struct Typen {
    #[serde(rename = "DecisionTable")]
    tabellen: Option<Gruppe>,
}

#[derive(Deserialize)]
struct Gruppe {
    #[serde(default)]
    namespaces: BTreeMap<String, Namensraum>,
}

#[derive(Deserialize)]
struct Namensraum {
    #[serde(default)]
    keys: BTreeMap<String, Kennung>,
}

#[derive(Deserialize)]
struct Kennung {
    #[serde(default)]
    versions: BTreeMap<String, Fassung>,
}

#[derive(Deserialize)]
struct Fassung {
    obj: Tabelle,
}

#[derive(Deserialize)]
struct Tabelle {
    namespace: Option<String>,
    key: Option<String>,
    version: Option<String>,
    name: Option<String>,
    definition: Option<String>,
    #[serde(default)]
    decision_points: BTreeMap<String, Punkt>,
    outcome: Option<String>,
    #[serde(default)]
    mapping: Vec<Zeile>,
}

#[derive(Deserialize)]
struct Punkt {
    namespace: String,
    key: String,
    version: String,
    name: String,
    definition: Option<String>,
    #[serde(default)]
    values: Vec<Wert>,
}

#[derive(Deserialize)]
struct Wert {
    key: String,
    name: String,
    definition: Option<String>,
}

/// Zuordnungszeile mit erhaltener Schlüsselreihenfolge.
struct Zeile(Vec<(String, String)>);

impl<'de> Deserialize<'de> for Zeile {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct V;
        impl<'de> Visitor<'de> for V {
            type Value = Zeile;
            fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
                f.write_str("Objekt mit Text-Werten")
            }
            fn visit_map<A: MapAccess<'de>>(self, mut m: A) -> Result<Zeile, A::Error> {
                let mut v = Vec::new();
                while let Some((k, w)) = m.next_entry::<String, String>()? {
                    if v.iter().any(|(a, _): &(String, String)| *a == k) {
                        return Err(de::Error::custom(format!("Spalte {k} doppelt")));
                    }
                    v.push((k, w));
                }
                Ok(Zeile(v))
            }
        }
        d.deserialize_map(V)
    }
}

/// CSV-Dateistamm wie im Projekt: Name klein, Nicht-Alphanumerisches zu `_`,
/// dann die Version mit `_` statt Punkten (`CISA BOD 26-04` + `1.0.0` →
/// `cisa_bod_26_04_1_0_0`).
pub fn dateistamm(name: &str, version: &str) -> String {
    let mut s = String::new();
    for c in name.chars().chain(['_']).chain(version.chars()) {
        if c.is_ascii_alphanumeric() {
            s.push(c.to_ascii_lowercase());
        } else if !s.ends_with('_') {
            s.push('_');
        }
    }
    s.trim_matches('_').to_owned()
}

/// Spaltenkopf der CSV zu einem Entscheidungspunkt.
fn kopf(p: &Punkt) -> String {
    if p.namespace == "ssvc" {
        format!("{} v{}", p.name, p.version)
    } else {
        format!("{} v{} ({})", p.name, p.version, p.namespace)
    }
}

/// Zerlegt das Objektregister.
pub fn zerlegen(bytes: &[u8]) -> Ergebnis<Zerlegung> {
    let reg: Register =
        serde_json::from_slice(bytes).map_err(|e| ParseFehler::Json(e.to_string()))?;
    let gruppe = reg
        .types
        .tabellen
        .ok_or_else(|| format("SSVC: Register ohne DecisionTable"))?;
    let mut z = Zerlegung::default();
    let mut uebersprungen = 0usize;
    for (ns, nr) in gruppe.namespaces {
        for (key, kennung) in nr.keys {
            for (version, fassung) in kennung.versions {
                let id = format!("{ns}:{key}:{version}");
                match tabelle(&id, &ns, &key, &version, fassung.obj) {
                    Ok(satz) => z.saetze.push(satz),
                    Err(grund) => z.warnen(&mut uebersprungen, format!("SSVC: {id}: {grund}")),
                }
            }
        }
    }
    if z.saetze.is_empty() {
        return Err(format("SSVC: keine brauchbare Entscheidungstabelle"));
    }
    z.abschliessen("SSVC", uebersprungen);
    Ok(z)
}

fn tabelle(id: &str, ns: &str, key: &str, version: &str, t: Tabelle) -> Result<Satz, String> {
    // Die Angaben im Objekt müssen zum Ort im Register passen.
    for (feld, soll, ist) in [
        ("namespace", ns, &t.namespace),
        ("key", key, &t.key),
        ("version", version, &t.version),
    ] {
        if ist.as_deref() != Some(soll) {
            return Err(format!("{feld} {ist:?} passt nicht zum Register"));
        }
    }
    let name = t.name.filter(|n| !n.trim().is_empty()).ok_or("ohne Name")?;
    let ergebnis = t.outcome.ok_or("ohne outcome")?;
    let erste = t.mapping.first().ok_or("ohne Zeilen")?;
    let spalten: Vec<&str> = erste.0.iter().map(|(k, _)| k.as_str()).collect();
    if spalten.last() != Some(&ergebnis.as_str()) {
        return Err(format!("Ergebnis {ergebnis} ist nicht die letzte Spalte"));
    }
    let mut punkte = Vec::with_capacity(spalten.len());
    for s in &spalten {
        let p = t
            .decision_points
            .get(*s)
            .ok_or_else(|| format!("Spalte {s} ohne Entscheidungspunkt"))?;
        punkte.push(p);
    }
    let mut zeilen = Vec::with_capacity(t.mapping.len());
    let mut zuordnung = Vec::with_capacity(t.mapping.len());
    for (n, zeile) in t.mapping.iter().enumerate() {
        if zeile.0.len() != spalten.len() || zeile.0.iter().zip(&spalten).any(|((k, _), s)| k != s)
        {
            return Err(format!("Zeile {n} hat andere Spalten"));
        }
        let mut werte = Vec::with_capacity(spalten.len());
        let mut roh = serde_json::Map::new();
        for ((k, w), p) in zeile.0.iter().zip(&punkte) {
            let wert = p
                .values
                .iter()
                .find(|v| v.key == *w)
                .ok_or_else(|| format!("Zeile {n}: Wert {w} unbekannt für {k}"))?;
            werte.push(wert.name.to_lowercase());
            roh.insert(k.clone(), Value::String(w.clone()));
        }
        zeilen.push(werte);
        zuordnung.push(Value::Object(roh));
    }
    let entscheidungspunkte: Vec<Value> = spalten
        .iter()
        .zip(&punkte)
        .map(|(s, p)| {
            json!({
                "id": s,
                "namespace": p.namespace,
                "key": p.key,
                "version": p.version,
                "name": p.name,
                "definition": p.definition,
                "werte": p.values.iter().map(|v| json!({
                    "key": v.key,
                    "name": v.name,
                    "definition": v.definition,
                })).collect::<Vec<_>>(),
            })
        })
        .collect();
    Ok(Satz {
        schluessel: id.to_owned(),
        quellzeit: None,
        inhalt: json!({
            "id": id,
            "namespace": ns,
            "key": key,
            "version": version,
            "name": name,
            "definition": t.definition,
            "datei": dateistamm(&name, version),
            "ergebnis": ergebnis,
            "spalten": spalten,
            "kopf": punkte.iter().map(|p| kopf(p)).collect::<Vec<_>>(),
            "zeilen": zeilen,
            "zuordnung": zuordnung,
            "entscheidungspunkte": entscheidungspunkte,
        }),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dateistaemme_wie_im_projekt() {
        for (name, version, stamm) in [
            ("CISA Coordinator", "2.0.3", "cisa_coordinator_2_0_3"),
            ("CISA BOD 26-04", "1.0.0", "cisa_bod_26_04_1_0_0"),
            (
                "CVSS v4.0 Qualitative Severity Ratings",
                "4.0.0",
                "cvss_v4_0_qualitative_severity_ratings_4_0_0",
            ),
            (
                "Deployer Patch Application Priority",
                "1.0.0",
                "deployer_patch_application_priority_1_0_0",
            ),
        ] {
            assert_eq!(dateistamm(name, version), stamm);
        }
    }
}
