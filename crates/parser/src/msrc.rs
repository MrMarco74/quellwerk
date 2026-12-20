//! MSRC CVRF-API v3.0 (`https://api.msrc.microsoft.com/cvrf/v3.0`).
//!
//! - Übersicht ([`uebersicht`], `/updates`): alle Monatsdokumente mit `ID`
//!   (z. B. `2026-Nov`, auch Sonderdokumente wie `Dec-2026` für vorgezogene
//!   Updates), `InitialReleaseDate` und `CurrentReleaseDate`. Liefert keine
//!   Sätze, nur die Auswahl der Dokumente.
//! - Monatsdokument ([`zerlegen`], `/cvrf/{ID}`): ein Satz je CVE in
//!   `Vulnerability`, Schlüssel = CVE-ID. Quellzeit ist die jüngste Revision der
//!   CVE (`RevisionHistory[].Date`, ohne Versatz = UTC; das Platzhalterdatum
//!   `0001-01-01` zählt nicht), ohne brauchbare Revision `InitialReleaseDate`
//!   des Dokuments. Einträge, die keine CVE sind (Advisories `ADV…`), werden
//!   übersprungen und als Warnung genannt.
//!
//! Inhalt je CVE: die CVRF-Felder `CVE`, `Title`, `Notes`, `Threats`,
//! `CVSSScoreSets`, `Remediations`, `Acknowledgments`, `CWE`,
//! `ProductStatuses`, `RevisionHistory` unverändert (Namen wie bei MSRC), dazu
//! - `Produkte`: ProductID → Produktname für alle in der CVE genannten IDs
//!   (aus `ProductTree.FullProductName`, sonst aus dem `Branch`-Baum),
//! - `KB`: Nummern der Updates (`Remediations` Typ 2 mit rein numerischer
//!   Beschreibung), sortiert und ohne Doppelte,
//! - `ausgenutzt`, `oeffentlich_bekannt`: aus dem Threat Typ 1
//!   (`Publicly Disclosed:…;Exploited:…`), `null` wenn nicht angegeben,
//! - `schweregrad`: höchster Threat Typ 3 (Critical > Important > Moderate > Low),
//! - `dokument`: ID des Monatsdokuments.
//!
//! Dokumentweite Angaben, die sich bei jeder Revision ändern (z. B.
//! `CurrentReleaseDate`, `Ordinal`), stehen bewusst nicht im Satz: sonst
//! entstünde bei jeder Revision eine neue Fassung aller CVEs des Monats.

use std::collections::{BTreeMap, BTreeSet};

use serde_json::{Map, Value, json as j};
use time::OffsetDateTime;

use crate::{Ergebnis, Satz, Zerlegung, cve_id_gueltig, format, json, text, zeit};

/// Ein Monatsdokument laut Übersicht.
#[derive(Debug, Clone, PartialEq)]
pub struct Dokument {
    pub id: String,
    pub erstmals: OffsetDateTime,
    pub aktuell: OffsetDateTime,
}

/// Prüft eine Dokument-ID (`2026-Nov`, `Dec-2026`): nur Buchstaben, Ziffern,
/// Bindestrich, höchstens 32 Zeichen. Sie wird Teil des Pfads.
pub fn dokument_id_gueltig(id: &str) -> bool {
    !id.is_empty() && id.len() <= 32 && id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
}

/// Zerlegt die Übersicht `/updates`.
pub fn uebersicht(bytes: &[u8]) -> Ergebnis<Vec<Dokument>> {
    let wurzel = json(bytes)?;
    let liste = wurzel
        .get("value")
        .and_then(Value::as_array)
        .ok_or_else(|| format("MSRC: Feld 'value' fehlt oder ist keine Liste"))?;
    if liste.is_empty() {
        return Err(format("MSRC: Übersicht 'value' ist leer"));
    }
    liste
        .iter()
        .enumerate()
        .map(|(i, e)| {
            let wo = format!("MSRC Übersicht Eintrag {i}");
            let id = text(e, "ID", &wo)?;
            if !dokument_id_gueltig(id) {
                return Err(format(format!("{wo}: ungültige ID '{id}'")));
            }
            Ok(Dokument {
                id: id.to_owned(),
                erstmals: zeit::zeitpunkt(text(e, "InitialReleaseDate", &wo)?)?,
                aktuell: zeit::zeitpunkt(text(e, "CurrentReleaseDate", &wo)?)?,
            })
        })
        .collect()
}

/// `{"Value": "..."}` als Text.
fn wert(v: &Value) -> Option<&str> {
    v.get("Value").and_then(Value::as_str)
}

/// Zeitpunkt ohne das CVRF-Platzhalterdatum `0001-01-01…`.
fn echte_zeit(v: Option<&Value>) -> Option<OffsetDateTime> {
    let t = v?.as_str()?;
    if t.starts_with("0001-") {
        return None;
    }
    zeit::zeitpunkt(t).ok()
}

/// ProductID → Name aus `FullProductName` und (nachrangig) dem `Branch`-Baum.
fn produktnamen(baum: &Value) -> BTreeMap<String, String> {
    fn zweige(knoten: &Value, namen: &mut BTreeMap<String, String>, tiefe: usize) {
        if tiefe > 16 {
            return;
        }
        let Some(liste) = knoten.as_array() else {
            return;
        };
        for k in liste {
            if let (Some(id), Some(name)) = (k.get("ProductID").and_then(Value::as_str), wert(k)) {
                namen
                    .entry(id.to_owned())
                    .or_insert_with(|| name.to_owned());
            }
            if let Some(items) = k.get("Items") {
                zweige(items, namen, tiefe + 1);
            }
        }
    }
    let mut namen = BTreeMap::new();
    if let Some(liste) = baum.get("FullProductName").and_then(Value::as_array) {
        for p in liste {
            if let (Some(id), Some(name)) = (p.get("ProductID").and_then(Value::as_str), wert(p)) {
                namen.insert(id.to_owned(), name.to_owned());
            }
        }
    }
    if let Some(b) = baum.get("Branch") {
        zweige(b, &mut namen, 0);
    }
    namen
}

/// Alle ProductIDs, die in einer Liste von Objekten (`ProductID: [...]`) stehen.
fn ids_in(liste: Option<&Value>, ids: &mut BTreeSet<String>) {
    for e in liste.and_then(Value::as_array).into_iter().flatten() {
        for id in e
            .get("ProductID")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            if let Some(id) = id.as_str() {
                ids.insert(id.to_owned());
            }
        }
    }
}

/// `Publicly Disclosed:No;Exploited:Yes;…` → (ausgenutzt, öffentlich bekannt).
pub fn ausnutzung(text: &str) -> (Option<bool>, Option<bool>) {
    let mut ausgenutzt = None;
    let mut bekannt = None;
    for teil in text.split(';') {
        let Some((k, v)) = teil.split_once(':') else {
            continue;
        };
        let ja = match v.trim() {
            "Yes" => Some(true),
            "No" => Some(false),
            _ => None,
        };
        match k.trim() {
            "Exploited" => ausgenutzt = ja,
            "Publicly Disclosed" => bekannt = ja,
            _ => {}
        }
    }
    (ausgenutzt, bekannt)
}

fn rang(schwere: &str) -> u8 {
    match schwere {
        "Critical" => 4,
        "Important" => 3,
        "Moderate" => 2,
        "Low" => 1,
        _ => 0,
    }
}

const UEBERNOMMEN: [&str; 10] = [
    "CVE",
    "Title",
    "Notes",
    "Threats",
    "CVSSScoreSets",
    "Remediations",
    "Acknowledgments",
    "CWE",
    "ProductStatuses",
    "RevisionHistory",
];

fn satz(
    v: &Value,
    cve: &str,
    dokument: &str,
    namen: &BTreeMap<String, String>,
    erstmals: Option<OffsetDateTime>,
) -> Satz {
    let mut inhalt = Map::new();
    for feld in UEBERNOMMEN {
        if let Some(w) = v.get(feld) {
            inhalt.insert(feld.to_owned(), w.clone());
        }
    }
    let mut ids = BTreeSet::new();
    for feld in [
        "ProductStatuses",
        "Threats",
        "CVSSScoreSets",
        "Remediations",
    ] {
        ids_in(v.get(feld), &mut ids);
    }
    let produkte: Map<String, Value> = ids
        .into_iter()
        .filter_map(|id| namen.get(&id).map(|n| (id, Value::String(n.clone()))))
        .collect();
    let mut kb = BTreeSet::new();
    for r in v
        .get("Remediations")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        if r.get("Type").and_then(Value::as_u64) == Some(2)
            && let Some(d) = r.get("Description").and_then(wert)
            && !d.is_empty()
            && d.bytes().all(|b| b.is_ascii_digit())
        {
            kb.insert(d.to_owned());
        }
    }
    let (mut ausgenutzt, mut bekannt) = (None, None);
    let mut schwere: Option<&str> = None;
    for t in v
        .get("Threats")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        let beschreibung = t.get("Description").and_then(wert).unwrap_or_default();
        match t.get("Type").and_then(Value::as_u64) {
            Some(1) => {
                let (a, b) = ausnutzung(beschreibung);
                // Je Produkt eine Angabe: "ja" irgendwo gilt für die CVE.
                ausgenutzt = ausgenutzt.max(a);
                bekannt = bekannt.max(b);
            }
            Some(3) if rang(beschreibung) > schwere.map_or(0, rang) => {
                schwere = Some(beschreibung);
            }
            _ => {}
        }
    }
    inhalt.insert("Produkte".into(), Value::Object(produkte));
    inhalt.insert("KB".into(), j!(kb));
    inhalt.insert("ausgenutzt".into(), j!(ausgenutzt));
    inhalt.insert("oeffentlich_bekannt".into(), j!(bekannt));
    inhalt.insert("schweregrad".into(), j!(schwere));
    inhalt.insert("dokument".into(), j!(dokument));

    let revision = v
        .get("RevisionHistory")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|r| echte_zeit(r.get("Date")))
        .max();
    Satz {
        schluessel: cve.to_owned(),
        quellzeit: revision.or(erstmals),
        inhalt: Value::Object(inhalt),
    }
}

/// Zerlegt ein Monatsdokument. Leerer Inhalt (Dokument noch nicht
/// veröffentlicht, 404) ergibt keine Sätze.
pub fn zerlegen(bytes: &[u8]) -> Ergebnis<Zerlegung> {
    let mut z = Zerlegung::default();
    if bytes.is_empty() {
        return Ok(z);
    }
    let wurzel = json(bytes)?;
    let verfolgung = wurzel
        .get("DocumentTracking")
        .ok_or_else(|| format("MSRC: 'DocumentTracking' fehlt"))?;
    let dokument = verfolgung
        .pointer("/Identification/ID/Value")
        .and_then(Value::as_str)
        .ok_or_else(|| format("MSRC: 'DocumentTracking.Identification.ID' fehlt"))?;
    let erstmals = echte_zeit(verfolgung.get("InitialReleaseDate"));
    // Manche Sonderausgaben (z. B. 2017-May-B) enthalten nur Hinweise und
    // keine Schwachstellen: fehlendes Feld heißt keine Sätze, kein Fehler.
    let leer = Vec::new();
    let liste = match wurzel.get("Vulnerability") {
        None | Some(Value::Null) => &leer,
        Some(v) => v
            .as_array()
            .ok_or_else(|| format("MSRC: 'Vulnerability' ist keine Liste"))?,
    };
    let namen = produktnamen(wurzel.get("ProductTree").unwrap_or(&Value::Null));
    let wo = format!("MSRC {dokument}");
    let mut uebersprungen = 0;
    for (i, v) in liste.iter().enumerate() {
        let Some(cve) = v.get("CVE").and_then(Value::as_str) else {
            z.warnen(
                &mut uebersprungen,
                format!("{wo} Eintrag {i}: Feld 'CVE' fehlt"),
            );
            continue;
        };
        if !cve_id_gueltig(cve) {
            z.warnen(
                &mut uebersprungen,
                format!("{wo} Eintrag {i}: '{cve}' ist keine CVE, übersprungen"),
            );
            continue;
        }
        z.saetze.push(satz(v, cve, dokument, &namen, erstmals));
    }
    z.abschliessen(&wo, uebersprungen);
    Ok(z)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ausnutzung_lesen() {
        assert_eq!(
            ausnutzung(
                "Publicly Disclosed:No;Exploited:Yes;Latest Software Release:Exploitation Detected"
            ),
            (Some(true), Some(false))
        );
        assert_eq!(ausnutzung("Exploited:N/A"), (None, None));
        assert_eq!(ausnutzung(""), (None, None));
    }

    #[test]
    fn dokument_ids() {
        for (id, ok) in [
            ("2026-Nov", true),
            ("Dec-2026", true),
            ("", false),
            ("../x", false),
            ("2026 Nov", false),
        ] {
            assert_eq!(dokument_id_gueltig(id), ok, "{id}");
        }
    }

    #[test]
    fn dokument_ohne_schwachstellen_ist_leer() {
        let doc = j!({
            "DocumentTitle": {"Value": "May 8 2017 Security Updates"},
            "DocumentTracking": {
                "Identification": {"ID": {"Value": "2017-May-B"}},
                "InitialReleaseDate": "2017-05-08T07:00:00Z"
            },
            "ProductTree": {}
        });
        let z = zerlegen(doc.to_string().as_bytes()).unwrap();
        assert!(z.saetze.is_empty());
        let falsch = j!({
            "DocumentTracking": {"Identification": {"ID": {"Value": "x"}}},
            "Vulnerability": {"CVE": "CVE-1"}
        });
        assert!(zerlegen(falsch.to_string().as_bytes()).is_err());
    }

    #[test]
    fn platzhalterdatum_zaehlt_nicht() {
        assert_eq!(echte_zeit(Some(&j!("0001-01-01T00:00:00"))), None);
        assert!(echte_zeit(Some(&j!("2026-12-10T08:00:00"))).is_some());
    }
}
