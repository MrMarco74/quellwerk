//! CISA CSAF 2.0 aus `github.com/cisagov/CSAF` (Verzeichnisse
//! `csaf_files/<OT|IT|VA>/white/`): ICS-Advisories (`ICSA-…`), medizinische
//! ICS-Advisories (`ICSMA-…`) und Schwachstellen-Advisories (`VA-…`).
//!
//! - Änderungsliste ([`aenderungen`], `changes.csv` je Verzeichnis): ohne
//!   Kopfzeile, Pfad und Zeitstempel; im Verzeichnis OT in Anführungszeichen
//!   mit Mikrosekunden (`"2026/icsa-26-351-09.json","2026-12-18T00:00:00.000000Z"`),
//!   in IT ohne (`2026/va-26-352-01.json,2026-12-18T17:33:53Z`). Beides wird
//!   gelesen. Liefert keine Sätze, nur die Auswahl.
//! - Advisory ([`zerlegen`]): ein Satz, Schlüssel = `document.tracking.id` in
//!   Großbuchstaben (`ICSA-26-351-09`; Aktualisierungen wie `ICSA-16-287-07A`
//!   sind eigene Dokumente und damit eigene Sätze).
//!
//! **Inhalt reduziert** auf das, was Konsumenten brauchen: Kennung, Titel,
//! Zeiten, Link zur CISA-Seite, Hersteller und Produkte (Namen aus
//! `product_tree`), Sektoren, Hauptsitz und Einsatzgebiete (Notizen), die
//! Zusammenfassung, je Schwachstelle CVE, CWE und CVSS (v3 und v4, falls
//! vorhanden) sowie die höchsten Werte. **Nicht** im Satz: `acknowledgments`
//! (Namen von Personen), Empfehlungstexte und Rechtshinweise; das Original
//! liegt als Rohdatei vor.

use std::collections::BTreeSet;

use serde_json::{Map, Value, json};
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

use crate::{Ergebnis, Satz, Zerlegung, cve_id_gueltig, format, json as lesen, zeit};

const ZUSAMMENFASSUNG_MAX: usize = 2000;
const PRODUKTE_MAX: usize = 200;
const TEXT_MAX: usize = 300;

/// Eine Zeile der Änderungsliste.
#[derive(Debug, Clone, PartialEq)]
pub struct Eintrag {
    pub pfad: String,
    pub zeit: OffsetDateTime,
}

/// Prüft einen Dokumentpfad (`2026/icsa-26-351-09.json`,
/// `2016/icsa-16-287-07a.json`, `2026/icsma-26-351-02.json`,
/// `2026/va-26-352-01.json`). Er wird Teil der URL.
pub fn pfad_gueltig(pfad: &str) -> bool {
    pfad_nummer(pfad).is_some()
}

/// Nummer eines Dokumentpfads aus seinen Ziffern (`icsa-26-351-09` →
/// 2635109; Buchstaben-Zusätze zählen nicht). Dient der Teilung im
/// Erstbestand.
pub fn pfad_nummer(pfad: &str) -> Option<u64> {
    if pfad.len() > 64 {
        return None;
    }
    let (jahr, datei) = pfad.split_once('/')?;
    if jahr.len() != 4 || !jahr.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let name = datei.strip_suffix(".json")?;
    let (art, rest) = name.split_once('-')?;
    if !matches!(art, "icsa" | "icsma" | "va") {
        return None;
    }
    // JJ-TTT-NN, danach optional ein Buchstabe und/oder "-N".
    let teile: Vec<&str> = rest.split('-').collect();
    if !(3..=4).contains(&teile.len()) {
        return None;
    }
    let ziffern = |t: &str, n: usize| t.len() == n && t.bytes().all(|b| b.is_ascii_digit());
    let nr = teile[2]
        .strip_suffix(|c: char| c.is_ascii_lowercase())
        .unwrap_or(teile[2]);
    if !ziffern(teile[0], 2) || !ziffern(teile[1], 3) || !ziffern(nr, 2) {
        return None;
    }
    if let Some(zusatz) = teile.get(3)
        && (zusatz.is_empty() || zusatz.len() > 3 || !zusatz.bytes().all(|b| b.is_ascii_digit()))
    {
        return None;
    }
    format!("{}{}{}", teile[0], teile[1], nr).parse().ok()
}

/// Zerlegt eine `changes.csv`. Zeilen, die nicht passen, werden übersprungen
/// (und gezählt); ohne eine gültige Zeile ist die Liste ein Fehler.
pub fn aenderungen(bytes: &[u8]) -> Ergebnis<(Vec<Eintrag>, usize)> {
    let text = std::str::from_utf8(bytes).map_err(|e| format(format!("changes.csv: {e}")))?;
    let mut eintraege = Vec::new();
    let mut falsch = 0usize;
    for zeile in text.lines() {
        let zeile = zeile.trim();
        if zeile.is_empty() {
            continue;
        }
        let mut spalten = zeile.split(',').map(|s| s.trim().trim_matches('"'));
        let (Some(pfad), Some(zeitpunkt), None) = (spalten.next(), spalten.next(), spalten.next())
        else {
            falsch += 1;
            continue;
        };
        match (pfad_gueltig(pfad), zeit::zeitpunkt(zeitpunkt)) {
            (true, Ok(zeit)) => eintraege.push(Eintrag {
                pfad: pfad.to_owned(),
                zeit,
            }),
            _ => falsch += 1,
        }
    }
    if eintraege.is_empty() {
        return Err(format(format!(
            "changes.csv: keine gültige Zeile ({falsch} unbrauchbar)"
        )));
    }
    Ok((eintraege, falsch))
}

/// Prüft eine Advisory-Kennung (`ICSA-26-351-09`, `ICSMA-…`, `VA-…`).
pub fn id_gueltig(id: &str) -> bool {
    let klein = id.to_ascii_lowercase();
    id.is_ascii() && pfad_gueltig(&format!("2000/{klein}.json"))
}

fn text(v: &Value) -> Option<&str> {
    v.as_str().map(str::trim).filter(|t| !t.is_empty())
}

fn kuerzen(t: &str, max: usize) -> String {
    match t.char_indices().nth(max) {
        Some((i, _)) => format!("{}…", &t[..i]),
        None => t.to_owned(),
    }
}

fn zeit_feld(v: &Value) -> Option<OffsetDateTime> {
    text(v).and_then(|t| zeit::zeitpunkt(t).ok())
}

fn zeit_text(t: Option<OffsetDateTime>) -> Value {
    t.and_then(|t| t.to_offset(time::UtcOffset::UTC).format(&Rfc3339).ok())
        .map_or(Value::Null, Value::String)
}

/// Hersteller und Produkte aus `product_tree.branches` (Kategorien `vendor`
/// und `product_name`; Versionen bleiben im Original).
fn produkte(baum: &Value, hersteller: &mut BTreeSet<String>, liste: &mut Vec<Value>) {
    fn gehen(
        zweige: &Value,
        herst: Option<&str>,
        hersteller: &mut BTreeSet<String>,
        liste: &mut Vec<Value>,
    ) {
        for z in zweige.as_array().into_iter().flatten() {
            let name = text(&z["name"]).map(|n| kuerzen(n, TEXT_MAX));
            let mut h = herst.map(str::to_owned);
            match (z["category"].as_str(), &name) {
                (Some("vendor"), Some(n)) => {
                    hersteller.insert(n.clone());
                    h = Some(n.clone());
                }
                (Some("product_name"), Some(n)) => {
                    let eintrag = json!({ "hersteller": h, "produkt": n });
                    if liste.len() < PRODUKTE_MAX && !liste.contains(&eintrag) {
                        liste.push(eintrag);
                    }
                }
                _ => {}
            }
            gehen(&z["branches"], h.as_deref(), hersteller, liste);
        }
    }
    gehen(&baum["branches"], None, hersteller, liste);
}

fn cvss(s: &Value) -> Option<Value> {
    let score = s["baseScore"].as_f64()?;
    Some(json!({
        "score": score,
        "schwere": text(&s["baseSeverity"]),
        "vektor": text(&s["vectorString"]),
    }))
}

fn hoechster(alt: Option<f64>, neu: Option<f64>) -> Option<f64> {
    match (alt, neu) {
        (Some(a), Some(n)) => Some(a.max(n)),
        (a, n) => a.or(n),
    }
}

/// Zerlegt ein CSAF-Dokument zu einem Satz.
pub fn zerlegen(bytes: &[u8]) -> Ergebnis<Zerlegung> {
    let wert = lesen(bytes)?;
    let doc = &wert["document"];
    let tracking = &doc["tracking"];
    let id = text(&tracking["id"])
        .map(str::to_ascii_uppercase)
        .filter(|i| id_gueltig(i))
        .ok_or_else(|| format(format!("CISA CSAF: ungültige Kennung {}", tracking["id"])))?;
    let veroeffentlicht = zeit_feld(&tracking["initial_release_date"]);
    let aktualisiert = zeit_feld(&tracking["current_release_date"]);

    let notiz = |titel: &str| {
        doc["notes"]
            .as_array()
            .into_iter()
            .flatten()
            .find(|n| {
                n["title"]
                    .as_str()
                    .is_some_and(|t| t.eq_ignore_ascii_case(titel))
            })
            .and_then(|n| text(&n["text"]))
            .map(str::to_owned)
    };
    let sektoren: Vec<String> = notiz("Critical infrastructure sectors")
        .map(|t| {
            t.split(',')
                .map(|s| kuerzen(s.trim(), TEXT_MAX))
                .filter(|s| !s.is_empty())
                .collect()
        })
        .unwrap_or_default();
    let hauptsitz = notiz("Company headquarters location").map(|t| kuerzen(&t, TEXT_MAX));
    let einsatz = notiz("Countries/areas deployed").map(|t| kuerzen(&t, TEXT_MAX));
    let zusammenfassung = doc["notes"]
        .as_array()
        .into_iter()
        .flatten()
        .find(|n| n["category"] == "summary")
        .and_then(|n| text(&n["text"]))
        .map(|t| kuerzen(t, ZUSAMMENFASSUNG_MAX));

    // Link zur CISA-Seite (nicht die Rohdatei auf GitHub).
    let link = doc["references"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|r| text(&r["url"]))
        .find(|u| u.starts_with("https://www.cisa.gov/"))
        .map(str::to_owned);

    let mut hersteller = BTreeSet::new();
    let mut produktliste = Vec::new();
    produkte(&wert["product_tree"], &mut hersteller, &mut produktliste);

    let mut cves = BTreeSet::new();
    let mut schwachstellen = Vec::new();
    let (mut max_v3, mut max_v4) = (None, None);
    for v in wert["vulnerabilities"].as_array().into_iter().flatten() {
        let cve = text(&v["cve"])
            .map(str::to_ascii_uppercase)
            .filter(|c| cve_id_gueltig(c));
        if let Some(c) = &cve {
            cves.insert(c.clone());
        }
        let (mut v3, mut v4) = (None, None);
        for s in v["scores"].as_array().into_iter().flatten() {
            if v3.is_none() {
                v3 = cvss(&s["cvss_v3"]);
            }
            if v4.is_none() {
                v4 = cvss(&s["cvss_v4"]);
            }
        }
        let score = |c: &Option<Value>| c.as_ref().and_then(|c| c["score"].as_f64());
        max_v3 = hoechster(max_v3, score(&v3));
        max_v4 = hoechster(max_v4, score(&v4));
        let mut e = Map::new();
        e.insert("cve".into(), json!(cve));
        e.insert("cwe".into(), json!(text(&v["cwe"]["id"])));
        e.insert(
            "cwe_name".into(),
            json!(text(&v["cwe"]["name"]).map(|t| kuerzen(t, TEXT_MAX))),
        );
        e.insert("cvss_v3".into(), v3.unwrap_or(Value::Null));
        e.insert("cvss_v4".into(), v4.unwrap_or(Value::Null));
        schwachstellen.push(Value::Object(e));
    }

    let art = id
        .split('-')
        .next()
        .unwrap_or_default()
        .to_ascii_lowercase();
    let inhalt = json!({
        "id": id,
        "art": art,
        "titel": text(&doc["title"]).map(|t| kuerzen(t, TEXT_MAX)),
        "version": text(&tracking["version"]),
        "status": text(&tracking["status"]),
        "veroeffentlicht": zeit_text(veroeffentlicht),
        "aktualisiert": zeit_text(aktualisiert),
        "link": link,
        "hersteller": hersteller,
        "produkte": produktliste,
        "sektoren": sektoren,
        "hauptsitz": hauptsitz,
        "einsatz": einsatz,
        "zusammenfassung": zusammenfassung,
        "schweregrad": text(&doc["aggregate_severity"]["text"]),
        "cves": cves,
        "schwachstellen": schwachstellen,
        "cvss_v3_max": max_v3,
        "cvss_v4_max": max_v4,
    });
    Ok(Zerlegung {
        saetze: vec![Satz {
            schluessel: id,
            quellzeit: aktualisiert.or(veroeffentlicht),
            inhalt,
        }],
        warnungen: Vec::new(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pfade() {
        for gut in [
            "2026/icsa-26-351-09.json",
            "2016/icsa-16-287-07a.json",
            "2026/icsma-26-351-02.json",
            "2026/va-26-352-01.json",
            "2019/icsa-19-099-01-2.json",
        ] {
            assert!(pfad_gueltig(gut), "{gut}");
        }
        assert_eq!(pfad_nummer("2026/icsa-26-351-09.json"), Some(2635109));
        for schlecht in [
            "",
            "icsa-26-351-09.json",
            "2026/icsa-26-351-09",
            "2026/rhsa-2026_1234.json",
            "2026/../icsa-26-351-09.json",
            "2026/icsa-26-351-09.json?x",
            "26/icsa-26-351-09.json",
            "2026/icsa-26-35-09.json",
            "2026/icsa-26-351-9.json",
            "2026/ICSA-26-351-09.json",
            "2026/icsa-26-351-09ab.json",
            "2026/icsa-26-351-09-.json",
            "2026/icsa-26-351-09-1-2.json",
            "2026/x/icsa-26-351-09.json",
        ] {
            assert!(!pfad_gueltig(schlecht), "{schlecht}");
        }
        assert!(id_gueltig("ICSA-16-287-07A"));
        assert!(!id_gueltig("ICSA-16-287"));
        assert!(!id_gueltig("../ICSA-16-287-07"));
    }
}
