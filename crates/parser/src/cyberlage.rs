//! Erstbestand aus Cyberlage (S1-M8): Dateien des Werkzeugs in Rohsätze und
//! Bewertungen zerlegen. Reine Funktionen, Bytes rein, Datensätze raus.
//!
//! - Veröffentlichungsdaten (`cache/cve_published.json`, Seed): Objekt
//!   `{"CVE-…": "JJJJ-MM-TT" | null}`; `null` heißt, CVE.org lieferte kein
//!   `datePublished`. Rohsätze der Quelle CVE.org, Schlüssel = CVE-ID.
//! - NVD-Quartalszahlen (`cache/cve_published_quartale.json`): Objekt
//!   `{"JJJJ-Qn": Anzahl}`. Rohsätze der Quelle NVD mit demselben Schlüssel und
//!   Inhalt wie die Zählabfrage des NVD-Abrufers (`quartal:JJJJ-Qn`).
//! - Wochenarchiv `kw/JJJJ-WW/mapdata.json`: Ergebnis einer Woche, wird eine
//!   Bewertung (Gegenstand `JJJJ-Www`).
//!
//! Jeder Importsatz trägt die Marke `quellwerk_import` (Werkzeug und Stand).
//! Damit unterscheidet er sich immer vom Inhalt eines echten Abrufs: der
//! nächste Abruf legt eine neue Version an, der Import bleibt in der Historie.

use serde_json::{Map, Value, json as j};
use time::{Date, Month, OffsetDateTime};

use crate::{Ergebnis, Satz, cve_id_gueltig, format, json, zeit};

/// Feldname der Importmarke im Inhalt.
pub const MARKE: &str = "quellwerk_import";
/// Werkzeugname in Marke und Bewertung.
pub const WERKZEUG: &str = "cyberlage";

/// Importmarke für einen Stand (Datum `JJJJ-MM-TT`).
pub fn marke(stand: &str) -> Value {
    j!({ "werkzeug": WERKZEUG, "stand": stand })
}

/// Lesbare Herkunft eines Imports.
pub fn herkunft(stand: &str) -> String {
    format!("Import aus Cyberlage, Stand {stand}")
}

/// Eine Datei mit Veröffentlichungsdaten, zerlegt.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Veroeffentlicht {
    /// Gültige Einträge in Dateireihenfolge: CVE-ID und Datum (oder keins).
    pub eintraege: Vec<(String, Option<String>)>,
    /// Einträge in der Datei insgesamt.
    pub gesamt: usize,
    /// Davon ohne Datum (`null`).
    pub ohne_datum: usize,
    /// Verworfen: ungültige CVE-ID oder kein Datum `JJJJ-MM-TT`.
    pub ungueltig: Vec<String>,
}

/// Zerlegt `cve_published.json` bzw. den Seed.
pub fn veroeffentlicht(bytes: &[u8]) -> Ergebnis<Veroeffentlicht> {
    let wurzel = json(bytes)?;
    let obj = wurzel
        .as_object()
        .ok_or_else(|| format("Veröffentlichungsdaten: kein JSON-Objekt"))?;
    let mut v = Veroeffentlicht {
        gesamt: obj.len(),
        ..Default::default()
    };
    for (cve, datum) in obj {
        if !cve_id_gueltig(cve) {
            v.ungueltig.push(cve.clone());
            continue;
        }
        match datum {
            Value::Null => {
                v.ohne_datum += 1;
                v.eintraege.push((cve.clone(), None));
            }
            Value::String(d) if zeit::datum(d).is_ok() => {
                v.eintraege.push((cve.clone(), Some(d.clone())));
            }
            _ => v.ungueltig.push(cve.clone()),
        }
    }
    Ok(v)
}

/// Rohsatz CVE.org aus einem Eintrag. Der Inhalt folgt dem Pfad eines echten
/// CVE-Datensatzes (`cveMetadata.datePublished`), behauptet aber keinen
/// vollständigen Datensatz (kein `dataType`). Quellzeit ist das Datum (00:00 UTC).
pub fn cve_satz(cve: &str, datum: Option<&str>, stand: &str) -> Ergebnis<Satz> {
    let mut meta = Map::new();
    meta.insert("cveId".into(), Value::from(cve));
    let quellzeit = match datum {
        Some(d) => {
            meta.insert("datePublished".into(), Value::from(d));
            Some(zeit::datum(d)?.midnight().assume_utc())
        }
        None => None,
    };
    Ok(Satz {
        schluessel: cve.to_owned(),
        quellzeit,
        inhalt: j!({ "cveMetadata": meta, MARKE: marke(stand) }),
    })
}

/// NVD-Quartalszahlen, zerlegt.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Quartale {
    /// Gültige Einträge: Quartal `JJJJ-Qn` und Anzahl.
    pub eintraege: Vec<(String, u64)>,
    pub gesamt: usize,
    pub ungueltig: Vec<String>,
}

/// Zerlegt den NVD-Quartalszahlen-Cache.
pub fn quartale(bytes: &[u8]) -> Ergebnis<Quartale> {
    let wurzel = json(bytes)?;
    let obj = wurzel
        .as_object()
        .ok_or_else(|| format("NVD-Quartalszahlen: kein JSON-Objekt"))?;
    let mut q = Quartale {
        gesamt: obj.len(),
        ..Default::default()
    };
    for (name, zahl) in obj {
        match (quartal(name), zahl.as_u64()) {
            (Some(_), Some(n)) => q.eintraege.push((name.clone(), n)),
            _ => q.ungueltig.push(name.clone()),
        }
    }
    Ok(q)
}

/// Quartal `JJJJ-Qn` als (Beginn, Ende).
pub fn quartal(text: &str) -> Option<(Date, Date)> {
    let (jahr, q) = text.split_once("-Q")?;
    if jahr.len() != 4 {
        return None;
    }
    let jahr: i32 = jahr.parse().ok()?;
    let q: u8 = q.parse().ok().filter(|q| (1..=4).contains(q))?;
    let beginn = Date::from_calendar_date(jahr, Month::try_from(q * 3 - 2).ok()?, 1).ok()?;
    let ende_monat = Month::try_from(q * 3).ok()?;
    let ende = Date::from_calendar_date(jahr, ende_monat, ende_monat.length(jahr)).ok()?;
    Some((beginn, ende))
}

/// Rohsatz NVD für ein Quartal: Schlüssel und Inhalt wie
/// [`crate::nvd::zahl`] (`quartal:JJJJ-Qn`, `von`, `bis`, `totalResults`),
/// Quellzeit der Quartalsbeginn.
pub fn quartal_satz(name: &str, anzahl: u64, stand: &str) -> Ergebnis<Satz> {
    let (von, bis) =
        quartal(name).ok_or_else(|| format(format!("kein Quartal JJJJ-Qn: '{name}'")))?;
    Ok(Satz {
        schluessel: format!("quartal:{name}"),
        quellzeit: Some(von.midnight().assume_utc()),
        inhalt: j!({
            "von": von.to_string(),
            "bis": bis.to_string(),
            "totalResults": anzahl,
            MARKE: marke(stand),
        }),
    })
}

/// Ergebnis einer Woche aus dem Archiv.
#[derive(Debug, Clone, PartialEq)]
pub struct Woche {
    /// z. B. `2026-W50`.
    pub gegenstand: String,
    /// Zeitpunkt der Bewertung: `summary.stand`, sonst Ende des Fensters.
    pub zeitpunkt: OffsetDateTime,
    /// Grundlage: die Woche (Fenster) als Liste mit einem Eintrag.
    pub grundlage: Value,
    /// `mapdata.json` unverändert.
    pub inhalt: Value,
}

/// Wochenname aus dem Verzeichnisnamen `JJJJ-WW` (z. B. `2026-50` → `2026-W50`).
pub fn wochenname(verzeichnis: &str) -> Option<String> {
    let (jahr, kw) = verzeichnis.split_once('-')?;
    let gueltig = jahr.len() == 4
        && jahr.bytes().all(|b| b.is_ascii_digit())
        && kw.len() == 2
        && kw.bytes().all(|b| b.is_ascii_digit())
        && (1..=53).contains(&kw.parse::<u8>().ok()?);
    gueltig.then(|| format!("{jahr}-W{kw}"))
}

/// Zerlegt `kw/<verzeichnis>/mapdata.json` zu einer Bewertung.
pub fn woche(verzeichnis: &str, mapdata: &[u8]) -> Ergebnis<Woche> {
    let gegenstand = wochenname(verzeichnis).ok_or_else(|| {
        format(format!(
            "Wochenarchiv: kein Verzeichnis JJJJ-WW: '{verzeichnis}'"
        ))
    })?;
    let inhalt = json(mapdata)?;
    let summary = inhalt
        .get("summary")
        .and_then(Value::as_object)
        .ok_or_else(|| format(format!("Wochenarchiv {verzeichnis}: 'summary' fehlt")))?;
    let feld = |name: &str| summary.get(name).and_then(Value::as_str);
    let zeitpunkt = match (feld("stand"), feld("fenster_bis")) {
        (Some(s), _) => zeit::zeitpunkt(s)?,
        // Ohne Stand: Ende des letzten Fenstertags.
        (None, Some(bis)) => (zeit::datum(bis)? + time::Duration::DAY)
            .midnight()
            .assume_utc(),
        (None, None) => {
            return Err(format(format!(
                "Wochenarchiv {verzeichnis}: weder 'stand' noch 'fenster_bis'"
            )));
        }
    };
    let grundlage = j!([{
        "quelle": "cyberlage_woche",
        "schluessel": gegenstand,
        "fenster_von": feld("fenster_von"),
        "fenster_bis": feld("fenster_bis"),
    }]);
    Ok(Woche {
        gegenstand,
        zeitpunkt,
        grundlage,
        inhalt,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use time::macros::{date, datetime};

    #[test]
    fn veroeffentlicht_mit_null_und_ungueltigen() {
        let v = veroeffentlicht(
            br#"{"CVE-2024-3400":"2024-04-12","CVE-2021-44228":null,
                 "kaputt":"2024-01-01","CVE-2023-4966":"gestern","CVE-2023-0669":5}"#,
        )
        .unwrap();
        assert_eq!(v.gesamt, 5);
        assert_eq!(v.ohne_datum, 1);
        assert_eq!(v.eintraege.len(), 2);
        assert_eq!(v.ungueltig.len(), 3);
        assert!(veroeffentlicht(b"[]").is_err());
        assert!(veroeffentlicht(b"{").is_err());
    }

    #[test]
    fn cve_satz_mit_marke() {
        let s = cve_satz("CVE-2024-3400", Some("2024-04-12"), "2026-12-12").unwrap();
        assert_eq!(s.schluessel, "CVE-2024-3400");
        assert_eq!(s.quellzeit, Some(datetime!(2024-04-12 0:00 UTC)));
        assert_eq!(s.inhalt["cveMetadata"]["datePublished"], "2024-04-12");
        assert_eq!(s.inhalt[MARKE]["stand"], "2026-12-12");
        let ohne = cve_satz("CVE-2021-44228", None, "2026-12-12").unwrap();
        assert_eq!(ohne.quellzeit, None);
        assert!(ohne.inhalt["cveMetadata"].get("datePublished").is_none());
    }

    #[test]
    fn quartale_wie_nvd_abrufer() {
        let q = quartale(br#"{"2025-Q1":10234,"2025-Q5":1,"2025-Q2":"x"}"#).unwrap();
        assert_eq!(q.gesamt, 3);
        assert_eq!(q.eintraege, vec![("2025-Q1".to_owned(), 10234)]);
        let s = quartal_satz("2025-Q1", 10234, "2026-12-12").unwrap();
        assert_eq!(s.schluessel, "quartal:2025-Q1");
        assert_eq!(s.quellzeit, Some(datetime!(2025-01-01 0:00 UTC)));
        // Gleiche Felder wie die Zählabfrage (parser::nvd::zahl), plus Marke.
        let echt = crate::nvd::zahl(
            br#"{"resultsPerPage":1,"startIndex":0,"totalResults":10234,"format":"NVD_CVE","version":"2.0","timestamp":"2026-12-14T00:00:00.000","vulnerabilities":[]}"#,
            "quartal:2025-Q1",
            date!(2025 - 01 - 01),
            date!(2025 - 03 - 31),
        )
        .unwrap();
        assert_eq!(echt.schluessel, s.schluessel);
        assert_eq!(echt.quellzeit, s.quellzeit);
        let mut ohne_marke = s.inhalt.clone();
        ohne_marke.as_object_mut().unwrap().remove(MARKE);
        assert_eq!(ohne_marke, echt.inhalt);
        assert_ne!(s.inhalt, echt.inhalt);
    }

    #[test]
    fn woche_aus_archiv() {
        assert_eq!(wochenname("2026-50").as_deref(), Some("2026-W50"));
        for falsch in ["2026-5", "2026-54", "26-50", "2026_50", "abcd-ef"] {
            assert_eq!(wochenname(falsch), None, "{falsch}");
        }
        let w = woche(
            "2026-49",
            br#"{"summary":{"stand":"2026-12-05T17:30:00+00:00","fenster_von":"2026-11-29T00:00:00+00:00","fenster_bis":"2026-12-05"}}"#,
        )
        .unwrap();
        assert_eq!(w.gegenstand, "2026-W49");
        assert_eq!(w.zeitpunkt, datetime!(2026-12-05 17:30 UTC));
        assert_eq!(w.grundlage[0]["fenster_bis"], "2026-12-05");
        let ohne_stand = woche("2026-49", br#"{"summary":{"fenster_bis":"2026-12-05"}}"#).unwrap();
        assert_eq!(ohne_stand.zeitpunkt, datetime!(2026-12-06 0:00 UTC));
        assert!(woche("2026-49", br#"{"summary":{}}"#).is_err());
        assert!(woche("2026-49", br#"{}"#).is_err());
        assert!(woche("kw", br#"{"summary":{"stand":"2026-12-05"}}"#).is_err());
    }
}
