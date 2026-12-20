//! VMware-Advisories aus dem Broadcom-Support-Portal (Broadcom KB 408302):
//! `POST …/securityadvisory/getSecurityAdvisoryList`, Antwort JSON (als
//! `text/html` ausgeliefert).
//!
//! Eine Seite ist `{"success": true, "data": {"list": […], "pageInfo":
//! {"totalCount": N, …}}}`; jenseits des Bestands ist `list` leer (oder
//! `null`). Je Eintrag: `title`, `documentId` (`VCDSA39937`),
//! `notificationId`, `notificationUrl`, `affectedCve` (Text, Trenner
//! uneinheitlich, auch `See CVE list in advisory`), `severity`, `status`,
//! `alertType`, `published` (`17 December 2026`), `updated` (ohne Zeitzone, mit
//! oder ohne Sekunden und Bruchteile), `supportProducts` (von der Liste nach
//! 25 Zeichen mit `...` gekürzt, bei alten Einträgen `null`), `workAround`.
//!
//! Ein Satz je Advisory. Schlüssel = VMSA-Kennung aus dem Titel ohne Revision
//! (`VMSA-2026-0005.1: …` ergibt `VMSA-2026-0005`), sonst `documentId`
//! (fast alle Tanzu-Einträge haben keine VMSA-Kennung). Quellzeit = `updated`
//! (UTC angenommen). Einträge ohne Titel/`documentId` oder ohne lesbares
//! `updated` werden mit Warnung übersprungen.
//!
//! Inhalt: die Felder der Quelle unverändert (ohne das stets leere
//! `totalRecords`), dazu
//! - `id` (= Schlüssel), `vmsa` (Kennung wie im Titel, mit Revision, falls da),
//! - `segment` (vom Abrufer: `VC`, `VT`, `VA`, `VE`),
//! - `cves`: CVE-IDs aus `affectedCve` (sortiert, ohne Doppelte; leer bei
//!   "See CVE list in advisory"),
//! - `veroeffentlicht` (`JJJJ-MM-TT`, falls lesbar), `aktualisiert` (RFC 3339),
//! - `produkte_gekuerzt`: `true`, wenn `supportProducts` gekürzt ist (die
//!   vollständige Liste steht nur auf der Detailseite).

use std::collections::BTreeSet;

use serde_json::{Map, Value};
use time::format_description::well_known::Rfc3339;
use time::{Date, Month, OffsetDateTime};

use crate::{Ergebnis, Satz, Zerlegung, cves_im_text, format, json, zeit};

/// Kopf einer Seite: für das Blättern nötig.
#[derive(Debug, Clone, PartialEq)]
pub struct Seite {
    /// `pageInfo.totalCount`: Einträge im Segment.
    pub gesamt: u64,
    pub anzahl: usize,
    /// Ältestes `updated` der Seite (ohne lesbare Zeit `None`).
    pub aeltester: Option<OffsetDateTime>,
}

/// VMSA-Kennung im Titel: (`VMSA-JJJJ-NNNN`, Kennung wie geschrieben mit
/// Revision `.N`). Gesucht wird im ganzen Titel, Trenner danach sind
/// uneinheitlich (`VMSA-2026-0013 : …`, `VMSA-2010-0003:VMSA-2010-0003.1 …`).
pub fn vmsa_kennung(titel: &str) -> Option<(String, String)> {
    let mut rest = titel;
    while let Some(pos) = rest.find("VMSA-") {
        let ab = &rest[pos + 5..];
        let b = ab.as_bytes();
        let ziffern = |von: usize, n: usize| {
            b.len() >= von + n && b[von..von + n].iter().all(u8::is_ascii_digit)
        };
        if ziffern(0, 4) && b.get(4) == Some(&b'-') && ziffern(5, 4) && !ziffern(9, 1) {
            let basis = format!("VMSA-{}", &ab[..9]);
            let mut voll = basis.clone();
            if b.get(9) == Some(&b'.') {
                let rev: String = ab[10..].chars().take_while(char::is_ascii_digit).collect();
                if !rev.is_empty() {
                    voll = format!("{basis}.{rev}");
                }
            }
            return Some((basis, voll));
        }
        rest = ab;
    }
    None
}

/// Datum wie `17 December 2026` (englische Monatsnamen).
pub fn datum_englisch(text: &str) -> Option<Date> {
    let mut teile = text.split_whitespace();
    let tag: u8 = teile.next()?.parse().ok()?;
    let monat = match teile.next()?.to_ascii_lowercase().as_str() {
        "january" => Month::January,
        "february" => Month::February,
        "march" => Month::March,
        "april" => Month::April,
        "may" => Month::May,
        "june" => Month::June,
        "july" => Month::July,
        "august" => Month::August,
        "september" => Month::September,
        "october" => Month::October,
        "november" => Month::November,
        "december" => Month::December,
        _ => return None,
    };
    let jahr: i32 = teile.next()?.parse().ok()?;
    if teile.next().is_some() {
        return None;
    }
    Date::from_calendar_date(jahr, monat, tag).ok()
}

/// Prüft `success` und liefert `data`.
fn daten(wurzel: &Value) -> Ergebnis<&Value> {
    if wurzel.get("success").and_then(Value::as_bool) != Some(true) {
        return Err(format(format!(
            "Broadcom: Antwort ohne success=true: {}",
            wurzel.to_string().chars().take(200).collect::<String>()
        )));
    }
    wurzel
        .get("data")
        .filter(|d| d.is_object())
        .ok_or_else(|| format("Broadcom: Feld 'data' fehlt"))
}

fn liste(d: &Value) -> Ergebnis<&[Value]> {
    match d.get("list") {
        None | Some(Value::Null) => Ok(&[]),
        Some(Value::Array(a)) => Ok(a),
        Some(_) => Err(format("Broadcom: Feld 'list' ist keine Liste")),
    }
}

/// Kopf einer Seite (Gesamtzahl, Anzahl, ältester Eintrag).
pub fn seite(bytes: &[u8]) -> Ergebnis<Seite> {
    let wurzel = json(bytes)?;
    let d = daten(&wurzel)?;
    let gesamt = d
        .pointer("/pageInfo/totalCount")
        .and_then(Value::as_u64)
        .ok_or_else(|| format("Broadcom: Feld 'pageInfo.totalCount' fehlt"))?;
    let eintraege = liste(d)?;
    let aeltester = eintraege
        .iter()
        .filter_map(|e| e.get("updated").and_then(Value::as_str))
        .filter_map(|t| zeit::zeitpunkt(t).ok())
        .min();
    Ok(Seite {
        gesamt,
        anzahl: eintraege.len(),
        aeltester,
    })
}

fn satz(
    e: &Value,
    id: String,
    vmsa: Option<String>,
    segment: Option<&str>,
    zeit: OffsetDateTime,
) -> Satz {
    let mut inhalt = Map::new();
    if let Some(o) = e.as_object() {
        for (k, v) in o {
            if k != "totalRecords" {
                inhalt.insert(k.clone(), v.clone());
            }
        }
    }
    inhalt.insert("id".into(), Value::from(id.as_str()));
    if let Some(v) = vmsa {
        inhalt.insert("vmsa".into(), Value::from(v));
    }
    if let Some(s) = segment {
        inhalt.insert("segment".into(), Value::from(s));
    }
    let cves = e
        .get("affectedCve")
        .and_then(Value::as_str)
        .map(cves_im_text)
        .unwrap_or_default();
    inhalt.insert(
        "cves".into(),
        Value::Array(cves.into_iter().map(Value::from).collect()),
    );
    if let Some(d) = e
        .get("published")
        .and_then(Value::as_str)
        .and_then(datum_englisch)
    {
        inhalt.insert("veroeffentlicht".into(), Value::from(d.to_string()));
    }
    inhalt.insert(
        "aktualisiert".into(),
        Value::from(zeit.format(&Rfc3339).expect("formatierbar")),
    );
    let gekuerzt = e
        .get("supportProducts")
        .and_then(Value::as_str)
        .is_some_and(|p| p.ends_with("..."));
    inhalt.insert("produkte_gekuerzt".into(), Value::from(gekuerzt));
    Satz {
        schluessel: id,
        quellzeit: Some(zeit),
        inhalt: Value::Object(inhalt),
    }
}

/// Zerlegt eine Seite in Sätze je Advisory; `segment` kommt vom Abrufer (die
/// Antwort nennt es nicht). Eine leere Seite ergibt keine Sätze.
pub fn zerlegen(bytes: &[u8], segment: Option<&str>) -> Ergebnis<Zerlegung> {
    let wurzel = json(bytes)?;
    let d = daten(&wurzel)?;
    let eintraege = liste(d)?;
    let wo = "Broadcom";
    let mut z = Zerlegung::default();
    let mut uebersprungen = 0;
    let mut gesehen = BTreeSet::new();
    for (i, e) in eintraege.iter().enumerate() {
        let titel = e.get("title").and_then(Value::as_str).unwrap_or_default();
        let dokument = e
            .get("documentId")
            .and_then(Value::as_str)
            .filter(|d| !d.is_empty() && d.len() <= 40);
        let Some(dokument) = dokument else {
            z.warnen(
                &mut uebersprungen,
                format!("{wo} Eintrag {i}: Feld 'documentId' fehlt"),
            );
            continue;
        };
        let (id, vmsa) = match vmsa_kennung(titel) {
            Some((basis, voll)) => (basis, Some(voll)),
            None => (dokument.to_owned(), None),
        };
        let zeit = match e
            .get("updated")
            .and_then(Value::as_str)
            .map(zeit::zeitpunkt)
        {
            Some(Ok(t)) => t,
            _ => {
                z.warnen(
                    &mut uebersprungen,
                    format!("{wo} {id} ({dokument}): 'updated' fehlt oder ist unlesbar"),
                );
                continue;
            }
        };
        if !gesehen.insert(id.clone()) {
            // Die Ablage behält bei doppelten Schlüsseln eines Abrufs den letzten.
            z.warnungen.push(format!(
                "{wo} {id}: Kennung doppelt auf der Seite ({dokument})"
            ));
        }
        z.saetze.push(satz(e, id, vmsa, segment, zeit));
    }
    z.abschliessen(wo, uebersprungen);
    Ok(z)
}

#[cfg(test)]
mod tests {
    use super::*;
    use time::macros::date;

    #[test]
    fn vmsa_kennungen() {
        let k = |t: &str| vmsa_kennung(t);
        assert_eq!(
            k("VMSA-2026-0013 : Kubernetes'"),
            Some(("VMSA-2026-0013".into(), "VMSA-2026-0013".into()))
        );
        assert_eq!(
            k("VMSA-2026-0005.1: VMware Avi"),
            Some(("VMSA-2026-0005".into(), "VMSA-2026-0005.1".into()))
        );
        assert_eq!(
            k("VMSA-2010-0003:VMSA-2010-0003.1 ESX"),
            Some(("VMSA-2010-0003".into(), "VMSA-2010-0003".into()))
        );
        assert_eq!(
            k("Hinweis zu VMSA-2021-0026:VMware"),
            Some(("VMSA-2021-0026".into(), "VMSA-2021-0026".into()))
        );
        for t in [
            "Tanzu Security Advisory CVE-2026-341431",
            "VMSA-26-0001",
            "VMSA-2026-00012",
            "VMSA-",
            "",
        ] {
            assert_eq!(vmsa_kennung(t), None, "{t}");
        }
    }

    #[test]
    fn englische_daten() {
        assert_eq!(
            datum_englisch("17 December 2026"),
            Some(date!(2026 - 12 - 17))
        );
        assert_eq!(datum_englisch("03 July 2007"), Some(date!(2007 - 07 - 03)));
        for t in [
            "",
            "32 July 2007",
            "17 Dezember 2026",
            "17 December",
            "1 May 2026 x",
        ] {
            assert_eq!(datum_englisch(t), None, "{t}");
        }
    }
}
