//! Parser-Tests EUVD mit gekürzten echten Suchseiten (20.12.2026): eine
//! gemischte Seite (vier Einträge, einer davon ausgenutzt, einer ohne
//! CVSS-Version) und eine Seite der Liste `exploited=true` (drei Einträge).
//! Beschreibungen und Produktlisten gekürzt.

use parser::{ParseFehler, euvd};
use serde_json::json;
use time::macros::datetime;

const SEITE: &[u8] = include_bytes!("fixtures/euvd_seite.json");
const AUSGENUTZT: &[u8] = include_bytes!("fixtures/euvd_ausgenutzt.json");

#[test]
fn kopf() {
    assert_eq!(
        euvd::seite(SEITE).unwrap(),
        euvd::Seite {
            gesamt: 448_728,
            anzahl: 4
        }
    );
    assert_eq!(euvd::seite(AUSGENUTZT).unwrap().gesamt, 1896);
}

#[test]
fn ein_satz_je_euvd_id() {
    let z = euvd::zerlegen(SEITE).unwrap();
    assert!(z.warnungen.is_empty(), "{:?}", z.warnungen);
    let schluessel: Vec<&str> = z.saetze.iter().map(|s| s.schluessel.as_str()).collect();
    assert_eq!(
        schluessel,
        [
            "EUVD-2026-162215",
            "EUVD-2026-160055",
            "EUVD-2026-159822",
            "EUVD-2026-161176"
        ]
    );
    let s = &z.saetze[1];
    // Quellzeit = dateUpdated, nicht datePublished.
    assert_eq!(s.quellzeit, Some(datetime!(2026-12-17 23:05:08 UTC)));
    let i = &s.inhalt;
    // Felder der Quelle unverändert …
    assert_eq!(i["aliases"], "CVE-2026-74910\nGHSA-x28p-fjhg-8xmh\n");
    assert_eq!(i["baseScore"], 9.9);
    assert_eq!(i["baseScoreVersion"], "3.1");
    assert_eq!(i["epss"], 1.69);
    assert!(i["enisaIdProduct"][0]["product"]["name"].is_string());
    assert!(i["enisaIdVendor"][0]["vendor"]["name"].is_string());
    // … dazu Listen und Zeiten.
    assert_eq!(
        i["aliase"],
        json!(["CVE-2026-74910", "GHSA-x28p-fjhg-8xmh"])
    );
    assert_eq!(i["cves"], json!(["CVE-2026-74910"]));
    assert_eq!(i["ghsa"], json!(["GHSA-x28p-fjhg-8xmh"]));
    assert_eq!(i["referenzen"].as_array().unwrap().len(), 1);
    assert_eq!(i["veroeffentlicht"], "2026-12-17T17:39:16Z");
    assert_eq!(i["geaendert"], "2026-12-17T23:05:08Z");
    assert!(i.get("ausgenutzt_seit").is_none());

    // Ohne CVSS-Version: Feld fehlt, kein Fehler.
    assert!(z.saetze[2].inhalt.get("baseScoreVersion").is_none());
    // Ausgenutzter Eintrag nennt exploitedSince.
    assert_eq!(
        z.saetze[3].inhalt["ausgenutzt_seit"],
        "2026-12-02T00:00:00Z"
    );
}

#[test]
fn liste_ausgenutzter_luecken_schlank() {
    let z = euvd::ausgenutzt(AUSGENUTZT).unwrap();
    assert_eq!(z.saetze.len(), 3);
    let s = &z.saetze[0];
    assert_eq!(s.schluessel, "EUVD-2026-161176");
    assert_eq!(s.quellzeit, Some(datetime!(2026-12-02 00:00 UTC)));
    let mut felder: Vec<&str> = s
        .inhalt
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect();
    felder.sort();
    assert_eq!(
        felder,
        [
            "aliase",
            "ausgenutzt_seit",
            "cves",
            "enisaUuid",
            "exploitedSince",
            "ghsa",
            "id"
        ]
    );
    assert_eq!(s.inhalt["cves"], json!(["CVE-2026-155112"]));
}

#[test]
fn liste_ohne_exploited_since_ist_fehler() {
    // Wirkt der Filter nicht, käme die ganze Datenbank: Fehler statt Sätzen.
    assert!(matches!(
        euvd::ausgenutzt(SEITE),
        Err(ParseFehler::Format(_))
    ));
}

#[test]
fn unbrauchbare_eintraege_und_fehlformat() {
    let seite = json!({ "total": 3, "items": [
        { "id": "CVE-2026-1", "dateUpdated": "Dec 20, 2026, 8:01:02 AM" },
        { "id": "EUVD-2026-1", "dateUpdated": "gestern" },
        { "id": "EUVD-2026-2" },
    ]});
    let z = euvd::zerlegen(seite.to_string().as_bytes()).unwrap();
    assert_eq!(z.saetze.len(), 1);
    assert_eq!(z.saetze[0].quellzeit, None);
    assert_eq!(z.warnungen.len(), 2, "{:?}", z.warnungen);
    let leer = br#"{"items": [], "total": 448728}"#;
    assert!(euvd::zerlegen(leer).unwrap().saetze.is_empty());
    assert!(euvd::ausgenutzt(leer).unwrap().saetze.is_empty());
    assert!(matches!(
        euvd::zerlegen(br#"{"x": 1}"#),
        Err(ParseFehler::Format(_))
    ));
    assert!(matches!(
        euvd::zerlegen(b"<html>"),
        Err(ParseFehler::Json(_))
    ));
}
