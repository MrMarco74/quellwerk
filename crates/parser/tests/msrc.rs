//! Parser-Tests MSRC mit einem gekürzten echten Monatsdokument (CVRF v3.0,
//! 2026-Dec: drei Einträge, wenige Produkte, Danksagungen anonymisiert) und
//! einer gekürzten Übersicht `/updates`.

use parser::{ParseFehler, msrc};
use serde_json::{Value, json};
use time::macros::datetime;

const DOKUMENT: &[u8] = include_bytes!("fixtures/msrc_cvrf.json");
const UEBERSICHT: &[u8] = include_bytes!("fixtures/msrc_updates.json");

#[test]
fn uebersicht_mit_sonderdokument() {
    let d = msrc::uebersicht(UEBERSICHT).unwrap();
    let ids: Vec<&str> = d.iter().map(|d| d.id.as_str()).collect();
    assert_eq!(ids.len(), 4);
    for id in ["2026-Oct", "2026-Nov", "2026-Dec", "Dec-2026"] {
        assert!(ids.contains(&id), "{id}");
    }
    let dez = d.iter().find(|d| d.id == "2026-Dec").unwrap();
    assert_eq!(dez.erstmals, datetime!(2026-12-08 08:00 UTC));
    assert_eq!(dez.aktuell, datetime!(2026-12-19 01:20:08 UTC));
}

#[test]
fn monatsdokument_ein_satz_je_cve() {
    let z = msrc::zerlegen(DOKUMENT).unwrap();
    let schluessel: Vec<&str> = z.saetze.iter().map(|s| s.schluessel.as_str()).collect();
    assert_eq!(schluessel, ["CVE-2026-105519", "CVE-2026-101291"]);
    // Das Advisory ADV260002 ist keine CVE: übersprungen, mit Warnung.
    assert_eq!(z.warnungen.len(), 1);
    assert!(z.warnungen[0].contains("ADV260002"), "{:?}", z.warnungen);

    let a = &z.saetze[0];
    // Jüngste Revision, nicht die letzte in der Liste.
    assert_eq!(a.quellzeit, Some(datetime!(2026-12-14 08:00 UTC)));
    let i = &a.inhalt;
    assert_eq!(i["CVE"], "CVE-2026-105519");
    assert!(
        i["Title"]["Value"]
            .as_str()
            .unwrap()
            .contains("Vulnerability")
    );
    assert_eq!(i["dokument"], "2026-Dec");
    assert_eq!(i["ausgenutzt"], true);
    assert_eq!(i["oeffentlich_bekannt"], true);
    assert_eq!(i["schweregrad"], "Critical");
    assert_eq!(i["KB"], json!(["5143581", "5143582"]));
    assert_eq!(i["Acknowledgments"].as_array().unwrap().len(), 8);
    for feld in ["Notes", "Threats", "CVSSScoreSets", "Remediations", "CWE"] {
        assert!(i[feld].is_array(), "{feld}");
    }
    assert!(i["CVSSScoreSets"][0]["BaseScore"].is_number());
    let produkte = i["Produkte"].as_object().unwrap();
    assert_eq!(produkte.len(), 3);
    assert!(produkte.values().all(Value::is_string));
    // Dokumentweite Angaben stehen nicht im Satz.
    assert!(i.get("Ordinal").is_none());

    let b = &z.saetze[1];
    assert_eq!(b.quellzeit, Some(datetime!(2026-12-19 01:06:44 UTC)));
    // Kein Threat Typ 1: unbekannt statt "nein".
    assert_eq!(b.inhalt["ausgenutzt"], Value::Null);
    assert_eq!(b.inhalt["schweregrad"], "Moderate");
    // Nicht numerische Beschreibungen ("Release Notes") sind keine KB.
    assert_eq!(b.inhalt["KB"], json!([]));
    // Ein Produkt steht nur im Branch-Baum, nicht in FullProductName.
    assert_eq!(
        b.inhalt["Produkte"]["23814-17084"],
        "azl3 qemu 10.1.0-3 on Azure Linux 3.0"
    );
}

#[test]
fn zerlegen_ist_stabil() {
    // Gleiches Dokument, gleicher Inhalt: sonst neue Fassung bei jedem Abruf.
    assert_eq!(
        msrc::zerlegen(DOKUMENT).unwrap(),
        msrc::zerlegen(DOKUMENT).unwrap()
    );
}

#[test]
fn ohne_revision_gilt_das_dokumentdatum() {
    let doc = json!({
        "DocumentTracking": {
            "Identification": { "ID": { "Value": "2026-Nov" } },
            "InitialReleaseDate": "2026-11-10T08:00:00"
        },
        "ProductTree": { "FullProductName": [] },
        "Vulnerability": [{
            "CVE": "CVE-2026-0001",
            "RevisionHistory": [{ "Date": "0001-01-01T00:00:00" }]
        }]
    });
    let z = msrc::zerlegen(doc.to_string().as_bytes()).unwrap();
    assert_eq!(z.saetze[0].quellzeit, Some(datetime!(2026-11-10 08:00 UTC)));
    assert_eq!(z.saetze[0].inhalt["Produkte"], json!({}));
}

#[test]
fn leerer_inhalt_ergibt_keine_saetze() {
    let z = msrc::zerlegen(b"").unwrap();
    assert!(z.saetze.is_empty() && z.warnungen.is_empty());
}

#[test]
fn fehlformate_sind_fehler() {
    // Ohne 'Vulnerability' ist kein Fehler (Sonderausgaben wie 2017-May-B),
    // siehe Unit-Test in src/msrc.rs.
    let faelle: [(&str, &[u8]); 3] = [
        ("kein JSON", b"<html>"),
        ("ohne DocumentTracking", br#"{"Vulnerability": []}"#),
        (
            "Vulnerability keine Liste",
            br#"{"DocumentTracking": {"Identification": {"ID": {"Value": "x"}}}, "Vulnerability": {}}"#,
        ),
    ];
    for (name, bytes) in faelle {
        assert!(msrc::zerlegen(bytes).is_err(), "{name}");
    }
    for (name, bytes) in [
        ("leere Übersicht", &br#"{"value": []}"#[..]),
        ("ohne value", br#"{"x": 1}"#),
        (
            "ID mit Pfad",
            br#"{"value": [{"ID": "../x", "InitialReleaseDate": "2026-01-01T00:00:00Z", "CurrentReleaseDate": "2026-01-01T00:00:00Z"}]}"#,
        ),
    ] {
        assert!(
            matches!(msrc::uebersicht(bytes), Err(ParseFehler::Format(_))),
            "{name}"
        );
    }
}
