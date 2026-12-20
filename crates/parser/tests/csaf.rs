//! Parser-Tests für den gemeinsamen CSAF-Teil mit gekürzten echten Daten:
//! Aggregator-Verzeichnis, drei `provider-metadata.json` (nur Feeds, Feeds
//! und Verzeichnisse mit allen TLP-Stufen, nur Verzeichnis), ein ROLIE-Feed,
//! der Anfang einer `changes.csv` und zwei Advisories.

use parser::csaf::{self, Dokumentliste};
use time::macros::datetime;

const BSI_DOK: &[u8] = include_bytes!("fixtures/csaf_bsi_wid.json");
const HERSTELLER_DOK: &[u8] = include_bytes!("fixtures/csaf_siemens.json");
const AGGREGATOR: &[u8] = include_bytes!("fixtures/csaf_aggregator.json");
const ROLIE: &[u8] = include_bytes!("fixtures/csaf_rolie_siemens.json");
const AENDERUNGEN: &[u8] = include_bytes!("fixtures/csaf_changes_bsi.csv");
const META_NUR_FEEDS: &[u8] = include_bytes!("fixtures/csaf_metadaten_bsi.json");
const META_ALLE_TLP: &[u8] = include_bytes!("fixtures/csaf_metadaten_kunbus.json");
const META_VERZEICHNIS: &[u8] = include_bytes!("fixtures/csaf_metadaten_se.json");

#[test]
fn advisory_ohne_praefix() {
    let z = csaf::advisory_zerlegen(BSI_DOK, None).unwrap();
    assert_eq!(z.saetze.len(), 1);
    let s = &z.saetze[0];
    assert_eq!(s.schluessel, "WID-SEC-W-2026-5424");
    assert_eq!(s.quellzeit, Some(datetime!(2026-12-17 23:00 UTC)));
    let i = &s.inhalt;
    assert_eq!(i["id"], "WID-SEC-W-2026-5424");
    assert!(i.get("anbieter").is_none());
    assert_eq!(i["version"], "1");
    assert_eq!(i["status"], "final");
    assert_eq!(i["schweregrad"], "hoch");
    assert_eq!(i["schweregrad_quelle"], "aggregate_severity");
    assert_eq!(i["cves"], serde_json::json!(["CVE-2026-151681"]));
    assert!(i["titel"].as_str().unwrap().contains("Ansible"));
    assert_eq!(i["tlp"], "WHITE");
}

#[test]
fn advisory_mit_praefix_und_cvss_als_schweregrad() {
    let z = csaf::advisory_zerlegen(HERSTELLER_DOK, Some("siemens")).unwrap();
    let s = &z.saetze[0];
    assert_eq!(s.schluessel, "siemens:SSA-579716");
    let i = &s.inhalt;
    assert_eq!(i["anbieter"], "siemens");
    assert_eq!(i["version"], "3");
    assert_eq!(i["cves"], serde_json::json!(["CVE-2026-135278"]));
    // Kein aggregate_severity im Dokument: Schweregrad aus dem höchsten CVSS.
    assert_eq!(i["schweregrad_quelle"], "cvss");
    assert!(i["cvss_max"]["basis"].as_f64().is_some());
    let produkte = i["produkte"]["known_affected"].as_array().unwrap();
    assert_eq!(produkte.len(), 5);
    assert!(
        produkte
            .iter()
            .any(|p| p == "Mendix Runtime V10 < V10.24.30")
    );
}

#[test]
fn fremdes_json_ist_kein_advisory() {
    assert!(csaf::advisory_zerlegen(ROLIE, None).is_err());
    assert!(csaf::advisory_zerlegen(b"<html>", None).is_err());
}

#[test]
fn aggregator_und_kennungen() {
    let a = csaf::aggregator(AGGREGATOR).unwrap();
    assert_eq!(a.len(), 7);
    let k: Vec<_> = a.iter().map(csaf::kennungen).collect();
    let hat = |name: &str| k.iter().filter(|s| s.contains(name)).count();
    assert_eq!(hat("siemens"), 1);
    assert_eq!(hat("se"), 1);
    assert_eq!(hat("abb"), 1);
    assert_eq!(hat("cert-bund"), 1);
    assert_eq!(hat("redhat"), 1);
    assert_eq!(hat("hitachienergy"), 1);
}

#[test]
fn metadaten_nur_weisse_feeds() {
    let m = csaf::metadaten(META_NUR_FEEDS).unwrap();
    assert_eq!(m.listen.len(), 3);
    assert!(
        m.listen
            .iter()
            .all(|l| matches!(l, Dokumentliste::Rolie(u) if u.contains("/white/")))
    );
    assert_eq!(m.uebergangen.len(), 3);
}

#[test]
fn metadaten_verzeichnis_vor_feed_und_nur_white() {
    let m = csaf::metadaten(META_ALLE_TLP).unwrap();
    assert_eq!(
        m.listen,
        vec![Dokumentliste::Verzeichnis(
            "https://psirt.kunbus.com/.well-known/csaf/white/".into()
        )]
    );
    assert!(!m.listen.iter().any(|l| {
        let u = match l {
            Dokumentliste::Verzeichnis(u) | Dokumentliste::Rolie(u) => u,
        };
        u.contains("amber") || u.contains("red") || u.contains("green")
    }));
    let m = csaf::metadaten(META_VERZEICHNIS).unwrap();
    assert_eq!(
        m.listen,
        vec![Dokumentliste::Verzeichnis(
            "https://www.se.com/.well-known/csaf/".into()
        )]
    );
}

#[test]
fn rolie_feed() {
    let (e, falsch) = csaf::rolie_liste(ROLIE).unwrap();
    assert_eq!(falsch, 0);
    assert_eq!(e.len(), 3);
    assert!(e[0].adresse.starts_with("https://cert-portal.siemens.com/"));
    assert!(e[0].adresse.ends_with(".json"));
    assert_eq!(e[0].zeit, datetime!(2026-12-17 00:00 UTC));
    assert!(csaf::rolie_liste(b"{}").is_err());
}

#[test]
fn aenderungsliste() {
    let (e, falsch) = csaf::aenderungen_mit(AENDERUNGEN, csaf::pfad_sicher).unwrap();
    assert_eq!(falsch, 0);
    assert_eq!(e.len(), 13);
    assert_eq!(e[0].adresse, "2026/wid-sec-w-2026-5424.json");
    assert_eq!(e[0].zeit, datetime!(2026-12-17 23:00 UTC));
    assert_eq!(csaf::jahr_aus_pfad(&e[12].adresse), Some(2022));
    assert!(csaf::aenderungen_mit(b"<html></html>", csaf::pfad_sicher).is_err());
}
