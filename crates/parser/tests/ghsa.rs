//! Parser-Tests GitHub Security Advisories mit einer echten, gekürzten
//! Listenseite (zwei Advisories, eines zurückgezogen; Namen von Herstellern
//! und Personen ersetzt, Beschreibungen gekürzt).

use parser::{ParseFehler, ghsa};
use time::macros::datetime;

const SEITE: &[u8] = include_bytes!("fixtures/ghsa_seite.json");

#[test]
fn seite_ergibt_einen_satz_je_advisory() {
    let s = ghsa::zerlegen(SEITE).unwrap();
    assert_eq!(s.len(), 2);
    let a = &s[0];
    assert_eq!(a.schluessel, "GHSA-4j9p-q6f9-vmwg");
    assert_eq!(a.quellzeit, Some(datetime!(2026-12-18 23:21:14 UTC)));
    assert_eq!(a.inhalt["ghsa_id"], "GHSA-4j9p-q6f9-vmwg");
    assert_eq!(a.inhalt["updated_at"], "2026-12-18T23:21:14Z");
    assert_eq!(a.inhalt["cve_id"], "CVE-2026-136173");
    assert_eq!(a.inhalt["severity"], "low");
    assert_eq!(a.inhalt["epss"]["percentile"], 0.53906);
    assert_eq!(
        a.inhalt["vulnerabilities"][0]["package"]["ecosystem"],
        "maven"
    );
    assert!(a.inhalt["withdrawn_at"].is_null());
    assert!(a.inhalt.get("cvss_severities").is_some());
    // Personenbezogene Mitwirkende werden nicht übernommen.
    assert!(a.inhalt.get("credits").is_none());
    let w = &s[1];
    assert_eq!(w.schluessel, "GHSA-74m8-whmf-rxrq");
    assert_eq!(w.inhalt["withdrawn_at"], "2026-12-18T20:49:48Z");
    assert!(w.inhalt["cve_id"].is_null());
}

#[test]
fn einzelabruf_und_leer() {
    let v: serde_json::Value = serde_json::from_slice(SEITE).unwrap();
    let einzeln = serde_json::to_vec(&v[1]).unwrap();
    let s = ghsa::zerlegen(&einzeln).unwrap();
    assert_eq!(s.len(), 1);
    assert_eq!(s[0].schluessel, "GHSA-74m8-whmf-rxrq");
    assert!(ghsa::zerlegen(b"").unwrap().is_empty());
    assert!(ghsa::zerlegen(b"[]").unwrap().is_empty());
}

#[test]
fn fehlformat_ist_fehler() {
    for falsch in [
        &br#"[{"ghsa_id":"GHSA-x"}]"#[..],
        br#"[{"ghsa_id":"CVE-2026-1","updated_at":"2026-12-18T23:21:14Z"}]"#,
        br#"[{"ghsa_id":"GHSA-x","updated_at":"gestern"}]"#,
        br#"{"message":"Not Found"}"#,
        b"<html>",
    ] {
        let e = ghsa::zerlegen(falsch).unwrap_err();
        assert!(
            matches!(e, ParseFehler::Json(_) | ParseFehler::Format(_)),
            "{e:?}"
        );
    }
}
