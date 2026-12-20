//! Parser-Tests der Distributionsquellen mit gekürzten echten Dateien:
//! Debian Security Tracker (sieben Einträge aus sechs Quellpaketen, auch als
//! gzip) und Alpine secdb (v3.22/main, drei Pakete, gekürzte secfixes) samt
//! Index-Seite.

use std::collections::BTreeSet;

use parser::{ParseFehler, alpine, debian};
use serde_json::json;

const DEBIAN: &[u8] = include_bytes!("fixtures/debian_tracker.json");
const DEBIAN_GZ: &[u8] = include_bytes!("fixtures/debian_tracker.json.gz");
const ALPINE: &[u8] = include_bytes!("fixtures/alpine_secdb.json");
const ALPINE_INDEX: &[u8] = include_bytes!("fixtures/alpine_index.html");

#[test]
fn debian_ein_satz_je_kennung() {
    let z = debian::zerlegen(DEBIAN, 1, 1).unwrap();
    assert!(z.warnungen.is_empty(), "{:?}", z.warnungen);
    let schluessel: Vec<&str> = z.saetze.iter().map(|s| s.schluessel.as_str()).collect();
    assert_eq!(
        schluessel,
        [
            "CVE-2000-1254",
            "CVE-2006-2723",
            "CVE-2023-1055",
            "CVE-2026-14266",
            "CVE-2026-17606",
            "TEMP-0331720-9168FE",
        ]
    );
    assert!(z.saetze.iter().all(|s| s.quellzeit.is_none()));

    // Eine CVE, zwei Quellpakete: ein Satz mit beiden.
    let ff = &z.saetze[1].inhalt;
    assert_eq!(ff["scope"], "local");
    assert!(ff["description"].as_str().unwrap().len() > 20);
    let pakete: Vec<&String> = ff["pakete"].as_object().unwrap().keys().collect();
    assert_eq!(pakete, ["firefox", "firefox-esr"]);
    assert_eq!(
        ff["pakete"]["firefox"]["releases"]["sid"],
        json!({
            "status": "resolved",
            "urgency": "unimportant",
            "fixed_version": "45.0-1"
        })
    );
    // repositories (Paketversion je Suite) wird bewusst nicht übernommen.
    assert!(
        !z.saetze
            .iter()
            .any(|s| s.inhalt.to_string().contains("repositories"))
    );

    // nodsa/nodsa_reason und debianbug bleiben erhalten.
    let ds = &z.saetze[2].inhalt["pakete"]["389-ds-base"];
    assert_eq!(ds["debianbug"], 1_034_891);
    assert_eq!(ds["releases"]["bookworm"]["nodsa"], "Minor issue");
    assert_eq!(ds["releases"]["bookworm"]["nodsa_reason"], "");
    assert!(ds["releases"]["bookworm"].get("fixed_version").is_none());

    // next_point_update ist ein Wahrheitswert.
    let sz = &z.saetze[3].inhalt["pakete"]["7zip"]["releases"];
    assert!(
        sz.as_object()
            .unwrap()
            .values()
            .any(|r| r["next_point_update"] == true),
        "{sz}"
    );

    // Ohne Beschreibung: null.
    assert!(z.saetze[4].inhalt["description"].is_null());
    // TEMP-Kennung bleibt.
    assert_eq!(
        z.saetze[5].inhalt["pakete"]["adduser"]["releases"]["bookworm"]["fixed_version"],
        "3.77"
    );
}

#[test]
fn debian_gzip_wie_ungepackt() {
    assert_eq!(
        debian::zerlegen(DEBIAN_GZ, 1, 1).unwrap(),
        debian::zerlegen(DEBIAN, 1, 1).unwrap()
    );
}

#[test]
fn debian_teile_zerlegen_vollstaendig_und_ueberschneidungsfrei() {
    let alle: BTreeSet<String> = debian::zerlegen(DEBIAN, 1, 1)
        .unwrap()
        .saetze
        .into_iter()
        .map(|s| s.schluessel)
        .collect();
    let mut zusammen = BTreeSet::new();
    let mut summe = 0;
    for teil in 1..=4 {
        let z = debian::zerlegen(DEBIAN_GZ, teil, 4).unwrap();
        for s in z.saetze {
            assert_eq!(debian::teil_von(&s.schluessel, 4), teil - 1);
            summe += 1;
            zusammen.insert(s.schluessel);
        }
    }
    assert_eq!(summe, alle.len());
    assert_eq!(zusammen, alle);
}

#[test]
fn debian_fehlformate() {
    for (teil, teile) in [(0, 4), (5, 4), (1, 0), (1, 65)] {
        assert!(
            matches!(
                debian::zerlegen(DEBIAN, teil, teile),
                Err(ParseFehler::Format(_))
            ),
            "{teil}/{teile}"
        );
    }
    for kaputt in [
        &b"[]"[..],
        b"{}",
        b"{\"p\": []}",
        b"{\"p\": {\"CVE-2024-1234\": {}}}",
        b"{\"p\": {\"CVE-2024-1234\": {\"releases\": {\"sid\": {}}}}}",
        b"{\"p\": {}} x",
    ] {
        assert!(
            debian::zerlegen(kaputt, 1, 1).is_err(),
            "{}",
            String::from_utf8_lossy(kaputt)
        );
    }
    // Unbekannte Kennungen: übersprungen mit Warnung; nur solche: Fehler.
    let gemischt = br#"{"p": {"XSA-1": {"releases": {}}, "CVE-2024-1234": {"releases": {}}}}"#;
    let z = debian::zerlegen(gemischt, 1, 1).unwrap();
    assert_eq!(z.saetze.len(), 1);
    assert!(z.warnungen[0].contains("XSA-1"), "{:?}", z.warnungen);
    assert!(debian::zerlegen(br#"{"p": {"XSA-1": {"releases": {}}}}"#, 1, 1).is_err());
}

#[test]
fn alpine_ein_satz_je_paket() {
    let z = alpine::zerlegen(ALPINE, "v3.22", "main").unwrap();
    assert!(z.warnungen.is_empty(), "{:?}", z.warnungen);
    let schluessel: Vec<&str> = z.saetze.iter().map(|s| s.schluessel.as_str()).collect();
    assert_eq!(
        schluessel,
        [
            "v3.22/main/amavis",
            "v3.22/main/busybox",
            "v3.22/main/openssl"
        ]
    );
    let bb = &z.saetze[1].inhalt;
    assert_eq!(bb["name"], "busybox");
    // Kennungen unverändert, auch Nicht-CVEs und die Version "0".
    assert_eq!(
        bb["secfixes"]["1.35.0-r7"],
        json!(["ALPINE-13661", "CVE-2022-28391"])
    );
    assert!(bb["secfixes"]["0"].is_array());
    assert_eq!(bb["distroversion"], "v3.22");
    assert_eq!(bb["reponame"], "main");
    assert_eq!(bb["urlprefix"], "https://dl-cdn.alpinelinux.org/alpine");
    assert!(bb["apkurl"].as_str().unwrap().contains("{{pkg.name}}"));
    assert!(bb["archs"].as_array().unwrap().contains(&json!("x86_64")));
    assert!(z.saetze.iter().all(|s| s.quellzeit.is_none()));
}

#[test]
fn alpine_abweichender_kopf_und_fehlformate() {
    let z = alpine::zerlegen(ALPINE, "edge", "main").unwrap();
    assert_eq!(z.saetze[0].schluessel, "edge/main/amavis");
    assert!(
        z.warnungen[0].contains("distroversion"),
        "{:?}",
        z.warnungen
    );
    // 404: keine Sätze, kein Fehler.
    assert!(
        alpine::zerlegen(b"", "v3.22", "main")
            .unwrap()
            .saetze
            .is_empty()
    );
    for kaputt in [
        &b"{}"[..],
        b"{\"packages\": {}}",
        b"{\"packages\": [{\"pkg\": {\"name\": \"a/b\", \"secfixes\": {}}}]}",
        b"{\"packages\": [{\"pkg\": {\"name\": \"a\", \"secfixes\": []}}]}",
        b"<html>",
    ] {
        assert!(
            alpine::zerlegen(kaputt, "v3.22", "main").is_err(),
            "{}",
            String::from_utf8_lossy(kaputt)
        );
    }
}

#[test]
fn alpine_zweige_aus_index() {
    let z = alpine::zweige_aus_index(ALPINE_INDEX).unwrap();
    assert_eq!(z.first().map(String::as_str), Some("edge"));
    assert!(z.contains(&"v3.10".to_owned()) && z.contains(&"v3.2".to_owned()));
    assert!(!z.iter().any(|z| z.contains("last") || z.contains("..")));
    assert!(alpine::zweige_aus_index(b"<html></html>").is_err());
}
