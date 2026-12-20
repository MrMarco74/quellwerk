//! Parser-Tests NVD-CPE mit einer gekürzten echten Seite der CPE-API 2.0
//! (drei Einträge: einer mit `deprecates`, einer mit maskiertem Namen, einer
//! veraltet mit `deprecatedBy`; Verweise gekürzt, ein Verweis auf eine private
//! Seite durch eine Herstellerseite ersetzt).

use parser::{ParseFehler, nvd_cpe};
use serde_json::json;
use time::macros::datetime;

const SEITE: &[u8] = include_bytes!("fixtures/nvd_cpe.json");

#[test]
fn ein_satz_je_cpe_name() {
    let s = nvd_cpe::seite(SEITE).unwrap();
    assert_eq!((s.gesamt, s.start, s.je_seite), (3, 0, 3));
    let schluessel: Vec<&str> = s.saetze.iter().map(|s| s.schluessel.as_str()).collect();
    assert_eq!(
        schluessel,
        [
            "cpe:2.3:o:dlink:dir-819_firmware:1.06:*:*:*:*:*:*:*",
            r"cpe:2.3:a:oracle:siebel_engineering_-_installer_\&_deployment:19.8:*:*:*:*:*:*:*",
            "cpe:2.3:a:oracle:solaris:11:*:*:*:*:*:*:*",
        ]
    );
    // Quellzeit = lastModified (ohne Versatz, als UTC).
    assert_eq!(
        s.saetze[0].quellzeit,
        Some(datetime!(2023-04-26 19:27:50.760 UTC))
    );
    // Inhalt ist das ganze cpe-Objekt, quellnah.
    let a = &s.saetze[0].inhalt;
    assert_eq!(a["cpeNameId"], "77AF301A-0C34-4EFF-BAEC-46FBA238F1DF");
    assert_eq!(a["deprecated"], false);
    assert_eq!(a["titles"][0]["lang"], "en");
    assert_eq!(
        a["deprecates"][0]["cpeName"],
        "cpe:2.3:o:d-link:dir-819_firmware:1.06:*:*:*:*:*:*:*"
    );
    assert_eq!(a["created"], "2022-12-30T17:33:54.417");
    let alt = &s.saetze[2].inhalt;
    assert_eq!(alt["deprecated"], true);
    assert_eq!(
        alt["deprecatedBy"][0]["cpeName"],
        "cpe:2.3:o:oracle:solaris:11:*:*:*:*:*:*:*"
    );
    assert_eq!(nvd_cpe::zerlegen(SEITE).unwrap().len(), 3);
}

#[test]
fn leere_seite_nur_am_ende() {
    // Stück jenseits des Bestands: gültig, keine Sätze.
    let leer = json!({
        "resultsPerPage": 0, "startIndex": 1900544, "totalResults": 1900544,
        "format": "NVD_CPE", "version": "2.0", "products": [],
    });
    let s = nvd_cpe::seite(&serde_json::to_vec(&leer).unwrap()).unwrap();
    assert!(s.saetze.is_empty());
    assert_eq!(s.gesamt, 1900544);
    // Leer, obwohl der Bestand weiterginge: Fehler, nie still leer.
    let falsch = json!({
        "resultsPerPage": 0, "startIndex": 0, "totalResults": 5,
        "format": "NVD_CPE", "version": "2.0", "products": [],
    });
    assert!(nvd_cpe::seite(&serde_json::to_vec(&falsch).unwrap()).is_err());
}

#[test]
fn fehlformate() {
    let mit = |produkte: serde_json::Value, format: &str| {
        serde_json::to_vec(&json!({
            "resultsPerPage": 1, "startIndex": 0, "totalResults": 1,
            "format": format, "version": "2.0", "products": produkte,
        }))
        .unwrap()
    };
    let gut = json!([{ "cpe": {
        "cpeName": "cpe:2.3:a:x:y:1:*:*:*:*:*:*:*",
        "lastModified": "2026-12-19T01:32:29.810",
    }}]);
    assert!(nvd_cpe::seite(&mit(gut.clone(), "NVD_CPE")).is_ok());
    // CVE-Antwort statt CPE-Antwort.
    assert!(matches!(
        nvd_cpe::seite(&mit(gut, "NVD_CVE")),
        Err(ParseFehler::Format(_))
    ));
    for produkte in [
        json!([{ "cpe": { "lastModified": "2026-12-19T01:32:29.810" } }]),
        json!([{ "cpe": { "cpeName": "cpe:2.3:a:x:y:1:*:*:*:*:*:*:*" } }]),
        json!([{ "cpe": {
            "cpeName": "cpe:/a:x:y:1", "lastModified": "2026-12-19T01:32:29.810",
        }}]),
        json!([{ "kein_cpe": {} }]),
        json!({}),
    ] {
        assert!(
            nvd_cpe::seite(&mit(produkte.clone(), "NVD_CPE")).is_err(),
            "{produkte}"
        );
    }
}
