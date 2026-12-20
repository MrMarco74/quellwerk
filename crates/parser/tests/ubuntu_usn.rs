//! Parser-Tests Ubuntu Security Notices mit einer gekürzten echten Seite
//! (`notices.json`, 20.12.2026: USN-9886-1, LSN-0123-1 und die Altfassung
//! `2696-1` ohne Präfix; Beschreibungen gekürzt, Entdeckernamen ersetzt; eine
//! CVE der LSN als Text statt Objekt, wie in früheren Fassungen der API).

use parser::{ParseFehler, ubuntu_usn};
use serde_json::json;
use time::macros::datetime;

const SEITE: &[u8] = include_bytes!("fixtures/ubuntu_usn.json");

#[test]
fn kopf_der_seite() {
    let s = ubuntu_usn::seite(SEITE).unwrap();
    assert_eq!(s.gesamt, 12497);
    assert_eq!(s.anzahl, 3);
    // Die Altfassung von 2015 ist der älteste Eintrag.
    assert_eq!(s.aeltester, Some(datetime!(2015-07-30 07:36:10.418959 UTC)));
}

#[test]
fn ein_satz_je_notice_altfassung_uebersprungen() {
    let z = ubuntu_usn::zerlegen(SEITE).unwrap();
    let schluessel: Vec<&str> = z.saetze.iter().map(|s| s.schluessel.as_str()).collect();
    assert_eq!(schluessel, ["USN-9886-1", "LSN-0123-1"]);
    assert_eq!(z.warnungen.len(), 1);
    assert!(z.warnungen[0].contains("2696-1"), "{:?}", z.warnungen);

    let u = &z.saetze[0];
    assert_eq!(u.quellzeit, Some(datetime!(2026-12-18 02:25:54.145337 UTC)));
    let i = &u.inhalt;
    assert_eq!(i["id"], "USN-9886-1");
    assert_eq!(i["title"], "curl vulnerabilities");
    assert_eq!(i["type"], "USN");
    assert!(i["description"].as_str().unwrap().contains("CVE-2026-8926"));
    assert!(i["release_packages"]["bionic"].is_array());
    assert!(i["releases"].is_array());
    assert_eq!(
        i["cves"],
        json!(["CVE-2026-111482", "CVE-2026-124334", "CVE-2026-8926"])
    );
    // Ohne Priorität in der Quelle kein Feld; das Original-cves mit
    // notices_ids steht nicht im Satz.
    assert!(i.get("cve_prioritaet").is_none());
    assert!(!i.to_string().contains("notices_ids"));

    let l = &z.saetze[1].inhalt;
    assert_eq!(l["type"], "LSN");
    // CVE als Text und als Objekt werden beide gelesen.
    let cves = l["cves"].as_array().unwrap();
    assert!(cves.contains(&json!("CVE-2025-71162")));
    assert!(cves.len() >= 2);
}

#[test]
fn prioritaet_falls_genannt() {
    let seite = json!({ "total_results": 1, "notices": [{
        "id": "USN-1-1", "published": "2004-10-23T00:00:00",
        "cves": [{ "id": "CVE-2004-0955", "priority": "medium" }, "CVE-2004-0956"],
    }]});
    let z = ubuntu_usn::zerlegen(seite.to_string().as_bytes()).unwrap();
    let i = &z.saetze[0].inhalt;
    assert_eq!(i["cves"], json!(["CVE-2004-0955", "CVE-2004-0956"]));
    assert_eq!(i["cve_prioritaet"], json!({ "CVE-2004-0955": "medium" }));
}

#[test]
fn leere_seite_und_fehlformat() {
    let leer = br#"{"notices": [], "offset": 13000, "limit": 20, "total_results": 12497}"#;
    assert!(ubuntu_usn::zerlegen(leer).unwrap().saetze.is_empty());
    assert_eq!(ubuntu_usn::seite(leer).unwrap().aeltester, None);
    assert!(matches!(
        ubuntu_usn::zerlegen(br#"{"errors": "x"}"#),
        Err(ParseFehler::Format(_))
    ));
    assert!(matches!(
        ubuntu_usn::zerlegen(b"kein json"),
        Err(ParseFehler::Json(_))
    ));
}
