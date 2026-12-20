//! Parser-Tests für CISA CSAF mit künstlichen Dokumenten, nachgebaut nach dem
//! Aufbau echter Dateien aus `cisagov/CSAF` (Stand 20.12.2026; Hersteller,
//! Produkte, CVEs und Namen sind Platzhalter):
//! - `cisa_csaf_neu.json`: ICS-Advisory neuen Stils mit Notizen zu Sektoren,
//!   Hauptsitz und Einsatz, Zusammenfassung, CVSS v3 und v4, Danksagungen.
//! - `cisa_csaf_alt.json`: aus unstrukturierten Daten erzeugtes Altdokument
//!   (Update A, Kennung klein geschrieben, ohne Zusammenfassung, eine
//!   Schwachstelle ohne CVE).
//! - `cisa_csaf_changes_ot.csv` (in Anführungszeichen, Mikrosekunden, zwei
//!   unbrauchbare Zeilen) und `cisa_csaf_changes_it.csv` (ohne).

use parser::cisa_csaf;
use serde_json::json;
use time::macros::datetime;

const NEU: &[u8] = include_bytes!("fixtures/cisa_csaf_neu.json");
const ALT: &[u8] = include_bytes!("fixtures/cisa_csaf_alt.json");
const OT: &[u8] = include_bytes!("fixtures/cisa_csaf_changes_ot.csv");
const IT: &[u8] = include_bytes!("fixtures/cisa_csaf_changes_it.csv");

#[test]
fn aenderungen_beide_formate() {
    let (e, falsch) = cisa_csaf::aenderungen(OT).unwrap();
    assert_eq!(falsch, 2);
    assert_eq!(e.len(), 5);
    assert_eq!(e[0].pfad, "2026/icsa-26-351-09.json");
    assert_eq!(e[0].zeit, datetime!(2026-12-18 00:00 UTC));
    assert_eq!(e[4].pfad, "2016/icsa-16-287-07a.json");
    assert_eq!(e[4].zeit, datetime!(2025-06-26 14:47:55.479923 UTC));

    let (e, falsch) = cisa_csaf::aenderungen(IT).unwrap();
    assert_eq!(falsch, 0);
    assert_eq!(e.len(), 2);
    assert_eq!(e[0].pfad, "2026/va-26-352-01.json");
    assert_eq!(e[0].zeit, datetime!(2026-12-18 17:33:53 UTC));

    assert!(cisa_csaf::aenderungen(b"").is_err());
    assert!(cisa_csaf::aenderungen(b"<html>Fehler</html>").is_err());
}

#[test]
fn neues_advisory() {
    let z = cisa_csaf::zerlegen(NEU).unwrap();
    assert_eq!(z.saetze.len(), 1);
    let s = &z.saetze[0];
    assert_eq!(s.schluessel, "ICSA-26-351-09");
    assert_eq!(s.quellzeit, Some(datetime!(2026-12-18 00:00 UTC)));
    let i = &s.inhalt;
    assert_eq!(i["art"], "icsa");
    assert_eq!(i["titel"], "Beispielwerk Steuerung X1");
    assert_eq!(i["version"], "2");
    assert_eq!(i["veroeffentlicht"], "2026-12-17T06:00:00Z");
    assert_eq!(i["aktualisiert"], "2026-12-18T00:00:00Z");
    assert_eq!(
        i["link"],
        "https://www.cisa.gov/news-events/ics-advisories/icsa-26-351-09"
    );
    assert_eq!(i["hersteller"], json!(["Beispielwerk AG"]));
    assert_eq!(
        i["produkte"],
        json!([
            { "hersteller": "Beispielwerk AG", "produkt": "Steuerung X1" },
            { "hersteller": "Beispielwerk AG", "produkt": "Steuerung X2" },
        ])
    );
    assert_eq!(
        i["sektoren"],
        json!(["Communications", "Energy", "Water and Wastewater Systems"])
    );
    assert_eq!(i["hauptsitz"], "Germany");
    assert_eq!(i["einsatz"], "Worldwide");
    assert!(
        i["zusammenfassung"]
            .as_str()
            .unwrap()
            .starts_with("Successful exploitation")
    );
    assert_eq!(i["cves"], json!(["CVE-2026-90001", "CVE-2026-90002"]));
    assert_eq!(i["cvss_v3_max"], 10.0);
    assert_eq!(i["cvss_v4_max"], 9.3);
    let v = &i["schwachstellen"];
    assert_eq!(v[0]["cve"], "CVE-2026-90001");
    assert_eq!(v[0]["cwe"], "CWE-306");
    assert_eq!(v[0]["cvss_v3"]["schwere"], "CRITICAL");
    assert_eq!(v[0]["cvss_v4"]["score"], 9.3);
    assert_eq!(v[1]["cve"], "CVE-2026-90002");
    assert_eq!(v[1]["cvss_v3"]["score"], 6.1);
    assert!(v[1]["cvss_v4"].is_null());
    // Keine Personennamen, keine Empfehlungs- und Rechtstexte.
    let t = i.to_string();
    for nicht in ["Erika", "acknowledg", "Rechtshinweis", "Empfehlungstext"] {
        assert!(!t.contains(nicht), "{nicht} in {t}");
    }
}

#[test]
fn altes_advisory() {
    let z = cisa_csaf::zerlegen(ALT).unwrap();
    let s = &z.saetze[0];
    assert_eq!(s.schluessel, "ICSA-16-287-07A");
    assert_eq!(s.quellzeit, Some(datetime!(2025-06-26 14:47:55.479923 UTC)));
    let i = &s.inhalt;
    assert_eq!(i["veroeffentlicht"], "2016-07-17T06:00:00Z");
    assert!(i["zusammenfassung"].is_null());
    assert_eq!(i["sektoren"], json!([]));
    assert_eq!(i["cves"], json!(["CVE-2016-90003"]));
    assert_eq!(i["schwachstellen"].as_array().unwrap().len(), 2);
    assert!(i["schwachstellen"][1]["cve"].is_null());
    assert_eq!(i["cvss_v3_max"], 8.2);
    assert!(i["cvss_v4_max"].is_null());
}

#[test]
fn kaputte_dokumente() {
    assert!(cisa_csaf::zerlegen(b"{}").is_err());
    assert!(cisa_csaf::zerlegen(b"kein json").is_err());
    let falsche_id = br#"{"document":{"tracking":{"id":"../ICSA-1"}}}"#;
    assert!(cisa_csaf::zerlegen(falsche_id).is_err());
}
