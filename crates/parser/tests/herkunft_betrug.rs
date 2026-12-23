//! Parser-Tests zu EUVD-KEV, Have I Been Pwned und den EZB-Betrugsverlusten
//! mit gekürzten echten Daten vom 23.12.2026:
//! - `euvd_kev.json`: drei echte Einträge (nur CISA, beide, nur EU), dazu
//!   zusammengestellt einer mit neuer Herkunft und drei unbrauchbare.
//! - `hibp_breaches.json`: zwei echte Lecks (Beschreibung gekürzt), dazu
//!   zusammengestellt eines mit fehlenden Feldern und zwei unbrauchbare.
//! - `ezb_plb.csv`: fünf echte Zeilen (normal, unterdrückt, vorläufig, nicht
//!   möglich, mit Hinweis), dazu zusammengestellt eine mit Text statt Zahl,
//!   eine ohne Zehnerpotenz, eine doppelte und eine zu kurze.

use parser::{ParseFehler, Satz, Zerlegung, euvd_kev, ezb_betrug, hibp};
use serde_json::{Value, json};
use time::macros::datetime;

const EUVD: &[u8] = include_bytes!("fixtures/euvd_kev.json");
const HIBP: &[u8] = include_bytes!("fixtures/hibp_breaches.json");
const EZB: &[u8] = include_bytes!("fixtures/ezb_plb.csv");

fn satz<'a>(z: &'a Zerlegung, schluessel: &str) -> &'a Satz {
    z.saetze
        .iter()
        .find(|s| s.schluessel == schluessel)
        .unwrap_or_else(|| panic!("{schluessel} fehlt"))
}

#[test]
fn euvd_kev_nennt_die_herkunft() {
    let z = euvd_kev::zerlegen(EUVD).unwrap();
    assert_eq!(z.saetze.len(), 4);
    let nur_cisa = satz(&z, "CVE-2021-22555");
    assert_eq!(nur_cisa.quellzeit, Some(datetime!(2025-10-06 00:00 UTC)));
    assert_eq!(
        nur_cisa.inhalt,
        json!({
            "cve": "CVE-2021-22555", "euvd_id": "EUVD-2021-9696",
            "hersteller": null, "produkt": null,
            "aufgenommen": "2025-10-06", "herkunft": ["cisa_kev"],
        })
    );
    assert_eq!(
        satz(&z, "CVE-2023-3519").inhalt["herkunft"],
        json!(["cisa_kev", "eukev_kev"])
    );
    let nur_eu = satz(&z, "CVE-2025-25231");
    assert_eq!(nur_eu.inhalt["herkunft"], json!(["eukev_kev"]));
    assert_eq!(nur_eu.inhalt["hersteller"], "Omnissa");
}

#[test]
fn euvd_kev_meldet_unbekannte_herkunft_und_unbrauchbares() {
    let z = euvd_kev::zerlegen(EUVD).unwrap();
    assert_eq!(
        satz(&z, "CVE-2026-0001").inhalt["herkunft"],
        json!(["neu_kev"])
    );
    assert_eq!(z.warnungen.len(), 4, "{:?}", z.warnungen);
    for teil in ["CVE-ID", "'sources'", "'dateAdded'", "Herkunft neu_kev"] {
        assert!(z.warnungen.iter().any(|w| w.contains(teil)), "{teil}");
    }
}

#[test]
fn hibp_datenarten_und_kennzeichen() {
    let z = hibp::zerlegen(HIBP).unwrap();
    assert_eq!(z.saetze.len(), 3);
    assert_eq!(z.warnungen.len(), 2, "{:?}", z.warnungen);
    let a = satz(&z, "Adobe");
    assert_eq!(a.quellzeit, Some(datetime!(2022-05-15 23:52:49 UTC)));
    assert_eq!(
        a.inhalt,
        json!({
            "name": "Adobe", "titel": "Adobe", "domain": "adobe.com",
            "leckdatum": "2013-10-04", "aufgenommen": "2013-12-04T00:00:00Z",
            "geaendert": "2022-05-15T23:52:49Z", "anzahl": 152_445_165,
            "datenarten": ["Email addresses", "Password hints", "Passwords", "Usernames"],
            "offenlegung": null, "zuschreibung": null,
            "geprueft": true, "erfunden": false, "sensibel": false,
            "zurueckgezogen": false, "spamliste": false, "schadsoftware": false,
            "stealer_log": false,
        })
    );
    let b = satz(&z, "AssuranceRetraite");
    assert!(
        b.inhalt["offenlegung"]
            .as_str()
            .unwrap()
            .starts_with("https://")
    );
}

#[test]
fn hibp_fehlendes_bleibt_null() {
    let z = hibp::zerlegen(HIBP).unwrap();
    let s = satz(&z, "Beispiel");
    // Ohne ModifiedDate zählt die Aufnahme.
    assert_eq!(s.quellzeit, Some(datetime!(2026-12-01 10:00 UTC)));
    for feld in [
        "domain",
        "leckdatum",
        "geaendert",
        "geprueft",
        "sensibel",
        "offenlegung",
    ] {
        assert_eq!(s.inhalt[feld], Value::Null, "{feld}");
    }
    assert_eq!(s.inhalt["spamliste"], true);
}

#[test]
fn ezb_werte_mit_einheit_und_status() {
    let z = ezb_betrug::zerlegen(EZB).unwrap();
    assert_eq!(z.saetze.len(), 5);
    let s = satz(&z, "PLB.H.AT.W0.CT0.1.2.F.N.EUR|2025-S1");
    assert_eq!(s.quellzeit, None);
    assert_eq!(
        s.inhalt,
        json!({
            "reihe": "PLB.H.AT.W0.CT0.1.2.F.N.EUR", "zeitraum": "2025-S1",
            "titel": "Value of losses due to fraud per liability bearer, credit transfers, sent, borne by PSU of reporting PSP",
            "gebiet": "AT", "zahlungsart": "CT0", "rolle": "1", "traeger": "2",
            "betrugsart": "F", "wert": 25.68925277, "einheit": "EUR",
            "zehnerpotenz": 6, "status": "A", "hinweis": null,
        })
    );
    let eu = satz(&z, "PLB.H.B0.W0.CP0.1.1.F.N.EUR|2022-S1");
    assert!(eu.inhalt["hinweis"].as_str().unwrap().contains("Denmark"));
}

#[test]
fn ezb_fehlender_wert_ist_null_und_nicht_0() {
    let z = ezb_betrug::zerlegen(EZB).unwrap();
    for (schluessel, status) in [
        ("PLB.H.DE.W0.CT0.1.2.F.N.EUR|2025-S2", "Q"),
        ("PLB.H.EE.W0.DD.2.1.F.N.EUR|2022-S1", "M"),
    ] {
        let s = satz(&z, schluessel);
        assert_eq!(s.inhalt["wert"], Value::Null, "{schluessel}");
        assert_eq!(s.inhalt["status"], status, "{schluessel}");
    }
}

#[test]
fn ezb_unbrauchbare_zeilen_mit_warnung() {
    let z = ezb_betrug::zerlegen(EZB).unwrap();
    assert_eq!(z.warnungen.len(), 4, "{:?}", z.warnungen);
    for teil in ["keine Zahl", "UNIT_MULT", "doppelt", "Felder"] {
        assert!(z.warnungen.iter().any(|w| w.contains(teil)), "{teil}");
    }
}

#[test]
fn leer_oder_fremd_ist_ein_fehler() {
    for f in [euvd_kev::zerlegen, hibp::zerlegen] {
        assert!(matches!(f(b"[]"), Err(ParseFehler::Format(_))));
        assert!(matches!(f(b"<html>"), Err(ParseFehler::Json(_))));
        assert!(matches!(f(b"{}"), Err(ParseFehler::Json(_))));
    }
    assert!(ezb_betrug::zerlegen(b"").is_err());
    assert!(ezb_betrug::zerlegen(b"<html></html>").is_err());
    // Nur Kopf, keine Daten.
    let kopf = EZB.split(|b| *b == b'\n').next().unwrap();
    assert!(ezb_betrug::zerlegen(kopf).is_err());
}
