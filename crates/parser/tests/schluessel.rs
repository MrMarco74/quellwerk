//! Parser-Tests der Quellen mit Zugangsschlüssel: OTX (ein echter Pulse vom
//! 20.12.2026, Autor ersetzt, dazu ein synthetischer mit CVE-Indikator),
//! GreyNoise (echte Community-Antwort eines bekannten Scanners, CVE-Antwort
//! gekürzt und ergänzt) und Shadowserver (Liste aus der Dokumentation,
//! synthetischer Bericht mit Dokumentationsadressen).

use parser::{greynoise, otx, shadowserver};
use serde_json::json;
use time::macros::datetime;

const OTX_SEITE: &[u8] = include_bytes!("fixtures/otx_seite.json");
const GN_IP: &[u8] = include_bytes!("fixtures/greynoise_ip.json");
const GN_CVE: &[u8] = include_bytes!("fixtures/greynoise_cve.json");
const SS_LISTE: &[u8] = include_bytes!("fixtures/shadowserver_liste.json");
const SS_BERICHT: &[u8] = include_bytes!("fixtures/shadowserver_bericht.csv");

#[test]
fn otx_ein_satz_je_pulse() {
    let z = otx::zerlegen(OTX_SEITE).unwrap();
    assert!(z.warnungen.is_empty(), "{:?}", z.warnungen);
    let s: Vec<&str> = z.saetze.iter().map(|s| s.schluessel.as_str()).collect();
    assert_eq!(s, ["6846a12c0dfc35604bccef3f", "65a1b2c3d4e5f60718293a4b"]);
    assert_eq!(otx::naechste(OTX_SEITE).unwrap(), None);

    let echt = &z.saetze[0];
    assert_eq!(echt.quellzeit, Some(datetime!(2025-07-09 08:00:45.459 UTC)));
    let i = &echt.inhalt;
    assert_eq!(i["tlp"], "green");
    assert_eq!(i["malware_familien"], json!(["Cobalt Strike"]));
    assert_eq!(i["attack_ids"].as_array().unwrap().len(), 3);
    assert_eq!(i["indikatoren"]["anzahl"], 3);
    assert_eq!(i["indikatoren"]["typen"]["FileHash-SHA256"], 3);
    assert_eq!(i["indikatoren"]["gekuerzt"], false);
    assert_eq!(
        i["link"],
        "https://otx.alienvault.com/pulse/6846a12c0dfc35604bccef3f"
    );
    // Der Autor wird nicht gespeichert.
    let text = i.to_string();
    assert!(!text.contains("beispiel"), "{text}");

    let syn = &z.saetze[1].inhalt;
    assert_eq!(syn["cves"], json!(["CVE-2024-3400"]));
    assert_eq!(syn["malware_familien"], json!(["Beispiel Loader"]));
    assert_eq!(syn["attack_ids"], json!(["T1190"]));
    assert_eq!(syn["gegner"], "Beispielgruppe");
    assert_eq!(syn["tlp"], "white");
    assert_eq!(
        syn["indikatoren"]["typen"],
        json!({"CVE": 1, "IPv4": 2, "domain": 1})
    );
}

#[test]
fn otx_folgeseite_und_einzelner_pulse() {
    let seite = json!({
        "results": [],
        "next": "https://otx.alienvault.com/api/v1/pulses/subscribed?page=2"
    });
    let b = serde_json::to_vec(&seite).unwrap();
    assert_eq!(
        otx::naechste(&b).unwrap().as_deref(),
        Some("https://otx.alienvault.com/api/v1/pulses/subscribed?page=2")
    );
    assert!(otx::zerlegen(&b).unwrap().saetze.is_empty());

    let v: serde_json::Value = serde_json::from_slice(OTX_SEITE).unwrap();
    let einzeln = serde_json::to_vec(&v["results"][1]).unwrap();
    let z = otx::zerlegen(&einzeln).unwrap();
    assert_eq!(z.saetze.len(), 1);
    assert_eq!(z.saetze[0].schluessel, "65a1b2c3d4e5f60718293a4b");
}

#[test]
fn otx_viele_indikatoren_gekuerzt() {
    let ind: Vec<_> = (0..120)
        .map(|n| json!({"type": "IPv4", "indicator": format!("192.0.2.{}", n % 250)}))
        .collect();
    let p = json!({"id": "0123456789abcdef01234567", "name": "x", "indicators": ind,
                   "more_indicators": true});
    let z = otx::zerlegen(&serde_json::to_vec(&p).unwrap()).unwrap();
    let i = &z.saetze[0].inhalt["indikatoren"];
    assert_eq!(i["anzahl"], 120);
    assert_eq!(i["auszug"].as_array().unwrap().len(), otx::MAX_INDIKATOREN);
    assert_eq!(i["gekuerzt"], true);
    assert_eq!(i["weitere_bei_otx"], true);
}

#[test]
fn otx_ungueltige_id_wird_uebersprungen() {
    let p = json!({"id": "../../etwas", "name": "x"});
    let z = otx::zerlegen(&serde_json::to_vec(&p).unwrap()).unwrap();
    assert!(z.saetze.is_empty());
    assert_eq!(z.warnungen.len(), 1, "{:?}", z.warnungen);
    assert!(otx::pulse_id_gueltig("6846a12c0dfc35604bccef3f"));
    assert!(!otx::pulse_id_gueltig("6846A12C0DFC35604BCCEF3F"));
    assert!(!otx::pulse_id_gueltig("6846a12c0dfc35604bccef3"));
}

#[test]
fn greynoise_ip() {
    let s = greynoise::zerlegen(GN_IP).unwrap();
    assert_eq!(s.len(), 1);
    assert_eq!(s[0].schluessel, "ip:71.6.135.131");
    assert_eq!(s[0].quellzeit, Some(datetime!(2026-12-20 00:00 UTC)));
    assert_eq!(s[0].inhalt["noise"], true);
    assert_eq!(s[0].inhalt["classification"], "benign");
    assert_eq!(s[0].inhalt["name"], "Shodan.io");

    let nie = json!({"ip": "8.8.8.8", "noise": false, "riot": false, "message": "not observed"});
    let s = greynoise::zerlegen(&serde_json::to_vec(&nie).unwrap()).unwrap();
    assert_eq!(s[0].schluessel, "ip:8.8.8.8");
    assert_eq!(s[0].quellzeit, None);
    assert_eq!(s[0].inhalt["noise"], false);
}

#[test]
fn greynoise_cve() {
    let s = greynoise::zerlegen(GN_CVE).unwrap();
    assert_eq!(s.len(), 1);
    assert_eq!(s[0].schluessel, "CVE-2021-44228");
    let i = &s[0].inhalt;
    assert_eq!(i["details"]["vendor"], "Apache");
    assert_eq!(i["exploitation_activity"]["threat_ip_count_1d"], 12);
    assert!(i["timeline"].is_object());
    assert!(greynoise::zerlegen(br#"{"id": "kein-cve"}"#).is_err());
    assert!(greynoise::zerlegen(br#"{"ip": "keine-ip"}"#).is_err());
    assert!(greynoise::zerlegen(br#"{"etwas": 1}"#).is_err());
}

#[test]
fn shadowserver_liste() {
    let (b, w) = shadowserver::liste(SS_LISTE).unwrap();
    assert!(w.is_empty(), "{w:?}");
    assert_eq!(b.len(), 3);
    assert_eq!(b[0].datei, "2023-12-10-blocklist-example-geo.csv");
    assert_eq!(b[0].typ.as_deref(), Some("blocklist"));
    assert_eq!(b[2].typ, None);
    assert!(shadowserver::liste(br#"{"error": "Unauthorized"}"#).is_err());
    let (b, w) =
        shadowserver::liste(br#"[{"id": "a/../b", "file": "x.csv"}, {"file": "y"}]"#).unwrap();
    assert!(b.is_empty());
    assert_eq!(w.len(), 2);
}

#[test]
fn shadowserver_bericht() {
    let meta = json!({"datei": "2026-12-19-scan_ssl-beispiel.csv", "bericht": "beispiel",
                      "datum": "2026-12-19", "typ": "scan_ssl"});
    let z = shadowserver::bericht_zerlegen(SS_BERICHT, &meta).unwrap();
    assert!(z.warnungen.is_empty(), "{:?}", z.warnungen);
    let s: Vec<&str> = z.saetze.iter().map(|s| s.schluessel.as_str()).collect();
    // Leerzeile übersprungen, Nummern bleiben die der Datei.
    assert_eq!(
        s,
        [
            "2026-12-19-scan_ssl-beispiel.csv#1",
            "2026-12-19-scan_ssl-beispiel.csv#2",
            "2026-12-19-scan_ssl-beispiel.csv#4"
        ]
    );
    assert_eq!(
        z.saetze[0].quellzeit,
        Some(datetime!(2026-12-19 03:14:15 UTC))
    );
    assert_eq!(z.saetze[0].inhalt["cves"], json!(["CVE-2024-3400"]));
    assert_eq!(z.saetze[0].inhalt["zeile"]["ip"], "192.0.2.10");
    assert_eq!(z.saetze[0].inhalt["typ"], "scan_ssl");
    // Ohne Zeitstempel in der Zeile: Berichtsdatum.
    assert_eq!(z.saetze[2].quellzeit, Some(datetime!(2026-12-19 00:00 UTC)));
    assert_eq!(
        z.saetze[2].inhalt["zeile"]["hostname"],
        "mit \"Zitat\", und Komma"
    );
    assert!(z.saetze[2].inhalt["zeile"].get("tag").is_none());
    assert!(shadowserver::bericht_zerlegen(SS_BERICHT, &json!({})).is_err());
    assert!(
        shadowserver::bericht_zerlegen(b"", &meta)
            .unwrap()
            .saetze
            .is_empty()
    );
}
