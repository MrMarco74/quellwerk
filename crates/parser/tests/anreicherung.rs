//! Parser-Tests der Anreicherungsquellen mit echten, gekürzten Daten vom
//! 20.12.2026:
//! - `vulnrichment/*.json`: sechs CVE-Dateien aus dem Repo-Archiv (CNA-Teil
//!   gekürzt): Log4Shell (KEV, CVSS 3.1), PAN-OS (KEV, CPEs), eine alte CVE
//!   mit CWE, eine ohne Metriken außer SSVC, eine mit CVSS 4.0 und 3.1, eine
//!   zurückgezogene ohne ADP-Container.
//! - `p0_itw.csv`: CSV-Export der Tabelle „All“, acht Zeilen mit CVE, eine
//!   mehrzeilige Zelle, die Füllzeile `-` und Leerzeilen; Meldernamen ersetzt.
//! - `endoflife.json`: `products/full`, gekürzt auf drei Produkte mit je drei
//!   Zyklen (Windows Server ohne `latest.date`).
//! - `repology_zstd.json`: Projekt `zstd`, zwölf von 341 Paketen,
//!   Betreueradressen ersetzt.

use parser::tar::testhilfe::tar_gz;
use parser::vulnrichment::{self, Auswahl};
use parser::{endoflife, p0_itw, repology};
use serde_json::{Value, json};
use time::macros::datetime;

const VR: &[(&str, &[u8])] = &[
    (
        "CVE-2021-44228",
        include_bytes!("fixtures/vulnrichment/CVE-2021-44228.json"),
    ),
    (
        "CVE-2024-3400",
        include_bytes!("fixtures/vulnrichment/CVE-2024-3400.json"),
    ),
    (
        "CVE-1999-0006",
        include_bytes!("fixtures/vulnrichment/CVE-1999-0006.json"),
    ),
    (
        "CVE-2025-0001",
        include_bytes!("fixtures/vulnrichment/CVE-2025-0001.json"),
    ),
    (
        "CVE-2025-32355",
        include_bytes!("fixtures/vulnrichment/CVE-2025-32355.json"),
    ),
    (
        "CVE-2024-10096",
        include_bytes!("fixtures/vulnrichment/CVE-2024-10096.json"),
    ),
];
const P0: &[u8] = include_bytes!("fixtures/p0_itw.csv");
const EOL: &[u8] = include_bytes!("fixtures/endoflife.json");
const REPOLOGY: &[u8] = include_bytes!("fixtures/repology_zstd.json");

/// Pfad wie im GitHub-Archiv: `vulnrichment-develop/<jahr>/<nnn>xxx/<cve>.json`.
fn pfad(cve: &str) -> String {
    let mut teile = cve.split('-');
    let (_, jahr, nr) = (teile.next(), teile.next().unwrap(), teile.next().unwrap());
    let gruppe = format!("{}xxx", &nr[..nr.len() - 3]);
    format!("vulnrichment-develop/{jahr}/{gruppe}/{cve}.json")
}

fn archiv() -> Vec<u8> {
    let pfade: Vec<(String, &[u8])> = VR.iter().map(|(c, b)| (pfad(c), *b)).collect();
    let mut dateien: Vec<(&str, &[u8])> = vec![("vulnrichment-develop/README.md", b"# x")];
    dateien.extend(pfade.iter().map(|(p, b)| (p.as_str(), *b)));
    tar_gz(&dateien)
}

fn json_von(b: &[u8]) -> Value {
    serde_json::from_slice(b).unwrap()
}

#[test]
fn vulnrichment_auszug_log4shell() {
    let a = vulnrichment::auszug(&json_von(VR[0].1)).unwrap().unwrap();
    assert_eq!(a["cve"], "CVE-2021-44228");
    assert_eq!(a["status"], "PUBLISHED");
    assert_eq!(a["adp_aktualisiert"], "2025-02-04T14:24:34.308Z");
    assert_eq!(a["ssvc"]["exploitation"], "active");
    assert_eq!(a["ssvc"]["automatable"], "yes");
    assert_eq!(a["ssvc"]["technical_impact"], "total");
    assert_eq!(a["kev"]["date_added"], "2021-12-10");
    assert_eq!(a["cvss"][0]["version"], "3.1");
    assert_eq!(a["cvss"][0]["score"], 10.0);
    assert_eq!(a["cvss"][0]["schweregrad"], "CRITICAL");
    assert_eq!(a["cves"], json!(["CVE-2021-44228"]));
}

#[test]
fn vulnrichment_cvss4_cwe_und_ohne_kev() {
    let a = vulnrichment::auszug(&json_von(VR[4].1)).unwrap().unwrap();
    let versionen: Vec<&str> = a["cvss"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| c["version"].as_str().unwrap())
        .collect();
    assert_eq!(versionen, ["4.0", "3.1"]);
    assert_eq!(a["cwes"][0]["id"], "CWE-918");
    assert!(a["kev"].is_null());
    let alt = vulnrichment::auszug(&json_von(VR[2].1)).unwrap().unwrap();
    assert_eq!(alt["cwes"][0]["id"], "CWE-125");
    assert_eq!(alt["cpes"].as_array().unwrap().len(), 1);
    let pan = vulnrichment::auszug(&json_von(VR[1].1)).unwrap().unwrap();
    assert_eq!(pan["cpes"].as_array().unwrap().len(), 3);
    assert_eq!(pan["cvss"], json!([]));
}

#[test]
fn vulnrichment_zurueckgezogen_ohne_adp_ist_none() {
    assert_eq!(vulnrichment::auszug(&json_von(VR[5].1)).unwrap(), None);
    assert!(vulnrichment::auszug(&json!({"dataType": "x"})).is_err());
}

#[test]
fn vulnrichment_ssvc_werte_klein() {
    let mut v = json_von(VR[3].1);
    let opts = v
        .pointer_mut("/containers/adp/0/metrics/0/other/content/options")
        .expect("SSVC-Optionen im Fixture");
    *opts =
        json!([{"Exploitation": "None"}, {"Automatable": "No"}, {"Technical Impact": "Partial"}]);
    let a = vulnrichment::auszug(&v).unwrap().unwrap();
    assert_eq!(a["ssvc"]["exploitation"], "none");
    assert_eq!(a["ssvc"]["automatable"], "no");
    assert_eq!(a["ssvc"]["technical_impact"], "partial");
}

#[test]
fn vulnrichment_entpackt_zu_gross_ist_fehler() {
    let gz = archiv();
    let alles = Auswahl::Teil { teil: 1, teile: 1 };
    assert!(vulnrichment::archiv_lesen_begrenzt(&gz[..], alles, 1 << 24).is_ok());
    // Abgeschnitten an einer Blockgrenze darf nicht wie ein sauberes Ende
    // aussehen.
    let e = vulnrichment::archiv_lesen_begrenzt(&gz[..], alles, 2048).unwrap_err();
    assert!(e.to_string().contains("entpackt größer als 2048"), "{e}");
}

#[test]
fn vulnrichment_archiv_teile_decken_alles_genau_einmal_ab() {
    let gz = archiv();
    let alle = vulnrichment::archiv_lesen(&gz[..], Auswahl::Teil { teil: 1, teile: 1 }).unwrap();
    assert_eq!(alle.dateien, 6);
    assert_eq!(alle.ohne_adp, 1);
    assert_eq!(alle.fehlerhaft, 0, "{:?}", alle.warnungen);
    assert_eq!(alle.eintraege.len(), 5);

    let mut gesehen: Vec<String> = Vec::new();
    for teil in 1..=3 {
        let e = vulnrichment::archiv_lesen(&gz[..], Auswahl::Teil { teil, teile: 3 }).unwrap();
        for a in &e.eintraege {
            let cve = a["cve"].as_str().unwrap();
            assert_eq!(vulnrichment::teil_von(cve, 3), teil - 1);
            gesehen.push(cve.to_owned());
        }
    }
    gesehen.sort();
    let mut erwartet: Vec<String> = alle
        .eintraege
        .iter()
        .map(|a| a["cve"].as_str().unwrap().to_owned())
        .collect();
    erwartet.sort();
    assert_eq!(gesehen, erwartet);
    assert!(vulnrichment::archiv_lesen(&gz[..], Auswahl::Teil { teil: 0, teile: 3 }).is_err());
    assert!(vulnrichment::archiv_lesen(&gz[..], Auswahl::Teil { teil: 4, teile: 3 }).is_err());
}

#[test]
fn vulnrichment_archiv_seit_behaelt_nur_geaenderte() {
    let gz = archiv();
    let e =
        vulnrichment::archiv_lesen(&gz[..], Auswahl::Seit(datetime!(2025-10-01 0:00 UTC))).unwrap();
    let mut cves: Vec<&str> = e
        .eintraege
        .iter()
        .map(|a| a["cve"].as_str().unwrap())
        .collect();
    cves.sort();
    // Log4Shell und PAN-OS: Record 2025-10-21; CVE-2025-32355: ADP 2026-03.
    assert_eq!(cves, ["CVE-2021-44228", "CVE-2024-3400", "CVE-2025-32355"]);
    let keine =
        vulnrichment::archiv_lesen(&gz[..], Auswahl::Seit(datetime!(2027-01-01 0:00 UTC))).unwrap();
    assert!(keine.eintraege.is_empty());
    assert_eq!(keine.dateien, 6);
}

#[test]
fn vulnrichment_archiv_fehlerfaelle() {
    // Kein gzip.
    assert!(
        vulnrichment::archiv_lesen(&b"kein archiv"[..], Auswahl::Teil { teil: 1, teile: 1 })
            .is_err()
    );
    // Ohne CVE-Dateien: falsches Archiv.
    let leer = tar_gz(&[("x/README.md", b"x")]);
    assert!(vulnrichment::archiv_lesen(&leer[..], Auswahl::Teil { teil: 1, teile: 1 }).is_err());
    // Kaputte Datei und falsche CVE im Pfad: gezählt und übersprungen.
    let gz = tar_gz(&[
        ("v/2021/44xxx/CVE-2021-44229.json", VR[0].1),
        ("v/2021/1xxx/CVE-2021-1000.json", b"{kaputt"),
        ("v/2025/0xxx/CVE-2025-0001.json", VR[3].1),
    ]);
    let e = vulnrichment::archiv_lesen(&gz[..], Auswahl::Teil { teil: 1, teile: 1 }).unwrap();
    assert_eq!(e.dateien, 3);
    assert_eq!(e.fehlerhaft, 2, "{:?}", e.warnungen);
    assert_eq!(e.eintraege.len(), 1);
}

#[test]
fn vulnrichment_lieferung_zerlegen() {
    let gz = archiv();
    let e = vulnrichment::archiv_lesen(&gz[..], Auswahl::Teil { teil: 1, teile: 1 }).unwrap();
    let lieferung = json!({"vulnrichment": {"art": "voll"}, "eintraege": e.eintraege});
    let z = vulnrichment::zerlegen(&serde_json::to_vec(&lieferung).unwrap()).unwrap();
    assert_eq!(z.saetze.len(), 5);
    let log4 = z
        .saetze
        .iter()
        .find(|s| s.schluessel == "CVE-2021-44228")
        .unwrap();
    assert_eq!(log4.quellzeit, Some(datetime!(2025-02-04 14:24:34.308 UTC)));
    let leer = vulnrichment::zerlegen(br#"{"vulnrichment":{},"eintraege":[]}"#).unwrap();
    assert!(leer.saetze.is_empty());
    assert!(vulnrichment::zerlegen(br#"{"eintraege":[]}"#).is_err());
}

#[test]
fn p0_ein_satz_je_cve() {
    let z = p0_itw::zerlegen(P0).unwrap();
    assert!(z.warnungen.is_empty(), "{:?}", z.warnungen);
    assert_eq!(z.saetze.len(), 8);
    let s = &z.saetze[0];
    assert_eq!(s.schluessel, "CVE-2026-125350");
    assert_eq!(s.inhalt["hersteller"], "Google");
    assert_eq!(s.inhalt["produkt"], "Chrome");
    assert_eq!(s.inhalt["typ"], "Memory Corruption");
    assert!(s.inhalt["entdeckt"].is_null(), "??? wird null");
    assert_eq!(s.inhalt["gepatcht"], "2026-11-09");
    assert_eq!(s.inhalt["cves"], json!(["CVE-2026-125350"]));
    assert_eq!(s.quellzeit, Some(datetime!(2026-11-09 0:00 UTC)));
    let mehrzeilig = z
        .saetze
        .iter()
        .find(|s| s.schluessel == "CVE-2024-30051")
        .unwrap();
    assert!(
        mehrzeilig.inhalt["gemeldet_von"]
            .as_str()
            .unwrap()
            .contains("\nzweite Zeile, mit Komma")
    );
    let ungepatcht = z
        .saetze
        .iter()
        .find(|s| s.schluessel == "CVE-2024-7262")
        .unwrap();
    assert_eq!(ungepatcht.quellzeit, None);
}

#[test]
fn p0_doppelte_und_ungueltige_zeilen_warnen() {
    let csv =
        "\u{feff}CVE,Vendor,Product\r\nCVE-2024-0001,A,B\r\nCVE-2024-0001,C,D\r\nkeine,E,F\r\n";
    let z = p0_itw::zerlegen(csv.as_bytes()).unwrap();
    assert_eq!(z.saetze.len(), 1);
    assert_eq!(z.saetze[0].inhalt["hersteller"], "A");
    assert_eq!(z.warnungen.len(), 2, "{:?}", z.warnungen);
    assert!(p0_itw::zerlegen(b"CVE,Vendor\r\nCVE-2024-0001,A\r\n").is_err());
    assert!(p0_itw::zerlegen(b"<html>Anmeldung</html>").is_err());
    assert!(p0_itw::zerlegen(b"CVE,Vendor,Product\r\n-,,\r\n").is_err());
}

#[test]
fn endoflife_ein_satz_je_produkt() {
    let z = endoflife::zerlegen(EOL).unwrap();
    assert!(z.warnungen.is_empty(), "{:?}", z.warnungen);
    let namen: Vec<&str> = z.saetze.iter().map(|s| s.schluessel.as_str()).collect();
    assert_eq!(namen, ["nginx", "python", "windows-server"]);
    let nginx = &z.saetze[0];
    assert!(nginx.inhalt["neueste_version"].is_string());
    assert_eq!(nginx.inhalt["releases"].as_array().unwrap().len(), 3);
    assert!(nginx.quellzeit.is_some());
    let win = &z.saetze[2];
    // `latest.date` fehlt überall: das jüngste `releaseDate` reicht.
    assert_eq!(win.inhalt["neueste_version"], "10.0.26100");
    assert_eq!(win.quellzeit, Some(datetime!(2024-11-01 0:00 UTC)));
}

#[test]
fn endoflife_fehler_und_warnungen() {
    assert!(endoflife::zerlegen(br#"{"result": {}}"#).is_err());
    assert!(endoflife::zerlegen(br#"{"result": []}"#).is_err());
    let z = endoflife::zerlegen(
        br#"{"total": 3, "result": [{"name": "a", "releases": []}, {"name": "", "releases": []}]}"#,
    )
    .unwrap();
    assert_eq!(z.saetze.len(), 1);
    assert_eq!(z.saetze[0].quellzeit, None);
    assert_eq!(z.warnungen.len(), 2, "{:?}", z.warnungen);
}

#[test]
fn repology_ein_satz_je_projekt_ohne_betreuer() {
    let z = repology::zerlegen("zstd", REPOLOGY).unwrap();
    assert_eq!(z.saetze.len(), 1);
    let s = &z.saetze[0];
    assert_eq!(s.schluessel, "zstd");
    assert_eq!(s.inhalt["anzahl"], 12);
    assert!(s.inhalt["neueste_version"].is_string());
    assert!(s.inhalt["verwundbar"].as_u64().unwrap() >= 2);
    assert!(s.inhalt["veraltet"].as_u64().unwrap() >= 3);
    assert!(!s.inhalt.to_string().contains("maintainers"));
    assert!(!s.inhalt.to_string().contains("@example.org"));
}

#[test]
fn repology_unbekannt_und_ungueltig() {
    let z = repology::zerlegen("gibtsnicht", b"[]").unwrap();
    assert!(z.saetze.is_empty());
    assert_eq!(z.warnungen.len(), 1);
    assert!(repology::zerlegen("zstd", br#"{"x":1}"#).is_err());
    assert!(repology::zerlegen("../api", b"[]").is_err());
}
