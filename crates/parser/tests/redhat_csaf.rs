//! Parser-Tests Red Hat CSAF mit gekürzten echten Dokumenten: ein VEX
//! (CVE-2026-33818, auf 14 Produkt-IDs gekürzt), ein Advisory
//! (RHSA-2026:99698) und die Anfänge der beiden `changes.csv`.

use parser::redhat_csaf;
use serde_json::Value;
use time::macros::datetime;

const VEX: &[u8] = include_bytes!("fixtures/redhat_vex.json");
const ADVISORY: &[u8] = include_bytes!("fixtures/redhat_advisory.json");
const LISTE_ADV: &[u8] = include_bytes!("fixtures/redhat_changes_advisories.csv");
const LISTE_VEX: &[u8] = include_bytes!("fixtures/redhat_changes_vex.csv");

fn namen(v: &Value) -> Vec<&str> {
    v.as_array()
        .unwrap()
        .iter()
        .map(|p| p["produkt"].as_str().unwrap())
        .collect()
}

#[test]
fn aenderungslisten_ohne_kopf_und_ohne_pruefsumme() {
    let (e, falsch) = redhat_csaf::aenderungen(LISTE_ADV).unwrap();
    assert_eq!(falsch, 0);
    assert_eq!(e.len(), 7);
    assert_eq!(e[0].pfad, "2026/rhsa-2026_99088.json");
    assert_eq!(e[0].zeit, datetime!(2026-12-20 09:19:08 UTC));
    // Verzeichnisjahr passt nicht zur ID: trotzdem gültig.
    assert!(e.iter().any(|e| e.pfad == "2025/rhsa-2024_6122.json"));
    assert!(e.iter().any(|e| e.pfad.contains("rhba-")));

    let (e, falsch) = redhat_csaf::aenderungen(LISTE_VEX).unwrap();
    assert_eq!((e.len(), falsch), (5, 0));
    assert_eq!(e[2].pfad, "2021/cve-2021-20329.json");
}

#[test]
fn aenderungsliste_ohne_gueltige_zeile_ist_fehler() {
    assert!(redhat_csaf::aenderungen(b"<html>Wartung</html>\n").is_err());
    let (e, falsch) =
        redhat_csaf::aenderungen(b"\"../x.json\",\"2026-12-20T09:19:08+00:00\"\n\"2026/cve-2026-1.json\",\"2026-12-20T09:19:08+00:00\"\n")
            .unwrap();
    assert_eq!((e.len(), falsch), (1, 1));
}

#[test]
fn vex_ein_satz_je_cve_reduziert() {
    let z = redhat_csaf::vex_zerlegen(VEX).unwrap();
    assert!(z.warnungen.is_empty(), "{:?}", z.warnungen);
    assert_eq!(z.saetze.len(), 1);
    let s = &z.saetze[0];
    assert_eq!(s.schluessel, "CVE-2026-33818");
    // Letzte inhaltliche Revision, nicht "Last generated version"
    // (current_release_date wäre 2026-12-20 06:39:33).
    assert_eq!(s.quellzeit, Some(datetime!(2026-12-04 10:02:27 UTC)));

    let i = &s.inhalt;
    assert_eq!(i["cve"], "CVE-2026-33818");
    assert_eq!(i["schweregrad"], "Important");
    assert_eq!(i["gesamtstatus"], "fixed");
    assert_eq!(i["cwe"]["id"], "CWE-776");
    assert_eq!(i["anzahl_ids"]["fixed"], 9);
    assert_eq!(i["anzahl_ids"]["known_affected"], 3);
    assert_eq!(i["anzahl_ids"]["known_not_affected"], 2);

    let ps = &i["produktstatus"];
    assert_eq!(
        namen(&ps["fixed"]),
        [
            "Red Hat Enterprise Linux Server (v. 7 ELS)",
            "Cryostat 4 on RHEL 9"
        ]
    );
    // RPM-Plattform: nur die Quellpakete, ohne Architektur-Endung.
    assert_eq!(
        ps["fixed"][0]["komponenten"],
        serde_json::json!(["rhc-1:0.2.4-5.el7_9.1", "rhc-docker-host-script-0:0.12-1.el7_9"])
    );
    assert_eq!(ps["fixed"][0]["cpe"], "cpe:/o:redhat:rhel_els:7");
    // Container: Digest und Architektur entfernt, drei IDs werden eine.
    assert_eq!(
        ps["fixed"][1]["komponenten"],
        serde_json::json!(["cryostat/cryostat-storage-rhel9"])
    );
    assert_eq!(ps["known_affected"].as_array().unwrap().len(), 2);
    assert_eq!(
        namen(&ps["known_not_affected"]),
        ["Red Hat Ansible Automation Platform 2.6 for RHEL 10"]
    );

    // Abhilfen zusammengefasst, none_available bleibt erhalten.
    let kat: Vec<&str> = i["remediations"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r["category"].as_str().unwrap())
        .collect();
    assert_eq!(
        kat,
        [
            "vendor_fix",
            "vendor_fix",
            "vendor_fix",
            "vendor_fix",
            "workaround",
            "none_available"
        ]
    );
    assert_eq!(i["scores"][0]["cvss_v3"]["baseScore"], 7.5);
    assert!(i["flags"][0]["label"] == "vulnerable_code_not_present");
    // Keine Rohdaten des Produktbaums im Satz.
    assert!(i.get("product_tree").is_none());
    assert!(!i.to_string().contains("@sha256:"));
}

#[test]
fn advisory_ein_satz_mit_cve_liste() {
    let z = redhat_csaf::advisory_zerlegen(ADVISORY).unwrap();
    assert!(z.warnungen.is_empty(), "{:?}", z.warnungen);
    assert_eq!(z.saetze.len(), 1);
    let s = &z.saetze[0];
    assert_eq!(s.schluessel, "RHSA-2026:99698");
    assert_eq!(s.quellzeit, Some(datetime!(2026-11-12 16:15:07 UTC)));

    let i = &s.inhalt;
    assert_eq!(i["id"], "RHSA-2026:99698");
    assert_eq!(i["typ"], "RHSA");
    assert_eq!(i["schweregrad"], "Important");
    assert!(
        i["titel"]
            .as_str()
            .unwrap()
            .starts_with("Red Hat Security Advisory: glib-networking")
    );
    assert!(
        i["zusammenfassung"]
            .as_str()
            .unwrap()
            .starts_with("An update for glib-networking")
    );
    assert_eq!(i["cves"], serde_json::json!(["CVE-2026-103963"]));
    assert_eq!(i["schwachstellen"][0]["cve"], "CVE-2026-103963");
    assert_eq!(i["erstveroeffentlicht"], "2026-11-12T16:15:07+00:00");
    // Rechtlicher Hinweis fällt weg.
    let notes: Vec<&str> = i["notes"]
        .as_array()
        .unwrap()
        .iter()
        .map(|n| n["category"].as_str().unwrap())
        .collect();
    assert_eq!(notes, ["summary", "general"]);
    // 17 IDs (Binärpakete je Architektur) werden zum Quellpaket.
    assert_eq!(i["anzahl_ids"]["fixed"], 17);
    assert_eq!(
        i["produktstatus"]["fixed"][0]["komponenten"],
        serde_json::json!(["glib-networking-0:2.80.0-3.el10_2.4"])
    );
}

#[test]
fn kaputtes_dokument_ist_fehler() {
    assert!(redhat_csaf::vex_zerlegen(b"{\"document\": 1}").is_err());
    assert!(redhat_csaf::advisory_zerlegen(b"nicht json").is_err());
}
