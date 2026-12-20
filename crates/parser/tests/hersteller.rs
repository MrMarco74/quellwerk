//! Parser-Tests der Hersteller-Advisories Cisco und Broadcom mit echten
//! Antworten vom 20.12.2026:
//! - `cisco_psirt.xml`: der RSS-Feed, gekürzt auf vier der 50 Einträge
//!   (High mit fünf CVEs, Informational ohne CVE-Zeile, Critical, Meraki).
//! - `broadcom_vc.json`: Segment VC, drei neueste Einträge (Seite zu 3).
//! - `broadcom_va.json`: Segment VA, vier Einträge (Revision `.1`, Tanzu ohne
//!   VMSA-Kennung, leeres `affectedCve`).
//! - `broadcom_alt.json`: zusammengestellt aus drei der ältesten VC-Einträge
//!   (2007/2008, CVE-Liste ohne Trenner, `supportProducts` null) und einem
//!   Tanzu-Eintrag mit `updated` ohne Sekunden.
//! - `fortinet_psirt.xml`: FortiGuard-RSS, fünf der 50 Einträge; beim vierten
//!   (FG-IR-26-293) ist `csaf:link` entfernt, beim fünften (FG-IR-26-291) zeigt
//!   er auf einen fremden Host (beides von Hand, für die Feed-Sätze).
//! - `fortinet_fg-ir-26-280.json`: CSAF 2.1 zu FG-IR-26-280 (Danksagung
//!   anonymisiert).
//! - `oracle_rss.xml`: Oracle-RSS, sieben der 132 Einträge (CSPU Dezember mit
//!   falschem Link, CSPU November, CPU Oktober, zwei Security Alerts, CPU von
//!   2013, ein Eintrag von 2005 mit Zahl als `guid`).
//! - `oracle_cspunov2026.json`: CSAF der CSPU November 2026, gekürzt auf zwei
//!   Produktfamilien und fünf Schwachstellen, dazu von Hand eine sechste mit
//!   derselben CVE wie die erste und höherem Wert.
//! - `ivanti_advisory.xml`: Ivanti-Blog-RSS, drei der 19 Beiträge.

use parser::{
    ParseFehler, broadcom_vmsa, cisco_psirt, fortinet_psirt, ivanti_advisory, oracle_cpu,
};
use serde_json::json;
use time::macros::datetime;

const CISCO: &[u8] = include_bytes!("fixtures/cisco_psirt.xml");
const BC_VC: &[u8] = include_bytes!("fixtures/broadcom_vc.json");
const BC_VA: &[u8] = include_bytes!("fixtures/broadcom_va.json");
const BC_ALT: &[u8] = include_bytes!("fixtures/broadcom_alt.json");
const FORTI: &[u8] = include_bytes!("fixtures/fortinet_psirt.xml");
const FORTI_CSAF: &[u8] = include_bytes!("fixtures/fortinet_fg-ir-26-280.json");
const ORACLE: &[u8] = include_bytes!("fixtures/oracle_rss.xml");
const ORACLE_CSAF: &[u8] = include_bytes!("fixtures/oracle_cspunov2026.json");
const IVANTI: &[u8] = include_bytes!("fixtures/ivanti_advisory.xml");

#[test]
fn cisco_ein_satz_je_advisory() {
    let z = cisco_psirt::zerlegen(CISCO).unwrap();
    assert!(z.warnungen.is_empty(), "{:?}", z.warnungen);
    let ids: Vec<&str> = z.saetze.iter().map(|s| s.schluessel.as_str()).collect();
    assert_eq!(
        ids,
        [
            "cisco-sa-nginx-nov-2026-e8jska2s",
            "cisco-sa-notice-j8koP0jH",
            "cisco-sa-asaftd-vpn-rce-r4rHZ4QV",
            "cisco-sa-hardening-meraki-os-drbEX9GH",
        ]
    );
    let s = &z.saetze[0];
    // Quellzeit = pubDate (letzte Aktualisierung), als UTC gelesen.
    assert_eq!(s.quellzeit, Some(datetime!(2026-12-17 20:53:21 UTC)));
    let i = &s.inhalt;
    assert_eq!(i["id"], "cisco-sa-nginx-nov-2026-e8jska2s");
    assert_eq!(
        i["title"],
        "Vulnerabilities in nginx Affecting Cisco Products: November 2026"
    );
    assert_eq!(i["pubVersion"], "1.12");
    assert_eq!(i["pubDate"], "2026-12-17 20:53:21.0");
    assert_eq!(i["aktualisiert"], "2026-12-17T20:53:21Z");
    assert_eq!(
        i["guid"],
        "https://sec.cloudapps.cisco.com/security/center/content/CiscoSecurityAdvisory/cisco-sa-nginx-nov-2026-e8jska2s"
    );
    assert!(i["link"].as_str().unwrap().contains("vs_f="));
    assert_eq!(i["schweregrad"], "High");
    assert_eq!(
        i["cves"],
        json!([
            "CVE-2026-113425",
            "CVE-2026-121810",
            "CVE-2026-123007",
            "CVE-2026-123633",
            "CVE-2026-123634"
        ])
    );
    // Beschreibung mit ersetzten Entitäten: HTML.
    let b = i["description"].as_str().unwrap();
    assert!(b.starts_with("<p>On November 18, 2026"), "{b}");
    assert!(b.contains("href=\"https://nginx.org/"));

    // Informational: Schweregrad ja, keine CVE-Zeile.
    let hinweis = &z.saetze[1].inhalt;
    assert_eq!(hinweis["schweregrad"], "Informational");
    assert_eq!(hinweis["cves"], json!([]));
    assert_eq!(z.saetze[2].inhalt["schweregrad"], "Critical");
    assert_eq!(z.saetze[2].inhalt["cves"], json!(["CVE-2026-131524"]));
    assert_eq!(z.saetze[3].inhalt["cves"].as_array().unwrap().len(), 7);
}

#[test]
fn cisco_fehler_und_warnungen() {
    assert!(matches!(
        cisco_psirt::zerlegen(b"<html>gesperrt</html>"),
        Err(ParseFehler::Format(_))
    ));
    let leer = b"<rss><channel><title>x</title></channel></rss>";
    assert!(cisco_psirt::zerlegen(leer).is_err());
    // Ein Eintrag ohne Kennung und einer ohne Zeit werden übersprungen.
    let text = String::from_utf8(CISCO.to_vec())
        .unwrap()
        .replacen("cisco-sa-nginx-nov-2026-e8jska2s</guid>", "x</guid>", 1)
        .replacen("<pubDate>2026-12-16 16:00:53.0", "<pubDate>gestern", 1);
    let z = cisco_psirt::zerlegen(text.as_bytes()).unwrap();
    assert_eq!(z.saetze.len(), 2);
    assert_eq!(z.warnungen.len(), 2, "{:?}", z.warnungen);
}

#[test]
fn broadcom_kopf() {
    assert_eq!(
        broadcom_vmsa::seite(BC_VC).unwrap(),
        broadcom_vmsa::Seite {
            gesamt: 347,
            anzahl: 3,
            aeltester: Some(datetime!(2026-12-02 08:01:22.974914 UTC)),
        }
    );
    assert_eq!(broadcom_vmsa::seite(BC_VA).unwrap().gesamt, 5);
    // Jenseits des Bestands: leere Liste; unbekanntes Segment: totalCount 0.
    let jenseits =
        br#"{"success":true,"data":{"list":[],"pageInfo":{"totalCount":347,"currentPage":9}}}"#;
    let s = broadcom_vmsa::seite(jenseits).unwrap();
    assert_eq!((s.gesamt, s.anzahl, s.aeltester), (347, 0, None));
    let null = br#"{"success":true,"data":{"list":null,"pageInfo":{"totalCount":0}}}"#;
    assert_eq!(broadcom_vmsa::seite(null).unwrap().anzahl, 0);
    for falsch in [
        &br#"{"success":false,"data":null}"#[..],
        br#"{"success":true,"data":{"list":[]}}"#,
        b"<html></html>",
    ] {
        assert!(broadcom_vmsa::seite(falsch).is_err());
    }
}

#[test]
fn broadcom_ein_satz_je_advisory() {
    let z = broadcom_vmsa::zerlegen(BC_VC, Some("VC")).unwrap();
    assert!(z.warnungen.is_empty(), "{:?}", z.warnungen);
    let ids: Vec<&str> = z.saetze.iter().map(|s| s.schluessel.as_str()).collect();
    assert_eq!(ids, ["VMSA-2026-0012", "VMSA-2026-0013", "VMSA-2026-0009"]);
    let s = &z.saetze[0];
    assert_eq!(s.quellzeit, Some(datetime!(2026-12-18 10:36:15.563351 UTC)));
    let i = &s.inhalt;
    // Felder der Quelle unverändert …
    assert_eq!(i["documentId"], "VCDSA39937");
    assert_eq!(i["notificationId"], 39937);
    assert_eq!(i["severity"], "CRITICAL");
    assert_eq!(i["published"], "17 December 2026");
    assert_eq!(i["updated"], "2026-12-18T10:36:15.563351");
    assert!(i.get("totalRecords").is_none());
    // … dazu Kennung, Segment, Listen und Zeiten.
    assert_eq!(i["id"], "VMSA-2026-0012");
    assert_eq!(i["vmsa"], "VMSA-2026-0012");
    assert_eq!(i["segment"], "VC");
    assert_eq!(i["cves"].as_array().unwrap().len(), 13);
    assert_eq!(i["cves"][0], "CVE-2026-149556");
    assert_eq!(i["veroeffentlicht"], "2026-12-17");
    assert_eq!(i["aktualisiert"], "2026-12-18T10:36:15.563351Z");
    assert_eq!(i["produkte_gekuerzt"], true);
    // "VMSA-2026-0013 : …" (Leerzeichen vor dem Doppelpunkt).
    assert_eq!(z.saetze[1].inhalt["cves"], json!(["CVE-2026-126533"]));
}

#[test]
fn broadcom_revision_tanzu_und_leere_cves() {
    let z = broadcom_vmsa::zerlegen(BC_VA, Some("VA")).unwrap();
    assert!(z.warnungen.is_empty(), "{:?}", z.warnungen);
    let ids: Vec<&str> = z.saetze.iter().map(|s| s.schluessel.as_str()).collect();
    assert_eq!(
        ids,
        [
            "VMSA-2026-0005",
            "VADSA37431",
            "VMSA-2025-0011",
            "VMSA-2025-0002"
        ]
    );
    assert_eq!(z.saetze[0].inhalt["vmsa"], "VMSA-2026-0005.1");
    // Ohne VMSA-Kennung: Schlüssel documentId, kein Feld vmsa.
    assert!(z.saetze[1].inhalt.get("vmsa").is_none());
    assert_eq!(z.saetze[2].inhalt["cves"], json!([]));
    assert_eq!(z.saetze[2].inhalt["produkte_gekuerzt"], false);
}

#[test]
fn broadcom_alte_eintraege() {
    let z = broadcom_vmsa::zerlegen(BC_ALT, None).unwrap();
    assert!(z.warnungen.is_empty(), "{:?}", z.warnungen);
    let ids: Vec<&str> = z.saetze.iter().map(|s| s.schluessel.as_str()).collect();
    assert_eq!(
        ids,
        [
            "VMSA-2007-0005",
            "VMSA-2007-0006",
            "VMSA-2008-0001",
            "VTDSA23715"
        ]
    );
    let alt = &z.saetze[2].inhalt;
    // CVE-Liste ohne Trenner ("…CVE-2007-4572CVE-2007-5191…").
    let cves = alt["cves"].as_array().unwrap();
    assert!(cves.contains(&json!("CVE-2007-4572")));
    assert!(cves.contains(&json!("CVE-2007-5191")));
    assert!(alt["supportProducts"].is_null());
    assert_eq!(alt["produkte_gekuerzt"], false);
    assert!(alt.get("segment").is_none());
    // updated ohne Sekunden.
    assert_eq!(z.saetze[3].quellzeit, Some(datetime!(2019-11-14 00:00 UTC)));
}

#[test]
fn broadcom_unbrauchbare_eintraege() {
    let seite = json!({"success": true, "data": {"pageInfo": {"totalCount": 3}, "list": [
        {"title": "VMSA-2026-0001: a", "documentId": "VCDSA1", "updated": "2026-01-01T00:00:00"},
        {"title": "VMSA-2026-0002: b", "updated": "2026-01-01T00:00:00"},
        {"title": "VMSA-2026-0003: c", "documentId": "VCDSA3", "updated": "irgendwann"},
        {"title": "VMSA-2026-0001.1: a", "documentId": "VCDSA4", "updated": "2026-01-02T00:00:00"},
    ]}});
    let z = broadcom_vmsa::zerlegen(&serde_json::to_vec(&seite).unwrap(), Some("VC")).unwrap();
    let ids: Vec<&str> = z.saetze.iter().map(|s| s.schluessel.as_str()).collect();
    assert_eq!(ids, ["VMSA-2026-0001", "VMSA-2026-0001"]);
    // Zwei übersprungen, eine doppelte Kennung gemeldet.
    assert_eq!(z.warnungen.len(), 3, "{:?}", z.warnungen);
}

#[test]
fn fortinet_liste() {
    let (e, w) = fortinet_psirt::liste(FORTI).unwrap();
    assert!(w.is_empty(), "{w:?}");
    let ids: Vec<&str> = e.iter().map(|e| e.id.as_str()).collect();
    assert_eq!(
        ids,
        [
            "FG-IR-26-280",
            "FG-IR-26-292",
            "FG-IR-26-297",
            "FG-IR-26-293",
            "FG-IR-26-291"
        ]
    );
    // pubDate -0700, "Revised on" als UTC.
    assert_eq!(e[0].veroeffentlicht, datetime!(2026-12-09 07:00 UTC));
    assert_eq!(e[0].aktualisiert, datetime!(2026-12-18 0:00 UTC));
    assert_eq!(e[0].cvss, Some(9.8));
    assert_eq!(
        e[0].csaf.as_deref(),
        Some(
            "https://filestore.fortinet.com/fortiguard/psirt/csaf_path-confusion-vulnerability-in-gui_fg-ir-26-280.json"
        )
    );
    assert_eq!(e[3].csaf, None);
}

#[test]
fn fortinet_feed_nur_ohne_csaf() {
    let z = fortinet_psirt::feed_zerlegen(FORTI, fortinet_psirt::CSAF_BASIS).unwrap();
    let ids: Vec<&str> = z.saetze.iter().map(|s| s.schluessel.as_str()).collect();
    // Einträge mit gültigem CSAF-Link liefern hier nichts.
    assert_eq!(ids, ["FG-IR-26-293", "FG-IR-26-291"]);
    // Der fremde Link wird genannt, nicht geholt.
    assert_eq!(z.warnungen.len(), 1, "{:?}", z.warnungen);
    assert!(z.warnungen[0].contains("boese.example"));
    let i = &z.saetze[0].inhalt;
    assert_eq!(i["herkunft"], "feed");
    assert_eq!(
        i["link"],
        "https://fortiguard.fortinet.com/psirt/FG-IR-26-293"
    );
    assert!(i["cves"].is_array());
    assert!(i["titel"].as_str().unwrap().contains("clusterd"));
}

#[test]
fn fortinet_csaf_satz() {
    let url = "https://filestore.fortinet.com/fortiguard/psirt/x.json";
    let z = fortinet_psirt::csaf_zerlegen(FORTI_CSAF, "FG-IR-26-280", url).unwrap();
    assert_eq!(z.saetze.len(), 1);
    let s = &z.saetze[0];
    assert_eq!(s.schluessel, "FG-IR-26-280");
    assert_eq!(s.quellzeit, Some(datetime!(2026-12-18 0:00 UTC)));
    let i = &s.inhalt;
    assert_eq!(i["cves"], json!(["CVE-2026-142383"]));
    assert_eq!(i["cvss"], json!(9.8));
    assert_eq!(i["schweregrad"], "CRITICAL");
    assert_eq!(
        i["cvss_vektor"],
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H/E:H/RL:O/RC:C"
    );
    assert_eq!(i["produkte"], json!(["FortiWeb"]));
    assert_eq!(i["titel"], "Path confusion vulnerability in GUI");
    assert_eq!(
        i["link"],
        "https://fortiguard.fortinet.com/psirt/FG-IR-26-280"
    );
    assert_eq!(i["veroeffentlicht"], "2026-12-09T00:00:00Z");
    assert_eq!(i["csaf"], url);
    assert_eq!(i["herkunft"], "csaf");
    assert!(
        i["zusammenfassung"]
            .as_str()
            .unwrap()
            .contains("Path traversal")
    );
    // Ein Dokument, das sich anders ausweist als der Feed-Eintrag, liefert
    // keinen Satz unter fremdem Schlüssel.
    let e = fortinet_psirt::csaf_zerlegen(FORTI_CSAF, "FG-IR-26-292", url).unwrap_err();
    assert!(matches!(e, ParseFehler::Format(_)), "{e}");
    assert!(fortinet_psirt::csaf_zerlegen(b"{}", "FG-IR-26-280", url).is_err());
    assert!(fortinet_psirt::liste(b"<html></html>").is_err());
}

#[test]
fn oracle_liste_und_feed() {
    let (e, w) = oracle_cpu::liste(ORACLE).unwrap();
    assert!(w.is_empty(), "{w:?}");
    assert_eq!(e.len(), 7);
    let csaf: Vec<Option<&str>> = e.iter().map(|e| e.csaf.as_deref()).collect();
    assert_eq!(
        csaf,
        [
            Some("cspudec2026"),
            Some("cspunov2026"),
            Some("cpuoct2026"),
            None,
            None,
            None,
            None
        ]
    );
    let z = oracle_cpu::feed_zerlegen(ORACLE).unwrap();
    assert!(z.warnungen.is_empty(), "{:?}", z.warnungen);
    let ids: Vec<&str> = z.saetze.iter().map(|s| s.schluessel.as_str()).collect();
    assert_eq!(
        ids[..3],
        ["alert-cve-2026-35273", "alert-cve-2025-61882", "cpujan2013"]
    );
    assert_eq!(ids.len(), 4);
    let a = &z.saetze[1];
    assert_eq!(a.inhalt["cves"], json!(["CVE-2025-61882"]));
    assert_eq!(a.inhalt["art"], "alert");
    assert_eq!(a.quellzeit, Some(datetime!(2025-10-04 19:30:54 UTC)));
    assert_eq!(z.saetze[2].inhalt["art"], "cpu");
}

#[test]
fn oracle_csaf_satz() {
    let url = "https://www.oracle.com/docs/tech/security-alerts/cspunov2026csaf.json";
    let z = oracle_cpu::csaf_zerlegen(ORACLE_CSAF, "cspunov2026", url).unwrap();
    let s = &z.saetze[0];
    assert_eq!(s.schluessel, "cspunov2026");
    // Quellzeit = current_release_date (letzte Revision).
    assert_eq!(s.quellzeit, Some(datetime!(2026-12-04 17:00 UTC)));
    let i = &s.inhalt;
    assert_eq!(i["art"], "cspu");
    assert_eq!(
        i["link"],
        "https://www.oracle.com/security-alerts/cspunov2026.html"
    );
    assert_eq!(i["cves"].as_array().unwrap().len(), 5);
    assert_eq!(i["cvss"], json!(8.1));
    assert_eq!(i["schweregrad"], "HIGH");
    // Doppelte CVE: höchster Wert gilt.
    let erste = i["schwachstellen"]
        .as_array()
        .unwrap()
        .iter()
        .find(|v| v["cve"] == "CVE-2021-35043")
        .unwrap();
    assert_eq!(erste["cvss"], json!(8.1));
    assert!(!i["produkte"].as_array().unwrap().is_empty());
    // Falscher Name: kein Satz.
    assert!(oracle_cpu::csaf_zerlegen(ORACLE_CSAF, "cspudec2026", url).is_err());
    assert!(oracle_cpu::csaf_zerlegen(ORACLE_CSAF, "alertcve1", url).is_err());
}

#[test]
fn ivanti_ein_satz_je_beitrag() {
    let z = ivanti_advisory::zerlegen(IVANTI).unwrap();
    assert!(z.warnungen.is_empty(), "{:?}", z.warnungen);
    let ids: Vec<&str> = z.saetze.iter().map(|s| s.schluessel.as_str()).collect();
    assert_eq!(
        ids,
        [
            "december-2026-security-update",
            "november-2026-security-update",
            "october-2026-security-update"
        ]
    );
    let s = &z.saetze[0];
    assert_eq!(s.quellzeit, Some(datetime!(2026-12-08 15:11:59 UTC)));
    let i = &s.inhalt;
    assert_eq!(i["cves"], json!(["CVE-2026-141275", "CVE-2026-142393"]));
    assert_eq!(
        i["produkte"],
        json!([
            "Ivanti IT Service Management",
            "Ivanti Virtual Traffic Manager"
        ])
    );
    assert_eq!(i["advisories"].as_array().unwrap().len(), 2);
    assert!(i.get("cvss").is_none());
    assert!(ivanti_advisory::zerlegen(b"<rss><channel></channel></rss>").is_err());
}
