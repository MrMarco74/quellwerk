//! Parser-Tests mit gekürzten echten Beispieldateien (KEV, NVD, CVE.org) und
//! synthetischen Dateien (VulnCheck, lizenzierte Quelle) unter `fixtures/`.

use parser::{Ergebnis, ParseFehler, Satz, cisa_kev, cve_org, cve_sicht, nvd, vulncheck};
use serde_json::{Value, json};
use time::macros::{date, datetime};

const KEV: &[u8] = include_bytes!("fixtures/cisa_kev.json");
const CVE_ORG: &[u8] = include_bytes!("fixtures/cve_org.json");
const NVD_CVE: &[u8] = include_bytes!("fixtures/nvd_cve.json");
const NVD_SEITE: &[u8] = include_bytes!("fixtures/nvd_seite.json");
const NVD_ZAHL: &[u8] = include_bytes!("fixtures/nvd_zahl.json");
const VC_META: &[u8] = include_bytes!("fixtures/vulncheck_backup.json");
const VC_ZIP: &[u8] = include_bytes!("fixtures/vulncheck_kev.zip");

type Parser = fn(&[u8]) -> Ergebnis<Vec<Satz>>;
/// (Name, Parser, Datei, Anzahl, Stichprobenschlüssel, Quellzeit)
type Gueltig = (
    &'static str,
    Parser,
    &'static [u8],
    usize,
    &'static str,
    Option<time::OffsetDateTime>,
);
/// (Name, NVD, CVE.org, erwartete Marke)
type Widerspruchsfall<'a> = (&'a str, Option<&'a Value>, Option<&'a Value>, Option<Value>);

fn satz<'a>(saetze: &'a [Satz], schluessel: &str) -> &'a Satz {
    saetze
        .iter()
        .find(|s| s.schluessel == schluessel)
        .unwrap_or_else(|| panic!("Satz {schluessel} fehlt"))
}

/// Gültige Dateien: Anzahl Sätze, ein Stichprobenschlüssel mit Quellzeit.
#[test]
fn gueltige_dateien() {
    let faelle: [Gueltig; 6] = [
        (
            "kev",
            cisa_kev::zerlegen,
            KEV,
            4,
            "CVE-2024-3400",
            Some(datetime!(2024-04-12 00:00 UTC)),
        ),
        (
            "cve_org",
            cve_org::zerlegen,
            CVE_ORG,
            1,
            "CVE-2024-3400",
            Some(datetime!(2024-04-12 07:20:00.707 UTC)),
        ),
        (
            "nvd_cve",
            nvd::zerlegen,
            NVD_CVE,
            1,
            "CVE-2024-3400",
            Some(datetime!(2024-04-12 08:15:06.230 UTC)),
        ),
        (
            "nvd_seite",
            nvd::zerlegen,
            NVD_SEITE,
            3,
            "CVE-2009-2631",
            Some(datetime!(2009-12-04 11:30:00.437 UTC)),
        ),
        (
            "vulncheck",
            vulncheck::zerlegen_zip,
            VC_ZIP,
            3,
            "CVE-2024-3400",
            Some(datetime!(2024-04-12 00:00 UTC)),
        ),
        (
            // Zwei Einträge zur selben CVE: frühestes date_added gewinnt.
            "vulncheck_zusammengelegt",
            vulncheck::zerlegen_zip,
            VC_ZIP,
            3,
            "CVE-2023-0002",
            Some(datetime!(2023-02-01 00:00 UTC)),
        ),
    ];
    for (name, parser, bytes, anzahl, schluessel, quellzeit) in faelle {
        let saetze = parser(bytes).unwrap_or_else(|e| panic!("{name}: {e}"));
        assert_eq!(saetze.len(), anzahl, "{name}: Anzahl");
        assert_eq!(satz(&saetze, schluessel).quellzeit, quellzeit, "{name}");
        // Stabiler Schlüssel: zweimal zerlegt, gleiches Ergebnis.
        assert_eq!(parser(bytes).unwrap(), saetze, "{name}: stabil");
    }
}

/// Fehlformate liefern Fehler, nie eine leere Liste.
#[test]
fn fehlformate_sind_fehler() {
    let faelle: Vec<(&str, Parser, Vec<u8>)> = vec![
        ("kev_kein_json", cisa_kev::zerlegen, b"<html>".to_vec()),
        ("kev_feld_fehlt", cisa_kev::zerlegen, br#"{"title":"x"}"#.to_vec()),
        ("kev_leer", cisa_kev::zerlegen, br#"{"vulnerabilities":[]}"#.to_vec()),
        (
            "kev_ohne_cve",
            cisa_kev::zerlegen,
            br#"{"vulnerabilities":[{"dateAdded":"2024-01-01"}]}"#.to_vec(),
        ),
        (
            "kev_falsche_cve",
            cisa_kev::zerlegen,
            br#"{"vulnerabilities":[{"cveID":"CVE-1","dateAdded":"2024-01-01"}]}"#.to_vec(),
        ),
        (
            "kev_falsches_datum",
            cisa_kev::zerlegen,
            br#"{"vulnerabilities":[{"cveID":"CVE-2024-0001","dateAdded":"01.01.2024"}]}"#
                .to_vec(),
        ),
        ("cve_org_leer", cve_org::zerlegen, b"{}".to_vec()),
        (
            "cve_org_ohne_datum",
            cve_org::zerlegen,
            br#"{"dataType":"CVE_RECORD","cveMetadata":{"cveId":"CVE-2024-0001","state":"PUBLISHED"}}"#
                .to_vec(),
        ),
        ("nvd_html", nvd::zerlegen, b"<html>Fehler</html>".to_vec()),
        (
            "nvd_falsches_format",
            nvd::zerlegen,
            br#"{"format":"ANDERS","totalResults":0,"startIndex":0,"resultsPerPage":0,"vulnerabilities":[]}"#
                .to_vec(),
        ),
        (
            "nvd_leer_trotz_treffern",
            nvd::zerlegen,
            br#"{"format":"NVD_CVE","totalResults":5,"startIndex":0,"resultsPerPage":0,"vulnerabilities":[]}"#
                .to_vec(),
        ),
        ("vulncheck_kein_zip", vulncheck::zerlegen_zip, b"PK kaputt".to_vec()),
        (
            "vulncheck_ohne_cve",
            |b| vulncheck::zerlegen_eintraege(serde_json::from_slice(b).unwrap()),
            br#"[{"vendorProject":"x","cve":[]}]"#.to_vec(),
        ),
        (
            "vulncheck_leer",
            |b| vulncheck::zerlegen_eintraege(serde_json::from_slice(b).unwrap()),
            b"[]".to_vec(),
        ),
    ];
    for (name, parser, bytes) in faelle {
        match parser(&bytes) {
            Err(ParseFehler::Json(_) | ParseFehler::Format(_) | ParseFehler::Zip(_)) => {}
            Ok(s) => panic!("{name}: Fehler erwartet, bekam {} Sätze", s.len()),
        }
    }
}

#[test]
fn nvd_leeres_fenster_ist_gueltig() {
    let s = nvd::seite(
        br#"{"format":"NVD_CVE","totalResults":0,"startIndex":0,"resultsPerPage":0,"vulnerabilities":[]}"#,
    )
    .unwrap();
    assert_eq!((s.gesamt, s.saetze.len()), (0, 0));
}

#[test]
fn nvd_seite_kopf() {
    let s = nvd::seite(NVD_SEITE).unwrap();
    assert_eq!((s.gesamt, s.start, s.je_seite), (1248, 0, 3));
}

#[test]
fn nvd_zahl() {
    let s = nvd::zahl(
        NVD_ZAHL,
        "quartal:2025-Q1",
        date!(2025 - 01 - 01),
        date!(2025 - 03 - 31),
    )
    .unwrap();
    assert_eq!(s.schluessel, "quartal:2025-Q1");
    assert_eq!(s.quellzeit, Some(datetime!(2025-01-01 00:00 UTC)));
    assert_eq!(s.inhalt["totalResults"], 12412);
    assert!(nvd::zahl(b"{}", "x", date!(2025 - 01 - 01), date!(2025 - 03 - 31)).is_err());
}

#[test]
fn vulncheck_metadaten() {
    let url = vulncheck::backup_url(VC_META).unwrap();
    assert!(url.contains("X-Amz-Signature"));
    let ohne = vulncheck::metadaten_ohne_url(VC_META).unwrap();
    let text = String::from_utf8(ohne).unwrap();
    assert!(!text.contains("X-Amz-Signature"), "{text}");
    assert!(!text.contains("Signature="), "regionale Links: {text}");
    assert!(
        !text.contains("url_expires") && !text.contains("_benchmark"),
        "{text}"
    );
    assert!(text.contains("sha256"));
    assert!(vulncheck::backup_url(br#"{"data":[]}"#).is_err());
    assert!(vulncheck::backup_url(br#"{"data":[{"url":"ftp://x"}]}"#).is_err());
}

#[test]
fn vulncheck_zwei_cves_ein_eintrag() {
    let saetze = vulncheck::zerlegen_zip(VC_ZIP).unwrap();
    let a = satz(&saetze, "CVE-2023-0001");
    let b = satz(&saetze, "CVE-2023-0002");
    assert_eq!(a.inhalt["eintraege"].as_array().unwrap().len(), 1);
    assert_eq!(b.inhalt["eintraege"].as_array().unwrap().len(), 2);
}

fn nvd_metrik(art: &str, wert: f64) -> Value {
    json!({ "type": art, "source": "x", "cvssData": { "version": "3.1", "baseScore": wert } })
}

#[test]
fn widerspruch_cvss() {
    let nvd_echt: Value =
        serde_json::from_slice::<Value>(NVD_CVE).unwrap()["vulnerabilities"][0]["cve"].clone();
    let cve_echt: Value = serde_json::from_slice(CVE_ORG).unwrap();
    let cna_75 =
        json!({ "containers": { "cna": { "metrics": [ { "cvssV3_1": { "baseScore": 7.5 } } ] } } });
    let nvd_98 = json!({ "metrics": { "cvssMetricV31": [ nvd_metrik("Primary", 9.8) ] } });
    let nvd_98_sek_75 = json!({ "metrics": { "cvssMetricV31": [
        nvd_metrik("Secondary", 7.5), nvd_metrik("Primary", 9.8) ] } });

    let faelle: [Widerspruchsfall; 6] = [
        // Echte Beispieldateien: NVD und CNA beide 10.0, kein Widerspruch.
        ("echt", Some(&nvd_echt), Some(&cve_echt), None),
        (
            "nvd_gegen_cna",
            Some(&nvd_98),
            Some(&cna_75),
            Some(json!({ "cvss_v31": { "nvd": 9.8, "cna": 7.5 } })),
        ),
        (
            "nvd_gegen_secondary",
            Some(&nvd_98_sek_75),
            None,
            Some(json!({ "cvss_v31": { "nvd": 9.8, "cna": 7.5 } })),
        ),
        ("nur_nvd", Some(&nvd_98), None, None),
        ("nur_cna", None, Some(&cna_75), None),
        ("nichts", None, None, None),
    ];
    for (name, n, c, erwartet) in faelle {
        assert_eq!(cve_sicht::widerspruch(n, c), erwartet, "{name}");
    }
}
