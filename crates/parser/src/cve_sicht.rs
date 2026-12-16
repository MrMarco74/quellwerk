//! Zusammengeführte Sicht CVE: Widerspruchsmarke.
//!
//! Zusammengeführt wird nur über die CVE-ID; quellwerk urteilt nicht, welcher
//! Wert stimmt (§11). Markiert wird, wo sich Quellen widersprechen, derzeit der
//! CVSS-Basiswert je CVSS-Version zwischen NVD (eigene Bewertung, `Primary`) und
//! CNA (Hersteller bzw. Vergabestelle: aus dem CVE.org-Datensatz, ersatzweise
//! die von NVD übernommene `Secondary`-Bewertung der CNA).

use std::collections::BTreeMap;

use serde_json::{Map, Value, json as j};

/// CVSS-Versionen: (Schlüssel in der Marke, NVD-Feld, CNA-Feld in CVE JSON 5).
const VERSIONEN: [(&str, &str, &str); 4] = [
    ("cvss_v40", "cvssMetricV40", "cvssV4_0"),
    ("cvss_v31", "cvssMetricV31", "cvssV3_1"),
    ("cvss_v30", "cvssMetricV30", "cvssV3_0"),
    ("cvss_v2", "cvssMetricV2", "cvssV2_0"),
];

/// Basiswerte je Version aus einem NVD-CVE-Objekt (`Primary` = NVD selbst,
/// `Secondary` = übernommene Bewertung anderer, meist der CNA).
fn nvd_werte(nvd: &Value, art: &str) -> BTreeMap<&'static str, f64> {
    let mut werte = BTreeMap::new();
    let Some(metriken) = nvd.get("metrics") else {
        return werte;
    };
    for (name, feld, _) in VERSIONEN {
        let Some(liste) = metriken.get(feld).and_then(Value::as_array) else {
            continue;
        };
        if let Some(w) = liste
            .iter()
            .filter(|m| m.get("type").and_then(Value::as_str) == Some(art))
            .find_map(|m| m.pointer("/cvssData/baseScore").and_then(Value::as_f64))
        {
            werte.insert(name, w);
        }
    }
    werte
}

/// Basiswerte je Version aus dem CNA-Container eines CVE.org-Datensatzes.
fn cna_werte(cve_org: &Value) -> BTreeMap<&'static str, f64> {
    let mut werte = BTreeMap::new();
    let Some(metriken) = cve_org
        .pointer("/containers/cna/metrics")
        .and_then(Value::as_array)
    else {
        return werte;
    };
    for (name, _, feld) in VERSIONEN {
        if let Some(w) = metriken
            .iter()
            .find_map(|m| m.get(feld)?.get("baseScore")?.as_f64())
        {
            werte.insert(name, w);
        }
    }
    werte
}

/// Widerspruchsmarke aus den aktuellen Sätzen von NVD und CVE.org, z. B.
/// `{"cvss_v31": {"nvd": 9.8, "cna": 7.5}}`; `None`, wenn nichts widerspricht.
pub fn widerspruch(nvd: Option<&Value>, cve_org: Option<&Value>) -> Option<Value> {
    let nvd_eigen = nvd.map(|n| nvd_werte(n, "Primary")).unwrap_or_default();
    let mut cna = cve_org.map(cna_werte).unwrap_or_default();
    if let Some(n) = nvd {
        for (version, w) in nvd_werte(n, "Secondary") {
            cna.entry(version).or_insert(w);
        }
    }
    let mut marke = Map::new();
    for (version, n) in &nvd_eigen {
        if let Some(c) = cna.get(version)
            && (n - c).abs() > 0.05
        {
            marke.insert((*version).to_owned(), j!({ "nvd": n, "cna": c }));
        }
    }
    (!marke.is_empty()).then_some(Value::Object(marke))
}
