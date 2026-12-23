//! CVE-Verweise: welche CVEs ein Satz mit eigener Kennung (GHSA, OSV, EUVD,
//! USN, RHSA, Cisco, VMSA, Exploit-DB, Metasploit-Modul, ThreatFox, URLhaus,
//! Fortinet, Oracle, Ivanti, CISA-ICS, OTX-Pulse, BSI-WID, CSAF-Advisories aus
//! dem BSI-Aggregator, Meldungen von Sekoia AI Threat Watch) betrifft. Daraus entsteht die Verknüpfung `objekt` (art
//! `cve`) ↔ `objekt_quelle`, über die die zusammengeführte Sicht
//! (`/v1/objekt`, `qw_objekt`) auch diese Sätze findet.
//!
//! Dieselbe Funktion dient dem laufenden Schreiben (in der Transaktion des
//! Abrufs) und dem Nachtrag für vorhandene Sätze, damit beide nicht
//! auseinanderlaufen.
//!
//! Bewusst nur Felder, die die betroffenen CVEs nennen, keine Freitextsuche
//! (Beschreibungen erwähnen oft verwandte CVEs). Nicht verknüpft:
//! - Quellen mit CVE-ID als Schlüssel (`cve_org`, `nvd`, `cisa_kev`, `msrc`,
//!   `debian_tracker`, `rhel_vex`, `vulncheck_kev`, `poc_github`,
//!   `nuclei_templates`, `euvd_kev`, `vulnrichment`, `p0_itw`, `greynoise` mit CVE-
//!   Abfrage): die Sicht findet sie über den Schlüssel.
//! - `shadowserver`: Berichtszeilen nennen eigene Adressen. Sie sollen nicht
//!   in der zusammengeführten CVE-Sicht landen, die Konsumenten nach aussen
//!   weitergeben; wer sie braucht, fragt die Quelle direkt.
//! - `alpine_secdb`: ein Satz je Paket mit oft Hunderten CVEs; die Sicht
//!   bekäme zu jeder CVE die ganze Behebungsliste des Pakets. Wer Alpine
//!   braucht, fragt das Paket (`<zweig>/<repo>/<paket>`) direkt.
//!
//! Die Verknüpfung ist nur anhängend: nennt eine spätere Fassung eines Satzes
//! eine CVE nicht mehr, bleibt die Verknüpfung; der Satz selbst zeigt den
//! aktuellen Stand.

use serde_json::Value;

/// Wo eine Quelle ihre CVEs nennt.
enum Feld {
    /// Liste von Zeichenketten unter diesem Schlüssel.
    Liste(&'static str),
    /// Einzelne Zeichenkette.
    Text(&'static str),
    /// GHSA `identifiers`: Liste von `{type, value}`, nur `type = CVE`.
    GhsaIdentifiers,
}

/// Quellen mit eigenen Kennungen und ihre CVE-Felder.
const VERWEISE: &[(&str, &[Feld])] = &[
    ("ghsa", &[Feld::Text("cve_id"), Feld::GhsaIdentifiers]),
    ("osv", &[Feld::Liste("aliases"), Feld::Text("id")]),
    ("euvd", &[Feld::Liste("cves")]),
    ("euvd_exploited", &[Feld::Liste("cves")]),
    ("ubuntu_usn", &[Feld::Liste("cves")]),
    ("rhel_csaf", &[Feld::Liste("cves")]),
    ("cisco_psirt", &[Feld::Liste("cves")]),
    ("broadcom_vmsa", &[Feld::Liste("cves")]),
    ("exploitdb", &[Feld::Liste("cves")]),
    ("metasploit", &[Feld::Liste("cves")]),
    // abuse.ch: CVE-Kennungen aus den Tags eines IOCs bzw. einer URL.
    ("threatfox", &[Feld::Liste("cves")]),
    ("urlhaus", &[Feld::Liste("cves")]),
    ("fortinet_psirt", &[Feld::Liste("cves")]),
    ("oracle_cpu", &[Feld::Liste("cves")]),
    ("ivanti_advisory", &[Feld::Liste("cves")]),
    ("cisa_ics_csaf", &[Feld::Liste("cves")]),
    ("otx", &[Feld::Liste("cves")]),
    ("bsi_wid", &[Feld::Liste("cves")]),
    ("csaf_aggregator", &[Feld::Liste("cves")]),
    ("signature_base", &[Feld::Liste("cves")]),
    ("sigmahq", &[Feld::Liste("cves")]),
    // Sekoia AI Threat Watch: CVEs, die die Meldung nennt (`vulnerabilities`).
    ("ai_threat_watch", &[Feld::Liste("cves")]),
];

/// Quellen, deren Sätze auf CVEs verweisen können.
pub fn quellen_mit_verweisen() -> impl Iterator<Item = &'static str> {
    VERWEISE.iter().map(|(q, _)| *q)
}

/// Normalisierte CVE-ID (`CVE-JJJJ-NNNN…`, Großbuchstaben) oder `None`.
pub fn cve_normalisiert(text: &str) -> Option<String> {
    let s = text.trim().to_ascii_uppercase();
    let (j, n) = s.strip_prefix("CVE-")?.split_once('-')?;
    let gueltig = j.len() == 4
        && (4..=19).contains(&n.len())
        && j.bytes().chain(n.bytes()).all(|b| b.is_ascii_digit());
    gueltig.then_some(s)
}

/// CVEs, auf die ein Satz verweist: normalisiert, eindeutig, sortiert, ohne
/// den eigenen Schlüssel. Leer für Quellen ohne Verweisfelder.
pub fn cve_verweise(quelle: &str, schluessel: &str, inhalt: &Value) -> Vec<String> {
    let Some((_, felder)) = VERWEISE.iter().find(|(q, _)| *q == quelle) else {
        return Vec::new();
    };
    let mut roh: Vec<&str> = Vec::new();
    for feld in *felder {
        match feld {
            Feld::Liste(k) => {
                if let Some(a) = inhalt.get(k).and_then(Value::as_array) {
                    roh.extend(a.iter().filter_map(Value::as_str));
                }
            }
            Feld::Text(k) => roh.extend(inhalt.get(k).and_then(Value::as_str)),
            Feld::GhsaIdentifiers => {
                if let Some(a) = inhalt.get("identifiers").and_then(Value::as_array) {
                    roh.extend(
                        a.iter()
                            .filter(|i| {
                                i.get("type")
                                    .and_then(Value::as_str)
                                    .is_some_and(|t| t.eq_ignore_ascii_case("CVE"))
                            })
                            .filter_map(|i| i.get("value").and_then(Value::as_str)),
                    );
                }
            }
        }
    }
    let eigener = schluessel.trim().to_ascii_uppercase();
    let mut out: Vec<String> = roh
        .into_iter()
        .filter_map(cve_normalisiert)
        .filter(|c| *c != eigener)
        .collect();
    out.sort();
    out.dedup();
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn ghsa_cve_id_und_identifiers() {
        let i = json!({"cve_id": "CVE-2026-0002", "identifiers": [
            {"type": "GHSA", "value": "GHSA-aaaa-bbbb-cccc"},
            {"type": "CVE", "value": "cve-2026-0002"},
            {"type": "CVE", "value": "CVE-2026-0001"}]});
        assert_eq!(
            cve_verweise("ghsa", "GHSA-aaaa-bbbb-cccc", &i),
            ["CVE-2026-0001", "CVE-2026-0002"]
        );
        let ohne = json!({"cve_id": null, "identifiers": [{"type": "GHSA", "value": "x"}]});
        assert!(cve_verweise("ghsa", "GHSA-x", &ohne).is_empty());
    }

    #[test]
    fn osv_aliases_und_eigene_id() {
        let i = json!({"id": "GHSA-aaaa-bbbb-cccc", "aliases": ["CVE-2026-0003", "PYSEC-2026-1"]});
        assert_eq!(
            cve_verweise("osv", "GHSA-aaaa-bbbb-cccc", &i),
            ["CVE-2026-0003"]
        );
        // Ein OSV-Eintrag, der selbst eine CVE ist (z. B. Ökosystem "CVE"),
        // braucht keinen Verweis auf sich.
        let cve = json!({"id": "CVE-2026-0004", "aliases": []});
        assert!(cve_verweise("osv", "CVE-2026-0004", &cve).is_empty());
    }

    #[test]
    fn listenfeld_cves() {
        let i = json!({"cves": ["CVE-2026-0005", "CVE-2026-0005", "kaputt", 7]});
        for q in [
            "euvd",
            "euvd_exploited",
            "ubuntu_usn",
            "rhel_csaf",
            "cisco_psirt",
            "broadcom_vmsa",
            "exploitdb",
            "metasploit",
            "threatfox",
            "urlhaus",
            "fortinet_psirt",
            "oracle_cpu",
            "ivanti_advisory",
            "cisa_ics_csaf",
            "otx",
            "bsi_wid",
            "csaf_aggregator",
            "signature_base",
            "sigmahq",
            "ai_threat_watch",
        ] {
            assert_eq!(cve_verweise(q, "ID-1", &i), ["CVE-2026-0005"], "{q}");
        }
    }

    #[test]
    fn andere_quellen_ohne_verweise() {
        let i = json!({"cves": ["CVE-2026-0005"], "aliases": ["CVE-2026-0006"]});
        for q in [
            "nvd",
            "cve_org",
            "msrc",
            "alpine_secdb",
            "poc_github",
            "nuclei_templates",
            "euvd_kev",
            "hibp_breaches",
            "ezb_betrug",
            "malwarebazaar",
            "feodo",
            "vulnrichment",
            "p0_itw",
            "endoflife",
            "repology",
            "greynoise",
            "shadowserver",
            "unbekannt",
        ] {
            assert!(cve_verweise(q, "x", &i).is_empty(), "{q}");
        }
    }

    #[test]
    fn normalisierung() {
        assert_eq!(
            cve_normalisiert(" cve-2026-12345 ").as_deref(),
            Some("CVE-2026-12345")
        );
        for falsch in [
            "CVE-26-1234",
            "CVE-2026-123",
            "CVE-2026-12a4",
            "GHSA-1",
            "CVE-2026-",
        ] {
            assert_eq!(cve_normalisiert(falsch), None, "{falsch}");
        }
    }
}
