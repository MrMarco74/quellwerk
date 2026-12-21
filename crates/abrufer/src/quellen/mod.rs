//! Echte Abrufer der Quellen von Scheibe 1: Teil 1 (CVE-Bezug: KEV, CVE.org,
//! NVD, NVD-CPE, VulnCheck, EPSS) und Teil 2 (Lage: Leak-Seiten, KonBriefing, SEC, Cloudflare
//! Radar, Meldungen über SearXNG) sowie Hersteller (MSRC, Red Hat CSAF,
//! CISA-CSAF der ICS-Advisories, Cisco PSIRT per RSS, VMware-Advisories über
//! das Broadcom-Portal, Fortinet PSIRT und Oracle CPU per RSS und CSAF, Ivanti
//! per Blog-RSS, CSAF-Anbieter aus dem BSI-Aggregator und die WID-Hinweise
//! des BSI),
//! Distributionen (Debian Security Tracker, Alpine secdb, Ubuntu USN), Paket-Advisories
//! (OSV, GitHub Security Advisories), ENISA EUVD, Exploit- und
//! Prüf-Hinweise aus Gesamtdateien (Exploit-DB, Metasploit, PoC-in-GitHub,
//! nuclei-templates), abuse.ch (ThreatFox, URLhaus, MalwareBazaar, Feodo
//! Tracker), Kataloge (SSVC-Tabellen von CERT/CC, MITRE CWE, MITRE ATT&CK),
//! Anreicherung (CISA Vulnrichment, Project Zero „0day In the Wild“,
//! endoflife.date, Repology nur auf Anforderung), beliebige RSS-/Atom-Feeds
//! aus einer festen Feedliste, Sekoia AI Threat Watch (KI-gestützte
//! Angriffe, JSON Feed) sowie Quellen mit Zugangsschlüssel (AlienVault
//! OTX, GreyNoise, Shadowserver) und einzelne Advisory-Seiten auf
//! Anforderung (mit SSRF-Schutz).
//!
//! Jeder Abruf nimmt seine Basisadresse im Konstruktor (Tests zeigen auf einen
//! lokalen Server). Zerlegt wird mit den reinen Parsern aus `parser`.

pub mod abusech;
pub mod advisory_seite;
pub mod ai_threat_watch;
pub mod alpine;
pub mod broadcom_vmsa;
pub mod cisa_csaf;
pub mod cisa_kev;
pub mod cisco_psirt;
pub mod cloudflare_radar;
pub mod csaf;
pub mod cve_org;
pub mod cwe;
pub mod debian;
pub mod endoflife;
pub mod epss;
pub mod euvd;
pub mod fortinet_psirt;
pub mod gesamtdatei;
pub mod ghsa;
pub mod greynoise;
pub mod ivanti_advisory;
pub mod konbriefing;
pub mod leakseiten;
pub mod mitre_attack;
pub mod msrc;
pub mod nvd;
pub mod nvd_cpe;
pub mod oracle_cpu;
pub mod osv;
pub mod otx;
pub mod p0_itw;
pub mod redhat_csaf;
pub mod regelarchiv;
pub mod repology;
pub mod rss;
pub mod searxng;
pub mod sec_edgar;
pub mod shadowserver;
pub mod ssvc_certcc;
pub mod ubuntu_usn;
pub mod vulncheck;
pub mod vulnrichment;

pub use abusech::{AbuseCh, Feodo};
pub use advisory_seite::{AdvisoryKonfig, AdvisorySeite};
pub use ai_threat_watch::AiThreatWatch;
pub use alpine::Alpine;
pub use broadcom_vmsa::BroadcomVmsa;
pub use cisa_csaf::CisaCsaf;
pub use cisa_kev::CisaKev;
pub use cisco_psirt::CiscoPsirt;
pub use cloudflare_radar::CloudflareRadar;
pub use csaf::Csaf;
pub use cve_org::{CveOrg, CveVorrat};
pub use cwe::Cwe;
pub use debian::Debian;
pub use endoflife::EndOfLife;
pub use epss::Epss;
pub use euvd::{Euvd, EuvdAusgenutzt};
pub use fortinet_psirt::FortinetPsirt;
pub use gesamtdatei::Gesamtdatei;
pub use ghsa::Ghsa;
pub use greynoise::Greynoise;
pub use ivanti_advisory::IvantiAdvisory;
pub use konbriefing::KonBriefing;
pub use leakseiten::{RansomLook, RansomwareLive};
pub use mitre_attack::MitreAttack;
pub use msrc::Msrc;
pub use nvd::Nvd;
pub use nvd_cpe::NvdCpe;
pub use oracle_cpu::OracleCpu;
pub use osv::Osv;
pub use otx::Otx;
pub use p0_itw::P0Itw;
pub use redhat_csaf::RedHatCsaf;
pub use regelarchiv::{RegelArchiv, Regelwerk};
pub use repology::Repology;
pub use rss::Rss;
pub use searxng::Searxng;
pub use sec_edgar::SecEdgar;
pub use shadowserver::Shadowserver;
pub use ssvc_certcc::SsvcCertcc;
pub use ubuntu_usn::UbuntuUsn;
pub use vulncheck::VulnCheck;
pub use vulnrichment::Vulnrichment;

use crate::{AbrufFehler, Auftrag, Datensatz};

/// Quellen ohne Parameter lehnen Parametersätze ab, statt sie still zu übergehen.
pub(crate) fn ohne_parameter(quelle: &str, auftrag: &Auftrag) -> Result<(), AbrufFehler> {
    match auftrag.parametersatz.as_object() {
        Some(o) if o.is_empty() => Ok(()),
        _ => Err(parameterfehler(quelle, &auftrag.parametersatz)),
    }
}

pub(crate) fn parameterfehler(quelle: &str, p: &serde_json::Value) -> AbrufFehler {
    AbrufFehler::Parametersatz(format!("{quelle}: {p}"))
}

pub(crate) fn datensaetze(
    saetze: parser::Ergebnis<Vec<parser::Satz>>,
) -> Result<Vec<Datensatz>, AbrufFehler> {
    Ok(saetze
        .map_err(|e| AbrufFehler::Zerlegen(e.to_string()))?
        .into_iter()
        .map(|s| Datensatz {
            schluessel: s.schluessel,
            quellzeit: s.quellzeit,
            inhalt: s.inhalt,
        })
        .collect())
}

pub(crate) fn zerlegfehler(e: parser::ParseFehler) -> AbrufFehler {
    AbrufFehler::Zerlegen(e.to_string())
}

/// Sätze einer [`parser::Zerlegung`]; ihre Warnungen gehen ins Protokoll.
pub(crate) fn mit_warnungen(
    quelle: &str,
    zerlegung: parser::Ergebnis<parser::Zerlegung>,
) -> Result<Vec<Datensatz>, AbrufFehler> {
    let z = zerlegung.map_err(zerlegfehler)?;
    for w in &z.warnungen {
        tracing::warn!(quelle, warnung = %w, "Zerlegen");
    }
    datensaetze(Ok(z.saetze))
}

/// Liest eine Zahl aus dem Parametersatz, mit Standard und Grenzen.
pub(crate) fn zahl(
    quelle: &str,
    p: &serde_json::Value,
    feld: &str,
    standard: u64,
    bereich: std::ops::RangeInclusive<u64>,
) -> Result<u64, AbrufFehler> {
    match p.get(feld) {
        None => Ok(standard),
        Some(v) => v.as_u64().filter(|n| bereich.contains(n)).ok_or_else(|| {
            AbrufFehler::Parametersatz(format!(
                "{quelle}: '{feld}' muss eine Zahl in {}..={} sein: {p}",
                bereich.start(),
                bereich.end()
            ))
        }),
    }
}

/// Prüft, dass ein Parametersatz nur bekannte Felder hat.
pub(crate) fn nur_felder(
    quelle: &str,
    p: &serde_json::Value,
    erlaubt: &[&str],
) -> Result<(), AbrufFehler> {
    let o = p.as_object().ok_or_else(|| parameterfehler(quelle, p))?;
    match o.keys().find(|k| !erlaubt.contains(&k.as_str())) {
        Some(k) => Err(AbrufFehler::Parametersatz(format!(
            "{quelle}: unbekanntes Feld '{k}' in {p}"
        ))),
        None => Ok(()),
    }
}
