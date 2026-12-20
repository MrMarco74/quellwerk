//! Quellen aus einer einzigen Gesamtdatei je Takt, ohne Parameter: Exploit-DB
//! (`files_exploits.csv`), Metasploit (`modules_metadata_base.json`),
//! PoC-in-GitHub (ZIP des Repos) und nuclei-templates (`cves.json`).
//!
//! Ein Abruf ist eine Anfrage auf die ganze Datei; zerlegt wird mit dem
//! passenden Parser aus `parser`, dessen Warnungen ins Protokoll gehen. Einen
//! Erstbestand gibt es nicht: jeder Abruf bringt den ganzen Bestand.

use std::time::Duration;

use reqwest::header::HeaderMap;
use serde_json::Value;

use super::mit_warnungen;
use crate::http::Http;
use crate::{
    AbrufFehler, Abrufer, Auftrag, Datensatz, Lieferung, Seite, Seitenanfrage, Wiederholung,
    Zukunft,
};

/// Exploit-DB, CSV im GitLab-Repo `exploit-database/exploitdb` (gut 10 MB).
pub const URL_EXPLOITDB: &str =
    "https://gitlab.com/exploit-database/exploitdb/-/raw/main/files_exploits.csv";
/// Metasploit-Modul-Metadaten (gut 11 MB JSON).
pub const URL_METASPLOIT: &str = "https://raw.githubusercontent.com/rapid7/metasploit-framework/master/db/modules_metadata_base.json";
/// PoC-in-GitHub als ZIP des Hauptzweigs (knapp 14 MB).
pub const URL_POC_GITHUB: &str =
    "https://codeload.github.com/nomi-sec/PoC-in-GitHub/zip/refs/heads/master";
/// nuclei-templates, Index der Templates mit CVE-Bezug (gut 2 MB NDJSON).
pub const URL_NUCLEI_TEMPLATES: &str =
    "https://raw.githubusercontent.com/projectdiscovery/nuclei-templates/main/cves.json";

/// Welche Datei, welcher Parser.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Format {
    ExploitDb,
    Metasploit,
    PocGithub,
    NucleiTemplates,
}

impl Format {
    /// Eingebaute Adresse der Datei.
    pub fn url(self) -> &'static str {
        match self {
            Format::ExploitDb => URL_EXPLOITDB,
            Format::Metasploit => URL_METASPLOIT,
            Format::PocGithub => URL_POC_GITHUB,
            Format::NucleiTemplates => URL_NUCLEI_TEMPLATES,
        }
    }

    fn zerlegen(self, bytes: &[u8]) -> parser::Ergebnis<parser::Zerlegung> {
        match self {
            Format::ExploitDb => parser::exploitdb::zerlegen(bytes),
            Format::Metasploit => parser::metasploit::zerlegen(bytes),
            Format::PocGithub => parser::poc_github::zerlegen(bytes),
            Format::NucleiTemplates => parser::nuclei_templates::zerlegen(bytes),
        }
    }
}

#[derive(Debug)]
pub struct Gesamtdatei {
    quelle: String,
    anbieter: String,
    url: String,
    format: Format,
    http: Http,
    wiederholung: Wiederholung,
}

impl Gesamtdatei {
    pub fn neu(quelle: &str, anbieter: &str, url: &str, format: Format, http: Http) -> Self {
        Self {
            quelle: quelle.to_owned(),
            anbieter: anbieter.to_owned(),
            url: url.to_owned(),
            format,
            http,
            wiederholung: Wiederholung::STANDARD,
        }
    }

    pub fn mit_wiederholung(mut self, w: Wiederholung) -> Self {
        self.wiederholung = w;
        self
    }
}

impl Abrufer for Gesamtdatei {
    fn quelle_id(&self) -> &str {
        &self.quelle
    }

    fn anbieter(&self) -> &str {
        &self.anbieter
    }

    fn standard_takt(&self) -> Duration {
        Duration::from_secs(24 * 3600)
    }

    fn seiten<'a>(
        &'a self,
        auftrag: &'a Auftrag,
    ) -> Zukunft<'a, Result<Vec<Seitenanfrage>, AbrufFehler>> {
        Box::pin(async move {
            super::ohne_parameter(&self.quelle, auftrag)?;
            Ok(vec![Seitenanfrage {
                url: self.url.clone(),
                daten: Value::Null,
            }])
        })
    }

    fn seite_holen<'a>(
        &'a self,
        anfrage: &'a Seitenanfrage,
    ) -> Zukunft<'a, Result<Seite, AbrufFehler>> {
        Box::pin(async move {
            let inhalt = self
                .http
                .holen(&anfrage.url, HeaderMap::new(), false)
                .await?
                .unwrap_or_default();
            Ok(Seite {
                inhalt,
                weitere: Vec::new(),
            })
        })
    }

    fn zerlegen(&self, lieferung: &Lieferung) -> Result<Vec<Datensatz>, AbrufFehler> {
        mit_warnungen(&self.quelle, self.format.zerlegen(&lieferung.inhalt))
    }

    fn wiederholung(&self) -> Wiederholung {
        self.wiederholung
    }
}
