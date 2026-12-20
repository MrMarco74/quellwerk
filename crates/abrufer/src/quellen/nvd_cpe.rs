//! CPE-Wörterbuch der NVD über die CPE-API 2.0 (`/rest/json/cpes/2.0`).
//!
//! Ein Satz je CPE-Name (Schlüssel `cpeName`, Quellzeit `lastModified`, Inhalt
//! das `cpe`-Objekt; siehe [`parser::nvd_cpe`]). Anbieter wie NVD (`nist`, ein
//! gemeinsames Limit und derselbe API-Schlüssel).
//!
//! Parametersätze:
//! - `{"art": "geaendert", "tage": N, "ueberlappung_s": S}`: alle CPE-Namen,
//!   die seit dem letzten erfolgreichen Lauf dieses Parametersatzes geändert
//!   wurden (`lastModStartDate`/`lastModEndDate`), Beginn = letzter Erfolg − S
//!   Sekunden (Standard 3600), ohne bekannten Erfolg N Tage zurück (Standard 2).
//!   Wie bei NVD in Fenster zu höchstens 120 Tagen geteilt, Seiten zu 10 000
//!   parallel bis zum Anbieterlimit. Anders als bei NVD reicht der Rückblick
//!   höchstens [`RUECKBLICK_MAX_TAGE`] Tage: ein Abruf hält alle Seiten im
//!   Speicher (gut 40 MB je volle Seite, roh und zerlegt), und in 120 Tagen
//!   ändern sich rund 90 000 Namen. Liegt der letzte Erfolg weiter zurück,
//!   beginnt das Fenster dort mit einer Warnung; die Lücke schließt ein erneuter
//!   Vollbestand (unveränderte Sätze schreibt die Ablage nicht neu).
//! - `{"art": "voll", "start": S, "seiten": K}`: Vollbestand ohne Datumsfilter
//!   (Erstbestand, nur auf Anforderung): K Seiten zu 10 000 (Standard 4,
//!   höchstens 5) ab `startIndex` S (Standard 0). Stücke S = 0, 40 000, 80 000,
//!   … bis `totalResults` (Dezember 2026 rund 1,9 Mio., also 48 Stücke). Ein
//!   Stück zu 4 Seiten hält rund 20 MB roh und 130 MB zerlegt im Speicher.
//!
//! Der API-Schlüssel geht als Kopfzeile `apiKey` mit (sensibel markiert).

use std::sync::Arc;
use std::time::Duration;

use reqwest::header::{HeaderMap, HeaderName};
use serde_json::{Value, json};
use time::OffsetDateTime;

use super::nvd::{aenderungsbeginn, fenster_ab, url_mit};
use super::{datensaetze, nur_felder, parameterfehler, zahl, zerlegfehler};
use crate::http::{Geheimnis, Http};
use crate::{
    AbrufFehler, Abrufer, Auftrag, Datensatz, IntakeBuch, Lieferung, Seite, Seitenanfrage, Uhr,
    Wiederholung, Zukunft,
};

pub const URL: &str = "https://services.nvd.nist.gov/rest/json/cpes/2.0";
/// Größte Seite laut API (`resultsPerPage` über 10 000 ergibt 404).
pub const MAX_JE_SEITE: u64 = 10_000;
/// Längster Rückblick der Änderungsabfrage (Speichergrenze, siehe oben).
pub const RUECKBLICK_MAX_TAGE: u64 = 30;
/// Rückblick ohne bekannten Erfolg (Standard).
pub const RUECKBLICK_TAGE: u64 = 2;
/// Seiten je Stück des Vollbestands (Standard und Höchstwert).
pub const VOLL_SEITEN: u64 = 4;
pub const VOLL_SEITEN_MAX: u64 = 5;

pub struct NvdCpe {
    quelle: String,
    anbieter: String,
    basis: String,
    api_schluessel: Option<Geheimnis>,
    uhr: Arc<dyn Uhr>,
    http: Http,
    je_seite: u64,
    wiederholung: Wiederholung,
    buch: Option<Arc<dyn IntakeBuch>>,
}

impl std::fmt::Debug for NvdCpe {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NvdCpe")
            .field("quelle", &self.quelle)
            .field("anbieter", &self.anbieter)
            .field("basis", &self.basis)
            .field("api_schluessel", &self.api_schluessel)
            .field("je_seite", &self.je_seite)
            .field("buch", &self.buch.is_some())
            .finish_non_exhaustive()
    }
}

impl NvdCpe {
    pub fn neu(
        quelle: &str,
        anbieter: &str,
        basis: &str,
        api_schluessel: Option<Geheimnis>,
        uhr: Arc<dyn Uhr>,
        http: Http,
    ) -> Self {
        Self {
            quelle: quelle.to_owned(),
            anbieter: anbieter.to_owned(),
            basis: basis.to_owned(),
            api_schluessel,
            uhr,
            http,
            je_seite: MAX_JE_SEITE,
            wiederholung: Wiederholung::STANDARD,
            buch: None,
        }
    }

    /// Intake-Buch für den letzten Erfolg je Parametersatz (Änderungsabfrage).
    pub fn mit_buch(mut self, buch: Arc<dyn IntakeBuch>) -> Self {
        self.buch = Some(buch);
        self
    }

    pub fn mit_wiederholung(mut self, w: Wiederholung) -> Self {
        self.wiederholung = w;
        self
    }

    /// Seitengröße (1..=10 000); kleiner nur für Tests.
    pub fn mit_seitengroesse(mut self, je_seite: u64) -> Self {
        self.je_seite = je_seite.clamp(1, MAX_JE_SEITE);
        self
    }

    fn fenster_anfrage(&self, von: &str, bis: &str, start: u64) -> Seitenanfrage {
        Seitenanfrage {
            url: url_mit(
                &self.basis,
                &[
                    ("lastModStartDate", von.to_owned()),
                    ("lastModEndDate", bis.to_owned()),
                    ("resultsPerPage", self.je_seite.to_string()),
                    ("startIndex", start.to_string()),
                ],
            ),
            daten: json!({ "art": "geaendert", "von": von, "bis": bis, "start": start }),
        }
    }

    /// Seite des Vollbestands ab `start`; `anfang`/`ende` begrenzen das Stück.
    fn voll_anfrage(&self, start: u64, anfang: u64, ende: u64) -> Seitenanfrage {
        Seitenanfrage {
            url: url_mit(
                &self.basis,
                &[
                    ("resultsPerPage", self.je_seite.to_string()),
                    ("startIndex", start.to_string()),
                ],
            ),
            daten: json!({ "art": "voll", "start": start, "anfang": anfang, "ende": ende }),
        }
    }

    /// Beginn der Änderungsabfrage, höchstens [`RUECKBLICK_MAX_TAGE`] zurück.
    async fn aenderung_ab(&self, p: &Value) -> Result<OffsetDateTime, AbrufFehler> {
        let jetzt = self.uhr.jetzt();
        let beginn =
            aenderungsbeginn(self.buch.as_ref(), &self.quelle, p, jetzt, RUECKBLICK_TAGE).await?;
        let fruehestens = jetzt - time::Duration::days(RUECKBLICK_MAX_TAGE as i64);
        if beginn < fruehestens {
            tracing::warn!(
                quelle = %self.quelle,
                beginn = %beginn,
                fruehestens = %fruehestens,
                "letzter Erfolg zu lange her, Rückblick gekappt: Lücke per Vollbestand schließen"
            );
            return Ok(fruehestens);
        }
        Ok(beginn)
    }

    fn pruefen(&self, p: &Value) -> Result<(), AbrufFehler> {
        match p.get("art").and_then(Value::as_str) {
            Some("geaendert") => {
                nur_felder(&self.quelle, p, &["art", "tage", "ueberlappung_s"])?;
                zahl(
                    &self.quelle,
                    p,
                    "tage",
                    RUECKBLICK_TAGE,
                    1..=RUECKBLICK_MAX_TAGE,
                )?;
                zahl(&self.quelle, p, "ueberlappung_s", 3600, 0..=86_400)?;
                Ok(())
            }
            Some("voll") => {
                nur_felder(&self.quelle, p, &["art", "start", "seiten"])?;
                zahl(&self.quelle, p, "start", 0, 0..=u64::MAX)?;
                zahl(&self.quelle, p, "seiten", VOLL_SEITEN, 1..=VOLL_SEITEN_MAX)?;
                Ok(())
            }
            _ => Err(parameterfehler(&self.quelle, p)),
        }
    }
}

impl Abrufer for NvdCpe {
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
            let p = &auftrag.parametersatz;
            self.pruefen(p)?;
            if p["art"] == "voll" {
                let start = zahl(&self.quelle, p, "start", 0, 0..=u64::MAX)?;
                let seiten = zahl(&self.quelle, p, "seiten", VOLL_SEITEN, 1..=VOLL_SEITEN_MAX)?;
                let ende = start.saturating_add(seiten * self.je_seite);
                return Ok(vec![self.voll_anfrage(start, start, ende)]);
            }
            let beginn = self.aenderung_ab(p).await?;
            Ok(fenster_ab(beginn, self.uhr.jetzt())
                .iter()
                .map(|(von, bis)| self.fenster_anfrage(von, bis, 0))
                .collect())
        })
    }

    fn seite_holen<'a>(
        &'a self,
        anfrage: &'a Seitenanfrage,
    ) -> Zukunft<'a, Result<Seite, AbrufFehler>> {
        Box::pin(async move {
            let mut kopf = HeaderMap::new();
            if let Some(s) = &self.api_schluessel {
                kopf.insert(HeaderName::from_static("apikey"), s.kopfwert("")?);
            }
            let inhalt = self
                .http
                .holen(&anfrage.url, kopf, false)
                .await?
                .unwrap_or_default();
            let d = &anfrage.daten;
            let mut weitere = Vec::new();
            if d["art"] == "geaendert" && d["start"] == 0 {
                // Zerlegt prüft die Seite schon beim Abruf; hier zählt nur
                // `totalResults` (die Sätze verfallen sofort wieder).
                let gesamt = parser::nvd_cpe::seite(&inhalt)
                    .map_err(zerlegfehler)?
                    .gesamt;
                let (von, bis) = (
                    d["von"].as_str().unwrap_or_default(),
                    d["bis"].as_str().unwrap_or_default(),
                );
                let mut start = self.je_seite;
                while start < gesamt {
                    weitere.push(self.fenster_anfrage(von, bis, start));
                    start += self.je_seite;
                }
            } else if d["art"] == "voll" && d["start"] == d["anfang"] {
                let gesamt = parser::nvd_cpe::seite(&inhalt)
                    .map_err(zerlegfehler)?
                    .gesamt;
                let anfang = d["anfang"].as_u64().unwrap_or_default();
                let ende = d["ende"].as_u64().unwrap_or_default().min(gesamt);
                let mut start = anfang.saturating_add(self.je_seite);
                while start < ende {
                    weitere.push(self.voll_anfrage(start, anfang, ende));
                    start += self.je_seite;
                }
            }
            Ok(Seite { inhalt, weitere })
        })
    }

    fn zerlegen(&self, lieferung: &Lieferung) -> Result<Vec<Datensatz>, AbrufFehler> {
        datensaetze(parser::nvd_cpe::zerlegen(&lieferung.inhalt))
    }

    fn wiederholung(&self) -> Wiederholung {
        self.wiederholung
    }
}
