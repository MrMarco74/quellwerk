//! Oracle Critical Patch Updates, Critical Security Patch Updates und
//! Security Alerts: RSS-Feed als Auswahl (und Quelle der Sätze für Security
//! Alerts und CPUs vor April 2022), je CPU/CSPU ab April 2022 das CSAF-Dokument,
//! ohne Schlüssel. Einzelheiten in [`parser::oracle_cpu`].
//!
//! Parametersätze:
//! - `{"art": "aktuell", "tage": N}` (im Takt): CSAF-Dokumente der CPU/CSPU,
//!   die in den letzten N Tagen erschienen sind (Standard 45, höchstens 400),
//!   damit auch Revisionen der Folgewochen ankommen. Meist ein bis zwei
//!   Dokumente zu etwa 2 MB.
//! - `{"art": "voll", "jahr": J}` (Erstbestand, auf Anforderung): alle
//!   CPU/CSPU-Dokumente mit Erscheinungsjahr J (2022 bis 2100; seit 2026
//!   monatlich, also bis zu 12 Dokumente, zusammen etwa 25–50 MB). Ein Jahr je
//!   Stück hält den Speicher klein (ein Abruf hält alle Rohdaten bis zum
//!   Speichern).
//!
//! Die Dokumentadresse entsteht aus der geprüften Kennung
//! ([`parser::oracle_cpu::csaf_name`]), nicht aus Text des Feeds; ein
//! fehlendes (404) oder kaputtes Dokument kostet nur seinen Satz.

use std::time::Duration;

use reqwest::header::{ACCEPT, HeaderMap, HeaderValue};
use serde_json::{Value, json};
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

use super::{mit_warnungen, nur_felder, parameterfehler, zahl, zerlegfehler};
use crate::http::Http;
use crate::{
    AbrufFehler, Abrufer, Auftrag, Datensatz, Lieferung, Seite, Seitenanfrage, Uhr, Wiederholung,
    Zukunft,
};

pub const URL: &str =
    "https://www.oracle.com/ocom/groups/public/@otn/documents/webcontent/rss-otn-sec.xml";
pub use parser::oracle_cpu::CSAF_BASIS;
/// Rückblick im Takt (Standard und Höchstwert).
pub const TAGE: u64 = 45;
pub const TAGE_MAX: u64 = 400;

pub struct OracleCpu {
    quelle: String,
    anbieter: String,
    url: String,
    csaf_basis: String,
    uhr: std::sync::Arc<dyn Uhr>,
    http: Http,
    wiederholung: Wiederholung,
}

impl std::fmt::Debug for OracleCpu {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OracleCpu")
            .field("quelle", &self.quelle)
            .field("anbieter", &self.anbieter)
            .field("url", &self.url)
            .field("csaf_basis", &self.csaf_basis)
            .finish_non_exhaustive()
    }
}

impl OracleCpu {
    pub fn neu(
        quelle: &str,
        anbieter: &str,
        url: &str,
        csaf_basis: &str,
        uhr: std::sync::Arc<dyn Uhr>,
        http: Http,
    ) -> Self {
        Self {
            quelle: quelle.to_owned(),
            anbieter: anbieter.to_owned(),
            url: url.to_owned(),
            csaf_basis: csaf_basis.to_owned(),
            uhr,
            http,
            wiederholung: Wiederholung::STANDARD,
        }
    }

    pub fn mit_wiederholung(mut self, w: Wiederholung) -> Self {
        self.wiederholung = w;
        self
    }

    fn seiten_zu(&self, p: &Value) -> Result<Vec<Seitenanfrage>, AbrufFehler> {
        let daten = match p.get("art").and_then(Value::as_str) {
            Some("aktuell") => {
                nur_felder(&self.quelle, p, &["art", "tage"])?;
                let tage = zahl(&self.quelle, p, "tage", TAGE, 1..=TAGE_MAX)?;
                let g = self.uhr.jetzt() - time::Duration::days(tage as i64);
                json!({ "grenze": g.format(&Rfc3339).expect("formatierbar") })
            }
            Some("voll") => {
                nur_felder(&self.quelle, p, &["art", "jahr"])?;
                let jahr = p
                    .get("jahr")
                    .and_then(Value::as_u64)
                    .filter(|j| (2022..=2100).contains(j))
                    .ok_or_else(|| {
                        AbrufFehler::Parametersatz(format!(
                            "{}: 'jahr' muss eine Zahl in 2022..=2100 sein: {p}",
                            self.quelle
                        ))
                    })?;
                json!({ "jahr": jahr })
            }
            _ => return Err(parameterfehler(&self.quelle, p)),
        };
        Ok(vec![Seitenanfrage {
            url: self.url.clone(),
            daten,
        }])
    }

    fn auswahl(&self, inhalt: &[u8], d: &Value) -> Result<Vec<Seitenanfrage>, AbrufFehler> {
        let (eintraege, _) = parser::oracle_cpu::liste(inhalt).map_err(zerlegfehler)?;
        let grenze = match d["grenze"].as_str() {
            Some(t) => Some(
                OffsetDateTime::parse(t, &Rfc3339)
                    .map_err(|e| AbrufFehler::Zerlegen(e.to_string()))?,
            ),
            None => None,
        };
        let jahr = d["jahr"].as_i64();
        let mut namen: Vec<String> = Vec::new();
        for e in eintraege {
            let passt = match (grenze, jahr) {
                (Some(g), _) => e.veroeffentlicht >= g,
                (None, Some(j)) => i64::from(e.jahr()) == j,
                (None, None) => false,
            };
            if let Some(n) = e.csaf.filter(|_| passt)
                && !namen.contains(&n)
            {
                namen.push(n);
            }
        }
        Ok(namen
            .into_iter()
            .map(|n| Seitenanfrage {
                url: format!("{}{n}csaf.json", self.csaf_basis),
                daten: json!({ "csaf": n }),
            })
            .collect())
    }
}

impl Abrufer for OracleCpu {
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
        Box::pin(async move { self.seiten_zu(&auftrag.parametersatz) })
    }

    fn seite_holen<'a>(
        &'a self,
        anfrage: &'a Seitenanfrage,
    ) -> Zukunft<'a, Result<Seite, AbrufFehler>> {
        Box::pin(async move {
            let mut kopf = HeaderMap::new();
            if anfrage.daten.get("csaf").is_some() {
                kopf.insert(ACCEPT, HeaderValue::from_static("application/json"));
                let inhalt = self.http.holen(&anfrage.url, kopf, true).await?;
                if inhalt.is_none() {
                    tracing::warn!(quelle = %self.quelle, url = %anfrage.url, "Oracle: CSAF-Dokument fehlt (404)");
                }
                return Ok(Seite {
                    inhalt: inhalt.unwrap_or_default(),
                    weitere: Vec::new(),
                });
            }
            kopf.insert(
                ACCEPT,
                HeaderValue::from_static("application/rss+xml, application/xml;q=0.9"),
            );
            let inhalt = self
                .http
                .holen(&anfrage.url, kopf, false)
                .await?
                .unwrap_or_default();
            let weitere = self.auswahl(&inhalt, &anfrage.daten)?;
            Ok(Seite { inhalt, weitere })
        })
    }

    fn zerlegen(&self, lieferung: &Lieferung) -> Result<Vec<Datensatz>, AbrufFehler> {
        let Some(name) = lieferung.parametersatz["csaf"].as_str() else {
            return mit_warnungen(
                &self.quelle,
                parser::oracle_cpu::feed_zerlegen(&lieferung.inhalt),
            );
        };
        if lieferung.inhalt.is_empty() {
            return Ok(Vec::new());
        }
        match parser::oracle_cpu::csaf_zerlegen(&lieferung.inhalt, name, &lieferung.url) {
            Ok(z) => mit_warnungen(&self.quelle, Ok(z)),
            Err(e) => {
                tracing::warn!(quelle = %self.quelle, url = %lieferung.url, fehler = %e, "Oracle-CSAF nicht zerlegbar, übersprungen");
                Ok(Vec::new())
            }
        }
    }

    /// CSAF-Dokumente unter dem Parametersatz des Auftrags samt Name.
    fn parametersatz_der_seite(&self, auftrag: &Auftrag, anfrage: &Seitenanfrage) -> Value {
        let mut p = auftrag.parametersatz.clone();
        if let (Some(o), Some(n)) = (p.as_object_mut(), anfrage.daten.get("csaf")) {
            o.insert("csaf".into(), n.clone());
        }
        p
    }

    fn wiederholung(&self) -> Wiederholung {
        self.wiederholung
    }
}
