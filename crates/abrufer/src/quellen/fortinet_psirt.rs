//! Fortinet PSIRT-Advisories: RSS-Feed von FortiGuard (die jüngsten 50) als
//! Auswahl, je Advisory das CSAF-Dokument aus `<csaf:link>`, ohne Schlüssel.
//! Einzelheiten zu Feed und Sätzen in [`parser::fortinet_psirt`].
//!
//! Parametersätze:
//! - `{"art": "aktuell", "tage": N}` (im Takt): CSAF-Dokumente der Einträge,
//!   deren letzte Revision ("Revised on", sonst `pubDate`) in den letzten N
//!   Tagen liegt (Standard 14, höchstens 365). Meist wenige Anfragen.
//! - `{"art": "voll"}` (Erstbestand, auf Anforderung): die CSAF-Dokumente
//!   aller Einträge des Feeds (51 Anfragen). Ältere Advisories gibt der Feed
//!   nicht her; ein weiterer Weg ohne Anmeldung ist nicht bekannt.
//!
//! **Schutz.** Geholt werden nur CSAF-Links direkt unter der Ablage
//! ([`parser::fortinet_psirt::CSAF_BASIS`], in Tests der Mock-Server), siehe
//! [`parser::fortinet_psirt::csaf_gueltig`]; ein Dokument muss sich mit der
//! Kennung des Feed-Eintrags ausweisen. Einträge mit fremdem Link bekommen
//! ihren Satz aus dem Feed. Ein fehlendes (404) oder kaputtes Dokument kostet
//! nur seinen Satz, nicht den Lauf.

use std::sync::Arc;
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

pub const URL: &str = "https://www.fortiguard.com/rss/ir.xml";
pub use parser::fortinet_psirt::CSAF_BASIS;
/// Rückblick im Takt (Standard und Höchstwert).
pub const TAGE: u64 = 14;
pub const TAGE_MAX: u64 = 365;

pub struct FortinetPsirt {
    quelle: String,
    anbieter: String,
    url: String,
    csaf_basis: String,
    uhr: Arc<dyn Uhr>,
    http: Http,
    wiederholung: Wiederholung,
}

impl std::fmt::Debug for FortinetPsirt {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FortinetPsirt")
            .field("quelle", &self.quelle)
            .field("anbieter", &self.anbieter)
            .field("url", &self.url)
            .field("csaf_basis", &self.csaf_basis)
            .finish_non_exhaustive()
    }
}

impl FortinetPsirt {
    /// `csaf_basis` muss auf `/` enden (sonst wird kein Dokument geholt).
    pub fn neu(
        quelle: &str,
        anbieter: &str,
        url: &str,
        csaf_basis: &str,
        uhr: Arc<dyn Uhr>,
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
        let grenze = match p.get("art").and_then(Value::as_str) {
            Some("aktuell") => {
                nur_felder(&self.quelle, p, &["art", "tage"])?;
                let tage = zahl(&self.quelle, p, "tage", TAGE, 1..=TAGE_MAX)?;
                let g = self.uhr.jetzt() - time::Duration::days(tage as i64);
                Value::from(g.format(&Rfc3339).expect("formatierbar"))
            }
            Some("voll") => {
                nur_felder(&self.quelle, p, &["art"])?;
                Value::Null
            }
            _ => return Err(parameterfehler(&self.quelle, p)),
        };
        Ok(vec![Seitenanfrage {
            url: self.url.clone(),
            daten: json!({ "grenze": grenze }),
        }])
    }

    /// CSAF-Dokumente zum Feed (gültige Links, im Zeitfenster).
    fn auswahl(&self, inhalt: &[u8], d: &Value) -> Result<Vec<Seitenanfrage>, AbrufFehler> {
        let (eintraege, _) = parser::fortinet_psirt::liste(inhalt).map_err(zerlegfehler)?;
        let grenze = match d["grenze"].as_str() {
            Some(t) => Some(
                OffsetDateTime::parse(t, &Rfc3339)
                    .map_err(|e| AbrufFehler::Zerlegen(e.to_string()))?,
            ),
            None => None,
        };
        Ok(eintraege
            .into_iter()
            .filter(|e| grenze.is_none_or(|g| e.aktualisiert >= g))
            .filter_map(|e| {
                let csaf = e.csaf?;
                parser::fortinet_psirt::csaf_gueltig(&csaf, &self.csaf_basis).then(|| {
                    Seitenanfrage {
                        url: csaf,
                        daten: json!({ "advisory": e.id }),
                    }
                })
            })
            .collect())
    }
}

impl Abrufer for FortinetPsirt {
    fn quelle_id(&self) -> &str {
        &self.quelle
    }

    fn anbieter(&self) -> &str {
        &self.anbieter
    }

    fn standard_takt(&self) -> Duration {
        Duration::from_secs(6 * 3600)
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
            if anfrage.daten.get("advisory").is_some() {
                kopf.insert(ACCEPT, HeaderValue::from_static("application/json"));
                // Weiterleitungen nur auf denselben Ursprung oder https mit
                // derselben registrierten Domain (wie CSAF-Dokumente).
                let regel = |neu: &reqwest::Url, alt: &reqwest::Url| {
                    super::csaf::dokument_erlaubt(neu.as_str(), alt.as_str())
                };
                let inhalt = self
                    .http
                    .holen_geprueft(&anfrage.url, kopf, true, &regel)
                    .await?;
                if inhalt.is_none() {
                    tracing::warn!(quelle = %self.quelle, url = %anfrage.url, "Fortinet: CSAF-Dokument fehlt (404)");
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
        let Some(id) = lieferung.parametersatz["advisory"].as_str() else {
            return mit_warnungen(
                &self.quelle,
                parser::fortinet_psirt::feed_zerlegen(&lieferung.inhalt, &self.csaf_basis),
            );
        };
        if lieferung.inhalt.is_empty() {
            return Ok(Vec::new());
        }
        match parser::fortinet_psirt::csaf_zerlegen(&lieferung.inhalt, id, &lieferung.url) {
            Ok(z) => mit_warnungen(&self.quelle, Ok(z)),
            // Ein kaputtes Dokument darf nicht jeden Lauf scheitern lassen;
            // die Rohdatei liegt vor.
            Err(e) => {
                tracing::warn!(quelle = %self.quelle, url = %lieferung.url, fehler = %e, "Fortinet-CSAF nicht zerlegbar, übersprungen");
                Ok(Vec::new())
            }
        }
    }

    /// CSAF-Dokumente unter dem Parametersatz des Auftrags samt Kennung.
    fn parametersatz_der_seite(&self, auftrag: &Auftrag, anfrage: &Seitenanfrage) -> Value {
        let mut p = auftrag.parametersatz.clone();
        if let (Some(o), Some(id)) = (p.as_object_mut(), anfrage.daten.get("advisory")) {
            o.insert("advisory".into(), id.clone());
        }
        p
    }

    fn wiederholung(&self) -> Wiederholung {
        self.wiederholung
    }
}
