//! KonBriefing: HTML-Seite „Cyber-Angriffe“, ein Abruf je Takt (sparsam:
//! inoffizielle Quelle). Parametersatz leer oder `{ mindestens = N }`
//! (Plausibilitätsgrenze, Standard 100: weniger Vorfälle geben eine Warnung).

use std::time::Duration;

use reqwest::header::HeaderMap;
use serde_json::Value;

use super::{mit_warnungen, nur_felder, zahl};
use crate::http::Http;
use crate::{
    AbrufFehler, Abrufer, Auftrag, Datensatz, Lieferung, Seite, Seitenanfrage, Wiederholung,
    Zukunft,
};

pub const URL: &str = "https://konbriefing.com/de-topics/cyber-angriffe.html";
pub const MINDESTENS: u64 = 100;

#[derive(Debug)]
pub struct KonBriefing {
    quelle: String,
    anbieter: String,
    url: String,
    http: Http,
    wiederholung: Wiederholung,
}

impl KonBriefing {
    pub fn neu(quelle: &str, anbieter: &str, url: &str, http: Http) -> Self {
        Self {
            quelle: quelle.to_owned(),
            anbieter: anbieter.to_owned(),
            url: url.to_owned(),
            http,
            wiederholung: Wiederholung::STANDARD,
        }
    }

    pub fn mit_wiederholung(mut self, w: Wiederholung) -> Self {
        self.wiederholung = w;
        self
    }
}

impl Abrufer for KonBriefing {
    fn quelle_id(&self) -> &str {
        &self.quelle
    }

    fn anbieter(&self) -> &str {
        &self.anbieter
    }

    fn seiten<'a>(
        &'a self,
        auftrag: &'a Auftrag,
    ) -> Zukunft<'a, Result<Vec<Seitenanfrage>, AbrufFehler>> {
        Box::pin(async move {
            let p = &auftrag.parametersatz;
            nur_felder(&self.quelle, p, &["mindestens"])?;
            zahl(&self.quelle, p, "mindestens", MINDESTENS, 0..=100_000)?;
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
        let mindestens = zahl(
            &self.quelle,
            &lieferung.parametersatz,
            "mindestens",
            MINDESTENS,
            0..=100_000,
        )? as usize;
        mit_warnungen(
            &self.quelle,
            parser::konbriefing::zerlegen(&lieferung.inhalt, mindestens),
        )
    }

    fn wiederholung(&self) -> Wiederholung {
        self.wiederholung
    }

    fn standard_takt(&self) -> Duration {
        Duration::from_secs(24 * 3600)
    }
}
