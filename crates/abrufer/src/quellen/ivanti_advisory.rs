//! Ivanti-Sicherheitsmeldungen über den RSS-Feed der Blog-Rubrik "Security
//! Advisory" (`www.ivanti.com`, die jüngsten 19 Beiträge), ohne Schlüssel.
//! Einzelheiten in [`parser::ivanti_advisory`].
//!
//! Parametersatz `{}`: ein Abruf des Feeds je Takt. Einen Erstbestand gibt es
//! über diesen Weg nicht (die Forum-Advisories unter `forums.ivanti.com` sind
//! eine Salesforce-Oberfläche ohne Feed).

use std::time::Duration;

use reqwest::header::{ACCEPT, HeaderMap, HeaderValue};
use serde_json::Value;

use super::{mit_warnungen, ohne_parameter};
use crate::http::Http;
use crate::{
    AbrufFehler, Abrufer, Auftrag, Datensatz, Lieferung, Seite, Seitenanfrage, Wiederholung,
    Zukunft,
};

pub const URL: &str = "https://www.ivanti.com/blog/topics/security-advisory/rss";

#[derive(Debug)]
pub struct IvantiAdvisory {
    quelle: String,
    anbieter: String,
    url: String,
    http: Http,
    wiederholung: Wiederholung,
}

impl IvantiAdvisory {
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

impl Abrufer for IvantiAdvisory {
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
        Box::pin(async move {
            ohne_parameter(&self.quelle, auftrag)?;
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
            let mut kopf = HeaderMap::new();
            kopf.insert(
                ACCEPT,
                HeaderValue::from_static("application/rss+xml, application/xml;q=0.9"),
            );
            let inhalt = self
                .http
                .holen(&anfrage.url, kopf, false)
                .await?
                .unwrap_or_default();
            Ok(Seite {
                inhalt,
                weitere: Vec::new(),
            })
        })
    }

    fn zerlegen(&self, lieferung: &Lieferung) -> Result<Vec<Datensatz>, AbrufFehler> {
        mit_warnungen(
            &self.quelle,
            parser::ivanti_advisory::zerlegen(&lieferung.inhalt),
        )
    }

    fn wiederholung(&self) -> Wiederholung {
        self.wiederholung
    }
}
