//! SSVC-Entscheidungstabellen von CERT/CC aus dem Objektregister des
//! SSVC-Repositorys (`data/json/ssvc_object_registry.json`, rund 1 MB), ohne
//! Schlüssel.
//!
//! Parametersatz `{}`: ein Abruf je Takt (täglich). Das Register enthält alle
//! Tabellen samt Entscheidungspunkten; ein Satz je Tabelle und Version.
//! Neue Satzversionen entstehen nur, wenn sich eine Tabelle ändert.

use std::time::Duration;

use reqwest::header::{ACCEPT, HeaderMap, HeaderValue};
use serde_json::Value;

use super::{mit_warnungen, ohne_parameter};
use crate::http::Http;
use crate::{
    AbrufFehler, Abrufer, Auftrag, Datensatz, Lieferung, Seite, Seitenanfrage, Wiederholung,
    Zukunft,
};

pub const URL: &str =
    "https://raw.githubusercontent.com/CERTCC/SSVC/main/data/json/ssvc_object_registry.json";

#[derive(Debug)]
pub struct SsvcCertcc {
    quelle: String,
    anbieter: String,
    url: String,
    http: Http,
    wiederholung: Wiederholung,
}

impl SsvcCertcc {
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

impl Abrufer for SsvcCertcc {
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
            kopf.insert(ACCEPT, HeaderValue::from_static("application/json"));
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
        mit_warnungen(&self.quelle, parser::ssvc::zerlegen(&lieferung.inhalt))
    }

    fn wiederholung(&self) -> Wiederholung {
        self.wiederholung
    }
}
