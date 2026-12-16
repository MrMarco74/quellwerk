//! Leak-Seiten-Sammler: ransomware.live (`victims.json`, Gesamtdatei) und
//! RansomLook (`/api/last/<N>`, Einträge der letzten N Tage).
//!
//! ransomware.live erlaubt höchstens einen Abruf je 30 Minuten je IP; der
//! Abrufer wiederholt deshalb nicht selbst (ein Fehlschlag wartet auf den
//! nächsten Takt), das Anbieterlimit sorgt für den Abstand.

use std::time::Duration;

use reqwest::header::HeaderMap;
use serde_json::Value;

use super::{mit_warnungen, nur_felder, ohne_parameter, zahl};
use crate::http::Http;
use crate::{
    AbrufFehler, Abrufer, Auftrag, Datensatz, Lieferung, Seite, Seitenanfrage, Wiederholung,
    Zukunft,
};

pub const URL_RANSOMWARE_LIVE: &str = "https://data.ransomware.live/victims.json";
pub const URL_RANSOMLOOK: &str = "https://www.ransomlook.io/api/last/";

async fn ganz_holen(http: &Http, url: &str) -> Result<Seite, AbrufFehler> {
    let inhalt = http
        .holen(url, HeaderMap::new(), false)
        .await?
        .unwrap_or_default();
    Ok(Seite {
        inhalt,
        weitere: Vec::new(),
    })
}

#[derive(Debug)]
pub struct RansomwareLive {
    quelle: String,
    anbieter: String,
    url: String,
    http: Http,
}

impl RansomwareLive {
    pub fn neu(quelle: &str, anbieter: &str, url: &str, http: Http) -> Self {
        Self {
            quelle: quelle.to_owned(),
            anbieter: anbieter.to_owned(),
            url: url.to_owned(),
            http,
        }
    }
}

impl Abrufer for RansomwareLive {
    fn quelle_id(&self) -> &str {
        &self.quelle
    }

    fn anbieter(&self) -> &str {
        &self.anbieter
    }

    fn standard_takt(&self) -> Duration {
        Duration::from_secs(3600)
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
        Box::pin(ganz_holen(&self.http, &anfrage.url))
    }

    fn zerlegen(&self, lieferung: &Lieferung) -> Result<Vec<Datensatz>, AbrufFehler> {
        mit_warnungen(
            &self.quelle,
            parser::leakseiten::ransomware_live(&lieferung.inhalt),
        )
    }

    fn wiederholung(&self) -> Wiederholung {
        Wiederholung::KEINE
    }
}

/// RansomLook; Parametersatz `{ tage = N }` (1–30, Standard 7).
#[derive(Debug)]
pub struct RansomLook {
    quelle: String,
    anbieter: String,
    basis: String,
    http: Http,
    wiederholung: Wiederholung,
}

impl RansomLook {
    /// `basis` endet auf `/`; angehängt wird die Zahl der Tage.
    pub fn neu(quelle: &str, anbieter: &str, basis: &str, http: Http) -> Self {
        let mut basis = basis.to_owned();
        if !basis.ends_with('/') {
            basis.push('/');
        }
        Self {
            quelle: quelle.to_owned(),
            anbieter: anbieter.to_owned(),
            basis,
            http,
            wiederholung: Wiederholung::STANDARD,
        }
    }

    pub fn mit_wiederholung(mut self, w: Wiederholung) -> Self {
        self.wiederholung = w;
        self
    }
}

impl Abrufer for RansomLook {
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
            let p = &auftrag.parametersatz;
            nur_felder(&self.quelle, p, &["tage"])?;
            let tage = zahl(&self.quelle, p, "tage", 7, 1..=30)?;
            Ok(vec![Seitenanfrage {
                url: format!("{}{tage}", self.basis),
                daten: Value::Null,
            }])
        })
    }

    fn seite_holen<'a>(
        &'a self,
        anfrage: &'a Seitenanfrage,
    ) -> Zukunft<'a, Result<Seite, AbrufFehler>> {
        Box::pin(ganz_holen(&self.http, &anfrage.url))
    }

    fn zerlegen(&self, lieferung: &Lieferung) -> Result<Vec<Datensatz>, AbrufFehler> {
        mit_warnungen(
            &self.quelle,
            parser::leakseiten::ransomlook(&lieferung.inhalt),
        )
    }

    fn wiederholung(&self) -> Wiederholung {
        self.wiederholung
    }
}
