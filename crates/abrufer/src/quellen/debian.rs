//! Debian Security Tracker: eine Gesamtdatei `/tracker/data/json`, ohne
//! Schlüssel, ein Satz je CVE bzw. `TEMP-…`-Kennung (Parser
//! [`parser::debian`]).
//!
//! Parametersatz `{"teil": i, "teile": n}` (1 ≤ i ≤ n, 4 ≤ n ≤ 64): jeder Abruf
//! holt die ganze Datei, zerlegt aber nur die Kennungen seines Teils (feste
//! Zuordnung per Prüfwert). Grund ist der Speicher: alle ~75 000 Sätze als
//! `Value` brauchen gut 650 MB, ein Fünftel ~130 MB. In der Konfiguration
//! stehen darum `n` Parametersätze mit gleichem `teile`; zusammen sind sie ein
//! Vollabruf. Die Datei kommt gzip-komprimiert (knapp 18 statt gut 100 MB),
//! identische Rohdateien legt die Ablage nur einmal ab.

use std::time::Duration;

use reqwest::header::{ACCEPT, ACCEPT_ENCODING, HeaderMap, HeaderValue};
use serde_json::Value;

use super::{mit_warnungen, nur_felder, parameterfehler, zahl};
use crate::http::Http;
use crate::{
    AbrufFehler, Abrufer, Auftrag, Datensatz, Lieferung, Seite, Seitenanfrage, Wiederholung,
    Zukunft,
};

pub const URL: &str = "https://security-tracker.debian.org/tracker/data/json";
/// Kleinste erlaubte Teilung (Speicher, siehe oben) und größte.
pub const TEILE_MIN: u64 = 4;
pub const TEILE_MAX: u64 = parser::debian::MAX_TEILE as u64;

#[derive(Debug)]
pub struct Debian {
    quelle: String,
    anbieter: String,
    url: String,
    http: Http,
    wiederholung: Wiederholung,
}

impl Debian {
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

    /// `(teil, teile)` aus dem Parametersatz.
    fn teil(&self, p: &Value) -> Result<(u32, u32), AbrufFehler> {
        nur_felder(&self.quelle, p, &["teil", "teile"])?;
        if p.get("teil").is_none() || p.get("teile").is_none() {
            return Err(parameterfehler(&self.quelle, p));
        }
        let teile = zahl(&self.quelle, p, "teile", TEILE_MIN, TEILE_MIN..=TEILE_MAX)?;
        let teil = zahl(&self.quelle, p, "teil", 1, 1..=teile)?;
        Ok((teil as u32, teile as u32))
    }
}

impl Abrufer for Debian {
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
            self.teil(&auftrag.parametersatz)?;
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
            // reqwest entpackt hier nicht (ohne Merkmal `gzip`): die Bytes
            // bleiben gepackt, der Parser erkennt gzip selbst.
            kopf.insert(ACCEPT_ENCODING, HeaderValue::from_static("gzip"));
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
        let (teil, teile) = self.teil(&lieferung.parametersatz)?;
        mit_warnungen(
            &self.quelle,
            parser::debian::zerlegen(&lieferung.inhalt, teil, teile),
        )
    }

    fn wiederholung(&self) -> Wiederholung {
        self.wiederholung
    }
}
