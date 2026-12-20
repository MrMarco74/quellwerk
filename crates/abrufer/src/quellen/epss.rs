//! FIRST EPSS: eine Tagesdatei (CSV, gzip), ein Abruf je Takt.
//!
//! Die Datei wird als Rohdatei abgelegt, die Werte gehen als
//! [`Sonderdaten::Epss`] in die Tabelle des aktuellen Stands; Rohsätze
//! entstehen nicht (keine Historie je CVE).

use std::time::Duration;

use reqwest::header::HeaderMap;
use serde_json::Value;

use super::zerlegfehler;
use crate::http::Http;
use crate::{
    AbrufFehler, Abrufer, Auftrag, Datensatz, Lieferung, Seite, Seitenanfrage, Sonderdaten,
    Wiederholung, Zukunft,
};

/// Feste Adresse der aktuellen Tagesdatei laut FIRST (leitet weiter).
pub const URL: &str = "https://epss.empiricalsecurity.com/epss_scores-current.csv.gz";

#[derive(Debug)]
pub struct Epss {
    quelle: String,
    anbieter: String,
    url: String,
    http: Http,
    wiederholung: Wiederholung,
}

impl Epss {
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

impl Abrufer for Epss {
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

    /// Keine Rohsätze; die Werte kommen über [`Abrufer::sonderdaten`].
    fn zerlegen(&self, _lieferung: &Lieferung) -> Result<Vec<Datensatz>, AbrufFehler> {
        Ok(Vec::new())
    }

    fn sonderdaten(&self, lieferung: &Lieferung) -> Option<Result<Sonderdaten, AbrufFehler>> {
        Some(
            parser::epss::zerlegen(&lieferung.inhalt)
                .map(|d| {
                    for w in &d.warnungen {
                        tracing::warn!(quelle = %self.quelle, warnung = %w, "Zerlegen");
                    }
                    Sonderdaten::Epss(d)
                })
                .map_err(zerlegfehler),
        )
    }

    fn wiederholung(&self) -> Wiederholung {
        self.wiederholung
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::http::HttpKonfig;

    fn epss() -> Epss {
        Epss::neu(
            "epss",
            "first",
            URL,
            Http::neu(&HttpKonfig::default()).unwrap(),
        )
    }

    fn lieferung(inhalt: &[u8]) -> Lieferung {
        Lieferung {
            url: URL.into(),
            parametersatz: serde_json::json!({}),
            inhalt: inhalt.to_vec(),
        }
    }

    #[test]
    fn sonderdaten_statt_rohsaetzen() {
        let a = epss();
        let l = lieferung(include_bytes!("../../../parser/tests/fixtures/epss.csv"));
        assert!(a.zerlegen(&l).unwrap().is_empty());
        match a.sonderdaten(&l) {
            Some(Ok(Sonderdaten::Epss(d))) => assert_eq!(d.werte.len(), 4),
            andere => panic!("{andere:?}"),
        }
        assert!(matches!(
            a.sonderdaten(&lieferung(b"kaputt")),
            Some(Err(AbrufFehler::Zerlegen(_)))
        ));
    }

    #[tokio::test]
    async fn parametersatz_abgelehnt() {
        let a = epss();
        let falsch = Auftrag {
            parametersatz: serde_json::json!({ "tage": 1 }),
        };
        assert!(matches!(
            a.seiten(&falsch).await,
            Err(AbrufFehler::Parametersatz(_))
        ));
        assert_eq!(a.seiten(&Auftrag::default()).await.unwrap().len(), 1);
    }
}
