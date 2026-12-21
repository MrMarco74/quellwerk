//! Sekoia „AI Threat Watch“ (ai-threat.watch, Sekoia TDR): automatisch
//! gesammelte Meldungen über KI-gestützte Angriffe (`ai-enabled`) und
//! Angriffe auf KI-Systeme (`ai-targeted`), als JSON Feed 1.1 ohne Schlüssel.
//! Ein Satz je Meldung (Schlüssel = Anker der Eintrags-ID) mit Titel, Link
//! auf den Originalbericht, LLM-Zusammenfassung, Kategorie, Quelle,
//! Akteuren, Werkzeugen, CVEs und Zuordnung, siehe [`parser::ai_threat_watch`].
//!
//! Parametersatz `{}`: der Feed enthält den ganzen Bestand (Dezember 2026
//! gut 500 Einträge, 720 KB) und wird alle 2 h neu erzeugt; ein Abruf je
//! Takt, kein eigener Erstbestand. Eine HTML-Seite statt des Feeds scheitert
//! im Parser (kein JSON Feed).

use std::time::Duration;

use reqwest::header::{ACCEPT, HeaderMap, HeaderValue};
use serde_json::Value;

use super::{mit_warnungen, ohne_parameter};
use crate::http::Http;
use crate::{
    AbrufFehler, Abrufer, Auftrag, Datensatz, Lieferung, Seite, Seitenanfrage, Wiederholung,
    Zukunft,
};

pub const URL: &str = "https://ai-threat.watch/feed.json";

#[derive(Debug)]
pub struct AiThreatWatch {
    quelle: String,
    anbieter: String,
    url: String,
    http: Http,
    wiederholung: Wiederholung,
}

impl AiThreatWatch {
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

impl Abrufer for AiThreatWatch {
    fn quelle_id(&self) -> &str {
        &self.quelle
    }

    fn anbieter(&self) -> &str {
        &self.anbieter
    }

    fn standard_takt(&self) -> Duration {
        Duration::from_secs(2 * 3600)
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
                HeaderValue::from_static("application/feed+json, application/json"),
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
            parser::ai_threat_watch::zerlegen(&lieferung.inhalt),
        )
    }

    fn wiederholung(&self) -> Wiederholung {
        self.wiederholung
    }
}
