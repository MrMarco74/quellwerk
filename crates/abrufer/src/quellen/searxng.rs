//! Meldungen über eine eigene SearXNG-Instanz (JSON-Suche). Status: offen,
//! Instanz und Suchbegriffe stehen noch nicht fest; der Abrufer ist allgemein.
//!
//! Die Adresse der Instanz kommt aus der Konfiguration (`quelle.<id>.url`),
//! Parametersätze `{ q, zeitraum? = day|week|month|year, sprache?, kategorie?
//! (Standard news), seiten? (1–5, Standard 1) }`. Gespeichert werden je Treffer
//! nur Titel, Link, Anriss, Datum und Suchmaschinen.

use std::time::Duration;

use reqwest::Url;
use reqwest::header::HeaderMap;
use serde_json::{Value, json};

use super::{mit_warnungen, nur_felder, zahl};
use crate::http::Http;
use crate::{
    AbrufFehler, Abrufer, Auftrag, Datensatz, Lieferung, Seite, Seitenanfrage, Wiederholung,
    Zukunft,
};

#[derive(Debug)]
pub struct Searxng {
    quelle: String,
    anbieter: String,
    basis: String,
    http: Http,
    wiederholung: Wiederholung,
}

impl Searxng {
    /// `basis`: Adresse der Instanz (ohne `/search`).
    pub fn neu(quelle: &str, anbieter: &str, basis: &str, http: Http) -> Self {
        Self {
            quelle: quelle.to_owned(),
            anbieter: anbieter.to_owned(),
            basis: basis.trim_end_matches('/').to_owned(),
            http,
            wiederholung: Wiederholung::STANDARD,
        }
    }

    pub fn mit_wiederholung(mut self, w: Wiederholung) -> Self {
        self.wiederholung = w;
        self
    }

    fn fehler(&self, p: &Value, grund: &str) -> AbrufFehler {
        AbrufFehler::Parametersatz(format!("{}: {grund}: {p}", self.quelle))
    }
}

impl Abrufer for Searxng {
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
            nur_felder(
                &self.quelle,
                p,
                &["q", "zeitraum", "sprache", "kategorie", "seiten"],
            )?;
            let text = |f: &str| p.get(f).and_then(Value::as_str).map(str::trim);
            let q = text("q")
                .filter(|q| !q.is_empty() && q.len() <= 200)
                .ok_or_else(|| self.fehler(p, "'q' (Suchbegriff) fehlt"))?;
            let zeitraum = match p.get("zeitraum") {
                None => None,
                Some(_) => Some(
                    text("zeitraum")
                        .filter(|z| ["day", "week", "month", "year"].contains(z))
                        .ok_or_else(|| self.fehler(p, "'zeitraum' nur day, week, month, year"))?,
                ),
            };
            let einfach = |f: &str| -> Result<Option<&str>, AbrufFehler> {
                match p.get(f) {
                    None => Ok(None),
                    Some(_) => text(f)
                        .filter(|s| {
                            !s.is_empty()
                                && s.len() <= 32
                                && s.bytes()
                                    .all(|b| b.is_ascii_alphanumeric() || b"-_ ".contains(&b))
                        })
                        .map(Some)
                        .ok_or_else(|| self.fehler(p, &format!("'{f}' ungültig"))),
                }
            };
            let sprache = einfach("sprache")?;
            let kategorie = einfach("kategorie")?.unwrap_or("news");
            let seiten = zahl(&self.quelle, p, "seiten", 1, 1..=5)?;
            let mut anfragen = Vec::new();
            for seite in 1..=seiten {
                let mut url = Url::parse(&format!("{}/search", self.basis)).map_err(|e| {
                    AbrufFehler::Abruf {
                        url: self.basis.clone(),
                        grund: format!("ungültige Adresse: {e}"),
                    }
                })?;
                {
                    let mut u = url.query_pairs_mut();
                    u.append_pair("q", q)
                        .append_pair("format", "json")
                        .append_pair("categories", kategorie)
                        .append_pair("pageno", &seite.to_string());
                    if let Some(z) = zeitraum {
                        u.append_pair("time_range", z);
                    }
                    if let Some(s) = sprache {
                        u.append_pair("language", s);
                    }
                }
                anfragen.push(Seitenanfrage {
                    url: url.into(),
                    daten: json!({ "seite": seite }),
                });
            }
            Ok(anfragen)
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
        mit_warnungen(&self.quelle, parser::searxng::zerlegen(&lieferung.inhalt))
    }

    fn wiederholung(&self) -> Wiederholung {
        self.wiederholung
    }

    fn standard_takt(&self) -> Duration {
        Duration::from_secs(6 * 3600)
    }
}
