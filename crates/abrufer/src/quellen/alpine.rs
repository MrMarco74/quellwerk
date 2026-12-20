//! Alpine secdb: je Zweig und Repo eine Datei `<basis>/<zweig>/<repo>.json`,
//! ohne Schlüssel, ein Satz je Paket (Parser [`parser::alpine`]).
//!
//! Parametersätze:
//! - `{"zweig": "v3.22"}` (im Takt): `main` und `community` des Zweigs;
//!   `{"zweig": "v3.22", "repo": "main"}` nur ein Repo. Welche Zweige laufen,
//!   steht in der Konfiguration (ein Parametersatz je Zweig), nicht im Code.
//! - `{"art": "alle"}` (auf Anforderung): erst die Index-Seite, dann beide
//!   Repos aller dort genannten Zweige, auch der nicht mehr unterstützten
//!   (gut 50 Dateien à 100–200 KB). Fehlt eine Datei (404), entstehen für sie
//!   keine Sätze.
//!
//! Jede Datei wird unter `{"zweig", "repo"}` abgelegt; daraus bildet
//! `zerlegen` die Schlüssel.

use std::time::Duration;

use reqwest::header::{ACCEPT, HeaderMap, HeaderValue};
use serde_json::{Value, json};

use super::{mit_warnungen, nur_felder, parameterfehler, zerlegfehler};
use crate::http::Http;
use crate::{
    AbrufFehler, Abrufer, Auftrag, Datensatz, Lieferung, Seite, Seitenanfrage, Wiederholung,
    Zukunft,
};

pub const URL: &str = "https://secdb.alpinelinux.org";
pub const REPOS: [&str; 2] = ["main", "community"];

#[derive(Debug)]
pub struct Alpine {
    quelle: String,
    anbieter: String,
    basis: String,
    http: Http,
    wiederholung: Wiederholung,
}

impl Alpine {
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

    fn index_url(&self) -> String {
        format!("{}/", self.basis)
    }

    fn datei(&self, zweig: &str, repo: &str) -> Seitenanfrage {
        Seitenanfrage {
            url: format!("{}/{zweig}/{repo}.json", self.basis),
            daten: json!({ "zweig": zweig, "repo": repo }),
        }
    }

    fn beide(&self, zweig: &str) -> Vec<Seitenanfrage> {
        REPOS.iter().map(|r| self.datei(zweig, r)).collect()
    }

    fn seiten_zu(&self, p: &Value) -> Result<Vec<Seitenanfrage>, AbrufFehler> {
        let falsch = || parameterfehler(&self.quelle, p);
        if let Some(zweig) = p.get("zweig") {
            nur_felder(&self.quelle, p, &["zweig", "repo"])?;
            let zweig = zweig
                .as_str()
                .filter(|z| parser::alpine::zweig_gueltig(z))
                .ok_or_else(falsch)?;
            return match p.get("repo") {
                None => Ok(self.beide(zweig)),
                Some(r) => {
                    let repo = r
                        .as_str()
                        .filter(|r| parser::alpine::repo_gueltig(r))
                        .ok_or_else(falsch)?;
                    Ok(vec![self.datei(zweig, repo)])
                }
            };
        }
        match p.get("art").and_then(Value::as_str) {
            Some("alle") => {
                nur_felder(&self.quelle, p, &["art"])?;
                Ok(vec![Seitenanfrage {
                    url: self.index_url(),
                    daten: json!({ "art": "index" }),
                }])
            }
            _ => Err(falsch()),
        }
    }
}

impl Abrufer for Alpine {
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
            let index = anfrage.daten["art"] == "index";
            let mut kopf = HeaderMap::new();
            if !index {
                kopf.insert(ACCEPT, HeaderValue::from_static("application/json"));
            }
            let inhalt = match self.http.holen(&anfrage.url, kopf, !index).await? {
                Some(i) => i,
                None => {
                    tracing::warn!(quelle = %self.quelle, url = %anfrage.url, "Alpine-Datei nicht gefunden (404)");
                    Vec::new()
                }
            };
            let weitere = if index {
                parser::alpine::zweige_aus_index(&inhalt)
                    .map_err(zerlegfehler)?
                    .iter()
                    .flat_map(|z| self.beide(z))
                    .collect()
            } else {
                Vec::new()
            };
            Ok(Seite { inhalt, weitere })
        })
    }

    fn zerlegen(&self, lieferung: &Lieferung) -> Result<Vec<Datensatz>, AbrufFehler> {
        if lieferung.url == self.index_url() {
            // Die Index-Seite wählt nur die Zweige aus; sie liegt als Rohdatei vor.
            return Ok(Vec::new());
        }
        let p = &lieferung.parametersatz;
        let (Some(zweig), Some(repo)) = (
            p.get("zweig").and_then(Value::as_str),
            p.get("repo").and_then(Value::as_str),
        ) else {
            return Err(parameterfehler(&self.quelle, p));
        };
        mit_warnungen(
            &self.quelle,
            parser::alpine::zerlegen(&lieferung.inhalt, zweig, repo),
        )
    }

    /// Jede Datei unter ihrem Zweig und Repo (auch bei `{"art": "alle"}`).
    fn parametersatz_der_seite(&self, auftrag: &Auftrag, anfrage: &Seitenanfrage) -> Value {
        if anfrage.daten.get("zweig").is_some() {
            anfrage.daten.clone()
        } else {
            auftrag.parametersatz.clone()
        }
    }

    fn wiederholung(&self) -> Wiederholung {
        self.wiederholung
    }
}
