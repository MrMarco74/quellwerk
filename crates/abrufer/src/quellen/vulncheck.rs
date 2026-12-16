//! VulnCheck KEV/XDB über das Backup (`/v3/backup/vulncheck-kev`).
//!
//! Erste Seite: Metadaten von der API (Bearer-Token). Sie nennen eine zeitlich
//! begrenzte, signierte Download-Adresse; daraus entsteht die zweite Seite, das
//! ZIP. Das Token geht nur an die API, nie an die Download-Adresse. Die
//! signierte Adresse erscheint weder in der Herkunft (`url` ohne Abfrage) noch
//! in den abgelegten Metadaten.

use reqwest::header::{AUTHORIZATION, HeaderMap};
use serde_json::{Value, json};

use super::{datensaetze, zerlegfehler};
use crate::http::{Geheimnis, Http, ohne_abfrage};
use crate::{
    AbrufFehler, Abrufer, Auftrag, Datensatz, Lieferung, Seite, Seitenanfrage, Wiederholung,
    Zukunft,
};

pub const URL: &str = "https://api.vulncheck.com/v3/backup/vulncheck-kev";

#[derive(Debug)]
pub struct VulnCheck {
    quelle: String,
    anbieter: String,
    url: String,
    token: Geheimnis,
    http: Http,
    wiederholung: Wiederholung,
}

impl VulnCheck {
    pub fn neu(quelle: &str, anbieter: &str, url: &str, token: Geheimnis, http: Http) -> Self {
        Self {
            quelle: quelle.to_owned(),
            anbieter: anbieter.to_owned(),
            url: url.to_owned(),
            token,
            http,
            wiederholung: Wiederholung::STANDARD,
        }
    }

    pub fn mit_wiederholung(mut self, w: Wiederholung) -> Self {
        self.wiederholung = w;
        self
    }
}

impl Abrufer for VulnCheck {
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
            super::ohne_parameter(&self.quelle, auftrag)?;
            Ok(vec![Seitenanfrage {
                url: self.url.clone(),
                daten: json!({ "schritt": "metadaten" }),
            }])
        })
    }

    fn seite_holen<'a>(
        &'a self,
        anfrage: &'a Seitenanfrage,
    ) -> Zukunft<'a, Result<Seite, AbrufFehler>> {
        Box::pin(async move {
            if let Some(download) = anfrage.daten.get("download").and_then(Value::as_str) {
                // Signierte Adresse: ohne Token, die Signatur ist die Berechtigung.
                let inhalt = self
                    .http
                    .holen(download, HeaderMap::new(), false)
                    .await?
                    .unwrap_or_default();
                return Ok(Seite {
                    inhalt,
                    weitere: Vec::new(),
                });
            }
            let mut kopf = HeaderMap::new();
            kopf.insert(AUTHORIZATION, self.token.kopfwert("Bearer ")?);
            let roh = self
                .http
                .holen(&anfrage.url, kopf, false)
                .await?
                .unwrap_or_default();
            let download = parser::vulncheck::backup_url(&roh).map_err(zerlegfehler)?;
            let inhalt = parser::vulncheck::metadaten_ohne_url(&roh).map_err(zerlegfehler)?;
            Ok(Seite {
                inhalt,
                weitere: vec![Seitenanfrage {
                    url: ohne_abfrage(&download),
                    daten: json!({ "schritt": "zip", "download": download }),
                }],
            })
        })
    }

    fn zerlegen(&self, lieferung: &Lieferung) -> Result<Vec<Datensatz>, AbrufFehler> {
        if lieferung.url == self.url {
            // Metadaten: keine Datensätze, aber Format prüfen.
            let v: Value = serde_json::from_slice(&lieferung.inhalt)
                .map_err(|e| AbrufFehler::Zerlegen(format!("VulnCheck-Metadaten: {e}")))?;
            if v.get("data").and_then(Value::as_array).is_none() {
                return Err(AbrufFehler::Zerlegen(
                    "VulnCheck-Metadaten ohne 'data'".into(),
                ));
            }
            return Ok(Vec::new());
        }
        datensaetze(parser::vulncheck::zerlegen_zip(&lieferung.inhalt))
    }

    fn wiederholung(&self) -> Wiederholung {
        self.wiederholung
    }
}
