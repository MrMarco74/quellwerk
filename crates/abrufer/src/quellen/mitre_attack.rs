//! MITRE ATT&CK als STIX-2.1-Bundle aus dem Repository `attack-stix-data`,
//! ohne Schlüssel.
//!
//! Parametersatz `{"domaene": "enterprise" | "ics" | "mobile"}`: ein Abruf der
//! jeweils aktuellen Gesamtdatei je Takt (täglich; Enterprise rund 55 MB, ICS
//! und Mobile je rund 6 MB). Das Bundle wird beim Zerlegen gestreamt, es
//! entsteht kein Objektbaum der ganzen Datei. Ein Satz je ATT&CK-Kennung
//! (Techniken, Taktiken, Gruppen, Software, Maßnahmen, Kampagnen) plus
//! `_sammlung:<Name>`.

use std::time::Duration;

use reqwest::header::{ACCEPT, HeaderMap, HeaderValue};
use serde_json::{Value, json};

use super::{mit_warnungen, nur_felder, parameterfehler};
use crate::http::Http;
use crate::{
    AbrufFehler, Abrufer, Auftrag, Datensatz, Lieferung, Seite, Seitenanfrage, Wiederholung,
    Zukunft,
};

pub const URL: &str = "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master";

#[derive(Debug)]
pub struct MitreAttack {
    quelle: String,
    anbieter: String,
    basis: String,
    http: Http,
    wiederholung: Wiederholung,
}

impl MitreAttack {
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

    fn seite_zu(&self, p: &Value) -> Result<Seitenanfrage, AbrufFehler> {
        nur_felder(&self.quelle, p, &["domaene"])?;
        let d = p
            .get("domaene")
            .and_then(Value::as_str)
            .filter(|d| parser::mitre_attack::DOMAENEN.contains(d))
            .ok_or_else(|| parameterfehler(&self.quelle, p))?;
        Ok(Seitenanfrage {
            url: format!("{}/{d}-attack/{d}-attack.json", self.basis),
            daten: json!({ "domaene": d }),
        })
    }
}

impl Abrufer for MitreAttack {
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
        Box::pin(async move { Ok(vec![self.seite_zu(&auftrag.parametersatz)?]) })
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
        mit_warnungen(
            &self.quelle,
            parser::mitre_attack::zerlegen(&lieferung.inhalt),
        )
    }

    fn wiederholung(&self) -> Wiederholung {
        self.wiederholung
    }
}
