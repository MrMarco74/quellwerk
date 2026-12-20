//! Ubuntu Security Notices (`https://ubuntu.com/security/notices.json`), ohne
//! Schlüssel.
//!
//! Die API blättert mit `offset`/`limit` (höchstens 20 je Seite, darüber 422),
//! `order=newest` (Standard) oder `order=oldest`. Einen Datumsfilter gibt es
//! nicht; unbekannte Abfrageparameter lehnt sie mit 422 ab.
//!
//! Parametersätze:
//! - `{"art": "aktuell", "tage": N}` (im Takt): neueste zuerst, Seite für Seite,
//!   solange der älteste Eintrag der zuletzt geholten Seite noch innerhalb der
//!   letzten N Tage (Standard 3, höchstens 90) liegt. Neue Notices während des
//!   Blätterns verschieben die Offsets nur nach hinten (doppelte Einträge, keine
//!   Lücke); das Fenster überlappt sich mit dem vorigen Lauf. Höchstens
//!   [`AKTUELL_SEITEN_MAX`] Seiten.
//! - `{"art": "voll", "start": S, "seiten": K}` (Erstbestand, auf Anforderung):
//!   älteste zuerst (`order=oldest`; neue Notices kommen ans Ende, die Offsets
//!   früherer Stücke bleiben stabil), K Seiten zu 20 (Standard 25, höchstens 50)
//!   ab Offset S (Standard 0). Stücke S = 0, 500, 1000, … bis `total_results`
//!   (die erste Seite nennt ihn; ein Stück dahinter liefert nur die leere erste
//!   Seite).

use std::sync::Arc;
use std::time::Duration;

use reqwest::header::{ACCEPT, HeaderMap, HeaderValue};
use serde_json::{Value, json};
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

use super::nvd::url_mit;
use super::{mit_warnungen, nur_felder, parameterfehler, zahl, zerlegfehler};
use crate::http::Http;
use crate::{
    AbrufFehler, Abrufer, Auftrag, Datensatz, Lieferung, Seite, Seitenanfrage, Uhr, Wiederholung,
    Zukunft,
};

pub const URL: &str = "https://ubuntu.com/security/notices.json";
/// Größte Seite laut API.
pub const JE_SEITE: u64 = 20;
/// Rückblick im Takt (Standard und Höchstwert).
pub const TAGE: u64 = 3;
pub const TAGE_MAX: u64 = 90;
/// Sicherung gegen endloses Blättern im Takt.
pub const AKTUELL_SEITEN_MAX: u64 = 200;
/// Seiten je Stück des Vollbestands (Standard und Höchstwert).
pub const VOLL_SEITEN: u64 = 25;
pub const VOLL_SEITEN_MAX: u64 = 50;

pub struct UbuntuUsn {
    quelle: String,
    anbieter: String,
    basis: String,
    uhr: Arc<dyn Uhr>,
    http: Http,
    wiederholung: Wiederholung,
}

impl std::fmt::Debug for UbuntuUsn {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UbuntuUsn")
            .field("quelle", &self.quelle)
            .field("anbieter", &self.anbieter)
            .field("basis", &self.basis)
            .finish_non_exhaustive()
    }
}

impl UbuntuUsn {
    pub fn neu(quelle: &str, anbieter: &str, basis: &str, uhr: Arc<dyn Uhr>, http: Http) -> Self {
        Self {
            quelle: quelle.to_owned(),
            anbieter: anbieter.to_owned(),
            basis: basis.to_owned(),
            uhr,
            http,
            wiederholung: Wiederholung::STANDARD,
        }
    }

    pub fn mit_wiederholung(mut self, w: Wiederholung) -> Self {
        self.wiederholung = w;
        self
    }

    fn url(&self, offset: u64, reihenfolge: &str) -> String {
        url_mit(
            &self.basis,
            &[
                ("limit", JE_SEITE.to_string()),
                ("offset", offset.to_string()),
                ("order", reihenfolge.to_owned()),
            ],
        )
    }

    /// Seite der Takt-Abfrage; `grenze` ist der älteste noch gewollte Zeitpunkt.
    fn aktuell_anfrage(&self, offset: u64, grenze: &str) -> Seitenanfrage {
        Seitenanfrage {
            url: self.url(offset, "newest"),
            daten: json!({ "art": "aktuell", "offset": offset, "grenze": grenze }),
        }
    }

    /// Seite des Vollbestands; `anfang`/`ende` begrenzen das Stück (Offsets).
    fn voll_anfrage(&self, offset: u64, anfang: u64, ende: u64) -> Seitenanfrage {
        Seitenanfrage {
            url: self.url(offset, "oldest"),
            daten: json!({ "art": "voll", "offset": offset, "anfang": anfang, "ende": ende }),
        }
    }

    fn seiten_zu(&self, p: &Value) -> Result<Vec<Seitenanfrage>, AbrufFehler> {
        match p.get("art").and_then(Value::as_str) {
            Some("aktuell") => {
                nur_felder(&self.quelle, p, &["art", "tage"])?;
                let tage = zahl(&self.quelle, p, "tage", TAGE, 1..=TAGE_MAX)?;
                let grenze = self.uhr.jetzt() - time::Duration::days(tage as i64);
                let grenze = grenze.format(&Rfc3339).expect("formatierbar");
                Ok(vec![self.aktuell_anfrage(0, &grenze)])
            }
            Some("voll") => {
                nur_felder(&self.quelle, p, &["art", "start", "seiten"])?;
                let start = zahl(&self.quelle, p, "start", 0, 0..=u64::from(u32::MAX))?;
                let seiten = zahl(&self.quelle, p, "seiten", VOLL_SEITEN, 1..=VOLL_SEITEN_MAX)?;
                Ok(vec![self.voll_anfrage(
                    start,
                    start,
                    start + seiten * JE_SEITE,
                )])
            }
            _ => Err(parameterfehler(&self.quelle, p)),
        }
    }

    fn weitere(&self, inhalt: &[u8], d: &Value) -> Result<Vec<Seitenanfrage>, AbrufFehler> {
        let offset = d["offset"].as_u64().unwrap_or_default();
        match d["art"].as_str() {
            Some("aktuell") => {
                let seite = parser::ubuntu_usn::seite(inhalt).map_err(zerlegfehler)?;
                let grenze_text = d["grenze"].as_str().unwrap_or_default();
                let grenze = OffsetDateTime::parse(grenze_text, &Rfc3339)
                    .map_err(|e| AbrufFehler::Zerlegen(e.to_string()))?;
                let naechster = offset + JE_SEITE;
                let voll = seite.anzahl as u64 >= JE_SEITE;
                let im_fenster = seite.aeltester.is_some_and(|t| t >= grenze);
                if !(voll && im_fenster && naechster < seite.gesamt) {
                    return Ok(Vec::new());
                }
                if naechster >= AKTUELL_SEITEN_MAX * JE_SEITE {
                    tracing::warn!(quelle = %self.quelle, grenze = %grenze_text, "Ubuntu USN: Höchstzahl Seiten erreicht, Blättern beendet");
                    return Ok(Vec::new());
                }
                Ok(vec![self.aktuell_anfrage(naechster, grenze_text)])
            }
            Some("voll") if d["offset"] == d["anfang"] => {
                let seite = parser::ubuntu_usn::seite(inhalt).map_err(zerlegfehler)?;
                let anfang = d["anfang"].as_u64().unwrap_or_default();
                let ende = d["ende"].as_u64().unwrap_or_default().min(seite.gesamt);
                let mut weitere = Vec::new();
                let mut o = anfang + JE_SEITE;
                while o < ende {
                    weitere.push(self.voll_anfrage(o, anfang, ende));
                    o += JE_SEITE;
                }
                Ok(weitere)
            }
            _ => Ok(Vec::new()),
        }
    }
}

impl Abrufer for UbuntuUsn {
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
        Box::pin(async move { self.seiten_zu(&auftrag.parametersatz) })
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
            let weitere = self.weitere(&inhalt, &anfrage.daten)?;
            Ok(Seite { inhalt, weitere })
        })
    }

    fn zerlegen(&self, lieferung: &Lieferung) -> Result<Vec<Datensatz>, AbrufFehler> {
        mit_warnungen(
            &self.quelle,
            parser::ubuntu_usn::zerlegen(&lieferung.inhalt),
        )
    }

    fn wiederholung(&self) -> Wiederholung {
        self.wiederholung
    }
}
