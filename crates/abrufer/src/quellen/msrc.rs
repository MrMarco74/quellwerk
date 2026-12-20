//! MSRC CVRF-API v3.0 (Microsoft Security Response Center), ohne Schlüssel.
//!
//! Parametersätze:
//! - `{"art": "aktuell", "monate": N}` (im Takt): erst die Übersicht
//!   `/updates`, dann alle Dokumente, die im laufenden Monat oder den N − 1
//!   Monaten davor erstmals erschienen sind (Standard N = 2: laufender und
//!   voriger Monat, so kommen die Revisionen nach dem Patchday mit). Dazu
//!   gehören auch Sonderdokumente wie `Dec-2026` (vorgezogene Updates).
//! - `{"quartal": "2025-Q1"}` (Erstbestand, auf Anforderung): alle Dokumente,
//!   die im Quartal erstmals erschienen sind, über die Übersicht.
//! - `{"monat": "2025-Mar"}` (auf Anforderung): ein Dokument direkt über seine
//!   ID. Gibt es das Dokument (noch) nicht (404), entstehen keine Sätze.
//!
//! Die Dokumente werden nach Ersterscheinen aufsteigend angefordert; steht eine
//! CVE in zwei Dokumenten, gewinnt so das jüngere (die Ablage behält bei
//! doppelten Schlüsseln eines Abrufs den letzten). Ein Monatsdokument ist etwa
//! 25 MB JSON; der Anbieter sollte deshalb `parallel = 1` haben.

use std::sync::Arc;
use std::time::Duration;

use reqwest::header::{ACCEPT, HeaderMap, HeaderValue};
use serde_json::{Value, json};
use time::{Date, Month};

use super::{mit_warnungen, nur_felder, parameterfehler, zahl, zerlegfehler};
use crate::http::Http;
use crate::{
    AbrufFehler, Abrufer, Auftrag, Datensatz, Lieferung, Seite, Seitenanfrage, Uhr, Wiederholung,
    Zukunft,
};

pub const URL: &str = "https://api.msrc.microsoft.com/cvrf/v3.0";
/// Standard und Höchstwert für `monate`.
pub const MONATE: u64 = 2;
pub const MONATE_MAX: u64 = 24;

pub struct Msrc {
    quelle: String,
    anbieter: String,
    basis: String,
    uhr: Arc<dyn Uhr>,
    http: Http,
    wiederholung: Wiederholung,
}

impl std::fmt::Debug for Msrc {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Msrc")
            .field("quelle", &self.quelle)
            .field("anbieter", &self.anbieter)
            .field("basis", &self.basis)
            .finish_non_exhaustive()
    }
}

/// Erster Tag des Monats `monate` vor dem Monat von `d`.
pub fn monatsanfang_vor(d: Date, monate: u32) -> Date {
    let index = d.year() * 12 + i32::from(u8::from(d.month())) - 1 - monate as i32;
    let jahr = index.div_euclid(12);
    let monat = Month::try_from((index.rem_euclid(12) + 1) as u8).expect("1..=12");
    Date::from_calendar_date(jahr, monat, 1).expect("gültiges Datum")
}

impl Msrc {
    pub fn neu(quelle: &str, anbieter: &str, basis: &str, uhr: Arc<dyn Uhr>, http: Http) -> Self {
        Self {
            quelle: quelle.to_owned(),
            anbieter: anbieter.to_owned(),
            basis: basis.trim_end_matches('/').to_owned(),
            uhr,
            http,
            wiederholung: Wiederholung::STANDARD,
        }
    }

    pub fn mit_wiederholung(mut self, w: Wiederholung) -> Self {
        self.wiederholung = w;
        self
    }

    fn uebersicht_url(&self) -> String {
        format!("{}/updates", self.basis)
    }

    /// Übersicht; danach die Dokumente mit Ersterscheinen in `von..=bis`.
    fn liste(&self, von: Date, bis: Option<Date>) -> Seitenanfrage {
        Seitenanfrage {
            url: self.uebersicht_url(),
            daten: json!({
                "art": "liste",
                "von": von.to_string(),
                "bis": bis.map(|b| b.to_string()),
            }),
        }
    }

    fn dokument(&self, id: &str) -> Seitenanfrage {
        Seitenanfrage {
            url: format!("{}/cvrf/{id}", self.basis),
            daten: json!({ "art": "dokument", "id": id }),
        }
    }

    fn seiten_zu(&self, p: &Value) -> Result<Vec<Seitenanfrage>, AbrufFehler> {
        let falsch = || parameterfehler(&self.quelle, p);
        if let Some(id) = p.get("monat") {
            nur_felder(&self.quelle, p, &["monat"])?;
            let id = id
                .as_str()
                .filter(|i| parser::msrc::dokument_id_gueltig(i))
                .ok_or_else(falsch)?;
            return Ok(vec![self.dokument(id)]);
        }
        if let Some(q) = p.get("quartal") {
            nur_felder(&self.quelle, p, &["quartal"])?;
            let (von, bis) = q
                .as_str()
                .and_then(super::nvd::quartal)
                .ok_or_else(falsch)?;
            return Ok(vec![self.liste(von, Some(bis))]);
        }
        match p.get("art").and_then(Value::as_str) {
            Some("aktuell") => {
                nur_felder(&self.quelle, p, &["art", "monate"])?;
                let monate = zahl(&self.quelle, p, "monate", MONATE, 1..=MONATE_MAX)?;
                let von = monatsanfang_vor(self.uhr.jetzt().date(), monate as u32 - 1);
                Ok(vec![self.liste(von, None)])
            }
            _ => Err(falsch()),
        }
    }

    /// Dokumente der Übersicht mit Ersterscheinen in `von..=bis`, älteste zuerst.
    fn auswahl(&self, inhalt: &[u8], daten: &Value) -> Result<Vec<Seitenanfrage>, AbrufFehler> {
        let datum = |feld: &str| -> Result<Option<Date>, AbrufFehler> {
            daten[feld]
                .as_str()
                .map(|t| parser::zeit::datum(t).map_err(zerlegfehler))
                .transpose()
        };
        let von = datum("von")?;
        let bis = datum("bis")?;
        let mut dokumente: Vec<_> = parser::msrc::uebersicht(inhalt)
            .map_err(zerlegfehler)?
            .into_iter()
            .filter(|d| {
                let tag = d.erstmals.date();
                von.is_none_or(|v| tag >= v) && bis.is_none_or(|b| tag <= b)
            })
            .collect();
        dokumente.sort_by(|a, b| a.erstmals.cmp(&b.erstmals).then(a.id.cmp(&b.id)));
        if dokumente.is_empty() {
            tracing::warn!(quelle = %self.quelle, %daten, "kein MSRC-Dokument im Zeitraum");
        }
        Ok(dokumente.iter().map(|d| self.dokument(&d.id)).collect())
    }
}

impl Abrufer for Msrc {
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
            let mut kopf = HeaderMap::new();
            kopf.insert(ACCEPT, HeaderValue::from_static("application/json"));
            let liste = anfrage.daten["art"] == "liste";
            // Ein Dokument, das es (noch) nicht gibt, ist kein Fehler.
            let inhalt = self.http.holen(&anfrage.url, kopf, !liste).await?;
            let inhalt = match inhalt {
                Some(i) => i,
                None => {
                    tracing::warn!(quelle = %self.quelle, url = %anfrage.url, "MSRC-Dokument nicht gefunden (404)");
                    Vec::new()
                }
            };
            let weitere = if liste {
                self.auswahl(&inhalt, &anfrage.daten)?
            } else {
                Vec::new()
            };
            Ok(Seite { inhalt, weitere })
        })
    }

    fn zerlegen(&self, lieferung: &Lieferung) -> Result<Vec<Datensatz>, AbrufFehler> {
        if lieferung.url == self.uebersicht_url() {
            // Die Übersicht wählt nur die Dokumente aus; sie liegt als Rohdatei vor.
            return Ok(Vec::new());
        }
        mit_warnungen(&self.quelle, parser::msrc::zerlegen(&lieferung.inhalt))
    }

    fn wiederholung(&self) -> Wiederholung {
        self.wiederholung
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use time::macros::date;

    #[test]
    fn monatsanfang_ueber_den_jahreswechsel() {
        let faelle = [
            (date!(2026 - 12 - 20), 0, date!(2026 - 12 - 01)),
            (date!(2026 - 12 - 20), 1, date!(2026 - 11 - 01)),
            (date!(2027 - 01 - 05), 1, date!(2026 - 12 - 01)),
            (date!(2027 - 01 - 31), 13, date!(2025 - 12 - 01)),
            (date!(2024 - 03 - 31), 1, date!(2024 - 02 - 01)),
        ];
        for (heute, monate, erwartet) in faelle {
            assert_eq!(
                monatsanfang_vor(heute, monate),
                erwartet,
                "{heute} {monate}"
            );
        }
    }
}
