//! SEC EDGAR Volltextsuche: 8-K und 8-K/A mit Item 1.05 („Material
//! Cybersecurity Incidents“, Pflicht seit Dezember 2023).
//!
//! Parametersatz `{ form = "8-K" | "8-K/A", q = "<Suchbegriff>" }`; Formulare
//! einzeln, weil der kombinierte Filter nur 8-K/A liefert. Zeitraum: ab dem
//! letzten Erfolg dieses Parametersatzes minus `ueberlappung_tage` (Standard
//! 14: die Suche nimmt Einreichungen verzögert auf), ohne bisherigen Erfolg ab
//! 2023-12-01 (`ab` im Parametersatz ändert das), bis heute; je Kalenderjahr
//! eine Abfrage. Die erste Seite nennt die Gesamtzahl, die weiteren Seiten
//! (`from`) laufen dann parallel bis zum Anbieterlimit; die Suche liefert
//! höchstens 10 000 Treffer je Abfrage, darüber wird gewarnt.
//!
//! Die SEC verlangt einen User-Agent mit Kontaktangabe des Betreibers. Er ist
//! einstellbar ([`SecEdgar::mit_user_agent`]); der Standard enthält keine
//! persönlichen Daten und nur den Hinweis, dass er zu setzen ist.

use std::sync::Arc;
use std::time::Duration;

use reqwest::Url;
use reqwest::header::{HeaderMap, HeaderValue, USER_AGENT};
use serde_json::{Value, json};
use time::macros::{date, format_description};
use time::{Date, Month};

use super::{mit_warnungen, nur_felder, parameterfehler, zahl, zerlegfehler};
use crate::http::Http;
use crate::{
    AbrufFehler, Abrufer, Auftrag, Datensatz, IntakeBuch, Lieferung, Seite, Seitenanfrage, Uhr,
    Wiederholung, Zukunft,
};

pub const URL: &str = "https://efts.sec.gov/LATEST/search-index";
/// Ohne bisherigen Erfolg: ab Inkrafttreten der Meldepflicht.
pub const BEGINN: Date = date!(2023 - 12 - 01);
/// Die Suche blättert höchstens bis zu diesem Versatz.
pub const MAX_TREFFER: u64 = 10_000;
pub const FORMULARE: [&str; 2] = ["8-K", "8-K/A"];

/// Standard-User-Agent ohne persönliche Daten.
pub fn standard_user_agent() -> String {
    format!(
        "quellwerk/{} (Kontaktangabe fehlt: quelle.<id>.user_agent setzen)",
        env!("CARGO_PKG_VERSION")
    )
}

pub struct SecEdgar {
    quelle: String,
    anbieter: String,
    basis: String,
    user_agent: HeaderValue,
    uhr: Arc<dyn Uhr>,
    http: Http,
    buch: Option<Arc<dyn IntakeBuch>>,
    wiederholung: Wiederholung,
}

impl std::fmt::Debug for SecEdgar {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SecEdgar")
            .field("quelle", &self.quelle)
            .field("anbieter", &self.anbieter)
            .field("basis", &self.basis)
            .field("buch", &self.buch.is_some())
            .finish_non_exhaustive()
    }
}

/// Ungültiger User-Agent (Steuerzeichen o. Ä.).
#[derive(Debug, thiserror::Error)]
#[error("ungültiger User-Agent")]
pub struct UngueltigerUserAgent;

impl SecEdgar {
    pub fn neu(quelle: &str, anbieter: &str, basis: &str, uhr: Arc<dyn Uhr>, http: Http) -> Self {
        Self {
            quelle: quelle.to_owned(),
            anbieter: anbieter.to_owned(),
            basis: basis.to_owned(),
            user_agent: HeaderValue::from_str(&standard_user_agent())
                .unwrap_or_else(|_| HeaderValue::from_static("quellwerk")),
            uhr,
            http,
            buch: None,
            wiederholung: Wiederholung::STANDARD,
        }
    }

    /// User-Agent mit Kontaktangabe nach SEC-Vorgabe.
    pub fn mit_user_agent(mut self, ua: &str) -> Result<Self, UngueltigerUserAgent> {
        let ua = ua.trim();
        if ua.is_empty() {
            return Err(UngueltigerUserAgent);
        }
        self.user_agent = HeaderValue::from_str(ua).map_err(|_| UngueltigerUserAgent)?;
        Ok(self)
    }

    /// Letzter Erfolg je Parametersatz (Beginn des Zeitraums).
    pub fn mit_buch(mut self, buch: Arc<dyn IntakeBuch>) -> Self {
        self.buch = Some(buch);
        self
    }

    pub fn mit_wiederholung(mut self, w: Wiederholung) -> Self {
        self.wiederholung = w;
        self
    }

    fn url(&self, d: &Value) -> Result<String, AbrufFehler> {
        let mut u = Url::parse(&self.basis).map_err(|e| AbrufFehler::Abruf {
            url: self.basis.clone(),
            grund: format!("ungültige Adresse: {e}"),
        })?;
        let t = |f: &str| d[f].as_str().unwrap_or_default().to_owned();
        u.query_pairs_mut()
            .append_pair("q", &t("q"))
            .append_pair("forms", &t("form"))
            .append_pair("dateRange", "custom")
            .append_pair("startdt", &t("startdt"))
            .append_pair("enddt", &t("enddt"))
            .append_pair("from", &d["from"].as_u64().unwrap_or(0).to_string());
        Ok(u.into())
    }

    fn anfrage(&self, mut daten: Value, from: u64) -> Result<Seitenanfrage, AbrufFehler> {
        daten["from"] = json!(from);
        Ok(Seitenanfrage {
            url: self.url(&daten)?,
            daten,
        })
    }

    async fn beginn(&self, p: &Value) -> Result<Date, AbrufFehler> {
        let ab = match p.get("ab") {
            None => BEGINN,
            Some(v) => v
                .as_str()
                .and_then(|s| parser::zeit::datum(s).ok())
                .ok_or_else(|| parameterfehler(&self.quelle, p))?,
        };
        let ueberlappung = zahl(&self.quelle, p, "ueberlappung_tage", 14, 0..=365)?;
        let letzter = match &self.buch {
            Some(b) => b
                .letzter_erfolg(&self.quelle, p)
                .await
                .map_err(|e| AbrufFehler::Abruf {
                    url: "datenbank".into(),
                    grund: format!("letzter Erfolg: {e}"),
                })?,
            None => None,
        };
        Ok(match letzter {
            Some(t) => (t.date() - time::Duration::days(ueberlappung as i64)).max(ab),
            None => ab,
        })
    }
}

/// Zerlegt `[beginn, ende]` in Kalenderjahre (Grenzen eingeschlossen).
pub fn jahresspannen(beginn: Date, ende: Date) -> Vec<(Date, Date)> {
    let mut spannen = Vec::new();
    let mut von = beginn;
    while von <= ende {
        let jahresende = Date::from_calendar_date(von.year(), Month::December, 31).unwrap_or(ende);
        let bis = jahresende.min(ende);
        spannen.push((von, bis));
        match bis.next_day() {
            Some(n) => von = n,
            None => break,
        }
    }
    spannen
}

fn iso(d: Date) -> String {
    d.format(format_description!("[year]-[month]-[day]"))
        .unwrap_or_default()
}

impl Abrufer for SecEdgar {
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
            nur_felder(&self.quelle, p, &["form", "q", "ab", "ueberlappung_tage"])?;
            let form = p
                .get("form")
                .and_then(Value::as_str)
                .filter(|f| FORMULARE.contains(f))
                .ok_or_else(|| {
                    AbrufFehler::Parametersatz(format!(
                        "{}: 'form' muss 8-K oder 8-K/A sein: {p}",
                        self.quelle
                    ))
                })?;
            let q = p
                .get("q")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|q| !q.is_empty() && q.len() <= 200)
                .ok_or_else(|| {
                    AbrufFehler::Parametersatz(format!(
                        "{}: 'q' (Suchbegriff) fehlt: {p}",
                        self.quelle
                    ))
                })?;
            let heute = self.uhr.jetzt().date();
            let beginn = self.beginn(p).await?;
            let spannen = jahresspannen(beginn, heute);
            tracing::info!(quelle = %self.quelle, form, beginn = %beginn, spannen = spannen.len(), "SEC-Zeitraum");
            spannen
                .into_iter()
                .map(|(von, bis)| {
                    self.anfrage(
                        json!({ "form": form, "q": q, "startdt": iso(von), "enddt": iso(bis) }),
                        0,
                    )
                })
                .collect()
        })
    }

    fn seite_holen<'a>(
        &'a self,
        anfrage: &'a Seitenanfrage,
    ) -> Zukunft<'a, Result<Seite, AbrufFehler>> {
        Box::pin(async move {
            let mut kopf = HeaderMap::new();
            kopf.insert(USER_AGENT, self.user_agent.clone());
            let inhalt = self
                .http
                .holen(&anfrage.url, kopf, false)
                .await?
                .unwrap_or_default();
            let mut weitere = Vec::new();
            if anfrage.daten["from"].as_u64() == Some(0) {
                let seite = parser::sec_edgar::zerlegen(&inhalt).map_err(zerlegfehler)?;
                let schritt = seite.treffer as u64;
                let bis = seite.gesamt.min(MAX_TREFFER);
                if seite.gesamt > MAX_TREFFER {
                    tracing::warn!(
                        quelle = %self.quelle,
                        gesamt = seite.gesamt,
                        startdt = %anfrage.daten["startdt"],
                        "SEC: mehr Treffer als die Suche blättert, Rest fehlt"
                    );
                }
                if schritt > 0 {
                    let mut from = schritt;
                    while from < bis {
                        weitere.push(self.anfrage(anfrage.daten.clone(), from)?);
                        from += schritt;
                    }
                }
            }
            Ok(Seite { inhalt, weitere })
        })
    }

    fn zerlegen(&self, lieferung: &Lieferung) -> Result<Vec<Datensatz>, AbrufFehler> {
        let seite = parser::sec_edgar::zerlegen(&lieferung.inhalt).map_err(zerlegfehler)?;
        tracing::debug!(
            quelle = %self.quelle,
            treffer = seite.treffer,
            verworfen = seite.verworfen,
            "SEC-Seite ohne Item 1.05 verworfen"
        );
        mit_warnungen(&self.quelle, Ok(seite.zerlegung))
    }

    fn wiederholung(&self) -> Wiederholung {
        self.wiederholung
    }

    fn standard_takt(&self) -> Duration {
        Duration::from_secs(24 * 3600)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn spannen_je_jahr() {
        assert_eq!(
            jahresspannen(date!(2023 - 12 - 01), date!(2025 - 03 - 04)),
            [
                (date!(2023 - 12 - 01), date!(2023 - 12 - 31)),
                (date!(2024 - 01 - 01), date!(2024 - 12 - 31)),
                (date!(2025 - 01 - 01), date!(2025 - 03 - 04)),
            ]
        );
        assert_eq!(
            jahresspannen(date!(2026 - 12 - 14), date!(2026 - 12 - 14)),
            [(date!(2026 - 12 - 14), date!(2026 - 12 - 14))]
        );
        assert!(jahresspannen(date!(2026 - 12 - 15), date!(2026 - 12 - 14)).is_empty());
    }

    #[test]
    fn standard_user_agent_ohne_kontakt() {
        let ua = standard_user_agent();
        assert!(!ua.contains('@'), "{ua}");
        assert!(ua.starts_with("quellwerk/"));
    }
}
