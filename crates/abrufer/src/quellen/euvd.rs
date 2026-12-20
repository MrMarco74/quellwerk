//! ENISA European Vulnerability Database (EUVD) über
//! `https://euvdservices.enisa.europa.eu/api/search`, ohne Schlüssel.
//!
//! Die Suche blättert mit `page` (ab 0) und `size` (höchstens 100; größere
//! Werte kappt sie stillschweigend), neueste Änderung (`dateUpdated`) zuerst.
//! Unbekannte Abfrageparameter ignoriert sie stillschweigend, deshalb prüfen
//! beide Abrufer die Antwort statt der Anfrage (Gesamtzahl, Pflichtfelder).
//!
//! Zwei Quellen:
//! - [`Euvd`] (Quelle `euvd`): ein Satz je EUVD-ID, quellnah.
//!   - `{"art": "geaendert", "tage": N, "ueberlappung_s": S}` (im Takt):
//!     `fromUpdatedDate` = Tag (UTC) des letzten Erfolgs (laut Intake-Buch)
//!     minus Überlappung, ohne Buch N Tage zurück (Standard 2). Der Filter
//!     nimmt nur ein Datum und zählt nach UTC-Tagen (geprüft: ein Tag liefert
//!     `dateUpdated` von 00:00:29 bis 23:59:18), also wird der ganze Tag
//!     nachgeladen. Der Rückblick ist auf [`RUECKBLICK_MAX_TAGE`] gekappt
//!     (Warnung), die Treffer auf [`MAX_SEITEN`] Seiten (die neuesten,
//!     Fehlermeldung). Beide Meldungen nennen den Zeitraum zum Nachholen.
//!   - `{"art": "zeitraum", "von": "JJJJ-MM-TT", "bis": "JJJJ-MM-TT"}`
//!     (Nachholen auf Anforderung): Änderungen an diesen UTC-Tagen
//!     (einschließlich, höchstens [`ZEITRAUM_MAX_TAGE`] Tage). Mehr als
//!     [`MAX_SEITEN`] Seiten Treffer sind ein Fehler: dann den Zeitraum teilen.
//!   - `{"art": "voll", "start": S, "seiten": K}` (Erstbestand, auf
//!     Anforderung): Seiten S bis S+K-1 der ungefilterten Suche (K Standard
//!     10, höchstens 20: manche Seiten haben über 500 KB, zerlegt das
//!     Zwölffache). Was sich während des Erstbestands ändert, rutscht
//!     nach vorn und kommt über den Takt.
//! - [`EuvdAusgenutzt`] (Quelle `euvd_exploited`, Parametersatz `{}`): die
//!   ganze Liste `exploited=true` in jedem Lauf, ein schlanker Satz je EUVD-ID
//!   mit `exploitedSince`. Mehr als [`AUSGENUTZT_MAX`] Treffer gelten als
//!   wirkungsloser Filter und sind ein Fehler (nie kappen: sonst sähe es aus,
//!   als wären Einträge aus der Liste verschwunden).

use std::sync::Arc;
use std::time::Duration;

use reqwest::header::{ACCEPT, HeaderMap, HeaderValue};
use serde_json::{Value, json};
use time::macros::format_description;

use super::nvd::{aenderungsbeginn, url_mit};
use super::{mit_warnungen, nur_felder, ohne_parameter, parameterfehler, zahl, zerlegfehler};
use crate::http::Http;
use crate::{
    AbrufFehler, Abrufer, Auftrag, Datensatz, IntakeBuch, Lieferung, Seite, Seitenanfrage, Uhr,
    Wiederholung, Zukunft,
};

pub const URL: &str = "https://euvdservices.enisa.europa.eu/api/search";
/// Größte Seite laut API.
pub const JE_SEITE: u64 = 100;
/// Rückblick im Takt ohne Buch (Standard) und Kappung.
pub const RUECKBLICK_TAGE: u64 = 2;
pub const RUECKBLICK_MAX_TAGE: u64 = 14;
/// Höchstens so viele Seiten je Änderungsabfrage (6000 Treffer; ein Tag hatte
/// bis 2 600 Änderungen; 40 echte Seiten belegen roh und zerlegt etwa 85 MB).
pub const MAX_SEITEN: u64 = 60;
/// Längster Zeitraum zum Nachholen.
pub const ZEITRAUM_MAX_TAGE: i64 = 31;
/// Seiten je Stück des Vollbestands (Standard und Höchstwert).
pub const VOLL_SEITEN: u64 = 10;
pub const VOLL_SEITEN_MAX: u64 = 20;
/// Mehr gelistete ausgenutzte Lücken gelten als wirkungsloser Filter.
pub const AUSGENUTZT_MAX: u64 = 5000;

fn tag(t: time::Date) -> String {
    t.format(format_description!("[year]-[month]-[day]"))
        .expect("formatierbar")
}

fn seitenzahl(gesamt: u64) -> u64 {
    gesamt.div_ceil(JE_SEITE)
}

fn kopf() -> HeaderMap {
    let mut kopf = HeaderMap::new();
    kopf.insert(ACCEPT, HeaderValue::from_static("application/json"));
    kopf
}

pub struct Euvd {
    quelle: String,
    anbieter: String,
    basis: String,
    uhr: Arc<dyn Uhr>,
    http: Http,
    buch: Option<Arc<dyn IntakeBuch>>,
    wiederholung: Wiederholung,
}

impl std::fmt::Debug for Euvd {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Euvd")
            .field("quelle", &self.quelle)
            .field("anbieter", &self.anbieter)
            .field("basis", &self.basis)
            .field("buch", &self.buch.is_some())
            .finish_non_exhaustive()
    }
}

impl Euvd {
    pub fn neu(quelle: &str, anbieter: &str, basis: &str, uhr: Arc<dyn Uhr>, http: Http) -> Self {
        Self {
            quelle: quelle.to_owned(),
            anbieter: anbieter.to_owned(),
            basis: basis.to_owned(),
            uhr,
            http,
            buch: None,
            wiederholung: Wiederholung::STANDARD,
        }
    }

    pub fn mit_buch(mut self, buch: Arc<dyn IntakeBuch>) -> Self {
        self.buch = Some(buch);
        self
    }

    pub fn mit_wiederholung(mut self, w: Wiederholung) -> Self {
        self.wiederholung = w;
        self
    }

    /// Seite einer Änderungsabfrage ab dem Tag `ab`, mit `bis` nur bis zu
    /// diesem Tag (Art `zeitraum`).
    fn geaendert_anfrage(&self, ab: &str, bis: Option<&str>, seite: u64) -> Seitenanfrage {
        let mut abfrage = vec![("fromUpdatedDate", ab.to_owned())];
        if let Some(b) = bis {
            abfrage.push(("toUpdatedDate", b.to_owned()));
        }
        abfrage.push(("page", seite.to_string()));
        abfrage.push(("size", JE_SEITE.to_string()));
        let art = if bis.is_some() {
            "zeitraum"
        } else {
            "geaendert"
        };
        Seitenanfrage {
            url: url_mit(&self.basis, &abfrage),
            daten: json!({ "art": art, "ab": ab, "bis": bis, "seite": seite }),
        }
    }

    fn voll_anfrage(&self, seite: u64, anfang: u64, ende: u64) -> Seitenanfrage {
        Seitenanfrage {
            url: url_mit(
                &self.basis,
                &[("page", seite.to_string()), ("size", JE_SEITE.to_string())],
            ),
            daten: json!({ "art": "voll", "seite": seite, "anfang": anfang, "ende": ende }),
        }
    }

    /// Erster Tag der Änderungsabfrage, höchstens [`RUECKBLICK_MAX_TAGE`] zurück.
    async fn aenderung_ab(&self, p: &Value) -> Result<String, AbrufFehler> {
        let jetzt = self.uhr.jetzt();
        let beginn =
            aenderungsbeginn(self.buch.as_ref(), &self.quelle, p, jetzt, RUECKBLICK_TAGE).await?;
        let fruehestens = jetzt - time::Duration::days(RUECKBLICK_MAX_TAGE as i64);
        let beginn = if beginn < fruehestens {
            tracing::warn!(
                quelle = %self.quelle,
                beginn = %beginn,
                fruehestens = %fruehestens,
                "letzter Erfolg zu lange her, Rückblick gekappt: nachholen mit {{art = \"zeitraum\", von = \"{}\", bis = \"{}\"}} (bei Bedarf geteilt)",
                tag(beginn.date()),
                tag(fruehestens.date()),
            );
            fruehestens
        } else {
            beginn
        };
        // Der Filter nimmt nur ein Datum (UTC-Tag, einschließlich).
        Ok(tag(beginn.date()))
    }

    fn datum(&self, p: &Value, feld: &str) -> Result<time::Date, AbrufFehler> {
        p.get(feld)
            .and_then(Value::as_str)
            .and_then(|t| time::Date::parse(t, format_description!("[year]-[month]-[day]")).ok())
            .ok_or_else(|| parameterfehler(&self.quelle, p))
    }

    async fn seiten_zu(&self, p: &Value) -> Result<Vec<Seitenanfrage>, AbrufFehler> {
        match p.get("art").and_then(Value::as_str) {
            Some("geaendert") => {
                nur_felder(&self.quelle, p, &["art", "tage", "ueberlappung_s"])?;
                zahl(
                    &self.quelle,
                    p,
                    "tage",
                    RUECKBLICK_TAGE,
                    1..=RUECKBLICK_MAX_TAGE,
                )?;
                zahl(&self.quelle, p, "ueberlappung_s", 3600, 0..=86_400)?;
                let ab = self.aenderung_ab(p).await?;
                Ok(vec![self.geaendert_anfrage(&ab, None, 0)])
            }
            Some("zeitraum") => {
                nur_felder(&self.quelle, p, &["art", "von", "bis"])?;
                let von = self.datum(p, "von")?;
                let bis = self.datum(p, "bis")?;
                let tage = (bis - von).whole_days();
                if !(0..ZEITRAUM_MAX_TAGE).contains(&tage) {
                    return Err(parameterfehler(&self.quelle, p));
                }
                Ok(vec![self.geaendert_anfrage(&tag(von), Some(&tag(bis)), 0)])
            }
            Some("voll") => {
                nur_felder(&self.quelle, p, &["art", "start", "seiten"])?;
                let start = zahl(&self.quelle, p, "start", 0, 0..=u64::from(u32::MAX))?;
                let seiten = zahl(&self.quelle, p, "seiten", VOLL_SEITEN, 1..=VOLL_SEITEN_MAX)?;
                Ok(vec![self.voll_anfrage(start, start, start + seiten)])
            }
            _ => Err(parameterfehler(&self.quelle, p)),
        }
    }

    /// Folgeseiten, nur von der ersten Seite eines Abrufs aus (sie nennt `total`).
    fn weitere(&self, inhalt: &[u8], d: &Value) -> Result<Vec<Seitenanfrage>, AbrufFehler> {
        let seite_nr = d["seite"].as_u64().unwrap_or_default();
        match d["art"].as_str() {
            Some("geaendert") if seite_nr == 0 => {
                let gesamt = parser::euvd::seite(inhalt).map_err(zerlegfehler)?.gesamt;
                let ab = d["ab"].as_str().unwrap_or_default();
                let mut seiten = seitenzahl(gesamt);
                if seiten > MAX_SEITEN {
                    tracing::error!(
                        quelle = %self.quelle,
                        gesamt,
                        "EUVD: zu viele Änderungen, nur die neuesten geholt: nachholen mit {{art = \"zeitraum\", von = \"{ab}\", bis = \"{}\"}} (je Tag geteilt)",
                        tag(self.uhr.jetzt().date()),
                    );
                    seiten = MAX_SEITEN;
                }
                Ok((1..seiten)
                    .map(|s| self.geaendert_anfrage(ab, None, s))
                    .collect())
            }
            Some("zeitraum") if seite_nr == 0 => {
                let gesamt = parser::euvd::seite(inhalt).map_err(zerlegfehler)?.gesamt;
                let ab = d["ab"].as_str().unwrap_or_default();
                let bis = d["bis"].as_str();
                let seiten = seitenzahl(gesamt);
                if seiten > MAX_SEITEN {
                    return Err(AbrufFehler::Parametersatz(format!(
                        "{}: {gesamt} Änderungen von {ab} bis {} (höchstens {}): Zeitraum teilen",
                        self.quelle,
                        bis.unwrap_or_default(),
                        MAX_SEITEN * JE_SEITE
                    )));
                }
                Ok((1..seiten)
                    .map(|s| self.geaendert_anfrage(ab, bis, s))
                    .collect())
            }
            Some("voll") if d["seite"] == d["anfang"] => {
                let gesamt = parser::euvd::seite(inhalt).map_err(zerlegfehler)?.gesamt;
                let anfang = d["anfang"].as_u64().unwrap_or_default();
                let ende = d["ende"]
                    .as_u64()
                    .unwrap_or_default()
                    .min(seitenzahl(gesamt));
                Ok((anfang + 1..ende)
                    .map(|s| self.voll_anfrage(s, anfang, ende))
                    .collect())
            }
            _ => Ok(Vec::new()),
        }
    }
}

impl Abrufer for Euvd {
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
        Box::pin(async move { self.seiten_zu(&auftrag.parametersatz).await })
    }

    fn seite_holen<'a>(
        &'a self,
        anfrage: &'a Seitenanfrage,
    ) -> Zukunft<'a, Result<Seite, AbrufFehler>> {
        Box::pin(async move {
            let inhalt = self
                .http
                .holen(&anfrage.url, kopf(), false)
                .await?
                .unwrap_or_default();
            let weitere = self.weitere(&inhalt, &anfrage.daten)?;
            Ok(Seite { inhalt, weitere })
        })
    }

    fn zerlegen(&self, lieferung: &Lieferung) -> Result<Vec<Datensatz>, AbrufFehler> {
        mit_warnungen(&self.quelle, parser::euvd::zerlegen(&lieferung.inhalt))
    }

    fn wiederholung(&self) -> Wiederholung {
        self.wiederholung
    }
}

pub struct EuvdAusgenutzt {
    quelle: String,
    anbieter: String,
    basis: String,
    http: Http,
    wiederholung: Wiederholung,
}

impl std::fmt::Debug for EuvdAusgenutzt {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EuvdAusgenutzt")
            .field("quelle", &self.quelle)
            .field("anbieter", &self.anbieter)
            .field("basis", &self.basis)
            .finish_non_exhaustive()
    }
}

impl EuvdAusgenutzt {
    pub fn neu(quelle: &str, anbieter: &str, basis: &str, http: Http) -> Self {
        Self {
            quelle: quelle.to_owned(),
            anbieter: anbieter.to_owned(),
            basis: basis.to_owned(),
            http,
            wiederholung: Wiederholung::STANDARD,
        }
    }

    pub fn mit_wiederholung(mut self, w: Wiederholung) -> Self {
        self.wiederholung = w;
        self
    }

    fn anfrage(&self, seite: u64) -> Seitenanfrage {
        Seitenanfrage {
            url: url_mit(
                &self.basis,
                &[
                    ("exploited", "true".to_owned()),
                    ("page", seite.to_string()),
                    ("size", JE_SEITE.to_string()),
                ],
            ),
            daten: json!({ "seite": seite }),
        }
    }

    fn weitere(&self, inhalt: &[u8], d: &Value) -> Result<Vec<Seitenanfrage>, AbrufFehler> {
        if d["seite"].as_u64() != Some(0) {
            return Ok(Vec::new());
        }
        let gesamt = parser::euvd::seite(inhalt).map_err(zerlegfehler)?.gesamt;
        if gesamt > AUSGENUTZT_MAX {
            return Err(AbrufFehler::Zerlegen(format!(
                "{}: {gesamt} Treffer für exploited=true (höchstens {AUSGENUTZT_MAX}): Filter wirkungslos?",
                self.quelle
            )));
        }
        Ok((1..seitenzahl(gesamt)).map(|s| self.anfrage(s)).collect())
    }
}

impl Abrufer for EuvdAusgenutzt {
    fn quelle_id(&self) -> &str {
        &self.quelle
    }

    fn anbieter(&self) -> &str {
        &self.anbieter
    }

    fn standard_takt(&self) -> Duration {
        Duration::from_secs(12 * 3600)
    }

    fn seiten<'a>(
        &'a self,
        auftrag: &'a Auftrag,
    ) -> Zukunft<'a, Result<Vec<Seitenanfrage>, AbrufFehler>> {
        Box::pin(async move {
            ohne_parameter(&self.quelle, auftrag)?;
            Ok(vec![self.anfrage(0)])
        })
    }

    fn seite_holen<'a>(
        &'a self,
        anfrage: &'a Seitenanfrage,
    ) -> Zukunft<'a, Result<Seite, AbrufFehler>> {
        Box::pin(async move {
            let inhalt = self
                .http
                .holen(&anfrage.url, kopf(), false)
                .await?
                .unwrap_or_default();
            let weitere = self.weitere(&inhalt, &anfrage.daten)?;
            Ok(Seite { inhalt, weitere })
        })
    }

    fn zerlegen(&self, lieferung: &Lieferung) -> Result<Vec<Datensatz>, AbrufFehler> {
        mit_warnungen(&self.quelle, parser::euvd::ausgenutzt(&lieferung.inhalt))
    }

    fn wiederholung(&self) -> Wiederholung {
        self.wiederholung
    }
}
