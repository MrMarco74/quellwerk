//! Cloudflare Radar, Angriffskennzahlen (`/client/v4/radar/attacks/...`).
//!
//! Feste Parametersätze (die Abfragen der Cyberlage-Seite), je Satz eine
//! Anfrage:
//! `{ name, pfad, fenster = "woche" | "vorwoche" | "jahr", limit?, location?,
//! agg_intervall? }`. Das Fenster endet heute 00:00 UTC: Woche = 7 Tage davor,
//! Vorwoche = die 7 Tage davor, Jahr = 52 Wochen. Schlüssel des Satzes ist
//! `<name>|<Fensterende>`, Quellzeit das Fensterende; so bleibt je Tag ein Stand.
//!
//! Das Token geht nur als `Authorization: Bearer` in den Kopf (als sensibel
//! markiert), nie in Adresse, Parametersatz oder Protokoll.

use std::sync::Arc;
use std::time::Duration;

use reqwest::Url;
use reqwest::header::{AUTHORIZATION, HeaderMap};
use serde_json::{Value, json};
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

use super::{datensaetze, nur_felder, parameterfehler, zahl};
use crate::http::{Geheimnis, Http};
use crate::{
    AbrufFehler, Abrufer, Auftrag, Datensatz, Lieferung, Seite, Seitenanfrage, Uhr, Wiederholung,
    Zukunft,
};

pub const URL: &str = "https://api.cloudflare.com/client/v4/radar/attacks/";

pub struct CloudflareRadar {
    quelle: String,
    anbieter: String,
    basis: String,
    token: Geheimnis,
    uhr: Arc<dyn Uhr>,
    http: Http,
    wiederholung: Wiederholung,
}

impl std::fmt::Debug for CloudflareRadar {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CloudflareRadar")
            .field("quelle", &self.quelle)
            .field("anbieter", &self.anbieter)
            .field("basis", &self.basis)
            .field("token", &self.token)
            .finish_non_exhaustive()
    }
}

impl CloudflareRadar {
    /// `basis` endet auf `/`; angehängt wird der Pfad des Parametersatzes.
    pub fn neu(
        quelle: &str,
        anbieter: &str,
        basis: &str,
        token: Geheimnis,
        uhr: Arc<dyn Uhr>,
        http: Http,
    ) -> Self {
        let mut basis = basis.to_owned();
        if !basis.ends_with('/') {
            basis.push('/');
        }
        Self {
            quelle: quelle.to_owned(),
            anbieter: anbieter.to_owned(),
            basis,
            token,
            uhr,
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

/// Pfad unter `attacks/`: nur `[a-z0-9_/]`, keine leeren Teile.
pub fn pfad_gueltig(pfad: &str) -> bool {
    !pfad.is_empty()
        && pfad.len() <= 100
        && pfad
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'/')
        && pfad.split('/').all(|teil| !teil.is_empty())
}

/// Fensterende (heute 00:00 UTC) und Fenster `(beginn, ende)`.
pub fn fenster(art: &str, jetzt: OffsetDateTime) -> Option<(OffsetDateTime, OffsetDateTime)> {
    let ende = jetzt.date().midnight().assume_utc();
    let tage = time::Duration::days;
    match art {
        "woche" => Some((ende - tage(7), ende)),
        "vorwoche" => Some((ende - tage(14), ende - tage(7))),
        "jahr" => Some((ende - tage(52 * 7), ende)),
        _ => None,
    }
}

fn zeit(t: OffsetDateTime) -> String {
    t.format(&Rfc3339).unwrap_or_default()
}

impl Abrufer for CloudflareRadar {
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
                &[
                    "name",
                    "pfad",
                    "fenster",
                    "limit",
                    "location",
                    "agg_intervall",
                ],
            )?;
            let text = |f: &str| p.get(f).and_then(Value::as_str);
            let name = text("name")
                .filter(|n| {
                    !n.is_empty()
                        && n.len() <= 64
                        && n.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
                })
                .ok_or_else(|| self.fehler(p, "'name' fehlt oder nicht aus [A-Za-z0-9_]"))?;
            let pfad = text("pfad")
                .filter(|s| pfad_gueltig(s))
                .ok_or_else(|| self.fehler(p, "'pfad' fehlt oder nicht aus [a-z0-9_/]"))?;
            let (beginn, ende) = text("fenster")
                .and_then(|f| fenster(f, self.uhr.jetzt()))
                .ok_or_else(|| self.fehler(p, "'fenster' muss woche, vorwoche oder jahr sein"))?;
            let mut url = Url::parse(&format!("{}{pfad}", self.basis))
                .map_err(|_| parameterfehler(&self.quelle, p))?;
            {
                let mut q = url.query_pairs_mut();
                q.append_pair("dateStart", &zeit(beginn))
                    .append_pair("dateEnd", &zeit(ende))
                    .append_pair("format", "json");
                if p.get("limit").is_some() {
                    q.append_pair(
                        "limit",
                        &zahl(&self.quelle, p, "limit", 0, 1..=500)?.to_string(),
                    );
                }
                if let Some(l) = p.get("location") {
                    let l = l
                        .as_str()
                        .filter(|l| l.len() == 2 && l.bytes().all(|b| b.is_ascii_uppercase()))
                        .ok_or_else(|| {
                            self.fehler(p, "'location' muss ein Ländercode wie DE sein")
                        })?;
                    q.append_pair("location", l);
                }
                if let Some(a) = p.get("agg_intervall") {
                    let a = a
                        .as_str()
                        .filter(|a| ["15m", "1h", "1d", "1w"].contains(a))
                        .ok_or_else(|| self.fehler(p, "'agg_intervall' nur 15m, 1h, 1d oder 1w"))?;
                    q.append_pair("aggInterval", a);
                }
            }
            Ok(vec![Seitenanfrage {
                url: url.into(),
                daten: json!({ "name": name, "ende": zeit(ende) }),
            }])
        })
    }

    fn seite_holen<'a>(
        &'a self,
        anfrage: &'a Seitenanfrage,
    ) -> Zukunft<'a, Result<Seite, AbrufFehler>> {
        Box::pin(async move {
            let mut kopf = HeaderMap::new();
            kopf.insert(AUTHORIZATION, self.token.kopfwert("Bearer ")?);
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
        let name = lieferung
            .parametersatz
            .get("name")
            .and_then(Value::as_str)
            .ok_or_else(|| parameterfehler(&self.quelle, &lieferung.parametersatz))?;
        // Fensterende steht in der Adresse (dateEnd); sie trägt kein Geheimnis.
        let ende = Url::parse(&lieferung.url)
            .ok()
            .and_then(|u| {
                u.query_pairs()
                    .find(|(k, _)| k == "dateEnd")
                    .map(|(_, v)| v.into_owned())
            })
            .and_then(|v| OffsetDateTime::parse(&v, &Rfc3339).ok());
        let datum = ende.map(|e| e.date().to_string()).unwrap_or_default();
        let schluessel = format!("{name}|{datum}");
        datensaetze(
            parser::cloudflare_radar::zerlegen(&lieferung.inhalt, &schluessel, ende)
                .map(|s| vec![s]),
        )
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
    use time::macros::datetime;

    #[test]
    fn pfade() {
        for (p, ok) in [
            ("layer7/top/locations/target", true),
            ("layer3/timeseries", true),
            ("layer7/summary/industry", true),
            ("", false),
            ("../zones", false),
            ("layer7//x", false),
            ("/layer7", false),
            ("layer7?x=1", false),
            ("Layer7", false),
        ] {
            assert_eq!(pfad_gueltig(p), ok, "{p}");
        }
    }

    #[test]
    fn fenster_enden_heute_mitternacht() {
        let jetzt = datetime!(2026-12-14 06:00 UTC);
        assert_eq!(
            fenster("woche", jetzt),
            Some((
                datetime!(2026-12-07 00:00 UTC),
                datetime!(2026-12-14 00:00 UTC)
            ))
        );
        assert_eq!(
            fenster("vorwoche", jetzt),
            Some((
                datetime!(2026-11-30 00:00 UTC),
                datetime!(2026-12-07 00:00 UTC)
            ))
        );
        assert_eq!(
            fenster("jahr", jetzt),
            Some((
                datetime!(2025-12-15 00:00 UTC),
                datetime!(2026-12-14 00:00 UTC)
            ))
        );
        assert_eq!(fenster("monat", jetzt), None);
    }
}
