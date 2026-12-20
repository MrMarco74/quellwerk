//! AlienVault OTX: abonnierte Pulses (`/api/v1/pulses/subscribed`).
//!
//! Braucht einen API-Schlüssel (Kopf `X-OTX-API-KEY`, sensibel markiert);
//! ohne Schlüssel wird die Quelle nicht eingeplant. Abonniert sind die Pulses
//! der Konten, denen der Schlüsselinhaber auf OTX folgt.
//!
//! Parametersätze:
//! - `{"art": "geaendert", "tage": N, "ueberlappung_s": S, "seiten": K}`: alle
//!   seit dem letzten erfolgreichen Lauf geänderten Pulses
//!   (`modified_since`), Beginn = letzter Erfolg − S Sekunden (Standard 3600),
//!   ohne bekannten Erfolg N Tage (Standard 7) zurück.
//! - `{"pulse": "<24 Hex-Zeichen>"}`: ein einzelner Pulse (auf Anforderung).
//!
//! Je Seite [`JE_SEITE`] Pulses (ein Pulse kann tausende Indikatoren tragen,
//! daher klein). Weitere Seiten kommen über `next` im Rumpf; der Folgelink
//! wird nur auf demselben Host wie die Basis angenommen, damit der Schlüssel
//! nie an fremde Adressen geht. `seiten` begrenzt die Seiten je Lauf
//! (Standard 50, höchstens 100), [`BUDGET`] die Bytes je Lauf.
//!
//! **Rückstand.** Ist eine Grenze erreicht, endet der Lauf mit Teilerfolg
//! (Warnung im Log) und merkt sich Beginn (`modified_since`) und Seite. Der
//! nächste Lauf blättert mit demselben Beginn ab der zuletzt geholten Seite
//! weiter (eine Seite Überlappung, falls sich die Reihenfolge verschoben hat;
//! ohne Überlappung, wenn der Lauf nur eine Seite schaffte). Erreicht ein Lauf das Ende, holt der folgende Lauf zusätzlich alles
//! nach, was seit Beginn des Rückstands geändert wurde. So bleibt die Quelle
//! nach einem langen Ausfall nicht dauerhaft rot. Der Rückstand liegt nur im
//! Speicher: nach einem Neustart gilt wieder der letzte Erfolg.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use reqwest::Url;
use reqwest::header::{ACCEPT, HeaderMap, HeaderName, HeaderValue};
use serde_json::{Value, json};
use time::OffsetDateTime;
use time::macros::format_description;

use super::nvd::{UEBERLAPPUNG_S, aenderungsbeginn, url_mit};
use super::{mit_warnungen, nur_felder, parameterfehler, zahl, zerlegfehler};
use crate::http::{Geheimnis, Http, ohne_abfrage};
use crate::{
    AbrufFehler, Abrufer, Auftrag, Datensatz, IntakeBuch, Lieferung, Seite, Seitenanfrage, Uhr,
    Wiederholung, Zukunft,
};

pub const URL: &str = "https://otx.alienvault.com/api/v1";
/// Pulses je Seite.
pub const JE_SEITE: u64 = 20;
pub const SEITEN_GEAENDERT: u64 = 50;
pub const SEITEN_MAX: u64 = 100;
/// Rückblick ohne bekannten Erfolg.
pub const RUECKBLICK_TAGE: u64 = 7;
/// Bytes je Lauf (Summe der Seiten), danach Rückstand.
pub const BUDGET: u64 = 64 * 1024 * 1024;

/// Offener Rückstand eines Parametersatzes.
#[derive(Debug, Clone, Copy)]
struct Rueckstand {
    /// `modified_since` des unterbrochenen Laufs.
    ab: OffsetDateTime,
    /// Erste Seite des nächsten Laufs: die zuletzt geholte (Überlappung),
    /// wenn der Lauf mehr als eine Seite schaffte, sonst die nächste.
    fortsetzen: u64,
    /// Beginn des ersten unterbrochenen Laufs.
    seit: OffsetDateTime,
}

/// Stand je Parametersatz (nur im Speicher).
#[derive(Debug, Default)]
struct Stand {
    /// `modified_since` und Überlappung des laufenden Laufs.
    lauf_ab: Option<OffsetDateTime>,
    ueberlappung_s: u64,
    rueckstand: Option<Rueckstand>,
    /// Nach abgearbeitetem Rückstand: alles ab hier noch einmal holen.
    nachholen_ab: Option<OffsetDateTime>,
}

pub struct Otx {
    quelle: String,
    anbieter: String,
    basis: String,
    schluessel: Geheimnis,
    uhr: Arc<dyn Uhr>,
    http: Http,
    wiederholung: Wiederholung,
    buch: Option<Arc<dyn IntakeBuch>>,
    budget: u64,
    staende: Mutex<HashMap<String, Stand>>,
}

impl std::fmt::Debug for Otx {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Otx")
            .field("quelle", &self.quelle)
            .field("anbieter", &self.anbieter)
            .field("basis", &self.basis)
            .field("schluessel", &self.schluessel)
            .field("buch", &self.buch.is_some())
            .finish_non_exhaustive()
    }
}

impl Otx {
    pub fn neu(
        quelle: &str,
        anbieter: &str,
        basis: &str,
        schluessel: Geheimnis,
        uhr: Arc<dyn Uhr>,
        http: Http,
    ) -> Self {
        Self {
            quelle: quelle.to_owned(),
            anbieter: anbieter.to_owned(),
            basis: basis.trim_end_matches('/').to_owned(),
            schluessel,
            uhr,
            http,
            wiederholung: Wiederholung::STANDARD,
            buch: None,
            budget: BUDGET,
            staende: Mutex::new(HashMap::new()),
        }
    }

    /// Bytes je Lauf (Standard [`BUDGET`]).
    pub fn mit_budget(mut self, bytes: u64) -> Self {
        self.budget = bytes.max(1);
        self
    }

    fn stand<R>(&self, satz: &str, f: impl FnOnce(&mut Stand) -> R) -> R {
        let mut alle = self.staende.lock().unwrap_or_else(PoisonError::into_inner);
        f(alle.entry(satz.to_owned()).or_default())
    }

    /// Beginn und erste Seite eines Änderungslaufs: offener Rückstand, sonst
    /// `normal` (bzw. früher, wenn nach einem Rückstand nachzuholen ist).
    fn laufbeginn(&self, p: &Value, normal: OffsetDateTime) -> (OffsetDateTime, u64) {
        let ueberlappung = p
            .get("ueberlappung_s")
            .and_then(Value::as_u64)
            .unwrap_or(UEBERLAPPUNG_S);
        self.stand(&p.to_string(), |st| {
            st.ueberlappung_s = ueberlappung;
            let (ab, start) = match st.rueckstand {
                Some(r) => {
                    tracing::info!(quelle = %self.quelle, ab = %r.ab, seite = r.fortsetzen, "OTX: hole Rückstand nach");
                    (r.ab, r.fortsetzen)
                }
                None => (st.nachholen_ab.map_or(normal, |n| n.min(normal)), 1),
            };
            st.lauf_ab = Some(ab);
            (ab, start)
        })
    }

    /// Intake-Buch für den letzten Erfolg je Parametersatz (Änderungsabfrage).
    pub fn mit_buch(mut self, buch: Arc<dyn IntakeBuch>) -> Self {
        self.buch = Some(buch);
        self
    }

    pub fn mit_wiederholung(mut self, w: Wiederholung) -> Self {
        self.wiederholung = w;
        self
    }

    fn seiten_zu(
        &self,
        p: &Value,
        aenderung_ab: Option<(OffsetDateTime, u64)>,
    ) -> Result<Vec<Seitenanfrage>, AbrufFehler> {
        let q = &self.quelle;
        let falsch = || parameterfehler(q, p);
        if let Some(id) = p.get("pulse") {
            nur_felder(q, p, &["pulse"])?;
            let id = id
                .as_str()
                .filter(|i| parser::otx::pulse_id_gueltig(i))
                .ok_or_else(falsch)?;
            return Ok(vec![Seitenanfrage {
                url: format!("{}/pulses/{id}/", self.basis),
                daten: json!({ "art": "einzeln" }),
            }]);
        }
        match p.get("art").and_then(Value::as_str) {
            Some("geaendert") => {
                nur_felder(q, p, &["art", "tage", "ueberlappung_s", "seiten"])?;
                let (beginn, start) = aenderung_ab.ok_or_else(falsch)?;
                let max = zahl(q, p, "seiten", SEITEN_GEAENDERT, 1..=SEITEN_MAX)?;
                let mut abfrage = vec![
                    ("limit", JE_SEITE.to_string()),
                    ("modified_since", otx_zeit(beginn)),
                ];
                if start > 1 {
                    abfrage.push(("page", start.to_string()));
                }
                Ok(vec![Seitenanfrage {
                    url: url_mit(&format!("{}/pulses/subscribed", self.basis), &abfrage),
                    daten: json!({
                        "art": "liste",
                        "satz": p.to_string(),
                        "start": start,
                        "seite": start,
                        "max": max,
                        "bytes": 0,
                    }),
                }])
            }
            _ => Err(falsch()),
        }
    }

    /// `next` aus dem Rumpf, nur auf demselben Host (und Schema) wie die Basis.
    fn folgelink(&self, inhalt: &[u8], url: &str) -> Result<Option<String>, AbrufFehler> {
        let Some(naechste) = parser::otx::naechste(inhalt).map_err(zerlegfehler)? else {
            return Ok(None);
        };
        if !gleicher_host(&naechste, &self.basis) {
            return Err(AbrufFehler::Abruf {
                url: ohne_abfrage(url),
                grund: format!("Folgelink auf fremden Host: {}", ohne_abfrage(&naechste)),
            });
        }
        Ok(Some(naechste))
    }
}

/// Gleiches Schema, gleicher Host und gleicher Port.
pub(crate) fn gleicher_host(adresse: &str, basis: &str) -> bool {
    match (Url::parse(adresse), Url::parse(basis)) {
        (Ok(a), Ok(b)) => {
            a.scheme() == b.scheme()
                && a.host_str() == b.host_str()
                && a.port_or_known_default() == b.port_or_known_default()
        }
        _ => false,
    }
}

/// Zeitpunkt für `modified_since` (ISO 8601, UTC, ohne Zone).
fn otx_zeit(z: OffsetDateTime) -> String {
    z.to_offset(time::UtcOffset::UTC)
        .format(format_description!(
            "[year]-[month]-[day]T[hour]:[minute]:[second]"
        ))
        .expect("formatierbar")
}

impl Abrufer for Otx {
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
        Box::pin(async move {
            let p = &auftrag.parametersatz;
            let ab = if p.get("art").and_then(Value::as_str) == Some("geaendert")
                && p.get("pulse").is_none()
            {
                let normal = aenderungsbeginn(
                    self.buch.as_ref(),
                    &self.quelle,
                    p,
                    self.uhr.jetzt(),
                    RUECKBLICK_TAGE,
                )
                .await?;
                Some(self.laufbeginn(p, normal))
            } else {
                None
            };
            self.seiten_zu(p, ab)
        })
    }

    fn seite_holen<'a>(
        &'a self,
        anfrage: &'a Seitenanfrage,
    ) -> Zukunft<'a, Result<Seite, AbrufFehler>> {
        Box::pin(async move {
            let mut kopf = HeaderMap::new();
            kopf.insert(ACCEPT, HeaderValue::from_static("application/json"));
            kopf.insert(
                HeaderName::from_static("x-otx-api-key"),
                self.schluessel.kopfwert("")?,
            );
            let einzeln = anfrage.daten["art"] == "einzeln";
            // Der Schlüssel steht im Kopf: Weiterleitungen nur auf denselben
            // Ursprung.
            let regel = |neu: &Url, alt: &Url| gleicher_host(neu.as_str(), alt.as_str());
            let Some(inhalt) = self
                .http
                .holen_geprueft(&anfrage.url, kopf, einzeln, &regel)
                .await?
            else {
                return Ok(Seite {
                    inhalt: Vec::new(),
                    weitere: Vec::new(),
                });
            };
            let mut weitere = Vec::new();
            if einzeln {
                return Ok(Seite { inhalt, weitere });
            }
            let d = &anfrage.daten;
            let satz = d["satz"].as_str().unwrap_or_default();
            match self.folgelink(&inhalt, &anfrage.url)? {
                Some(naechste) => {
                    let seite = d["seite"].as_u64().unwrap_or(1);
                    let start = d["start"].as_u64().unwrap_or(1);
                    let max = d["max"].as_u64().unwrap_or(SEITEN_MAX);
                    let bytes = d["bytes"].as_u64().unwrap_or(0) + inhalt.len() as u64;
                    if seite + 1 - start >= max || bytes >= self.budget {
                        let jetzt = self.uhr.jetzt();
                        self.stand(satz, |st| {
                            if let Some(ab) = st.lauf_ab {
                                let seit = st.rueckstand.map_or(jetzt, |r| r.seit);
                                st.rueckstand = Some(Rueckstand {
                                    ab,
                                    fortsetzen: if seite > start { seite } else { seite + 1 },
                                    seit,
                                });
                            }
                        });
                        tracing::warn!(
                            quelle = %self.quelle,
                            url = %ohne_abfrage(&anfrage.url),
                            seiten = seite + 1 - start,
                            bytes,
                            "OTX: Grenze je Lauf erreicht, Rest im nächsten Lauf"
                        );
                    } else {
                        let mut daten = d.clone();
                        daten["seite"] = json!(seite + 1);
                        daten["bytes"] = json!(bytes);
                        weitere.push(Seitenanfrage {
                            url: naechste,
                            daten,
                        });
                    }
                }
                None => self.stand(satz, |st| {
                    if let Some(r) = st.rueckstand.take() {
                        st.nachholen_ab =
                            Some(r.seit - time::Duration::seconds(st.ueberlappung_s as i64));
                    } else if st
                        .nachholen_ab
                        .is_some_and(|n| st.lauf_ab.is_some_and(|ab| ab <= n))
                    {
                        st.nachholen_ab = None;
                    }
                }),
            }
            Ok(Seite { inhalt, weitere })
        })
    }

    fn zerlegen(&self, lieferung: &Lieferung) -> Result<Vec<Datensatz>, AbrufFehler> {
        if lieferung.inhalt.is_empty() {
            return Ok(Vec::new());
        }
        mit_warnungen(&self.quelle, parser::otx::zerlegen(&lieferung.inhalt))
    }

    fn wiederholung(&self) -> Wiederholung {
        self.wiederholung
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn host_vergleich() {
        let b = "https://otx.alienvault.com/api/v1";
        assert!(gleicher_host(
            "https://otx.alienvault.com/api/v1/pulses/subscribed?page=2",
            b
        ));
        for fremd in [
            "https://evil.example/api/v1/pulses/subscribed?page=2",
            "http://otx.alienvault.com/api/v1/pulses/subscribed?page=2",
            "https://otx.alienvault.com:8443/api/v1/x",
            "https://otx.alienvault.com.evil.example/x",
            "kein url",
        ] {
            assert!(!gleicher_host(fremd, b), "{fremd}");
        }
    }

    #[test]
    fn zeitformat() {
        let z = time::macros::datetime!(2026-12-20 01:02:03 UTC);
        assert_eq!(otx_zeit(z), "2026-12-20T01:02:03");
    }
}
