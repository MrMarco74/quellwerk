//! OSV-Bucket (`https://osv-vulnerabilities.storage.googleapis.com/`), ein
//! Parametersatz je Ökosystem.
//!
//! Ein Satz je OSV-Eintrag (Schlüssel `id`, Quellzeit `modified`, Inhalt der
//! Eintrag schema-treu; siehe [`parser::osv`]). Die OSV-ID ist über alle
//! Ökosysteme eindeutig, ein Eintrag mehrerer Ökosysteme ist überall dieselbe
//! Datei; holen ihn zwei Parametersätze, schreibt die Ablage keinen neuen Stand.
//!
//! Parametersätze (`oekosystem` ist der Ordnername im Bucket, z. B. `PyPI`,
//! `npm`, `crates.io`, `Red Hat`; `mal` schaltet die Einträge zu bösartigen
//! Paketen `MAL-…` ein, Standard aus):
//! - `{"art": "geaendert", "oekosystem": E, "tage": N, "ueberlappung_s": S,
//!   "max": M, "mal": false}`: alle Einträge, die seit dem letzten Erfolg dieses
//!   Parametersatzes minus S Sekunden (Standard 3600) geändert wurden, ohne
//!   bekannten Erfolg N Tage zurück (Standard 2). Die Änderungsliste
//!   `E/modified_id.csv` (neueste zuerst) wird nur angelesen: erst die ersten
//!   [`AUSSCHNITT_BYTES`] per `Range`, reicht das nicht bis zum Beginn, ein
//!   achtmal größerer Ausschnitt, bis die Datei ganz da ist. Danach je ID
//!   `E/<id>.json`, ältere zuerst, höchstens M je Lauf (Standard
//!   [`MAX_JE_LAUF`]). Wird M überschritten, merkt sich der Abrufer (nur im
//!   Speicher) die Änderungszeit des letzten geholten Eintrags und beginnt den
//!   nächsten Lauf dort; nach einem Neustart ginge der Rest verloren (Warnung im
//!   Protokoll; Lücke per Vollbestand schließen).
//! - `{"art": "voll", "oekosystem": E, "start": S, "anzahl": K, "mal": false}`:
//!   Erstbestand in Stücken (nur auf Anforderung). Die ganze Änderungsliste,
//!   die IDs nach Namen sortiert (stabile Reihenfolge: eine zwischen zwei
//!   Stücken geänderte ID rückt nicht, eine neue verschiebt höchstens nach
//!   hinten), davon K (Standard [`VOLL_ANZAHL`], höchstens
//!   [`VOLL_ANZAHL_MAX`]) ab Position S. Stücke S = 0, K, 2K, … bis zur Zahl
//!   der IDs (steht im Protokoll); ein Stück jenseits davon holt nur die Liste.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use reqwest::Url;
use reqwest::header::{HeaderMap, HeaderValue, RANGE};
use serde_json::{Value, json};
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

use super::nvd::aenderungsbeginn;
use super::{datensaetze, nur_felder, parameterfehler, zahl, zerlegfehler};
use crate::http::Http;
use crate::{
    AbrufFehler, Abrufer, Auftrag, Datensatz, IntakeBuch, Lieferung, Seite, Seitenanfrage, Uhr,
    Wiederholung, Zukunft,
};

pub const URL: &str = "https://osv-vulnerabilities.storage.googleapis.com/";
/// Erster Ausschnitt der Änderungsliste (gut 500 Zeilen).
pub const AUSSCHNITT_BYTES: u64 = 32 * 1024;
/// Wachstum des Ausschnitts, wenn er nicht bis zum Beginn reicht.
pub const AUSSCHNITT_FAKTOR: u64 = 8;
/// Einträge je Änderungslauf (Standard und Höchstwert).
pub const MAX_JE_LAUF: u64 = 3000;
pub const MAX_JE_LAUF_GRENZE: u64 = 10_000;
/// Rückblick ohne bekannten Erfolg (Standard).
pub const RUECKBLICK_TAGE: u64 = 2;
/// Einträge je Stück des Vollbestands (Standard und Höchstwert).
pub const VOLL_ANZAHL: u64 = 5000;
pub const VOLL_ANZAHL_MAX: u64 = 10_000;

pub struct Osv {
    quelle: String,
    anbieter: String,
    basis: String,
    uhr: Arc<dyn Uhr>,
    http: Http,
    ausschnitt: u64,
    wiederholung: Wiederholung,
    buch: Option<Arc<dyn IntakeBuch>>,
    /// Ökosystem → Änderungszeit, ab der der nächste Lauf weitermacht, weil der
    /// letzte an `max` gestoßen ist (nur im Speicher).
    rueckstand: Mutex<HashMap<String, OffsetDateTime>>,
}

impl std::fmt::Debug for Osv {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Osv")
            .field("quelle", &self.quelle)
            .field("anbieter", &self.anbieter)
            .field("basis", &self.basis)
            .field("ausschnitt", &self.ausschnitt)
            .field("buch", &self.buch.is_some())
            .finish_non_exhaustive()
    }
}

/// Ökosystem: Ordnername im Bucket, keine Pfadteile.
fn oekosystem(quelle: &str, p: &Value) -> Result<String, AbrufFehler> {
    match p.get("oekosystem").and_then(Value::as_str) {
        Some(e)
            if !e.is_empty()
                && e.len() <= 64
                && !e.contains('/')
                && e != "."
                && e != ".."
                && !e.chars().any(char::is_control) =>
        {
            Ok(e.to_owned())
        }
        _ => Err(AbrufFehler::Parametersatz(format!(
            "{quelle}: 'oekosystem' fehlt oder ist kein Ordnername: {p}"
        ))),
    }
}

fn mal(quelle: &str, p: &Value) -> Result<bool, AbrufFehler> {
    match p.get("mal") {
        None => Ok(false),
        Some(Value::Bool(b)) => Ok(*b),
        Some(_) => Err(AbrufFehler::Parametersatz(format!(
            "{quelle}: 'mal' muss true oder false sein: {p}"
        ))),
    }
}

fn zugelassen(id: &str, mit_mal: bool) -> bool {
    mit_mal || !id.starts_with(parser::osv::MAL_PRAEFIX)
}

fn sperren<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

impl Osv {
    pub fn neu(quelle: &str, anbieter: &str, basis: &str, uhr: Arc<dyn Uhr>, http: Http) -> Self {
        Self {
            quelle: quelle.to_owned(),
            anbieter: anbieter.to_owned(),
            basis: basis.to_owned(),
            uhr,
            http,
            ausschnitt: AUSSCHNITT_BYTES,
            wiederholung: Wiederholung::STANDARD,
            buch: None,
            rueckstand: Mutex::new(HashMap::new()),
        }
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

    /// Erster Ausschnitt der Änderungsliste in Bytes; kleiner nur für Tests.
    pub fn mit_ausschnitt(mut self, bytes: u64) -> Self {
        self.ausschnitt = bytes.max(1);
        self
    }

    /// `basis/<oekosystem>/<datei>` mit kodierten Pfadteilen.
    fn datei_url(&self, oeko: &str, datei: &str) -> String {
        match Url::parse(&self.basis) {
            Ok(mut u) => {
                if let Ok(mut teile) = u.path_segments_mut() {
                    teile.pop_if_empty().push(oeko).push(datei);
                }
                u.to_string()
            }
            // Ungültige Basis: der Abruf scheitert dann mit klarer Meldung.
            Err(_) => format!("{}/{oeko}/{datei}", self.basis.trim_end_matches('/')),
        }
    }

    fn liste_anfrage(&self, oeko: &str, daten: Value) -> Seitenanfrage {
        Seitenanfrage {
            url: self.datei_url(oeko, "modified_id.csv"),
            daten,
        }
    }

    fn eintrag_anfrage(&self, oeko: &str, id: &str) -> Seitenanfrage {
        Seitenanfrage {
            url: self.datei_url(oeko, &format!("{id}.json")),
            daten: json!({ "art": "eintrag" }),
        }
    }

    fn pruefen(&self, p: &Value) -> Result<(), AbrufFehler> {
        match p.get("art").and_then(Value::as_str) {
            Some("geaendert") => {
                nur_felder(
                    &self.quelle,
                    p,
                    &["art", "oekosystem", "tage", "ueberlappung_s", "max", "mal"],
                )?;
                zahl(&self.quelle, p, "tage", RUECKBLICK_TAGE, 1..=3650)?;
                zahl(&self.quelle, p, "ueberlappung_s", 3600, 0..=86_400)?;
                zahl(&self.quelle, p, "max", MAX_JE_LAUF, 1..=MAX_JE_LAUF_GRENZE)?;
            }
            Some("voll") => {
                nur_felder(
                    &self.quelle,
                    p,
                    &["art", "oekosystem", "start", "anzahl", "mal"],
                )?;
                zahl(&self.quelle, p, "start", 0, 0..=u64::MAX)?;
                zahl(&self.quelle, p, "anzahl", VOLL_ANZAHL, 1..=VOLL_ANZAHL_MAX)?;
            }
            _ => return Err(parameterfehler(&self.quelle, p)),
        }
        oekosystem(&self.quelle, p)?;
        mal(&self.quelle, p)?;
        Ok(())
    }

    /// Aus einem Ausschnitt der Änderungsliste: weiterer Ausschnitt oder die
    /// Einträge seit `beginn`, ältere zuerst, höchstens `max`.
    fn aus_ausschnitt(&self, d: &Value, inhalt: &[u8]) -> Result<Vec<Seitenanfrage>, AbrufFehler> {
        let oeko = d["oekosystem"].as_str().unwrap_or_default();
        let bytes = d["bytes"].as_u64().unwrap_or(self.ausschnitt);
        let max = d["max"].as_u64().unwrap_or(MAX_JE_LAUF) as usize;
        let mit_mal = d["mal"].as_bool().unwrap_or(false);
        let beginn = d["beginn"]
            .as_str()
            .and_then(|t| OffsetDateTime::parse(t, &Rfc3339).ok())
            .ok_or_else(|| AbrufFehler::Zerlegen(format!("{}: Beginn fehlt", self.quelle)))?;
        // Genau so lang wie angefordert: vermutlich nur ein Ausschnitt. Kürzer
        // ist die ganze Datei, länger hat der Server `Range` übergangen.
        let vollstaendig = inhalt.len() as u64 != bytes;
        let liste = parser::osv::liste(inhalt, vollstaendig).map_err(zerlegfehler)?;
        let reicht = liste.last().is_some_and(|a| a.modified < beginn);
        if !vollstaendig && !reicht {
            let groesser = bytes.saturating_mul(AUSSCHNITT_FAKTOR);
            let mut naechste = d.clone();
            naechste["bytes"] = json!(groesser);
            return Ok(vec![self.liste_anfrage(oeko, naechste)]);
        }
        let mut offen: Vec<_> = liste
            .into_iter()
            .filter(|a| a.modified >= beginn && zugelassen(&a.id, mit_mal))
            .collect();
        offen.reverse();
        if offen.len() > max {
            let weiter_ab = offen[max - 1].modified;
            tracing::warn!(
                quelle = %self.quelle,
                oekosystem = oeko,
                offen = offen.len(),
                max,
                weiter_ab = %weiter_ab,
                "mehr Änderungen als max: Rest im nächsten Lauf (nur bis zum Neustart gemerkt, sonst per Vollbestand nachholen)"
            );
            sperren(&self.rueckstand).insert(oeko.to_owned(), weiter_ab);
            offen.truncate(max);
        } else {
            sperren(&self.rueckstand).remove(oeko);
        }
        Ok(offen
            .iter()
            .map(|a| self.eintrag_anfrage(oeko, &a.id))
            .collect())
    }

    /// Aus der ganzen Änderungsliste: das Stück `start..start+anzahl` der nach
    /// ID sortierten Einträge.
    fn aus_voll_liste(&self, d: &Value, inhalt: &[u8]) -> Result<Vec<Seitenanfrage>, AbrufFehler> {
        let oeko = d["oekosystem"].as_str().unwrap_or_default();
        let start = d["start"].as_u64().unwrap_or(0);
        let anzahl = d["anzahl"].as_u64().unwrap_or(VOLL_ANZAHL);
        let mit_mal = d["mal"].as_bool().unwrap_or(false);
        let mut ids: Vec<String> = parser::osv::liste(inhalt, true)
            .map_err(zerlegfehler)?
            .into_iter()
            .map(|a| a.id)
            .filter(|id| zugelassen(id, mit_mal))
            .collect();
        ids.sort_unstable();
        ids.dedup();
        tracing::info!(
            quelle = %self.quelle,
            oekosystem = oeko,
            gesamt = ids.len(),
            start,
            anzahl,
            "Vollbestand, Stück"
        );
        let von = usize::try_from(start).unwrap_or(usize::MAX).min(ids.len());
        let bis = von
            .saturating_add(usize::try_from(anzahl).unwrap_or(usize::MAX))
            .min(ids.len());
        Ok(ids[von..bis]
            .iter()
            .map(|id| self.eintrag_anfrage(oeko, id))
            .collect())
    }
}

impl Abrufer for Osv {
    fn quelle_id(&self) -> &str {
        &self.quelle
    }

    fn anbieter(&self) -> &str {
        &self.anbieter
    }

    fn standard_takt(&self) -> Duration {
        Duration::from_secs(2 * 3600)
    }

    fn seiten<'a>(
        &'a self,
        auftrag: &'a Auftrag,
    ) -> Zukunft<'a, Result<Vec<Seitenanfrage>, AbrufFehler>> {
        Box::pin(async move {
            let p = &auftrag.parametersatz;
            self.pruefen(p)?;
            let oeko = oekosystem(&self.quelle, p)?;
            let mit_mal = mal(&self.quelle, p)?;
            if p["art"] == "voll" {
                return Ok(vec![self.liste_anfrage(
                    &oeko,
                    json!({
                        "art": "voll_liste",
                        "oekosystem": oeko,
                        "start": zahl(&self.quelle, p, "start", 0, 0..=u64::MAX)?,
                        "anzahl": zahl(&self.quelle, p, "anzahl", VOLL_ANZAHL, 1..=VOLL_ANZAHL_MAX)?,
                        "mal": mit_mal,
                    }),
                )]);
            }
            let jetzt = self.uhr.jetzt();
            let mut beginn =
                aenderungsbeginn(self.buch.as_ref(), &self.quelle, p, jetzt, RUECKBLICK_TAGE)
                    .await?;
            if let Some(r) = sperren(&self.rueckstand).get(&oeko) {
                beginn = beginn.min(*r);
            }
            let beginn = beginn
                .format(&Rfc3339)
                .map_err(|e| AbrufFehler::Zerlegen(e.to_string()))?;
            Ok(vec![self.liste_anfrage(
                &oeko,
                json!({
                    "art": "liste",
                    "oekosystem": oeko,
                    "beginn": beginn,
                    "bytes": self.ausschnitt,
                    "max": zahl(&self.quelle, p, "max", MAX_JE_LAUF, 1..=MAX_JE_LAUF_GRENZE)?,
                    "mal": mit_mal,
                }),
            )])
        })
    }

    fn seite_holen<'a>(
        &'a self,
        anfrage: &'a Seitenanfrage,
    ) -> Zukunft<'a, Result<Seite, AbrufFehler>> {
        Box::pin(async move {
            let d = &anfrage.daten;
            match d["art"].as_str() {
                Some("liste") => {
                    let bytes = d["bytes"].as_u64().unwrap_or(self.ausschnitt).max(1);
                    let mut kopf = HeaderMap::new();
                    let bereich = HeaderValue::from_str(&format!("bytes=0-{}", bytes - 1))
                        .map_err(|e| AbrufFehler::Zerlegen(e.to_string()))?;
                    kopf.insert(RANGE, bereich);
                    let inhalt = self
                        .http
                        .holen(&anfrage.url, kopf, false)
                        .await?
                        .unwrap_or_default();
                    let weitere = self.aus_ausschnitt(d, &inhalt)?;
                    Ok(Seite { inhalt, weitere })
                }
                Some("voll_liste") => {
                    let inhalt = self
                        .http
                        .holen(&anfrage.url, HeaderMap::new(), false)
                        .await?
                        .unwrap_or_default();
                    let weitere = self.aus_voll_liste(d, &inhalt)?;
                    Ok(Seite { inhalt, weitere })
                }
                _ => {
                    // Zwischen Liste und Abruf verschwunden (404): kein Satz.
                    let inhalt = self
                        .http
                        .holen(&anfrage.url, HeaderMap::new(), true)
                        .await?
                        .unwrap_or_default();
                    Ok(Seite {
                        inhalt,
                        weitere: Vec::new(),
                    })
                }
            }
        })
    }

    fn zerlegen(&self, lieferung: &Lieferung) -> Result<Vec<Datensatz>, AbrufFehler> {
        // Die Änderungsliste liefert keine Sätze, nur die IDs (schon geprüft).
        if Url::parse(&lieferung.url).is_ok_and(|u| u.path().ends_with(".csv")) {
            return Ok(Vec::new());
        }
        datensaetze(parser::osv::zerlegen(&lieferung.inhalt))
    }

    fn wiederholung(&self) -> Wiederholung {
        self.wiederholung
    }
}
