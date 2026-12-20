//! VMware-Security-Advisories (VMSA) über die JSON-API des
//! Broadcom-Support-Portals (Broadcom KB 408302), ohne Anmeldung:
//! `POST …/securityadvisory/getSecurityAdvisoryList` mit
//! `{"pageNumber", "pageSize", "searchVal", "segment", "sortInfo": {"column",
//! "order"}}`.
//!
//! Geprüft am 20.12.2026: `pageNumber` zählt ab 0, `pageSize` 1000 geht;
//! sortierbar nach `updated` und `published` (andere Spalten werden
//! stillschweigend ignoriert). Ein unbekanntes Segment liefert `success: true`
//! mit `totalCount` 0, ein leeres Segment alle Broadcom-Sparten (5 697
//! Einträge, auch Symantec usw.). Deshalb nur die VMware-Segmente
//! [`SEGMENTE`], und `totalCount` 0 ist ein Fehler. Die Liste nennt keine
//! vollständigen Produktlisten und keinen Advisory-Text (nur Detailseite).
//!
//! Parametersätze (je Segment ein Satz):
//! - `{"art": "aktuell", "segment": "VC", "tage": N}` (im Takt): zuletzt
//!   aktualisierte zuerst, Seiten zu [`JE_SEITE`], solange die Seite voll ist
//!   und ihr ältester Eintrag (`updated`) noch in den letzten N Tagen liegt
//!   (Standard 7, höchstens 90), höchstens [`AKTUELL_SEITEN_MAX`] Seiten.
//!   Meist eine Anfrage je Segment.
//! - `{"art": "voll", "segment": "VT", "start": S, "seiten": K}` (Erstbestand,
//!   auf Anforderung): nach `published` aufsteigend (neue Advisories kommen
//!   ans Ende, Aktualisierungen verschieben nichts), Seiten zu
//!   [`VOLL_JE_SEITE`]; `start` ist die erste Seite (ab 0, Standard 0),
//!   `seiten` die Zahl der Seiten (Standard 10, höchstens 20). Geprüft: VT in
//!   fünf Seiten zu 500 ergab 2 436 verschiedene `documentId`, so viele wie
//!   `totalCount`.
//!
//! Alle Seiten haben dieselbe Adresse; abgelegt wird jede Datei unter ihrem
//! Parametersatz mit Seitennummer (`seite`), damit die Herkunft eindeutig ist.

use std::time::Duration;

use reqwest::header::{ACCEPT, HeaderMap, HeaderValue};
use serde_json::{Value, json};
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

use super::{mit_warnungen, nur_felder, parameterfehler, zahl, zerlegfehler};
use crate::http::Http;
use crate::{
    AbrufFehler, Abrufer, Auftrag, Datensatz, Lieferung, Seite, Seitenanfrage, Uhr, Wiederholung,
    Zukunft,
};

pub const URL: &str = "https://support.broadcom.com/web/ecx/security-advisory/-/securityadvisory/getSecurityAdvisoryList";
/// VMware-Segmente: vSphere/Cloud Foundation u. a., Tanzu, Avi, SD-WAN.
pub const SEGMENTE: [&str; 4] = ["VC", "VT", "VA", "VE"];
/// Seitengröße im Takt.
pub const JE_SEITE: u64 = 100;
/// Seitengröße im Erstbestand (500 Einträge sind etwa 250 KB).
pub const VOLL_JE_SEITE: u64 = 500;
/// Rückblick im Takt (Standard und Höchstwert).
pub const TAGE: u64 = 7;
pub const TAGE_MAX: u64 = 90;
/// Sicherung gegen endloses Blättern im Takt.
pub const AKTUELL_SEITEN_MAX: u64 = 30;
/// Seiten je Stück des Erstbestands (Standard und Höchstwert).
pub const VOLL_SEITEN: u64 = 10;
pub const VOLL_SEITEN_MAX: u64 = 20;

pub struct BroadcomVmsa {
    quelle: String,
    anbieter: String,
    url: String,
    uhr: std::sync::Arc<dyn Uhr>,
    http: Http,
    wiederholung: Wiederholung,
}

impl std::fmt::Debug for BroadcomVmsa {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BroadcomVmsa")
            .field("quelle", &self.quelle)
            .field("anbieter", &self.anbieter)
            .field("url", &self.url)
            .finish_non_exhaustive()
    }
}

impl BroadcomVmsa {
    pub fn neu(
        quelle: &str,
        anbieter: &str,
        url: &str,
        uhr: std::sync::Arc<dyn Uhr>,
        http: Http,
    ) -> Self {
        Self {
            quelle: quelle.to_owned(),
            anbieter: anbieter.to_owned(),
            url: url.to_owned(),
            uhr,
            http,
            wiederholung: Wiederholung::STANDARD,
        }
    }

    pub fn mit_wiederholung(mut self, w: Wiederholung) -> Self {
        self.wiederholung = w;
        self
    }

    /// Seite des Takts; `grenze` ist der älteste noch gewollte Zeitpunkt.
    fn aktuell_anfrage(&self, segment: &str, seite: u64, grenze: &str) -> Seitenanfrage {
        Seitenanfrage {
            url: self.url.clone(),
            daten: json!({ "art": "aktuell", "segment": segment, "seite": seite, "grenze": grenze }),
        }
    }

    /// Seite des Erstbestands; `ende` ist die erste nicht mehr gewollte Seite.
    fn voll_anfrage(&self, segment: &str, seite: u64, anfang: u64, ende: u64) -> Seitenanfrage {
        Seitenanfrage {
            url: self.url.clone(),
            daten: json!({
                "art": "voll", "segment": segment, "seite": seite, "anfang": anfang, "ende": ende,
            }),
        }
    }

    fn segment<'p>(&self, p: &'p Value) -> Result<&'p str, AbrufFehler> {
        p.get("segment")
            .and_then(Value::as_str)
            .filter(|s| SEGMENTE.contains(s))
            .ok_or_else(|| {
                AbrufFehler::Parametersatz(format!(
                    "{}: 'segment' muss eines von {SEGMENTE:?} sein: {p}",
                    self.quelle
                ))
            })
    }

    fn seiten_zu(&self, p: &Value) -> Result<Vec<Seitenanfrage>, AbrufFehler> {
        match p.get("art").and_then(Value::as_str) {
            Some("aktuell") => {
                nur_felder(&self.quelle, p, &["art", "segment", "tage"])?;
                let segment = self.segment(p)?;
                let tage = zahl(&self.quelle, p, "tage", TAGE, 1..=TAGE_MAX)?;
                let grenze = self.uhr.jetzt() - time::Duration::days(tage as i64);
                let grenze = grenze.format(&Rfc3339).expect("formatierbar");
                Ok(vec![self.aktuell_anfrage(segment, 0, &grenze)])
            }
            Some("voll") => {
                nur_felder(&self.quelle, p, &["art", "segment", "start", "seiten"])?;
                let segment = self.segment(p)?;
                let start = zahl(&self.quelle, p, "start", 0, 0..=100_000)?;
                let seiten = zahl(&self.quelle, p, "seiten", VOLL_SEITEN, 1..=VOLL_SEITEN_MAX)?;
                Ok(vec![self.voll_anfrage(
                    segment,
                    start,
                    start,
                    start + seiten,
                )])
            }
            _ => Err(parameterfehler(&self.quelle, p)),
        }
    }

    /// Anfragerumpf zu einer Seite.
    fn rumpf(d: &Value) -> Value {
        let (groesse, spalte, reihenfolge) = match d["art"].as_str() {
            Some("voll") => (VOLL_JE_SEITE, "published", "asc"),
            _ => (JE_SEITE, "updated", "desc"),
        };
        json!({
            "pageNumber": d["seite"].as_u64().unwrap_or_default(),
            "pageSize": groesse,
            "searchVal": "",
            "segment": d["segment"],
            "sortInfo": { "column": spalte, "order": reihenfolge },
        })
    }

    fn weitere(&self, inhalt: &[u8], d: &Value) -> Result<Vec<Seitenanfrage>, AbrufFehler> {
        let seite = parser::broadcom_vmsa::seite(inhalt).map_err(zerlegfehler)?;
        let segment = d["segment"].as_str().unwrap_or_default();
        if seite.gesamt == 0 {
            // Unbekannte Segmente liefern 0 statt eines Fehlers.
            return Err(AbrufFehler::Zerlegen(format!(
                "{}: Segment '{segment}' ohne Einträge (totalCount 0)",
                self.quelle
            )));
        }
        let nummer = d["seite"].as_u64().unwrap_or_default();
        match d["art"].as_str() {
            Some("aktuell") => {
                let grenze_text = d["grenze"].as_str().unwrap_or_default();
                let grenze = OffsetDateTime::parse(grenze_text, &Rfc3339)
                    .map_err(|e| AbrufFehler::Zerlegen(e.to_string()))?;
                let naechste = nummer + 1;
                let voll = seite.anzahl as u64 >= JE_SEITE;
                let im_fenster = seite.aeltester.is_some_and(|t| t >= grenze);
                if !(voll && im_fenster && naechste * JE_SEITE < seite.gesamt) {
                    return Ok(Vec::new());
                }
                if naechste >= AKTUELL_SEITEN_MAX {
                    tracing::warn!(quelle = %self.quelle, segment, grenze = %grenze_text, "Broadcom: Höchstzahl Seiten erreicht, Blättern beendet");
                    return Ok(Vec::new());
                }
                Ok(vec![self.aktuell_anfrage(segment, naechste, grenze_text)])
            }
            Some("voll") if d["seite"] == d["anfang"] => {
                let ende = d["ende"]
                    .as_u64()
                    .unwrap_or_default()
                    .min(seite.gesamt.div_ceil(VOLL_JE_SEITE));
                Ok((nummer + 1..ende)
                    .map(|s| self.voll_anfrage(segment, s, nummer, ende))
                    .collect())
            }
            _ => Ok(Vec::new()),
        }
    }
}

impl Abrufer for BroadcomVmsa {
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
                .posten_json(&anfrage.url, kopf, &Self::rumpf(&anfrage.daten))
                .await?;
            let weitere = self.weitere(&inhalt, &anfrage.daten)?;
            Ok(Seite { inhalt, weitere })
        })
    }

    fn zerlegen(&self, lieferung: &Lieferung) -> Result<Vec<Datensatz>, AbrufFehler> {
        let segment = lieferung.parametersatz["segment"].as_str();
        mit_warnungen(
            &self.quelle,
            parser::broadcom_vmsa::zerlegen(&lieferung.inhalt, segment),
        )
    }

    /// Jede Seite unter dem Parametersatz des Auftrags samt Seitennummer (alle
    /// Seiten haben dieselbe Adresse).
    fn parametersatz_der_seite(&self, auftrag: &Auftrag, anfrage: &Seitenanfrage) -> Value {
        let mut p = auftrag.parametersatz.clone();
        if let (Some(o), Some(s)) = (p.as_object_mut(), anfrage.daten.get("seite")) {
            o.insert("seite".into(), s.clone());
        }
        p
    }

    fn wiederholung(&self) -> Wiederholung {
        self.wiederholung
    }
}
