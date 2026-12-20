//! CISA Vulnrichment (`github.com/cisagov/vulnrichment`, CC0): der
//! CISA-ADP-Container je CVE mit SSVC-Entscheidungspunkten (Exploitation,
//! Automatable, Technical Impact), KEV-Vermerk, ADP-CVSS, CWE und CPEs.
//! Ein Satz je CVE (Schlüssel = CVE-ID), Inhalt siehe [`parser::vulnrichment`].
//!
//! Quelle ist das Repo-Archiv des Zweigs `develop` über `codeload.github.com`
//! (rund 125 MB gzip, 1,7 GB entpackt, 240 000 Dateien; Stand 12/2026), ohne
//! Schlüssel und ohne GitHub-API (deren Kontingent ohne Token reicht nicht,
//! die Vergleichs-API endet bei 300 Dateien). Das Archiv wird **gestreamt**:
//! Netz → Kanal → entpacken und lesen in einem Blocking-Task; im Speicher
//! liegen nur die behaltenen, schon gekürzten Auszüge.
//!
//! Parametersätze:
//! - `{"art": "geaendert", "tage": N, "ueberlappung_s": S}` (im Takt): alle
//!   CVEs, deren ADP-Container oder Record seit dem letzten Erfolg dieses
//!   Parametersatzes (minus S Sekunden, Standard 3600) geändert wurde; ohne
//!   bekannten Erfolg N Tage zurück (Standard 2, höchstens 30).
//! - `{"art": "voll", "teil": K, "teile": T}` (Erstbestand, auf
//!   Anforderung): alle CVEs des Teils K (1 bis T, T höchstens 64), fest
//!   zugeordnet über die CVE-ID. Jeder Teil lädt das ganze Archiv einmal.
//!
//! Abgelegt wird je Lauf eine Lieferung (JSON) mit Kopf `vulnrichment` (Art,
//! Zeitraum oder Teil, Zahl der Dateien, ohne ADP, fehlerhaft, Warnungen)
//! und den Auszügen, nicht das Archiv selbst.

use std::sync::Arc;
use std::time::Duration;

use reqwest::header::{ACCEPT, HeaderMap, HeaderValue};
use serde_json::{Value, json};
use time::format_description::well_known::Rfc3339;
use tokio::sync::mpsc;

use super::nvd::aenderungsbeginn;
use super::{mit_warnungen, nur_felder, parameterfehler, zahl, zerlegfehler};
use crate::http::Http;
use crate::{
    AbrufFehler, Abrufer, Auftrag, Datensatz, IntakeBuch, Lieferung, Seite, Seitenanfrage, Uhr,
    Wiederholung, Zukunft,
};
use parser::vulnrichment::{Archivergebnis, Auswahl, MAX_TEILE};

pub const URL: &str = "https://codeload.github.com/cisagov/vulnrichment/tar.gz/refs/heads/develop";
pub const TAGE: u64 = 2;
pub const TAGE_MAX: u64 = 30;
pub const UEBERLAPPUNG_S: u64 = 3600;
/// Zeitlimit für das Herunterladen des Archivs (statt des allgemeinen).
pub const ZEITLIMIT: Duration = Duration::from_secs(45 * 60);
/// Gepufferte Netzstücke zwischen Download und Entpacken.
const KANAL: usize = 32;

pub struct Vulnrichment {
    quelle: String,
    anbieter: String,
    url: String,
    uhr: Arc<dyn Uhr>,
    http: Http,
    wiederholung: Wiederholung,
    buch: Option<Arc<dyn IntakeBuch>>,
}

impl std::fmt::Debug for Vulnrichment {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Vulnrichment")
            .field("quelle", &self.quelle)
            .field("anbieter", &self.anbieter)
            .field("url", &self.url)
            .field("buch", &self.buch.is_some())
            .finish_non_exhaustive()
    }
}

impl Vulnrichment {
    pub fn neu(quelle: &str, anbieter: &str, url: &str, uhr: Arc<dyn Uhr>, http: Http) -> Self {
        Self {
            quelle: quelle.to_owned(),
            anbieter: anbieter.to_owned(),
            url: url.to_owned(),
            uhr,
            http,
            wiederholung: Wiederholung::STANDARD,
            buch: None,
        }
    }

    pub fn mit_wiederholung(mut self, w: Wiederholung) -> Self {
        self.wiederholung = w;
        self
    }

    /// Intake-Buch für den letzten Erfolg je Parametersatz (Änderungsabfrage).
    pub fn mit_buch(mut self, buch: Arc<dyn IntakeBuch>) -> Self {
        self.buch = Some(buch);
        self
    }

    async fn auswahl(&self, p: &Value) -> Result<Value, AbrufFehler> {
        match p.get("art").and_then(Value::as_str) {
            Some("geaendert") => {
                nur_felder(&self.quelle, p, &["art", "tage", "ueberlappung_s"])?;
                let tage = zahl(&self.quelle, p, "tage", TAGE, 1..=TAGE_MAX)?;
                zahl(&self.quelle, p, "ueberlappung_s", UEBERLAPPUNG_S, 0..=86400)?;
                let seit =
                    aenderungsbeginn(self.buch.as_ref(), &self.quelle, p, self.uhr.jetzt(), tage)
                        .await?;
                let seit = seit
                    .format(&Rfc3339)
                    .map_err(|e| AbrufFehler::Zerlegen(e.to_string()))?;
                Ok(json!({ "art": "geaendert", "seit": seit }))
            }
            Some("voll") => {
                nur_felder(&self.quelle, p, &["art", "teil", "teile"])?;
                let teile = zahl(&self.quelle, p, "teile", 1, 1..=MAX_TEILE as u64)?;
                let teil = zahl(&self.quelle, p, "teil", 1, 1..=teile)?;
                Ok(json!({ "art": "voll", "teil": teil, "teile": teile }))
            }
            _ => Err(parameterfehler(&self.quelle, p)),
        }
    }

    /// Lädt das Archiv als Strom und liest es nebenher im Blocking-Task.
    async fn archiv_holen(
        &self,
        url: &str,
        auswahl: Auswahl,
    ) -> Result<Archivergebnis, AbrufFehler> {
        let mut kopf = HeaderMap::new();
        kopf.insert(ACCEPT, HeaderValue::from_static("application/x-gzip, */*"));
        let mut strom = self.http.holen_strom(url, kopf, ZEITLIMIT).await?;
        let (sender, empfaenger) = mpsc::channel::<Vec<u8>>(KANAL);
        let leser = tokio::task::spawn_blocking(move || {
            parser::vulnrichment::archiv_lesen(KanalLeser::neu(empfaenger), auswahl)
        });
        let mut netzfehler = None;
        loop {
            match strom.stueck().await {
                Ok(Some(stueck)) => {
                    // Der Leser ist schon fertig (Fehler im Archiv): nicht weiterladen.
                    if sender.send(stueck).await.is_err() {
                        break;
                    }
                }
                Ok(None) => break,
                Err(e) => {
                    netzfehler = Some(e);
                    break;
                }
            }
        }
        drop(sender);
        let ergebnis = leser.await.map_err(|e| AbrufFehler::Task(e.to_string()))?;
        // Ein abgebrochener Download macht das Archiv kaputt: der Netzfehler
        // (wiederholbar) zählt, nicht der Lesefehler.
        if let Some(e) = netzfehler {
            return Err(e);
        }
        ergebnis.map_err(zerlegfehler)
    }
}

/// `Read` über die Stücke aus dem Kanal (nur im Blocking-Task benutzen).
struct KanalLeser {
    empfaenger: mpsc::Receiver<Vec<u8>>,
    puffer: Vec<u8>,
    pos: usize,
}

impl KanalLeser {
    fn neu(empfaenger: mpsc::Receiver<Vec<u8>>) -> Self {
        Self {
            empfaenger,
            puffer: Vec::new(),
            pos: 0,
        }
    }
}

impl std::io::Read for KanalLeser {
    fn read(&mut self, ziel: &mut [u8]) -> std::io::Result<usize> {
        while self.pos >= self.puffer.len() {
            match self.empfaenger.blocking_recv() {
                Some(stueck) => {
                    self.puffer = stueck;
                    self.pos = 0;
                }
                None => return Ok(0),
            }
        }
        let n = ziel.len().min(self.puffer.len() - self.pos);
        ziel[..n].copy_from_slice(&self.puffer[self.pos..self.pos + n]);
        self.pos += n;
        Ok(n)
    }
}

impl Abrufer for Vulnrichment {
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
        Box::pin(async move {
            let daten = self.auswahl(&auftrag.parametersatz).await?;
            Ok(vec![Seitenanfrage {
                url: self.url.clone(),
                daten,
            }])
        })
    }

    fn seite_holen<'a>(
        &'a self,
        anfrage: &'a Seitenanfrage,
    ) -> Zukunft<'a, Result<Seite, AbrufFehler>> {
        Box::pin(async move {
            let d = &anfrage.daten;
            let auswahl = match d["art"].as_str() {
                Some("geaendert") => {
                    let seit = d["seit"]
                        .as_str()
                        .ok_or_else(|| AbrufFehler::Zerlegen("Seitendaten ohne 'seit'".into()))
                        .and_then(|t| parser::zeit::zeitpunkt(t).map_err(zerlegfehler))?;
                    Auswahl::Seit(seit)
                }
                _ => Auswahl::Teil {
                    teil: d["teil"].as_u64().unwrap_or(1) as u32,
                    teile: d["teile"].as_u64().unwrap_or(1) as u32,
                },
            };
            let erg = self.archiv_holen(&anfrage.url, auswahl).await?;
            tracing::info!(
                quelle = %self.quelle,
                dateien = erg.dateien,
                behalten = erg.eintraege.len(),
                ohne_adp = erg.ohne_adp,
                fehlerhaft = erg.fehlerhaft,
                "Vulnrichment-Archiv gelesen"
            );
            let mut kopf = d.clone();
            kopf["dateien"] = json!(erg.dateien);
            kopf["ohne_adp"] = json!(erg.ohne_adp);
            kopf["fehlerhaft"] = json!(erg.fehlerhaft);
            kopf["warnungen"] = json!(erg.warnungen);
            let inhalt = serde_json::to_vec(&json!({
                "vulnrichment": kopf,
                "eintraege": erg.eintraege,
            }))
            .map_err(|e| AbrufFehler::Zerlegen(e.to_string()))?;
            Ok(Seite {
                inhalt,
                weitere: Vec::new(),
            })
        })
    }

    fn zerlegen(&self, lieferung: &Lieferung) -> Result<Vec<Datensatz>, AbrufFehler> {
        mit_warnungen(
            &self.quelle,
            parser::vulnrichment::zerlegen(&lieferung.inhalt),
        )
    }

    fn wiederholung(&self) -> Wiederholung {
        self.wiederholung
    }
}
