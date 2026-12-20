//! Repology (API v1): welche Version eines Projekts in welcher Distribution
//! bzw. Paketquelle liegt, ohne Schlüssel. Ein Satz je Projekt (Schlüssel =
//! Projektname), siehe [`parser::repology`].
//!
//! **Nur gezielte Abrufe.** Die API-Regeln von Repology erlauben höchstens
//! eine Anfrage je Sekunde und raten von Massenabrufen über die API ab (dafür
//! gibt es den Datenbank-Dump). Deshalb gibt es keinen Takt-Vollabruf: die
//! Quelle läuft nur auf Anforderung ([`Abrufer::nur_auf_anforderung`], kein
//! Planeintrag, kein `takt_s`).
//! - `{"projekt": "<name>"}` (über den Intake): eine Anfrage
//!   `GET /api/v1/project/<name>`. Der Name wird streng geprüft
//!   ([`parser::repology::projekt_gueltig`]), schon bei der Anforderung
//!   ([`Abrufer::parametersatz_pruefen`], Ablehnung = 400). Ein unbekanntes
//!   Projekt (leere Liste oder 404) liefert keinen Satz.
//!
//! Zusätzlich zur Anbietergrenze zählt der Abrufer die Anfragen je UTC-Tag
//! und lehnt über [`TAGESGRENZE`] (bzw. der eingestellten Grenze) ab, damit
//! eine Schleife beim Aufrufer nie zum Massenabruf wird. Der Zähler lebt nur
//! im Prozess. Ist die Grenze erreicht, lehnt schon die Anforderung mit 429
//! ab ([`Abrufer::kontingent_pruefen`]), statt einen Intake anzulegen, der
//! scheitern würde. Dazu höchstens [`MAX_OFFEN`] offene Intakes je Werkzeug
//! und ein Standard-Höchstalter von 7 Tagen.

use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use reqwest::header::{ACCEPT, HeaderMap, HeaderValue};
use serde_json::{Value, json};
use time::Date;

use super::{mit_warnungen, nur_felder, parameterfehler};
use crate::http::Http;
use crate::{
    AbrufFehler, Abrufer, Auftrag, Datensatz, Lieferung, Seite, Seitenanfrage, Uhr, Wiederholung,
    Zukunft,
};

pub const URL: &str = "https://repology.org/api/v1";
/// Höchstens so viele Anfragen je UTC-Tag (die Regeln nennen 1000 als
/// Schwelle zum Massenabruf).
pub const TAGESGRENZE: u32 = 500;
/// Höchstzahl offener Intakes je Werkzeug.
pub const MAX_OFFEN: usize = 3;

pub struct Repology {
    quelle: String,
    anbieter: String,
    basis: String,
    uhr: Arc<dyn Uhr>,
    http: Http,
    wiederholung: Wiederholung,
    tagesgrenze: u32,
    /// Anfragen am Tag `.0`.
    zaehler: Mutex<(Option<Date>, u32)>,
}

impl std::fmt::Debug for Repology {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Repology")
            .field("quelle", &self.quelle)
            .field("anbieter", &self.anbieter)
            .field("basis", &self.basis)
            .field("tagesgrenze", &self.tagesgrenze)
            .finish_non_exhaustive()
    }
}

impl Repology {
    pub fn neu(quelle: &str, anbieter: &str, basis: &str, uhr: Arc<dyn Uhr>, http: Http) -> Self {
        Self {
            quelle: quelle.to_owned(),
            anbieter: anbieter.to_owned(),
            basis: basis.trim_end_matches('/').to_owned(),
            uhr,
            http,
            wiederholung: Wiederholung::STANDARD,
            tagesgrenze: TAGESGRENZE,
            zaehler: Mutex::new((None, 0)),
        }
    }

    pub fn mit_wiederholung(mut self, w: Wiederholung) -> Self {
        self.wiederholung = w;
        self
    }

    /// Andere Tagesgrenze (Tests, Konfiguration); höchstens [`TAGESGRENZE`].
    pub fn mit_tagesgrenze(mut self, grenze: u32) -> Self {
        self.tagesgrenze = grenze.min(TAGESGRENZE);
        self
    }

    /// Bisherige Anfragen heute.
    fn heute_gezaehlt(&self) -> u32 {
        let heute = self.uhr.jetzt().date();
        let z = self.zaehler.lock().unwrap_or_else(PoisonError::into_inner);
        if z.0 == Some(heute) { z.1 } else { 0 }
    }

    /// Zählt eine Anfrage für heute; Fehler, wenn die Grenze erreicht ist.
    fn anfrage_zaehlen(&self) -> Result<(), AbrufFehler> {
        let heute = self.uhr.jetzt().date();
        let mut z = self.zaehler.lock().unwrap_or_else(PoisonError::into_inner);
        if z.0 != Some(heute) {
            *z = (Some(heute), 0);
        }
        if z.1 >= self.tagesgrenze {
            return Err(AbrufFehler::Abruf {
                url: self.basis.clone(),
                grund: format!(
                    "Tagesgrenze von {} Anfragen erreicht (Repology erlaubt keine Massenabrufe)",
                    self.tagesgrenze
                ),
            });
        }
        z.1 += 1;
        Ok(())
    }

    /// Geprüfter Projektname aus dem Parametersatz.
    fn projekt<'p>(&self, p: &'p Value) -> Result<&'p str, AbrufFehler> {
        nur_felder(&self.quelle, p, &["projekt"])?;
        p["projekt"]
            .as_str()
            .filter(|n| parser::repology::projekt_gueltig(n))
            .ok_or_else(|| parameterfehler(&self.quelle, p))
    }
}

impl Abrufer for Repology {
    fn quelle_id(&self) -> &str {
        &self.quelle
    }

    fn anbieter(&self) -> &str {
        &self.anbieter
    }

    fn standard_takt(&self) -> Duration {
        Duration::from_secs(7 * 24 * 3600)
    }

    fn nur_auf_anforderung(&self) -> bool {
        true
    }

    fn parametersatz_pruefen(&self, parametersatz: &Value) -> Result<Value, AbrufFehler> {
        let projekt = self.projekt(parametersatz)?;
        Ok(json!({ "projekt": projekt }))
    }

    fn standard_hoechstalter(&self) -> Option<time::Duration> {
        Some(time::Duration::days(7))
    }

    fn max_offen_je_werkzeug(&self) -> Option<usize> {
        Some(MAX_OFFEN)
    }

    fn kontingent_pruefen(&self) -> Result<(), String> {
        if self.heute_gezaehlt() >= self.tagesgrenze {
            return Err(format!(
                "Tagesgrenze von {} Anfragen erreicht",
                self.tagesgrenze
            ));
        }
        Ok(())
    }

    fn seiten<'a>(
        &'a self,
        auftrag: &'a Auftrag,
    ) -> Zukunft<'a, Result<Vec<Seitenanfrage>, AbrufFehler>> {
        Box::pin(async move {
            let projekt = self.projekt(&auftrag.parametersatz)?;
            self.anfrage_zaehlen()?;
            Ok(vec![Seitenanfrage {
                url: format!("{}/project/{projekt}", self.basis),
                daten: json!({ "projekt": projekt }),
            }])
        })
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
                .holen(&anfrage.url, kopf, true)
                .await?
                .unwrap_or_else(|| b"[]".to_vec());
            Ok(Seite {
                inhalt,
                weitere: Vec::new(),
            })
        })
    }

    fn zerlegen(&self, lieferung: &Lieferung) -> Result<Vec<Datensatz>, AbrufFehler> {
        let projekt = lieferung
            .parametersatz
            .get("projekt")
            .and_then(Value::as_str)
            .ok_or_else(|| parameterfehler(&self.quelle, &lieferung.parametersatz))?;
        mit_warnungen(
            &self.quelle,
            parser::repology::zerlegen(projekt, &lieferung.inhalt),
        )
    }

    fn wiederholung(&self) -> Wiederholung {
        self.wiederholung
    }
}
