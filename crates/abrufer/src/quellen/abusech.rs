//! abuse.ch: ThreatFox, URLhaus und MalwareBazaar über die Datei-Exporte,
//! Feodo Tracker über die öffentliche Blockliste.
//!
//! Seit dem 21.10.2026 liefert abuse.ch die Exporte von ThreatFox, URLhaus und
//! MalwareBazaar nur noch mit Auth-Key (kostenlos, auth.abuse.ch); die alten
//! Adressen antworten mit 410. Der Schlüssel steht im PFAD
//! (`…/v2/files/exports/<Auth-Key>/recent.csv`). Darum gilt hier:
//! - Herkunft (`url` der Seite) und alle Fehlertexte nennen die Adresse mit dem
//!   Platzhalter [`PLATZHALTER`], nie den Schlüssel; die echte Adresse entsteht
//!   erst beim Senden ([`Http::holen_verdeckt`]).
//! - Der Schlüssel darf nur Buchstaben, Ziffern, `-` und `_` enthalten.
//!
//! Parametersätze (ThreatFox, URLhaus, MalwareBazaar):
//! - `{"art": "aktuell"}`: `recent.csv` (ThreatFox und MalwareBazaar: letzte
//!   48 Stunden, URLhaus: letzte 30 Tage). Mit `"datei"` eine andere Datei.
//! - `{"art": "voll", "ab": "JJJJ-MM-TT", "bis": "JJJJ-MM-TT", "max": N}`:
//!   Erstbestand aus dem Gesamtexport ([`DATEI_VOLL`], ZIP, Name änderbar
//!   über `"datei"`). Der Export wird gestreamt entpackt, nur Einträge mit
//!   Aufnahmedatum in `[ab, bis)` bleiben (beide optional); als Rohdatei
//!   abgelegt wird dieser Auszug, nicht das ganze ZIP. Mehr als `max`
//!   (Standard [`VOLL_MAX`], höchstens [`VOLL_MAX_GRENZE`]) Einträge im
//!   Fenster sind ein Fehler, der die Einträge je Monat nennt. abuse.ch
//!   erzeugt die Gesamtexporte stündlich und bittet, sie nicht öfter zu
//!   holen: ein zweiter Gesamtabruf derselben Quelle binnen einer Stunde
//!   wird abgelehnt (nur im Speicher gemerkt). Statt `ab` und `bis` geht
//!   `"tage": N` (1 bis [`VOLL_TAGE_MAX`]): mitlaufendes Fenster ab N Tage vor
//!   heute (UTC), für den Takt. URLhaus nutzt das, weil `recent.csv` dort weit
//!   größer ist als das ZIP.
//!
//! Feodo Tracker braucht keinen Schlüssel (CC0): `{}` holt
//! `ipblocklist.json` (C2 der letzten 30 Tage), `{"art": "voll"}` einmalig
//! `ipblocklist_aggressive.csv` (alle je gesehenen C2).

use std::sync::{Arc, Mutex};
use std::time::Duration;

use reqwest::header::HeaderMap;
use serde_json::{Value, json};
use time::OffsetDateTime;

use super::{mit_warnungen, nur_felder, parameterfehler, zahl, zerlegfehler};
use crate::http::{Geheimnis, Http};
use crate::{
    AbrufFehler, Abrufer, Auftrag, Datensatz, Lieferung, Seite, Seitenanfrage, Uhr, Wiederholung,
    Zukunft,
};

pub use parser::abusech::Plattform;

pub const URL_THREATFOX: &str = "https://threatfox-api.abuse.ch/v2/files/exports/";
pub const URL_URLHAUS: &str = "https://urlhaus-api.abuse.ch/v2/files/exports/";
pub const URL_MALWAREBAZAAR: &str = "https://mb-api.abuse.ch/v2/files/exports/";
pub const URL_FEODO: &str = "https://feodotracker.abuse.ch/downloads/";

/// Steht in Herkunft und Fehlertexten an der Stelle des Auth-Keys.
pub const PLATZHALTER: &str = "AUTH-KEY";
pub const DATEI_AKTUELL: &str = "recent.csv";
pub const DATEI_VOLL: &str = "full.csv.zip";
/// Einträge im Zeitfenster eines Gesamtabrufs (Standard und Höchstwert).
pub const VOLL_MAX: u64 = 250_000;
pub const VOLL_MAX_GRENZE: u64 = 500_000;
/// Größtes mitlaufendes Fenster (`tage`) eines Gesamtabrufs.
pub const VOLL_TAGE_MAX: u64 = 90;
/// Mindestabstand zweier Gesamtabrufe (abuse.ch: höchstens stündlich).
pub const VOLL_ABSTAND: Duration = Duration::from_secs(3600);

/// Standardadresse einer Plattform.
pub fn url(plattform: Plattform) -> &'static str {
    match plattform {
        Plattform::ThreatFox => URL_THREATFOX,
        Plattform::UrlHaus => URL_URLHAUS,
        Plattform::MalwareBazaar => URL_MALWAREBAZAAR,
    }
}

/// Dateiname aus dem Parametersatz: nur `a-z0-9_.-`, mit Endung, ohne `..`.
fn dateiname<'a>(
    quelle: &str,
    p: &'a Value,
    standard: &'a str,
    endungen: &[&str],
) -> Result<&'a str, AbrufFehler> {
    let name = match p.get("datei") {
        None => standard,
        Some(v) => v.as_str().ok_or_else(|| parameterfehler(quelle, p))?,
    };
    let gueltig = !name.is_empty()
        && name.len() <= 64
        && !name.starts_with('.')
        && !name.contains("..")
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"_.-".contains(&b))
        && endungen.iter().any(|e| name.ends_with(e));
    if gueltig {
        Ok(name)
    } else {
        Err(AbrufFehler::Parametersatz(format!(
            "{quelle}: 'datei' muss ein einfacher Dateiname mit Endung {} sein: {p}",
            endungen.join(" oder ")
        )))
    }
}

fn datum(quelle: &str, p: &Value, feld: &str) -> Result<Option<String>, AbrufFehler> {
    match p.get(feld) {
        None => Ok(None),
        Some(v) => v
            .as_str()
            .and_then(|t| parser::zeit::datum(t).ok())
            .map(|d| Some(d.to_string()))
            .ok_or_else(|| {
                AbrufFehler::Parametersatz(format!(
                    "{quelle}: '{feld}' muss ein Datum JJJJ-MM-TT sein: {p}"
                ))
            }),
    }
}

/// ThreatFox, URLhaus oder MalwareBazaar über die Exporte (Auth-Key nötig).
pub struct AbuseCh {
    quelle: String,
    anbieter: String,
    plattform: Plattform,
    basis: String,
    schluessel: Geheimnis,
    uhr: Arc<dyn Uhr>,
    http: Http,
    wiederholung: Wiederholung,
    /// Zeitpunkt des letzten erfolgreichen Gesamtabrufs (nur im Speicher).
    ///
    /// Nach einem Neustart ist er leer, ein Gesamtabruf ist dann sofort
    /// erlaubt. Bewusst so: Abrufer haben keinen Zugriff auf die Ablage, und
    /// Gesamtabrufe kommen nur auf Anforderung oder im Tagestakt (URLhaus);
    /// der Intake-Abstand und das Anbieterlimit begrenzen Wiederholungen
    /// zusätzlich.
    letzter_voll: Mutex<Option<OffsetDateTime>>,
}

impl std::fmt::Debug for AbuseCh {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AbuseCh")
            .field("quelle", &self.quelle)
            .field("plattform", &self.plattform)
            .field("basis", &self.basis)
            .field("schluessel", &self.schluessel)
            .finish_non_exhaustive()
    }
}

impl AbuseCh {
    /// `basis` endet auf `/exports/` (der Schlüssel folgt als Pfadsegment).
    pub fn neu(
        quelle: &str,
        anbieter: &str,
        plattform: Plattform,
        basis: &str,
        schluessel: Geheimnis,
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
            plattform,
            basis,
            schluessel,
            uhr,
            http,
            wiederholung: Wiederholung::STANDARD,
            letzter_voll: Mutex::new(None),
        }
    }

    pub fn mit_wiederholung(mut self, w: Wiederholung) -> Self {
        self.wiederholung = w;
        self
    }

    fn letzter_voll(&self) -> std::sync::MutexGuard<'_, Option<OffsetDateTime>> {
        self.letzter_voll
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Lehnt einen Gesamtabruf ab, solange der letzte keine Stunde her ist.
    fn voll_erlaubt(&self, anzeige: &str) -> Result<(), AbrufFehler> {
        let jetzt = self.uhr.jetzt();
        if let Some(letzter) = *self.letzter_voll() {
            let frei = letzter + VOLL_ABSTAND;
            if jetzt < frei {
                return Err(AbrufFehler::Abruf {
                    url: anzeige.to_owned(),
                    grund: format!(
                        "Gesamtexport erst wieder ab {frei} (abuse.ch: höchstens stündlich)"
                    ),
                });
            }
        }
        Ok(())
    }
}

impl Abrufer for AbuseCh {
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
            let q = &self.quelle;
            let daten = match p.get("art").and_then(Value::as_str) {
                Some("aktuell") => {
                    nur_felder(q, p, &["art", "datei"])?;
                    let datei = dateiname(q, p, DATEI_AKTUELL, &[".csv"])?;
                    json!({ "art": "aktuell", "datei": datei })
                }
                Some("voll") => {
                    nur_felder(q, p, &["art", "datei", "ab", "bis", "tage", "max"])?;
                    let datei = dateiname(q, p, DATEI_VOLL, &[".zip", ".csv"])?;
                    let mut ab = datum(q, p, "ab")?;
                    let bis = datum(q, p, "bis")?;
                    if p.get("tage").is_some() {
                        if ab.is_some() || bis.is_some() {
                            return Err(AbrufFehler::Parametersatz(format!(
                                "{q}: 'tage' nicht zusammen mit 'ab' oder 'bis': {p}"
                            )));
                        }
                        let tage = zahl(q, p, "tage", 1, 1..=VOLL_TAGE_MAX)?;
                        let beginn = self.uhr.jetzt().to_offset(time::UtcOffset::UTC)
                            - Duration::from_secs(tage * 86_400);
                        ab = Some(beginn.date().to_string());
                    }
                    if let (Some(a), Some(b)) = (&ab, &bis)
                        && a >= b
                    {
                        return Err(AbrufFehler::Parametersatz(format!(
                            "{q}: 'ab' muss vor 'bis' liegen: {p}"
                        )));
                    }
                    let max = zahl(q, p, "max", VOLL_MAX, 1..=VOLL_MAX_GRENZE)?;
                    json!({ "art": "voll", "datei": datei, "ab": ab, "bis": bis, "max": max })
                }
                _ => return Err(parameterfehler(q, p)),
            };
            let datei = daten["datei"].as_str().unwrap_or_default();
            Ok(vec![Seitenanfrage {
                url: format!("{}{PLATZHALTER}/{datei}", self.basis),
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
            let datei = d["datei"].as_str().unwrap_or_default();
            let voll = d["art"] == "voll";
            if voll {
                self.voll_erlaubt(&anfrage.url)?;
            }
            let echt = format!("{}{}/{datei}", self.basis, self.schluessel.pfadsegment()?);
            let roh = self
                .http
                .holen_verdeckt(&echt, &anfrage.url, HeaderMap::new())
                .await
                .map_err(|e| match e {
                    AbrufFehler::Abruf { url, grund } if grund.contains("401") => {
                        AbrufFehler::Abruf {
                            url,
                            grund: format!("{grund} (abuse.ch Auth-Key ungültig oder widerrufen)"),
                        }
                    }
                    andere => andere,
                })?;
            if !voll {
                return Ok(Seite {
                    inhalt: roh,
                    weitere: Vec::new(),
                });
            }
            *self.letzter_voll() = Some(self.uhr.jetzt());
            let tag = |feld: &str| -> Result<Option<time::Date>, AbrufFehler> {
                d[feld]
                    .as_str()
                    .map(parser::zeit::datum)
                    .transpose()
                    .map_err(zerlegfehler)
            };
            let max = usize::try_from(d["max"].as_u64().unwrap_or(VOLL_MAX)).unwrap_or(usize::MAX);
            let plattform = self.plattform;
            let (ab, bis) = (tag("ab")?, tag("bis")?);
            // Entpacken und Filtern kostet bei MalwareBazaar Minuten: nicht
            // im Laufzeit-Thread.
            let auszug = tokio::task::spawn_blocking(move || {
                parser::abusech::auszug_aus_export(plattform, &roh, ab, bis, max)
            })
            .await
            .map_err(|e| AbrufFehler::Task(e.to_string()))?
            .map_err(zerlegfehler)?;
            tracing::info!(
                quelle = %self.quelle,
                im_fenster = auszug.im_fenster,
                gesamt = auszug.gesamt,
                "abuse.ch-Gesamtexport gefiltert"
            );
            Ok(Seite {
                inhalt: auszug.inhalt,
                weitere: Vec::new(),
            })
        })
    }

    fn zerlegen(&self, lieferung: &Lieferung) -> Result<Vec<Datensatz>, AbrufFehler> {
        mit_warnungen(
            &self.quelle,
            parser::abusech::zerlegen(self.plattform, &lieferung.inhalt),
        )
    }

    fn wiederholung(&self) -> Wiederholung {
        self.wiederholung
    }
}

/// Feodo Tracker: Botnet-C2-Adressen, ohne Schlüssel.
#[derive(Debug)]
pub struct Feodo {
    quelle: String,
    anbieter: String,
    basis: String,
    http: Http,
    wiederholung: Wiederholung,
}

pub const FEODO_AKTUELL: &str = "ipblocklist.json";
pub const FEODO_VOLL: &str = "ipblocklist_aggressive.csv";

impl Feodo {
    /// `basis` ist das Verzeichnis `downloads/`.
    pub fn neu(quelle: &str, anbieter: &str, basis: &str, http: Http) -> Self {
        let mut basis = basis.to_owned();
        if !basis.ends_with('/') {
            basis.push('/');
        }
        Self {
            quelle: quelle.to_owned(),
            anbieter: anbieter.to_owned(),
            basis,
            http,
            wiederholung: Wiederholung::STANDARD,
        }
    }

    pub fn mit_wiederholung(mut self, w: Wiederholung) -> Self {
        self.wiederholung = w;
        self
    }
}

impl Abrufer for Feodo {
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
            let datei = match p.get("art").and_then(Value::as_str) {
                None if p.as_object().is_some_and(|o| o.is_empty()) => FEODO_AKTUELL,
                Some("aktuell") => FEODO_AKTUELL,
                Some("voll") => FEODO_VOLL,
                _ => return Err(parameterfehler(&self.quelle, p)),
            };
            nur_felder(&self.quelle, p, &["art"])?;
            Ok(vec![Seitenanfrage {
                url: format!("{}{datei}", self.basis),
                daten: Value::Null,
            }])
        })
    }

    fn seite_holen<'a>(
        &'a self,
        anfrage: &'a Seitenanfrage,
    ) -> Zukunft<'a, Result<Seite, AbrufFehler>> {
        Box::pin(async move {
            let inhalt = self
                .http
                .holen(&anfrage.url, HeaderMap::new(), false)
                .await?
                .unwrap_or_default();
            Ok(Seite {
                inhalt,
                weitere: Vec::new(),
            })
        })
    }

    fn zerlegen(&self, lieferung: &Lieferung) -> Result<Vec<Datensatz>, AbrufFehler> {
        mit_warnungen(
            &self.quelle,
            parser::abusech::zerlegen_feodo(&lieferung.inhalt),
        )
    }

    fn wiederholung(&self) -> Wiederholung {
        self.wiederholung
    }
}
