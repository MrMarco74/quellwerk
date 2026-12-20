//! Red Hat CSAF 2.0: Advisories (`rhel_csaf`, Schlüssel = Advisory-ID) und VEX
//! (`rhel_vex`, Schlüssel = CVE-ID) von
//! `https://security.access.redhat.com/data/csaf/v2/{advisories,vex}/`, ohne
//! Schlüssel. Beide Quellen nutzen denselben Abrufer mit je eigenem
//! Verzeichnis ([`Verzeichnis`]).
//!
//! Erste Seite ist die `changes.csv` des Verzeichnisses (alle Dokumente mit
//! Zeitpunkt der letzten Änderung, absteigend); daraus folgen die Dokumente
//! als weitere Seiten, nach Zeitpunkt aufsteigend. Die Liste selbst erzeugt
//! keine Sätze.
//!
//! Parametersätze:
//! - `{"art": "geaendert", "tage": N, "ueberlappung_s": S, "hoechstens": M}`
//!   (im Takt): alle Dokumente, die seit dem letzten erfolgreichen Lauf dieses
//!   Parametersatzes geändert wurden, Beginn = letzter Erfolg − S Sekunden
//!   (Standard 3600); ohne bekannten Erfolg N Tage zurück (Standard 2,
//!   höchstens 30). Höchstens M Dokumente je Lauf (Standard 500, die ältesten
//!   zuerst), dazu die Byte-Grenze (unten). Was über eine der Grenzen geht,
//!   merkt sich der Abrufer als Rückstand: der nächste Lauf beginnt dann
//!   frühestens beim ältesten nicht geholten Dokument. Schlägt ein Lauf fehl,
//!   beginnt der nächste wieder beim Beginn des gescheiterten. Der Merker lebt
//!   nur im Prozess; nach einem Neustart mit Rückstand nennt das Protokoll die
//!   Lücke (Warnung "Rückstand"), schließen lässt sie sich mit `von`/`bis`.
//! - `{"jahr": J, "teile": T, "teil": K}` (Erstbestand, auf Anforderung): alle
//!   Dokumente im Jahresverzeichnis J, deren laufende Nummer modulo T gleich K
//!   ist (Standard T = 1, K = 0; T höchstens 1000). Über die Nummer verteilt
//!   sich ein Block großer Dokumente (z. B. Kernel-CVEs mit benachbarten
//!   Nummern) gleichmäßig auf die Teile. Teil K von T ist genau Teil K und
//!   K + T von 2T: ein zu großes Stück lässt sich so feiner nachholen.
//! - `{"von": "…", "bis": "…", "teile": T, "teil": K}` (auf Anforderung):
//!   alle Dokumente mit Änderungszeitpunkt in `von..=bis` (RFC 3339), etwa um
//!   eine Lücke nach einem Neustart zu schließen.
//! - `{"dokument": "2026/rhsa-2026_1234.json"}` (auf Anforderung): ein
//!   Dokument direkt, ohne Liste. 404 (zurückgezogen) liefert keine Sätze.
//!
//! **Speicher.** Ein Abruf hält alle Rohdaten bis zum Speichern; VEX-Dokumente
//! sind bis über 40 MB groß. Deshalb gilt je Abruf eine Byte-Grenze
//! ([`BUDGET`]): ist sie erreicht, werden weitere Dokumente nicht mehr
//! angefragt, sondern leer geliefert und als Warnung genannt (im Takt mit
//! Rückstand, auf Anforderung mit dem Hinweis, feiner zu teilen). Höchstens
//! ein Dokument liegt über der Grenze. Der Anbieter muss `parallel = 1` haben,
//! sonst laufen mehrere Dokumente zugleich an der Grenze vorbei.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use reqwest::header::{ACCEPT, HeaderMap, HeaderValue};
use serde_json::{Value, json};
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

use super::{mit_warnungen, nur_felder, parameterfehler, zahl, zerlegfehler};
use crate::http::Http;
use crate::{
    AbrufFehler, Abrufer, Auftrag, Datensatz, IntakeBuch, Lieferung, Seite, Seitenanfrage, Uhr,
    Wiederholung, Zukunft,
};

pub const URL: &str = "https://security.access.redhat.com/data/csaf/v2";
/// Byte-Grenze je Abruf für die Rohdaten der Dokumente. Geprüft wird vor
/// jedem Dokument; schlimmstenfalls kommt ein größtes Dokument (gemessen
/// 42,5 MB) obendrauf, dazu die Sätze (etwa 1 bis 5 % der Rohdaten).
pub const BUDGET: u64 = 128 * 1024 * 1024;
pub const UEBERLAPPUNG_S: u64 = 3600;
pub const TAGE: u64 = 2;
pub const TAGE_MAX: u64 = 30;
pub const HOECHSTENS: u64 = 500;
pub const HOECHSTENS_MAX: u64 = 5000;
pub const TEILE_MAX: u64 = 1000;

/// Welches Verzeichnis eine Quelle liest.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verzeichnis {
    /// `/advisories/`: RHSA, RHBA, RHEA.
    Advisories,
    /// `/vex/`: ein Dokument je CVE.
    Vex,
}

impl Verzeichnis {
    fn name(self) -> &'static str {
        match self {
            Self::Advisories => "advisories",
            Self::Vex => "vex",
        }
    }
}

/// Stand eines Takt-Parametersatzes zwischen zwei Läufen.
#[derive(Debug, Clone, Copy)]
struct Merker {
    /// Letzter Erfolg, wie ihn der Lauf vorfand.
    erfolg_vorher: Option<OffsetDateTime>,
    /// Beginn des Laufs.
    ab_lauf: OffsetDateTime,
    /// Ältester Zeitpunkt, der nicht geholt wurde.
    rest_ab: Option<OffsetDateTime>,
}

pub struct RedHatCsaf {
    quelle: String,
    anbieter: String,
    basis: String,
    verzeichnis: Verzeichnis,
    uhr: Arc<dyn Uhr>,
    http: Http,
    wiederholung: Wiederholung,
    buch: Option<Arc<dyn IntakeBuch>>,
    budget: u64,
    /// Rohbytes des laufenden Abrufs (die Abrufe einer Quelle laufen nacheinander).
    verbraucht: AtomicU64,
    /// Ausgelassene Dokumente des laufenden Abrufs.
    ausgelassen: AtomicU64,
    merker: Mutex<HashMap<String, Merker>>,
}

impl std::fmt::Debug for RedHatCsaf {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RedHatCsaf")
            .field("quelle", &self.quelle)
            .field("anbieter", &self.anbieter)
            .field("basis", &self.basis)
            .field("verzeichnis", &self.verzeichnis)
            .field("budget", &self.budget)
            .field("buch", &self.buch.is_some())
            .finish_non_exhaustive()
    }
}

fn zeit_text(t: OffsetDateTime) -> String {
    t.format(&Rfc3339).unwrap_or_else(|_| t.to_string())
}

fn zeit_aus(daten: &Value, feld: &str) -> Result<Option<OffsetDateTime>, AbrufFehler> {
    daten[feld]
        .as_str()
        .map(|t| parser::zeit::zeitpunkt(t).map_err(zerlegfehler))
        .transpose()
}

impl RedHatCsaf {
    pub fn neu(
        quelle: &str,
        anbieter: &str,
        basis: &str,
        verzeichnis: Verzeichnis,
        uhr: Arc<dyn Uhr>,
        http: Http,
    ) -> Self {
        Self {
            quelle: quelle.to_owned(),
            anbieter: anbieter.to_owned(),
            basis: basis.trim_end_matches('/').to_owned(),
            verzeichnis,
            uhr,
            http,
            wiederholung: Wiederholung::STANDARD,
            buch: None,
            budget: BUDGET,
            verbraucht: AtomicU64::new(0),
            ausgelassen: AtomicU64::new(0),
            merker: Mutex::new(HashMap::new()),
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

    /// Byte-Grenze je Abruf (Tests).
    pub fn mit_budget(mut self, bytes: u64) -> Self {
        self.budget = bytes;
        self
    }

    fn liste_url(&self) -> String {
        format!("{}/{}/changes.csv", self.basis, self.verzeichnis.name())
    }

    fn dokument(&self, pfad: &str, zeit: Option<OffsetDateTime>, merker: &Value) -> Seitenanfrage {
        Seitenanfrage {
            url: format!("{}/{}/{pfad}", self.basis, self.verzeichnis.name()),
            daten: json!({
                "art": "dokument",
                "pfad": pfad,
                "zeit": zeit.map(zeit_text),
                "merker": merker,
            }),
        }
    }

    fn merker_aendern(&self, schluessel: &str, f: impl FnOnce(&mut Merker)) {
        let mut m = self.merker.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(e) = m.get_mut(schluessel) {
            f(e);
        }
    }

    /// Ältester nicht geholter Zeitpunkt eines Takt-Laufs.
    fn rest_merken(&self, schluessel: &Value, zeit: Option<OffsetDateTime>) {
        if let (Some(s), Some(z)) = (schluessel.as_str(), zeit) {
            self.merker_aendern(s, |m| m.rest_ab = Some(m.rest_ab.map_or(z, |r| r.min(z))));
        }
    }

    /// Beginn einer Änderungsabfrage samt Merker.
    async fn aenderungsbeginn(&self, p: &Value) -> Result<OffsetDateTime, AbrufFehler> {
        let tage = zahl(&self.quelle, p, "tage", TAGE, 1..=TAGE_MAX)?;
        let ueberlappung = zahl(&self.quelle, p, "ueberlappung_s", UEBERLAPPUNG_S, 0..=86400)?;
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
        let basis = match letzter {
            Some(t) => t - time::Duration::seconds(ueberlappung as i64),
            None => self.uhr.jetzt() - time::Duration::days(tage as i64),
        };
        let schluessel = p.to_string();
        let mut merker = self.merker.lock().unwrap_or_else(PoisonError::into_inner);
        let ab = match merker.get(&schluessel) {
            // Kein neuer Erfolg seit dem letzten Lauf: der ist gescheitert.
            Some(m) if letzter.is_some() && m.erfolg_vorher == letzter => {
                tracing::warn!(quelle = %self.quelle, ab = %m.ab_lauf, "letzter Lauf ohne Erfolg, wiederhole ab dessen Beginn");
                basis.min(m.ab_lauf)
            }
            Some(Merker {
                rest_ab: Some(r), ..
            }) => {
                tracing::info!(quelle = %self.quelle, rueckstand_ab = %r, "hole Rückstand nach");
                basis.min(*r)
            }
            _ => basis,
        };
        merker.insert(
            schluessel,
            Merker {
                erfolg_vorher: letzter,
                ab_lauf: ab,
                rest_ab: None,
            },
        );
        if let Some(t) = letzter {
            tracing::info!(quelle = %self.quelle, letzter_erfolg = %t, ab = %ab, "Änderungen seit letztem Erfolg");
        }
        Ok(ab)
    }

    fn teilung(&self, p: &Value) -> Result<(u64, u64), AbrufFehler> {
        let teile = zahl(&self.quelle, p, "teile", 1, 1..=TEILE_MAX)?;
        let teil = zahl(&self.quelle, p, "teil", 0, 0..=teile - 1)?;
        Ok((teile, teil))
    }

    async fn seiten_zu(&self, p: &Value) -> Result<Vec<Seitenanfrage>, AbrufFehler> {
        let falsch = || parameterfehler(&self.quelle, p);
        self.verbraucht.store(0, Ordering::SeqCst);
        self.ausgelassen.store(0, Ordering::SeqCst);
        if let Some(pfad) = p.get("dokument") {
            nur_felder(&self.quelle, p, &["dokument"])?;
            let pfad = pfad
                .as_str()
                .filter(|t| parser::redhat_csaf::pfad_gueltig(t))
                .ok_or_else(falsch)?;
            return Ok(vec![self.dokument(pfad, None, &Value::Null)]);
        }
        let mut daten = json!({ "art": "liste" });
        if let Some(jahr) = p.get("jahr") {
            nur_felder(&self.quelle, p, &["jahr", "teile", "teil"])?;
            let jahr = jahr
                .as_u64()
                .filter(|j| (1990..=2100).contains(j))
                .ok_or_else(falsch)?;
            let (teile, teil) = self.teilung(p)?;
            daten["jahr"] = json!(jahr);
            daten["teile"] = json!(teile);
            daten["teil"] = json!(teil);
        } else if p.get("von").is_some() || p.get("bis").is_some() {
            nur_felder(&self.quelle, p, &["von", "bis", "teile", "teil"])?;
            let zeit = |feld: &str| {
                p.get(feld)
                    .and_then(Value::as_str)
                    .and_then(|t| parser::zeit::zeitpunkt(t).ok())
                    .ok_or_else(falsch)
            };
            let (von, bis) = (zeit("von")?, zeit("bis")?);
            if von > bis {
                return Err(falsch());
            }
            let (teile, teil) = self.teilung(p)?;
            daten["ab"] = json!(zeit_text(von));
            daten["bis"] = json!(zeit_text(bis));
            daten["teile"] = json!(teile);
            daten["teil"] = json!(teil);
        } else {
            match p.get("art").and_then(Value::as_str) {
                Some("geaendert") => {
                    nur_felder(
                        &self.quelle,
                        p,
                        &["art", "tage", "ueberlappung_s", "hoechstens"],
                    )?;
                    let hoechstens = zahl(
                        &self.quelle,
                        p,
                        "hoechstens",
                        HOECHSTENS,
                        1..=HOECHSTENS_MAX,
                    )?;
                    let ab = self.aenderungsbeginn(p).await?;
                    daten["ab"] = json!(zeit_text(ab));
                    daten["hoechstens"] = json!(hoechstens);
                    daten["merker"] = json!(p.to_string());
                }
                _ => return Err(falsch()),
            }
        }
        Ok(vec![Seitenanfrage {
            url: self.liste_url(),
            daten,
        }])
    }

    /// Dokumente der Liste laut Auswahl, älteste zuerst.
    fn auswahl(&self, inhalt: &[u8], daten: &Value) -> Result<Vec<Seitenanfrage>, AbrufFehler> {
        let (eintraege, falsch) = parser::redhat_csaf::aenderungen(inhalt).map_err(zerlegfehler)?;
        if falsch > 0 {
            tracing::warn!(quelle = %self.quelle, falsch, "unbrauchbare Zeilen in changes.csv");
        }
        let ab = zeit_aus(daten, "ab")?;
        let bis = zeit_aus(daten, "bis")?;
        let jahr = daten["jahr"].as_u64().map(|j| format!("{j}/"));
        let teile = daten["teile"].as_u64().unwrap_or(1).max(1);
        let teil = daten["teil"].as_u64().unwrap_or(0);
        let mut gewaehlt: Vec<_> = eintraege
            .into_iter()
            .filter(|e| {
                ab.is_none_or(|a| e.zeit >= a)
                    && bis.is_none_or(|b| e.zeit <= b)
                    && jahr.as_ref().is_none_or(|j| e.pfad.starts_with(j.as_str()))
                    && (teile == 1
                        || parser::redhat_csaf::pfad_nummer(&e.pfad)
                            .is_some_and(|n| n % teile == teil))
            })
            .collect();
        gewaehlt.sort_by(|a, b| a.zeit.cmp(&b.zeit).then_with(|| a.pfad.cmp(&b.pfad)));
        let merker = &daten["merker"];
        if let Some(hoechstens) = daten["hoechstens"].as_u64()
            && gewaehlt.len() as u64 > hoechstens
        {
            let rest = gewaehlt.split_off(hoechstens as usize);
            let (von, bis) = (rest[0].zeit, rest[rest.len() - 1].zeit);
            tracing::warn!(
                quelle = %self.quelle,
                hoechstens,
                rest = rest.len(),
                von = %von,
                bis = %bis,
                "Rückstand: mehr geänderte Dokumente als erlaubt, Rest im nächsten Lauf"
            );
            self.rest_merken(merker, Some(von));
        }
        if gewaehlt.is_empty() {
            tracing::info!(quelle = %self.quelle, %daten, "kein Red-Hat-Dokument in der Auswahl");
        }
        Ok(gewaehlt
            .iter()
            .map(|e| self.dokument(&e.pfad, Some(e.zeit), merker))
            .collect())
    }

    async fn dokument_holen(&self, anfrage: &Seitenanfrage) -> Result<Vec<u8>, AbrufFehler> {
        if self.verbraucht.load(Ordering::SeqCst) >= self.budget {
            let n = self.ausgelassen.fetch_add(1, Ordering::SeqCst) + 1;
            let zeit = zeit_aus(&anfrage.daten, "zeit")?;
            let pfad = anfrage.daten["pfad"].as_str().unwrap_or_default();
            if anfrage.daten["merker"].is_string() {
                self.rest_merken(&anfrage.daten["merker"], zeit);
                if n == 1 {
                    tracing::warn!(quelle = %self.quelle, budget = self.budget, %pfad, "Rückstand: Byte-Grenze erreicht, Rest im nächsten Lauf");
                }
            } else {
                tracing::warn!(quelle = %self.quelle, budget = self.budget, %pfad, ausgelassen = n, "Byte-Grenze erreicht, Dokument ausgelassen (feiner teilen oder einzeln anfordern)");
            }
            return Ok(Vec::new());
        }
        let mut kopf = HeaderMap::new();
        kopf.insert(ACCEPT, HeaderValue::from_static("application/json"));
        match self.http.holen(&anfrage.url, kopf, true).await? {
            Some(inhalt) => {
                self.verbraucht
                    .fetch_add(inhalt.len() as u64, Ordering::SeqCst);
                Ok(inhalt)
            }
            None => {
                tracing::warn!(quelle = %self.quelle, url = %anfrage.url, "Red-Hat-Dokument nicht gefunden (404)");
                Ok(Vec::new())
            }
        }
    }
}

impl Abrufer for RedHatCsaf {
    fn quelle_id(&self) -> &str {
        &self.quelle
    }

    fn anbieter(&self) -> &str {
        &self.anbieter
    }

    fn standard_takt(&self) -> Duration {
        Duration::from_secs(3600)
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
            if anfrage.daten["art"] == "liste" {
                let mut kopf = HeaderMap::new();
                kopf.insert(ACCEPT, HeaderValue::from_static("text/csv"));
                let inhalt = self
                    .http
                    .holen(&anfrage.url, kopf, false)
                    .await?
                    .unwrap_or_default();
                let weitere = self.auswahl(&inhalt, &anfrage.daten)?;
                Ok(Seite { inhalt, weitere })
            } else {
                let inhalt = self.dokument_holen(anfrage).await?;
                Ok(Seite {
                    inhalt,
                    weitere: Vec::new(),
                })
            }
        })
    }

    fn zerlegen(&self, lieferung: &Lieferung) -> Result<Vec<Datensatz>, AbrufFehler> {
        if lieferung.url == self.liste_url() || lieferung.inhalt.is_empty() {
            // Die Liste wählt nur aus; ausgelassene oder fehlende Dokumente sind leer.
            return Ok(Vec::new());
        }
        let z = match self.verzeichnis {
            Verzeichnis::Advisories => parser::redhat_csaf::advisory_zerlegen(&lieferung.inhalt),
            Verzeichnis::Vex => parser::redhat_csaf::vex_zerlegen(&lieferung.inhalt),
        };
        match z {
            Ok(z) => mit_warnungen(&self.quelle, Ok(z)),
            // Ein kaputtes Dokument darf nicht jeden weiteren Lauf scheitern
            // lassen (der Takt holte es immer wieder); die Rohdatei liegt vor.
            Err(e) => {
                tracing::warn!(quelle = %self.quelle, url = %lieferung.url, fehler = %e, "Red-Hat-Dokument nicht zerlegbar, übersprungen");
                Ok(Vec::new())
            }
        }
    }

    fn wiederholung(&self) -> Wiederholung {
        self.wiederholung
    }
}
