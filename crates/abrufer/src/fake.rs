//! Fake-Abrufer für Tests: feste Seitenzahl, simulierte Antwortzeit, Protokoll
//! der Anfragen (Startzeit, gleichzeitig laufende Anfragen, Spitze). Dazu
//! [`RamBuch`], ein Intake-Buch im Speicher.
//!
//! Die Antwortzeit wird mit `tokio::time::sleep` abgewartet, während die
//! Erlaubnis gehalten wird; so überlappen Anfragen wie im echten Betrieb und
//! Obergrenzen sind messbar.

use std::sync::atomic::{AtomicU32, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use serde_json::{Value, json};
use time::OffsetDateTime;
use tokio::time::Instant;

use crate::{
    AblageFehler, AbrufFehler, Abrufer, Anfrageprotokoll, Auftrag, Datensatz, IntakeBuch, IntakeId,
    IntakeStand, IntakeStatus, Lieferung, Seite, Seitenanfrage, Wiederholung, Zukunft,
};

/// Eine protokollierte Anfrage.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Anfrage {
    pub quelle: String,
    pub anbieter: String,
    pub start: Instant,
}

/// Gemeinsames Protokoll mehrerer Fake-Abrufer.
#[derive(Debug, Default)]
pub struct Protokoll {
    anfragen: Mutex<Vec<Anfrage>>,
    laufend: AtomicUsize,
    spitze: AtomicUsize,
}

impl Protokoll {
    pub fn neu() -> Arc<Self> {
        Arc::default()
    }

    pub fn anfragen(&self) -> Vec<Anfrage> {
        self.anfragen
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// Höchstzahl gleichzeitig laufender Anfragen.
    pub fn spitze(&self) -> usize {
        self.spitze.load(Ordering::SeqCst)
    }

    /// Größte Zahl von Anfragen an `anbieter` in einem halboffenen Fenster
    /// `[t, t + fenster)`.
    pub fn max_im_fenster(&self, anbieter: &str, fenster: Duration) -> usize {
        let mut starts: Vec<Instant> = self
            .anfragen()
            .into_iter()
            .filter(|a| a.anbieter == anbieter)
            .map(|a| a.start)
            .collect();
        starts.sort();
        (0..starts.len())
            .map(|i| {
                starts[i..]
                    .iter()
                    .take_while(|t| **t < starts[i] + fenster)
                    .count()
            })
            .max()
            .unwrap_or(0)
    }
}

/// Fake-Abrufer. Seite `i` liefert `"<quelle>-<i>=<runde>"` je Zeile.
#[derive(Debug)]
pub struct FakeAbrufer {
    pub quelle: String,
    pub anbieter: String,
    pub seiten: usize,
    pub dauer: Duration,
    pub protokoll: Arc<Protokoll>,
    /// So viele der nächsten Seitenanfragen schlagen fehl.
    pub fehlschlaege: AtomicU32,
    /// So viele der nächsten Seitenanfragen enden mit HTTP 429 und
    /// `Retry-After` [`FakeAbrufer::drossel_warten`] (wiederholbar).
    pub drosseln: AtomicU32,
    pub drossel_warten: Duration,
    /// Inhaltsrunde; ändert den gelieferten Inhalt.
    pub runde: AtomicU32,
    /// Fester Inhalt für alle Seiten (statt des Standardinhalts).
    pub fester_inhalt: Option<Vec<u8>>,
}

impl FakeAbrufer {
    pub fn neu(quelle: &str, anbieter: &str, seiten: usize, protokoll: &Arc<Protokoll>) -> Self {
        Self {
            quelle: quelle.to_owned(),
            anbieter: anbieter.to_owned(),
            seiten,
            dauer: Duration::from_secs(1),
            protokoll: Arc::clone(protokoll),
            fehlschlaege: AtomicU32::new(0),
            drosseln: AtomicU32::new(0),
            drossel_warten: Duration::from_secs(30),
            runde: AtomicU32::new(0),
            fester_inhalt: None,
        }
    }
}

impl Abrufer for FakeAbrufer {
    fn quelle_id(&self) -> &str {
        &self.quelle
    }

    fn anbieter(&self) -> &str {
        &self.anbieter
    }

    fn seiten<'a>(
        &'a self,
        _auftrag: &'a Auftrag,
    ) -> Zukunft<'a, Result<Vec<Seitenanfrage>, AbrufFehler>> {
        let seiten = (0..self.seiten)
            .map(|i| Seitenanfrage {
                url: format!("fake://{}/{i}", self.quelle),
                daten: json!(i),
            })
            .collect();
        Box::pin(async move { Ok(seiten) })
    }

    fn seite_holen<'a>(
        &'a self,
        anfrage: &'a Seitenanfrage,
    ) -> Zukunft<'a, Result<Seite, AbrufFehler>> {
        Box::pin(async move {
            let p = &self.protokoll;
            p.anfragen
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push(Anfrage {
                    quelle: self.quelle.clone(),
                    anbieter: self.anbieter.clone(),
                    start: Instant::now(),
                });
            let jetzt = p.laufend.fetch_add(1, Ordering::SeqCst) + 1;
            p.spitze.fetch_max(jetzt, Ordering::SeqCst);
            tokio::time::sleep(self.dauer).await;
            p.laufend.fetch_sub(1, Ordering::SeqCst);

            let fehler = self
                .fehlschlaege
                .try_update(Ordering::SeqCst, Ordering::SeqCst, |n| n.checked_sub(1))
                .is_ok();
            let gedrosselt = self
                .drosseln
                .try_update(Ordering::SeqCst, Ordering::SeqCst, |n| n.checked_sub(1))
                .is_ok();
            if gedrosselt {
                return Err(AbrufFehler::Wiederholbar {
                    url: anfrage.url.clone(),
                    grund: "HTTP 429 Too Many Requests".into(),
                    warten: Some(self.drossel_warten),
                });
            }
            if fehler {
                return Err(AbrufFehler::Abruf {
                    url: anfrage.url.clone(),
                    grund: "simulierter Fehler".into(),
                });
            }
            let inhalt = self.fester_inhalt.clone().unwrap_or_else(|| {
                format!(
                    "{}-{}={}",
                    self.quelle,
                    anfrage.daten,
                    self.runde.load(Ordering::SeqCst)
                )
                .into_bytes()
            });
            Ok(Seite {
                inhalt,
                weitere: Vec::new(),
            })
        })
    }

    fn wiederholung(&self) -> Wiederholung {
        // Nur relevant, wenn `drosseln` gesetzt ist; `fehlschlaege` liefert
        // nicht wiederholbare Fehler.
        Wiederholung::STANDARD
    }

    fn zerlegen(&self, lieferung: &Lieferung) -> Result<Vec<Datensatz>, AbrufFehler> {
        let text = std::str::from_utf8(&lieferung.inhalt)
            .map_err(|e| AbrufFehler::Zerlegen(e.to_string()))?;
        text.lines()
            .filter(|z| !z.is_empty())
            .map(|zeile| {
                let (k, v) = zeile
                    .split_once('=')
                    .ok_or_else(|| AbrufFehler::Zerlegen(format!("ohne '=': {zeile}")))?;
                Ok(Datensatz {
                    schluessel: k.to_owned(),
                    quellzeit: None,
                    inhalt: json!(v),
                })
            })
            .collect()
    }
}

/// Intake-Buch im Speicher (Tests).
#[derive(Debug, Default)]
pub struct RamBuch {
    intakes: Mutex<Vec<IntakeStand>>,
    anfragen: Mutex<Vec<Anfrageprotokoll>>,
    /// So viele der nächsten Schreibversuche eines Endstatus (fertig,
    /// fehlgeschlagen) schlagen fehl.
    pub endstatus_fehlschlaege: AtomicUsize,
}

impl RamBuch {
    pub fn neu() -> Arc<Self> {
        Arc::default()
    }

    /// Alle Intakes in Anlagereihenfolge.
    pub fn intakes(&self) -> Vec<IntakeStand> {
        self.intakes
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// Alle protokollierten Anforderungen.
    pub fn anfragen(&self) -> Vec<Anfrageprotokoll> {
        self.anfragen
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }
}

impl IntakeBuch for RamBuch {
    fn anlegen<'a>(
        &'a self,
        stand: &'a IntakeStand,
    ) -> Zukunft<'a, Result<IntakeId, AblageFehler>> {
        Box::pin(async move {
            // Ohne den eindeutigen Index der Datenbank (intake_offen_idx): die
            // Tests prüfen die Zusammenlegung im Dienst, nicht die Datenbank.
            // Verwaiste offene Einträge desselben Schlüssels beenden wie dort.
            let mut alle = self.intakes.lock().unwrap_or_else(PoisonError::into_inner);
            for alt in alle.iter_mut().filter(|i| {
                !i.status.beendet()
                    && i.quelle == stand.quelle
                    && i.parametersatz == stand.parametersatz
            }) {
                alt.status = IntakeStatus::Fehlgeschlagen;
                alt.beendet_am = Some(stand.angelegt_am);
                alt.fehler = Some("verwaist".into());
            }
            let id = IntakeId::try_from(alle.len())? + 1;
            alle.push(IntakeStand {
                id,
                ..stand.clone()
            });
            Ok(id)
        })
    }

    fn aktualisieren<'a>(
        &'a self,
        stand: &'a IntakeStand,
    ) -> Zukunft<'a, Result<(), AblageFehler>> {
        Box::pin(async move {
            if stand.status.beendet()
                && self
                    .endstatus_fehlschlaege
                    .try_update(Ordering::SeqCst, Ordering::SeqCst, |n| n.checked_sub(1))
                    .is_ok()
            {
                return Err("simulierter Schreibfehler".into());
            }
            let mut alle = self.intakes.lock().unwrap_or_else(PoisonError::into_inner);
            let i = alle
                .iter_mut()
                .find(|i| i.id == stand.id)
                .ok_or("Intake unbekannt")?;
            *i = stand.clone();
            Ok(())
        })
    }

    fn stand(&self, id: IntakeId) -> Zukunft<'_, Result<Option<IntakeStand>, AblageFehler>> {
        Box::pin(async move { Ok(self.intakes().into_iter().find(|i| i.id == id)) })
    }

    fn letzter_erfolg<'a>(
        &'a self,
        quelle: &'a str,
        parametersatz: &'a Value,
    ) -> Zukunft<'a, Result<Option<OffsetDateTime>, AblageFehler>> {
        Box::pin(async move {
            Ok(self
                .intakes()
                .into_iter()
                .filter(|i| {
                    i.status == IntakeStatus::Fertig
                        && i.quelle == quelle
                        && i.parametersatz == *parametersatz
                })
                .filter_map(|i| i.abgerufen_am)
                .max())
        })
    }

    fn anfrage<'a>(&'a self, zeile: &'a Anfrageprotokoll) -> Zukunft<'a, Result<(), AblageFehler>> {
        Box::pin(async move {
            self.anfragen
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push(zeile.clone());
            Ok(())
        })
    }
}
