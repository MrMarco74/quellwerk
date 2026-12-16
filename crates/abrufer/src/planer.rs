//! Scheduler: holt jede Quelle (je Parametersatz) in ihrem Takt.
//!
//! - Erfolg: nächster Lauf `takt` nach dem Start des letzten Laufs.
//! - Fehler: Rückoff `rueckoff_start · 2^(n-1)`, höchstens `takt`. Geschrieben
//!   wird nur bei Erfolg; der letzte gute Stand bleibt also erhalten, die Frische
//!   zeigt den Fehler.
//! - Schreibvorgänge sind global begrenzt (`max_schreiben`), Abrufe über [`Limits`].
//! - Nach einem Neustart richtet sich der erste Lauf nach dem letzten Erfolg.
//! - Geplante Läufe gehen durch die Zusammenlegung der Intakes ([`crate::intake`]):
//!   läuft für Quelle und Parametersatz schon ein angeforderter Intake, hängt sich
//!   der geplante Lauf an, statt ein zweites Mal abzurufen.
//!
//! Die Ablage (Rohdateien, Rohsätze, Frische) steckt hinter dem Trait [`Ablage`];
//! der Dienst nutzt die Datenbank, Tests einen Speicher im RAM.

use std::sync::Arc;
use std::time::Duration;

use serde_json::Value;
use time::OffsetDateTime;
use tokio::sync::{Semaphore, watch};
use tokio::task::JoinSet;
use tokio::time::Instant;

use crate::intake::{IntakeBuch, IntakeStatus, Zusammenlegung};
use crate::{Abrufer, Auftrag, Lieferung, Limits, Uhr, Zukunft, abrufen};

pub type AblageFehler = Box<dyn std::error::Error + Send + Sync>;

/// Ziel der Abrufergebnisse.
pub trait Ablage: Send + Sync {
    /// Letzter erfolgreicher Abruf der Quelle.
    fn letzter_erfolg<'a>(
        &'a self,
        quelle: &'a str,
    ) -> Zukunft<'a, Result<Option<OffsetDateTime>, AblageFehler>>;

    /// Legt die Lieferungen eines Abrufs ab und schreibt die Datensätze
    /// (Abrufzeit `zeit`). Ein Fehler zählt als fehlgeschlagener Abruf.
    fn speichern<'a>(
        &'a self,
        abrufer: &'a dyn Abrufer,
        zeit: OffsetDateTime,
        lieferungen: Vec<Lieferung>,
    ) -> Zukunft<'a, Result<(), AblageFehler>>;

    /// Frische: Erfolg.
    fn erfolg<'a>(
        &'a self,
        quelle: &'a str,
        zeit: OffsetDateTime,
    ) -> Zukunft<'a, Result<(), AblageFehler>>;

    /// Frische: Fehler (der gespeicherte Stand bleibt unverändert).
    fn fehler<'a>(
        &'a self,
        quelle: &'a str,
        zeit: OffsetDateTime,
        text: String,
    ) -> Zukunft<'a, Result<(), AblageFehler>>;
}

/// Eine Quelle mit Parametersatz im Plan.
#[derive(Clone)]
pub struct Planeintrag {
    pub abrufer: Arc<dyn Abrufer>,
    pub takt: Duration,
    pub parametersatz: Value,
}

/// Einstellungen des Schedulers.
#[derive(Debug, Clone, Copy)]
pub struct PlanerKonfig {
    pub rueckoff_start: Duration,
    /// Globale Obergrenze gleichzeitiger Schreibvorgänge.
    pub max_schreiben: usize,
}

/// Wartezeit nach dem `fehler_in_folge`-ten Fehler: verdoppelnd ab `start`,
/// höchstens `takt`.
pub fn rueckoff(start: Duration, takt: Duration, fehler_in_folge: u32) -> Duration {
    let faktor = 1u32
        .checked_shl(fehler_in_folge.saturating_sub(1))
        .unwrap_or(u32::MAX);
    start.saturating_mul(faktor).min(takt)
}

/// Scheduler.
pub struct Planer {
    pub(crate) limits: Arc<Limits>,
    pub(crate) ablage: Arc<dyn Ablage>,
    pub(crate) buch: Arc<dyn IntakeBuch>,
    pub(crate) uhr: Arc<dyn Uhr>,
    schreiben: Arc<Semaphore>,
    konfig: PlanerKonfig,
    pub(crate) intakes: Zusammenlegung,
}

impl Planer {
    pub fn neu(
        limits: Arc<Limits>,
        ablage: Arc<dyn Ablage>,
        buch: Arc<dyn IntakeBuch>,
        uhr: Arc<dyn Uhr>,
        konfig: PlanerKonfig,
    ) -> Arc<Self> {
        Arc::new(Self {
            limits,
            ablage,
            buch,
            uhr,
            schreiben: Arc::new(Semaphore::new(konfig.max_schreiben.max(1))),
            konfig,
            intakes: Zusammenlegung::default(),
        })
    }

    pub fn limits(&self) -> &Arc<Limits> {
        &self.limits
    }

    /// Ein Abruf samt Ablage, ohne Zusammenlegung und ohne Frische. Im Betrieb
    /// laufen Abrufe über Intakes ([`Planer::anfordern`], Scheduler).
    pub async fn lauf(
        &self,
        abrufer: &Arc<dyn Abrufer>,
        auftrag: &Auftrag,
    ) -> Result<OffsetDateTime, AblageFehler> {
        let zeit = self.uhr.jetzt();
        let lieferungen = abrufen(&self.limits, abrufer, auftrag).await?;
        let _platz = self
            .schreiben
            .acquire()
            .await
            .expect("Schreib-Semaphore wird nie geschlossen");
        self.ablage
            .speichern(abrufer.as_ref(), zeit, lieferungen)
            .await?;
        Ok(zeit)
    }

    /// Erster Lauf: `takt` nach dem letzten Erfolg, frühestens jetzt.
    async fn erster_termin(&self, eintrag: &Planeintrag) -> Instant {
        let quelle = eintrag.abrufer.quelle_id();
        match self.ablage.letzter_erfolg(quelle).await {
            Ok(Some(t)) => {
                let faellig = t + eintrag.takt;
                let rest = faellig - self.uhr.jetzt();
                Instant::now() + Duration::try_from(rest).unwrap_or(Duration::ZERO)
            }
            Ok(None) => Instant::now(),
            Err(e) => {
                tracing::warn!(quelle, fehler = %e, "letzter Erfolg unbekannt, starte sofort");
                Instant::now()
            }
        }
    }

    async fn schleife(self: Arc<Self>, eintrag: Planeintrag, mut stopp: watch::Receiver<bool>) {
        let quelle = eintrag.abrufer.quelle_id().to_owned();
        let mut termin = self.erster_termin(&eintrag).await;
        let mut fehler_in_folge = 0u32;
        loop {
            tokio::select! {
                _ = tokio::time::sleep_until(termin) => {}
                _ = stopp.changed() => return,
            }
            let start = Instant::now();
            // Frische schreibt der Intake selbst (für geplante und angeforderte).
            let erfolg = match self.geplant(&eintrag.abrufer, &eintrag.parametersatz).await {
                Ok(stand) => stand.status == IntakeStatus::Fertig,
                Err(e) => {
                    tracing::warn!(quelle, fehler = %e, "geplanter Intake nicht angelegt");
                    false
                }
            };
            if erfolg {
                fehler_in_folge = 0;
                termin = (start + eintrag.takt).max(Instant::now());
            } else {
                fehler_in_folge = fehler_in_folge.saturating_add(1);
                termin = Instant::now()
                    + rueckoff(self.konfig.rueckoff_start, eintrag.takt, fehler_in_folge);
            }
        }
    }

    /// Startet je Eintrag eine Schleife. Ende, sobald `stopp` auf `true` wechselt.
    pub fn starten(
        self: &Arc<Self>,
        eintraege: Vec<Planeintrag>,
        stopp: watch::Receiver<bool>,
    ) -> JoinSet<()> {
        let mut set = JoinSet::new();
        for eintrag in eintraege {
            self.anmelden(Arc::clone(&eintrag.abrufer));
            set.spawn(Arc::clone(self).schleife(eintrag, stopp.clone()));
        }
        set
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rueckoff_verdoppelt_bis_takt() {
        let s = Duration::from_secs(60);
        let t = Duration::from_secs(3600);
        assert_eq!(rueckoff(s, t, 1), s);
        assert_eq!(rueckoff(s, t, 2), 2 * s);
        assert_eq!(rueckoff(s, t, 4), 8 * s);
        assert_eq!(rueckoff(s, t, 7), t);
        assert_eq!(rueckoff(s, t, 200), t);
    }
}
