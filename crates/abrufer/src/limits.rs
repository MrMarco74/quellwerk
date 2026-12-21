//! Limits je Anbieter und globale Obergrenze gleichzeitiger Abrufe.
//!
//! Grenzen gelten je **Anbieter**, nicht je Quelle (Entwurf §7): teilen sich zwei
//! Quellen einen Anbieter, teilen sie sich auch das Limit.
//!
//! Das Anbieterlimit ist ein Token-Bucket, bei dem jede Marke genau `fenster`
//! nach ihrer Vergabe zurückkehrt (gleitendes Fenster). Ein klassischer Bucket mit
//! stetiger Auffüllung erlaubt bis zu 2·N Anfragen in einem Fenster; Anbieter wie
//! NVD zählen aber gleitend ("50 Anfragen je 30 Sekunden"). So gilt streng: in
//! jedem halboffenen Zeitfenster der Länge `fenster` höchstens `anfragen` Abrufe.

use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tokio::time::Instant;

/// Grenzen eines Anbieters.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AnbieterKonfig {
    /// Höchstens so viele Anfragen ...
    pub anfragen: u32,
    /// ... je gleitendem Fenster dieser Länge.
    pub fenster: Duration,
    /// Höchstens so viele gleichzeitige Anfragen an diesen Anbieter.
    pub parallel: usize,
}

impl AnbieterKonfig {
    /// Vorsichtiger Standard für Anbieter ohne eigenen Eintrag.
    pub const VORSICHTIG: Self = Self {
        anfragen: 1,
        fenster: Duration::from_secs(1),
        parallel: 1,
    };
}

/// Laufzeitzustand eines Anbieterlimits.
#[derive(Debug)]
pub struct Anbieterlimit {
    name: String,
    konfig: AnbieterKonfig,
    /// Vergabezeitpunkte der Marken im aktuellen Fenster, älteste vorn.
    vergeben: Mutex<VecDeque<Instant>>,
    parallel: Arc<Semaphore>,
    /// Nach einem vorübergehenden Fehler (429, 5xx, Netz) keine Marke vor
    /// diesem Zeitpunkt, für alle Anfragen des Anbieters.
    pause_bis: Mutex<Option<Instant>>,
}

impl Anbieterlimit {
    fn neu(name: &str, konfig: AnbieterKonfig) -> Self {
        let konfig = AnbieterKonfig {
            anfragen: konfig.anfragen.max(1),
            parallel: konfig.parallel.max(1),
            ..konfig
        };
        Self {
            name: name.to_owned(),
            konfig,
            vergeben: Mutex::new(VecDeque::with_capacity(konfig.anfragen as usize)),
            parallel: Arc::new(Semaphore::new(konfig.parallel)),
            pause_bis: Mutex::new(None),
        }
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    pub fn konfig(&self) -> AnbieterKonfig {
        self.konfig
    }

    fn mit_marken<T>(&self, f: impl FnOnce(&mut VecDeque<Instant>) -> T) -> T {
        let mut marken = self.vergeben.lock().unwrap_or_else(PoisonError::into_inner);
        f(&mut marken)
    }

    fn abgelaufene_entfernen(&self, marken: &mut VecDeque<Instant>, jetzt: Instant) {
        while marken
            .front()
            .is_some_and(|t| *t + self.konfig.fenster <= jetzt)
        {
            marken.pop_front();
        }
    }

    /// Hält alle Anfragen an diesen Anbieter bis `jetzt + dauer` zurück (eine
    /// laufende Pause wird nur verlängert, nie verkürzt). Sonst feuern bei 429
    /// die übrigen Seiten eines Laufs weiter im Takt und verbrauchen ihre
    /// Wiederholungen, während eine Seite wartet.
    pub fn pausieren(&self, jetzt: Instant, dauer: Duration) {
        let bis = jetzt + dauer;
        let mut p = self
            .pause_bis
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if p.is_none_or(|alt| alt < bis) {
            *p = Some(bis);
        }
    }

    fn pause_ende(&self, jetzt: Instant) -> Option<Instant> {
        let p = *self
            .pause_bis
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        p.filter(|bis| *bis > jetzt)
    }

    /// Frühester Zeitpunkt, zu dem eine Marke frei ist (verbraucht keine).
    /// Grundlage für `fruehestens` beim Intake (S1-M3).
    pub fn naechster_slot(&self, jetzt: Instant) -> Instant {
        let slot = self.mit_marken(|m| {
            self.abgelaufene_entfernen(m, jetzt);
            if m.len() < self.konfig.anfragen as usize {
                jetzt
            } else {
                // Voll: die älteste Marke kehrt als erste zurück.
                m.front().map_or(jetzt, |t| *t + self.konfig.fenster)
            }
        });
        self.pause_ende(jetzt).map_or(slot, |p| p.max(slot))
    }

    /// Mittlerer Abstand der Marken im Dauerbetrieb (`fenster / anfragen`).
    pub fn slotabstand(&self) -> Duration {
        self.konfig.fenster / self.konfig.anfragen
    }

    /// Schätzung des frühesten Abrufs nach `vorgaenger` Abrufen, die vorher
    /// drankommen: nächster freier Slot plus `vorgaenger` mal Slotabstand.
    /// Annahme: jeder Vorgänger braucht eine Anfrage; Seitenzahl und Dauer der
    /// Vorgänger sowie andere Quellen desselben Anbieters fließen nicht ein.
    pub fn slot_nach(&self, jetzt: Instant, vorgaenger: usize) -> Instant {
        let n = u32::try_from(vorgaenger).unwrap_or(u32::MAX);
        self.naechster_slot(jetzt) + self.slotabstand().saturating_mul(n)
    }

    /// Nimmt eine Marke, falls frei.
    fn versuchen(&self, jetzt: Instant) -> bool {
        if self.pause_ende(jetzt).is_some() {
            return false;
        }
        self.mit_marken(|m| {
            self.abgelaufene_entfernen(m, jetzt);
            if m.len() < self.konfig.anfragen as usize {
                m.push_back(jetzt);
                true
            } else {
                false
            }
        })
    }
}

/// Erlaubnis für genau eine Anfrage. Hält einen globalen und einen
/// Anbieter-Platz, bis sie fallen gelassen wird.
#[derive(Debug)]
pub struct Erlaubnis {
    _global: OwnedSemaphorePermit,
    _anbieter: OwnedSemaphorePermit,
}

/// Alle Limits eines Dienstes.
#[derive(Debug)]
pub struct Limits {
    global: Arc<Semaphore>,
    konfig: HashMap<String, AnbieterKonfig>,
    standard: AnbieterKonfig,
    anbieter: Mutex<HashMap<String, Arc<Anbieterlimit>>>,
}

impl Limits {
    /// `max_abrufe`: globale Obergrenze gleichzeitiger Abrufe (alle Anbieter).
    pub fn neu(
        max_abrufe: usize,
        anbieter: HashMap<String, AnbieterKonfig>,
        standard: AnbieterKonfig,
    ) -> Self {
        Self {
            global: Arc::new(Semaphore::new(max_abrufe.max(1))),
            konfig: anbieter,
            standard,
            anbieter: Mutex::new(HashMap::new()),
        }
    }

    /// Limit des Anbieters `name` (gemeinsam für alle seine Quellen).
    pub fn anbieter(&self, name: &str) -> Arc<Anbieterlimit> {
        let mut alle = self.anbieter.lock().unwrap_or_else(PoisonError::into_inner);
        alle.entry(name.to_owned())
            .or_insert_with(|| {
                let konfig = self.konfig.get(name).copied().unwrap_or_else(|| {
                    tracing::warn!(anbieter = name, "kein Limit konfiguriert, nutze Standard");
                    self.standard
                });
                Arc::new(Anbieterlimit::neu(name, konfig))
            })
            .clone()
    }

    /// Frühester Zeitpunkt für die nächste Anfrage an `anbieter`, wenn
    /// `vorgaenger` Abrufe vorher drankommen (Schätzung, siehe
    /// [`Anbieterlimit::slot_nach`]).
    pub fn fruehestens(&self, anbieter: &str, vorgaenger: usize) -> Instant {
        self.anbieter(anbieter)
            .slot_nach(Instant::now(), vorgaenger)
    }

    /// Wartet, bis eine Anfrage an `anbieter` erlaubt ist.
    ///
    /// Reihenfolge: Anbieter-Platz, dann Warten auf eine freie Marke **ohne**
    /// globalen Platz (sonst blockiert z. B. ein 30-Minuten-Limit die anderen
    /// Quellen), dann globaler Platz, dann Marke nehmen. Ist die Marke inzwischen
    /// vergeben, wird der globale Platz zurückgegeben und erneut gewartet. Die
    /// Marke wird erst unmittelbar vor der Anfrage gestempelt.
    pub async fn erlaubnis(&self, anbieter: &Anbieterlimit) -> Erlaubnis {
        let anbieter_platz = Arc::clone(&anbieter.parallel)
            .acquire_owned()
            .await
            .expect("Anbieter-Semaphore wird nie geschlossen");
        loop {
            let frei_ab = anbieter.naechster_slot(Instant::now());
            if frei_ab > Instant::now() {
                tokio::time::sleep_until(frei_ab).await;
            }
            let global = Arc::clone(&self.global)
                .acquire_owned()
                .await
                .expect("globale Semaphore wird nie geschlossen");
            if anbieter.versuchen(Instant::now()) {
                return Erlaubnis {
                    _global: global,
                    _anbieter: anbieter_platz,
                };
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test(start_paused = true)]
    async fn marke_kehrt_nach_fenster_zurueck() {
        let l = Anbieterlimit::neu(
            "x",
            AnbieterKonfig {
                anfragen: 2,
                fenster: Duration::from_secs(10),
                parallel: 1,
            },
        );
        let t0 = Instant::now();
        assert!(l.versuchen(t0));
        assert!(l.versuchen(t0 + Duration::from_secs(3)));
        assert!(!l.versuchen(t0 + Duration::from_secs(9)));
        assert_eq!(
            l.naechster_slot(t0 + Duration::from_secs(9)),
            t0 + Duration::from_secs(10)
        );
        assert!(l.versuchen(t0 + Duration::from_secs(10)));
        assert!(!l.versuchen(t0 + Duration::from_secs(12)));
        assert!(l.versuchen(t0 + Duration::from_secs(13)));
    }

    #[tokio::test(start_paused = true)]
    async fn slot_nach_vorgaengern() {
        let l = Anbieterlimit::neu(
            "x",
            AnbieterKonfig {
                anfragen: 2,
                fenster: Duration::from_secs(10),
                parallel: 1,
            },
        );
        let t0 = Instant::now();
        assert_eq!(l.slot_nach(t0, 0), t0);
        assert_eq!(l.slot_nach(t0, 3), t0 + Duration::from_secs(15));
        assert!(l.versuchen(t0));
        assert!(l.versuchen(t0));
        assert_eq!(l.slot_nach(t0, 1), t0 + Duration::from_secs(15));
        assert_eq!(
            l.slot_nach(t0, usize::MAX),
            t0 + Duration::from_secs(10) + Duration::from_secs(5) * u32::MAX
        );
    }
}
