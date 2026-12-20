//! Intake auf Anforderung mit Zusammenlegung (Entwurf §7).
//!
//! - Je Quelle und Parametersatz läuft höchstens ein Intake. Weitere
//!   Anforderungen hängen sich an und bekommen dieselbe Intake-Kennung und
//!   dasselbe Ergebnis. Läufe des Schedulers gehen durch dieselbe Zusammenlegung:
//!   eine Anforderung während eines geplanten Laufs hängt sich an ihn an und
//!   umgekehrt.
//! - Sonst kommt der Intake in die Warteschlange seiner Quelle (ein Intake je
//!   Quelle zur Zeit, Reihenfolge der Anforderung). Die Anbietergrenzen gelten
//!   auch hier; ist der Abruf erst später erlaubt, steht der früheste Zeitpunkt
//!   in `fruehestens` (bei der Anlage eine Schätzung, die die Vorgänger in der
//!   Warteschlange einrechnet; siehe [`IntakeStand::fruehestens`]).
//! - Höchstalter: ist der Bestand für Quelle und Parametersatz frisch genug,
//!   startet kein Intake.
//! - Jede Anforderung wird mit Werkzeug und Zeitpunkt protokolliert, auch
//!   abgelehnte (unbekannte Quelle, später fehlende Rechte) mit Grund.
//!
//! Die Zusammenlegung lebt im Speicher des Dienstes; Status und Protokoll stehen
//! zusätzlich über [`IntakeBuch`] in der Datenbank. Nach einem Neustart sind
//! offene Intakes dort abzubrechen (siehe `kern`).

use std::collections::HashMap;
use std::sync::{Arc, PoisonError};
use std::time::Duration;

use serde_json::Value;
use time::OffsetDateTime;
use tokio::sync::{Semaphore, watch};
use tokio::time::Instant;

use crate::{AblageFehler, AbrufFehler, Abrufer, Auftrag, Planer, Zukunft};

/// Versuche, den Endstatus eines Intakes zu schreiben.
const ENDSTATUS_VERSUCHE: u32 = 5;
/// Erste Pause zwischen den Versuchen; verdoppelt sich.
const ENDSTATUS_RUECKOFF: Duration = Duration::from_millis(100);

/// Kennung eines Intakes (aus der Datenbank).
pub type IntakeId = i64;

/// Status eines Intakes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IntakeStatus {
    Wartet,
    Laeuft,
    Fertig,
    Fehlgeschlagen,
}

impl IntakeStatus {
    pub fn als_text(self) -> &'static str {
        match self {
            Self::Wartet => "wartet",
            Self::Laeuft => "laeuft",
            Self::Fertig => "fertig",
            Self::Fehlgeschlagen => "fehlgeschlagen",
        }
    }

    pub fn aus_text(text: &str) -> Option<Self> {
        Some(match text {
            "wartet" => Self::Wartet,
            "laeuft" => Self::Laeuft,
            "fertig" => Self::Fertig,
            "fehlgeschlagen" => Self::Fehlgeschlagen,
            _ => return None,
        })
    }

    pub fn beendet(self) -> bool {
        matches!(self, Self::Fertig | Self::Fehlgeschlagen)
    }
}

/// Wer den Intake angelegt hat.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ausloeser {
    /// Anforderung eines Werkzeugs.
    Anforderung,
    /// Takt des Schedulers.
    Planer,
}

impl Ausloeser {
    pub fn als_text(self) -> &'static str {
        match self {
            Self::Anforderung => "anforderung",
            Self::Planer => "planer",
        }
    }

    pub fn aus_text(text: &str) -> Option<Self> {
        Some(match text {
            "anforderung" => Self::Anforderung,
            "planer" => Self::Planer,
            _ => return None,
        })
    }
}

/// Stand eines Intakes; alle Angehängten sehen denselben.
#[derive(Debug, Clone, PartialEq)]
pub struct IntakeStand {
    pub id: IntakeId,
    pub quelle: String,
    pub parametersatz: Value,
    pub ausloeser: Ausloeser,
    pub status: IntakeStatus,
    /// Frühester Abruf, falls später als jetzt. **Schätzung**: bei der Anlage
    /// nächster freier Slot des Anbieterlimits plus Zahl der wartenden Vorgänger
    /// in der Warteschlange der Quelle mal mittlerem Slotabstand
    /// (`fenster / anfragen`).
    /// Seitenzahl und Dauer der Vorgänger und Abrufe anderer Quellen desselben
    /// Anbieters sind nicht eingerechnet; der tatsächliche Abruf kann also
    /// später liegen. Kommt der Intake an die Reihe, wird der Wert durch den
    /// dann gültigen Slot ersetzt.
    pub fruehestens: Option<OffsetDateTime>,
    pub angelegt_am: OffsetDateTime,
    pub gestartet_am: Option<OffsetDateTime>,
    pub beendet_am: Option<OffsetDateTime>,
    /// Abrufzeit des Ergebnisses (bei `fertig`).
    pub abgerufen_am: Option<OffsetDateTime>,
    pub fehler: Option<String>,
}

/// Anforderung eines Werkzeugs.
#[derive(Debug, Clone, PartialEq)]
pub struct Anforderung {
    pub werkzeug: String,
    pub quelle: String,
    /// `{}` bei Quellen ohne Parametersatz.
    pub parametersatz: Value,
    /// Nur holen, wenn der Bestand älter ist.
    pub hoechstalter: Option<time::Duration>,
}

/// Antwort auf eine Anforderung.
#[derive(Debug, Clone, PartialEq)]
pub enum Antwort {
    /// Bestand frisch genug, kein Intake.
    FrischGenug {
        abgerufen_am: OffsetDateTime,
        alter: time::Duration,
        /// Normalisierter Parametersatz (siehe [`crate::Abrufer::parametersatz_pruefen`]).
        parametersatz: Value,
    },
    /// Neuer oder angehängter Intake.
    Intake {
        stand: IntakeStand,
        angehaengt: bool,
    },
}

/// Ergebnis einer Anforderung im Protokoll.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AnfrageErgebnis {
    Neu,
    Angehaengt,
    FrischGenug,
    /// Abgelehnt (unbekannte Quelle, später fehlende Rechte); Grund im Protokoll.
    Abgelehnt,
}

impl AnfrageErgebnis {
    pub fn als_text(self) -> &'static str {
        match self {
            Self::Neu => "neu",
            Self::Angehaengt => "angehaengt",
            Self::FrischGenug => "frisch_genug",
            Self::Abgelehnt => "abgelehnt",
        }
    }
}

/// Protokollzeile einer Anforderung.
#[derive(Debug, Clone, PartialEq)]
pub struct Anfrageprotokoll {
    pub werkzeug: String,
    pub quelle: String,
    pub parametersatz: Value,
    pub hoechstalter: Option<time::Duration>,
    pub angefragt_am: OffsetDateTime,
    pub intake_id: Option<IntakeId>,
    pub ergebnis: AnfrageErgebnis,
    /// Grund der Ablehnung (nur bei [`AnfrageErgebnis::Abgelehnt`]).
    pub grund: Option<String>,
}

/// Dauerhafte Ablage von Intakes und Anforderungen.
pub trait IntakeBuch: Send + Sync {
    /// Legt einen Intake an (`stand.id` wird ignoriert) und liefert seine Kennung.
    ///
    /// Noch offene Einträge für Quelle und Parametersatz sind dann verwaist
    /// (Endstatus nicht geschrieben) und werden im selben Schritt als
    /// fehlgeschlagen beendet. Der Aufrufer stellt sicher, dass für den
    /// Schlüssel kein Intake mehr lebt.
    fn anlegen<'a>(&'a self, stand: &'a IntakeStand)
    -> Zukunft<'a, Result<IntakeId, AblageFehler>>;

    /// Schreibt Status, Zeiten und Fehler des Intakes `stand.id`.
    fn aktualisieren<'a>(&'a self, stand: &'a IntakeStand)
    -> Zukunft<'a, Result<(), AblageFehler>>;

    /// Stand eines Intakes (`None`, wenn unbekannt).
    fn stand(&self, id: IntakeId) -> Zukunft<'_, Result<Option<IntakeStand>, AblageFehler>>;

    /// Abrufzeit des letzten erfolgreichen Intakes für Quelle und Parametersatz.
    fn letzter_erfolg<'a>(
        &'a self,
        quelle: &'a str,
        parametersatz: &'a Value,
    ) -> Zukunft<'a, Result<Option<OffsetDateTime>, AblageFehler>>;

    /// Protokolliert eine Anforderung.
    fn anfrage<'a>(&'a self, zeile: &'a Anfrageprotokoll) -> Zukunft<'a, Result<(), AblageFehler>>;
}

/// Fehler einer Anforderung.
#[derive(Debug, thiserror::Error)]
pub enum IntakeFehler {
    #[error("unbekannte Quelle {0}")]
    UnbekannteQuelle(String),
    #[error("unbekannter Intake {0}")]
    UnbekannterIntake(IntakeId),
    /// Parametersatz von der Quelle abgelehnt (z. B. URL nicht erlaubt).
    #[error("ungültiger Parametersatz: {0}")]
    Parametersatz(String),
    /// Das Werkzeug hat schon zu viele offene Intakes für die Quelle.
    #[error("zu viele offene Intakes für die Quelle (höchstens {0} je Werkzeug)")]
    ZuVieleOffen(usize),
    /// Kontingent der Quelle erschöpft (Anbieterlimit oder eigenes); eine
    /// neue Anforderung würde zu lange warten.
    #[error("Kontingent der Quelle erschöpft: {0}")]
    Kontingent(String),
    #[error("Intake-Ablage: {0}")]
    Buch(AblageFehler),
}

/// Ein offener (wartender oder laufender) Intake.
pub(crate) struct Offen {
    parametersatz: Value,
    /// Werkzeug, das den Intake angelegt hat (`None` beim Planer).
    urheber: Option<String>,
    stand: watch::Sender<IntakeStand>,
}

/// Zustand der Zusammenlegung im Planer.
#[derive(Default)]
pub(crate) struct Zusammenlegung {
    /// Offene Intakes je Quelle. Ein asynchrones Schloss, weil Nachsehen,
    /// Anlegen in der Datenbank und Eintragen ein Schritt sein müssen.
    pub(crate) offen: tokio::sync::Mutex<HashMap<String, Vec<Arc<Offen>>>>,
    /// Empfänger je offenem Intake, zum Warten und Abfragen.
    pub(crate) laufend: std::sync::Mutex<HashMap<IntakeId, watch::Receiver<IntakeStand>>>,
    /// Warteschlange je Quelle (faire Semaphore mit einem Platz).
    pub(crate) warteschlangen: std::sync::Mutex<HashMap<String, Arc<Semaphore>>>,
    /// Bekannte Abrufer je Quelle.
    pub(crate) abrufer: std::sync::Mutex<HashMap<String, Arc<dyn Abrufer>>>,
}

fn sperren<T>(m: &std::sync::Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

impl Planer {
    /// Meldet einen Abrufer für Anforderungen an (geplante melden sich selbst an).
    pub fn anmelden(&self, abrufer: Arc<dyn Abrufer>) {
        sperren(&self.intakes.abrufer).insert(abrufer.quelle_id().to_owned(), abrufer);
    }

    fn abrufer_zu(&self, quelle: &str) -> Option<Arc<dyn Abrufer>> {
        sperren(&self.intakes.abrufer).get(quelle).cloned()
    }

    /// Braucht ein Intake auf `quelle` das Recht `intake_web`?
    /// ([`Abrufer::braucht_web_recht`]; unbekannte Quellen: nein.)
    pub fn braucht_web_recht(&self, quelle: &str) -> bool {
        self.abrufer_zu(quelle)
            .is_some_and(|a| a.braucht_web_recht())
    }

    /// Parametersatz einer abgelehnten Anforderung, wie er ins Protokoll darf
    /// ([`Abrufer::parametersatz_fuer_protokoll`]).
    pub fn parametersatz_abgelehnt(&self, quelle: &str, parametersatz: &Value) -> Value {
        match self.abrufer_zu(quelle) {
            Some(a) => a.parametersatz_fuer_protokoll(parametersatz, true),
            None => parametersatz.clone(),
        }
    }

    /// Parametersatz eines Intakes für die Anzeige an beliebige Leser
    /// (`GET /v1/intake/{id}`): wie im Protokoll, also ohne das, was die
    /// Quelle dort weglässt (z. B. die Abfrage einer URL mit Zugangsdaten).
    pub fn parametersatz_anzeige(&self, quelle: &str, parametersatz: &Value) -> Value {
        match self.abrufer_zu(quelle) {
            Some(a) => a.parametersatz_fuer_protokoll(parametersatz, false),
            None => parametersatz.clone(),
        }
    }

    fn warteschlange(&self, quelle: &str) -> Arc<Semaphore> {
        Arc::clone(
            sperren(&self.intakes.warteschlangen)
                .entry(quelle.to_owned())
                .or_insert_with(|| Arc::new(Semaphore::new(1))),
        )
    }

    /// Wanduhrzeit zu einem Tokio-Zeitpunkt; `None`, wenn nicht in der Zukunft.
    fn wandzeit(&self, slot: Instant) -> Option<OffsetDateTime> {
        let rest = slot.saturating_duration_since(Instant::now());
        (!rest.is_zero()).then(|| self.uhr.jetzt() + rest)
    }

    /// Anforderung eines Werkzeugs: Höchstalter prüfen, sonst Intake anlegen
    /// oder an den offenen anhängen. Jede Anforderung wird protokolliert.
    pub async fn anfordern(
        self: &Arc<Self>,
        anforderung: &Anforderung,
    ) -> Result<Antwort, IntakeFehler> {
        let quelle = anforderung.quelle.as_str();
        let jetzt = self.uhr.jetzt();
        let protokoll = |intake_id, ergebnis, grund: Option<&IntakeFehler>| Anfrageprotokoll {
            werkzeug: anforderung.werkzeug.clone(),
            quelle: quelle.to_owned(),
            parametersatz: self.parametersatz_abgelehnt(quelle, &anforderung.parametersatz),
            hoechstalter: anforderung.hoechstalter,
            angefragt_am: jetzt,
            intake_id,
            ergebnis,
            grund: grund.map(ToString::to_string),
        };
        let Some(abrufer) = self.abrufer_zu(quelle) else {
            let fehler = IntakeFehler::UnbekannteQuelle(quelle.to_owned());
            tracing::warn!(werkzeug = %anforderung.werkzeug, quelle, "Anforderung für unbekannte Quelle abgelehnt");
            // Die Ablehnung gilt auch, wenn das Protokoll nicht geschrieben wird.
            if let Err(e) = self
                .buch
                .anfrage(&protokoll(None, AnfrageErgebnis::Abgelehnt, Some(&fehler)))
                .await
            {
                tracing::warn!(werkzeug = %anforderung.werkzeug, quelle, fehler = %e, "abgelehnte Anforderung nicht protokolliert");
            }
            return Err(fehler);
        };

        // Normalisierter Parametersatz: Schlüssel für Höchstalter,
        // Zusammenlegung und Protokoll.
        let parametersatz = match abrufer.parametersatz_pruefen(&anforderung.parametersatz) {
            Ok(p) => p,
            Err(e) => {
                let fehler = IntakeFehler::Parametersatz(match e {
                    AbrufFehler::Parametersatz(t) => t,
                    andere => andere.to_string(),
                });
                tracing::warn!(werkzeug = %anforderung.werkzeug, quelle, fehler = %fehler, "Anforderung abgelehnt");
                if let Err(e) = self
                    .buch
                    .anfrage(&protokoll(None, AnfrageErgebnis::Abgelehnt, Some(&fehler)))
                    .await
                {
                    tracing::warn!(werkzeug = %anforderung.werkzeug, quelle, fehler = %e, "abgelehnte Anforderung nicht protokolliert");
                }
                return Err(fehler);
            }
        };
        let fuer_protokoll = abrufer.parametersatz_fuer_protokoll(&parametersatz, false);
        let protokoll = |intake_id, ergebnis, grund: Option<&IntakeFehler>| Anfrageprotokoll {
            parametersatz: fuer_protokoll.clone(),
            ..protokoll(intake_id, ergebnis, grund)
        };

        if let Some(hoechstalter) = anforderung
            .hoechstalter
            .or_else(|| abrufer.standard_hoechstalter())
        {
            let letzter = self
                .buch
                .letzter_erfolg(quelle, &parametersatz)
                .await
                .map_err(IntakeFehler::Buch)?;
            if let Some(abgerufen_am) = letzter
                && jetzt - abgerufen_am <= hoechstalter
            {
                self.buch
                    .anfrage(&protokoll(None, AnfrageErgebnis::FrischGenug, None))
                    .await
                    .map_err(IntakeFehler::Buch)?;
                tracing::info!(werkzeug = %anforderung.werkzeug, quelle, "Anforderung: Bestand frisch genug");
                return Ok(Antwort::FrischGenug {
                    abgerufen_am,
                    alter: jetzt - abgerufen_am,
                    parametersatz,
                });
            }
        }

        let (stand, angehaengt) = match self
            .zusammenlegen(
                &abrufer,
                &parametersatz,
                Ausloeser::Anforderung,
                Some(&anforderung.werkzeug),
            )
            .await
        {
            Ok(x) => x,
            Err(fehler @ (IntakeFehler::ZuVieleOffen(_) | IntakeFehler::Kontingent(_))) => {
                tracing::warn!(werkzeug = %anforderung.werkzeug, quelle, fehler = %fehler, "Anforderung abgelehnt");
                if let Err(e) = self
                    .buch
                    .anfrage(&protokoll(None, AnfrageErgebnis::Abgelehnt, Some(&fehler)))
                    .await
                {
                    tracing::warn!(werkzeug = %anforderung.werkzeug, quelle, fehler = %e, "abgelehnte Anforderung nicht protokolliert");
                }
                return Err(fehler);
            }
            Err(e) => return Err(e),
        };
        let ergebnis = if angehaengt {
            AnfrageErgebnis::Angehaengt
        } else {
            AnfrageErgebnis::Neu
        };
        self.buch
            .anfrage(&protokoll(Some(stand.id), ergebnis, None))
            .await
            .map_err(IntakeFehler::Buch)?;
        tracing::info!(
            werkzeug = %anforderung.werkzeug,
            quelle,
            intake = stand.id,
            ergebnis = ergebnis.als_text(),
            "Anforderung"
        );
        Ok(Antwort::Intake { stand, angehaengt })
    }

    /// Wartet höchstens `zeitlimit` auf das Ende des Intakes und liefert den
    /// dann aktuellen Stand (bei Zeitablauf `wartet` oder `laeuft`).
    pub async fn warten(
        &self,
        id: IntakeId,
        zeitlimit: Duration,
    ) -> Result<IntakeStand, IntakeFehler> {
        let empfaenger = sperren(&self.intakes.laufend).get(&id).cloned();
        match empfaenger {
            Some(mut rx) => {
                // Zeitablauf und geschlossener Sender liefern den letzten Stand.
                let _ = tokio::time::timeout(zeitlimit, rx.wait_for(|s| s.status.beendet())).await;
                let stand = rx.borrow().clone();
                Ok(stand)
            }
            // Beendet (oder vor einem Neustart angelegt): aus der Ablage.
            None => self
                .buch
                .stand(id)
                .await
                .map_err(IntakeFehler::Buch)?
                .ok_or(IntakeFehler::UnbekannterIntake(id)),
        }
    }

    /// Aktueller Stand eines Intakes, ohne zu warten.
    pub async fn stand(&self, id: IntakeId) -> Result<IntakeStand, IntakeFehler> {
        self.warten(id, Duration::ZERO).await
    }

    /// Hängt an den offenen Intake für Quelle und Parametersatz an oder legt
    /// einen neuen an und startet ihn. Liefert den Stand und ob angehängt wurde.
    pub(crate) async fn zusammenlegen(
        self: &Arc<Self>,
        abrufer: &Arc<dyn Abrufer>,
        parametersatz: &Value,
        ausloeser: Ausloeser,
        urheber: Option<&str>,
    ) -> Result<(IntakeStand, bool), IntakeFehler> {
        let quelle = abrufer.quelle_id();
        let mut offen = self.intakes.offen.lock().await;
        // Zusammenlegungsschlüssel: Quelle + Parametersatz (JSON-Gleichheit,
        // unabhängig von der Reihenfolge der Felder).
        if let Some(o) = offen
            .get(quelle)
            .and_then(|liste| liste.iter().find(|o| o.parametersatz == *parametersatz))
        {
            return Ok((o.stand.borrow().clone(), true));
        }
        // Obergrenze neuer offener Intakes je Werkzeug (Anhängen zählt nicht).
        if let (Some(werkzeug), Some(max)) = (urheber, abrufer.max_offen_je_werkzeug()) {
            let eigene = offen.get(quelle).map_or(0, |liste| {
                liste
                    .iter()
                    .filter(|o| o.urheber.as_deref() == Some(werkzeug))
                    .count()
            });
            if eigene >= max {
                return Err(IntakeFehler::ZuVieleOffen(max));
            }
        }
        if ausloeser == Ausloeser::Anforderung {
            abrufer
                .kontingent_pruefen()
                .map_err(IntakeFehler::Kontingent)?;
        }

        // Vorgänger in der Warteschlange der Quelle: die noch wartenden offenen
        // Intakes. Ein laufender hat seine Marke schon gestempelt; die steckt
        // bereits im nächsten freien Slot.
        let vorgaenger = offen.get(quelle).map_or(0, |liste| {
            liste
                .iter()
                .filter(|o| o.stand.borrow().status == IntakeStatus::Wartet)
                .count()
        });
        let slot = self.limits.fruehestens(abrufer.anbieter(), vorgaenger);
        if ausloeser == Ausloeser::Anforderung
            && let Some(max) = abrufer.max_wartezeit()
        {
            let warten = slot.saturating_duration_since(Instant::now());
            if warten > max {
                return Err(IntakeFehler::Kontingent(format!(
                    "nächster freier Abruf in etwa {} min",
                    warten.as_secs().div_ceil(60)
                )));
            }
        }
        let jetzt = self.uhr.jetzt();
        let mut stand = IntakeStand {
            id: 0,
            quelle: quelle.to_owned(),
            parametersatz: parametersatz.clone(),
            ausloeser,
            status: IntakeStatus::Wartet,
            fruehestens: self.wandzeit(slot),
            angelegt_am: jetzt,
            gestartet_am: None,
            beendet_am: None,
            abgerufen_am: None,
            fehler: None,
        };
        stand.id = self
            .buch
            .anlegen(&stand)
            .await
            .map_err(IntakeFehler::Buch)?;
        let (tx, rx) = watch::channel(stand.clone());
        let eintrag = Arc::new(Offen {
            parametersatz: parametersatz.clone(),
            urheber: urheber.map(str::to_owned),
            stand: tx,
        });
        offen
            .entry(quelle.to_owned())
            .or_default()
            .push(Arc::clone(&eintrag));
        sperren(&self.intakes.laufend).insert(stand.id, rx);
        drop(offen);

        tracing::info!(
            quelle,
            intake = stand.id,
            ausloeser = ausloeser.als_text(),
            "Intake angelegt"
        );
        tokio::spawn(Arc::clone(self).ausfuehren(Arc::clone(abrufer), eintrag));
        Ok((stand, false))
    }

    /// Ändert den Stand für alle Angehängten und schreibt ihn in die Ablage.
    async fn stand_setzen(&self, eintrag: &Offen, aendern: impl FnOnce(&mut IntakeStand)) {
        eintrag.stand.send_modify(aendern);
        let stand = eintrag.stand.borrow().clone();
        if let Err(e) = self.buch.aktualisieren(&stand).await {
            tracing::warn!(intake = stand.id, fehler = %e, "Intake-Status nicht geschrieben");
        }
    }

    /// Schreibt den Endstatus, bei Fehlern mit Wiederholung und Rückoff. Bleibt
    /// es beim Fehler, steht die Zeile weiter offen; die nächste Anlage für
    /// denselben Schlüssel beendet sie als verwaist ([`IntakeBuch::anlegen`]).
    async fn ende_schreiben(&self, ende: &IntakeStand) {
        let mut pause = ENDSTATUS_RUECKOFF;
        for versuch in 1..=ENDSTATUS_VERSUCHE {
            match self.buch.aktualisieren(ende).await {
                Ok(()) => return,
                Err(e) if versuch < ENDSTATUS_VERSUCHE => {
                    tracing::warn!(intake = ende.id, versuch, fehler = %e, "Intake-Ende nicht geschrieben, neuer Versuch");
                    tokio::time::sleep(pause).await;
                    pause = pause.saturating_mul(2);
                }
                Err(e) => tracing::error!(
                    intake = ende.id,
                    quelle = %ende.quelle,
                    status = ende.status.als_text(),
                    versuche = ENDSTATUS_VERSUCHE,
                    fehler = %e,
                    "Intake-Ende endgültig nicht geschrieben; Zeile bleibt offen bis zur nächsten Anlage für den Schlüssel"
                ),
            }
        }
    }

    /// Führt einen Intake aus: Warteschlange der Quelle, Anbieterlimit, Abruf,
    /// Ablage, Frische; danach Ende für alle Angehängten.
    async fn ausfuehren(self: Arc<Self>, abrufer: Arc<dyn Abrufer>, eintrag: Arc<Offen>) {
        let quelle = abrufer.quelle_id().to_owned();
        let _platz = self
            .warteschlange(&quelle)
            .acquire_owned()
            .await
            .expect("Warteschlangen-Semaphore wird nie geschlossen");

        // Erst nach Ablauf der Sperrfrist "läuft"; bis dahin nennt der Stand
        // den aktuellen frühesten Zeitpunkt.
        let slot = self
            .limits
            .anbieter(abrufer.anbieter())
            .naechster_slot(Instant::now());
        if let Some(fruehestens) = self.wandzeit(slot) {
            self.stand_setzen(&eintrag, |s| s.fruehestens = Some(fruehestens))
                .await;
            tokio::time::sleep_until(slot).await;
        }
        let start = self.uhr.jetzt();
        self.stand_setzen(&eintrag, |s| {
            s.status = IntakeStatus::Laeuft;
            s.gestartet_am = Some(start);
        })
        .await;

        let auftrag = Auftrag {
            parametersatz: eintrag.parametersatz.clone(),
        };
        let ergebnis = self.lauf(&abrufer, &auftrag).await;

        let mut ende = eintrag.stand.borrow().clone();
        match ergebnis {
            Ok(zeit) => {
                if let Err(e) = self.ablage.erfolg(&quelle, zeit).await {
                    tracing::warn!(quelle, fehler = %e, "Frische nicht geschrieben");
                }
                ende.status = IntakeStatus::Fertig;
                ende.abgerufen_am = Some(zeit);
            }
            Err(e) => {
                tracing::warn!(quelle, intake = ende.id, fehler = %e, "Abruf fehlgeschlagen");
                // Quellen auf Anforderung: ein Fehlschlag betrifft nur die eine
                // angefragte Adresse und steht im Intake; er färbt die Quelle
                // nicht rot (sonst könnte jeder Aufrufer sie rot färben).
                if !abrufer.nur_auf_anforderung() {
                    let jetzt = self.uhr.jetzt();
                    if let Err(e2) = self.ablage.fehler(&quelle, jetzt, e.to_string()).await {
                        tracing::warn!(quelle, fehler = %e2, "Frische nicht geschrieben");
                    }
                }
                ende.status = IntakeStatus::Fehlgeschlagen;
                ende.fehler = Some(e.to_string());
            }
        }
        ende.beendet_am = Some(self.uhr.jetzt());

        // Reihenfolge: Ablage, dann aus der Zusammenlegung nehmen, dann melden.
        // So kollidiert ein neuer Intake nicht mit der noch offenen Zeile, und
        // wer nach der Meldung neu anfordert, hängt sich nicht an den alten an.
        self.ende_schreiben(&ende).await;
        {
            let mut offen = self.intakes.offen.lock().await;
            if let Some(liste) = offen.get_mut(&quelle) {
                liste.retain(|o| !Arc::ptr_eq(o, &eintrag));
                if liste.is_empty() {
                    offen.remove(&quelle);
                }
            }
        }
        sperren(&self.intakes.laufend).remove(&ende.id);
        tracing::info!(
            quelle,
            intake = ende.id,
            status = ende.status.als_text(),
            "Intake beendet"
        );
        eintrag.stand.send_replace(ende);
    }

    /// Geplanter Lauf über die Zusammenlegung; wartet bis zum Ende.
    pub(crate) async fn geplant(
        self: &Arc<Self>,
        abrufer: &Arc<dyn Abrufer>,
        parametersatz: &Value,
    ) -> Result<IntakeStand, IntakeFehler> {
        let (stand, angehaengt) = self
            .zusammenlegen(abrufer, parametersatz, Ausloeser::Planer, None)
            .await?;
        if angehaengt {
            tracing::info!(
                quelle = abrufer.quelle_id(),
                intake = stand.id,
                "geplanter Lauf hängt sich an offenen Intake an"
            );
        }
        self.warten(stand.id, Duration::MAX).await
    }
}
