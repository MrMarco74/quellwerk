//! Scheduler: holt jede Quelle (je Parametersatz) in ihrem Takt.
//!
//! - Erfolg: nächster Lauf `takt` nach dem Start des letzten Laufs.
//! - Fehler: Rückoff `rueckoff_start · 2^(n-1)`, höchstens `takt`. Geschrieben
//!   wird nur bei Erfolg; der letzte gute Stand bleibt also erhalten, die Frische
//!   zeigt den Fehler.
//! - Schreibvorgänge sind global begrenzt (`max_schreiben`), Abrufe über [`Limits`].
//! - Feste Uhrzeiten (`uhrzeiten_utc`, UTC): zusätzlich zum Takt fällig, sobald
//!   seit dem letzten Erfolg eine dieser Uhrzeiten verstrichen ist. Nächster
//!   Lauf = früherer Zeitpunkt aus `letzter Erfolg + takt` und der nächsten
//!   festen Uhrzeit nach dem letzten Erfolg (mit [`UHRZEIT_TOLERANZ`]). Nach
//!   einem Fehler gilt der Rückoff, höchstens bis zur nächsten festen Uhrzeit
//!   *nach jetzt* (also nie ein Hämmern auf eine schon verstrichene Uhrzeit).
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
use time::{OffsetDateTime, Time, UtcOffset};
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
    /// Feste Abrufzeiten (UTC) zusätzlich zum Takt; leer = nur Takt.
    pub uhrzeiten: Vec<Time>,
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

/// Liest eine feste Uhrzeit `HH:MM` (UTC, 00:00 bis 23:59, genau zwei
/// Ziffern je Teil).
pub fn uhrzeit_lesen(text: &str) -> Option<Time> {
    let b = text.as_bytes();
    if b.len() != 5 || b[2] != b':' {
        return None;
    }
    let zahl = |i: usize| -> Option<u8> {
        let (z, e) = (b[i], b[i + 1]);
        (z.is_ascii_digit() && e.is_ascii_digit()).then(|| (z - b'0') * 10 + (e - b'0'))
    };
    Time::from_hms(zahl(0)?, zahl(3)?, 0).ok()
}

/// Spielraum, um den der Bezugszeitpunkt bei der Suche nach der nächsten
/// festen Uhrzeit verschoben wird. Der Planer schläft auf der Monotonuhr,
/// entscheidet aber nach der Wanduhr: wacht er ein paar Millisekunden vor
/// 01:00 Wanduhr auf, soll der Lauf als "der 01:00-Lauf" gelten und nicht kurz
/// danach ein zweites Mal starten. Folge: ein Erfolg bis zu einer Minute vor
/// einer festen Uhrzeit deckt diese mit ab.
pub const UHRZEIT_TOLERANZ: Duration = Duration::from_secs(60);

/// Nächste feste Uhrzeit (UTC) echt nach `nach`; `None` bei leerer Liste.
/// Liegt die Uhrzeit heute schon zurück, gilt sie morgen (Mitternacht).
pub fn naechste_uhrzeit(nach: OffsetDateTime, uhrzeiten: &[Time]) -> Option<OffsetDateTime> {
    let nach = nach.to_offset(UtcOffset::UTC);
    uhrzeiten
        .iter()
        .map(|u| {
            let heute = nach.replace_time(*u);
            if heute > nach {
                heute
            } else {
                heute + time::Duration::DAY
            }
        })
        .min()
}

/// Nächster Termin nach einem Erfolg (Zeitpunkt des Laufbeginns): früherer
/// Zeitpunkt aus `erfolg + takt` und der nächsten festen Uhrzeit nach dem
/// Erfolg (abzüglich Toleranz, siehe [`UHRZEIT_TOLERANZ`]). Fällig ist die
/// Quelle, sobald dieser Termin erreicht ist.
pub fn termin_nach_erfolg(
    erfolg: OffsetDateTime,
    takt: Duration,
    uhrzeiten: &[Time],
) -> OffsetDateTime {
    let nach_takt =
        erfolg.saturating_add(time::Duration::try_from(takt).unwrap_or(time::Duration::MAX));
    match naechste_uhrzeit(erfolg + UHRZEIT_TOLERANZ, uhrzeiten) {
        Some(u) => u.min(nach_takt),
        None => nach_takt,
    }
}

/// Nächster Termin nach einem Fehler: Rückoff ab `jetzt`, höchstens bis zur
/// nächsten festen Uhrzeit echt nach `jetzt`. Eine schon verstrichene Uhrzeit
/// zählt nicht, so greift der Rückoff weiter.
pub fn termin_nach_fehler(
    jetzt: OffsetDateTime,
    rueckoff: Duration,
    uhrzeiten: &[Time],
) -> OffsetDateTime {
    let nach_rueckoff =
        jetzt.saturating_add(time::Duration::try_from(rueckoff).unwrap_or(time::Duration::MAX));
    match naechste_uhrzeit(jetzt + UHRZEIT_TOLERANZ, uhrzeiten) {
        Some(u) => u.min(nach_rueckoff),
        None => nach_rueckoff,
    }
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
        abrufer.nach_ablage();
        Ok(zeit)
    }

    /// Monotoner Zeitpunkt zu einer Wanduhrzeit, frühestens jetzt.
    fn instant_fuer(&self, wand: OffsetDateTime) -> Instant {
        let rest = wand - self.uhr.jetzt();
        Instant::now() + Duration::try_from(rest).unwrap_or(Duration::ZERO)
    }

    /// Erster Lauf: [`termin_nach_erfolg`] ab dem letzten Erfolg, frühestens jetzt.
    async fn erster_termin(&self, eintrag: &Planeintrag) -> Instant {
        let quelle = eintrag.abrufer.quelle_id();
        match self.ablage.letzter_erfolg(quelle).await {
            Ok(Some(t)) => {
                self.instant_fuer(termin_nach_erfolg(t, eintrag.takt, &eintrag.uhrzeiten))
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
            let start_wand = self.uhr.jetzt();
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
                let wand = termin_nach_erfolg(start_wand, eintrag.takt, &eintrag.uhrzeiten);
                let abstand = Duration::try_from(wand - start_wand).unwrap_or(Duration::ZERO);
                termin = (start + abstand).max(Instant::now());
            } else {
                fehler_in_folge = fehler_in_folge.saturating_add(1);
                let warten = rueckoff(self.konfig.rueckoff_start, eintrag.takt, fehler_in_folge);
                let jetzt = self.uhr.jetzt();
                let wand = termin_nach_fehler(jetzt, warten, &eintrag.uhrzeiten);
                termin =
                    Instant::now() + Duration::try_from(wand - jetzt).unwrap_or(Duration::ZERO);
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

    fn zeit(text: &str) -> OffsetDateTime {
        OffsetDateTime::parse(text, &time::format_description::well_known::Rfc3339).unwrap()
    }

    fn uhr(text: &str) -> Time {
        uhrzeit_lesen(text).unwrap()
    }

    const TAG: Duration = Duration::from_secs(86_400);

    #[test]
    fn uhrzeit_lesen_nur_hh_mm() {
        assert_eq!(
            uhrzeit_lesen("01:00"),
            Some(Time::from_hms(1, 0, 0).unwrap())
        );
        assert_eq!(uhrzeit_lesen("00:00"), Some(Time::MIDNIGHT));
        assert_eq!(
            uhrzeit_lesen("23:59"),
            Some(Time::from_hms(23, 59, 0).unwrap())
        );
        for falsch in [
            "1:00", "24:00", "01:60", "01:00:00", " 01:00", "01-00", "0a:00", "", "+1:00",
        ] {
            assert_eq!(uhrzeit_lesen(falsch), None, "{falsch:?}");
        }
    }

    #[test]
    fn leere_liste_ist_reiner_takt() {
        let e = zeit("2026-12-20T13:37:00Z");
        assert_eq!(
            termin_nach_erfolg(e, TAG, &[]),
            zeit("2026-12-21T13:37:00Z")
        );
        let r = Duration::from_secs(60);
        assert_eq!(termin_nach_fehler(e, r, &[]), zeit("2026-12-20T13:38:00Z"));
    }

    #[test]
    fn uhrzeit_seit_letztem_erfolg_verstrichen_ist_faellig() {
        // Erfolg Sonntag 13:00, Takt 24 h: ohne Uhrzeit erst Montag 13:00.
        let erfolg = zeit("2026-12-20T13:00:00Z");
        let termin = termin_nach_erfolg(erfolg, TAG, &[uhr("01:00")]);
        assert_eq!(termin, zeit("2026-12-21T01:00:00Z"));
        assert!(
            termin <= zeit("2026-12-21T01:00:05Z"),
            "01:00 verstrichen: fällig"
        );
    }

    #[test]
    fn uhrzeit_noch_nicht_verstrichen_ist_nicht_faellig() {
        let erfolg = zeit("2026-12-20T13:00:00Z");
        let termin = termin_nach_erfolg(erfolg, TAG, &[uhr("01:00")]);
        assert!(termin > zeit("2026-12-21T00:59:00Z"));
        // Takt früher als die Uhrzeit: der Takt gewinnt.
        let termin = termin_nach_erfolg(erfolg, Duration::from_secs(3600), &[uhr("01:00")]);
        assert_eq!(termin, zeit("2026-12-20T14:00:00Z"));
    }

    #[test]
    fn mitternacht_und_mehrere_uhrzeiten() {
        let u = [uhr("23:30"), uhr("00:15")];
        assert_eq!(
            termin_nach_erfolg(zeit("2026-12-31T23:40:00Z"), TAG, &u),
            zeit("2027-01-01T00:15:00Z")
        );
        assert_eq!(
            termin_nach_erfolg(zeit("2026-12-31T22:00:00Z"), TAG, &u),
            zeit("2026-12-31T23:30:00Z")
        );
        // Andere Zeitzone wird nach UTC gerechnet.
        let lokal = zeit("2026-12-21T00:30:00+01:00"); // = 20.12. 23:30 UTC
        assert_eq!(
            termin_nach_erfolg(lokal, TAG, &[uhr("01:00")]),
            zeit("2026-12-21T01:00:00Z")
        );
    }

    #[test]
    fn erfolg_knapp_vor_der_uhrzeit_zaehlt_als_dieser_lauf() {
        // Der Planer wacht Millisekunden vor 01:00 Wanduhr auf: kein zweiter Lauf.
        let erfolg = zeit("2026-12-21T00:59:59.900Z");
        assert_eq!(
            termin_nach_erfolg(erfolg, TAG, &[uhr("01:00")]),
            zeit("2026-12-22T00:59:59.900Z"),
            "Takt (24 h) ist früher als 01:00 am Folgetag"
        );
        // Mehr als die Toleranz vorher: die Uhrzeit gilt noch.
        let erfolg = zeit("2026-12-21T00:58:00Z");
        assert_eq!(
            termin_nach_erfolg(erfolg, TAG, &[uhr("01:00")]),
            zeit("2026-12-21T01:00:00Z")
        );
    }

    #[test]
    fn rueckoff_greift_trotz_verstrichener_uhrzeit() {
        // Letzter Erfolg vor 01:00, Lauf um 01:00 scheitert: nicht sofort
        // erneut, sondern nach Rückoff.
        let jetzt = zeit("2026-12-21T01:00:00Z");
        let r = Duration::from_secs(60);
        assert_eq!(
            termin_nach_fehler(jetzt, r, &[uhr("01:00")]),
            zeit("2026-12-21T01:01:00Z")
        );
        // Langer Rückoff endet spätestens an der nächsten festen Uhrzeit.
        let jetzt = zeit("2026-12-20T20:00:00Z");
        assert_eq!(
            termin_nach_fehler(jetzt, TAG, &[uhr("01:00")]),
            zeit("2026-12-21T01:00:00Z")
        );
    }
}
