//! Abrufer je Quelle hinter einem gemeinsamen Trait, dazu Limits und Scheduler.
//!
//! - [`Abrufer`]: eine Quelle (Anbieter, Takt, Seiten holen, Datensätze zerlegen).
//! - [`Limits`]: Token-Bucket je Anbieter, globale Obergrenze gleichzeitiger Abrufe.
//! - [`abrufen`]: führt einen Abruf aus, Seiten parallel bis zum Anbieterlimit.
//! - [`Planer`]: holt jede Quelle in ihrem Takt, Rückoff bei Fehlern.
//! - Intake auf Anforderung ([`Planer::anfordern`]): Zusammenlegung je Quelle und
//!   Parametersatz, Warteschlange je Quelle, `fruehestens`, Höchstalter.
//! - [`fake`]: Fake-Abrufer für Tests.
//! - [`http`]: gemeinsamer HTTP-Zugang (reqwest, nur rustls), Geheimnisse.
//! - [`quellen`]: echte Abrufer (CISA KEV, VulnCheck, CVE.org, NVD).
//!
//! Limits werden ausschließlich in [`abrufen`] eingeholt, nie im Abrufer selbst.
//! Das gilt auch für Wiederholungen nach 429/5xx: jeder Versuch holt eine neue
//! Erlaubnis, sonst liefen Wiederholungen am Anbieterlimit vorbei.

pub mod fake;
pub mod http;
mod intake;
mod limits;
mod planer;
pub mod quellen;
mod uhr;

use std::collections::BTreeMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use serde_json::Value;
use time::OffsetDateTime;
use tokio::task::JoinSet;

pub use intake::{
    Anforderung, AnfrageErgebnis, Anfrageprotokoll, Antwort, Ausloeser, IntakeBuch, IntakeFehler,
    IntakeId, IntakeStand, IntakeStatus,
};
pub use limits::{AnbieterKonfig, Anbieterlimit, Erlaubnis, Limits};
pub use planer::{Ablage, AblageFehler, Planeintrag, Planer, PlanerKonfig, rueckoff};
pub use uhr::{Simuhr, Systemuhr, Uhr};

/// Geboxte Zukunft; hält den Trait objektsicher (`Arc<dyn Abrufer>`).
pub type Zukunft<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Fehler eines Abrufs.
#[derive(Debug, thiserror::Error)]
pub enum AbrufFehler {
    #[error("Abruf {url}: {grund}")]
    Abruf { url: String, grund: String },
    #[error("Zerlegen: {0}")]
    Zerlegen(String),
    #[error("Abruf-Task abgebrochen: {0}")]
    Task(String),
    /// Parametersatz, den der Abrufer nicht versteht (Konfigurations- oder
    /// Anfragefehler, nicht wiederholbar).
    #[error("ungültiger Parametersatz {0}")]
    Parametersatz(String),
    /// Vorübergehender Fehler (429, 5xx, Netz): [`abrufen`] wiederholt.
    #[error("Abruf {url}: {grund} (wiederholbar)")]
    Wiederholbar {
        url: String,
        grund: String,
        /// Wartezeit laut Anbieter (`Retry-After`), falls genannt.
        warten: Option<Duration>,
    },
}

/// Wiederholungen nach vorübergehenden Fehlern ([`AbrufFehler::Wiederholbar`]).
/// Wartezeit `basis · 2^(n-1)`, höchstens `hoechstens`; nennt der Anbieter eine
/// Wartezeit, gilt diese (ebenfalls höchstens `hoechstens`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Wiederholung {
    /// Wiederholungen nach dem ersten Versuch.
    pub versuche: u32,
    pub basis: Duration,
    pub hoechstens: Duration,
}

impl Wiederholung {
    pub const STANDARD: Self = Self {
        versuche: 4,
        basis: Duration::from_secs(5),
        hoechstens: Duration::from_secs(300),
    };
    pub const KEINE: Self = Self {
        versuche: 0,
        basis: Duration::ZERO,
        hoechstens: Duration::ZERO,
    };

    /// Wartezeit vor Wiederholung `n` (ab 1).
    pub fn warten(&self, n: u32, anbieter: Option<Duration>) -> Duration {
        anbieter
            .unwrap_or_else(|| rueckoff(self.basis, self.hoechstens, n))
            .min(self.hoechstens)
    }
}

/// Ein Abruf einer Quelle mit einem Parametersatz (`{}` bei Quellen ohne).
#[derive(Debug, Clone, PartialEq)]
pub struct Auftrag {
    pub parametersatz: Value,
}

impl Default for Auftrag {
    fn default() -> Self {
        Self {
            parametersatz: Value::Object(Default::default()),
        }
    }
}

/// Eine zu holende Seite.
#[derive(Debug, Clone, PartialEq)]
pub struct Seitenanfrage {
    pub url: String,
    /// Daten des Abrufers zur Seite (z. B. Startindex), für quellwerk opak.
    pub daten: Value,
}

/// Antwort auf eine Seitenanfrage.
#[derive(Debug, Clone)]
pub struct Seite {
    pub inhalt: Vec<u8>,
    /// Weitere Seiten, die sich erst aus dieser ergeben (z. B. NVD `totalResults`).
    pub weitere: Vec<Seitenanfrage>,
}

/// Eine gelieferte Datei, wie sie in die Rohschicht (a) kommt.
#[derive(Debug, Clone, PartialEq)]
pub struct Lieferung {
    pub url: String,
    pub parametersatz: Value,
    pub inhalt: Vec<u8>,
}

/// Ein aus einer Lieferung zerlegter Datensatz (Rohschicht (b)).
#[derive(Debug, Clone, PartialEq)]
pub struct Datensatz {
    pub schluessel: String,
    pub quellzeit: Option<OffsetDateTime>,
    pub inhalt: Value,
}

/// Abrufer einer Quelle.
pub trait Abrufer: Send + Sync {
    /// Kennung der Quelle (`quelle.id`).
    fn quelle_id(&self) -> &str;
    /// Anbieter; das Limit gilt für alle Quellen dieses Anbieters gemeinsam.
    fn anbieter(&self) -> &str;
    /// Takt, falls die Konfiguration keinen nennt.
    fn standard_takt(&self) -> Duration {
        Duration::from_secs(24 * 3600)
    }
    /// Erste Seiten eines Abrufs. Ein Parametersatz, den der Abrufer nicht
    /// versteht, ist ein Fehler (sonst zählte ein Abruf ohne Daten als Erfolg);
    /// eine leere Liste heißt "gültig, aber gerade nichts zu holen".
    fn seiten<'a>(
        &'a self,
        auftrag: &'a Auftrag,
    ) -> Zukunft<'a, Result<Vec<Seitenanfrage>, AbrufFehler>>;
    /// Holt eine Seite. Limits holt der Aufrufer ein, nicht der Abrufer.
    fn seite_holen<'a>(
        &'a self,
        anfrage: &'a Seitenanfrage,
    ) -> Zukunft<'a, Result<Seite, AbrufFehler>>;
    /// Zerlegt eine Lieferung in Datensätze mit stabilem Schlüssel.
    fn zerlegen(&self, lieferung: &Lieferung) -> Result<Vec<Datensatz>, AbrufFehler>;
    /// Wiederholungen nach vorübergehenden Fehlern.
    fn wiederholung(&self) -> Wiederholung {
        Wiederholung::KEINE
    }
    /// Parametersatz, unter dem eine Seite abgelegt wird (Herkunft). Standard:
    /// der des Auftrags. Stapelabrufe (z. B. CVE.org für alle KEV-CVEs) nennen
    /// je Seite nur ihr Element, statt die ganze Liste an jede Datei zu hängen.
    fn parametersatz_der_seite(&self, auftrag: &Auftrag, _anfrage: &Seitenanfrage) -> Value {
        auftrag.parametersatz.clone()
    }
}

/// Führt einen Abruf aus: alle Seiten, parallel soweit Anbieterlimit und globale
/// Obergrenze es erlauben. Liefert die Seiten in Anfragereihenfolge; beim ersten
/// Fehler werden die übrigen Seiten abgebrochen.
pub async fn abrufen(
    limits: &Arc<Limits>,
    abrufer: &Arc<dyn Abrufer>,
    auftrag: &Auftrag,
) -> Result<Vec<Lieferung>, AbrufFehler> {
    // Limit je Anbieter, nicht je Quelle (§7).
    let anbieter = limits.anbieter(abrufer.anbieter());

    let mut laufend: JoinSet<(usize, Seitenanfrage, Result<Seite, AbrufFehler>)> = JoinSet::new();
    let mut naechster_index = 0usize;
    let mut starten = |laufend: &mut JoinSet<_>, anfrage: Seitenanfrage| {
        let index = naechster_index;
        naechster_index += 1;
        let limits = Arc::clone(limits);
        let anbieter = Arc::clone(&anbieter);
        let abrufer = Arc::clone(abrufer);
        laufend.spawn(async move {
            let plan = abrufer.wiederholung();
            let mut versuch = 0u32;
            let seite = loop {
                // Jeder Versuch zählt gegen das Anbieterlimit.
                let erlaubnis = limits.erlaubnis(&anbieter).await;
                let seite = abrufer.seite_holen(&anfrage).await;
                drop(erlaubnis);
                match seite {
                    Err(AbrufFehler::Wiederholbar { url, grund, warten })
                        if versuch < plan.versuche =>
                    {
                        versuch += 1;
                        let pause = plan.warten(versuch, warten);
                        tracing::warn!(%url, %grund, versuch, pause_s = pause.as_secs_f64(), "Abruf wird wiederholt");
                        tokio::time::sleep(pause).await;
                    }
                    andere => break andere,
                }
            };
            (index, anfrage, seite)
        });
    };

    for anfrage in abrufer.seiten(auftrag).await? {
        starten(&mut laufend, anfrage);
    }

    let mut fertig = BTreeMap::new();
    while let Some(ergebnis) = laufend.join_next().await {
        let (index, anfrage, seite) = match ergebnis {
            Ok(t) => t,
            Err(e) => {
                laufend.abort_all();
                return Err(AbrufFehler::Task(e.to_string()));
            }
        };
        let seite = match seite {
            Ok(s) => s,
            Err(e) => {
                laufend.abort_all();
                return Err(e);
            }
        };
        for weitere in seite.weitere {
            starten(&mut laufend, weitere);
        }
        let parametersatz = abrufer.parametersatz_der_seite(auftrag, &anfrage);
        fertig.insert(
            index,
            Lieferung {
                url: anfrage.url,
                parametersatz,
                inhalt: seite.inhalt,
            },
        );
    }
    Ok(fertig.into_values().collect())
}
