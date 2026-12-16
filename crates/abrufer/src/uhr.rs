//! Uhren: Wanduhr für Zeitstempel (Abrufzeit, Frische, Aufbewahrung).
//!
//! Wartezeiten und Limits laufen über `tokio::time::Instant`; in Tests wird diese
//! Uhr mit `tokio::time::pause` angehalten. [`Simuhr`] leitet die Wanduhr davon
//! ab, sodass beide Uhren im Test gemeinsam vorlaufen.

use time::OffsetDateTime;
use tokio::time::Instant;

/// Quelle der Wanduhrzeit.
pub trait Uhr: Send + Sync {
    fn jetzt(&self) -> OffsetDateTime;
}

/// Echte Systemzeit (UTC).
#[derive(Debug, Clone, Copy, Default)]
pub struct Systemuhr;

impl Uhr for Systemuhr {
    fn jetzt(&self) -> OffsetDateTime {
        OffsetDateTime::now_utc()
    }
}

/// Simulierte Wanduhr: `basis` plus die seit dem Anlegen vergangene Tokio-Zeit.
/// Mit angehaltener Tokio-Uhr vollständig deterministisch.
#[derive(Debug, Clone, Copy)]
pub struct Simuhr {
    basis: OffsetDateTime,
    start: Instant,
}

impl Simuhr {
    /// Muss innerhalb einer Tokio-Laufzeit angelegt werden.
    pub fn neu(basis: OffsetDateTime) -> Self {
        Self {
            basis,
            start: Instant::now(),
        }
    }
}

impl Uhr for Simuhr {
    fn jetzt(&self) -> OffsetDateTime {
        self.basis + self.start.elapsed()
    }
}
