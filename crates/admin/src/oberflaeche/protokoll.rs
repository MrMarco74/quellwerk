//! Kleines Protokoll nach stderr für Web und TUI (Audit der Aktionen ohne
//! Klartext). Format wie beim Dienst (`kern::protokoll`), aber ohne
//! Abhängigkeit auf `kern`: unter systemd (`JOURNAL_STREAM`) mit
//! sd-daemon-Präfix `<N>`, sonst mit Zeitangabe. Stufe aus `QUELLWERK_LOG`.

use std::fmt::Write as _;
use std::io::Write as _;

use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;
use tracing::field::{Field, Visit};
use tracing::span::{Attributes, Id, Record};
use tracing::{Event, Level, Metadata, Subscriber};

fn prioritaet(stufe: &Level) -> u8 {
    match *stufe {
        Level::ERROR => 3,
        Level::WARN => 4,
        Level::INFO => 6,
        _ => 7,
    }
}

/// Stufe aus `QUELLWERK_LOG`; ohne Angabe `standard`.
pub fn stufe_aus(text: Option<&str>, standard: Level) -> Result<Level, String> {
    match text.map(|t| t.trim().to_ascii_lowercase()).as_deref() {
        None | Some("") => Ok(standard),
        Some("error") => Ok(Level::ERROR),
        Some("warn") => Ok(Level::WARN),
        Some("info") => Ok(Level::INFO),
        Some("debug") => Ok(Level::DEBUG),
        Some("trace") => Ok(Level::TRACE),
        Some(t) => Err(format!("QUELLWERK_LOG: unbekannte Stufe {t:?}")),
    }
}

struct Felder(String);

impl Visit for Felder {
    fn record_debug(&mut self, f: &Field, wert: &dyn std::fmt::Debug) {
        if f.name() == "message" {
            let _ = write!(self.0, " {wert:?}");
        } else {
            let _ = write!(self.0, " {}={wert:?}", f.name());
        }
    }

    fn record_str(&mut self, f: &Field, wert: &str) {
        if f.name() == "message" {
            let _ = write!(self.0, " {wert}");
        } else {
            let _ = write!(self.0, " {}={wert:?}", f.name());
        }
    }
}

/// Eine Protokollzeile (Zeilenumbrüche maskiert).
pub fn zeile(stufe: &Level, journal: bool, event: &Event<'_>) -> String {
    let mut f = Felder(String::new());
    event.record(&mut f);
    let text = f.0.replace('\n', "\\n");
    if journal {
        format!("<{}>{stufe}{text}", prioritaet(stufe))
    } else {
        let t = OffsetDateTime::now_utc()
            .format(&Rfc3339)
            .unwrap_or_default();
        format!("{t} {stufe}{text}")
    }
}

struct Stderr {
    stufe: Level,
    journal: bool,
}

impl Subscriber for Stderr {
    fn enabled(&self, m: &Metadata<'_>) -> bool {
        m.level() <= &self.stufe
    }
    fn new_span(&self, _: &Attributes<'_>) -> Id {
        Id::from_u64(1)
    }
    fn record(&self, _: &Id, _: &Record<'_>) {}
    fn record_follows_from(&self, _: &Id, _: &Id) {}
    fn event(&self, event: &Event<'_>) {
        let z = zeile(event.metadata().level(), self.journal, event);
        let _ = writeln!(std::io::stderr().lock(), "{z}");
    }
    fn enter(&self, _: &Id) {}
    fn exit(&self, _: &Id) {}
}

/// Richtet das Protokoll ein (Standardstufe `standard`).
pub fn einrichten(standard: Level) -> Result<(), String> {
    let stufe = stufe_aus(std::env::var("QUELLWERK_LOG").ok().as_deref(), standard)?;
    let journal = std::env::var_os("JOURNAL_STREAM").is_some();
    tracing::subscriber::set_global_default(Stderr { stufe, journal })
        .map_err(|e| format!("Protokoll: {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stufen() {
        assert_eq!(stufe_aus(None, Level::WARN), Ok(Level::WARN));
        assert_eq!(stufe_aus(Some(" Debug "), Level::INFO), Ok(Level::DEBUG));
        assert!(stufe_aus(Some("laut"), Level::INFO).is_err());
    }
}
