//! Protokoll nach stderr im Format, das der logsink-Weiterleiter liest.
//!
//! Unter systemd (`JOURNAL_STREAM` gesetzt) bekommt jede Zeile das
//! sd-daemon-Präfix `<N>` mit der syslog-Priorität; journald legt sie als
//! `PRIORITY` ab, und der Weiterleiter (`svc_logsink_forward`) schickt Warnungen
//! und Fehler (Priorität ≤ 4) mit `SYSLOG_IDENTIFIER=quellwerk` an logsink.
//! Ohne journald steht eine Zeitangabe davor. Zeilenumbrüche in Meldungen
//! werden maskiert, damit eine Meldung eine Journalzeile bleibt.
//!
//! Stufe aus `QUELLWERK_LOG` (`error`, `warn`, `info`, `debug`, `trace`;
//! Standard `info`). Eigener kleiner Subscriber statt tracing-subscriber.

use std::fmt::Write as _;
use std::io::Write as _;
use std::sync::atomic::{AtomicU64, Ordering};

use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;
use tracing::field::{Field, Visit};
use tracing::span::{Attributes, Id, Record};
use tracing::{Event, Level, Metadata, Subscriber};

/// syslog-Priorität einer Stufe (sd-daemon(3)).
pub fn prioritaet(stufe: &Level) -> u8 {
    match *stufe {
        Level::ERROR => 3,
        Level::WARN => 4,
        Level::INFO => 6,
        _ => 7,
    }
}

/// Stufe aus dem Text von `QUELLWERK_LOG`.
pub fn stufe_aus(text: Option<&str>) -> Result<Level, String> {
    match text.map(|t| t.trim().to_ascii_lowercase()).as_deref() {
        None | Some("") | Some("info") => Ok(Level::INFO),
        Some("error") => Ok(Level::ERROR),
        Some("warn") => Ok(Level::WARN),
        Some("debug") => Ok(Level::DEBUG),
        Some("trace") => Ok(Level::TRACE),
        Some(t) => Err(format!("QUELLWERK_LOG: unbekannte Stufe {t:?}")),
    }
}

/// Maskiert Zeilenumbrüche und andere Steuerzeichen.
fn maskieren(ziel: &mut String, text: &str) {
    for c in text.chars() {
        match c {
            '\n' => ziel.push_str("\\n"),
            '\r' => ziel.push_str("\\r"),
            '\t' => ziel.push(' '),
            c if c.is_control() => {
                let _ = write!(ziel, "\\u{{{:x}}}", c as u32);
            }
            c => ziel.push(c),
        }
    }
}

struct Felder {
    meldung: String,
    rest: String,
}

impl Visit for Felder {
    fn record_str(&mut self, field: &Field, value: &str) {
        if field.name() == "message" {
            maskieren(&mut self.meldung, value);
        } else {
            let _ = write!(self.rest, " {}=", field.name());
            maskieren(&mut self.rest, value);
        }
    }

    fn record_debug(&mut self, field: &Field, value: &dyn std::fmt::Debug) {
        self.record_str(field, &format!("{value:?}"));
    }
}

/// Formatiert eine Zeile (ohne Zeilenende).
pub fn zeile(stufe: &Level, ziel: &str, journal: bool, event: &Event<'_>) -> String {
    let mut f = Felder {
        meldung: String::new(),
        rest: String::new(),
    };
    event.record(&mut f);
    let mut z = String::with_capacity(f.meldung.len() + f.rest.len() + 48);
    if journal {
        let _ = write!(z, "<{}>", prioritaet(stufe));
    } else {
        let jetzt = OffsetDateTime::now_utc()
            .format(&Rfc3339)
            .unwrap_or_default();
        let _ = write!(z, "{jetzt} {stufe:>5} ");
    }
    let _ = write!(z, "{ziel}: {}{}", f.meldung, f.rest);
    z
}

/// Subscriber: filtert nach Stufe, ignoriert Spans.
pub struct Protokoll {
    stufe: Level,
    journal: bool,
    naechste: AtomicU64,
}

impl Protokoll {
    pub fn neu(stufe: Level, journal: bool) -> Self {
        Self {
            stufe,
            journal,
            naechste: AtomicU64::new(1),
        }
    }
}

impl Subscriber for Protokoll {
    fn enabled(&self, metadata: &Metadata<'_>) -> bool {
        *metadata.level() <= self.stufe
    }

    fn max_level_hint(&self) -> Option<tracing::level_filters::LevelFilter> {
        Some(self.stufe.into())
    }

    fn new_span(&self, _: &Attributes<'_>) -> Id {
        Id::from_u64(self.naechste.fetch_add(1, Ordering::Relaxed))
    }

    fn record(&self, _: &Id, _: &Record<'_>) {}

    fn record_follows_from(&self, _: &Id, _: &Id) {}

    fn event(&self, event: &Event<'_>) {
        let m = event.metadata();
        let mut z = zeile(m.level(), m.target(), self.journal, event);
        z.push('\n');
        let _ = std::io::stderr().lock().write_all(z.as_bytes());
    }

    fn enter(&self, _: &Id) {}

    fn exit(&self, _: &Id) {}
}

/// Richtet das Protokoll ein; Fehler bei unbekannter Stufe.
pub fn einrichten() -> Result<(), String> {
    let stufe = stufe_aus(std::env::var("QUELLWERK_LOG").ok().as_deref())?;
    let journal = std::env::var_os("JOURNAL_STREAM").is_some();
    tracing::subscriber::set_global_default(Protokoll::neu(stufe, journal))
        .map_err(|e| format!("Protokoll: {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Mutex};

    /// Fängt formatierte Zeilen ab.
    struct Fang(Arc<Mutex<Vec<String>>>, Protokoll);

    impl Subscriber for Fang {
        fn enabled(&self, m: &Metadata<'_>) -> bool {
            self.1.enabled(m)
        }
        fn new_span(&self, a: &Attributes<'_>) -> Id {
            self.1.new_span(a)
        }
        fn record(&self, _: &Id, _: &Record<'_>) {}
        fn record_follows_from(&self, _: &Id, _: &Id) {}
        fn event(&self, e: &Event<'_>) {
            let m = e.metadata();
            self.0.lock().unwrap().push(zeile(m.level(), "t", true, e));
        }
        fn enter(&self, _: &Id) {}
        fn exit(&self, _: &Id) {}
    }

    #[test]
    fn prioritaet_und_eine_zeile_je_meldung() {
        let zeilen = Arc::new(Mutex::new(Vec::new()));
        let fang = Fang(Arc::clone(&zeilen), Protokoll::neu(Level::INFO, true));
        tracing::subscriber::with_default(fang, || {
            tracing::error!(quelle = "a\nb", "kaputt\nzweite Zeile");
            tracing::warn!("warnung");
            tracing::info!("info");
            tracing::debug!("unterdrückt");
        });
        let z = zeilen.lock().unwrap();
        assert_eq!(
            *z,
            [
                "<3>t: kaputt\\nzweite Zeile quelle=a\\nb",
                "<4>t: warnung",
                "<6>t: info",
            ]
        );
        assert!(z.iter().all(|l| !l.contains('\n')));
    }

    #[test]
    fn stufe_aus_umgebung() {
        assert_eq!(stufe_aus(None).unwrap(), Level::INFO);
        assert_eq!(stufe_aus(Some("DEBUG")).unwrap(), Level::DEBUG);
        assert!(stufe_aus(Some("laut")).is_err());
    }
}
