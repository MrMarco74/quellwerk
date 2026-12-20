//! Cursor zum Blättern in `/aenderungen`, `/liste` und `/suche`.
//!
//! Der Cursor ist für Konsumenten undurchsichtig: Hex-kodierter Text mit
//! Kennbuchstabe, Zeitstempeln in Mikrosekunden (Auflösung von PostgreSQL)
//! und Schlüssel. Er hält die letzte Zeile einer Seite fest; die nächste
//! Seite beginnt strikt danach.

use speicher::ZeitreiheCursor;
use time::OffsetDateTime;

/// Längster zulässiger Cursor (Hex), schützt vor übergroßen Anfragen.
const CURSOR_MAX: usize = 2048;

/// Letzte Zeile einer Seite von `/aenderungen`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AenderungCursor {
    pub abgerufen_von: OffsetDateTime,
    pub schluessel: String,
}

impl AenderungCursor {
    pub fn kodieren(&self) -> String {
        hex(&format!(
            "a|{}|{}",
            mikros(self.abgerufen_von),
            self.schluessel
        ))
    }

    pub fn lesen(text: &str) -> Option<Self> {
        let roh = unhex(text)?;
        let rest = roh.strip_prefix("a|")?;
        let (t, schluessel) = rest.split_once('|')?;
        Some(Self {
            abgerufen_von: aus_mikros(t)?,
            schluessel: schluessel.to_owned(),
        })
    }
}

pub fn zeitreihe_kodieren(c: &ZeitreiheCursor) -> String {
    // Schlüssel zuletzt, er darf `|` enthalten.
    hex(&format!(
        "z|{}|{}|{}",
        mikros(c.quellzeit),
        mikros(c.abgerufen_von),
        c.schluessel
    ))
}

pub fn zeitreihe_lesen(text: &str) -> Option<ZeitreiheCursor> {
    let roh = unhex(text)?;
    let rest = roh.strip_prefix("z|")?;
    let mut teile = rest.splitn(3, '|');
    let quellzeit = aus_mikros(teile.next()?)?;
    let abgerufen_von = aus_mikros(teile.next()?)?;
    let schluessel = teile.next()?.to_owned();
    Some(ZeitreiheCursor {
        quellzeit,
        schluessel,
        abgerufen_von,
    })
}

/// Letzter Schlüssel einer Seite von `/suche` (sortiert nach Schlüssel).
pub fn suche_kodieren(schluessel: &str) -> String {
    hex(&format!("s|{schluessel}"))
}

pub fn suche_lesen(text: &str) -> Option<String> {
    unhex(text)?.strip_prefix("s|").map(str::to_owned)
}

fn mikros(t: OffsetDateTime) -> i128 {
    t.unix_timestamp_nanos() / 1000
}

fn aus_mikros(s: &str) -> Option<OffsetDateTime> {
    let m: i128 = s.parse().ok()?;
    OffsetDateTime::from_unix_timestamp_nanos(m.checked_mul(1000)?).ok()
}

fn hex(s: &str) -> String {
    s.bytes().map(|b| format!("{b:02x}")).collect()
}

fn unhex(s: &str) -> Option<String> {
    if s.is_empty() || s.len() > CURSOR_MAX || !s.len().is_multiple_of(2) {
        return None;
    }
    let bytes: Option<Vec<u8>> = (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(s.get(i..i + 2)?, 16).ok())
        .collect();
    String::from_utf8(bytes?).ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use time::macros::datetime;

    #[test]
    fn aenderung_hin_und_zurueck() {
        let c = AenderungCursor {
            abgerufen_von: datetime!(2026-12-19 06:41:38.533211 UTC),
            schluessel: "CVE-2026-155940".into(),
        };
        assert_eq!(AenderungCursor::lesen(&c.kodieren()), Some(c));
    }

    #[test]
    fn zeitreihe_hin_und_zurueck_mit_trenner_im_schluessel() {
        let c = ZeitreiheCursor {
            quellzeit: datetime!(2025-01-02 03:04:05.000006 UTC),
            schluessel: "gruppe|titel|2025-01-02".into(),
            abgerufen_von: datetime!(2026-12-20 05:00:00 UTC),
        };
        assert_eq!(zeitreihe_lesen(&zeitreihe_kodieren(&c)), Some(c));
    }

    #[test]
    fn falsche_cursor_abgelehnt() {
        let a = AenderungCursor {
            abgerufen_von: datetime!(2026-12-19 00:00 UTC),
            schluessel: "x".into(),
        };
        // Art vertauscht, kaputtes Hex, leer, zu lang.
        assert!(zeitreihe_lesen(&a.kodieren()).is_none());
        assert!(AenderungCursor::lesen("zz").is_none());
        assert!(AenderungCursor::lesen("").is_none());
        assert!(AenderungCursor::lesen(&"61".repeat(CURSOR_MAX)).is_none());
        assert!(AenderungCursor::lesen(&hex("a|keinezahl|x")).is_none());
        assert!(suche_lesen(&a.kodieren()).is_none());
        assert!(AenderungCursor::lesen(&suche_kodieren("x")).is_none());
    }

    #[test]
    fn suche_hin_und_zurueck() {
        for s in [
            "yara/a.yar:Regel",
            "iocs/c2-iocs.txt#Gruppe | mit Trenner",
            "",
        ] {
            assert_eq!(suche_lesen(&suche_kodieren(s)).as_deref(), Some(s));
        }
    }
}
