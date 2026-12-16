//! Zeitangaben der Quellen, tolerant gelesen.
//!
//! Die Quellen schreiben Zeiten unterschiedlich: RFC 3339 mit `Z` oder Versatz
//! (CVE.org, VulnCheck), ohne Versatz (NVD, gemeint ist UTC) oder nur als Datum
//! (CISA KEV), RansomLook mit Leerzeichen statt `T`. Ohne Versatz gilt UTC, ein
//! reines Datum gilt ab 00:00 UTC.

use time::format_description::well_known::Rfc3339;
use time::macros::format_description;
use time::{Date, OffsetDateTime, PrimitiveDateTime};

use crate::{Ergebnis, format};

/// Liest einen Zeitpunkt in einem der bekannten Formate.
pub fn zeitpunkt(text: &str) -> Ergebnis<OffsetDateTime> {
    let t = text.trim();
    if let Ok(z) = OffsetDateTime::parse(t, &Rfc3339) {
        return Ok(z);
    }
    let ohne_versatz = format_description!(
        version = 2,
        "[year]-[month]-[day]T[hour]:[minute]:[second][optional [.[subsecond]]]"
    );
    if let Ok(z) = PrimitiveDateTime::parse(t, ohne_versatz) {
        return Ok(z.assume_utc());
    }
    let mit_leerzeichen = format_description!(
        version = 2,
        "[year]-[month]-[day] [hour]:[minute]:[second][optional [.[subsecond]]]"
    );
    if let Ok(z) = PrimitiveDateTime::parse(t, mit_leerzeichen) {
        return Ok(z.assume_utc());
    }
    let datum = format_description!(version = 2, "[year]-[month]-[day]");
    if let Ok(d) = Date::parse(t, datum) {
        return Ok(d.midnight().assume_utc());
    }
    Err(format(format!("unbekanntes Zeitformat: '{t}'")))
}

/// Liest ein Datum `JJJJ-MM-TT`.
pub fn datum(text: &str) -> Ergebnis<Date> {
    Date::parse(
        text.trim(),
        format_description!(version = 2, "[year]-[month]-[day]"),
    )
    .map_err(|_| format(format!("kein Datum JJJJ-MM-TT: '{text}'")))
}

#[cfg(test)]
mod tests {
    use super::*;
    use time::macros::datetime;

    #[test]
    fn bekannte_formate() {
        let faelle = [
            (
                "2024-04-12T07:20:00.707Z",
                datetime!(2024-04-12 07:20:00.707 UTC),
            ),
            (
                "2026-12-11T20:18:40.5654Z",
                datetime!(2026-12-11 20:18:40.5654 UTC),
            ),
            (
                "2024-04-12T09:20:00+02:00",
                datetime!(2024-04-12 07:20:00 UTC),
            ),
            (
                "2025-01-01T00:15:07.193",
                datetime!(2025-01-01 00:15:07.193 UTC),
            ),
            ("2025-01-01T00:15:07", datetime!(2025-01-01 00:15:07 UTC)),
            (
                "2026-12-14 07:13:59.665317",
                datetime!(2026-12-14 07:13:59.665317 UTC),
            ),
            ("2026-12-14 07:13:59", datetime!(2026-12-14 07:13:59 UTC)),
            ("2024-01-15", datetime!(2024-01-15 00:00 UTC)),
            (" 2024-01-15 ", datetime!(2024-01-15 00:00 UTC)),
        ];
        for (text, erwartet) in faelle {
            assert_eq!(zeitpunkt(text).unwrap(), erwartet, "{text}");
        }
    }

    #[test]
    fn unbekannte_formate_sind_fehler() {
        for text in [
            "",
            "gestern",
            "15.01.2024",
            "2024-13-01",
            "2024-01-15T25:00:00",
        ] {
            assert!(zeitpunkt(text).is_err(), "{text}");
        }
    }
}
