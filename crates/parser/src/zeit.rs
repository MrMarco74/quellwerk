//! Zeitangaben der Quellen, tolerant gelesen.
//!
//! Die Quellen schreiben Zeiten unterschiedlich: RFC 3339 mit `Z` oder Versatz
//! (CVE.org, VulnCheck), ohne Versatz (NVD, gemeint ist UTC) oder nur als Datum
//! (CISA KEV), RansomLook mit Leerzeichen statt `T`, Broadcom teils ohne
//! Sekunden (`2019-11-14T00:00`), das BSI (CSAF `changes.csv`) mit Versatz
//! ohne Doppelpunkt (`2026-12-17T23:00:00+0000`), RSS-Feeds nach RFC 822/2822
//! (`Wed, 9 Dec 2026 10:00:00 +0100`, auch `GMT`, `Z`, US-Zonen). Ohne Versatz
//! gilt UTC, ein reines Datum gilt ab 00:00 UTC.

use time::format_description::well_known::Rfc3339;
use time::macros::format_description;
use time::{Date, Month, OffsetDateTime, PrimitiveDateTime, Time, UtcOffset};

use crate::{Ergebnis, format};

/// Liest einen Zeitpunkt in einem der bekannten Formate.
pub fn zeitpunkt(text: &str) -> Ergebnis<OffsetDateTime> {
    let t = text.trim();
    if let Ok(z) = OffsetDateTime::parse(t, &Rfc3339) {
        return Ok(z);
    }
    let versatz_ohne_doppelpunkt = format_description!(
        version = 2,
        "[year]-[month]-[day]T[hour]:[minute]:[second][optional [.[subsecond]]][offset_hour sign:mandatory][offset_minute]"
    );
    if let Ok(z) = OffsetDateTime::parse(t, versatz_ohne_doppelpunkt) {
        return Ok(z);
    }
    let ohne_versatz = format_description!(
        version = 2,
        "[year]-[month]-[day]T[hour]:[minute]:[second][optional [.[subsecond]]]"
    );
    if let Ok(z) = PrimitiveDateTime::parse(t, ohne_versatz) {
        return Ok(z.assume_utc());
    }
    let ohne_sekunden = format_description!(version = 2, "[year]-[month]-[day]T[hour]:[minute]");
    if let Ok(z) = PrimitiveDateTime::parse(t, ohne_sekunden) {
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
    if let Some(z) = rfc822(t) {
        return Ok(z);
    }
    Err(format(format!("unbekanntes Zeitformat: '{t}'")))
}

/// RFC 822/2822 wie in RSS: `[Tag,] T Mon JJJJ HH:MM[:SS] [Zone]`. Zone als
/// `+hhmm`/`-hhmm`, `GMT`/`UT`/`UTC`/`Z` oder US-Kürzel (EST … PDT); fehlt sie,
/// gilt UTC. Englische Monatsnamen, auch ausgeschrieben.
fn rfc822(text: &str) -> Option<OffsetDateTime> {
    let rest = match text.split_once(',') {
        Some((tag, r)) if tag.trim().chars().all(char::is_alphabetic) => r,
        Some(_) => return None,
        None => text,
    };
    let teile: Vec<&str> = rest.split_whitespace().collect();
    if !(4..=5).contains(&teile.len()) {
        return None;
    }
    let tag: u8 = teile[0].parse().ok()?;
    let monat = match teile[1].get(..3)?.to_ascii_lowercase().as_str() {
        "jan" => Month::January,
        "feb" => Month::February,
        "mar" => Month::March,
        "apr" => Month::April,
        "may" => Month::May,
        "jun" => Month::June,
        "jul" => Month::July,
        "aug" => Month::August,
        "sep" => Month::September,
        "oct" => Month::October,
        "nov" => Month::November,
        "dec" => Month::December,
        _ => return None,
    };
    if teile[2].len() != 4 {
        return None;
    }
    let jahr: i32 = teile[2].parse().ok()?;
    let mut uhr = teile[3].split(':');
    let mut feld = || -> Option<u8> {
        let f = uhr.next()?;
        (f.len() == 2).then(|| f.parse().ok()).flatten()
    };
    let (h, m) = (feld()?, feld()?);
    let s = match teile[3].matches(':').count() {
        1 => 0,
        2 => feld()?,
        _ => return None,
    };
    let versatz_min: i32 = match teile.get(4).copied() {
        None | Some("GMT" | "UT" | "UTC" | "Z") => 0,
        Some("EDT") => -4 * 60,
        Some("EST" | "CDT") => -5 * 60,
        Some("CST" | "MDT") => -6 * 60,
        Some("MST" | "PDT") => -7 * 60,
        Some("PST") => -8 * 60,
        Some(z) => {
            let (vz, ziffern) = match z.as_bytes().first()? {
                b'+' => (1, &z[1..]),
                b'-' => (-1, &z[1..]),
                _ => return None,
            };
            if ziffern.len() != 4 || !ziffern.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            let (hh, mm): (i32, i32) = (ziffern[..2].parse().ok()?, ziffern[2..].parse().ok()?);
            if mm > 59 {
                return None;
            }
            vz * (hh * 60 + mm)
        }
    };
    let versatz = UtcOffset::from_whole_seconds(versatz_min * 60).ok()?;
    let datum = Date::from_calendar_date(jahr, monat, tag).ok()?;
    let zeit = Time::from_hms(h, m, s).ok()?;
    Some(
        PrimitiveDateTime::new(datum, zeit)
            .assume_offset(versatz)
            .to_offset(UtcOffset::UTC),
    )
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
            ("2019-11-14T08:30", datetime!(2019-11-14 08:30 UTC)),
            ("2026-12-17T23:00:00+0000", datetime!(2026-12-17 23:00 UTC)),
            (
                "2026-12-18T01:00:00.5+0100",
                datetime!(2026-12-18 00:00:00.5 UTC),
            ),
            (
                "2026-12-14 07:13:59.665317",
                datetime!(2026-12-14 07:13:59.665317 UTC),
            ),
            ("2026-12-14 07:13:59", datetime!(2026-12-14 07:13:59 UTC)),
            ("2024-01-15", datetime!(2024-01-15 00:00 UTC)),
            (" 2024-01-15 ", datetime!(2024-01-15 00:00 UTC)),
            (
                "Sun, 20 Dec 2026 10:26:44 -0500",
                datetime!(2026-12-20 15:26:44 UTC),
            ),
            (
                "Wed, 9 Dec 2026 10:00:00 +0100",
                datetime!(2026-12-09 09:00 UTC),
            ),
            (
                "Sat, 19 Dec 2026 12:27:04 +0530",
                datetime!(2026-12-19 06:57:04 UTC),
            ),
            (
                "Fri, 18 Dec 2026 23:23:01 Z",
                datetime!(2026-12-18 23:23:01 UTC),
            ),
            (
                "Fri, 18 Dec 2026 12:50:46 GMT",
                datetime!(2026-12-18 12:50:46 UTC),
            ),
            ("18 Dec 2026 08:00 PST", datetime!(2026-12-18 16:00 UTC)),
            (
                "Thu, 17 December 2026 00:00:00",
                datetime!(2026-12-17 00:00 UTC),
            ),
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
            "2024-01-15T08",
            "Wed, 32 Dec 2026 10:00:00 +0100",
            "Wed, 9 Foo 2026 10:00:00 +0100",
            "Wed, 9 Dec 26 10:00:00 +0100",
            "Wed, 9 Dec 2026 10:00:00 CET",
            "Wed, 9 Dec 2026 25:00:00 +0100",
            "Wed, 9 Dec 2026 10:00:00 +01",
            "1, 9 Dec 2026 10:00:00",
            "2026-12-17T23:00:00+00",
        ] {
            assert!(zeitpunkt(text).is_err(), "{text}");
        }
    }
}
