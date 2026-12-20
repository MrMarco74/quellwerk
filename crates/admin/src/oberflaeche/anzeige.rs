//! Formatierung für Web und TUI: Zeiten (UTC), Dauern, Zahlen, Hashes.

use std::time::Duration;

use time::OffsetDateTime;
use time::macros::format_description;

/// Kurzform `15.12. 06:00` (UTC; `time` ist ohne lokale Zeitzone gebaut).
pub fn zeit(t: Option<OffsetDateTime>) -> String {
    match t {
        Some(t) => t
            .to_offset(time::UtcOffset::UTC)
            .format(format_description!("[day].[month]. [hour]:[minute]"))
            .unwrap_or_else(|_| "?".into()),
        None => "–".into(),
    }
}

/// Langform `2026-12-15 06:00:00 UTC`.
pub fn zeit_lang(t: Option<OffsetDateTime>) -> String {
    match t {
        Some(t) => t
            .to_offset(time::UtcOffset::UTC)
            .format(format_description!(
                "[year]-[month]-[day] [hour]:[minute]:[second] UTC"
            ))
            .unwrap_or_else(|_| "?".into()),
        None => "–".into(),
    }
}

/// Grobe Dauer: `45 s`, `30 min`, `5 h`, `3 d`.
pub fn dauer(d: Duration) -> String {
    let s = d.as_secs();
    if s < 120 {
        format!("{s} s")
    } else if s < 2 * 3600 {
        format!("{} min", s / 60)
    } else if s < 2 * 86400 {
        format!("{} h", s / 3600)
    } else {
        format!("{} d", s / 86400)
    }
}

/// Alter seit `t` (negativ = 0).
pub fn alter(t: Option<OffsetDateTime>, jetzt: OffsetDateTime) -> String {
    match t {
        Some(t) => dauer((jetzt - t).try_into().unwrap_or(Duration::ZERO)),
        None => "–".into(),
    }
}

/// Zahl mit Tausendertrennung (schmales Leerzeichen): `318 004`.
pub fn zahl(n: i64) -> String {
    let roh = n.unsigned_abs().to_string();
    let mut aus = String::new();
    for (i, c) in roh.chars().enumerate() {
        if i > 0 && (roh.len() - i).is_multiple_of(3) {
            aus.push('\u{202f}');
        }
        aus.push(c);
    }
    if n < 0 { format!("-{aus}") } else { aus }
}

/// Größe in Bytes, grob.
pub fn groesse(b: i64) -> String {
    let b = b.max(0) as f64;
    if b < 1024.0 {
        format!("{b} B")
    } else if b < 1024.0 * 1024.0 {
        format!("{:.1} KiB", b / 1024.0)
    } else if b < 1024.0 * 1024.0 * 1024.0 {
        format!("{:.1} MiB", b / 1024.0 / 1024.0)
    } else {
        format!("{:.1} GiB", b / 1024.0 / 1024.0 / 1024.0)
    }
}

/// Größe in MB (10^6 Bytes), einheitlich für Tabellenspalten: `–` bei 0,
/// `<0.1` darunter, bis 100 MB eine Nachkommastelle, darüber ganze MB.
pub fn mb(b: i64) -> String {
    if b <= 0 {
        return "–".into();
    }
    let m = b as f64 / 1_000_000.0;
    if m < 0.1 {
        "<0.1".into()
    } else if m < 100.0 {
        format!("{m:.1}")
    } else {
        zahl(m.round() as i64)
    }
}

/// sha256 gekürzt auf 12 Hexzeichen.
pub fn hash_kurz(h: &[u8]) -> String {
    h.iter().take(6).map(|b| format!("{b:02x}")).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use time::macros::datetime;

    #[test]
    fn formate() {
        assert_eq!(zeit(Some(datetime!(2026-12-15 06:00 UTC))), "15.12. 06:00");
        assert_eq!(zeit(Some(datetime!(2026-12-15 07:00 +1))), "15.12. 06:00");
        assert_eq!(zeit(None), "–");
        assert_eq!(dauer(Duration::from_secs(45)), "45 s");
        assert_eq!(dauer(Duration::from_secs(1800)), "30 min");
        assert_eq!(dauer(Duration::from_secs(5 * 3600)), "5 h");
        assert_eq!(dauer(Duration::from_secs(3 * 86400)), "3 d");
        assert_eq!(zahl(318_004), "318\u{202f}004");
        assert_eq!(zahl(512), "512");
        assert_eq!(zahl(1_512), "1\u{202f}512");
        assert_eq!(zahl(0), "0");
        assert_eq!(hash_kurz(&[0xab; 32]), "abababababab");
        assert_eq!(groesse(2048), "2.0 KiB");
        assert_eq!(mb(0), "–");
        assert_eq!(mb(50_000), "<0.1");
        assert_eq!(mb(12_345_678), "12.3");
        assert_eq!(mb(1_234_567_890), "1\u{202f}235");
    }
}
