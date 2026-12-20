//! Gemeinsames der Regelwerke aus GitHub-Repo-Archiven ([`crate::signature_base`],
//! [`crate::sigmahq`]): Archiv (`tar.gz` von codeload) lesen, CVEs und Datumsangaben
//! locker erkennen.
//!
//! Das Archiv wird gestreamt entpackt ([`crate::tar::TarLeser`] über einem
//! `GzDecoder`): es liegt nur die komprimierte Lieferung im Speicher, nie das
//! entpackte Repo. Gelesen werden nur Dateien, die die Auswahl annimmt, jede
//! höchstens [`DATEI_MAX`] Bytes groß (größere werden mit Warnung übergangen).
//! Das entpackte Archiv darf höchstens [`ENTPACKT_MAX`] Bytes groß sein, die
//! behaltenen Dateien zusammen höchstens [`BEHALTEN_MAX`]; beides darüber ist
//! ein Fehler (Entpack-Bombe oder falsches Archiv).

use time::{Date, Month, OffsetDateTime, Time};

use crate::tar::{Begrenzt, TarLeser};
use crate::{Ergebnis, ParseFehler, Zerlegung};

/// Größte Datei, die aus dem Archiv gelesen wird (wie der Report-Builder: 3 MB).
pub const DATEI_MAX: u64 = 3 * 1024 * 1024;
/// Größtes entpacktes Archiv (die Regel-Repos sind heute unter 200 MiB).
pub const ENTPACKT_MAX: u64 = 1024 * 1024 * 1024;
/// Größte Summe der behaltenen Dateien.
pub const BEHALTEN_MAX: u64 = 256 * 1024 * 1024;

/// Eine ausgewählte Datei des Archivs, Pfad ohne den Wurzelordner
/// (`<repo>-<commit>/`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Datei {
    pub pfad: String,
    pub text: String,
}

/// Liest die ausgewählten Dateien aus einem `tar.gz`; zu große Dateien werden
/// übergangen und als Warnung vermerkt. Ein kaputtes Archiv ist ein Fehler.
pub fn dateien(
    tgz: &[u8],
    auswahl: impl Fn(&str) -> bool,
    zerlegung: &mut Zerlegung,
    uebersprungen: &mut usize,
) -> Ergebnis<Vec<Datei>> {
    dateien_begrenzt(
        tgz,
        auswahl,
        zerlegung,
        uebersprungen,
        ENTPACKT_MAX,
        BEHALTEN_MAX,
    )
}

/// [`dateien`] mit eigenen Grenzen (für Tests).
#[doc(hidden)]
pub fn dateien_begrenzt(
    tgz: &[u8],
    auswahl: impl Fn(&str) -> bool,
    zerlegung: &mut Zerlegung,
    uebersprungen: &mut usize,
    entpackt_max: u64,
    behalten_max: u64,
) -> Ergebnis<Vec<Datei>> {
    let gz = Begrenzt::neu(flate2::read::GzDecoder::new(tgz), entpackt_max);
    let mut leser = TarLeser::neu(gz);
    let mut aus = Vec::new();
    let mut behalten = 0u64;
    let tar_fehler = |e: std::io::Error| ParseFehler::Format(format!("Archiv: {e}"));
    while let Some(e) = leser.naechster().map_err(tar_fehler)? {
        // Wurzelordner des Repo-Archivs abschneiden.
        let pfad = match e.name.split_once('/') {
            Some((_, rest)) if !rest.is_empty() => rest.to_owned(),
            _ => continue,
        };
        if !auswahl(&pfad) {
            continue;
        }
        if e.groesse > DATEI_MAX {
            zerlegung.warnen(
                uebersprungen,
                format!("{pfad}: {} Bytes, größer als {DATEI_MAX}", e.groesse),
            );
            continue;
        }
        let daten = leser.lesen(DATEI_MAX).map_err(tar_fehler)?;
        behalten += daten.len() as u64;
        if behalten > behalten_max {
            return Err(ParseFehler::Format(format!(
                "Archiv: ausgewählte Dateien zusammen größer als {behalten_max} Bytes"
            )));
        }
        aus.push(Datei {
            pfad,
            text: String::from_utf8_lossy(&daten).into_owned(),
        });
    }
    Ok(aus)
}

/// CVE-IDs aus Texten, auch in Regelnamen und Tags (`CVE_2021_44228`,
/// `cve.2021-44228`, `cve-2021-44228`): Großbuchstaben, `_` und `.` werden zu
/// `-`, dann [`crate::cves_im_text`]. Sortiert, ohne Doppelte.
pub fn cves_locker<'a>(texte: impl IntoIterator<Item = &'a str>) -> Vec<String> {
    let mut alle = std::collections::BTreeSet::new();
    for t in texte {
        let normal: String = t
            .chars()
            .map(|c| match c {
                '_' | '.' => '-',
                c => c.to_ascii_uppercase(),
            })
            .collect();
        alle.extend(crate::cves_im_text(&normal));
    }
    alle.into_iter().collect()
}

/// Datum der Form `JJJJ-MM-TT` oder `JJJJ/MM/TT` (am Anfang des Textes) als
/// Mitternacht UTC; sonst `None`.
pub fn datum_locker(text: &str) -> Option<OffsetDateTime> {
    let t = text.trim();
    let teile: Vec<&str> = t.get(..10)?.split(['-', '/']).collect();
    if teile.len() != 3 || teile[0].len() != 4 || teile[1].len() != 2 || teile[2].len() != 2 {
        return None;
    }
    let jahr: i32 = teile[0].parse().ok()?;
    let monat: u8 = teile[1].parse().ok()?;
    let tag: u8 = teile[2].parse().ok()?;
    let d = Date::from_calendar_date(jahr, Month::try_from(monat).ok()?, tag).ok()?;
    Some(d.with_time(Time::MIDNIGHT).assume_utc())
}

/// Baut ein kleines Repo-Archiv (`repo-abc/<pfad>`) für Tests, auch in
/// anderen Crates (ohne eigene gzip-Abhängigkeit).
#[doc(hidden)]
pub fn testarchiv(dateien: &[(&str, &[u8])]) -> Vec<u8> {
    use crate::tar::testhilfe::{abschluss, eintrag};
    use std::io::Write;
    let mut tar = Vec::new();
    eintrag(&mut tar, "repo-abc/", b'5', b"");
    for (n, d) in dateien {
        eintrag(&mut tar, &format!("repo-abc/{n}"), b'0', d);
    }
    abschluss(&mut tar);
    let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
    gz.write_all(&tar).expect("Speicher");
    gz.finish().expect("Speicher")
}

#[cfg(test)]
pub(crate) mod tests {
    pub(crate) use super::testarchiv as tgz;
    use super::*;

    #[test]
    fn auswahl_wurzel_und_groesse() {
        let gross = vec![b'x'; DATEI_MAX as usize + 1];
        let a = tgz(&[
            ("yara/a.yar", b"rule a {}"),
            ("README.md", b"x"),
            ("yara/gross.yar", &gross),
        ]);
        let mut z = Zerlegung::default();
        let mut n = 0;
        let d = dateien(&a, |p| p.starts_with("yara/"), &mut z, &mut n).unwrap();
        assert_eq!(
            d,
            [Datei {
                pfad: "yara/a.yar".into(),
                text: "rule a {}".into()
            }]
        );
        assert_eq!(n, 1);
        assert!(z.warnungen[0].contains("yara/gross.yar"));
    }

    #[test]
    fn entpackt_und_behalten_begrenzt() {
        let a = tgz(&[("yara/a.yar", &[b'x'; 4000]), ("yara/b.yar", &[b'y'; 4000])]);
        let mut z = Zerlegung::default();
        let mut n = 0;
        let alle = |p: &str| p.starts_with("yara/");
        // Ganz gelesen: Köpfe, Daten und Abschluss zusammen etwa 10 KiB.
        assert!(dateien_begrenzt(&a, alle, &mut z, &mut n, 1 << 20, 1 << 20).is_ok());
        let e = dateien_begrenzt(&a, alle, &mut z, &mut n, 6000, 1 << 20).unwrap_err();
        assert!(e.to_string().contains("entpackt größer als 6000"), "{e}");
        let e = dateien_begrenzt(&a, alle, &mut z, &mut n, 1 << 20, 6000).unwrap_err();
        assert!(e.to_string().contains("zusammen größer als 6000"), "{e}");
    }

    #[test]
    fn kaputtes_archiv_ist_fehler() {
        let mut z = Zerlegung::default();
        let mut n = 0;
        assert!(dateien(b"kein gzip", |_| true, &mut z, &mut n).is_err());
        let mut a = tgz(&[("yara/a.yar", &[b'r'; 4000])]);
        a.truncate(a.len() / 2);
        assert!(dateien(&a, |_| true, &mut z, &mut n).is_err());
    }

    #[test]
    fn cves_in_namen_und_tags() {
        assert_eq!(
            cves_locker([
                "EXPL_Log4j_CVE_2021_44228_JAVA_Exception",
                "cve.2023-1234",
                "Exploit CVE-2024-3400",
                "attack.t1190",
            ]),
            ["CVE-2021-44228", "CVE-2023-1234", "CVE-2024-3400"]
        );
        assert!(cves_locker(["SUSP_Cve_Generic", "cve.20-1"]).is_empty());
    }

    #[test]
    fn datum_mit_strich_oder_schraegstrich() {
        let d = datum_locker("2021-12-12").unwrap();
        assert_eq!(d, datum_locker("2021/12/12").unwrap());
        assert_eq!(d.unix_timestamp(), 1_639_267_200);
        assert_eq!(datum_locker("2021-12-12T10:00"), Some(d));
        for nein in ["2021-13-01", "12.12.2021", "", "2021-1-1", "Dec 2021"] {
            assert_eq!(datum_locker(nein), None, "{nein}");
        }
    }
}
