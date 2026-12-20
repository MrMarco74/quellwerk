//! FIRST EPSS: Tagesdatei `epss_scores-current.csv.gz`.
//!
//! Aufbau: gzip-komprimiertes CSV, erste Zeile ein Kommentar
//! `#model_version:<Version>,score_date:<Zeitpunkt>`, dann die Kopfzeile
//! `cve,epss,percentile` und je bewerteter CVE eine Zeile. Ungepackte Eingabe
//! (ohne gzip-Kennung) wird ebenso gelesen.
//!
//! Anders als die übrigen Parser liefert dieser keine [`crate::Satz`]-Liste:
//! quellwerk hält von EPSS nur den aktuellen Stand je CVE (keine Historie,
//! siehe `docs/quellen.md`), die Ablage ersetzt ihn je Tag als Ganzes.
//!
//! Einzelne unbrauchbare Zeilen (ungültige CVE-ID, Wert außerhalb 0..=1,
//! doppelte CVE) werden übersprungen und als Warnung benannt; mehr als
//! [`MAX_UEBERSPRUNGEN`] davon, eine fehlende Kommentar- oder Kopfzeile oder
//! keine einzige brauchbare Zeile sind ein Fehler.

use std::collections::HashSet;
use std::io::Read;

use time::{Date, OffsetDateTime};

use crate::{Ergebnis, MAX_WARNUNGEN, ParseFehler, cve_id_gueltig, format, zeit};

/// Obergrenze der entpackten Größe (Schutz vor gzip-Bomben). Die echte Datei
/// hat entpackt gut 10 MB.
pub const MAX_ENTPACKT: u64 = 256 * 1024 * 1024;

/// Höchstzahl übersprungener Zeilen, bevor die Datei als kaputt gilt.
pub const MAX_UEBERSPRUNGEN: usize = 1000;

/// Wert einer CVE.
#[derive(Debug, Clone, PartialEq)]
pub struct EpssWert {
    pub cve: String,
    /// Wahrscheinlichkeit einer Ausnutzung in den nächsten 30 Tagen (0..=1).
    pub score: f64,
    /// Anteil aller bewerteten CVEs mit gleichem oder niedrigerem Score (0..=1).
    pub perzentil: f64,
}

/// Eine zerlegte Tagesdatei.
#[derive(Debug, Clone, PartialEq)]
pub struct EpssDatei {
    /// `model_version` aus der Kommentarzeile, z. B. `v2025.03.14`.
    pub modell_version: String,
    /// `score_date` aus der Kommentarzeile (Veröffentlichung).
    pub veroeffentlicht: OffsetDateTime,
    /// Tag der Werte (UTC-Datum von `score_date`).
    pub datum: Date,
    pub werte: Vec<EpssWert>,
    pub warnungen: Vec<String>,
}

fn entpacken(bytes: &[u8]) -> Ergebnis<String> {
    let mut text = String::new();
    if bytes.starts_with(&[0x1f, 0x8b]) {
        let mut leser = flate2::read::MultiGzDecoder::new(bytes).take(MAX_ENTPACKT + 1);
        leser
            .read_to_string(&mut text)
            .map_err(|e| format(format!("EPSS: gzip/UTF-8: {e}")))?;
        if text.len() as u64 > MAX_ENTPACKT {
            return Err(format(format!(
                "EPSS: entpackt größer als {MAX_ENTPACKT} Bytes"
            )));
        }
    } else {
        text = String::from_utf8(bytes.to_vec())
            .map_err(|e| format(format!("EPSS: kein UTF-8: {e}")))?;
    }
    Ok(text)
}

/// Liest `#model_version:…,score_date:…` (Reihenfolge egal, weitere Felder
/// werden übergangen).
fn kommentar(zeile: &str) -> Ergebnis<(String, OffsetDateTime)> {
    let rest = zeile
        .strip_prefix('#')
        .ok_or_else(|| format("EPSS: Kommentarzeile '#model_version:…' fehlt"))?;
    let mut version = None;
    let mut datum = None;
    for teil in rest.split(',') {
        if let Some((k, v)) = teil.split_once(':') {
            match k.trim() {
                "model_version" => version = Some(v.trim().to_owned()),
                // Der Zeitpunkt enthält selbst Doppelpunkte: nur am ersten trennen.
                "score_date" => datum = Some(score_date(v)?),
                _ => {}
            }
        }
    }
    match (version, datum) {
        (Some(v), Some(d)) if !v.is_empty() => Ok((v, d)),
        _ => Err(format(format!(
            "EPSS: Kommentarzeile ohne model_version oder score_date: '{zeile}'"
        ))),
    }
}

/// `score_date`: die Dateien schreiben den Versatz ohne Doppelpunkt
/// (`2026-12-20T00:00:00+0000`); RFC 3339 und die übrigen Formate aus
/// [`zeit::zeitpunkt`] gehen ebenso.
fn score_date(text: &str) -> Ergebnis<OffsetDateTime> {
    let ohne_doppelpunkt = time::macros::format_description!(
        version = 2,
        "[year]-[month]-[day]T[hour]:[minute]:[second][optional [.[subsecond]]][offset_hour sign:mandatory][offset_minute]"
    );
    OffsetDateTime::parse(text.trim(), ohne_doppelpunkt).or_else(|_| zeit::zeitpunkt(text))
}

fn anteil(text: &str) -> Option<f64> {
    text.trim()
        .parse::<f64>()
        .ok()
        .filter(|v| (0.0..=1.0).contains(v))
}

/// Zerlegt die Tagesdatei (gzip oder ungepackt).
pub fn zerlegen(bytes: &[u8]) -> Ergebnis<EpssDatei> {
    let text = entpacken(bytes)?;
    let mut zeilen = text.lines().map(|z| z.trim_end_matches('\r'));
    let (modell_version, veroeffentlicht) = kommentar(
        zeilen
            .next()
            .ok_or_else(|| format("EPSS: Datei ist leer"))?,
    )?;
    let kopf = zeilen.next().unwrap_or_default();
    if kopf.split(',').map(str::trim).collect::<Vec<_>>() != ["cve", "epss", "percentile"] {
        return Err(format(format!(
            "EPSS: Kopfzeile 'cve,epss,percentile' erwartet, gefunden '{kopf}'"
        )));
    }
    let mut werte = Vec::new();
    let mut warnungen = Vec::new();
    let mut gesehen = HashSet::new();
    let mut uebersprungen = 0usize;
    for (i, zeile) in zeilen.enumerate() {
        if zeile.trim().is_empty() {
            continue;
        }
        let nr = i + 3;
        let felder: Vec<&str> = zeile.split(',').map(str::trim).collect();
        let grund = match felder.as_slice() {
            [cve, score, perzentil] => {
                if !cve_id_gueltig(cve) {
                    Some(format!("ungültige CVE-ID '{cve}'"))
                } else if !gesehen.insert((*cve).to_owned()) {
                    Some(format!("{cve} doppelt"))
                } else {
                    match (anteil(score), anteil(perzentil)) {
                        (Some(score), Some(perzentil)) => {
                            werte.push(EpssWert {
                                cve: (*cve).to_owned(),
                                score,
                                perzentil,
                            });
                            None
                        }
                        _ => Some(format!("{cve}: Wert nicht in 0..=1")),
                    }
                }
            }
            _ => Some(format!("{} Felder statt 3", felder.len())),
        };
        if let Some(g) = grund {
            uebersprungen += 1;
            if warnungen.len() < MAX_WARNUNGEN {
                warnungen.push(format!("EPSS Zeile {nr}: {g}"));
            }
        }
    }
    if uebersprungen > MAX_UEBERSPRUNGEN {
        return Err(format(format!(
            "EPSS: {uebersprungen} unbrauchbare Zeilen (höchstens {MAX_UEBERSPRUNGEN})"
        )));
    }
    if uebersprungen > MAX_WARNUNGEN {
        warnungen.push(format!(
            "EPSS: insgesamt {uebersprungen} Zeilen übersprungen"
        ));
    }
    if werte.is_empty() {
        return Err(ParseFehler::Format("EPSS: keine brauchbare Zeile".into()));
    }
    let datum = veroeffentlicht.to_offset(time::UtcOffset::UTC).date();
    Ok(EpssDatei {
        modell_version,
        veroeffentlicht,
        datum,
        werte,
        warnungen,
    })
}

#[cfg(test)]
mod tests {
    use std::io::Write;

    use time::macros::{date, datetime};

    use super::*;

    const CSV: &[u8] = include_bytes!("../tests/fixtures/epss.csv");

    fn gz(bytes: &[u8]) -> Vec<u8> {
        let mut e = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        e.write_all(bytes).unwrap();
        e.finish().unwrap()
    }

    fn csv(zeilen: &str) -> Vec<u8> {
        format!("#model_version:v2025.03.14,score_date:2026-12-20T12:55:00Z\ncve,epss,percentile\n{zeilen}")
            .into_bytes()
    }

    #[test]
    fn fixture_gzip_und_ungepackt_gleich() {
        let a = zerlegen(&gz(CSV)).unwrap();
        let b = zerlegen(CSV).unwrap();
        assert_eq!(a, b);
        assert_eq!(a.modell_version, "v2025.03.14");
        assert_eq!(a.veroeffentlicht, datetime!(2026-12-20 12:55:00 UTC));
        assert_eq!(a.datum, date!(2026 - 12 - 20));
        assert!(a.warnungen.is_empty(), "{:?}", a.warnungen);
        assert_eq!(a.werte.len(), 4);
        assert_eq!(
            a.werte[1],
            EpssWert {
                cve: "CVE-2021-44228".into(),
                score: 0.94358,
                perzentil: 0.99950,
            }
        );
        assert_eq!(a.werte[3].cve, "CVE-2026-140097");
    }

    #[test]
    fn kommentar_reihenfolge_egal_und_crlf() {
        let text = "#score_date:2026-12-19T00:00:00+0000,model_version:v9\r\ncve,epss,percentile\r\nCVE-2024-0001,0.5,0.5\r\n";
        let d = zerlegen(text.as_bytes()).unwrap();
        assert_eq!(d.veroeffentlicht, datetime!(2026-12-19 00:00:00 UTC));
        let mit_versatz = text.replace("00:00:00+0000", "01:30:00+0200");
        let v = zerlegen(mit_versatz.as_bytes()).unwrap();
        assert_eq!(v.datum, date!(2026 - 12 - 18), "UTC-Datum");
        assert_eq!(d.modell_version, "v9");
        assert_eq!(d.datum, date!(2026 - 12 - 19));
        assert_eq!(d.werte.len(), 1);
    }

    #[test]
    fn unbrauchbare_zeilen_werden_uebersprungen() {
        let d = zerlegen(&csv(
            "CVE-2024-0001,0.1,0.2\ncve-2024-0002,0.1,0.2\nCVE-2024-0003,1.5,0.2\nCVE-2024-0001,0.3,0.4\nCVE-2024-0004,0.1\n\nCVE-2024-0005,0,1\n",
        ))
        .unwrap();
        let cves: Vec<_> = d.werte.iter().map(|w| w.cve.as_str()).collect();
        assert_eq!(cves, ["CVE-2024-0001", "CVE-2024-0005"]);
        assert_eq!(d.werte[0].score, 0.1, "erste Zeile einer Dublette gilt");
        assert_eq!(d.warnungen.len(), 4, "{:?}", d.warnungen);
        assert!(d.warnungen[0].contains("Zeile 4"), "{:?}", d.warnungen);
    }

    #[test]
    fn fehlformate() {
        let faelle: [&[u8]; 6] = [
            b"",
            b"cve,epss,percentile\nCVE-2024-0001,0.1,0.2\n",
            b"#model_version:v1\ncve,epss,percentile\nCVE-2024-0001,0.1,0.2\n",
            b"#model_version:v1,score_date:2026-12-20T00:00:00Z\ncve,score\nCVE-2024-0001,0.1\n",
            b"#model_version:v1,score_date:2026-12-20T00:00:00Z\ncve,epss,percentile\n",
            b"\x1f\x8b kaputt",
        ];
        for f in faelle {
            assert!(zerlegen(f).is_err(), "{}", String::from_utf8_lossy(f));
        }
    }

    #[test]
    fn zu_viele_unbrauchbare_zeilen_sind_ein_fehler() {
        let zeilen = "kaputt\n".repeat(MAX_UEBERSPRUNGEN + 1) + "CVE-2024-0001,0.1,0.2\n";
        assert!(zerlegen(&csv(&zeilen)).is_err());
        let zeilen = "kaputt\n".repeat(MAX_WARNUNGEN + 5) + "CVE-2024-0001,0.1,0.2\n";
        let d = zerlegen(&csv(&zeilen)).unwrap();
        assert_eq!(d.warnungen.len(), MAX_WARNUNGEN + 1);
    }
}
