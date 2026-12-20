//! NVD-API 2.0 (`/rest/json/cves/2.0`).
//!
//! Parametersätze:
//! - `{"cve": "CVE-…"}`: Einzel-CVE (auf Anforderung).
//! - `{"quartal": "2025-Q1"}`: Zahl der im Quartal veröffentlichten CVEs
//!   (`totalResults`, `resultsPerPage=1`), Schlüssel `quartal:2025-Q1`.
//! - `{"art": "quartale_aktuell"}`: dasselbe für das laufende Quartal und alle,
//!   deren Ende höchstens `nachlauf_monate` (Standard 6) zurückliegt.
//! - `{"art": "wochen_aktuell", "wochen": N}`: Zahl der veröffentlichten CVEs
//!   je ISO-Woche (Montag bis Sonntag, UTC) für die laufende und die N − 1
//!   Wochen davor (Standard 12, höchstens 520), Schlüssel
//!   `zeitraum:<Montag>..<Sonntag>`. Vergleichswert für die Wochenzählung aus
//!   dem Bestand (NVD zählt abgelehnte CVEs mit).
//! - `{"art": "geaendert", "tage": N, "ueberlappung_s": S}`: alle CVEs, die seit
//!   dem letzten erfolgreichen Lauf dieses Parametersatzes geändert wurden
//!   (`lastModStartDate`/`lastModEndDate`), Beginn = letzter Erfolg − S Sekunden
//!   (Standard 3600). Nur ohne bekannten Erfolg (oder ohne [`IntakeBuch`]) gilt
//!   der feste Rückblick von N Tagen (Standard 8). So hinterlässt ein Ausfall,
//!   der länger als N Tage dauert, keine Lücke. Rückblick höchstens 3650 Tage.
//!   Fenster höchstens 120 Tage (Grenze der API), längere Zeiträume werden
//!   geteilt. Die erste Seite eines Fensters nennt `totalResults`; die übrigen
//!   Seiten laufen parallel bis zum Anbieterlimit. Überlappung mit dem letzten
//!   Lauf ist gewollt: unveränderte Sätze schreibt die Ablage nicht neu.
//! - `{"art": "voll", "start": S, "seiten": K}`: Vollbestand ohne Datumsfilter
//!   (einmaliger Erstbestand, nur auf Anforderung): K Seiten (Standard 10,
//!   höchstens 50) ab `startIndex` S (Standard 0). Ein Abruf hält alle Seiten
//!   bis zum Speichern im Speicher, deshalb holt man den Bestand in Stücken:
//!   S = 0, K·2000, 2·K·2000, … bis `totalResults` (die erste Seite nennt ihn;
//!   ein Stück jenseits davon liefert nur die leere erste Seite).
//!
//! Der API-Schlüssel geht als Kopfzeile `apiKey` mit (sensibel markiert).

use std::sync::Arc;
use std::time::Duration;

use reqwest::Url;
use reqwest::header::{HeaderMap, HeaderName};
use serde_json::{Value, json};
use time::macros::format_description;
use time::{Date, Month, OffsetDateTime};

use super::{datensaetze, parameterfehler, zerlegfehler};
use crate::http::{Geheimnis, Http};
use crate::{
    AbrufFehler, Abrufer, Auftrag, Datensatz, IntakeBuch, Lieferung, Seite, Seitenanfrage, Uhr,
    Wiederholung, Zukunft,
};

pub const URL: &str = "https://services.nvd.nist.gov/rest/json/cves/2.0";
/// Größte Seite laut API.
pub const MAX_JE_SEITE: u64 = 2000;
/// Größtes Datumsfenster laut API.
pub const MAX_FENSTER_TAGE: i64 = 120;
/// Längster Rückblick der Änderungsabfrage.
pub const MAX_RUECKBLICK_TAGE: i64 = 3650;
/// Überlappung mit dem letzten erfolgreichen Lauf (Standard).
pub const UEBERLAPPUNG_S: u64 = 3600;
/// Seiten je Stück des Vollbestands (Standard und Höchstwert).
pub const VOLL_SEITEN: u64 = 10;
pub const VOLL_SEITEN_MAX: u64 = 50;

pub struct Nvd {
    quelle: String,
    anbieter: String,
    basis: String,
    api_schluessel: Option<Geheimnis>,
    uhr: Arc<dyn Uhr>,
    http: Http,
    je_seite: u64,
    wiederholung: Wiederholung,
    buch: Option<Arc<dyn IntakeBuch>>,
}

impl std::fmt::Debug for Nvd {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Nvd")
            .field("quelle", &self.quelle)
            .field("anbieter", &self.anbieter)
            .field("basis", &self.basis)
            .field("api_schluessel", &self.api_schluessel)
            .field("je_seite", &self.je_seite)
            .field("buch", &self.buch.is_some())
            .finish_non_exhaustive()
    }
}

impl Nvd {
    pub fn neu(
        quelle: &str,
        anbieter: &str,
        basis: &str,
        api_schluessel: Option<Geheimnis>,
        uhr: Arc<dyn Uhr>,
        http: Http,
    ) -> Self {
        Self {
            quelle: quelle.to_owned(),
            anbieter: anbieter.to_owned(),
            basis: basis.to_owned(),
            api_schluessel,
            uhr,
            http,
            je_seite: MAX_JE_SEITE,
            wiederholung: Wiederholung::STANDARD,
            buch: None,
        }
    }

    /// Intake-Buch für den letzten Erfolg je Parametersatz (Änderungsabfrage).
    pub fn mit_buch(mut self, buch: Arc<dyn IntakeBuch>) -> Self {
        self.buch = Some(buch);
        self
    }

    pub fn mit_wiederholung(mut self, w: Wiederholung) -> Self {
        self.wiederholung = w;
        self
    }

    /// Seitengröße für Änderungsabfragen (1..=2000).
    pub fn mit_seitengroesse(mut self, je_seite: u64) -> Self {
        self.je_seite = je_seite.clamp(1, MAX_JE_SEITE);
        self
    }

    fn url(&self, abfrage: &[(&str, String)]) -> String {
        url_mit(&self.basis, abfrage)
    }

    fn zahl_anfrage(&self, von: Date, bis: Date) -> Seitenanfrage {
        Seitenanfrage {
            url: self.url(&[
                ("resultsPerPage", "1".into()),
                ("pubStartDate", format!("{von}T00:00:00.000")),
                ("pubEndDate", format!("{bis}T23:59:59.999")),
            ]),
            daten: json!({ "art": "zahl" }),
        }
    }

    fn fenster_anfrage(&self, von: &str, bis: &str, start: u64) -> Seitenanfrage {
        Seitenanfrage {
            url: self.url(&[
                ("lastModStartDate", von.to_owned()),
                ("lastModEndDate", bis.to_owned()),
                ("resultsPerPage", self.je_seite.to_string()),
                ("startIndex", start.to_string()),
            ]),
            daten: json!({ "art": "geaendert", "von": von, "bis": bis, "start": start }),
        }
    }

    /// Seite des Vollbestands ab `start`; `anfang`/`ende` begrenzen das Stück.
    fn voll_anfrage(&self, start: u64, anfang: u64, ende: u64) -> Seitenanfrage {
        Seitenanfrage {
            url: self.url(&[
                ("resultsPerPage", self.je_seite.to_string()),
                ("startIndex", start.to_string()),
            ]),
            daten: json!({ "art": "voll", "start": start, "anfang": anfang, "ende": ende }),
        }
    }
}

/// `basis` mit angehängten Abfrageparametern (auch für die CPE-API).
pub(crate) fn url_mit(basis: &str, abfrage: &[(&str, String)]) -> String {
    let Ok(mut u) = Url::parse(basis) else {
        // Ungültige Basis: der Abruf scheitert dann mit klarer Meldung.
        return basis.to_owned();
    };
    {
        let mut q = u.query_pairs_mut();
        for (k, v) in abfrage {
            q.append_pair(k, v);
        }
    }
    u.to_string()
}

/// Quartal `JJJJ-Qn` als (Beginn, Ende).
pub fn quartal(text: &str) -> Option<(Date, Date)> {
    let (jahr, q) = text.split_once("-Q")?;
    let jahr: i32 = jahr.parse().ok()?;
    let q: u8 = q.parse().ok().filter(|q| (1..=4).contains(q))?;
    let beginn = Date::from_calendar_date(jahr, Month::try_from(q * 3 - 2).ok()?, 1).ok()?;
    let ende_monat = Month::try_from(q * 3).ok()?;
    let ende = Date::from_calendar_date(jahr, ende_monat, ende_monat.length(jahr)).ok()?;
    Some((beginn, ende))
}

fn quartal_von(d: Date) -> (i32, u8) {
    (d.year(), (u8::from(d.month()) - 1) / 3 + 1)
}

/// Letzter Tag des Monats `monate` nach dem Monat von `d`.
fn monatsende_nach(d: Date, monate: u32) -> Date {
    let index = d.year() * 12 + i32::from(u8::from(d.month())) - 1 + monate as i32;
    let jahr = index.div_euclid(12);
    let monat = Month::try_from((index.rem_euclid(12) + 1) as u8).expect("1..=12");
    Date::from_calendar_date(jahr, monat, monat.length(jahr)).expect("gültiges Datum")
}

/// Laufendes Quartal und alle, deren Ende höchstens `nachlauf` Monate zurückliegt
/// (gemessen bis Monatsende), jüngstes zuerst.
pub fn aktuelle_quartale(heute: Date, nachlauf: u32) -> Vec<String> {
    let (mut jahr, mut q) = quartal_von(heute);
    let mut alle = Vec::new();
    loop {
        let name = format!("{jahr}-Q{q}");
        let (_, ende) = quartal(&name).expect("gültiges Quartal");
        if alle.is_empty() || monatsende_nach(ende, nachlauf) >= heute {
            alle.push(name);
        } else {
            break;
        }
        if q == 1 {
            jahr -= 1;
            q = 4;
        } else {
            q -= 1;
        }
    }
    alle
}

/// Die laufende ISO-Woche und die `anzahl − 1` davor als (Montag, Sonntag),
/// jüngste zuerst.
pub fn aktuelle_wochen(heute: Date, anzahl: u32) -> Vec<(Date, Date)> {
    let montag = heute - time::Duration::days(i64::from(heute.weekday().number_days_from_monday()));
    (0..i64::from(anzahl))
        .map(|i| {
            let mo = montag - time::Duration::weeks(i);
            (mo, mo + time::Duration::days(6))
        })
        .collect()
}

fn nvd_zeit(z: OffsetDateTime) -> String {
    z.format(format_description!(
        "[year]-[month]-[day]T[hour]:[minute]:[second].[subsecond digits:3]Z"
    ))
    .expect("formatierbar")
}

/// Fenster (Beginn, Ende) über `tage` bis `jetzt`, je höchstens 120 Tage.
pub fn aenderungsfenster(jetzt: OffsetDateTime, tage: u32) -> Vec<(String, String)> {
    fenster_ab(jetzt - time::Duration::days(i64::from(tage.max(1))), jetzt)
}

/// Fenster (Beginn, Ende) von `beginn` bis `jetzt`, je höchstens 120 Tage;
/// Beginn frühestens 3650 Tage vor `jetzt`.
pub fn fenster_ab(beginn: OffsetDateTime, jetzt: OffsetDateTime) -> Vec<(String, String)> {
    let jetzt = jetzt.replace_nanosecond(0).expect("0 ist gültig");
    let mut beginn = beginn
        .replace_nanosecond(0)
        .expect("0 ist gültig")
        .max(jetzt - time::Duration::days(MAX_RUECKBLICK_TAGE));
    let mut fenster = Vec::new();
    while beginn < jetzt {
        let ende = (beginn + time::Duration::days(MAX_FENSTER_TAGE)).min(jetzt);
        fenster.push((nvd_zeit(beginn), nvd_zeit(ende)));
        beginn = ende;
    }
    fenster
}

fn abfragewert(url: &str, name: &str) -> Option<String> {
    Url::parse(url)
        .ok()?
        .query_pairs()
        .find(|(k, _)| k == name)
        .map(|(_, v)| v.into_owned())
}

fn datum_aus(wert: &str) -> Result<Date, AbrufFehler> {
    parser::zeit::datum(wert.get(..10).unwrap_or(wert)).map_err(zerlegfehler)
}

/// Beginn einer Änderungsabfrage (`lastModStartDate`): letzter Erfolg des
/// Parametersatzes `p` laut `buch` minus Überlappung (`ueberlappung_s`,
/// Standard [`UEBERLAPPUNG_S`]), sonst `tage` (Standard 8) vor `jetzt`.
/// Gemeinsam für die CVE- und die CPE-API.
pub(crate) async fn aenderungsbeginn(
    buch: Option<&Arc<dyn IntakeBuch>>,
    quelle: &str,
    p: &Value,
    jetzt: OffsetDateTime,
    tage_standard: u64,
) -> Result<OffsetDateTime, AbrufFehler> {
    let tage = p
        .get("tage")
        .and_then(Value::as_u64)
        .unwrap_or(tage_standard)
        .clamp(1, MAX_RUECKBLICK_TAGE as u64);
    let ueberlappung = p
        .get("ueberlappung_s")
        .and_then(Value::as_u64)
        .unwrap_or(UEBERLAPPUNG_S)
        .min(30 * 86400);
    let letzter = match buch {
        Some(b) => b
            .letzter_erfolg(quelle, p)
            .await
            .map_err(|e| AbrufFehler::Abruf {
                url: "datenbank".into(),
                grund: format!("letzter Erfolg: {e}"),
            })?,
        None => None,
    };
    Ok(match letzter {
        Some(t) => {
            let beginn = t - time::Duration::seconds(ueberlappung as i64);
            tracing::info!(quelle, letzter_erfolg = %t, "Änderungen seit letztem Erfolg");
            beginn
        }
        None => jetzt - time::Duration::days(tage as i64),
    })
}

impl Nvd {
    fn seiten_zu(
        &self,
        p: &Value,
        aenderung_ab: Option<OffsetDateTime>,
    ) -> Result<Vec<Seitenanfrage>, AbrufFehler> {
        let falsch = || parameterfehler(&self.quelle, p);
        if let Some(cve) = p.get("cve").and_then(Value::as_str) {
            if !parser::cve_id_gueltig(cve) {
                return Err(falsch());
            }
            return Ok(vec![Seitenanfrage {
                url: self.url(&[("cveId", cve.to_owned())]),
                daten: json!({ "art": "cve" }),
            }]);
        }
        if let Some(q) = p.get("quartal").and_then(Value::as_str) {
            let (von, bis) = quartal(q).ok_or_else(falsch)?;
            return Ok(vec![self.zahl_anfrage(von, bis)]);
        }
        match p.get("art").and_then(Value::as_str) {
            Some("quartale_aktuell") => {
                let nachlauf = p
                    .get("nachlauf_monate")
                    .and_then(Value::as_u64)
                    .unwrap_or(6)
                    .min(120) as u32;
                Ok(aktuelle_quartale(self.uhr.jetzt().date(), nachlauf)
                    .iter()
                    .filter_map(|q| quartal(q))
                    .map(|(von, bis)| self.zahl_anfrage(von, bis))
                    .collect())
            }
            Some("wochen_aktuell") => {
                let wochen = match p.get("wochen") {
                    None => 12,
                    Some(v) => v
                        .as_u64()
                        .filter(|n| (1..=520).contains(n))
                        .ok_or_else(falsch)?,
                };
                Ok(aktuelle_wochen(self.uhr.jetzt().date(), wochen as u32)
                    .into_iter()
                    .map(|(von, bis)| self.zahl_anfrage(von, bis))
                    .collect())
            }
            Some("voll") => {
                let start = match p.get("start") {
                    None => 0,
                    Some(v) => v.as_u64().ok_or_else(falsch)?,
                };
                let seiten = match p.get("seiten") {
                    None => VOLL_SEITEN,
                    Some(v) => v
                        .as_u64()
                        .filter(|k| (1..=VOLL_SEITEN_MAX).contains(k))
                        .ok_or_else(falsch)?,
                };
                let ende = start.saturating_add(seiten * self.je_seite);
                Ok(vec![self.voll_anfrage(start, start, ende)])
            }
            Some("geaendert") => {
                let beginn = aenderung_ab.ok_or_else(falsch)?;
                Ok(fenster_ab(beginn, self.uhr.jetzt())
                    .iter()
                    .map(|(von, bis)| self.fenster_anfrage(von, bis, 0))
                    .collect())
            }
            _ => Err(falsch()),
        }
    }
}

impl Abrufer for Nvd {
    fn quelle_id(&self) -> &str {
        &self.quelle
    }

    fn anbieter(&self) -> &str {
        &self.anbieter
    }

    fn standard_takt(&self) -> Duration {
        Duration::from_secs(7 * 24 * 3600)
    }

    fn seiten<'a>(
        &'a self,
        auftrag: &'a Auftrag,
    ) -> Zukunft<'a, Result<Vec<Seitenanfrage>, AbrufFehler>> {
        Box::pin(async move {
            let p = &auftrag.parametersatz;
            let ab = if p.get("art").and_then(Value::as_str) == Some("geaendert")
                && p.get("cve").is_none()
                && p.get("quartal").is_none()
            {
                Some(
                    aenderungsbeginn(self.buch.as_ref(), &self.quelle, p, self.uhr.jetzt(), 8)
                        .await?,
                )
            } else {
                None
            };
            self.seiten_zu(p, ab)
        })
    }
    fn seite_holen<'a>(
        &'a self,
        anfrage: &'a Seitenanfrage,
    ) -> Zukunft<'a, Result<Seite, AbrufFehler>> {
        Box::pin(async move {
            let mut kopf = HeaderMap::new();
            if let Some(s) = &self.api_schluessel {
                kopf.insert(HeaderName::from_static("apikey"), s.kopfwert("")?);
            }
            let inhalt = self
                .http
                .holen(&anfrage.url, kopf, false)
                .await?
                .unwrap_or_default();
            let d = &anfrage.daten;
            let mut weitere = Vec::new();
            if d["art"] == "geaendert" && d["start"] == 0 {
                let seite = parser::nvd::seite(&inhalt).map_err(zerlegfehler)?;
                let (von, bis) = (
                    d["von"].as_str().unwrap_or_default(),
                    d["bis"].as_str().unwrap_or_default(),
                );
                let mut start = self.je_seite;
                while start < seite.gesamt {
                    weitere.push(self.fenster_anfrage(von, bis, start));
                    start += self.je_seite;
                }
            } else if d["art"] == "voll" && d["start"] == d["anfang"] {
                let seite = parser::nvd::seite(&inhalt).map_err(zerlegfehler)?;
                let anfang = d["anfang"].as_u64().unwrap_or_default();
                let ende = d["ende"].as_u64().unwrap_or_default().min(seite.gesamt);
                let mut start = anfang.saturating_add(self.je_seite);
                while start < ende {
                    weitere.push(self.voll_anfrage(start, anfang, ende));
                    start += self.je_seite;
                }
            }
            Ok(Seite { inhalt, weitere })
        })
    }

    fn zerlegen(&self, lieferung: &Lieferung) -> Result<Vec<Datensatz>, AbrufFehler> {
        let url = &lieferung.url;
        if let (Some(von), Some(bis)) = (
            abfragewert(url, "pubStartDate"),
            abfragewert(url, "pubEndDate"),
        ) {
            let (von, bis) = (datum_aus(&von)?, datum_aus(&bis)?);
            let (jahr, q) = quartal_von(von);
            let schluessel = match quartal(&format!("{jahr}-Q{q}")) {
                Some((b, e)) if b == von && e == bis => format!("quartal:{jahr}-Q{q}"),
                _ => format!("zeitraum:{von}..{bis}"),
            };
            return datensaetze(
                parser::nvd::zahl(&lieferung.inhalt, &schluessel, von, bis).map(|s| vec![s]),
            );
        }
        datensaetze(parser::nvd::zerlegen(&lieferung.inhalt))
    }

    fn wiederholung(&self) -> Wiederholung {
        self.wiederholung
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use time::macros::{date, datetime};

    #[test]
    fn quartale() {
        assert_eq!(
            quartal("2025-Q1"),
            Some((date!(2025 - 01 - 01), date!(2025 - 03 - 31)))
        );
        assert_eq!(
            quartal("2024-Q4"),
            Some((date!(2024 - 10 - 01), date!(2024 - 12 - 31)))
        );
        for falsch in ["2025-Q0", "2025-Q5", "2025Q1", "x-Q1"] {
            assert_eq!(quartal(falsch), None, "{falsch}");
        }
    }

    #[test]
    fn aktuelle_quartale_mit_nachlauf() {
        let faelle = [
            // Q2 endet 30.6., + 6 Monate bis 31.12. → noch dabei; Q1 bis 30.9. → nicht.
            (date!(2026 - 12 - 14), vec!["2026-Q4", "2026-Q3", "2026-Q2"]),
            (date!(2027 - 01 - 01), vec!["2027-Q1", "2026-Q4", "2026-Q3"]),
            (date!(2026 - 09 - 30), vec!["2026-Q3", "2026-Q2", "2026-Q1"]),
        ];
        for (heute, erwartet) in faelle {
            assert_eq!(aktuelle_quartale(heute, 6), erwartet, "{heute}");
        }
        assert_eq!(aktuelle_quartale(date!(2026 - 12 - 14), 0), vec!["2026-Q4"]);
    }

    #[test]
    fn wochen_montag_bis_sonntag() {
        let w = aktuelle_wochen(date!(2026 - 12 - 20), 3);
        assert_eq!(
            w,
            vec![
                (date!(2026 - 12 - 14), date!(2026 - 12 - 20)),
                (date!(2026 - 12 - 07), date!(2026 - 12 - 13)),
                (date!(2026 - 11 - 30), date!(2026 - 12 - 06)),
            ]
        );
        assert_eq!(
            aktuelle_wochen(date!(2027 - 01 - 01), 1),
            vec![(date!(2026 - 12 - 28), date!(2027 - 01 - 03))]
        );
    }

    #[test]
    fn fenster_hoechstens_120_tage() {
        let jetzt = datetime!(2026-12-14 06:30:15.5 UTC);
        let f = aenderungsfenster(jetzt, 8);
        assert_eq!(
            f,
            vec![(
                "2026-12-06T06:30:15.000Z".to_owned(),
                "2026-12-14T06:30:15.000Z".to_owned()
            )]
        );
        let f = aenderungsfenster(jetzt, 250);
        assert_eq!(f.len(), 3);
        assert_eq!(f[0].0, "2026-04-08T06:30:15.000Z");
        assert_eq!(f[0].1, "2026-08-06T06:30:15.000Z");
        assert_eq!(f[2].1, "2026-12-14T06:30:15.000Z");
        // lückenlos
        assert_eq!(f[0].1, f[1].0);
        assert_eq!(f[1].1, f[2].0);
    }
}
