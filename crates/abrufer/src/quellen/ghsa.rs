//! GitHub Security Advisories (REST `https://api.github.com/advisories`).
//!
//! Abgefragt werden nur geprüfte Advisories (`type=reviewed`), je Seite 100
//! (Höchstwert der API). Die API nennt keine Gesamtzahl; weitere Seiten kommen
//! über den Cursor im `Link`-Kopf (`rel="next"`, Parameter `after`). Der
//! Folgelink wird nur angenommen, wenn er auf denselben Host wie die Basis
//! zeigt, damit der Token nie an fremde Adressen geht.
//!
//! Parametersätze:
//! - `{"art": "geaendert", "tage": N, "ueberlappung_s": S, "seiten": K}`: alle
//!   seit dem letzten erfolgreichen Lauf geänderten Advisories (`updated`-
//!   Bereich bis jetzt, `sort=updated`, älteste zuerst), Beginn = letzter
//!   Erfolg − S Sekunden (Standard 3600), ohne bekannten Erfolg N Tage
//!   (Standard 8) zurück.
//! - `{"quartal": "2023-Q1", "seiten": K}`: Erstbestand, alle im Quartal
//!   veröffentlichten Advisories (`published`-Bereich, `sort=published`).
//! - `{"art": "veroeffentlicht", "von": "2022-05-01", "bis": "2022-05-07",
//!   "seiten": K}`: dasselbe für einen beliebigen Bereich, als Daten oder (beide)
//!   als RFC-3339-Zeitpunkte (`2022-05-17T00:00:00Z`), für Quartale mit mehr als
//!   K·100 Advisories, etwa die Massenübernahme im Mai 2022.
//! - `{"ghsa": "GHSA-…"}`: ein einzelnes Advisory (auf Anforderung).
//!
//! `seiten` begrenzt die Seiten je Lauf (Standard 50 für Änderungen, 100 für
//! den Erstbestand, höchstens 100). Gibt es danach noch eine Folgeseite,
//! scheitert der Lauf mit klarer Meldung, statt still abzuschneiden; die
//! Meldung nennt den Zeitpunkt des letzten geholten Advisories, ab dem ein
//! weiteres Stück (`art = "veroeffentlicht"` mit Zeitpunkten) weitermacht.
//! Das dichteste Quartal (2022-Q2, Massenübernahme im Mai 2022: rund 5700
//! geprüfte Advisories, gezählt am 20.12.2026) passt mit 100 Seiten in ein
//! Stück. Eine Seite sind etwa 0,25–0,7 MB roh;
//! ein Lauf hält seine Seiten bis zum Speichern, 100 Seiten also höchstens
//! etwa 70 MB roh (Regel: deutlich unter 300 MB mit Zerlegung).
//!
//! Der optionale Token geht als `Authorization: Bearer` mit (sensibel
//! markiert). Ohne Token erlaubt GitHub 60 Anfragen je Stunde, mit 5000.

use std::sync::Arc;
use std::time::Duration;

use reqwest::Url;
use reqwest::header::{ACCEPT, AUTHORIZATION, HeaderMap, HeaderName, HeaderValue, LINK};
use serde_json::{Value, json};
use time::OffsetDateTime;
use time::macros::format_description;

use super::nvd::{aenderungsbeginn, quartal, url_mit};
use super::{datensaetze, nur_felder, parameterfehler, zahl};
use crate::http::{Geheimnis, Http};
use crate::{
    AbrufFehler, Abrufer, Auftrag, Datensatz, IntakeBuch, Lieferung, Seite, Seitenanfrage, Uhr,
    Wiederholung, Zukunft,
};

pub const URL: &str = "https://api.github.com/advisories";
/// Größte Seite laut API (101 ergibt HTTP 400).
pub const JE_SEITE: u64 = 100;
/// Seiten je Lauf: Änderungen, Erstbestand, Höchstwert.
pub const SEITEN_GEAENDERT: u64 = 50;
pub const SEITEN_ERSTBESTAND: u64 = SEITEN_MAX;
pub const SEITEN_MAX: u64 = 100;
/// Rückblick ohne bekannten Erfolg.
pub const RUECKBLICK_TAGE: u64 = 8;
/// API-Version im Kopf `X-GitHub-Api-Version`.
pub const API_VERSION: &str = "2022-11-28";

pub struct Ghsa {
    quelle: String,
    anbieter: String,
    basis: String,
    token: Option<Geheimnis>,
    uhr: Arc<dyn Uhr>,
    http: Http,
    wiederholung: Wiederholung,
    buch: Option<Arc<dyn IntakeBuch>>,
}

impl std::fmt::Debug for Ghsa {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Ghsa")
            .field("quelle", &self.quelle)
            .field("anbieter", &self.anbieter)
            .field("basis", &self.basis)
            .field("token", &self.token)
            .field("buch", &self.buch.is_some())
            .finish_non_exhaustive()
    }
}

impl Ghsa {
    pub fn neu(
        quelle: &str,
        anbieter: &str,
        basis: &str,
        token: Option<Geheimnis>,
        uhr: Arc<dyn Uhr>,
        http: Http,
    ) -> Self {
        Self {
            quelle: quelle.to_owned(),
            anbieter: anbieter.to_owned(),
            basis: basis.trim_end_matches('/').to_owned(),
            token,
            uhr,
            http,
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

    fn listen_anfrage(&self, filter: (&str, String), sort: &str, max: u64) -> Seitenanfrage {
        Seitenanfrage {
            url: url_mit(
                &self.basis,
                &[
                    ("type", "reviewed".into()),
                    filter,
                    ("sort", sort.into()),
                    ("direction", "asc".into()),
                    ("per_page", JE_SEITE.to_string()),
                ],
            ),
            daten: json!({ "art": "liste", "seite": 1, "max": max, "feld": sort }),
        }
    }

    fn seiten_zu(
        &self,
        p: &Value,
        aenderung_ab: Option<OffsetDateTime>,
    ) -> Result<Vec<Seitenanfrage>, AbrufFehler> {
        let q = &self.quelle;
        let falsch = || parameterfehler(q, p);
        if let Some(id) = p.get("ghsa") {
            nur_felder(q, p, &["ghsa"])?;
            let id = id
                .as_str()
                .filter(|i| ghsa_id_gueltig(i))
                .ok_or_else(falsch)?;
            return Ok(vec![Seitenanfrage {
                url: format!("{}/{id}", self.basis),
                daten: json!({ "art": "einzeln" }),
            }]);
        }
        if let Some(name) = p.get("quartal") {
            nur_felder(q, p, &["quartal", "seiten"])?;
            let (von, bis) = name.as_str().and_then(quartal).ok_or_else(falsch)?;
            let max = zahl(q, p, "seiten", SEITEN_ERSTBESTAND, 1..=SEITEN_MAX)?;
            return Ok(vec![self.listen_anfrage(
                ("published", format!("{von}..{bis}")),
                "published",
                max,
            )]);
        }
        match p.get("art").and_then(Value::as_str) {
            Some("veroeffentlicht") => {
                nur_felder(q, p, &["art", "von", "bis", "seiten"])?;
                let grenze = |feld: &str| {
                    p.get(feld)
                        .and_then(Value::as_str)
                        .and_then(bereichsgrenze)
                        .ok_or_else(falsch)
                };
                let ((von, von_t, von_datum), (bis, bis_t, bis_datum)) =
                    (grenze("von")?, grenze("bis")?);
                if von_datum != bis_datum || von_t > bis_t {
                    return Err(falsch());
                }
                let max = zahl(q, p, "seiten", SEITEN_ERSTBESTAND, 1..=SEITEN_MAX)?;
                Ok(vec![self.listen_anfrage(
                    ("published", format!("{von}..{bis}")),
                    "published",
                    max,
                )])
            }
            Some("geaendert") => {
                nur_felder(q, p, &["art", "tage", "ueberlappung_s", "seiten"])?;
                let beginn = aenderung_ab.ok_or_else(falsch)?;
                let max = zahl(q, p, "seiten", SEITEN_GEAENDERT, 1..=SEITEN_MAX)?;
                let bereich = format!("{}..{}", github_zeit(beginn), github_zeit(self.uhr.jetzt()));
                Ok(vec![self.listen_anfrage(
                    ("updated", bereich),
                    "updated",
                    max,
                )])
            }
            _ => Err(falsch()),
        }
    }

    /// Folgelink aus dem `Link`-Kopf, nur auf demselben Host wie die Basis.
    fn folgelink(&self, kopf: &HeaderMap, url: &str) -> Result<Option<String>, AbrufFehler> {
        let Some(link) = kopf.get(LINK).and_then(|w| w.to_str().ok()) else {
            return Ok(None);
        };
        let Some(naechste) = naechster_link(link) else {
            return Ok(None);
        };
        let gleich = match (Url::parse(&naechste), Url::parse(&self.basis)) {
            (Ok(n), Ok(b)) => n.scheme() == b.scheme() && n.host_str() == b.host_str(),
            _ => false,
        };
        if !gleich {
            return Err(AbrufFehler::Abruf {
                url: crate::http::ohne_abfrage(url),
                grund: format!(
                    "Folgelink auf fremden Host: {}",
                    crate::http::ohne_abfrage(&naechste)
                ),
            });
        }
        Ok(Some(naechste))
    }
}

/// `GHSA-xxxx-xxxx-xxxx` (Kleinbuchstaben und Ziffern).
pub fn ghsa_id_gueltig(id: &str) -> bool {
    let Some(rest) = id.strip_prefix("GHSA-") else {
        return false;
    };
    let teile: Vec<&str> = rest.split('-').collect();
    teile.len() == 3
        && teile.iter().all(|t| {
            t.len() == 4
                && t.bytes()
                    .all(|b| b.is_ascii_digit() || b.is_ascii_lowercase())
        })
}

/// Grenze eines `published`-Bereichs: Datum (`2022-05-17`) oder RFC-3339-
/// Zeitpunkt. Liefert (Text für die Suche, Vergleichszeit, ist Datum).
fn bereichsgrenze(text: &str) -> Option<(String, OffsetDateTime, bool)> {
    if text.len() == 10 {
        let d = parser::zeit::datum(text).ok()?;
        return Some((d.to_string(), d.midnight().assume_utc(), true));
    }
    let z = parser::zeit::zeitpunkt(text).ok()?;
    Some((github_zeit(z), z, false))
}

/// Zeitpunkt im Format der GitHub-Suche (`2026-12-20T02:00:00Z`).
fn github_zeit(z: OffsetDateTime) -> String {
    z.to_offset(time::UtcOffset::UTC)
        .format(format_description!(
            "[year]-[month]-[day]T[hour]:[minute]:[second]Z"
        ))
        .expect("formatierbar")
}

/// `<feld>_at` (z. B. `published_at`) des letzten Advisories einer Seite,
/// normalisiert auf das Format der Suche; `None`, wenn nicht lesbar.
fn letzte_zeit(inhalt: &[u8], feld: &str) -> Option<String> {
    let liste: Value = serde_json::from_slice(inhalt).ok()?;
    let text = liste
        .as_array()?
        .last()?
        .get(format!("{feld}_at"))?
        .as_str()?;
    parser::zeit::zeitpunkt(text).ok().map(github_zeit)
}

/// Adresse mit `rel="next"` aus einem `Link`-Kopf.
pub fn naechster_link(link: &str) -> Option<String> {
    link.split(',').find_map(|teil| {
        let (adresse, rest) = teil.trim().split_once(';')?;
        let ist_next = rest
            .split(';')
            .any(|p| p.trim().eq_ignore_ascii_case("rel=\"next\""));
        let adresse = adresse.trim().strip_prefix('<')?.strip_suffix('>')?;
        ist_next.then(|| adresse.to_owned())
    })
}

impl Abrufer for Ghsa {
    fn quelle_id(&self) -> &str {
        &self.quelle
    }

    fn anbieter(&self) -> &str {
        &self.anbieter
    }

    fn standard_takt(&self) -> Duration {
        Duration::from_secs(6 * 3600)
    }

    fn seiten<'a>(
        &'a self,
        auftrag: &'a Auftrag,
    ) -> Zukunft<'a, Result<Vec<Seitenanfrage>, AbrufFehler>> {
        Box::pin(async move {
            let p = &auftrag.parametersatz;
            let ab = if p.get("art").and_then(Value::as_str) == Some("geaendert")
                && p.get("ghsa").is_none()
                && p.get("quartal").is_none()
            {
                Some(
                    aenderungsbeginn(
                        self.buch.as_ref(),
                        &self.quelle,
                        p,
                        self.uhr.jetzt(),
                        RUECKBLICK_TAGE,
                    )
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
            kopf.insert(
                ACCEPT,
                HeaderValue::from_static("application/vnd.github+json"),
            );
            kopf.insert(
                HeaderName::from_static("x-github-api-version"),
                HeaderValue::from_static(API_VERSION),
            );
            if let Some(t) = &self.token {
                kopf.insert(AUTHORIZATION, t.kopfwert("Bearer ")?);
            }
            let einzeln = anfrage.daten["art"] == "einzeln";
            let Some((inhalt, antwortkopf)) = self
                .http
                .holen_mit_kopf(&anfrage.url, kopf, einzeln)
                .await?
            else {
                return Ok(Seite {
                    inhalt: Vec::new(),
                    weitere: Vec::new(),
                });
            };
            let mut weitere = Vec::new();
            if !einzeln && let Some(naechste) = self.folgelink(&antwortkopf, &anfrage.url)? {
                let seite = anfrage.daten["seite"].as_u64().unwrap_or(1);
                let max = anfrage.daten["max"].as_u64().unwrap_or(SEITEN_MAX);
                let feld = anfrage.daten["feld"].as_str().unwrap_or("published");
                if seite >= max {
                    // Nur für `published`: dort macht ein Stück mit Zeitpunkten weiter.
                    let weiter = match letzte_zeit(&inhalt, feld).filter(|_| feld == "published") {
                        Some(t) => format!(
                            "; geholt bis {feld} {t}, weiter mit {{\"art\": \"veroeffentlicht\", \"von\": \"{t}\", \"bis\": …}}"
                        ),
                        None => String::new(),
                    };
                    return Err(AbrufFehler::Abruf {
                        url: crate::http::ohne_abfrage(&anfrage.url),
                        grund: format!(
                            "mehr als {max} Seiten ({} Advisories): Zeitraum teilen \
                             (z. B. Wochen statt Quartal) oder 'seiten' erhöhen{weiter}",
                            max * JE_SEITE
                        ),
                    });
                }
                weitere.push(Seitenanfrage {
                    url: naechste,
                    daten: json!({ "art": "liste", "seite": seite + 1, "max": max, "feld": feld }),
                });
            }
            Ok(Seite { inhalt, weitere })
        })
    }

    fn zerlegen(&self, lieferung: &Lieferung) -> Result<Vec<Datensatz>, AbrufFehler> {
        datensaetze(parser::ghsa::zerlegen(&lieferung.inhalt))
    }

    fn wiederholung(&self) -> Wiederholung {
        self.wiederholung
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn link_kopf() {
        let k = "<https://api.github.com/advisories?type=reviewed&per_page=100&after=Y3Vyc29y>; \
                 rel=\"next\"";
        assert_eq!(
            naechster_link(k).as_deref(),
            Some("https://api.github.com/advisories?type=reviewed&per_page=100&after=Y3Vyc29y")
        );
        let zwei = "<https://x/a?before=1>; rel=\"prev\", <https://x/a?after=2>; rel=\"next\"";
        assert_eq!(naechster_link(zwei).as_deref(), Some("https://x/a?after=2"));
        assert_eq!(naechster_link("<https://x/a?before=1>; rel=\"prev\""), None);
        assert_eq!(naechster_link(""), None);
    }

    #[test]
    fn ids() {
        assert!(ghsa_id_gueltig("GHSA-4j9p-q6f9-vmwg"));
        for falsch in [
            "GHSA-4j9p-q6f9",
            "GHSA-4J9P-q6f9-vmwg",
            "CVE-2026-1",
            "GHSA-4j9p-q6f9-vmw/",
        ] {
            assert!(!ghsa_id_gueltig(falsch), "{falsch}");
        }
    }

    #[test]
    fn zeitformat() {
        let z = time::macros::datetime!(2026-12-20 02:00:00.75 +01:00);
        assert_eq!(github_zeit(z), "2026-12-20T01:00:00Z");
    }
}
