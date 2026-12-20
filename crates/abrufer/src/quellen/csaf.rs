//! Generischer CSAF-2.0-Abrufer für zwei Quellen:
//!
//! - `csaf_aggregator` ([`Modus::Aggregator`]): beliebige Anbieter aus einem
//!   CSAF-Aggregator-Verzeichnis (`aggregator.json`). Jeder Parametersatz nennt
//!   einen Herausgeber (`"herausgeber": "<kennung>"`); so lassen sich Anbieter
//!   in der Konfiguration einzeln an- und abschalten. Schlüssel
//!   `<kennung>:<tracking.id>`.
//! - `bsi_wid` ([`Modus::Verzeichnis`]): ein festes CSAF-Verzeichnis mit
//!   `changes.csv` (die WID-Sicherheitshinweise des BSI). Schlüssel
//!   `<tracking.id>`.
//!
//! **Kette (Aggregator).** `aggregator.json` → Eintrag, dessen Kennung (erster
//! Teil der registrierten Domain der Metadaten-Adresse bzw. des
//! `publisher.namespace`, siehe [`parser::csaf::kennungen`]) dem Herausgeber
//! entspricht (genau einer, sonst Fehler) → `provider-metadata.json` →
//! Dokumentlisten (nur TLP:WHITE/CLEAR, keine VEX, Verzeichnisse vor Feeds) →
//! je Verzeichnis die `changes.csv`, je ROLIE-Feed erst ein Versuch mit der
//! `changes.csv` im Verzeichnis des Feeds (klein), bei Fehlschlag der Feed
//! selbst → Dokumente. Anbieter, die nicht im Aggregator stehen, aber einen
//! eigenen CSAF-Anbieter betreiben, kennt eine Zusatztabelle ([`ZUSATZ`]).
//! Ausgeschlossen sind Kennungen mit eigener Quelle ([`AUSGESCHLOSSEN`]).
//!
//! **Adressen.** Die Metadaten-Adresse aus dem Aggregator und die Listen aus
//! den Metadaten müssen `https` sein und einen Domainnamen haben (keine
//! IP-Adresse), Dokumente zusätzlich zur registrierten Domain ihrer Liste
//! gehören. Gleicher Ursprung (Schema, Host, Port) wie die verweisende Seite
//! ist immer erlaubt.
//! Weiterleitungen werden mit derselben Regel geprüft, jeweils gegen die
//! vorige Adresse (`Http::holen_geprueft`).
//!
//! Parametersätze (im Aggregator-Modus jeweils mit `herausgeber`):
//! - `{"art": "geaendert", "tage": N, "ueberlappung_s": S, "hoechstens": M}`
//!   (im Takt): Dokumente, die seit dem letzten Erfolg − S Sekunden geändert
//!   wurden (Standard S = 2 Tage, weil manche Anbieter den Zeitpunkt auf den
//!   Tagesbeginn zurückdatieren), ohne bekannten Erfolg N Tage zurück. Schon
//!   in einem erfolgreichen Lauf geholte Dokumente mit unverändertem Zeitpunkt
//!   holt die Überlappung nicht erneut (Merker im Prozess). Rückstand bei
//!   Obergrenze und Byte-Grenze wie beim Red-Hat-Abrufer.
//! - `{"jahr": J, "teile": T, "teil": K}` (Erstbestand): Dokumente des Jahres
//!   J (Jahresverzeichnis im Pfad, sonst Jahr des Zeitpunkts), aufgeteilt über
//!   einen Streuwert des Dateinamens.
//! - `{"art": "voll", "teile": T, "teil": K}` (Erstbestand kleiner Anbieter).
//! - `{"von": "…", "bis": "…", "teile": T, "teil": K}`: Zeitraum.
//! - `{"dokument": "2026/wid-sec-w-2026-5424.json"}` (nur Verzeichnis-Modus).
//!
//! Prüfsummen (`.sha256`/`.sha512`) und Signaturen prüft der Abrufer nicht
//! (das verdoppelte die Anfragen); die Dokumente kommen über TLS vom Anbieter.

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use parser::csaf::{self as pc, Dokumentliste, Listeneintrag};
use reqwest::Url;
use reqwest::header::{ACCEPT, HeaderMap, HeaderValue};
use serde_json::{Value, json};
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

use super::{mit_warnungen, nur_felder, parameterfehler, zahl, zerlegfehler};
use crate::http::Http;
use crate::{
    AbrufFehler, Abrufer, Auftrag, Datensatz, IntakeBuch, Lieferung, Seite, Seitenanfrage, Uhr,
    Wiederholung, Zukunft,
};

/// Aggregator-Verzeichnis des BSI.
pub const AGGREGATOR_URL: &str =
    "https://wid.cert-bund.de/.well-known/csaf-aggregator/aggregator.json";
/// Verzeichnis der öffentlichen BSI-Dokumente (WID und CVD) mit `changes.csv`.
pub const BSI_WID_URL: &str = "https://wid.cert-bund.de/.well-known/csaf/white/";
/// Anbieter mit eigenem CSAF-Anbieter außerhalb des Aggregators.
pub const ZUSATZ: [(&str, &str); 2] = [
    (
        "paloaltonetworks",
        "https://security.paloaltonetworks.com/.well-known/csaf/provider-metadata.json",
    ),
    (
        "suse",
        "https://www.suse.com/.well-known/csaf/provider-metadata.json",
    ),
];
/// Kennungen mit eigener Quelle (`rhel_csaf`/`rhel_vex`, `bsi_wid`).
pub const AUSGESCHLOSSEN: [&str; 3] = ["redhat", "cert-bund", "bund"];
/// Byte-Grenze je Abruf (siehe Red-Hat-Abrufer); CSAF-Advisories sind meist
/// unter 1 MB.
pub const BUDGET: u64 = 128 * 1024 * 1024;
pub const UEBERLAPPUNG_S: u64 = 2 * 86400;
pub const UEBERLAPPUNG_MAX: u64 = 7 * 86400;
pub const TAGE: u64 = 2;
pub const TAGE_MAX: u64 = 30;
pub const HOECHSTENS: u64 = 500;
pub const HOECHSTENS_MAX: u64 = 5000;
pub const TEILE_MAX: u64 = 1000;

/// Wie die Quelle zu ihren Dokumentlisten kommt.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Modus {
    /// Basis ist ein `aggregator.json`, Parametersätze nennen den Herausgeber.
    Aggregator,
    /// Basis ist ein Verzeichnis mit `changes.csv`.
    Verzeichnis,
}

/// Stand eines Takt-Parametersatzes zwischen zwei Läufen.
#[derive(Debug, Clone, Default)]
struct Merker {
    erfolg_vorher: Option<OffsetDateTime>,
    ab_lauf: Option<OffsetDateTime>,
    rest_ab: Option<OffsetDateTime>,
    /// Im laufenden Lauf angefragte Dokumente (Adresse → Zeitpunkt).
    offen: HashMap<String, OffsetDateTime>,
    /// In erfolgreichen Läufen geholte Dokumente.
    bestaetigt: HashMap<String, OffsetDateTime>,
}

pub struct Csaf {
    quelle: String,
    anbieter: String,
    basis: String,
    modus: Modus,
    zusatz: Vec<(String, String)>,
    uhr: Arc<dyn Uhr>,
    http: Http,
    wiederholung: Wiederholung,
    buch: Option<Arc<dyn IntakeBuch>>,
    budget: u64,
    /// Je laufendem Parametersatz verbrauchte Rohbytes und ausgelassene
    /// Dokumente (die Sätze einer Quelle laufen im Planer gleichzeitig).
    laeufe: Mutex<HashMap<String, (u64, u64)>>,
    merker: Mutex<HashMap<String, Merker>>,
    /// Adressen der Listen-Seiten (erzeugen keine Sätze). Wird nicht geleert:
    /// je Herausgeber nur wenige Adressen, und Sätze einer Quelle laufen
    /// gleichzeitig.
    listen: Mutex<HashSet<String>>,
}

impl std::fmt::Debug for Csaf {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Csaf")
            .field("quelle", &self.quelle)
            .field("anbieter", &self.anbieter)
            .field("basis", &self.basis)
            .field("modus", &self.modus)
            .field("budget", &self.budget)
            .field("buch", &self.buch.is_some())
            .finish_non_exhaustive()
    }
}

fn zeit_text(t: OffsetDateTime) -> String {
    t.format(&Rfc3339).unwrap_or_else(|_| t.to_string())
}

fn zeit_aus(daten: &Value, feld: &str) -> Result<Option<OffsetDateTime>, AbrufFehler> {
    daten[feld]
        .as_str()
        .map(|t| parser::zeit::zeitpunkt(t).map_err(zerlegfehler))
        .transpose()
}

fn ursprung(url: &str) -> Option<(String, String, u16)> {
    let u = Url::parse(url).ok()?;
    Some((
        u.scheme().to_owned(),
        u.host_str()?.to_ascii_lowercase(),
        u.port_or_known_default()?,
    ))
}

fn gleicher_ursprung(ziel: &str, eltern: &str) -> bool {
    ursprung(ziel).is_some_and(|z| Some(z) == ursprung(eltern))
}

/// `https` mit Domainnamen (Metadaten aus dem Aggregator, Listen aus den
/// Metadaten) oder gleicher Ursprung wie die verweisende Seite.
pub fn verweis_erlaubt(ziel: &str, eltern: &str) -> bool {
    gleicher_ursprung(ziel, eltern)
        || (ziel.starts_with("https://")
            && Url::parse(ziel).is_ok()
            && pc::host(ziel).is_some_and(|h| pc::registrierte_domain(&h).is_some()))
}

/// Wie [`verweis_erlaubt`], dazu dieselbe registrierte Domain wie die Liste
/// (Dokumente).
pub fn dokument_erlaubt(ziel: &str, liste: &str) -> bool {
    let domain = |u: &str| pc::host(u).and_then(|h| pc::registrierte_domain(&h));
    gleicher_ursprung(ziel, liste)
        || (verweis_erlaubt(ziel, liste) && domain(ziel).is_some() && domain(ziel) == domain(liste))
}

/// Weiterleitungsregel für Listen, Feeds und Metadaten.
fn verweis_regel(neu: &Url, alt: &Url) -> bool {
    verweis_erlaubt(neu.as_str(), alt.as_str())
}

fn verzeichnis_von(feed: &str) -> Option<String> {
    feed.rfind('/').map(|i| feed[..=i].to_owned())
}

impl Csaf {
    pub fn neu(
        quelle: &str,
        anbieter: &str,
        basis: &str,
        modus: Modus,
        uhr: Arc<dyn Uhr>,
        http: Http,
    ) -> Self {
        let basis = match modus {
            Modus::Verzeichnis if !basis.ends_with('/') => format!("{basis}/"),
            _ => basis.to_owned(),
        };
        Self {
            quelle: quelle.to_owned(),
            anbieter: anbieter.to_owned(),
            basis,
            modus,
            zusatz: ZUSATZ
                .iter()
                .map(|(k, u)| ((*k).to_owned(), (*u).to_owned()))
                .collect(),
            uhr,
            http,
            wiederholung: Wiederholung::STANDARD,
            buch: None,
            budget: BUDGET,
            laeufe: Mutex::new(HashMap::new()),
            merker: Mutex::new(HashMap::new()),
            listen: Mutex::new(HashSet::new()),
        }
    }

    pub fn mit_wiederholung(mut self, w: Wiederholung) -> Self {
        self.wiederholung = w;
        self
    }

    pub fn mit_buch(mut self, buch: Arc<dyn IntakeBuch>) -> Self {
        self.buch = Some(buch);
        self
    }

    pub fn mit_budget(mut self, bytes: u64) -> Self {
        self.budget = bytes;
        self
    }

    /// Ersetzt die Zusatztabelle (Tests).
    pub fn mit_zusatz(mut self, zusatz: &[(&str, &str)]) -> Self {
        self.zusatz = zusatz
            .iter()
            .map(|(k, u)| ((*k).to_owned(), (*u).to_owned()))
            .collect();
        self
    }

    fn merker_aendern(&self, schluessel: &Value, f: impl FnOnce(&mut Merker)) {
        let Some(s) = schluessel.as_str() else { return };
        let mut m = self.merker.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(e) = m.get_mut(s) {
            f(e);
        }
    }

    fn rest_merken(&self, schluessel: &Value, zeit: Option<OffsetDateTime>) {
        if let Some(z) = zeit {
            self.merker_aendern(schluessel, |m| {
                m.rest_ab = Some(m.rest_ab.map_or(z, |r| r.min(z)));
            });
        }
    }

    async fn aenderungsbeginn(&self, p: &Value) -> Result<OffsetDateTime, AbrufFehler> {
        let tage = zahl(&self.quelle, p, "tage", TAGE, 1..=TAGE_MAX)?;
        let ueberlappung = zahl(
            &self.quelle,
            p,
            "ueberlappung_s",
            UEBERLAPPUNG_S,
            0..=UEBERLAPPUNG_MAX,
        )?;
        let letzter = match &self.buch {
            Some(b) => b
                .letzter_erfolg(&self.quelle, p)
                .await
                .map_err(|e| AbrufFehler::Abruf {
                    url: "datenbank".into(),
                    grund: format!("letzter Erfolg: {e}"),
                })?,
            None => None,
        };
        let basis = match letzter {
            Some(t) => t - time::Duration::seconds(ueberlappung as i64),
            None => self.uhr.jetzt() - time::Duration::days(tage as i64),
        };
        let schluessel = p.to_string();
        let mut alle = self.merker.lock().unwrap_or_else(PoisonError::into_inner);
        let mut m = alle.remove(&schluessel).unwrap_or_default();
        let mut ab = basis;
        if let Some(lauf) = m.ab_lauf {
            if letzter.is_some() && letzter != m.erfolg_vorher {
                // Der letzte Lauf war erfolgreich: seine Dokumente gelten als geholt.
                let offen = std::mem::take(&mut m.offen);
                m.bestaetigt.extend(offen);
                if let Some(r) = m.rest_ab {
                    tracing::info!(quelle = %self.quelle, rueckstand_ab = %r, "hole Rückstand nach");
                    ab = ab.min(r);
                }
            } else {
                m.offen.clear();
                if letzter.is_some() {
                    tracing::warn!(quelle = %self.quelle, ab = %lauf, "letzter Lauf ohne Erfolg, wiederhole ab dessen Beginn");
                    ab = ab.min(lauf);
                }
                if let Some(r) = m.rest_ab {
                    ab = ab.min(r);
                }
            }
        }
        m.bestaetigt.retain(|_, z| *z >= ab);
        m.erfolg_vorher = letzter;
        m.ab_lauf = Some(ab);
        m.rest_ab = None;
        alle.insert(schluessel, m);
        Ok(ab)
    }

    fn teilung(&self, p: &Value) -> Result<(u64, u64), AbrufFehler> {
        let teile = zahl(&self.quelle, p, "teile", 1, 1..=TEILE_MAX)?;
        let teil = zahl(&self.quelle, p, "teil", 0, 0..=teile - 1)?;
        Ok((teile, teil))
    }

    fn felder<'a>(&self, eigene: &[&'a str]) -> Vec<&'a str> {
        let mut f = eigene.to_vec();
        if self.modus == Modus::Aggregator {
            f.push("herausgeber");
        }
        f
    }

    /// Herausgeber-Kennung (Aggregator-Modus) aus dem Parametersatz.
    fn herausgeber<'a>(&self, p: &'a Value) -> Result<Option<&'a str>, AbrufFehler> {
        if self.modus == Modus::Verzeichnis {
            return Ok(None);
        }
        let k = p
            .get("herausgeber")
            .and_then(Value::as_str)
            .filter(|k| pc::kennung_gueltig(k))
            .ok_or_else(|| {
                AbrufFehler::Parametersatz(format!(
                    "{}: 'herausgeber' fehlt oder ist ungültig: {p}",
                    self.quelle
                ))
            })?;
        if AUSGESCHLOSSEN.contains(&k) {
            return Err(AbrufFehler::Parametersatz(format!(
                "{}: '{k}' hat eine eigene Quelle: {p}",
                self.quelle
            )));
        }
        Ok(Some(k))
    }

    async fn seiten_zu(&self, p: &Value) -> Result<Vec<Seitenanfrage>, AbrufFehler> {
        let falsch = || parameterfehler(&self.quelle, p);
        let lauf = p.to_string();
        self.laeufe
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(lauf.clone(), (0, 0));
        let herausgeber = self.herausgeber(p)?;
        if let Some(pfad) = p.get("dokument") {
            if self.modus != Modus::Verzeichnis {
                return Err(falsch());
            }
            nur_felder(&self.quelle, p, &["dokument"])?;
            let pfad = pfad
                .as_str()
                .filter(|t| pc::pfad_sicher(t))
                .ok_or_else(falsch)?;
            return Ok(vec![self.dokument(
                format!("{}{pfad}", self.basis),
                None,
                &Value::Null,
                &lauf,
            )]);
        }
        let mut auswahl = json!({});
        if let Some(jahr) = p.get("jahr") {
            nur_felder(&self.quelle, p, &self.felder(&["jahr", "teile", "teil"]))?;
            let jahr = jahr
                .as_u64()
                .filter(|j| (1990..=2100).contains(j))
                .ok_or_else(falsch)?;
            let (teile, teil) = self.teilung(p)?;
            auswahl = json!({ "jahr": jahr, "teile": teile, "teil": teil });
        } else if p.get("von").is_some() || p.get("bis").is_some() {
            nur_felder(
                &self.quelle,
                p,
                &self.felder(&["von", "bis", "teile", "teil"]),
            )?;
            let zeit = |feld: &str| {
                p.get(feld)
                    .and_then(Value::as_str)
                    .and_then(|t| parser::zeit::zeitpunkt(t).ok())
                    .ok_or_else(falsch)
            };
            let (von, bis) = (zeit("von")?, zeit("bis")?);
            if von > bis {
                return Err(falsch());
            }
            let (teile, teil) = self.teilung(p)?;
            auswahl = json!({
                "ab": zeit_text(von), "bis": zeit_text(bis), "teile": teile, "teil": teil,
            });
        } else {
            match p.get("art").and_then(Value::as_str) {
                Some("geaendert") => {
                    nur_felder(
                        &self.quelle,
                        p,
                        &self.felder(&["art", "tage", "ueberlappung_s", "hoechstens"]),
                    )?;
                    let hoechstens = zahl(
                        &self.quelle,
                        p,
                        "hoechstens",
                        HOECHSTENS,
                        1..=HOECHSTENS_MAX,
                    )?;
                    let ab = self.aenderungsbeginn(p).await?;
                    auswahl = json!({
                        "ab": zeit_text(ab), "hoechstens": hoechstens, "merker": p.to_string(),
                    });
                }
                Some("voll") => {
                    nur_felder(&self.quelle, p, &self.felder(&["art", "teile", "teil"]))?;
                    let (teile, teil) = self.teilung(p)?;
                    auswahl = json!({ "teile": teile, "teil": teil });
                }
                _ => return Err(falsch()),
            }
        }
        auswahl["lauf"] = json!(lauf);
        let anfrage = match herausgeber {
            None => Seitenanfrage {
                url: format!("{}changes.csv", self.basis),
                daten: json!({ "art": "liste", "verzeichnis": self.basis, "auswahl": auswahl }),
            },
            Some(k) => match self.zusatz.iter().find(|(z, _)| z == k) {
                Some((_, url)) => Seitenanfrage {
                    url: url.clone(),
                    daten: json!({ "art": "metadaten", "auswahl": auswahl }),
                },
                None => Seitenanfrage {
                    url: self.basis.clone(),
                    daten: json!({ "art": "aggregator", "herausgeber": k, "auswahl": auswahl }),
                },
            },
        };
        Ok(vec![anfrage])
    }

    fn dokument(
        &self,
        url: String,
        zeit: Option<OffsetDateTime>,
        merker: &Value,
        lauf: &str,
    ) -> Seitenanfrage {
        Seitenanfrage {
            daten: json!({
                "art": "dokument",
                "adresse": url,
                "zeit": zeit.map(zeit_text),
                "merker": merker,
                "lauf": lauf,
            }),
            url,
        }
    }

    fn weiter(&self, url: String, art: &str, daten: &Value, extra: Value) -> Seitenanfrage {
        let mut d = json!({ "art": art, "auswahl": daten["auswahl"] });
        if let (Some(d), Some(e)) = (d.as_object_mut(), extra.as_object()) {
            d.extend(e.clone());
        }
        Seitenanfrage { url, daten: d }
    }

    fn aggregator_auswerten(
        &self,
        url: &str,
        inhalt: &[u8],
        daten: &Value,
    ) -> Result<Vec<Seitenanfrage>, AbrufFehler> {
        let k = daten["herausgeber"].as_str().unwrap_or_default();
        let eintraege = pc::aggregator(inhalt).map_err(zerlegfehler)?;
        let treffer: Vec<_> = eintraege
            .iter()
            .filter(|e| pc::kennungen(e).contains(k))
            .collect();
        let e = match treffer.as_slice() {
            [e] => e,
            [] => {
                return Err(AbrufFehler::Zerlegen(format!(
                    "{}: Herausgeber '{k}' nicht im Aggregator",
                    self.quelle
                )));
            }
            _ => {
                return Err(AbrufFehler::Zerlegen(format!(
                    "{}: Herausgeber '{k}' mehrdeutig im Aggregator ({} Treffer)",
                    self.quelle,
                    treffer.len()
                )));
            }
        };
        if !verweis_erlaubt(&e.metadaten, url) {
            return Err(AbrufFehler::Zerlegen(format!(
                "{}: Metadaten-Adresse von '{k}' abgelehnt: {}",
                self.quelle, e.metadaten
            )));
        }
        tracing::info!(quelle = %self.quelle, herausgeber = k, name = %e.name, metadaten = %e.metadaten, "Herausgeber gefunden");
        Ok(vec![self.weiter(
            e.metadaten.clone(),
            "metadaten",
            daten,
            json!({}),
        )])
    }

    fn metadaten_auswerten(
        &self,
        url: &str,
        inhalt: &[u8],
        daten: &Value,
    ) -> Result<Vec<Seitenanfrage>, AbrufFehler> {
        let m = pc::metadaten(inhalt).map_err(zerlegfehler)?;
        for u in &m.uebergangen {
            tracing::debug!(quelle = %self.quelle, liste = %u, "Liste übergangen");
        }
        let mut weitere = Vec::new();
        let mut verzeichnisse = HashSet::new();
        for l in m.listen {
            let (Dokumentliste::Verzeichnis(ziel) | Dokumentliste::Rolie(ziel)) = &l;
            if !verweis_erlaubt(ziel, url) {
                tracing::warn!(quelle = %self.quelle, liste = %ziel, "Liste mit unzulässiger Adresse übergangen");
                continue;
            }
            match l {
                Dokumentliste::Verzeichnis(v) => {
                    if verzeichnisse.insert(v.clone()) {
                        weitere.push(self.weiter(
                            format!("{v}changes.csv"),
                            "liste",
                            daten,
                            json!({ "verzeichnis": v }),
                        ));
                    }
                }
                Dokumentliste::Rolie(feed) => {
                    let Some(v) = verzeichnis_von(&feed) else {
                        continue;
                    };
                    if verzeichnisse.insert(v.clone()) {
                        weitere.push(self.weiter(
                            format!("{v}changes.csv"),
                            "versuch",
                            daten,
                            json!({ "verzeichnis": v, "feed": feed }),
                        ));
                    }
                }
            }
        }
        if weitere.is_empty() {
            return Err(AbrufFehler::Zerlegen(format!(
                "{}: keine nutzbare Dokumentliste in {url}",
                self.quelle
            )));
        }
        Ok(weitere)
    }

    /// Dokumente laut Liste und Auswahl, älteste zuerst. `eintraege` tragen
    /// absolute Adressen; `liste` ist die Adresse der Liste.
    fn auswahl(
        &self,
        liste: &str,
        eintraege: Vec<Listeneintrag>,
        daten: &Value,
    ) -> Result<Vec<Seitenanfrage>, AbrufFehler> {
        let a = &daten["auswahl"];
        let ab = zeit_aus(a, "ab")?;
        let bis = zeit_aus(a, "bis")?;
        let jahr = a["jahr"].as_u64();
        let teile = a["teile"].as_u64().unwrap_or(1).max(1);
        let teil = a["teil"].as_u64().unwrap_or(0);
        let merker = &a["merker"];
        let mut fremd = 0usize;
        let mut gewaehlt: Vec<_> = eintraege
            .into_iter()
            .filter(|e| {
                let ok = dokument_erlaubt(&e.adresse, liste);
                fremd += usize::from(!ok);
                ok
            })
            .filter(|e| {
                ab.is_none_or(|a| e.zeit >= a)
                    && bis.is_none_or(|b| e.zeit <= b)
                    && jahr.is_none_or(|j| {
                        pc::jahr_aus_pfad(&e.adresse).map_or(i64::from(e.zeit.year()), i64::from)
                            == j as i64
                    })
                    && (teile == 1 || pc::streuwert(&e.adresse) % teile == teil)
            })
            .collect();
        if fremd > 0 {
            tracing::warn!(quelle = %self.quelle, %liste, fremd, "Dokumente mit fremder Adresse übergangen");
        }
        // Gleiche Adresse mehrfach (ROLIE kennt Versionen): die jüngste zählt.
        gewaehlt.sort_by(|a, b| a.adresse.cmp(&b.adresse).then(b.zeit.cmp(&a.zeit)));
        gewaehlt.dedup_by(|b, a| a.adresse == b.adresse);
        if merker.is_string() {
            let alle = self.merker.lock().unwrap_or_else(PoisonError::into_inner);
            if let Some(m) = merker.as_str().and_then(|s| alle.get(s)) {
                let vorher = gewaehlt.len();
                gewaehlt.retain(|e| m.bestaetigt.get(&e.adresse) != Some(&e.zeit));
                if vorher > gewaehlt.len() {
                    tracing::debug!(quelle = %self.quelle, schon = vorher - gewaehlt.len(), "Überlappung: schon geholte Dokumente übergangen");
                }
            }
        }
        gewaehlt.sort_by(|a, b| a.zeit.cmp(&b.zeit).then_with(|| a.adresse.cmp(&b.adresse)));
        if let Some(hoechstens) = a["hoechstens"].as_u64()
            && gewaehlt.len() as u64 > hoechstens
        {
            let rest = gewaehlt.split_off(hoechstens as usize);
            tracing::warn!(
                quelle = %self.quelle,
                hoechstens,
                rest = rest.len(),
                von = %rest[0].zeit,
                "Rückstand: mehr geänderte Dokumente als erlaubt, Rest im nächsten Lauf"
            );
            self.rest_merken(merker, Some(rest[0].zeit));
        }
        self.merker_aendern(merker, |m| {
            m.offen
                .extend(gewaehlt.iter().map(|e| (e.adresse.clone(), e.zeit)));
        });
        if gewaehlt.is_empty() {
            tracing::info!(quelle = %self.quelle, %liste, "kein Dokument in der Auswahl");
        }
        Ok(gewaehlt
            .into_iter()
            .map(|e| {
                self.dokument(
                    e.adresse,
                    Some(e.zeit),
                    merker,
                    a["lauf"].as_str().unwrap_or_default(),
                )
            })
            .collect())
    }

    /// `changes.csv` mit relativen Pfaden → absolute Adressen.
    fn aenderungen(
        &self,
        inhalt: &[u8],
        verzeichnis: &str,
    ) -> parser::Ergebnis<Vec<Listeneintrag>> {
        let (e, falsch) = pc::aenderungen_mit(inhalt, pc::pfad_sicher)?;
        if falsch > 0 {
            tracing::warn!(quelle = %self.quelle, falsch, %verzeichnis, "unbrauchbare Zeilen in changes.csv");
        }
        Ok(e.into_iter()
            .map(|e| Listeneintrag {
                adresse: format!("{verzeichnis}{}", e.adresse),
                zeit: e.zeit,
            })
            .collect())
    }

    async fn dokument_holen(&self, anfrage: &Seitenanfrage) -> Result<Vec<u8>, AbrufFehler> {
        let merker = &anfrage.daten["merker"];
        let lauf = anfrage.daten["lauf"].as_str().unwrap_or_default();
        let ueber = {
            let mut l = self.laeufe.lock().unwrap_or_else(PoisonError::into_inner);
            let e = l.entry(lauf.to_owned()).or_default();
            if e.0 >= self.budget {
                e.1 += 1;
                Some(e.1)
            } else {
                None
            }
        };
        if let Some(n) = ueber {
            let zeit = zeit_aus(&anfrage.daten, "zeit")?;
            if merker.is_string() {
                self.rest_merken(merker, zeit);
                self.merker_aendern(merker, |m| {
                    m.offen.remove(&anfrage.url);
                });
                if n == 1 {
                    tracing::warn!(quelle = %self.quelle, budget = self.budget, url = %anfrage.url, "Rückstand: Byte-Grenze erreicht, Rest im nächsten Lauf");
                }
            } else {
                tracing::warn!(quelle = %self.quelle, budget = self.budget, url = %anfrage.url, ausgelassen = n, "Byte-Grenze erreicht, Dokument ausgelassen (feiner teilen)");
            }
            return Ok(Vec::new());
        }
        let regel = |neu: &Url, alt: &Url| dokument_erlaubt(neu.as_str(), alt.as_str());
        match self
            .http
            .holen_geprueft(&anfrage.url, json_kopf(), true, &regel)
            .await?
        {
            Some(inhalt) => {
                self.laeufe
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .entry(lauf.to_owned())
                    .or_default()
                    .0 += inhalt.len() as u64;
                Ok(inhalt)
            }
            None => {
                tracing::warn!(quelle = %self.quelle, url = %anfrage.url, "CSAF-Dokument nicht gefunden (404)");
                Ok(Vec::new())
            }
        }
    }

    async fn liste_holen(&self, anfrage: &Seitenanfrage) -> Result<Seite, AbrufFehler> {
        let d = &anfrage.daten;
        self.listen
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(anfrage.url.clone());
        let art = d["art"].as_str().unwrap_or_default();
        if art == "versuch" {
            // changes.csv neben einem ROLIE-Feed: klein, aber nicht Pflicht.
            let verzeichnis = d["verzeichnis"].as_str().unwrap_or_default();
            let mut kopf = HeaderMap::new();
            kopf.insert(ACCEPT, HeaderValue::from_static("text/csv"));
            let versuch = match self
                .http
                .holen_geprueft(&anfrage.url, kopf, true, &verweis_regel)
                .await
            {
                Ok(Some(b)) => self.aenderungen(&b, verzeichnis).map_err(|e| e.to_string()),
                Ok(None) => Err("404".into()),
                Err(e) => Err(e.to_string()),
            };
            return match versuch {
                Ok(e) => Ok(Seite {
                    inhalt: Vec::new(),
                    weitere: self.auswahl(&anfrage.url, e, d)?,
                }),
                Err(grund) => {
                    tracing::info!(quelle = %self.quelle, url = %anfrage.url, %grund, "keine changes.csv, lese ROLIE-Feed");
                    let feed = d["feed"].as_str().unwrap_or_default().to_owned();
                    Ok(Seite {
                        inhalt: Vec::new(),
                        weitere: vec![self.weiter(feed, "rolie", d, json!({}))],
                    })
                }
            };
        }
        let kopf = if art == "liste" {
            let mut k = HeaderMap::new();
            k.insert(ACCEPT, HeaderValue::from_static("text/csv"));
            k
        } else {
            json_kopf()
        };
        let inhalt = self
            .http
            .holen_geprueft(&anfrage.url, kopf, false, &verweis_regel)
            .await?
            .unwrap_or_default();
        let weitere = match art {
            "aggregator" => self.aggregator_auswerten(&anfrage.url, &inhalt, d)?,
            "metadaten" => self.metadaten_auswerten(&anfrage.url, &inhalt, d)?,
            "liste" => {
                let v = d["verzeichnis"].as_str().unwrap_or_default();
                let e = self.aenderungen(&inhalt, v).map_err(zerlegfehler)?;
                self.auswahl(&anfrage.url, e, d)?
            }
            "rolie" => {
                let (e, falsch) = pc::rolie_liste(&inhalt).map_err(zerlegfehler)?;
                if falsch > 0 {
                    tracing::warn!(quelle = %self.quelle, falsch, url = %anfrage.url, "unbrauchbare Einträge im ROLIE-Feed");
                }
                self.auswahl(&anfrage.url, e, d)?
            }
            _ => return Err(parameterfehler(&self.quelle, d)),
        };
        Ok(Seite { inhalt, weitere })
    }
}

fn json_kopf() -> HeaderMap {
    let mut kopf = HeaderMap::new();
    kopf.insert(ACCEPT, HeaderValue::from_static("application/json"));
    kopf
}

impl Abrufer for Csaf {
    fn quelle_id(&self) -> &str {
        &self.quelle
    }

    fn anbieter(&self) -> &str {
        &self.anbieter
    }

    fn standard_takt(&self) -> Duration {
        match self.modus {
            Modus::Verzeichnis => Duration::from_secs(2 * 3600),
            Modus::Aggregator => Duration::from_secs(6 * 3600),
        }
    }

    fn seiten<'a>(
        &'a self,
        auftrag: &'a Auftrag,
    ) -> Zukunft<'a, Result<Vec<Seitenanfrage>, AbrufFehler>> {
        Box::pin(async move { self.seiten_zu(&auftrag.parametersatz).await })
    }

    fn seite_holen<'a>(
        &'a self,
        anfrage: &'a Seitenanfrage,
    ) -> Zukunft<'a, Result<Seite, AbrufFehler>> {
        Box::pin(async move {
            if anfrage.daten["art"] == "dokument" {
                let inhalt = self.dokument_holen(anfrage).await?;
                Ok(Seite {
                    inhalt,
                    weitere: Vec::new(),
                })
            } else {
                self.liste_holen(anfrage).await
            }
        })
    }

    fn zerlegen(&self, lieferung: &Lieferung) -> Result<Vec<Datensatz>, AbrufFehler> {
        let ist_liste = self
            .listen
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .contains(&lieferung.url);
        if ist_liste || lieferung.inhalt.is_empty() || lieferung.url.ends_with(".csv") {
            return Ok(Vec::new());
        }
        let praefix = match self.modus {
            Modus::Aggregator => lieferung.parametersatz["herausgeber"].as_str(),
            Modus::Verzeichnis => None,
        };
        match pc::advisory_zerlegen(&lieferung.inhalt, praefix) {
            Ok(mut z) => {
                z.saetze.retain(|s| match s.inhalt["tlp"].as_str() {
                    None => true,
                    Some(t) if matches!(t.to_ascii_uppercase().as_str(), "WHITE" | "CLEAR") => true,
                    Some(t) => {
                        tracing::warn!(quelle = %self.quelle, url = %lieferung.url, tlp = t, "CSAF-Dokument nicht öffentlich, verworfen");
                        false
                    }
                });
                mit_warnungen(&self.quelle, Ok(z))
            }
            Err(e) => {
                // Listen (Aggregator, Metadaten, Feeds) aus gespeicherten
                // Rohdaten sind keine Advisories; kaputte Dokumente sollen den
                // Takt nicht dauerhaft scheitern lassen.
                if !e.to_string().contains("missing field `document`") {
                    tracing::warn!(quelle = %self.quelle, url = %lieferung.url, fehler = %e, "CSAF-Dokument nicht zerlegbar, übersprungen");
                }
                Ok(Vec::new())
            }
        }
    }

    fn wiederholung(&self) -> Wiederholung {
        self.wiederholung
    }
}
