//! Shadowserver Reports-API: Berichte zu den eigenen Netzen.
//!
//! Braucht API-Schlüssel und Secret (Konfiguration als `<schlüssel>:<secret>`);
//! ohne beides wird die Quelle nicht eingeplant. Ablauf je Lauf:
//!
//! 1. `POST <api>/reports/list` mit JSON-Rumpf `{"apikey", "date", "limit"}`;
//!    signiert wird genau dieser Rumpf mit HMAC-SHA256 (Secret als Schlüssel),
//!    hex im Kopf `HMAC2`. Das Secret steht nie in einer Adresse oder Meldung.
//! 2. Je gelisteten Bericht `GET <download>/<id>` (CSV). Die Kennung wird
//!    geprüft ([`parser::shadowserver::id_gueltig`]), bevor sie an die
//!    Download-Adresse kommt; Schlüssel und Secret gehen dorthin nicht mit.
//!    Die Kennung wirkt wie ein Download-Link: Herkunftsadresse, Fehlertexte
//!    und Logs zeigen nur `<download>/<bericht>`.
//!
//! Ein Satz je Berichtszeile (Schlüssel `<datei>#<zeile>`, stabil, damit ein
//! erneuter Abruf derselben Datei dieselben Sätze trifft).
//!
//! Parametersätze:
//! - `{"art": "aktuell", "tage": N}`: Berichte von heute − N Tagen bis heute
//!   (Standard 2, höchstens 14); im Tagestakt mit Überlappung, weil Berichte
//!   eines Tages erst im Lauf des Folgetags vollständig sind.
//! - `{"datum": "YYYY-MM-DD"}`: alle Berichte eines Tages (Nachholen).
//!
//! Die Liste wird mit `limit` [`LISTE_MAX`] abgefragt; liefert sie so viele
//! Einträge, scheitert der Lauf mit klarer Meldung, statt Berichte still zu
//! verlieren.
//!
//! Die Berichte eines Laufs zusammen sind auf [`BUDGET`] Bytes begrenzt
//! (die Lieferungen bleiben bis zum Laufende im Speicher); Berichte darüber
//! werden mit Warnung ausgelassen und kommen über die Überlappung bzw.
//! `{"datum": …}` nach.
//!
//! Die Berichte enthalten eigene Adressen: die Quelle ist für MCP gesperrt
//! (siehe `konfig::MCP_GESPERRT`).

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use reqwest::header::{ACCEPT, HeaderMap, HeaderName, HeaderValue};
use serde_json::{Value, json};

use super::{mit_warnungen, nur_felder, parameterfehler, zahl, zerlegfehler};
use crate::http::{Geheimnis, Http};
use crate::{
    AbrufFehler, Abrufer, Auftrag, Datensatz, Lieferung, Seite, Seitenanfrage, Uhr, Wiederholung,
    Zukunft,
};

pub const API_URL: &str = "https://transform.shadowserver.org/api2";
pub const DOWNLOAD_URL: &str = "https://dl.shadowserver.org";
/// Größte Liste je Lauf.
pub const LISTE_MAX: usize = 1000;
pub const TAGE_STANDARD: u64 = 2;
pub const TAGE_MAX: u64 = 14;
/// Bytes aller Berichte eines Laufs.
pub const BUDGET: u64 = 256 * 1024 * 1024;
/// So viele Läufe merkt sich die Byte-Zählung.
const LAEUFE_MERKEN: usize = 16;

pub struct Shadowserver {
    quelle: String,
    anbieter: String,
    api: String,
    download: String,
    schluessel: Geheimnis,
    secret: Geheimnis,
    uhr: Arc<dyn Uhr>,
    http: Http,
    wiederholung: Wiederholung,
    budget: u64,
    /// Nummer des nächsten Laufs.
    lauf: AtomicU64,
    /// Geholte Bytes je Lauf (die letzten [`LAEUFE_MERKEN`]).
    laeufe: Mutex<BTreeMap<u64, u64>>,
}

impl std::fmt::Debug for Shadowserver {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Shadowserver")
            .field("quelle", &self.quelle)
            .field("anbieter", &self.anbieter)
            .field("api", &self.api)
            .field("download", &self.download)
            .field("schluessel", &self.schluessel)
            .field("secret", &self.secret)
            .finish_non_exhaustive()
    }
}

impl Shadowserver {
    #[allow(clippy::too_many_arguments)]
    pub fn neu(
        quelle: &str,
        anbieter: &str,
        api: &str,
        download: &str,
        schluessel: Geheimnis,
        secret: Geheimnis,
        uhr: Arc<dyn Uhr>,
        http: Http,
    ) -> Self {
        Self {
            quelle: quelle.to_owned(),
            anbieter: anbieter.to_owned(),
            api: api.trim_end_matches('/').to_owned(),
            download: download.trim_end_matches('/').to_owned(),
            schluessel,
            secret,
            uhr,
            http,
            wiederholung: Wiederholung::STANDARD,
            budget: BUDGET,
            lauf: AtomicU64::new(0),
            laeufe: Mutex::new(BTreeMap::new()),
        }
    }

    /// Bytes aller Berichte eines Laufs (Standard [`BUDGET`]).
    pub fn mit_budget(mut self, bytes: u64) -> Self {
        self.budget = bytes.max(1);
        self
    }

    fn neuer_lauf(&self) -> u64 {
        let lauf = self.lauf.fetch_add(1, Ordering::Relaxed);
        let mut l = self.laeufe.lock().unwrap_or_else(PoisonError::into_inner);
        l.insert(lauf, 0);
        while l.len() > LAEUFE_MERKEN {
            l.pop_first();
        }
        lauf
    }

    /// Noch Platz im Budget des Laufs?
    fn im_budget(&self, lauf: u64) -> bool {
        let l = self.laeufe.lock().unwrap_or_else(PoisonError::into_inner);
        l.get(&lauf).is_none_or(|b| *b < self.budget)
    }

    fn verbuchen(&self, lauf: u64, bytes: u64) {
        let mut l = self.laeufe.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(b) = l.get_mut(&lauf) {
            *b += bytes;
        }
    }

    pub fn mit_wiederholung(mut self, w: Wiederholung) -> Self {
        self.wiederholung = w;
        self
    }

    /// Datumsbereich `von:bis` für die Liste.
    fn bereich(&self, p: &Value) -> Result<String, AbrufFehler> {
        let q = &self.quelle;
        if let Some(d) = p.get("datum") {
            nur_felder(q, p, &["datum"])?;
            let d = d
                .as_str()
                .filter(|t| t.len() == 10)
                .and_then(|t| parser::zeit::datum(t).ok())
                .ok_or_else(|| parameterfehler(q, p))?;
            return Ok(format!("{d}:{d}"));
        }
        match p.get("art").and_then(Value::as_str) {
            Some("aktuell") => {
                nur_felder(q, p, &["art", "tage"])?;
                let tage = zahl(q, p, "tage", TAGE_STANDARD, 1..=TAGE_MAX)?;
                let heute = self.uhr.jetzt().to_offset(time::UtcOffset::UTC).date();
                let von = heute - time::Duration::days(tage as i64);
                Ok(format!("{von}:{heute}"))
            }
            _ => Err(parameterfehler(q, p)),
        }
    }

    async fn liste_holen(&self, rumpf: &Value, lauf: u64) -> Result<Seite, AbrufFehler> {
        let url = format!("{}/reports/list", self.api);
        let bytes = serde_json::to_vec(rumpf).expect("JSON-Wert ist serialisierbar");
        let mut kopf = HeaderMap::new();
        kopf.insert(ACCEPT, HeaderValue::from_static("application/json"));
        let mut signatur = HeaderValue::from_str(&signieren(self.secret.offenlegen(), &bytes))
            .map_err(|_| AbrufFehler::Abruf {
                url: url.clone(),
                grund: "Signatur nicht als Kopfzeile darstellbar".into(),
            })?;
        signatur.set_sensitive(true);
        kopf.insert(HeaderName::from_static("hmac2"), signatur);
        let inhalt = self.http.posten_roh(&url, kopf, bytes).await?;
        let (berichte, warnungen) = parser::shadowserver::liste(&inhalt).map_err(zerlegfehler)?;
        for w in &warnungen {
            tracing::warn!(quelle = %self.quelle, warnung = %w, "Liste");
        }
        if berichte.len() + warnungen.len() >= LISTE_MAX {
            return Err(AbrufFehler::Abruf {
                url,
                grund: format!(
                    "Liste mit {LISTE_MAX} oder mehr Berichten: Zeitraum verkleinern \
                     (einzelne Tage per {{\"datum\": …}})"
                ),
            });
        }
        let weitere = berichte
            .iter()
            .map(|b| Seitenanfrage {
                // Die Kennung wirkt wie ein Download-Link: sie steht nur in
                // `daten`, Adresse (Herkunft, Meldungen) trägt den Platzhalter.
                url: self.anzeige(),
                daten: json!({
                    "art": "bericht",
                    "meta": b.als_json(),
                    "lauf": lauf,
                    "id": b.id,
                }),
            })
            .collect();
        Ok(Seite {
            inhalt: Vec::new(),
            weitere,
        })
    }
}

impl Shadowserver {
    /// Anzeigeadresse eines Berichts (Herkunft, Meldungen): ohne Kennung.
    fn anzeige(&self) -> String {
        format!("{}/<bericht>", self.download)
    }

    /// Ersetzt in Abruffehlern die Download-Adresse durch die Anzeigeadresse
    /// und die Kennung (auch in Fehlerketten von reqwest) durch `<bericht>`.
    fn ohne_link(&self, e: AbrufFehler, id: &str) -> AbrufFehler {
        // Erst die ganze Kennung, dann ihr Pfadteil (Adressen ohne Abfrage).
        let pfad = id.split('?').next().unwrap_or(id);
        let maske = |t: String| t.replace(id, "<bericht>").replace(pfad, "<bericht>");
        match e {
            AbrufFehler::Abruf { grund, .. } => AbrufFehler::Abruf {
                url: self.anzeige(),
                grund: maske(grund),
            },
            AbrufFehler::Wiederholbar { grund, warten, .. } => AbrufFehler::Wiederholbar {
                url: self.anzeige(),
                grund: maske(grund),
                warten,
            },
            sonst => sonst,
        }
    }
}

/// Teilt den Zugang `<schlüssel>:<secret>` am ersten Doppelpunkt; beide
/// Teile dürfen nicht leer sein.
pub fn zugang_teilen(zugang: &Geheimnis) -> Option<(Geheimnis, Geheimnis)> {
    let (k, s) = zugang.offenlegen().split_once(':')?;
    Some((Geheimnis::neu(k)?, Geheimnis::neu(s)?))
}

/// HMAC-SHA256 über `rumpf` mit `secret`, klein geschrieben in Hex.
pub fn signieren(secret: &str, rumpf: &[u8]) -> String {
    let k = ring::hmac::Key::new(ring::hmac::HMAC_SHA256, secret.as_bytes());
    ring::hmac::sign(&k, rumpf)
        .as_ref()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

impl Abrufer for Shadowserver {
    fn quelle_id(&self) -> &str {
        &self.quelle
    }

    fn anbieter(&self) -> &str {
        &self.anbieter
    }

    fn standard_takt(&self) -> Duration {
        Duration::from_secs(86400)
    }

    fn seiten<'a>(
        &'a self,
        auftrag: &'a Auftrag,
    ) -> Zukunft<'a, Result<Vec<Seitenanfrage>, AbrufFehler>> {
        Box::pin(async move {
            let datum = self.bereich(&auftrag.parametersatz)?;
            Ok(vec![Seitenanfrage {
                url: format!("{}/reports/list", self.api),
                daten: json!({ "art": "liste", "date": datum, "lauf": self.neuer_lauf() }),
            }])
        })
    }

    fn seite_holen<'a>(
        &'a self,
        anfrage: &'a Seitenanfrage,
    ) -> Zukunft<'a, Result<Seite, AbrufFehler>> {
        Box::pin(async move {
            match anfrage.daten["art"].as_str() {
                Some("liste") => {
                    let rumpf = json!({
                        "apikey": self.schluessel.offenlegen(),
                        "date": anfrage.daten["date"],
                        "limit": LISTE_MAX,
                    });
                    let lauf = anfrage.daten["lauf"].as_u64().unwrap_or(u64::MAX);
                    self.liste_holen(&rumpf, lauf).await
                }
                Some("bericht") => {
                    let lauf = anfrage.daten["lauf"].as_u64().unwrap_or(u64::MAX);
                    if !self.im_budget(lauf) {
                        tracing::warn!(
                            quelle = %self.quelle,
                            budget = self.budget,
                            datei = %anfrage.daten["meta"]["datei"],
                            "Byte-Grenze des Laufs erreicht, Bericht ausgelassen (einzelne Tage per datum nachholen)"
                        );
                        return Ok(Seite {
                            inhalt: Vec::new(),
                            weitere: Vec::new(),
                        });
                    }
                    let id = anfrage.daten["id"].as_str().unwrap_or_default();
                    if !parser::shadowserver::id_gueltig(id) {
                        return Err(AbrufFehler::Parametersatz(format!(
                            "{}: ungültige Berichtskennung",
                            self.quelle
                        )));
                    }
                    // Verschwundene Berichte (404) sind kein Fehler des Laufs.
                    // Fehlertexte tragen die Anzeigeadresse statt des Links.
                    let inhalt = self
                        .http
                        .holen(&format!("{}/{id}", self.download), HeaderMap::new(), true)
                        .await
                        .map_err(|e| self.ohne_link(e, id))?
                        .unwrap_or_default();
                    self.verbuchen(lauf, inhalt.len() as u64);
                    Ok(Seite {
                        inhalt,
                        weitere: Vec::new(),
                    })
                }
                _ => Err(AbrufFehler::Parametersatz(format!(
                    "{}: unbekannte Seitenart",
                    self.quelle
                ))),
            }
        })
    }

    /// Download-Seiten tragen die Metadaten ihres Berichts als Parametersatz.
    fn parametersatz_der_seite(&self, auftrag: &Auftrag, anfrage: &Seitenanfrage) -> Value {
        match anfrage.daten.get("meta") {
            Some(m) if anfrage.daten["art"] == "bericht" => m.clone(),
            _ => auftrag.parametersatz.clone(),
        }
    }

    fn zerlegen(&self, lieferung: &Lieferung) -> Result<Vec<Datensatz>, AbrufFehler> {
        // Die Liste selbst ergibt keine Sätze (ihr Inhalt bleibt leer).
        if lieferung.inhalt.is_empty() || lieferung.parametersatz.get("datei").is_none() {
            return Ok(Vec::new());
        }
        mit_warnungen(
            &self.quelle,
            parser::shadowserver::bericht_zerlegen(&lieferung.inhalt, &lieferung.parametersatz),
        )
    }

    fn wiederholung(&self) -> Wiederholung {
        self.wiederholung
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn zugang() {
        let g = |t: &str| Geheimnis::neu(t).unwrap();
        let (k, s) = zugang_teilen(&g("abc:def:ghi")).unwrap();
        assert_eq!((k.offenlegen(), s.offenlegen()), ("abc", "def:ghi"));
        for falsch in ["abc", "abc:", ":def", " : "] {
            assert!(zugang_teilen(&g(falsch)).is_none(), "{falsch}");
        }
    }

    #[test]
    fn hmac_vektor() {
        // RFC 4231, Testfall 2.
        assert_eq!(
            signieren("Jefe", b"what do ya want for nothing?"),
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );
    }
}
