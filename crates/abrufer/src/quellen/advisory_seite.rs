//! Advisory-Seiten auf Anforderung (Quelle `advisory_seite`).
//!
//! Nie nach Takt, nur über den Intake: `POST /v1/intake` mit
//! `{"quelle": "advisory_seite", "parametersatz": {"url": "https://…"}}`.
//! Die URL wird vor dem Intake geprüft und normalisiert
//! ([`Abrufer::parametersatz_pruefen`], Ablehnung = 400); die normalisierte
//! URL ist Schlüssel der Zusammenlegung, des Höchstalters (Standard aus der
//! Konfiguration, z. B. 24 h: jüngerer Bestand ⇒ kein neuer Abruf) und des
//! Satzes. Text und Felder des Satzes: `parser::advisory_seite`.
//!
//! Schutz gegen SSRF (`crate::zielpruefung`):
//! - jede Adresse (Anfang und jede Weiterleitung) wird mit [`url_pruefen`]
//!   geprüft: http/https, erlaubter Port, keine Zugangsdaten, IP-Literale
//!   gegen die Netzliste;
//! - Namen löst ein eigener Resolver auf, der alle Adressen prüft und nur
//!   geprüfte an die Verbindung gibt (kein zweites Auflösen, kein Rebinding);
//!   ohne Verbindungspool, jede Anfrage löst neu auf;
//! - Weiterleitungen folgt der Abrufer selbst, höchstens
//!   [`MAX_WEITERLEITUNGEN`], jede Zieladresse wird komplett neu geprüft;
//! - kein Proxy, nur HTTP/1.1, keine Dekomprimierung;
//! - Grenzen: Gesamtzeit über alle Weiterleitungen, Verbindungszeit,
//!   Antwortgröße (`Content-Length` vorab, beim Lesen abgebrochen),
//!   Inhaltstyp (HTML, XHTML, Text; PDF wird ohne Lesen des Rumpfs als
//!   übersprungen abgelegt; fehlt der Typ, wird gelesen).
//!
//! Abgelehnte Ziele, HTTP-Fehler und Zeitüberschreitungen lassen den Intake
//! scheitern (`fehler` im Intake), ein vorhandener Satz bleibt unverändert;
//! die Fehlerreihe der Quelle bleibt davon unberührt (nur auf Anforderung).
//! Jede Ablehnung heißt nach außen nur "Ziel nicht erlaubt"; Fehlertexte und
//! Log nennen von der URL nur Schema und Host, das Anfrageprotokoll die URL
//! ohne Abfrage (abgelehnte: nur Schema und Host).
//!
//! Rechte: ein Intake braucht `intake` **und** `intake_web`
//! ([`Abrufer::braucht_web_recht`]); je Werkzeug höchstens
//! [`AdvisoryKonfig::max_offen_je_werkzeug`] offene Intakes.

use std::sync::Arc;
use std::time::Duration;

use reqwest::StatusCode;
use reqwest::Url;
use reqwest::header::{ACCEPT, CONTENT_LENGTH, CONTENT_TYPE, HeaderValue, LOCATION};
use reqwest::redirect::Policy;
use serde_json::{Value, json};

use parser::advisory_seite::{Abrufkopf, Art, roh_schreiben};

use super::zerlegfehler;
use crate::http::{HttpFehler, tls_konfig};
use crate::zielpruefung::{
    NICHT_ERLAUBT, Namensaufloesung, PruefenderResolver, SystemAufloesung, ZielAbgelehnt,
    Zielregeln, ablehnung_in, url_fuer_protokoll, url_ohne_abfrage, url_pruefen,
};
use crate::{
    AbrufFehler, Abrufer, Auftrag, Datensatz, Lieferung, Seite, Seitenanfrage, Wiederholung,
    Zukunft,
};

/// Höchstzahl gefolgter Weiterleitungen.
pub const MAX_WEITERLEITUNGEN: u8 = 5;

/// Angenommene Inhaltstypen (ohne Parameter, klein geschrieben).
const TYPEN_TEXT: &[&str] = &["text/html", "application/xhtml+xml", "text/plain"];
const TYP_PDF: &str = "application/pdf";

/// Einstellungen der Quelle.
#[derive(Clone)]
pub struct AdvisoryKonfig {
    pub regeln: Zielregeln,
    /// Größte Antwort in Bytes.
    pub max_bytes: usize,
    /// Gesamtzeit eines Abrufs samt Weiterleitungen.
    pub zeitlimit: Duration,
    /// Zeit für den Verbindungsaufbau je Anfrage.
    pub verbindungszeit: Duration,
    /// Höchstalter für Anforderungen ohne eigenes.
    pub hoechstalter: time::Duration,
    /// Höchstzahl offener Intakes je Werkzeug (darüber 429).
    pub max_offen_je_werkzeug: usize,
    pub aufloesung: Arc<dyn Namensaufloesung>,
}

impl Default for AdvisoryKonfig {
    fn default() -> Self {
        Self {
            regeln: Zielregeln::default(),
            max_bytes: 2 * 1024 * 1024,
            zeitlimit: Duration::from_secs(20),
            verbindungszeit: Duration::from_secs(5),
            hoechstalter: time::Duration::hours(24),
            max_offen_je_werkzeug: 5,
            aufloesung: Arc::new(SystemAufloesung),
        }
    }
}

pub struct AdvisorySeite {
    quelle: String,
    anbieter: String,
    konfig: AdvisoryKonfig,
    client: reqwest::Client,
}

impl std::fmt::Debug for AdvisorySeite {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AdvisorySeite")
            .field("quelle", &self.quelle)
            .field("anbieter", &self.anbieter)
            .field("regeln", &self.konfig.regeln)
            .finish_non_exhaustive()
    }
}

/// Fehler eines Abrufs; von der URL bleiben nur Schema und Host (der Text
/// landet im Intake und im Log, Pfad und Abfrage können Tokens tragen).
fn abruf(url: &str, grund: impl Into<String>) -> AbrufFehler {
    AbrufFehler::Abruf {
        url: url_fuer_protokoll(url),
        grund: grund.into(),
    }
}

/// Abgelehntes Ziel: nach außen nur [`NICHT_ERLAUBT`], der Grund ins Log.
fn abgelehnt(url: &str, a: ZielAbgelehnt) -> AbrufFehler {
    tracing::warn!(ziel = %url_fuer_protokoll(url), grund = a.grund(), "Advisory-Ziel abgelehnt");
    abruf(url, NICHT_ERLAUBT)
}

/// Netzwerkfehler ohne die URL, die reqwest sonst in den Text schreibt.
fn netzfehler(url: &str, was: &str, e: reqwest::Error) -> AbrufFehler {
    if e.is_timeout() {
        return abruf(url, "Zeitlimit überschritten");
    }
    let e = e.without_url();
    tracing::warn!(ziel = %url_fuer_protokoll(url), fehler = %e, "{was} fehlgeschlagen");
    abruf(url, format!("{was} fehlgeschlagen"))
}

impl AdvisorySeite {
    pub fn neu(quelle: &str, anbieter: &str, konfig: AdvisoryKonfig) -> Result<Self, HttpFehler> {
        let resolver = PruefenderResolver {
            aufloesung: Arc::clone(&konfig.aufloesung),
            regeln: Arc::new(konfig.regeln.clone()),
        };
        let client = reqwest::Client::builder()
            .tls_backend_preconfigured(tls_konfig()?)
            .http1_only()
            .no_proxy()
            .redirect(Policy::none())
            .pool_max_idle_per_host(0)
            .dns_resolver(Arc::new(resolver))
            .user_agent(format!("quellwerk/{}", env!("CARGO_PKG_VERSION")))
            .timeout(konfig.zeitlimit)
            .connect_timeout(konfig.verbindungszeit)
            .build()
            .map_err(|e| HttpFehler(e.to_string()))?;
        Ok(Self {
            quelle: quelle.to_owned(),
            anbieter: anbieter.to_owned(),
            konfig,
            client,
        })
    }

    /// Normalisierte URL aus dem Parametersatz `{"url": "…"}`.
    fn url_aus(&self, parametersatz: &Value) -> Result<Url, AbrufFehler> {
        let o = parametersatz.as_object().ok_or_else(|| {
            AbrufFehler::Parametersatz(format!(
                "{}: Parametersatz muss ein Objekt sein",
                self.quelle
            ))
        })?;
        if o.keys().any(|k| k != "url") {
            return Err(AbrufFehler::Parametersatz(format!(
                "{}: nur das Feld url ist erlaubt",
                self.quelle
            )));
        }
        let text = o.get("url").and_then(Value::as_str).ok_or_else(|| {
            AbrufFehler::Parametersatz(format!("{}: url (Text) fehlt", self.quelle))
        })?;
        url_pruefen(text, &self.konfig.regeln).map_err(|e| {
            tracing::warn!(ziel = %url_fuer_protokoll(text), grund = e.grund(), "Advisory-Ziel abgelehnt");
            AbrufFehler::Parametersatz(format!("{}: {NICHT_ERLAUBT}", self.quelle))
        })
    }

    /// Holt die Seite samt Weiterleitungen (ohne Gesamtzeitlimit).
    async fn holen(&self, start: &str) -> Result<Vec<u8>, AbrufFehler> {
        let mut aktuell = start.to_owned();
        let mut weiterleitungen = 0u8;
        loop {
            let url =
                url_pruefen(&aktuell, &self.konfig.regeln).map_err(|a| abgelehnt(&aktuell, a))?;
            let mut antwort = self
                .client
                .get(url.clone())
                .header(
                    ACCEPT,
                    HeaderValue::from_static(
                        "text/html,application/xhtml+xml;q=0.9,text/plain;q=0.8,application/pdf;q=0.5",
                    ),
                )
                .send()
                .await
                .map_err(|e| match ablehnung_in(&e) {
                    Some(a) => abgelehnt(url.as_str(), a),
                    None => netzfehler(url.as_str(), "Verbindung", e),
                })?;
            let status = antwort.status();
            if matches!(
                status,
                StatusCode::MOVED_PERMANENTLY
                    | StatusCode::FOUND
                    | StatusCode::SEE_OTHER
                    | StatusCode::TEMPORARY_REDIRECT
                    | StatusCode::PERMANENT_REDIRECT
            ) {
                if weiterleitungen >= MAX_WEITERLEITUNGEN {
                    return Err(abruf(
                        url.as_str(),
                        format!("mehr als {MAX_WEITERLEITUNGEN} Weiterleitungen"),
                    ));
                }
                let ziel = antwort
                    .headers()
                    .get(LOCATION)
                    .and_then(|v| v.to_str().ok())
                    .ok_or_else(|| abruf(url.as_str(), "Weiterleitung ohne Location"))?;
                let naechste = url
                    .join(ziel)
                    .map_err(|e| abruf(url.as_str(), format!("Weiterleitung ungültig: {e}")))?;
                weiterleitungen += 1;
                aktuell = naechste.to_string();
                continue;
            }
            if !status.is_success() {
                return Err(abruf(url.as_str(), format!("HTTP {}", status.as_u16())));
            }
            let inhaltstyp = antwort
                .headers()
                .get(CONTENT_TYPE)
                .and_then(|v| v.to_str().ok())
                .map(str::to_owned);
            let wesen = inhaltstyp.as_deref().map(|t| {
                t.split(';')
                    .next()
                    .unwrap_or("")
                    .trim()
                    .to_ascii_lowercase()
            });
            let mut kopf = Abrufkopf {
                url: start.to_owned(),
                endadresse: url.to_string(),
                http_status: status.as_u16(),
                inhaltstyp: inhaltstyp.clone(),
                weiterleitungen,
                art: Art::Html,
            };
            match wesen.as_deref() {
                Some(TYP_PDF) => {
                    kopf.art = Art::Pdf;
                    return Ok(roh_schreiben(&kopf, &[]));
                }
                None => {}
                Some(t) if TYPEN_TEXT.contains(&t) => {}
                Some(t) => {
                    return Err(abruf(
                        url.as_str(),
                        format!("Inhaltstyp {t} nicht unterstützt"),
                    ));
                }
            }
            let max = self.konfig.max_bytes;
            let angekuendigt = antwort
                .headers()
                .get(CONTENT_LENGTH)
                .and_then(|v| v.to_str().ok())
                .and_then(|v| v.trim().parse::<u64>().ok());
            if angekuendigt.is_some_and(|n| n > max as u64) {
                return Err(abruf(
                    url.as_str(),
                    format!("Antwort größer als {max} Bytes"),
                ));
            }
            let mut rumpf: Vec<u8> = Vec::new();
            while let Some(stueck) = antwort
                .chunk()
                .await
                .map_err(|e| netzfehler(url.as_str(), "Lesen", e))?
            {
                if rumpf.len() + stueck.len() > max {
                    return Err(abruf(
                        url.as_str(),
                        format!("Antwort größer als {max} Bytes"),
                    ));
                }
                rumpf.extend_from_slice(&stueck);
            }
            // PDF am Inhalt erkennen, auch bei falschem Typ (wie der
            // Blue-Team-Report-Builder).
            if rumpf.starts_with(b"%PDF-") {
                kopf.art = Art::Pdf;
                rumpf.clear();
            }
            return Ok(roh_schreiben(&kopf, &rumpf));
        }
    }
}

impl Abrufer for AdvisorySeite {
    fn quelle_id(&self) -> &str {
        &self.quelle
    }

    fn anbieter(&self) -> &str {
        &self.anbieter
    }

    fn nur_auf_anforderung(&self) -> bool {
        true
    }

    fn standard_hoechstalter(&self) -> Option<time::Duration> {
        Some(self.konfig.hoechstalter)
    }

    fn parametersatz_pruefen(&self, parametersatz: &Value) -> Result<Value, AbrufFehler> {
        let url = self.url_aus(parametersatz)?;
        Ok(json!({ "url": url.as_str() }))
    }

    fn braucht_web_recht(&self) -> bool {
        true
    }

    fn max_offen_je_werkzeug(&self) -> Option<usize> {
        Some(self.konfig.max_offen_je_werkzeug)
    }

    /// Erlaubt: URL ohne Abfrage. Abgelehnt oder unlesbar: nur Schema und Host.
    fn parametersatz_fuer_protokoll(&self, parametersatz: &Value, abgelehnt: bool) -> Value {
        let text = parametersatz.get("url").and_then(Value::as_str);
        let url = match text {
            Some(t) if !abgelehnt => match Url::parse(t) {
                Ok(u) => url_ohne_abfrage(&u),
                Err(_) => url_fuer_protokoll(t),
            },
            Some(t) => url_fuer_protokoll(t),
            None => return json!({}),
        };
        json!({ "url": url })
    }

    fn seiten<'a>(
        &'a self,
        auftrag: &'a Auftrag,
    ) -> Zukunft<'a, Result<Vec<Seitenanfrage>, AbrufFehler>> {
        Box::pin(async move {
            let url = self.url_aus(&auftrag.parametersatz)?;
            Ok(vec![Seitenanfrage {
                url: url.into(),
                daten: Value::Null,
            }])
        })
    }

    fn seite_holen<'a>(
        &'a self,
        anfrage: &'a Seitenanfrage,
    ) -> Zukunft<'a, Result<Seite, AbrufFehler>> {
        Box::pin(async move {
            let inhalt = tokio::time::timeout(self.konfig.zeitlimit, self.holen(&anfrage.url))
                .await
                .map_err(|_| abruf(&anfrage.url, "Zeitlimit überschritten"))??;
            Ok(Seite {
                inhalt,
                weitere: Vec::new(),
            })
        })
    }

    fn zerlegen(&self, lieferung: &Lieferung) -> Result<Vec<Datensatz>, AbrufFehler> {
        let s = parser::advisory_seite::zerlegen(&lieferung.inhalt).map_err(zerlegfehler)?;
        Ok(vec![Datensatz {
            schluessel: s.schluessel,
            quellzeit: s.quellzeit,
            inhalt: s.inhalt,
        }])
    }

    fn wiederholung(&self) -> Wiederholung {
        Wiederholung::KEINE
    }
}
