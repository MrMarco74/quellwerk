//! Gemeinsamer HTTP-Zugang der echten Abrufer.
//!
//! reqwest nur mit HTTP/1.1, ohne System-Proxy, TLS über rustls mit ring und den
//! Wurzelzertifikaten aus webpki-roots (wie sqlx). Geheimnisse (Token,
//! API-Schlüssel) stecken in [`Geheimnis`]: `Debug` zeigt sie nie, Kopfzeilen mit
//! Geheimnissen sind als sensibel markiert.
//!
//! Fehlerklassen: 429, 5xx und Netzfehler sind [`AbrufFehler::Wiederholbar`]
//! (mit `Retry-After`, falls genannt), ebenso ein 403 mit erschöpftem
//! Kontingent (`x-ratelimit-remaining: 0`) oder mit `Retry-After` (GitHub:
//! Kontingent bzw. sekundäre Grenze); alle anderen Status sind endgültig.
//!
//! Größe: jede ganz gelesene Antwort ist auf [`Http::grenze`] Bytes begrenzt
//! (Standard [`STANDARD_MAX_BYTES`], je Quelle über [`Http::mit_grenze`]).
//! Ein `Content-Length` darüber wird vor dem Lesen abgelehnt, sonst wird
//! stückweise gelesen und beim Überschreiten abgebrochen. Eine zu große
//! Antwort ist endgültig (kein Wiederholen).
//!
//! Weiterleitungen: [`Http::holen`] und Verwandte folgen ihnen (Adressen aus
//! der Konfiguration). Für Adressen aus Fremddaten gibt es
//! [`Http::holen_geprueft`]: jede Weiterleitung wird mit derselben Regel
//! geprüft wie die erste Adresse. Einen `Referer` setzt keiner der Wege.

use std::sync::Arc;
use std::time::Duration;

use reqwest::header::{CONTENT_TYPE, HeaderMap, HeaderValue, LOCATION, RETRY_AFTER};
use reqwest::redirect::Policy;
use reqwest::{StatusCode, Url};

use crate::AbrufFehler;

/// Ein Geheimnis (Token, API-Schlüssel). Wird nie ausgegeben oder geloggt.
#[derive(Clone, PartialEq, Eq)]
pub struct Geheimnis(String);

impl Geheimnis {
    /// Leere oder nur aus Leerzeichen bestehende Werte gelten als "kein Geheimnis".
    pub fn neu(wert: impl Into<String>) -> Option<Self> {
        let wert = wert.into().trim().to_owned();
        (!wert.is_empty()).then_some(Self(wert))
    }

    /// Aus einer Umgebungsvariable.
    pub fn aus_umgebung(name: &str) -> Option<Self> {
        std::env::var(name).ok().and_then(Self::neu)
    }

    /// Der Wert selbst; nur dort aufrufen, wo er gebraucht wird (Signaturen).
    pub(crate) fn offenlegen(&self) -> &str {
        &self.0
    }

    pub(crate) fn kopfwert(&self, praefix: &str) -> Result<HeaderValue, AbrufFehler> {
        let mut wert = HeaderValue::from_str(&format!("{praefix}{}", self.0))
            .map_err(|_| AbrufFehler::Zerlegen("Geheimnis enthält ungültige Zeichen".into()))?;
        wert.set_sensitive(true);
        Ok(wert)
    }

    /// Das Geheimnis als Pfadsegment einer Adresse (abuse.ch erwartet den
    /// Auth-Key im Pfad). Nur Buchstaben, Ziffern, `-` und `_`: sonst könnte
    /// der Wert den Pfad verlassen (`/`, `..`, `?`, `#`).
    pub(crate) fn pfadsegment(&self) -> Result<&str, AbrufFehler> {
        let gueltig = self
            .0
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_');
        if gueltig {
            Ok(&self.0)
        } else {
            Err(AbrufFehler::Zerlegen(
                "Geheimnis enthält Zeichen, die in keinen Adresspfad gehören".into(),
            ))
        }
    }
}

impl std::fmt::Debug for Geheimnis {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Geheimnis(***)")
    }
}

/// Standardgrenze einer ganz gelesenen Antwort (die größten Einzeldateien
/// der Quellen ohne eigene Grenze liegen deutlich darunter).
pub const STANDARD_MAX_BYTES: u64 = 64 * 1024 * 1024;

/// Höchstzahl geprüfter Weiterleitungen je Abruf ([`Http::holen_geprueft`]).
pub const MAX_WEITERLEITUNGEN: usize = 5;

/// Regel für Weiterleitungen: `(neues Ziel, bisherige Adresse)` → erlaubt?
pub type Weiterleitungsregel = dyn Fn(&Url, &Url) -> bool + Send + Sync;

/// Einstellungen des HTTP-Zugangs.
#[derive(Debug, Clone)]
pub struct HttpKonfig {
    pub user_agent: String,
    /// Zeitlimit je Anfrage (Verbindung bis letztes Byte).
    pub zeitlimit: Duration,
    /// Größte ganz gelesene Antwort in Bytes.
    pub max_bytes: u64,
}

impl Default for HttpKonfig {
    fn default() -> Self {
        Self {
            user_agent: format!("quellwerk/{}", env!("CARGO_PKG_VERSION")),
            zeitlimit: Duration::from_secs(300),
            max_bytes: STANDARD_MAX_BYTES,
        }
    }
}

/// HTTP-Zugang; günstig zu klonen (gemeinsamer Verbindungspool).
#[derive(Debug, Clone)]
pub struct Http {
    client: reqwest::Client,
    /// Derselbe Zugang ohne automatische Weiterleitung ([`Http::holen_geprueft`]).
    ohne_weiterleitung: reqwest::Client,
    max_bytes: u64,
}

/// Fehler beim Aufbau des HTTP-Zugangs.
#[derive(Debug, thiserror::Error)]
#[error("HTTP-Zugang: {0}")]
pub struct HttpFehler(pub(crate) String);

// ring bietet keinen Post-Quanten-Schlüsseltausch (darum die Veraltet-Markierung
// in rustls 0.23.48+); aws-lc scheidet aus (C-Bau, Lizenz), sqlx nutzt ebenfalls
// ring. Bei einem Wechsel des Anbieters hier und in sqlx gemeinsam umstellen.
#[allow(deprecated)]
pub(crate) fn tls_konfig() -> Result<rustls::ClientConfig, HttpFehler> {
    let mut wurzeln = rustls::RootCertStore::empty();
    wurzeln.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    Ok(rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .map_err(|e| HttpFehler(e.to_string()))?
    .with_root_certificates(wurzeln)
    .with_no_client_auth())
}

impl Http {
    pub fn neu(konfig: &HttpKonfig) -> Result<Self, HttpFehler> {
        let bauen = |weiterleitung: Policy| -> Result<reqwest::Client, HttpFehler> {
            reqwest::Client::builder()
                .tls_backend_preconfigured(tls_konfig()?)
                .http1_only()
                .no_proxy()
                .referer(false)
                .redirect(weiterleitung)
                .user_agent(konfig.user_agent.clone())
                .timeout(konfig.zeitlimit)
                .connect_timeout(Duration::from_secs(30))
                .build()
                .map_err(|e| HttpFehler(e.to_string()))
        };
        Ok(Self {
            client: bauen(Policy::limited(10))?,
            ohne_weiterleitung: bauen(Policy::none())?,
            max_bytes: konfig.max_bytes.max(1),
        })
    }

    /// Derselbe Zugang (gemeinsamer Verbindungspool) mit eigener Byte-Grenze
    /// je Antwort, etwa für Quellen mit großen Gesamtdateien.
    pub fn mit_grenze(&self, max_bytes: u64) -> Self {
        Self {
            max_bytes: max_bytes.max(1),
            ..self.clone()
        }
    }

    /// Größte ganz gelesene Antwort in Bytes.
    pub fn grenze(&self) -> u64 {
        self.max_bytes
    }

    /// GET an eine Adresse aus Fremddaten: Weiterleitungen werden nicht
    /// automatisch verfolgt, sondern einzeln mit `regel(neues_ziel,
    /// bisherige_adresse)` geprüft (höchstens [`MAX_WEITERLEITUNGEN`]). Eine
    /// abgelehnte Weiterleitung ist endgültig; die Kopfzeilen gehen nur an
    /// erlaubte Ziele. Sonst wie [`Http::holen`].
    pub async fn holen_geprueft(
        &self,
        url: &str,
        kopf: HeaderMap,
        nicht_gefunden_ok: bool,
        regel: &Weiterleitungsregel,
    ) -> Result<Option<Vec<u8>>, AbrufFehler> {
        let mut aktuell = ziel(url, &ohne_abfrage(url))?;
        for _ in 0..=MAX_WEITERLEITUNGEN {
            let anzeige = ohne_abfrage(aktuell.as_str());
            let gesendet = self
                .ohne_weiterleitung
                .get(aktuell.clone())
                .headers(kopf.clone())
                .send()
                .await;
            if let Ok(a) = &gesendet
                && a.status().is_redirection()
                && let Some(ort) = a.headers().get(LOCATION)
            {
                let naechstes = ort
                    .to_str()
                    .ok()
                    .and_then(|o| aktuell.join(o).ok())
                    .ok_or_else(|| AbrufFehler::Abruf {
                        url: anzeige.clone(),
                        grund: format!("HTTP {}: Weiterleitung ohne gültiges Ziel", a.status()),
                    })?;
                if !regel(&naechstes, &aktuell) {
                    return Err(AbrufFehler::Abruf {
                        url: anzeige,
                        grund: format!(
                            "Weiterleitung auf {} nicht erlaubt",
                            ohne_abfrage(naechstes.as_str())
                        ),
                    });
                }
                aktuell = naechstes;
                continue;
            }
            let Some(antwort) = einordnen(gesendet, anzeige.clone(), nicht_gefunden_ok)? else {
                return Ok(None);
            };
            return rumpf_lesen(antwort, &anzeige, self.max_bytes)
                .await
                .map(Some);
        }
        Err(AbrufFehler::Abruf {
            url: ohne_abfrage(url),
            grund: format!("mehr als {MAX_WEITERLEITUNGEN} Weiterleitungen"),
        })
    }

    /// GET mit Kopfzeilen. Erfolg nur bei 2xx; `nicht_gefunden_ok` liefert bei
    /// 404 `Ok(None)` statt eines Fehlers.
    pub async fn holen(
        &self,
        url: &str,
        kopf: HeaderMap,
        nicht_gefunden_ok: bool,
    ) -> Result<Option<Vec<u8>>, AbrufFehler> {
        Ok(self
            .holen_mit_kopf(url, kopf, nicht_gefunden_ok)
            .await?
            .map(|(inhalt, _)| inhalt))
    }

    /// Wie [`Http::holen`], liefert zusätzlich die Antwortkopfzeilen (etwa
    /// `Link` für Cursor-Paginierung). Ein 403 mit `x-ratelimit-remaining: 0`
    /// (GitHub-Kontingent erschöpft) gilt als wiederholbar; gewartet wird bis
    /// `x-ratelimit-reset` (Unix-Sekunden), höchstens eine Stunde. Ebenso ein
    /// 403 mit `Retry-After` (sekundäre Grenze).
    pub async fn holen_mit_kopf(
        &self,
        url: &str,
        kopf: HeaderMap,
        nicht_gefunden_ok: bool,
    ) -> Result<Option<(Vec<u8>, HeaderMap)>, AbrufFehler> {
        let ziel = ziel(url, &ohne_abfrage(url))?;
        self.senden(
            self.client.get(ziel).headers(kopf),
            ohne_abfrage(url),
            nicht_gefunden_ok,
        )
        .await
    }

    /// GET an eine Adresse mit einem Geheimnis im Pfad (abuse.ch-Exporte).
    /// Fehler und Protokoll nennen nur `anzeige` (Adresse mit Platzhalter),
    /// nie `url`; 404 ist ein Fehler.
    pub async fn holen_verdeckt(
        &self,
        url: &str,
        anzeige: &str,
        kopf: HeaderMap,
    ) -> Result<Vec<u8>, AbrufFehler> {
        let ziel = ziel(url, anzeige)?;
        Ok(self
            .senden(
                self.client.get(ziel).headers(kopf),
                anzeige.to_owned(),
                false,
            )
            .await?
            .map(|(inhalt, _)| inhalt)
            .unwrap_or_default())
    }

    /// POST mit JSON-Rumpf (lesende Abfrage-APIs wie das Broadcom-Portal).
    /// Setzt `Content-Type: application/json`; Fehlerklassen wie bei
    /// [`Http::holen_mit_kopf`], 404 ist ein Fehler. Der Antworttyp wird nicht
    /// geprüft (Broadcom liefert JSON als `text/html`).
    pub async fn posten_json(
        &self,
        url: &str,
        kopf: HeaderMap,
        rumpf: &serde_json::Value,
    ) -> Result<Vec<u8>, AbrufFehler> {
        let rumpf = serde_json::to_vec(rumpf).expect("JSON-Wert ist serialisierbar");
        self.posten_roh(url, kopf, rumpf).await
    }

    /// POST mit fertigem JSON-Rumpf, genau diese Bytes (für signierte Rümpfe,
    /// etwa Shadowserver mit HMAC über den Rumpf). Sonst wie
    /// [`Http::posten_json`].
    pub async fn posten_roh(
        &self,
        url: &str,
        mut kopf: HeaderMap,
        rumpf: Vec<u8>,
    ) -> Result<Vec<u8>, AbrufFehler> {
        let ziel = ziel(url, &ohne_abfrage(url))?;
        kopf.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
        Ok(self
            .senden(
                self.client.post(ziel).headers(kopf).body(rumpf),
                ohne_abfrage(url),
                false,
            )
            .await?
            .map(|(inhalt, _)| inhalt)
            .unwrap_or_default())
    }

    /// Holt eine große Antwort stückweise (z. B. ein Repo-Archiv), statt sie
    /// ganz in den Speicher zu laden. Statusprüfung wie bei [`Http::holen`];
    /// `zeitlimit` ersetzt das Gesamtlimit des Zugangs für diese Anfrage.
    pub async fn holen_strom(
        &self,
        url: &str,
        kopf: HeaderMap,
        zeitlimit: Duration,
    ) -> Result<Strom, AbrufFehler> {
        let anzeige = ohne_abfrage(url);
        let ziel = ziel(url, &anzeige)?;
        let antwort = self
            .antwort(
                self.client.get(ziel).headers(kopf).timeout(zeitlimit),
                anzeige.clone(),
                false,
            )
            .await?
            .ok_or_else(|| AbrufFehler::Abruf {
                url: anzeige.clone(),
                grund: "HTTP 404 Not Found".into(),
            })?;
        Ok(Strom { antwort, anzeige })
    }

    /// Sendet eine Anfrage, ordnet den Status ein (siehe Moduldoku) und liest
    /// den Rumpf ganz. `anzeige` ist die Adresse für Fehlertexte (ohne
    /// Abfrage, ohne Geheimnis); Fehler von reqwest verlieren ihre Adresse,
    /// sie könnte signierte Parameter oder einen Schlüssel im Pfad enthalten.
    async fn senden(
        &self,
        anfrage: reqwest::RequestBuilder,
        anzeige: String,
        nicht_gefunden_ok: bool,
    ) -> Result<Option<(Vec<u8>, HeaderMap)>, AbrufFehler> {
        let Some(antwort) = self
            .antwort(anfrage, anzeige.clone(), nicht_gefunden_ok)
            .await?
        else {
            return Ok(None);
        };
        let kopfzeilen = antwort.headers().clone();
        let inhalt = rumpf_lesen(antwort, &anzeige, self.max_bytes).await?;
        Ok(Some((inhalt, kopfzeilen)))
    }

    /// Sendet und ordnet den Status ein; `None` nur bei 404 mit
    /// `nicht_gefunden_ok`. `anzeige` wie bei [`Http::senden`].
    async fn antwort(
        &self,
        anfrage: reqwest::RequestBuilder,
        anzeige: String,
        nicht_gefunden_ok: bool,
    ) -> Result<Option<reqwest::Response>, AbrufFehler> {
        einordnen(anfrage.send().await, anzeige, nicht_gefunden_ok)
    }
}

/// Liest einen Rumpf ganz, höchstens `max` Bytes: ein größeres
/// `Content-Length` wird vor dem Lesen abgelehnt, sonst bricht das Lesen beim
/// Überschreiten ab. Beides ist endgültig (eine Wiederholung lädt dieselbe
/// Datei); Lesefehler sind wiederholbar.
async fn rumpf_lesen(
    mut antwort: reqwest::Response,
    anzeige: &str,
    max: u64,
) -> Result<Vec<u8>, AbrufFehler> {
    let zu_gross = || AbrufFehler::Abruf {
        url: anzeige.to_owned(),
        grund: format!("Antwort größer als {max} Bytes"),
    };
    let angekuendigt = antwort.content_length();
    if angekuendigt.is_some_and(|l| l > max) {
        return Err(zu_gross());
    }
    let vorab = angekuendigt.unwrap_or(0).min(8 * 1024 * 1024) as usize;
    let mut inhalt = Vec::with_capacity(vorab);
    loop {
        match antwort.chunk().await {
            Ok(Some(stueck)) => {
                if inhalt.len() as u64 + stueck.len() as u64 > max {
                    return Err(zu_gross());
                }
                inhalt.extend_from_slice(&stueck);
            }
            Ok(None) => return Ok(inhalt),
            Err(e) => {
                return Err(AbrufFehler::Wiederholbar {
                    url: anzeige.to_owned(),
                    grund: format!("Lesen: {}", fehlerkette(&e.without_url())),
                    warten: None,
                });
            }
        }
    }
}

/// Ordnet das Ergebnis einer gesendeten Anfrage ein (siehe Moduldoku); `None`
/// nur bei 404 mit `nicht_gefunden_ok`.
fn einordnen(
    gesendet: Result<reqwest::Response, reqwest::Error>,
    anzeige: String,
    nicht_gefunden_ok: bool,
) -> Result<Option<reqwest::Response>, AbrufFehler> {
    let antwort = match gesendet {
        Ok(a) => a,
        Err(e) => {
            return Err(AbrufFehler::Wiederholbar {
                url: anzeige,
                grund: format!("Netz: {}", fehlerkette(&e.without_url())),
                warten: None,
            });
        }
    };
    let status = antwort.status();
    if status == StatusCode::NOT_FOUND && nicht_gefunden_ok {
        return Ok(None);
    }
    if status == StatusCode::TOO_MANY_REQUESTS || status.is_server_error() {
        let warten = antwort
            .headers()
            .get(RETRY_AFTER)
            .and_then(|w| w.to_str().ok())
            .and_then(|w| w.trim().parse::<u64>().ok())
            .map(Duration::from_secs);
        return Err(AbrufFehler::Wiederholbar {
            url: anzeige,
            grund: format!("HTTP {status}"),
            warten,
        });
    }
    if status == StatusCode::FORBIDDEN {
        let kopf = antwort.headers();
        if let Some(s) = kopfzahl(kopf, RETRY_AFTER.as_str()) {
            return Err(AbrufFehler::Wiederholbar {
                url: anzeige,
                grund: format!("HTTP {status} (sekundäre Grenze)"),
                warten: Some(Duration::from_secs(s)),
            });
        }
        if kontingent_erschoepft(kopf) {
            return Err(AbrufFehler::Wiederholbar {
                url: anzeige,
                grund: format!("HTTP {status} (Kontingent erschöpft)"),
                warten: Some(warten_bis_reset(kopf)),
            });
        }
    }
    if !status.is_success() {
        return Err(AbrufFehler::Abruf {
            url: anzeige,
            grund: format!("HTTP {status}"),
        });
    }
    Ok(Some(antwort))
}

/// Eine laufende Antwort, die stückweise gelesen wird ([`Http::holen_strom`]).
#[derive(Debug)]
pub struct Strom {
    antwort: reqwest::Response,
    anzeige: String,
}

impl Strom {
    /// Das nächste Stück; `None` am Ende. Abbrüche sind wiederholbar.
    pub async fn stueck(&mut self) -> Result<Option<Vec<u8>>, AbrufFehler> {
        match self.antwort.chunk().await {
            Ok(b) => Ok(b.map(|b| b.to_vec())),
            Err(e) => Err(AbrufFehler::Wiederholbar {
                url: self.anzeige.clone(),
                grund: format!("Lesen: {}", fehlerkette(&e.without_url())),
                warten: None,
            }),
        }
    }
}

fn ziel(url: &str, anzeige: &str) -> Result<Url, AbrufFehler> {
    Url::parse(url).map_err(|e| AbrufFehler::Abruf {
        url: anzeige.to_owned(),
        grund: format!("ungültige Adresse: {e}"),
    })
}

fn kopfzahl(kopf: &HeaderMap, name: &str) -> Option<u64> {
    kopf.get(name)
        .and_then(|w| w.to_str().ok())
        .and_then(|w| w.trim().parse::<u64>().ok())
}

fn kontingent_erschoepft(kopf: &HeaderMap) -> bool {
    kopfzahl(kopf, "x-ratelimit-remaining") == Some(0)
}

/// Wartezeit bis zum Zurücksetzen des Kontingents (mindestens 1 s, höchstens 1 h).
fn warten_bis_reset(kopf: &HeaderMap) -> Duration {
    let jetzt = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let s = kopfzahl(kopf, "x-ratelimit-reset")
        .map(|r| r.saturating_sub(jetzt))
        .unwrap_or(60);
    Duration::from_secs(s.clamp(1, 3600))
}

/// Adresse ohne Abfrage und Fragment (für Herkunft und Fehlermeldungen).
pub fn ohne_abfrage(url: &str) -> String {
    match Url::parse(url) {
        Ok(mut u) => {
            u.set_query(None);
            u.set_fragment(None);
            u.to_string()
        }
        Err(_) => url.split(['?', '#']).next().unwrap_or_default().to_owned(),
    }
}

fn fehlerkette(e: &dyn std::error::Error) -> String {
    let mut text = e.to_string();
    let mut quelle = e.source();
    while let Some(q) = quelle {
        text.push_str(": ");
        text.push_str(&q.to_string());
        quelle = q.source();
    }
    text
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn geheimnis_wird_nicht_ausgegeben() {
        let g = Geheimnis::neu("streng-geheim").unwrap();
        assert!(!format!("{g:?}").contains("streng-geheim"));
        assert!(g.kopfwert("Bearer ").unwrap().is_sensitive());
        assert!(Geheimnis::neu("  ").is_none());
    }

    #[test]
    fn geheimnis_als_pfadsegment_nur_mit_sicheren_zeichen() {
        let g = Geheimnis::neu("abc-DEF_123").unwrap();
        assert_eq!(g.pfadsegment().unwrap(), "abc-DEF_123");
        for boese in ["a/b", "..", "a?b", "a#b", "a b", "ä"] {
            assert!(
                Geheimnis::neu(boese).unwrap().pfadsegment().is_err(),
                "{boese}"
            );
        }
    }

    #[test]
    fn adresse_ohne_abfrage() {
        assert_eq!(
            ohne_abfrage("https://example.org/a.zip?X-Amz-Signature=abc#x"),
            "https://example.org/a.zip"
        );
    }

    #[test]
    fn zugang_laesst_sich_bauen() {
        Http::neu(&HttpKonfig::default()).unwrap();
    }
}
