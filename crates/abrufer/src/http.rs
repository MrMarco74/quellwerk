//! Gemeinsamer HTTP-Zugang der echten Abrufer.
//!
//! reqwest nur mit HTTP/1.1, ohne System-Proxy, TLS über rustls mit ring und den
//! Wurzelzertifikaten aus webpki-roots (wie sqlx). Geheimnisse (Token,
//! API-Schlüssel) stecken in [`Geheimnis`]: `Debug` zeigt sie nie, Kopfzeilen mit
//! Geheimnissen sind als sensibel markiert.
//!
//! Fehlerklassen: 429, 5xx und Netzfehler sind [`AbrufFehler::Wiederholbar`]
//! (mit `Retry-After`, falls genannt), alle anderen Status sind endgültig.

use std::sync::Arc;
use std::time::Duration;

use reqwest::header::{HeaderMap, HeaderValue, RETRY_AFTER};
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

    pub(crate) fn kopfwert(&self, praefix: &str) -> Result<HeaderValue, AbrufFehler> {
        let mut wert = HeaderValue::from_str(&format!("{praefix}{}", self.0))
            .map_err(|_| AbrufFehler::Zerlegen("Geheimnis enthält ungültige Zeichen".into()))?;
        wert.set_sensitive(true);
        Ok(wert)
    }
}

impl std::fmt::Debug for Geheimnis {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Geheimnis(***)")
    }
}

/// Einstellungen des HTTP-Zugangs.
#[derive(Debug, Clone)]
pub struct HttpKonfig {
    pub user_agent: String,
    /// Zeitlimit je Anfrage (Verbindung bis letztes Byte).
    pub zeitlimit: Duration,
}

impl Default for HttpKonfig {
    fn default() -> Self {
        Self {
            user_agent: format!("quellwerk/{}", env!("CARGO_PKG_VERSION")),
            zeitlimit: Duration::from_secs(300),
        }
    }
}

/// HTTP-Zugang; günstig zu klonen (gemeinsamer Verbindungspool).
#[derive(Debug, Clone)]
pub struct Http {
    client: reqwest::Client,
}

/// Fehler beim Aufbau des HTTP-Zugangs.
#[derive(Debug, thiserror::Error)]
#[error("HTTP-Zugang: {0}")]
pub struct HttpFehler(String);

// ring bietet keinen Post-Quanten-Schlüsseltausch (darum die Veraltet-Markierung
// in rustls 0.23.48+); aws-lc scheidet aus (C-Bau, Lizenz), sqlx nutzt ebenfalls
// ring. Bei einem Wechsel des Anbieters hier und in sqlx gemeinsam umstellen.
#[allow(deprecated)]
fn tls_konfig() -> Result<rustls::ClientConfig, HttpFehler> {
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
        let client = reqwest::Client::builder()
            .tls_backend_preconfigured(tls_konfig()?)
            .http1_only()
            .no_proxy()
            .user_agent(konfig.user_agent.clone())
            .timeout(konfig.zeitlimit)
            .connect_timeout(Duration::from_secs(30))
            .build()
            .map_err(|e| HttpFehler(e.to_string()))?;
        Ok(Self { client })
    }

    /// GET mit Kopfzeilen. Erfolg nur bei 2xx; `nicht_gefunden_ok` liefert bei
    /// 404 `Ok(None)` statt eines Fehlers.
    pub async fn holen(
        &self,
        url: &str,
        kopf: HeaderMap,
        nicht_gefunden_ok: bool,
    ) -> Result<Option<Vec<u8>>, AbrufFehler> {
        let ziel = Url::parse(url).map_err(|e| AbrufFehler::Abruf {
            url: ohne_abfrage(url),
            grund: format!("ungültige Adresse: {e}"),
        })?;
        // Die Adresse kann signierte Parameter enthalten: in Fehlern nur ohne Abfrage.
        let anzeige = ohne_abfrage(url);
        let antwort = match self.client.get(ziel).headers(kopf).send().await {
            Ok(a) => a,
            Err(e) => {
                return Err(AbrufFehler::Wiederholbar {
                    url: anzeige,
                    grund: format!("Netz: {}", fehlerkette(&e)),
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
        if !status.is_success() {
            return Err(AbrufFehler::Abruf {
                url: anzeige,
                grund: format!("HTTP {status}"),
            });
        }
        match antwort.bytes().await {
            Ok(b) => Ok(Some(b.to_vec())),
            Err(e) => Err(AbrufFehler::Wiederholbar {
                url: anzeige,
                grund: format!("Lesen: {}", fehlerkette(&e)),
                warten: None,
            }),
        }
    }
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
