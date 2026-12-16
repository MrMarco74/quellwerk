//! Annahme-Loop der Web-Oberfläche: TLS über tokio-rustls, HTTP/1.1 über
//! hyper (wie beim Dienst, `axum::serve` kann kein TLS). Verbindungen von
//! anderen Adressen als dem Reverse-Proxy werden direkt nach `accept()`
//! geschlossen, noch vor dem TLS-Handshake.

use std::net::IpAddr;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use hyper::server::conn::http1;
use hyper_util::rt::{TokioIo, TokioTimer};
use hyper_util::service::TowerToHyperService;
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{CertificateDer, PrivateKeyDer};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpListener;
use tokio::sync::{Semaphore, watch};
use tokio::task::JoinSet;
use tokio_rustls::TlsAcceptor;
use tower::ServiceExt;

/// Frist für TLS-Handshake und Anfragekopf.
const KOPF_FRIST: Duration = Duration::from_secs(10);
/// Offene Verbindungen (nur ein Proxy, wenige Nutzer).
const MAX_VERBINDUNGEN: usize = 32;
/// Auslaufzeit beim Beenden.
const AUSLAUF: Duration = Duration::from_secs(5);

/// Darf `gegenstelle` verbinden? Nur der Proxy; IPv4-gemappte IPv6-Adressen
/// zählen wie ihre IPv4-Form.
pub fn proxy_erlaubt(gegenstelle: IpAddr, proxy: IpAddr) -> bool {
    gegenstelle.to_canonical() == proxy.to_canonical()
}

/// TLS-Konfiguration aus PEM-Dateien (wie `kern::server::tls_laden`).
// ring wie im Dienst; ohne Post-Quanten-KEX.
#[allow(deprecated)]
pub fn tls_laden(zertifikat: &Path, schluessel: &Path) -> Result<TlsAcceptor, String> {
    let kette = CertificateDer::pem_file_iter(zertifikat)
        .and_then(|i| i.collect::<Result<Vec<_>, _>>())
        .map_err(|e| format!("Zertifikat {}: {e}", zertifikat.display()))?;
    if kette.is_empty() {
        return Err(format!(
            "Zertifikat {}: keine Zertifikate",
            zertifikat.display()
        ));
    }
    // Fehlertext ohne Inhalt der Schlüsseldatei.
    let key = PrivateKeyDer::from_pem_file(schluessel)
        .map_err(|e| format!("TLS-Schlüssel {}: {e}", schluessel.display()))?;
    let mut konfig = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .map_err(|e| format!("TLS: {e}"))?
    .with_no_client_auth()
    .with_single_cert(kette, key)
    .map_err(|e| format!("TLS: {e}"))?;
    konfig.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(TlsAcceptor::from(Arc::new(konfig)))
}

/// Bedient `listener`, bis `stopp` auf `true` geht. `tls` ist nur in Tests
/// `None`.
pub async fn bedienen(
    listener: TcpListener,
    router: Router,
    tls: Option<TlsAcceptor>,
    proxy: IpAddr,
    mut stopp: watch::Receiver<bool>,
) {
    let plaetze = Arc::new(Semaphore::new(MAX_VERBINDUNGEN));
    let mut verbindungen = JoinSet::new();
    loop {
        let platz = tokio::select! {
            _ = gestoppt(&mut stopp) => break,
            Some(_) = verbindungen.join_next(), if !verbindungen.is_empty() => continue,
            p = Arc::clone(&plaetze).acquire_owned() => match p {
                Ok(p) => p,
                Err(_) => break,
            },
        };
        let (strom, gegenstelle) = tokio::select! {
            _ = gestoppt(&mut stopp) => break,
            Some(_) = verbindungen.join_next(), if !verbindungen.is_empty() => continue,
            angenommen = listener.accept() => match angenommen {
                Ok(a) => a,
                Err(e) => {
                    tracing::warn!(fehler = %e, "Web: Verbindung nicht angenommen");
                    tokio::time::sleep(Duration::from_millis(100)).await;
                    continue;
                }
            },
        };
        if !proxy_erlaubt(gegenstelle.ip(), proxy) {
            tracing::warn!(%gegenstelle, "Web: Verbindung nicht vom Proxy, abgewiesen");
            drop(strom);
            continue;
        }
        let router = router.clone();
        let tls = tls.clone();
        let stopp = stopp.clone();
        verbindungen.spawn(async move {
            let _platz = platz;
            match tls {
                Some(tls) => match tokio::time::timeout(KOPF_FRIST, tls.accept(strom)).await {
                    Ok(Ok(strom)) => verbindung(strom, router, stopp).await,
                    Ok(Err(e)) => {
                        tracing::debug!(fehler = %e, %gegenstelle, "Web: TLS-Handshake gescheitert")
                    }
                    Err(_) => tracing::debug!(%gegenstelle, "Web: TLS-Handshake zu langsam"),
                },
                None => verbindung(strom, router, stopp).await,
            }
        });
    }
    drop(listener);
    let auslaufen = async { while verbindungen.join_next().await.is_some() {} };
    if tokio::time::timeout(AUSLAUF, auslaufen).await.is_err() {
        verbindungen.abort_all();
    }
}

async fn verbindung<S>(strom: S, router: Router, mut stopp: watch::Receiver<bool>)
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let dienst =
        router.map_request(|r: hyper::Request<hyper::body::Incoming>| r.map(axum::body::Body::new));
    let verb = http1::Builder::new()
        .timer(TokioTimer::new())
        .header_read_timeout(KOPF_FRIST)
        .serve_connection(TokioIo::new(strom), TowerToHyperService::new(dienst));
    tokio::pin!(verb);
    tokio::select! {
        r = verb.as_mut() => {
            if let Err(e) = r {
                tracing::debug!(fehler = %e, "Web: Verbindung beendet");
            }
        }
        _ = gestoppt(&mut stopp) => {
            verb.as_mut().graceful_shutdown();
            let _ = verb.await;
        }
    }
}

/// Wartet auf das Stoppsignal.
async fn gestoppt(stopp: &mut watch::Receiver<bool>) {
    while !*stopp.borrow_and_update() {
        if stopp.changed().await.is_err() {
            return;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::routing::get;
    use std::net::{Ipv4Addr, Ipv6Addr};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[test]
    fn nur_der_proxy() {
        let proxy: IpAddr = "192.0.2.10".parse().unwrap();
        assert!(proxy_erlaubt(proxy, proxy));
        assert!(proxy_erlaubt(
            IpAddr::V6(Ipv4Addr::new(192, 0, 2, 10).to_ipv6_mapped()),
            proxy
        ));
        assert!(!proxy_erlaubt("192.0.2.11".parse().unwrap(), proxy));
        assert!(!proxy_erlaubt(IpAddr::V6(Ipv6Addr::LOCALHOST), proxy));
        assert!(!proxy_erlaubt("127.0.0.1".parse().unwrap(), proxy));
    }

    async fn abfragen(proxy: IpAddr) -> String {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let adresse = listener.local_addr().unwrap();
        let (tx, rx) = watch::channel(false);
        let router = Router::new().route("/", get(|| async { "hallo" }));
        let server = tokio::spawn(bedienen(listener, router, None, proxy, rx));
        let mut s = tokio::net::TcpStream::connect(adresse).await.unwrap();
        let _ = s
            .write_all(b"GET / HTTP/1.1\r\nhost: x\r\nconnection: close\r\n\r\n")
            .await;
        let mut antwort = Vec::new();
        let _ = tokio::time::timeout(Duration::from_secs(5), s.read_to_end(&mut antwort)).await;
        tx.send(true).unwrap();
        server.await.unwrap();
        String::from_utf8_lossy(&antwort).into_owned()
    }

    #[tokio::test]
    async fn fremde_adresse_wird_vor_der_anfrage_getrennt() {
        let a = abfragen("192.0.2.10".parse().unwrap()).await;
        assert!(a.is_empty(), "keine Antwort erwartet: {a}");
    }

    #[tokio::test]
    async fn proxy_wird_bedient() {
        let a = abfragen("127.0.0.1".parse().unwrap()).await;
        assert!(a.starts_with("HTTP/1.1 200") && a.ends_with("hallo"), "{a}");
    }
}
