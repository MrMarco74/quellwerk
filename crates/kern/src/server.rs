//! HTTP(S)-Server für die API: eigener Annahme-Loop mit tokio-rustls und
//! hyper (HTTP/1.1), weil `axum::serve` kein TLS kann. Beim Stopp nimmt der
//! Server keine Verbindungen mehr an, lässt laufende Anfragen höchstens
//! `auslauf` lang zu Ende laufen und bricht den Rest ab.
//!
//! Grenzen ([`Grenzen`], aus `[api]`): höchstens `max_verbindungen` offene
//! Verbindungen (weitere warten im Backlog des Kernels), Frist für
//! TLS-Handshake und Anfragekopf (auch für ruhende Keep-alive-Verbindungen),
//! Größe und Frist des Anfragekörpers und Höchstdauer einer Anfrage. Die
//! Körper- und Anfragegrenzen gelten als äußerste Schicht für alle Routen.

use std::path::Path;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use axum::body::{Body, HttpBody};
use axum::extract::{DefaultBodyLimit, Request, State};
use axum::http::{StatusCode, header};
use axum::middleware::{Next, from_fn_with_state};
use axum::response::{IntoResponse, Response};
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

use crate::api::Gegenstelle;
use crate::konfig::Api;

/// Grenzen des Servers (aus `[api]`).
#[derive(Debug, Clone, Copy)]
pub struct Grenzen {
    /// Frist für TLS-Handshake und Anfragekopf.
    pub kopf_frist: Duration,
    /// Frist für den vollständigen Anfragekörper.
    pub koerper_frist: Duration,
    /// Größter Anfragekörper in Bytes.
    pub max_koerper: usize,
    /// Höchstdauer einer Anfrage (nach dem Körper).
    pub anfrage_frist: Duration,
    /// Höchstzahl offener Verbindungen.
    pub max_verbindungen: usize,
}

impl Grenzen {
    pub fn aus(api: &Api) -> Self {
        Self {
            kopf_frist: Duration::from_secs(api.kopf_frist_s),
            koerper_frist: Duration::from_secs(api.koerper_frist_s),
            max_koerper: api.max_koerper_bytes,
            anfrage_frist: Duration::from_secs(api.anfrage_frist_s),
            max_verbindungen: api.max_verbindungen,
        }
    }
}

fn fehler(status: StatusCode, text: String) -> Response {
    (status, axum::Json(serde_json::json!({ "fehler": text }))).into_response()
}

/// Legt Körper- und Anfragegrenzen als äußerste Schicht um `router`.
pub fn begrenzen(router: Router, g: Grenzen) -> Router {
    router
        .layer(from_fn_with_state(g, grenzen_pruefen))
        // Der Körper ist danach schon gepuffert; das eingebaute Limit der
        // Extraktoren (2 MiB) folgt derselben Grenze.
        .layer(DefaultBodyLimit::max(g.max_koerper))
}

enum Lesefehler {
    ZuGross,
    Abbruch,
}

/// Liest den Körper mit Größen- und Zeitgrenze vollständig ein (413, 408)
/// und begrenzt danach die Dauer der Anfrage (503).
async fn grenzen_pruefen(State(g): State<Grenzen>, req: Request, next: Next) -> Response {
    let zu_gross = || {
        fehler(
            StatusCode::PAYLOAD_TOO_LARGE,
            format!("Anfragekörper größer als {} Bytes", g.max_koerper),
        )
    };
    let laenge = req
        .headers()
        .get(header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.parse::<u64>().ok());
    if laenge.is_some_and(|n| n > g.max_koerper as u64) {
        return zu_gross();
    }
    let (teile, mut koerper) = req.into_parts();
    let lesen = async {
        let mut daten = Vec::new();
        while let Some(rahmen) =
            std::future::poll_fn(|cx| Pin::new(&mut koerper).poll_frame(cx)).await
        {
            let rahmen = rahmen.map_err(|_| Lesefehler::Abbruch)?;
            if let Ok(stueck) = rahmen.into_data() {
                if daten.len() + stueck.len() > g.max_koerper {
                    return Err(Lesefehler::ZuGross);
                }
                daten.extend_from_slice(&stueck);
            }
        }
        Ok(daten)
    };
    let daten = match tokio::time::timeout(g.koerper_frist, lesen).await {
        Ok(Ok(d)) => d,
        Ok(Err(Lesefehler::ZuGross)) => return zu_gross(),
        Ok(Err(Lesefehler::Abbruch)) => {
            return fehler(StatusCode::BAD_REQUEST, "Anfragekörper abgebrochen".into());
        }
        Err(_) => {
            return fehler(
                StatusCode::REQUEST_TIMEOUT,
                "Anfragekörper nicht rechtzeitig angekommen".into(),
            );
        }
    };
    let pfad = teile.uri.path().to_owned();
    let req = Request::from_parts(teile, Body::from(daten));
    match tokio::time::timeout(g.anfrage_frist, next.run(req)).await {
        Ok(antwort) => antwort,
        Err(_) => {
            tracing::warn!(%pfad, "API: Anfrage zu lang, abgebrochen");
            fehler(
                StatusCode::SERVICE_UNAVAILABLE,
                "Zeitüberschreitung der Anfrage".into(),
            )
        }
    }
}

/// TLS-Konfiguration aus PEM-Dateien (Zertifikatskette und Schlüssel).
// ring wie im Abrufer (aws-lc braucht cmake/C-Toolchain); ohne Post-Quanten-KEX.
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

/// Bedient `listener` bis `stopp` auf `true` geht; legt [`begrenzen`] um
/// `router`.
pub async fn bedienen(
    listener: TcpListener,
    router: Router,
    tls: Option<TlsAcceptor>,
    grenzen: Grenzen,
    auslauf: Duration,
    mut stopp: watch::Receiver<bool>,
) {
    let router = begrenzen(router, grenzen);
    let plaetze = Arc::new(Semaphore::new(grenzen.max_verbindungen));
    let kopf_frist = grenzen.kopf_frist;
    let mut verbindungen = JoinSet::new();
    loop {
        // Erst einen freien Platz, dann annehmen: bei voller Belegung warten
        // weitere Verbindungen im Backlog, statt Handshakes zu starten.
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
            // Fertige Verbindungen einsammeln, damit das Set nicht wächst.
            Some(_) = verbindungen.join_next(), if !verbindungen.is_empty() => continue,
            angenommen = listener.accept() => match angenommen {
                Ok(a) => a,
                Err(e) => {
                    tracing::warn!(fehler = %e, "API: Verbindung nicht angenommen");
                    tokio::time::sleep(Duration::from_millis(100)).await;
                    continue;
                }
            },
        };
        let router = router.clone();
        let tls = tls.clone();
        let stopp = stopp.clone();
        verbindungen.spawn(async move {
            let _platz = platz;
            let dienst = router.map_request(move |mut req: Request| {
                req.extensions_mut().insert(Gegenstelle(gegenstelle));
                req
            });
            match tls {
                Some(tls) => match tokio::time::timeout(kopf_frist, tls.accept(strom)).await {
                    Ok(Ok(strom)) => verbindung(strom, dienst, kopf_frist, stopp).await,
                    Ok(Err(e)) => {
                        tracing::debug!(fehler = %e, %gegenstelle, "API: TLS-Handshake gescheitert")
                    }
                    Err(_) => tracing::debug!(%gegenstelle, "API: TLS-Handshake zu langsam"),
                },
                None => verbindung(strom, dienst, kopf_frist, stopp).await,
            }
        });
    }
    drop(listener);
    tracing::info!(
        offen = verbindungen.len(),
        "API: keine neuen Verbindungen mehr"
    );
    let auslaufen = async { while verbindungen.join_next().await.is_some() {} };
    if tokio::time::timeout(auslauf, auslaufen).await.is_err() {
        tracing::warn!("API: Auslaufzeit überschritten, Verbindungen abgebrochen");
        verbindungen.abort_all();
    }
}

async fn verbindung<S, D>(
    strom: S,
    dienst: D,
    kopf_frist: Duration,
    mut stopp: watch::Receiver<bool>,
) where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    D: tower::Service<
            Request,
            Response = axum::response::Response,
            Error = std::convert::Infallible,
        > + Clone
        + Send
        + 'static,
    D::Future: Send + 'static,
{
    let verb = http1::Builder::new()
        .timer(TokioTimer::new())
        .header_read_timeout(kopf_frist)
        .serve_connection(
            TokioIo::new(strom),
            TowerToHyperService::new(dienst.map_request(
                |r: hyper::Request<hyper::body::Incoming>| r.map(axum::body::Body::new),
            )),
        );
    tokio::pin!(verb);
    tokio::select! {
        r = verb.as_mut() => {
            if let Err(e) = r {
                tracing::debug!(fehler = %e, "API: Verbindung beendet");
            }
        }
        _ = gestoppt(&mut stopp) => {
            verb.as_mut().graceful_shutdown();
            let _ = verb.await;
        }
    }
}

/// Wartet auf das Stoppsignal (ohne einen Lesezugriff über `await` zu halten).
async fn gestoppt(stopp: &mut watch::Receiver<bool>) {
    while !*stopp.borrow_and_update() {
        if stopp.changed().await.is_err() {
            // Sender weg: als Stopp werten.
            return;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::routing::post;
    use hyper::body::{Bytes, Frame};
    use std::task::{Context, Poll};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    fn grenzen() -> Grenzen {
        Grenzen {
            kopf_frist: Duration::from_secs(5),
            koerper_frist: Duration::from_millis(200),
            max_koerper: 1000,
            anfrage_frist: Duration::from_millis(200),
            max_verbindungen: 1,
        }
    }

    fn app() -> Router {
        let r = Router::new()
            .route(
                "/echo",
                post(|b: axum::body::Bytes| async move { b.len().to_string() }),
            )
            // Liest den Körper nicht selbst: nur die Grenzschicht kann 413 geben.
            .route("/roh", post(|_: Request| async { "ok" }))
            .route(
                "/langsam",
                post(|| async {
                    tokio::time::sleep(Duration::from_secs(5)).await;
                    "spät"
                }),
            );
        begrenzen(r, grenzen())
    }

    /// Körper ohne Längenangabe: `stuecke` Stücke zu 100 Bytes, danach Ende
    /// oder (mit `haengt`) nichts mehr.
    struct Stueckweise {
        stuecke: usize,
        haengt: bool,
    }

    impl HttpBody for Stueckweise {
        type Data = Bytes;
        type Error = std::convert::Infallible;
        fn poll_frame(
            mut self: Pin<&mut Self>,
            _: &mut Context<'_>,
        ) -> Poll<Option<Result<Frame<Bytes>, Self::Error>>> {
            if self.stuecke > 0 {
                self.stuecke -= 1;
                Poll::Ready(Some(Ok(Frame::data(Bytes::from(vec![b'x'; 100])))))
            } else if self.haengt {
                Poll::Pending
            } else {
                Poll::Ready(None)
            }
        }
    }

    async fn status(pfad: &str, body: Body, laenge: Option<usize>) -> StatusCode {
        let mut req = Request::builder().method("POST").uri(pfad);
        if let Some(n) = laenge {
            req = req.header(header::CONTENT_LENGTH, n);
        }
        app()
            .oneshot(req.body(body).unwrap())
            .await
            .unwrap()
            .status()
    }

    #[tokio::test]
    async fn koerper_und_anfrage_begrenzt() {
        let ok = status("/echo", Body::from(vec![0u8; 1000]), Some(1000)).await;
        assert_eq!(ok, StatusCode::OK);
        // Längenangabe über der Grenze: sofort 413.
        let gross = status("/roh", Body::from(vec![0u8; 1001]), Some(1001)).await;
        assert_eq!(gross, StatusCode::PAYLOAD_TOO_LARGE);
        // Zu große Längenangabe wird abgewiesen, ohne auf den Körper zu warten.
        let s = Stueckweise {
            stuecke: 0,
            haengt: true,
        };
        assert_eq!(
            status("/roh", Body::new(s), Some(5000)).await,
            StatusCode::PAYLOAD_TOO_LARGE
        );
        // Ohne Längenangabe (chunked): beim Lesen 413.
        let s = Stueckweise {
            stuecke: 11,
            haengt: false,
        };
        assert_eq!(
            status("/roh", Body::new(s), None).await,
            StatusCode::PAYLOAD_TOO_LARGE
        );
        // Körper kommt nicht vollständig: 408.
        let s = Stueckweise {
            stuecke: 1,
            haengt: true,
        };
        assert_eq!(
            status("/echo", Body::new(s), None).await,
            StatusCode::REQUEST_TIMEOUT
        );
        // Handler zu langsam: 503.
        assert_eq!(
            status("/langsam", Body::empty(), None).await,
            StatusCode::SERVICE_UNAVAILABLE
        );
    }

    async fn anfragen(adresse: std::net::SocketAddr) -> tokio::net::TcpStream {
        let mut s = tokio::net::TcpStream::connect(adresse).await.unwrap();
        s.write_all(b"POST /echo HTTP/1.1\r\nHost: x\r\nContent-Length: 2\r\n\r\nab")
            .await
            .unwrap();
        s
    }

    #[tokio::test]
    async fn verbindungen_begrenzt() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let adresse = listener.local_addr().unwrap();
        let (stopp_tx, stopp) = watch::channel(false);
        let r = Router::new().route(
            "/echo",
            post(|b: axum::body::Bytes| async move { b.len().to_string() }),
        );
        let server = tokio::spawn(bedienen(
            listener,
            r,
            None,
            grenzen(),
            Duration::from_secs(1),
            stopp,
        ));
        let mut erste = anfragen(adresse).await;
        let mut puffer = [0u8; 256];
        let n = erste.read(&mut puffer).await.unwrap();
        assert!(puffer[..n].starts_with(b"HTTP/1.1 200"));
        // Die erste Verbindung bleibt offen (Keep-alive): die zweite wird
        // nicht bedient, solange der einzige Platz belegt ist.
        let mut zweite = anfragen(adresse).await;
        let warten = tokio::time::timeout(Duration::from_millis(300), zweite.read(&mut puffer));
        assert!(
            warten.await.is_err(),
            "zweite Verbindung trotz Grenze bedient"
        );
        drop(erste);
        let n = tokio::time::timeout(Duration::from_secs(2), zweite.read(&mut puffer))
            .await
            .expect("zweite Verbindung nach Freigabe bedient")
            .unwrap();
        assert!(puffer[..n].starts_with(b"HTTP/1.1 200"));
        stopp_tx.send(true).unwrap();
        server.await.unwrap();
    }

    #[tokio::test]
    async fn ruhende_verbindung_wird_geschlossen() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let adresse = listener.local_addr().unwrap();
        let (stopp_tx, stopp) = watch::channel(false);
        let r = Router::new().route(
            "/echo",
            post(|b: axum::body::Bytes| async move { b.len().to_string() }),
        );
        let g = Grenzen {
            kopf_frist: Duration::from_millis(300),
            ..grenzen()
        };
        let server = tokio::spawn(bedienen(
            listener,
            r,
            None,
            g,
            Duration::from_secs(1),
            stopp,
        ));
        let mut s = anfragen(adresse).await;
        let mut puffer = [0u8; 256];
        let n = s.read(&mut puffer).await.unwrap();
        assert!(puffer[..n].starts_with(b"HTTP/1.1 200"));
        // Keep-alive ohne weitere Anfrage: nach der Kopf-Frist geschlossen.
        let n = tokio::time::timeout(Duration::from_secs(2), s.read(&mut puffer))
            .await
            .expect("ruhende Verbindung nicht geschlossen")
            .unwrap_or(0);
        assert_eq!(n, 0);
        stopp_tx.send(true).unwrap();
        server.await.unwrap();
    }
}
