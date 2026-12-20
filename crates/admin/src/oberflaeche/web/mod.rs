//! Web-Oberfläche (`quellwerk-admin web`, Entwurf §6/§7): axum mit
//! serverseitigem Hand-HTML, nur hinter dem Reverse-Proxy.
//!
//! Schichten von außen nach innen: Sicherheitsköpfe und Anfragefrist →
//! Host-Prüfung (`--hostname`, gegen DNS-Rebinding) → CSRF-Prüfung für alles
//! außer GET/HEAD (Token je Prozess als Formularfeld und `__Host`-Cookie mit
//! `SameSite=Strict`, dazu `Origin`, falls gesendet) → Routen. Die Quell-IP
//! prüft schon der Annahme-Loop ([`server`]).

pub mod html;
pub mod server;

use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use axum::body::{Body, to_bytes};
use axum::extract::{DefaultBodyLimit, Form, Path, Request, State};
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode, header};
use axum::middleware::{Next, from_fn_with_state};
use axum::response::{IntoResponse, Redirect, Response};
use axum::routing::get;
use modell::Recht;
use serde::Deserialize;
use time::OffsetDateTime;
use tokio::net::TcpListener;
use tokio::sync::watch;
use tokio_rustls::TlsAcceptor;

use super::{Daten, Oberflaeche};

/// Name des CSRF-Cookies (`__Host-`: nur mit `Secure`, `Path=/`, ohne Domain).
pub const CSRF_COOKIE: &str = "__Host-qw_csrf";
/// Größter Anfragekörper (Formulare).
pub const MAX_KOERPER: usize = 64 * 1024;
/// Höchstdauer einer Anfrage (Aufrufe an den Dienst haben 20 s).
const ANFRAGE_FRIST: Duration = Duration::from_secs(30);
/// Strikte CSP: nur eigene Dateien, keine Inline-Skripte oder -Stile.
pub const CSP: &str = "default-src 'none'; style-src 'self'; script-src 'self'; img-src 'self'; \
connect-src 'none'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'";

const STIL: &str = include_str!("stil.css");
const APP_JS: &str = include_str!("app.js");
const LOGO: &[u8] = include_bytes!("logo.png");
const FAVICON: &[u8] = include_bytes!("favicon.png");

/// Standardport der Web-Oberfläche.
pub const STANDARD_PORT: u16 = 8095;

/// `--adresse`: `IP` oder `IP:PORT` (Standardport [`STANDARD_PORT`]).
pub fn adresse_lesen(text: &str) -> Result<std::net::SocketAddr, String> {
    let text = text.trim();
    text.parse::<std::net::SocketAddr>()
        .or_else(|_| {
            text.parse::<IpAddr>()
                .map(|ip| std::net::SocketAddr::new(ip, STANDARD_PORT))
        })
        .map_err(|_| format!("--adresse: keine IP-Adresse {text:?}"))
}

/// `--proxy`: genau eine Adresse, nicht `0.0.0.0`/`::`.
pub fn proxy_lesen(text: &str) -> Result<IpAddr, String> {
    match text.trim().parse::<IpAddr>() {
        Ok(ip) if !ip.is_unspecified() => Ok(ip),
        _ => Err(format!(
            "--proxy: eine einzelne IP-Adresse angeben, nicht {text:?}"
        )),
    }
}

/// `--hostname`: vhost-Name ohne Port, Schema oder Pfad.
pub fn hostname_lesen(text: &str) -> Result<String, String> {
    let t = text.trim();
    if t.is_empty()
        || !t
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
    {
        return Err(format!(
            "--hostname: nur ein Name wie quellwerk.example.internal, nicht {text:?}"
        ));
    }
    Ok(t.to_ascii_lowercase())
}

/// Gemeinsamer Zustand aller Anfragen.
pub struct Zustand<D> {
    pub ui: Oberflaeche<D>,
    /// Erwarteter `Host` (vhost-Name des Proxys, ohne Port).
    pub hostname: String,
    /// CSRF-Token dieses Prozesses (Hex).
    pub csrf: String,
}

impl<D: Daten> Zustand<D> {
    pub fn neu(ui: Oberflaeche<D>, hostname: &str) -> Result<Self, String> {
        let mut b = [0u8; 32];
        getrandom::fill(&mut b).map_err(|e| format!("Zufall: {e}"))?;
        Ok(Self {
            ui,
            hostname: hostname.trim().to_ascii_lowercase(),
            csrf: b.iter().map(|b| format!("{b:02x}")).collect(),
        })
    }
}

type Z<D> = State<Arc<Zustand<D>>>;

/// Vergleich in konstanter Zeit (bei gleicher Länge).
fn gleich(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

/// Passt der `Host`-Kopf (ohne Port, ohne Groß/Klein) zu `erwartet`?
pub fn host_passt(host: Option<&str>, erwartet: &str) -> bool {
    let Some(host) = host.map(str::trim) else {
        return false;
    };
    let name = if let Some(rest) = host.strip_prefix('[') {
        rest.split(']').next().unwrap_or("")
    } else {
        match host.rsplit_once(':') {
            Some((n, port)) if !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit()) => n,
            Some(_) => return false,
            None => host,
        }
    };
    !name.is_empty() && name.eq_ignore_ascii_case(erwartet)
}

/// Wert des CSRF-Cookies aus den `Cookie`-Köpfen.
fn cookie_wert(kopf: &HeaderMap) -> Option<String> {
    kopf.get_all(header::COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(';'))
        .find_map(|c| {
            c.trim()
                .strip_prefix(CSRF_COOKIE)
                .and_then(|r| r.strip_prefix('='))
                .map(str::to_owned)
        })
}

/// CSRF-Prüfung einer Formularanfrage: Feld `csrf` und Cookie müssen beide
/// das Token des Prozesses sein; ein gesendeter `Origin` muss der vhost sein.
pub fn csrf_passt(
    formular: &[u8],
    cookie: Option<&str>,
    origin: Option<&str>,
    token: &str,
    hostname: &str,
) -> bool {
    // Origin `https://<vhost>[:port]` (Port wie bei der Host-Prüfung frei).
    if let Some(o) = origin {
        let ohne_schema = o
            .get(..8)
            .filter(|s| s.eq_ignore_ascii_case("https://"))
            .map(|_| &o[8..]);
        if !ohne_schema.is_some_and(|h| host_passt(Some(h), hostname)) {
            return false;
        }
    }
    let feld = form_urlencoded::parse(formular)
        .find(|(k, _)| k == "csrf")
        .map(|(_, v)| v.into_owned());
    match (feld, cookie) {
        (Some(f), Some(c)) => {
            gleich(f.as_bytes(), token.as_bytes()) && gleich(c.as_bytes(), token.as_bytes())
        }
        _ => false,
    }
}

fn abgelehnt(status: StatusCode, text: &str) -> Response {
    (
        status,
        [(header::CONTENT_TYPE, "text/plain; charset=utf-8")],
        text.to_owned(),
    )
        .into_response()
}

/// Äußerste Schicht: Anfragefrist, Sicherheitsköpfe, CSRF-Cookie.
async fn koepfe<D: Daten>(State(z): Z<D>, req: Request, next: Next) -> Response {
    let mut antwort = match tokio::time::timeout(ANFRAGE_FRIST, next.run(req)).await {
        Ok(a) => a,
        Err(_) => abgelehnt(StatusCode::SERVICE_UNAVAILABLE, "Zeitüberschreitung"),
    };
    let k = antwort.headers_mut();
    k.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(CSP),
    );
    k.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    k.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    // `same-origin` statt `no-referrer`: bei `no-referrer` schicken Browser
    // `Origin: null` mit Formularen, und die CSRF-Prüfung lehnt ab.
    k.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("same-origin"),
    );
    // Seiten zeigen Betriebsdaten und einmal einen Klartext-Schlüssel: nie
    // zwischenspeichern. Nur /static/ setzt selbst eine Cache-Dauer.
    if !k.contains_key(header::CACHE_CONTROL) {
        k.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    }
    if let Ok(c) = HeaderValue::from_str(&format!(
        "{CSRF_COOKIE}={}; Secure; HttpOnly; SameSite=Strict; Path=/",
        z.csrf
    )) {
        k.insert(header::SET_COOKIE, c);
    }
    antwort
}

/// `Host` muss der vhost-Name sein.
async fn host_pruefen<D: Daten>(State(z): Z<D>, req: Request, next: Next) -> Response {
    let host = req
        .headers()
        .get(header::HOST)
        .and_then(|h| h.to_str().ok());
    if !host_passt(host, &z.hostname) {
        tracing::warn!(host = ?host, "Web: falscher Host abgewiesen");
        return abgelehnt(StatusCode::MISDIRECTED_REQUEST, "falscher Host");
    }
    next.run(req).await
}

/// CSRF für alles außer GET/HEAD; liest den Körper (≤ [`MAX_KOERPER`]) und
/// reicht ihn weiter.
async fn csrf_pruefen<D: Daten>(State(z): Z<D>, req: Request, next: Next) -> Response {
    if matches!(*req.method(), Method::GET | Method::HEAD) {
        return next.run(req).await;
    }
    let (teile, koerper) = req.into_parts();
    let formular = teile
        .headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| {
            v.split(';').next().is_some_and(|t| {
                t.trim()
                    .eq_ignore_ascii_case("application/x-www-form-urlencoded")
            })
        });
    if !formular {
        return abgelehnt(StatusCode::UNSUPPORTED_MEDIA_TYPE, "nur Formulare");
    }
    let Ok(daten) = to_bytes(koerper, MAX_KOERPER).await else {
        return abgelehnt(StatusCode::PAYLOAD_TOO_LARGE, "Anfrage zu groß");
    };
    let cookie = cookie_wert(&teile.headers);
    let origin = teile
        .headers
        .get(header::ORIGIN)
        .and_then(|v| v.to_str().ok());
    if !csrf_passt(&daten, cookie.as_deref(), origin, &z.csrf, &z.hostname) {
        tracing::warn!(pfad = %teile.uri.path(), "Web: CSRF-Prüfung gescheitert");
        return abgelehnt(
            StatusCode::FORBIDDEN,
            "CSRF-Prüfung gescheitert – Seite neu laden und erneut absenden",
        );
    }
    next.run(Request::from_parts(teile, Body::from(daten)))
        .await
}

/// Router mit allen Schichten.
pub fn router<D: Daten>(z: Arc<Zustand<D>>) -> Router {
    Router::new()
        .route("/", get(uebersicht::<D>))
        .route("/quelle/{id}", get(detail::<D>))
        .route(
            "/quelle/{id}/intake",
            axum::routing::post(intake_starten::<D>),
        )
        .route("/intake/{id}", get(intake_stand::<D>))
        .route("/schluessel", get(schluessel::<D>))
        .route("/schluessel/anlegen", axum::routing::post(anlegen::<D>))
        .route("/schluessel/rotieren", axum::routing::post(rotieren::<D>))
        .route(
            "/schluessel/{id}/widerrufen",
            get(widerruf_frage::<D>).post(widerrufen::<D>),
        )
        .route("/zugaenge", get(zugaenge::<D>))
        .route("/zugaenge/setzen", axum::routing::post(zugang_setzen::<D>))
        .route(
            "/zugaenge/loeschen",
            axum::routing::post(zugang_loeschen::<D>),
        )
        .route("/static/stil.css", get(stil))
        .route("/static/app.js", get(app_js))
        .route("/static/logo.png", get(logo))
        .route("/static/favicon.png", get(favicon))
        .fallback(nicht_gefunden)
        .layer(from_fn_with_state(Arc::clone(&z), csrf_pruefen::<D>))
        .layer(DefaultBodyLimit::max(MAX_KOERPER))
        .layer(from_fn_with_state(Arc::clone(&z), host_pruefen::<D>))
        .layer(from_fn_with_state(Arc::clone(&z), koepfe::<D>))
        .with_state(z)
}

fn seite(status: StatusCode, html: String) -> Response {
    (
        status,
        [(header::CONTENT_TYPE, "text/html; charset=utf-8")],
        html,
    )
        .into_response()
}

fn fehlerseite(status: StatusCode, titel: &str, text: &str, zurueck: &str) -> Response {
    seite(status, html::meldung(titel, text, true, zurueck))
}

fn jetzt() -> OffsetDateTime {
    OffsetDateTime::now_utc()
}

async fn nicht_gefunden() -> Response {
    fehlerseite(
        StatusCode::NOT_FOUND,
        "Nicht gefunden",
        "Diese Seite gibt es nicht.",
        "/",
    )
}

async fn stil() -> Response {
    (
        [
            (header::CONTENT_TYPE, "text/css; charset=utf-8"),
            (header::CACHE_CONTROL, "max-age=300"),
        ],
        STIL,
    )
        .into_response()
}

fn bild(daten: &'static [u8]) -> Response {
    (
        [
            (header::CONTENT_TYPE, "image/png"),
            (header::CACHE_CONTROL, "max-age=86400"),
        ],
        daten,
    )
        .into_response()
}

async fn logo() -> Response {
    bild(LOGO)
}

async fn favicon() -> Response {
    bild(FAVICON)
}

async fn app_js() -> Response {
    (
        [
            (header::CONTENT_TYPE, "text/javascript; charset=utf-8"),
            (header::CACHE_CONTROL, "max-age=300"),
        ],
        APP_JS,
    )
        .into_response()
}

async fn uebersicht<D: Daten>(State(z): Z<D>) -> Response {
    let jetzt = jetzt();
    match z.ui.uebersicht(jetzt).await {
        Ok(zeilen) => seite(
            StatusCode::OK,
            html::uebersicht(&zeilen, jetzt, z.ui.intake_gesperrt()),
        ),
        Err(e) => fehlerseite(StatusCode::INTERNAL_SERVER_ERROR, "Datenbank", &e, "/"),
    }
}

async fn detail<D: Daten>(State(z): Z<D>, Path(id): Path<String>) -> Response {
    match z.ui.detail(&id, jetzt()).await {
        Ok(Some(d)) => seite(
            StatusCode::OK,
            html::detail(&d, &z.csrf, z.ui.intake_gesperrt()),
        ),
        Ok(None) => fehlerseite(
            StatusCode::NOT_FOUND,
            "Unbekannte Quelle",
            &format!("Quelle {id:?} gibt es nicht."),
            "/",
        ),
        Err(e) => fehlerseite(StatusCode::INTERNAL_SERVER_ERROR, "Datenbank", &e, "/"),
    }
}

#[derive(Deserialize)]
struct IntakeFormular {
    #[serde(default)]
    parametersatz: String,
}

async fn intake_starten<D: Daten>(
    State(z): Z<D>,
    Path(id): Path<String>,
    Form(f): Form<IntakeFormular>,
) -> Response {
    let a = z.ui.intake_starten(&id, &f.parametersatz).await;
    match a.id {
        Some(n) => Redirect::to(&format!("/intake/{n}")).into_response(),
        None => seite(StatusCode::OK, html::intake(&a)),
    }
}

async fn intake_stand<D: Daten>(State(z): Z<D>, Path(id): Path<i64>) -> Response {
    seite(StatusCode::OK, html::intake(&z.ui.intake_stand(id).await))
}

async fn schluessel<D: Daten>(State(z): Z<D>) -> Response {
    match z.ui.schluessel(jetzt()).await {
        Ok(l) => seite(StatusCode::OK, html::schluessel(&l, &z.csrf)),
        Err(e) => fehlerseite(StatusCode::INTERNAL_SERVER_ERROR, "Datenbank", &e, "/"),
    }
}

/// Leere Felder zählen als nicht angegeben.
fn tage(text: Option<&str>) -> Result<Option<u32>, String> {
    match text.map(str::trim).filter(|t| !t.is_empty()) {
        None => Ok(None),
        Some(t) => t
            .parse::<u32>()
            .ok()
            .filter(|n| *n <= 36_500)
            .map(Some)
            .ok_or_else(|| format!("ungültige Tageszahl {t:?}")),
    }
}

#[derive(Deserialize)]
struct AnlegenFormular {
    #[serde(default)]
    werkzeug: String,
    lesen: Option<String>,
    bewerten: Option<String>,
    intake: Option<String>,
    intake_web: Option<String>,
    gueltig_tage: Option<String>,
}

async fn anlegen<D: Daten>(State(z): Z<D>, Form(f): Form<AnlegenFormular>) -> Response {
    let rechte: Vec<Recht> = [
        (f.lesen.is_some(), Recht::Lesen),
        (f.bewerten.is_some(), Recht::Bewerten),
        (f.intake.is_some(), Recht::Intake),
        (f.intake_web.is_some(), Recht::IntakeWeb),
    ]
    .into_iter()
    .filter_map(|(an, r)| an.then_some(r))
    .collect();
    let zurueck = "/schluessel";
    if f.werkzeug.trim().is_empty() || rechte.is_empty() {
        return fehlerseite(
            StatusCode::BAD_REQUEST,
            "Nicht angelegt",
            "Werkzeugname und mindestens ein Recht angeben.",
            zurueck,
        );
    }
    let gueltig = match tage(f.gueltig_tage.as_deref()) {
        Ok(t) => t,
        Err(e) => return fehlerseite(StatusCode::BAD_REQUEST, "Nicht angelegt", &e, zurueck),
    };
    match z.ui.schluessel_anlegen(&f.werkzeug, &rechte, gueltig).await {
        Ok(n) => seite(StatusCode::OK, html::neuer_schluessel(&n)),
        Err(e) => fehlerseite(StatusCode::BAD_REQUEST, "Nicht angelegt", &e, zurueck),
    }
}

#[derive(Deserialize)]
struct RotierenFormular {
    #[serde(default)]
    werkzeug: String,
    uebergang_tage: Option<String>,
}

async fn rotieren<D: Daten>(State(z): Z<D>, Form(f): Form<RotierenFormular>) -> Response {
    let zurueck = "/schluessel";
    let tage = match tage(f.uebergang_tage.as_deref()) {
        Ok(t) => t.unwrap_or(7),
        Err(e) => return fehlerseite(StatusCode::BAD_REQUEST, "Nicht rotiert", &e, zurueck),
    };
    if f.werkzeug.trim().is_empty() {
        return fehlerseite(
            StatusCode::BAD_REQUEST,
            "Nicht rotiert",
            "Werkzeugname angeben.",
            zurueck,
        );
    }
    match z.ui.schluessel_rotieren(&f.werkzeug, tage).await {
        Ok(n) => seite(StatusCode::OK, html::neuer_schluessel(&n)),
        Err(e) => fehlerseite(StatusCode::BAD_REQUEST, "Nicht rotiert", &e, zurueck),
    }
}

async fn widerruf_frage<D: Daten>(State(z): Z<D>, Path(id): Path<i64>) -> Response {
    let zurueck = "/schluessel";
    let liste = match z.ui.schluessel(jetzt()).await {
        Ok(l) => l,
        Err(e) => return fehlerseite(StatusCode::INTERNAL_SERVER_ERROR, "Datenbank", &e, zurueck),
    };
    match liste.iter().find(|k| k.info.id == id) {
        Some(k) if k.gesperrt => fehlerseite(
            StatusCode::FORBIDDEN,
            "Nicht widerrufbar",
            "Dieser Schlüssel gehört einer Oberfläche.",
            zurueck,
        ),
        Some(k) if k.info.widerrufen_am.is_some() => fehlerseite(
            StatusCode::CONFLICT,
            "Schon widerrufen",
            &format!("Schlüssel {id} ist schon widerrufen."),
            zurueck,
        ),
        Some(k) => seite(StatusCode::OK, html::widerruf_frage(k, &z.csrf)),
        None => fehlerseite(
            StatusCode::NOT_FOUND,
            "Unbekannt",
            &format!("Schlüssel {id} unbekannt."),
            zurueck,
        ),
    }
}

async fn widerrufen<D: Daten>(State(z): Z<D>, Path(id): Path<i64>) -> Response {
    match z.ui.schluessel_widerrufen(id).await {
        Ok(werkzeug) => seite(
            StatusCode::OK,
            html::meldung(
                "Widerrufen",
                &format!("Schlüssel {id} ({werkzeug}) ist widerrufen."),
                false,
                "/schluessel",
            ),
        ),
        Err(e) => fehlerseite(
            StatusCode::BAD_REQUEST,
            "Nicht widerrufen",
            &e,
            "/schluessel",
        ),
    }
}

async fn zugaenge<D: Daten>(State(z): Z<D>) -> Response {
    match z.ui.zugaenge().await {
        Ok(a) => seite(StatusCode::OK, html::zugaenge(&a, &z.csrf)),
        Err(e) => fehlerseite(StatusCode::INTERNAL_SERVER_ERROR, "Datenbank", &e, "/"),
    }
}

/// Formular zum Setzen; `Debug` fehlt absichtlich, damit der Wert nirgends
/// in einem Log oder Fehlertext landet.
#[derive(Deserialize)]
struct ZugangFormular {
    #[serde(default)]
    quelle: String,
    #[serde(default)]
    wert: String,
}

async fn zugang_setzen<D: Daten>(State(z): Z<D>, Form(f): Form<ZugangFormular>) -> Response {
    let zurueck = "/zugaenge";
    match z.ui.zugang_setzen(&f.quelle, &f.wert).await {
        Ok(name) => seite(
            StatusCode::OK,
            html::meldung(
                "Zugang gespeichert",
                &format!(
                    "Zugang für {name} ist verschlüsselt gespeichert. Er wirkt nach dem nächsten Neustart des Dienstes."
                ),
                false,
                zurueck,
            ),
        ),
        Err(e) => fehlerseite(StatusCode::BAD_REQUEST, "Nicht gespeichert", &e, zurueck),
    }
}

async fn zugang_loeschen<D: Daten>(
    State(z): State<Arc<Zustand<D>>>,
    Form(f): Form<ZugangFormular>,
) -> Response {
    let zurueck = "/zugaenge";
    match z.ui.zugang_loeschen(&f.quelle).await {
        Ok((name, war)) => seite(
            StatusCode::OK,
            html::meldung(
                "Zugang gelöscht",
                &if war {
                    format!(
                        "Zugang für {name} ist gelöscht. Der Dienst nutzt ihn bis zu seinem nächsten Neustart weiter."
                    )
                } else {
                    format!("Für {name} war kein Zugang in der Datenbank gesetzt.")
                },
                false,
                zurueck,
            ),
        ),
        Err(e) => fehlerseite(StatusCode::BAD_REQUEST, "Nicht gelöscht", &e, zurueck),
    }
}

/// Läuft bis SIGINT/SIGTERM und widerruft dann den eigenen Schlüssel.
pub async fn laufen<D: Daten>(
    zustand: Zustand<D>,
    listener: TcpListener,
    tls: TlsAcceptor,
    proxy: IpAddr,
) {
    let zustand = Arc::new(zustand);
    let (stopp_tx, stopp) = watch::channel(false);
    let adresse = listener.local_addr().ok();
    tracing::info!(
        adresse = ?adresse,
        %proxy,
        hostname = %zustand.hostname,
        "Web-Oberfläche bereit"
    );
    let server = tokio::spawn(server::bedienen(
        listener,
        router(Arc::clone(&zustand)),
        Some(tls),
        proxy,
        stopp,
    ));
    super::signal().await;
    tracing::info!("Web-Oberfläche wird beendet");
    let _ = stopp_tx.send(true);
    let _ = server.await;
    zustand.ui.beenden().await;
}

#[cfg(test)]
mod tests;
