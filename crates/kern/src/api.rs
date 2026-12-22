//! HTTP-API (REST/JSON), beschrieben in `docs/api/quellwerk.yaml`.
//!
//! Jeder Aufruf braucht einen Werkzeugschlüssel (`Authorization: Bearer`);
//! die Anmeldung läuft als Schicht vor allen Routen. Welches Recht ein Aufruf
//! braucht, steht in der Signatur des Handlers ([`Berechtigt`]); nur der
//! Intake prüft selbst, weil er Ablehnungen protokolliert. Das Werkzeug einer
//! Bewertung oder Anforderung kommt immer aus dem Schlüssel.
//!
//! Jeder Datensatz einer Antwort trägt `herkunft` (Quelle, Anbieter, Stufe,
//! Nutzungsbedingung, Abrufzeit, gelieferte Datei); gebaut wird sie nur in
//! [`saetze_einhuellen`].

use std::collections::{BTreeSet, HashMap};
use std::marker::PhantomData;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use abrufer::{Anforderung, AnfrageErgebnis, Anfrageprotokoll, Antwort, IntakeStand};
use abrufer::{IntakeBuch, IntakeFehler, Planer, Uhr};
use axum::Router;
use axum::body::Bytes;
use axum::extract::{FromRequestParts, Path, Query, Request, State};
use axum::http::request::Parts;
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::middleware::{Next, from_fn_with_state};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use modell::Recht;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use speicher::{
    NeueBewertung, QuelleInfo, Rohablage, RohdateiInfo, Rohsatz, SatzFilter, Speicher,
    ZeitreiheCursor, Zugang,
};

use crate::cursor::{
    AenderungCursor, suche_kodieren, suche_lesen, zeitreihe_kodieren, zeitreihe_lesen,
};
use time::OffsetDateTime;
use time::serde::rfc3339;

/// Standard und Obergrenze von `limit`.
pub const LIMIT_STANDARD: i64 = 1000;
pub const LIMIT_MAX: i64 = 10_000;
/// Inhaltssuche: Standard und Obergrenze von `limit` (Treffer sind ganze
/// Regeltexte, deshalb kleiner als bei den Listen).
pub const SUCHE_LIMIT_STANDARD: i64 = 50;
pub const SUCHE_LIMIT_MAX: i64 = 500;
/// Länge des Suchtexts in Zeichen.
pub const SUCHTEXT_MIN: usize = 3;
pub const SUCHTEXT_MAX: usize = 200;
/// Längste zulässige Zeichenkette in Bewertungen (Art, Gegenstand, Modell).
const TEXT_MAX: usize = 200;

/// Gemeinsamer Zustand der Handler.
pub struct ApiZustand {
    pub speicher: Speicher,
    pub rohablage: Arc<Rohablage>,
    pub planer: Arc<Planer>,
    pub buch: Arc<dyn IntakeBuch>,
    pub uhr: Arc<dyn Uhr>,
    /// Obergrenze für `warten_s` beim Intake.
    pub max_warten: Duration,
    /// Quellen mit freigeschalteter Inhaltssuche (`suche = true`).
    pub durchsuchbar: BTreeSet<String>,
}

type Z = State<Arc<ApiZustand>>;

/// Baut den Router mit Anmeldung vor allen Routen.
pub fn router(zustand: Arc<ApiZustand>) -> Router {
    Router::new()
        .route("/v1/quellen", get(quellen))
        .route("/v1/frische", get(frische))
        .route("/v1/objekt", get(objekt))
        .route("/v1/cve", get(cve_sammel))
        .route("/v1/cve/suche", get(cve_suche))
        .route("/v1/cve/betroffen", get(cve_betroffen))
        .route("/v1/suche", get(quellen_suche))
        .route("/v1/ioc", get(ioc_suche))
        .route("/v1/epss", get(epss_liste))
        .route("/v1/nvd/wochen", get(nvd_wochen))
        .route("/v1/quellen/{quelle}/satz", get(satz))
        .route("/v1/quellen/{quelle}/stand", get(stand))
        .route("/v1/quellen/{quelle}/aenderungen", get(aenderungen))
        .route("/v1/quellen/{quelle}/liste", get(liste))
        .route("/v1/quellen/{quelle}/suche", get(suche))
        .route("/v1/quellen/{quelle}/rohdateien", get(rohdateien))
        .route("/v1/rohdateien/{id}/inhalt", get(rohdatei_inhalt))
        .route(
            "/v1/bewertungen",
            get(bewertungen).post(bewertung_schreiben),
        )
        .route("/v1/intake", post(intake_anstossen))
        .route("/v1/intake/{id}", get(intake_stand))
        .fallback(|| async { ApiFehler::Unbekannt("Pfad".into()) })
        .layer(from_fn_with_state(zustand.speicher.clone(), anmelden))
        .with_state(zustand)
}

// --- Fehler -------------------------------------------------------------------

/// Fehlerantwort `{"fehler": "..."}`. Interne Fehler werden geloggt, aber nicht
/// mit Details ausgeliefert.
#[derive(Debug)]
pub enum ApiFehler {
    Unangemeldet,
    Verboten(Recht),
    Ungueltig(String),
    Unbekannt(String),
    /// Zu viele offene Vorgänge (429).
    ZuViele(String),
    Intern(String),
}

impl IntoResponse for ApiFehler {
    fn into_response(self) -> Response {
        let (status, text) = match self {
            ApiFehler::Unangemeldet => (
                StatusCode::UNAUTHORIZED,
                "Werkzeugschlüssel fehlt oder ist ungültig".to_owned(),
            ),
            ApiFehler::Verboten(r) => (
                StatusCode::FORBIDDEN,
                format!("Schlüssel ohne Recht {}", r.als_text()),
            ),
            ApiFehler::Ungueltig(t) => (StatusCode::BAD_REQUEST, t),
            ApiFehler::Unbekannt(t) => (StatusCode::NOT_FOUND, format!("unbekannt: {t}")),
            ApiFehler::ZuViele(t) => (StatusCode::TOO_MANY_REQUESTS, t),
            ApiFehler::Intern(t) => {
                tracing::error!(fehler = %t, "API: interner Fehler");
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "interner Fehler".to_owned(),
                )
            }
        };
        let mut antwort = (status, axum::Json(json!({ "fehler": text }))).into_response();
        if status == StatusCode::UNAUTHORIZED {
            antwort
                .headers_mut()
                .insert(header::WWW_AUTHENTICATE, HeaderValue::from_static("Bearer"));
        }
        antwort
    }
}

impl From<speicher::Fehler> for ApiFehler {
    fn from(e: speicher::Fehler) -> Self {
        ApiFehler::Intern(e.to_string())
    }
}

type Ergebnis<T> = Result<T, ApiFehler>;

// --- Anmeldung und Rechte -------------------------------------------------------

/// Gegenstelle der Verbindung (für Logs), vom Server je Verbindung gesetzt.
#[derive(Debug, Clone, Copy)]
pub struct Gegenstelle(pub SocketAddr);

/// Schlüssel aus `Authorization: Bearer <Schlüssel>`; nie aus der Query.
fn bearer(headers: &HeaderMap) -> Option<&str> {
    let wert = headers.get(header::AUTHORIZATION)?.to_str().ok()?;
    let (art, schluessel) = wert.split_once(' ')?;
    let schluessel = schluessel.trim();
    (art.eq_ignore_ascii_case("bearer") && !schluessel.is_empty() && schluessel.len() <= 256)
        .then_some(schluessel)
}

/// Prüft den Schlüssel und legt den [`Zugang`] in die Anfrage (Schicht für
/// API und MCP).
pub async fn anmelden(State(speicher): State<Speicher>, mut req: Request, next: Next) -> Response {
    let gegenstelle = req
        .extensions()
        .get::<Gegenstelle>()
        .map(|g| g.0.ip().to_string())
        .unwrap_or_default();
    let methode = req.method().clone();
    let pfad = req.uri().path().to_owned();
    let Some(schluessel) = bearer(req.headers()) else {
        tracing::warn!(%gegenstelle, %methode, %pfad, "API: Aufruf ohne Schlüssel");
        return ApiFehler::Unangemeldet.into_response();
    };
    let zugang = match speicher.schluessel_pruefen(schluessel).await {
        Ok(Some(zugang)) => zugang,
        Ok(None) => {
            tracing::warn!(%gegenstelle, %methode, %pfad, "API: ungültiger Schlüssel");
            return ApiFehler::Unangemeldet.into_response();
        }
        Err(e) => return ApiFehler::from(e).into_response(),
    };
    let werkzeug = zugang.werkzeug.clone();
    req.extensions_mut().insert(zugang);
    let antwort = next.run(req).await;
    let status = antwort.status().as_u16();
    if antwort.status().is_client_error() {
        tracing::warn!(%werkzeug, %gegenstelle, %methode, %pfad, status, "API");
    } else {
        tracing::debug!(%werkzeug, %methode, %pfad, status, "API");
    }
    antwort
}

/// Recht, das ein Handler verlangt (Markertyp für [`Berechtigt`]).
pub trait RechtArt {
    const RECHT: Recht;
}
pub struct Lesen;
pub struct Bewerten;
impl RechtArt for Lesen {
    const RECHT: Recht = Recht::Lesen;
}
impl RechtArt for Bewerten {
    const RECHT: Recht = Recht::Bewerten;
}

/// Angemeldeter Zugang mit dem Recht `R`; sonst 401 bzw. 403.
pub struct Berechtigt<R>(pub Zugang, PhantomData<R>);

impl<S: Send + Sync, R: RechtArt> FromRequestParts<S> for Berechtigt<R> {
    type Rejection = ApiFehler;

    async fn from_request_parts(parts: &mut Parts, _: &S) -> Ergebnis<Self> {
        let zugang = angemeldet(parts)?;
        if !zugang.darf(R::RECHT) {
            return Err(ApiFehler::Verboten(R::RECHT));
        }
        Ok(Berechtigt(zugang, PhantomData))
    }
}

fn angemeldet(parts: &Parts) -> Ergebnis<Zugang> {
    parts
        .extensions
        .get::<Zugang>()
        .cloned()
        .ok_or(ApiFehler::Unangemeldet)
}

/// Angemeldet, Rechte prüft der Handler selbst (nur Intake).
pub struct Angemeldet(pub Zugang);

impl<S: Send + Sync> FromRequestParts<S> for Angemeldet {
    type Rejection = ApiFehler;

    async fn from_request_parts(parts: &mut Parts, _: &S) -> Ergebnis<Self> {
        angemeldet(parts).map(Angemeldet)
    }
}

/// Query-Parameter mit JSON-Fehlerantwort.
pub struct Abfrage<T>(pub T);

impl<S: Send + Sync, T: DeserializeOwned> FromRequestParts<S> for Abfrage<T> {
    type Rejection = ApiFehler;

    async fn from_request_parts(parts: &mut Parts, _: &S) -> Ergebnis<Self> {
        Query::<T>::try_from_uri(&parts.uri)
            .map(|q| Abfrage(q.0))
            .map_err(|e| ApiFehler::Ungueltig(e.body_text()))
    }
}

fn json_lesen<T: DeserializeOwned>(body: &[u8]) -> Ergebnis<T> {
    serde_json::from_slice(body).map_err(|e| ApiFehler::Ungueltig(format!("JSON: {e}")))
}

// --- Antworten und Herkunft ---------------------------------------------------------

/// Liste mit Obergrenze.
#[derive(Debug, Serialize)]
pub struct Liste<T> {
    pub anzahl: usize,
    /// `true`, wenn `limit` erreicht wurde (es kann weitere geben).
    pub abgeschnitten: bool,
    #[serde(with = "rfc3339")]
    pub abgefragt_am: OffsetDateTime,
    /// Bei abgeschnittenen Listen mit Blättern: Cursor für die nächste Seite.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub naechster_cursor: Option<String>,
    pub daten: Vec<T>,
}

fn liste_aus<T>(daten: Vec<T>, limit: Option<i64>, jetzt: OffsetDateTime) -> axum::Json<Liste<T>> {
    axum::Json(Liste {
        anzahl: daten.len(),
        abgeschnitten: limit.is_some_and(|l| daten.len() as i64 >= l),
        abgefragt_am: jetzt,
        naechster_cursor: None,
        daten,
    })
}

/// Längster zulässiger Präfix-Filter.
const PRAEFIX_MAX: usize = 200;

/// Prüft den Präfix-Filter (nicht leer, begrenzt).
pub fn praefix_pruefen(p: Option<&str>) -> Ergebnis<Option<&str>> {
    match p {
        Some(p) if p.is_empty() || p.len() > PRAEFIX_MAX => Err(ApiFehler::Ungueltig(format!(
            "praefix: 1 bis {PRAEFIX_MAX} Zeichen"
        ))),
        p => Ok(p),
    }
}

/// Ausgangspunkt für `/aenderungen`: Cursor der Vorseite oder `seit`.
pub fn aenderung_start(
    seit: Option<OffsetDateTime>,
    cursor: Option<&str>,
) -> Ergebnis<(OffsetDateTime, Option<String>)> {
    match (cursor, seit) {
        (Some(c), _) => {
            let c = AenderungCursor::lesen(c)
                .ok_or_else(|| ApiFehler::Ungueltig("cursor ungültig".into()))?;
            Ok((c.abgerufen_von, Some(c.schluessel)))
        }
        (None, Some(t)) => Ok((t, None)),
        (None, None) => Err(ApiFehler::Ungueltig("seit oder cursor fehlt".into())),
    }
}

/// Cursor der nächsten Seite von `/aenderungen`, wenn `limit` erreicht ist.
pub fn aenderung_weiter(saetze: &[Rohsatz], limit: i64) -> Option<String> {
    let letzte = saetze.last().filter(|_| saetze.len() as i64 >= limit)?;
    Some(
        AenderungCursor {
            abgerufen_von: letzte.abgerufen_von,
            schluessel: letzte.schluessel.clone(),
        }
        .kodieren(),
    )
}

/// Cursor der Vorseite von `/liste` lesen.
pub fn zeitreihe_start(cursor: Option<&str>) -> Ergebnis<Option<ZeitreiheCursor>> {
    cursor
        .map(|c| zeitreihe_lesen(c).ok_or_else(|| ApiFehler::Ungueltig("cursor ungültig".into())))
        .transpose()
}

/// Cursor der nächsten Seite von `/liste`, wenn `limit` erreicht ist.
pub fn zeitreihe_weiter(saetze: &[Rohsatz], limit: i64) -> Option<String> {
    let letzte = saetze.last().filter(|_| saetze.len() as i64 >= limit)?;
    Some(zeitreihe_kodieren(&ZeitreiheCursor {
        quellzeit: letzte.quellzeit?,
        schluessel: letzte.schluessel.clone(),
        abgerufen_von: letzte.abgerufen_von,
    }))
}

/// Stammdaten der Quelle als Teil jeder Herkunft.
#[derive(Debug, Clone, Serialize)]
pub struct QuelleHerkunft {
    pub quelle: String,
    pub name: String,
    pub anbieter: String,
    pub stufe: Option<String>,
    pub nutzungsbedingungen: String,
    /// Einordnung der Nutzung (`offen`, `kommerziell`, `grauzone`), auch im
    /// Eigenbetrieb, in dem MCP und Suche alle Quellen zeigen.
    pub nutzung: Option<String>,
}

impl From<&QuelleInfo> for QuelleHerkunft {
    fn from(q: &QuelleInfo) -> Self {
        Self {
            quelle: q.id.clone(),
            name: q.name.clone(),
            anbieter: q.anbieter.clone(),
            stufe: q.stufe.clone(),
            nutzungsbedingungen: q.nutzungsbedingungen.clone(),
            nutzung: q.nutzung.clone(),
        }
    }
}

/// Gelieferte Datei, aus der ein Satz stammt.
#[derive(Debug, Clone, Serialize)]
pub struct RohdateiVerweis {
    pub id: i64,
    pub url: String,
    pub sha256: String,
    pub parametersatz: Value,
}

impl From<&RohdateiInfo> for RohdateiVerweis {
    fn from(r: &RohdateiInfo) -> Self {
        Self {
            id: r.id,
            url: r.herkunft_url.clone(),
            sha256: hex(&r.sha256),
            parametersatz: r.parametersatz.clone(),
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct Herkunft {
    #[serde(flatten)]
    pub quelle: QuelleHerkunft,
    #[serde(with = "rfc3339")]
    pub abgerufen_von: OffsetDateTime,
    #[serde(with = "rfc3339")]
    pub abgerufen_bis: OffsetDateTime,
    /// `None`, wenn ohne Datei abgelegt oder die Datei aufgeräumt ist.
    pub rohdatei: Option<RohdateiVerweis>,
}

/// Ein Datensatz mit Herkunft.
#[derive(Debug, Clone, Serialize)]
pub struct Satz {
    pub quelle: String,
    pub schluessel: String,
    pub aktuell: bool,
    #[serde(with = "rfc3339::option")]
    pub quellzeit: Option<OffsetDateTime>,
    pub inhalt: Value,
    pub herkunft: Herkunft,
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

pub async fn quellen_karte(speicher: &Speicher) -> Ergebnis<HashMap<String, QuelleInfo>> {
    Ok(speicher
        .quellen()
        .await?
        .into_iter()
        .map(|q| (q.id.clone(), q))
        .collect())
}

/// Einzige Stelle, an der Rohsätze zu Antwortsätzen werden: hängt an jeden
/// Satz Quelle, Stufe, Nutzungsbedingung, Abrufzeit und Rohdatei.
pub async fn saetze_einhuellen(speicher: &Speicher, saetze: Vec<Rohsatz>) -> Ergebnis<Vec<Satz>> {
    let quellen = quellen_karte(speicher).await?;
    let mut ids: Vec<i64> = saetze.iter().filter_map(|s| s.rohdatei_id).collect();
    ids.sort_unstable();
    ids.dedup();
    let dateien: HashMap<i64, RohdateiInfo> = speicher
        .rohdateien_zu(&ids)
        .await?
        .into_iter()
        .map(|r| (r.id, r))
        .collect();
    saetze
        .into_iter()
        .map(|s| {
            let q = quellen
                .get(&s.quelle_id)
                .ok_or_else(|| ApiFehler::Intern(format!("Quelle {} fehlt", s.quelle_id)))?;
            Ok(Satz {
                herkunft: Herkunft {
                    quelle: q.into(),
                    abgerufen_von: s.abgerufen_von,
                    abgerufen_bis: s.abgerufen_bis,
                    rohdatei: s
                        .rohdatei_id
                        .and_then(|id| dateien.get(&id))
                        .map(Into::into),
                },
                quelle: s.quelle_id,
                schluessel: s.schluessel,
                aktuell: s.aktuell,
                quellzeit: s.quellzeit,
                inhalt: s.inhalt,
            })
        })
        .collect()
}

async fn satz_liste(
    z: &ApiZustand,
    saetze: Vec<Rohsatz>,
    limit: Option<i64>,
) -> Ergebnis<axum::Json<Liste<Satz>>> {
    let daten = saetze_einhuellen(&z.speicher, saetze).await?;
    Ok(liste_aus(daten, limit, z.uhr.jetzt()))
}

/// Stammdaten einer Quelle als Herkunft (404, wenn unbekannt).
async fn quelle_herkunft(z: &ApiZustand, quelle: &str) -> Ergebnis<QuelleHerkunft> {
    quellen_karte(&z.speicher)
        .await?
        .get(quelle)
        .map(Into::into)
        .ok_or_else(|| ApiFehler::Unbekannt(format!("Quelle {quelle}")))
}

/// Prüft, dass die Quelle existiert (404 sonst).
async fn quelle_pruefen(z: &ApiZustand, quelle: &str) -> Ergebnis<()> {
    if quellen_karte(&z.speicher).await?.contains_key(quelle) {
        Ok(())
    } else {
        Err(ApiFehler::Unbekannt(format!("Quelle {quelle}")))
    }
}

fn limit(l: Option<i64>) -> Ergebnis<i64> {
    limit_pruefen(l, LIMIT_STANDARD, LIMIT_MAX)
}

/// `limit` mit Standard und Obergrenze (API und MCP haben eigene Werte).
pub fn limit_pruefen(l: Option<i64>, standard: i64, max: i64) -> Ergebnis<i64> {
    match l {
        None => Ok(standard),
        Some(l) if (1..=max).contains(&l) => Ok(l),
        Some(_) => Err(ApiFehler::Ungueltig(format!("limit zwischen 1 und {max}"))),
    }
}

// --- Lesende Handler -------------------------------------------------------------

async fn quellen(State(z): Z, _: Berechtigt<Lesen>) -> Ergebnis<Response> {
    #[derive(Serialize)]
    struct Q {
        herkunft: QuelleHerkunft,
    }
    let daten: Vec<Q> = z
        .speicher
        .quellen()
        .await?
        .iter()
        .map(|q| Q { herkunft: q.into() })
        .collect();
    Ok(liste_aus(daten, None, z.uhr.jetzt()).into_response())
}

async fn frische(State(z): Z, _: Berechtigt<Lesen>) -> Ergebnis<Response> {
    let jetzt = z.uhr.jetzt();
    let daten = frische_liste(&z.speicher, jetzt).await?;
    Ok(liste_aus(daten, None, jetzt).into_response())
}

/// Frische einer Quelle mit Herkunft.
#[derive(Debug, Serialize)]
pub struct FrischeEintrag {
    pub herkunft: QuelleHerkunft,
    #[serde(with = "rfc3339::option")]
    pub letzter_versuch: Option<OffsetDateTime>,
    #[serde(with = "rfc3339::option")]
    pub letzter_erfolg: Option<OffsetDateTime>,
    #[serde(with = "rfc3339::option")]
    pub letzter_fehler: Option<OffsetDateTime>,
    pub fehlertext: Option<String>,
    pub fehler_in_folge: i32,
    pub alter_s: Option<i64>,
}

/// Frische aller Quellen; jede Quelle erscheint, auch wenn sie noch nie
/// abgerufen wurde.
pub async fn frische_liste(
    speicher: &Speicher,
    jetzt: OffsetDateTime,
) -> Ergebnis<Vec<FrischeEintrag>> {
    let mut frische: HashMap<String, speicher::Frische> = speicher
        .frische_alle()
        .await?
        .into_iter()
        .map(|f| (f.quelle_id.clone(), f))
        .collect();
    Ok(speicher
        .quellen()
        .await?
        .iter()
        .map(|q| {
            let f = frische.remove(&q.id);
            FrischeEintrag {
                herkunft: q.into(),
                letzter_versuch: f.as_ref().and_then(|f| f.letzter_versuch),
                letzter_erfolg: f.as_ref().and_then(|f| f.letzter_erfolg),
                letzter_fehler: f.as_ref().and_then(|f| f.letzter_fehler),
                fehlertext: f.as_ref().and_then(|f| f.fehlertext.clone()),
                fehler_in_folge: f.as_ref().map_or(0, |f| f.fehler_in_folge),
                alter_s: f
                    .as_ref()
                    .and_then(|f| f.alter(jetzt))
                    .map(|a| a.whole_seconds()),
            }
        })
        .collect())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ObjektAbfrage {
    art: String,
    schluessel: String,
    #[serde(default, with = "rfc3339::option")]
    stichtag: Option<OffsetDateTime>,
}

/// Normalisiert den Schlüssel eines Objekts (§11: eindeutige Schlüssel).
pub fn objektschluessel(art: &str, schluessel: &str) -> Ergebnis<String> {
    let s = schluessel.trim();
    if s.is_empty() || s.len() > TEXT_MAX {
        return Err(ApiFehler::Ungueltig("schluessel leer oder zu lang".into()));
    }
    match art {
        "cve" => {
            let s = s.to_ascii_uppercase();
            let gueltig = s
                .strip_prefix("CVE-")
                .and_then(|r| r.split_once('-'))
                .is_some_and(|(j, n)| {
                    j.len() == 4
                        && n.len() >= 4
                        && j.bytes().chain(n.bytes()).all(|b| b.is_ascii_digit())
                });
            if gueltig {
                Ok(s)
            } else {
                Err(ApiFehler::Ungueltig(format!("keine CVE-ID: {s}")))
            }
        }
        "domain" => Ok(s.trim_end_matches('.').to_ascii_lowercase()),
        "ip" => s
            .parse::<std::net::IpAddr>()
            .map(|ip| ip.to_string())
            .map_err(|_| ApiFehler::Ungueltig(format!("keine IP-Adresse: {s}"))),
        "paket" => Ok(s.to_owned()),
        _ => Err(ApiFehler::Ungueltig(
            "art nur cve, domain, ip oder paket".into(),
        )),
    }
}

/// Höchstzahl verknüpfter Sätze (CVE-Verweise) in der Objektsicht über die
/// API; MCP nimmt weniger (`mcp::VERKNUEPFT_MAX`).
pub const VERKNUEPFT_MAX: usize = 100;

/// Behält alle Sätze mit dem Objekt als Schlüssel und höchstens `max`
/// verknüpfte (jüngste Quellzeit zuerst, ohne Quellzeit zuletzt). Eine
/// Kernel- oder OpenSSL-CVE hat leicht Dutzende USN-, RHSA- und OSV-Sätze.
/// Liefert, ob verknüpfte Sätze weggefallen sind.
pub fn verknuepfte_deckeln(
    saetze: Vec<Rohsatz>,
    schluessel: &str,
    max: usize,
) -> (Vec<Rohsatz>, bool) {
    let (mut out, mut verknuepft): (Vec<Rohsatz>, Vec<Rohsatz>) =
        saetze.into_iter().partition(|s| s.schluessel == schluessel);
    let abgeschnitten = verknuepft.len() > max;
    verknuepft.sort_by_key(|s| std::cmp::Reverse(s.quellzeit));
    verknuepft.truncate(max);
    out.extend(verknuepft);
    (out, abgeschnitten)
}

async fn objekt(
    State(z): Z,
    _: Berechtigt<Lesen>,
    Abfrage(a): Abfrage<ObjektAbfrage>,
) -> Ergebnis<Response> {
    let schluessel = objektschluessel(&a.art, &a.schluessel)?;
    let saetze = match a.stichtag {
        Some(t) => {
            z.speicher
                .objekt_am_stichtag(&a.art, &schluessel, t)
                .await?
        }
        None => z.speicher.objekt_aktuell(&a.art, &schluessel).await?,
    };
    let (saetze, abgeschnitten) = verknuepfte_deckeln(saetze, &schluessel, VERKNUEPFT_MAX);
    let mut liste = satz_liste(&z, saetze, None).await?;
    liste.abgeschnitten = abgeschnitten;
    Ok(liste.into_response())
}

// --- Referenzdaten: viele CVEs auf einmal ------------------------------------------

/// Höchstzahl der CVE-IDs je Sammelabfrage.
pub const CVE_MAX: usize = 100;
/// Quellen der Sammelabfrage ohne `quellen`; fehlt eine davon in der
/// Installation, wird sie übergangen. Lizenzierte Quellen (VulnCheck) nur auf
/// ausdrücklichen Wunsch. MSRC (Satz je CVE) gehört dazu, weil Verbraucher
/// wie CyberPulse die Herstellerangaben (KB, ausgenutzt, Produkte) je CVE brauchen.
pub const CVE_STANDARD_QUELLEN: [&str; 5] = ["cve_org", "nvd", "cisa_kev", "msrc", EPSS_QUELLE];
/// Kennung der EPSS-Quelle. EPSS hat keine Rohsätze, nur den aktuellen Stand
/// (Tabelle `epss_aktuell`); in `/v1/cve` steht er im Feld `epss` je CVE.
pub const EPSS_QUELLE: &str = "epss";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CveAbfrage {
    /// Kommagetrennte CVE-IDs.
    ids: String,
    /// Kommagetrennte Quellen; ohne Angabe [`CVE_STANDARD_QUELLEN`].
    quellen: Option<String>,
}

/// Sätze zu einer angefragten CVE (leer, wenn keine Quelle sie kennt).
#[derive(Debug, Serialize)]
pub struct CveEintrag {
    pub cve: String,
    pub saetze: Vec<Satz>,
    /// Aktueller EPSS-Wert; `null`, wenn EPSS nicht angefragt ist oder die
    /// CVE keinen Wert hat.
    pub epss: Option<EpssEintrag>,
}

/// Kopf des EPSS-Stands mit Herkunft (Quelle, Abrufzeit, gelieferte Datei).
#[derive(Debug, Clone, Serialize)]
pub struct EpssKopf {
    pub modell_version: String,
    /// Tag der Werte (UTC), `JJJJ-MM-TT`.
    pub datum: String,
    #[serde(with = "rfc3339")]
    pub veroeffentlicht: OffsetDateTime,
    /// CVEs im Stand.
    pub anzahl: i32,
    pub herkunft: EpssHerkunft,
}

#[derive(Debug, Clone, Serialize)]
pub struct EpssHerkunft {
    #[serde(flatten)]
    pub quelle: QuelleHerkunft,
    #[serde(with = "rfc3339")]
    pub abgerufen_am: OffsetDateTime,
    /// Gelieferte Datei; ihr Inhalt liegt nur so lange vor wie die
    /// Aufbewahrung der Quelle (EPSS: 7 Tage, die jüngste Datei immer).
    pub rohdatei: Option<RohdateiVerweis>,
}

/// EPSS-Wert einer CVE.
#[derive(Debug, Clone, Serialize)]
pub struct EpssEintrag {
    pub score: f64,
    pub perzentil: f64,
    pub modell_version: String,
    pub datum: String,
    pub herkunft: EpssHerkunft,
}

/// Kopf des EPSS-Stands (`None` vor dem ersten Abruf).
async fn epss_kopf(speicher: &Speicher) -> Ergebnis<Option<EpssKopf>> {
    let Some(st) = speicher.epss_stand().await? else {
        return Ok(None);
    };
    let quellen = quellen_karte(speicher).await?;
    let q = quellen
        .get(&st.quelle_id)
        .ok_or_else(|| ApiFehler::Intern(format!("Quelle {} fehlt", st.quelle_id)))?;
    let rohdatei = speicher
        .rohdateien_zu(&[st.rohdatei_id])
        .await?
        .first()
        .map(Into::into);
    Ok(Some(EpssKopf {
        modell_version: st.modell_version,
        datum: st.datum.to_string(),
        veroeffentlicht: st.veroeffentlicht,
        anzahl: st.anzahl,
        herkunft: EpssHerkunft {
            quelle: q.into(),
            abgerufen_am: st.abgerufen_am,
            rohdatei,
        },
    }))
}

/// EPSS-Werte der CVEs mit Herkunft (nur CVEs mit Wert).
async fn epss_zu(speicher: &Speicher, ids: &[String]) -> Ergebnis<HashMap<String, EpssEintrag>> {
    let Some(kopf) = epss_kopf(speicher).await? else {
        return Ok(HashMap::new());
    };
    Ok(speicher
        .epss_werte(ids)
        .await?
        .into_iter()
        .map(|w| {
            (
                w.cve,
                EpssEintrag {
                    score: w.score,
                    perzentil: w.perzentil,
                    modell_version: kopf.modell_version.clone(),
                    datum: kopf.datum.clone(),
                    herkunft: kopf.herkunft.clone(),
                },
            )
        })
        .collect())
}

/// Stand einer angefragten Quelle (ohne Alter: das ändert sich sekündlich und
/// gehört nicht in das ETag).
#[derive(Debug, Serialize)]
pub struct CveStand {
    pub quelle: String,
    #[serde(with = "rfc3339::option")]
    pub letzter_erfolg: Option<OffsetDateTime>,
    #[serde(with = "rfc3339::option")]
    pub letzter_versuch: Option<OffsetDateTime>,
    pub fehler_in_folge: i32,
}

#[derive(Serialize)]
struct CveKern<'a> {
    stand: &'a [CveStand],
    daten: &'a [CveEintrag],
}

/// Zerlegt `ids` (Komma) in normalisierte, eindeutige CVE-IDs in Anfragereihenfolge.
pub fn cve_ids(ids: &str) -> Ergebnis<Vec<String>> {
    let mut out: Vec<String> = Vec::new();
    for teil in ids.split(',').map(str::trim).filter(|t| !t.is_empty()) {
        let id = objektschluessel("cve", teil)?;
        if !out.contains(&id) {
            out.push(id);
        }
        if out.len() > CVE_MAX {
            return Err(ApiFehler::Ungueltig(format!(
                "höchstens {CVE_MAX} CVE-IDs je Abfrage"
            )));
        }
    }
    if out.is_empty() {
        return Err(ApiFehler::Ungueltig("ids leer".into()));
    }
    Ok(out)
}

/// ETag (stark) aus Sätzen und Quellstand; ändert sich nur, wenn sich eine
/// Version, ihr Gültigkeitsende oder der Abrufstand einer Quelle ändert.
fn cve_etag(stand: &[CveStand], daten: &[CveEintrag]) -> Ergebnis<String> {
    use sha2::{Digest, Sha256};
    let kern = serde_json::to_vec(&CveKern { stand, daten })
        .map_err(|e| ApiFehler::Intern(format!("ETag: {e}")))?;
    Ok(format!("\"{}\"", hex(&Sha256::digest(&kern)[..16])))
}

/// Passt `If-None-Match` (Liste oder `*`) zum ETag?
fn etag_passt(headers: &HeaderMap, etag: &str) -> bool {
    headers
        .get_all(header::IF_NONE_MATCH)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(','))
        .map(|t| t.trim().trim_start_matches("W/"))
        .any(|t| t == "*" || t == etag)
}

/// Quellen einer Sammelabfrage: die genannten (kommagetrennt, je einmal) oder
/// ohne Angabe [`CVE_STANDARD_QUELLEN`]. `bekannt` entscheidet, welche Quellen
/// es gibt; eine unbekannte genannte Quelle ist ein Fehler, eine unbekannte
/// Standardquelle wird übergangen.
pub fn cve_quellen(liste: Option<&str>, bekannt: impl Fn(&str) -> bool) -> Ergebnis<Vec<String>> {
    match liste {
        Some(liste) => {
            let mut q: Vec<String> = Vec::new();
            for teil in liste.split(',').map(str::trim).filter(|t| !t.is_empty()) {
                if !bekannt(teil) {
                    return Err(ApiFehler::Unbekannt(format!("Quelle {teil}")));
                }
                if !q.iter().any(|x| x == teil) {
                    q.push(teil.to_owned());
                }
            }
            if q.is_empty() {
                return Err(ApiFehler::Ungueltig("quellen leer".into()));
            }
            Ok(q)
        }
        None => Ok(CVE_STANDARD_QUELLEN
            .iter()
            .filter(|q| bekannt(q))
            .map(|q| (*q).to_owned())
            .collect()),
    }
}

/// Kern der Sammelabfrage (REST `/v1/cve` und MCP `qw_cve`): Stand je Quelle
/// und je angefragter CVE die jüngsten Sätze der Quellen und der EPSS-Wert.
pub async fn cve_abfrage(
    speicher: &Speicher,
    ids: Vec<String>,
    quellen: &[String],
) -> Ergebnis<(Vec<CveStand>, Vec<CveEintrag>)> {
    let mut frische: HashMap<String, speicher::Frische> = speicher
        .frische_alle()
        .await?
        .into_iter()
        .map(|f| (f.quelle_id.clone(), f))
        .collect();
    let stand: Vec<CveStand> = quellen
        .iter()
        .map(|q| {
            let f = frische.remove(q);
            CveStand {
                quelle: q.clone(),
                letzter_erfolg: f.as_ref().and_then(|f| f.letzter_erfolg),
                letzter_versuch: f.as_ref().and_then(|f| f.letzter_versuch),
                fehler_in_folge: f.as_ref().map_or(0, |f| f.fehler_in_folge),
            }
        })
        .collect();
    // EPSS hat keine Rohsätze; sein Stand kommt aus der eigenen Tabelle.
    let mit_epss = quellen.iter().any(|q| q == EPSS_QUELLE);
    let mut epss = if mit_epss {
        epss_zu(speicher, &ids).await?
    } else {
        HashMap::new()
    };
    let roh_quellen: Vec<String> = quellen
        .iter()
        .filter(|q| *q != EPSS_QUELLE)
        .cloned()
        .collect();
    let roh = if roh_quellen.is_empty() {
        Vec::new()
    } else {
        speicher.objekte_aktuell(&ids, &roh_quellen).await?
    };
    let mut je_cve: HashMap<String, Vec<Satz>> = HashMap::new();
    for s in saetze_einhuellen(speicher, roh).await? {
        je_cve.entry(s.schluessel.clone()).or_default().push(s);
    }
    let daten: Vec<CveEintrag> = ids
        .into_iter()
        .map(|cve| CveEintrag {
            saetze: je_cve.remove(&cve).unwrap_or_default(),
            epss: epss.remove(&cve),
            cve,
        })
        .collect();
    Ok((stand, daten))
}

async fn cve_sammel(
    State(z): Z,
    _: Berechtigt<Lesen>,
    headers: HeaderMap,
    Abfrage(a): Abfrage<CveAbfrage>,
) -> Ergebnis<Response> {
    let ids = cve_ids(&a.ids)?;
    let karte = quellen_karte(&z.speicher).await?;
    let quellen = cve_quellen(a.quellen.as_deref(), |q| karte.contains_key(q))?;
    let jetzt = z.uhr.jetzt();
    let (stand, daten) = cve_abfrage(&z.speicher, ids, &quellen).await?;
    let etag = cve_etag(&stand, &daten)?;
    let etag_wert =
        HeaderValue::from_str(&etag).map_err(|e| ApiFehler::Intern(format!("ETag: {e}")))?;
    if etag_passt(&headers, &etag) {
        return Ok((StatusCode::NOT_MODIFIED, [(header::ETAG, etag_wert)]).into_response());
    }
    #[derive(Serialize)]
    struct Antwort {
        anzahl: usize,
        abgeschnitten: bool,
        #[serde(with = "rfc3339")]
        abgefragt_am: OffsetDateTime,
        quellen: Vec<CveStand>,
        daten: Vec<CveEintrag>,
    }
    let antwort = Antwort {
        anzahl: daten.len(),
        abgeschnitten: false,
        abgefragt_am: jetzt,
        quellen: stand,
        daten,
    };
    Ok(([(header::ETAG, etag_wert)], axum::Json(antwort)).into_response())
}

/// Höchstens so viele Wochen je Abfrage (rund zehn Jahre).
const NVD_WOCHEN_MAX: i64 = 530;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct NvdWochenAbfrage {
    /// Erster Tag (`JJJJ-MM-TT`); gezählt ab dem Montag seiner Woche.
    von: String,
    /// Letzter Tag (`JJJJ-MM-TT`, Standard heute, UTC); bis zum Sonntag seiner Woche.
    bis: Option<String>,
}

pub fn tag(text: &str, feld: &str) -> Ergebnis<time::Date> {
    time::Date::parse(
        text,
        time::macros::format_description!("[year]-[month]-[day]"),
    )
    .map_err(|_| ApiFehler::Ungueltig(format!("{feld}: Datum als JJJJ-MM-TT")))
}

/// CVE-Suche über NVD, EPSS, KEV und Exploit-Quellen ([`crate::cve_suche`]).
async fn cve_suche(
    State(z): Z,
    _: Berechtigt<Lesen>,
    Abfrage(a): Abfrage<crate::cve_suche::CveSuchAbfrage>,
) -> Ergebnis<Response> {
    let l = limit_pruefen(a.limit, SUCHE_LIMIT_STANDARD, SUCHE_LIMIT_MAX)?;
    let antwort = crate::cve_suche::cve_suche(&z.speicher, z.uhr.jetzt(), &a, l, |_| true).await?;
    Ok(axum::Json(antwort).into_response())
}

/// CVEs zu Produkt und Version ([`crate::cve_betroffen`]).
async fn cve_betroffen(
    State(z): Z,
    _: Berechtigt<Lesen>,
    Abfrage(a): Abfrage<crate::cve_betroffen::BetroffenAbfrage>,
) -> Ergebnis<Response> {
    let l = limit_pruefen(a.limit, SUCHE_LIMIT_STANDARD, SUCHE_LIMIT_MAX)?;
    let antwort =
        crate::cve_betroffen::cve_betroffen(&z.speicher, z.uhr.jetzt(), &a, l, |_| true).await?;
    Ok(axum::Json(antwort).into_response())
}

/// IOC-Suche ([`crate::ioc_suche`]).
async fn ioc_suche(
    State(z): Z,
    _: Berechtigt<Lesen>,
    Abfrage(a): Abfrage<crate::ioc_suche::IocAbfrage>,
) -> Ergebnis<Response> {
    use crate::ioc_suche::{IOC_LIMIT_MAX, IOC_LIMIT_STANDARD, ioc_suche};
    let l = limit_pruefen(a.limit, IOC_LIMIT_STANDARD, IOC_LIMIT_MAX)?;
    let antwort = ioc_suche(&z.speicher, z.uhr.jetzt(), &a, l, |_| true).await?;
    Ok(axum::Json(antwort).into_response())
}

/// Suche über alle Quellen mit Suchprofil ([`crate::quellen_suche`]).
async fn quellen_suche(
    State(z): Z,
    _: Berechtigt<Lesen>,
    Abfrage(a): Abfrage<crate::quellen_suche::QuellenSuchAbfrage>,
) -> Ergebnis<Response> {
    let l = limit_pruefen(a.limit, SUCHE_LIMIT_STANDARD, SUCHE_LIMIT_MAX)?;
    let antwort =
        crate::quellen_suche::quellen_suche(&z.speicher, z.uhr.jetzt(), &a, l, |_| true).await?;
    Ok(axum::Json(antwort).into_response())
}

/// CVEs je ISO-Woche (Montag bis Sonntag, UTC) aus dem NVD-Bestand, nach der
/// Regel von `cyberlage/cve_wochen.py`, mit NVDs eigener Wochenzahl zum
/// Vergleich. `vollstaendig` ist leer, solange NVDs Zahl fehlt; NVD zählt
/// abgelehnte CVEs mit, verglichen wird mit `total + rejected`.
async fn nvd_wochen(
    State(z): Z,
    _: Berechtigt<Lesen>,
    Abfrage(a): Abfrage<NvdWochenAbfrage>,
) -> Ergebnis<Response> {
    #[derive(Serialize)]
    #[allow(non_snake_case)]
    struct Woche {
        montag: String,
        CRITICAL: i64,
        HIGH: i64,
        MEDIUM: i64,
        LOW: i64,
        ohne: i64,
        total: i64,
        nvd: i64,
        cna: i64,
        adp: i64,
        rejected: i64,
        nvd_gesamt: Option<i64>,
        #[serde(with = "rfc3339::option")]
        nvd_gesamt_am: Option<OffsetDateTime>,
        vollstaendig: Option<bool>,
    }
    #[derive(Serialize)]
    struct Antwort {
        #[serde(with = "rfc3339")]
        abgefragt_am: OffsetDateTime,
        /// NVD-CVEs, deren aktuelle Version noch nicht eingestuft ist.
        nicht_eingestuft: i64,
        daten: Vec<Woche>,
    }
    let jetzt = z.uhr.jetzt();
    let von = tag(&a.von, "von")?;
    let bis = match &a.bis {
        Some(b) => tag(b, "bis")?,
        None => jetzt.date(),
    };
    let wochen = (speicher::iso_montag(bis) - speicher::iso_montag(von)).whole_weeks() + 1;
    if wochen < 1 {
        return Err(ApiFehler::Ungueltig("von liegt nach bis".into()));
    }
    if wochen > NVD_WOCHEN_MAX {
        return Err(ApiFehler::Ungueltig(format!(
            "höchstens {NVD_WOCHEN_MAX} Wochen je Abfrage"
        )));
    }
    let daten = z
        .speicher
        .nvd_wochen(von, bis)
        .await?
        .into_iter()
        .map(|w| Woche {
            montag: w.montag.to_string(),
            vollstaendig: w.nvd_gesamt.map(|n| w.total + w.rejected >= n),
            CRITICAL: w.critical,
            HIGH: w.high,
            MEDIUM: w.medium,
            LOW: w.low,
            ohne: w.ohne,
            total: w.total,
            nvd: w.nvd,
            cna: w.cna,
            adp: w.adp,
            rejected: w.rejected,
            nvd_gesamt: w.nvd_gesamt,
            nvd_gesamt_am: w.nvd_gesamt_am,
        })
        .collect();
    let nicht_eingestuft = z.speicher.nvd_nicht_eingestuft().await?;
    Ok(axum::Json(Antwort {
        abgefragt_am: jetzt,
        nicht_eingestuft,
        daten,
    })
    .into_response())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct EpssAbfrage {
    /// Kommagetrennte CVE-IDs (höchstens [`CVE_MAX`]); sonst Blättern.
    ids: Option<String>,
    /// Blättern: letzte CVE der Vorseite (`naechster_cursor`).
    cursor: Option<String>,
    /// Nur Werte ab diesem Score (0..=1).
    min_score: Option<f64>,
    limit: Option<i64>,
}

/// Aktueller EPSS-Stand: Kopf mit Herkunft einmal, darunter `cve`, `score`,
/// `perzentil`. Mit `ids` die genannten CVEs, sonst alle nach CVE-ID
/// geblättert (`cursor`, `limit` bis [`LIMIT_MAX`]), optional ab `min_score`.
/// Ohne bisherigen Abruf: `stand` ist `null`, `daten` leer.
async fn epss_liste(
    State(z): Z,
    _: Berechtigt<Lesen>,
    Abfrage(a): Abfrage<EpssAbfrage>,
) -> Ergebnis<Response> {
    #[derive(Serialize)]
    struct Wert {
        cve: String,
        score: f64,
        perzentil: f64,
    }
    #[derive(Serialize)]
    struct Antwort {
        stand: Option<EpssKopf>,
        anzahl: usize,
        abgeschnitten: bool,
        #[serde(with = "rfc3339")]
        abgefragt_am: OffsetDateTime,
        #[serde(skip_serializing_if = "Option::is_none")]
        naechster_cursor: Option<String>,
        daten: Vec<Wert>,
    }
    if a.min_score.is_some_and(|m| !(0.0..=1.0).contains(&m)) {
        return Err(ApiFehler::Ungueltig("min_score nur 0 bis 1".into()));
    }
    let (zeilen, l) = match &a.ids {
        Some(ids) => {
            if a.cursor.is_some() || a.limit.is_some() {
                return Err(ApiFehler::Ungueltig(
                    "ids nicht zusammen mit cursor oder limit".into(),
                ));
            }
            let ids = cve_ids(ids)?;
            let mut z = z.speicher.epss_werte(&ids).await?;
            if let Some(m) = a.min_score {
                z.retain(|w| w.score >= m);
            }
            (z, None)
        }
        None => {
            let nach = a
                .cursor
                .as_deref()
                .map(|c| objektschluessel("cve", c))
                .transpose()
                .map_err(|_| ApiFehler::Ungueltig("cursor ungültig".into()))?;
            let l = limit(a.limit)?;
            (
                z.speicher
                    .epss_liste(nach.as_deref(), a.min_score, l)
                    .await?,
                Some(l),
            )
        }
    };
    let abgeschnitten = l.is_some_and(|l| zeilen.len() as i64 >= l);
    let naechster_cursor = zeilen
        .last()
        .filter(|_| abgeschnitten)
        .map(|w| w.cve.clone());
    let daten: Vec<Wert> = zeilen
        .into_iter()
        .map(|w| Wert {
            cve: w.cve,
            score: w.score,
            perzentil: w.perzentil,
        })
        .collect();
    let antwort = Antwort {
        stand: epss_kopf(&z.speicher).await?,
        anzahl: daten.len(),
        abgeschnitten,
        abgefragt_am: z.uhr.jetzt(),
        naechster_cursor,
        daten,
    };
    Ok(axum::Json(antwort).into_response())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SatzAbfrage {
    schluessel: String,
    #[serde(default, with = "rfc3339::option")]
    stichtag: Option<OffsetDateTime>,
}

async fn satz(
    State(z): Z,
    _: Berechtigt<Lesen>,
    Path(quelle): Path<String>,
    Abfrage(a): Abfrage<SatzAbfrage>,
) -> Ergebnis<Response> {
    quelle_pruefen(&z, &quelle).await?;
    let s = match a.stichtag {
        Some(t) => z.speicher.am_stichtag(&quelle, &a.schluessel, t).await?,
        None => z.speicher.aktuell(&quelle, &a.schluessel).await?,
    };
    Ok(satz_liste(&z, s.into_iter().collect(), None)
        .await?
        .into_response())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct StandAbfrage {
    #[serde(default, with = "rfc3339::option")]
    stichtag: Option<OffsetDateTime>,
    limit: Option<i64>,
}

async fn stand(
    State(z): Z,
    _: Berechtigt<Lesen>,
    Path(quelle): Path<String>,
    Abfrage(a): Abfrage<StandAbfrage>,
) -> Ergebnis<Response> {
    quelle_pruefen(&z, &quelle).await?;
    let l = limit(a.limit)?;
    let t = a.stichtag.unwrap_or_else(|| z.uhr.jetzt());
    let saetze = z.speicher.quelle_am_stichtag(&quelle, t, l).await?;
    Ok(satz_liste(&z, saetze, Some(l)).await?.into_response())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SeitAbfrage {
    #[serde(default, with = "rfc3339::option")]
    seit: Option<OffsetDateTime>,
    cursor: Option<String>,
    praefix: Option<String>,
    limit: Option<i64>,
}

async fn aenderungen(
    State(z): Z,
    _: Berechtigt<Lesen>,
    Path(quelle): Path<String>,
    Abfrage(a): Abfrage<SeitAbfrage>,
) -> Ergebnis<Response> {
    quelle_pruefen(&z, &quelle).await?;
    let l = limit(a.limit)?;
    let praefix = praefix_pruefen(a.praefix.as_deref())?;
    let (seit, nach) = aenderung_start(a.seit, a.cursor.as_deref())?;
    let saetze = z
        .speicher
        .aenderungen_seit(&quelle, seit, nach.as_deref(), praefix, l)
        .await?;
    let weiter = aenderung_weiter(&saetze, l);
    let mut liste = satz_liste(&z, saetze, Some(l)).await?;
    liste.0.naechster_cursor = weiter;
    Ok(liste.into_response())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct FensterAbfrage {
    #[serde(with = "rfc3339")]
    von: OffsetDateTime,
    #[serde(default, with = "rfc3339::option")]
    bis: Option<OffsetDateTime>,
    schluessel: Option<String>,
    praefix: Option<String>,
    cursor: Option<String>,
    limit: Option<i64>,
}

async fn liste(
    State(z): Z,
    _: Berechtigt<Lesen>,
    Path(quelle): Path<String>,
    Abfrage(a): Abfrage<FensterAbfrage>,
) -> Ergebnis<Response> {
    quelle_pruefen(&z, &quelle).await?;
    let l = limit(a.limit)?;
    let bis = a.bis.unwrap_or_else(|| z.uhr.jetzt());
    let filter = SatzFilter {
        schluessel: a.schluessel.as_deref(),
        praefix: praefix_pruefen(a.praefix.as_deref())?,
    };
    let nach = zeitreihe_start(a.cursor.as_deref())?;
    let saetze = z
        .speicher
        .zeitreihe(&quelle, &filter, a.von, bis, nach.as_ref(), l)
        .await?;
    let weiter = zeitreihe_weiter(&saetze, l);
    let mut liste = satz_liste(&z, saetze, Some(l)).await?;
    liste.0.naechster_cursor = weiter;
    Ok(liste.into_response())
}

/// Suchtext prüfen: ohne Leerraum am Rand [`SUCHTEXT_MIN`] bis
/// [`SUCHTEXT_MAX`] Zeichen, keine Steuerzeichen (Nullbyte wäre ein
/// Datenbankfehler). Platzhalter maskiert erst der Speicher.
pub fn suchtext_pruefen(text: &str) -> Ergebnis<&str> {
    let t = text.trim();
    let n = t.chars().count();
    if !(SUCHTEXT_MIN..=SUCHTEXT_MAX).contains(&n) {
        return Err(ApiFehler::Ungueltig(format!(
            "text zwischen {SUCHTEXT_MIN} und {SUCHTEXT_MAX} Zeichen"
        )));
    }
    if t.chars().any(char::is_control) {
        return Err(ApiFehler::Ungueltig("text mit Steuerzeichen".into()));
    }
    Ok(t)
}

/// Cursor der Vorseite von `/suche` lesen.
pub fn suche_start(cursor: Option<&str>) -> Ergebnis<Option<String>> {
    cursor
        .map(|c| suche_lesen(c).ok_or_else(|| ApiFehler::Ungueltig("cursor ungültig".into())))
        .transpose()
}

/// Cursor der nächsten Seite von `/suche`, wenn `limit` erreicht ist.
pub fn suche_weiter(saetze: &[Rohsatz], limit: i64) -> Option<String> {
    let letzte = saetze.last().filter(|_| saetze.len() as i64 >= limit)?;
    Some(suche_kodieren(&letzte.schluessel))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SucheAbfrage {
    text: String,
    cursor: Option<String>,
    limit: Option<i64>,
}

/// Inhaltssuche im aktuellen Stand einer Quelle (nur mit `suche = true`).
async fn suche(
    State(z): Z,
    _: Berechtigt<Lesen>,
    Path(quelle): Path<String>,
    Abfrage(a): Abfrage<SucheAbfrage>,
) -> Ergebnis<Response> {
    quelle_pruefen(&z, &quelle).await?;
    if !z.durchsuchbar.contains(&quelle) {
        return Err(ApiFehler::Ungueltig(format!(
            "Inhaltssuche für Quelle {quelle} nicht freigeschaltet"
        )));
    }
    let text = suchtext_pruefen(&a.text)?;
    let l = limit_pruefen(a.limit, SUCHE_LIMIT_STANDARD, SUCHE_LIMIT_MAX)?;
    let nach = suche_start(a.cursor.as_deref())?;
    let saetze = z.speicher.suche(&quelle, text, nach.as_deref(), l).await?;
    let weiter = suche_weiter(&saetze, l);
    let mut liste = satz_liste(&z, saetze, Some(l)).await?;
    liste.0.naechster_cursor = weiter;
    Ok(liste.into_response())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct LimitAbfrage {
    limit: Option<i64>,
}

async fn rohdateien(
    State(z): Z,
    _: Berechtigt<Lesen>,
    Path(quelle): Path<String>,
    Abfrage(a): Abfrage<LimitAbfrage>,
) -> Ergebnis<Response> {
    #[derive(Serialize)]
    struct D {
        id: i64,
        groesse: i64,
        #[serde(with = "rfc3339")]
        erstmals_abgerufen: OffsetDateTime,
        #[serde(with = "rfc3339")]
        zuletzt_abgerufen: OffsetDateTime,
        herkunft: DateiHerkunft,
    }
    #[derive(Serialize)]
    struct DateiHerkunft {
        #[serde(flatten)]
        quelle: QuelleHerkunft,
        url: String,
        sha256: String,
        parametersatz: Value,
    }
    let quellen = quellen_karte(&z.speicher).await?;
    let q = quellen
        .get(&quelle)
        .ok_or_else(|| ApiFehler::Unbekannt(format!("Quelle {quelle}")))?;
    let l = limit(a.limit)?;
    let daten: Vec<D> = z
        .speicher
        .rohdateien(&quelle, l)
        .await?
        .into_iter()
        .map(|r| D {
            id: r.id,
            groesse: r.groesse,
            erstmals_abgerufen: r.erstmals_abgerufen,
            zuletzt_abgerufen: r.zuletzt_abgerufen,
            herkunft: DateiHerkunft {
                quelle: q.into(),
                url: r.herkunft_url,
                sha256: hex(&r.sha256),
                parametersatz: r.parametersatz,
            },
        })
        .collect();
    Ok(liste_aus(daten, Some(l), z.uhr.jetzt()).into_response())
}

async fn rohdatei_inhalt(
    State(z): Z,
    _: Berechtigt<Lesen>,
    Path(id): Path<i64>,
) -> Ergebnis<Response> {
    let unbekannt = || ApiFehler::Unbekannt(format!("Rohdatei {id}"));
    let info = z
        .speicher
        .rohdateien_zu(&[id])
        .await?
        .into_iter()
        .next()
        .ok_or_else(unbekannt)?;
    let sha: [u8; 32] = info
        .sha256
        .as_slice()
        .try_into()
        .map_err(|_| ApiFehler::Intern(format!("Rohdatei {id}: Prüfsumme ungültig")))?;
    let inhalt = match z.rohablage.lesen(&sha).await {
        Ok(b) => b,
        Err(speicher::Fehler::Datei { quelle, .. })
            if quelle.kind() == std::io::ErrorKind::NotFound =>
        {
            return Err(unbekannt());
        }
        Err(e) => return Err(e.into()),
    };
    let mut kopf = HeaderMap::new();
    kopf.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/octet-stream"),
    );
    let q = quelle_herkunft(&z, &info.quelle_id).await?;
    let felder = [
        ("x-quellwerk-quelle", info.quelle_id.clone()),
        ("x-quellwerk-anbieter", q.anbieter),
        ("x-quellwerk-stufe", q.stufe.unwrap_or_default()),
        ("x-quellwerk-nutzungsbedingungen", q.nutzungsbedingungen),
        ("x-quellwerk-herkunft-url", info.herkunft_url.clone()),
        (
            "x-quellwerk-abgerufen",
            info.zuletzt_abgerufen
                .format(&time::format_description::well_known::Rfc3339)
                .unwrap_or_default(),
        ),
        ("x-quellwerk-sha256", hex(&info.sha256)),
    ];
    for (name, wert) in felder {
        if let Ok(v) = HeaderValue::from_str(&kopfwert(&wert)) {
            kopf.insert(name, v);
        }
    }
    Ok((kopf, inhalt).into_response())
}

/// Kopfzeilen tragen nur sichtbares ASCII: alles andere (Umlaute in
/// Nutzungsbedingungen, IDN in Adressen) wird prozentkodiert (UTF-8).
fn kopfwert(text: &str) -> String {
    let mut z = String::with_capacity(text.len());
    for b in text.bytes() {
        if (0x20..0x7f).contains(&b) && b != b'%' {
            z.push(b as char);
        } else {
            z.push_str(&format!("%{b:02X}"));
        }
    }
    z
}

// --- Bewertungsschicht ---------------------------------------------------------------

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct BewertungAbfrage {
    gegenstand_art: String,
    gegenstand: String,
    limit: Option<i64>,
}

async fn bewertungen(
    State(z): Z,
    _: Berechtigt<Lesen>,
    Abfrage(a): Abfrage<BewertungAbfrage>,
) -> Ergebnis<Response> {
    #[derive(Serialize)]
    struct B {
        id: i64,
        /// Immer `true`: Bewertungen sind nie Quelldaten.
        bewertung: bool,
        gegenstand_art: String,
        gegenstand: String,
        art: String,
        inhalt: Value,
        herkunft: BewertungHerkunft,
    }
    #[derive(Serialize)]
    struct BewertungHerkunft {
        werkzeug: String,
        modell: Option<String>,
        judge_modell: Option<String>,
        #[serde(with = "rfc3339")]
        zeitpunkt: OffsetDateTime,
        grundlage: Value,
    }
    let l = limit(a.limit)?;
    let daten: Vec<B> = z
        .speicher
        .bewertungen(&a.gegenstand_art, &a.gegenstand, l)
        .await?
        .into_iter()
        .map(|b| B {
            id: b.id,
            bewertung: true,
            gegenstand_art: b.gegenstand_art,
            gegenstand: b.gegenstand,
            art: b.art,
            inhalt: b.inhalt,
            herkunft: BewertungHerkunft {
                werkzeug: b.werkzeug,
                modell: b.modell,
                judge_modell: b.judge_modell,
                zeitpunkt: b.zeitpunkt,
                grundlage: b.grundlage,
            },
        })
        .collect();
    Ok(liste_aus(daten, Some(l), z.uhr.jetzt()).into_response())
}

/// Neue Bewertung; das Werkzeug kommt aus dem Schlüssel, ein Feld `werkzeug`
/// im Aufruf wird abgelehnt.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct NeueBewertungJson {
    gegenstand_art: String,
    gegenstand: String,
    art: String,
    inhalt: Value,
    modell: Option<String>,
    judge_modell: Option<String>,
    #[serde(default)]
    grundlage: Vec<Value>,
}

async fn bewertung_schreiben(
    State(z): Z,
    Berechtigt(zugang, _): Berechtigt<Bewerten>,
    body: Bytes,
) -> Ergebnis<Response> {
    let b: NeueBewertungJson = json_lesen(&body)?;
    let texte = [
        Some(&b.gegenstand_art),
        Some(&b.gegenstand),
        Some(&b.art),
        b.modell.as_ref(),
        b.judge_modell.as_ref(),
    ];
    if texte
        .iter()
        .flatten()
        .any(|t| t.trim().is_empty() || t.len() > TEXT_MAX)
    {
        return Err(ApiFehler::Ungueltig(format!(
            "gegenstand_art, gegenstand, art, modell: nicht leer, höchstens {TEXT_MAX} Zeichen"
        )));
    }
    let id = z
        .speicher
        .bewertung_anhaengen(&NeueBewertung {
            werkzeug: zugang.werkzeug.clone(),
            gegenstand_art: b.gegenstand_art,
            gegenstand: b.gegenstand,
            objekt_id: None,
            art: b.art,
            inhalt: b.inhalt,
            modell: b.modell,
            judge_modell: b.judge_modell,
            grundlage: Value::Array(b.grundlage),
        })
        .await?;
    tracing::info!(werkzeug = %zugang.werkzeug, id, "Bewertung angehängt");
    Ok((
        StatusCode::CREATED,
        axum::Json(json!({ "id": id, "werkzeug": zugang.werkzeug })),
    )
        .into_response())
}

// --- Intake --------------------------------------------------------------------------

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct IntakeJson {
    quelle: String,
    #[serde(default = "leeres_objekt")]
    parametersatz: Value,
    hoechstalter_s: Option<u64>,
    warten_s: Option<u64>,
}

fn leeres_objekt() -> Value {
    json!({})
}

#[derive(Serialize)]
struct IntakeAntwort {
    id: i64,
    quelle: String,
    parametersatz: Value,
    ausloeser: &'static str,
    status: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    angehaengt: Option<bool>,
    #[serde(with = "rfc3339::option")]
    fruehestens: Option<OffsetDateTime>,
    #[serde(with = "rfc3339")]
    angelegt_am: OffsetDateTime,
    #[serde(with = "rfc3339::option")]
    gestartet_am: Option<OffsetDateTime>,
    #[serde(with = "rfc3339::option")]
    beendet_am: Option<OffsetDateTime>,
    #[serde(with = "rfc3339::option")]
    abgerufen_am: Option<OffsetDateTime>,
    fehler: Option<String>,
    herkunft: QuelleHerkunft,
}

impl IntakeAntwort {
    async fn aus(z: &ApiZustand, s: IntakeStand, angehaengt: Option<bool>) -> Ergebnis<Self> {
        Ok(Self {
            herkunft: quelle_herkunft(z, &s.quelle).await?,
            id: s.id,
            quelle: s.quelle,
            parametersatz: s.parametersatz,
            ausloeser: s.ausloeser.als_text(),
            status: s.status.als_text(),
            angehaengt,
            fruehestens: s.fruehestens,
            angelegt_am: s.angelegt_am,
            gestartet_am: s.gestartet_am,
            beendet_am: s.beendet_am,
            abgerufen_am: s.abgerufen_am,
            fehler: s.fehler,
        })
    }
}

fn intake_fehler(e: IntakeFehler) -> ApiFehler {
    match e {
        IntakeFehler::UnbekannteQuelle(q) => match speicher::zugang_fuer_quelle(&q) {
            // Quellen mit Pflichtzugang werden ohne Zugang nicht gebaut.
            Some(d) if d.pflicht => ApiFehler::Unbekannt(format!(
                "Quelle {q} (kein Zugang eingetragen oder nicht konfiguriert)"
            )),
            _ => ApiFehler::Unbekannt(format!("Quelle {q}")),
        },
        IntakeFehler::UnbekannterIntake(id) => ApiFehler::Unbekannt(format!("Intake {id}")),
        IntakeFehler::Parametersatz(t) => ApiFehler::Ungueltig(t),
        e @ (IntakeFehler::ZuVieleOffen(_) | IntakeFehler::Kontingent(_)) => {
            ApiFehler::ZuViele(e.to_string())
        }
        IntakeFehler::Buch(e) => ApiFehler::Intern(e.to_string()),
    }
}

/// Fehlendes Recht für einen Intake: `intake` immer, bei Quellen, die
/// beliebige Webadressen abrufen (`web`), zusätzlich `intake_web`.
fn fehlendes_intake_recht(zugang: &Zugang, web: bool) -> Option<Recht> {
    if !zugang.darf(Recht::Intake) {
        Some(Recht::Intake)
    } else if web && !zugang.darf(Recht::IntakeWeb) {
        Some(Recht::IntakeWeb)
    } else {
        None
    }
}

async fn intake_anstossen(
    State(z): Z,
    Angemeldet(zugang): Angemeldet,
    body: Bytes,
) -> Ergebnis<Response> {
    let angefragt: Option<IntakeJson> = serde_json::from_slice(&body).ok();
    let web = angefragt
        .as_ref()
        .is_some_and(|a| z.planer.braucht_web_recht(&a.quelle));
    if let Some(recht) = fehlendes_intake_recht(&zugang, web) {
        // Ablehnung protokollieren (Werkzeug aus dem Schlüssel); die Quelle
        // nur, soweit der Aufruf sie lesbar nennt, den Parametersatz nur in
        // der Form, die die Quelle für Ablehnungen vorgibt (bei
        // advisory_seite nur Schema und Host der URL).
        let zeile = Anfrageprotokoll {
            werkzeug: zugang.werkzeug.clone(),
            quelle: angefragt
                .as_ref()
                .map(|a| a.quelle.chars().take(TEXT_MAX).collect())
                .unwrap_or_else(|| "?".into()),
            parametersatz: angefragt
                .as_ref()
                .map(|a| {
                    z.planer
                        .parametersatz_abgelehnt(&a.quelle, &a.parametersatz)
                })
                .filter(Value::is_object)
                .unwrap_or_else(leeres_objekt),
            hoechstalter: angefragt
                .as_ref()
                .and_then(|a| a.hoechstalter_s)
                .map(|s| time::Duration::seconds(s.min(i64::MAX as u64) as i64)),
            angefragt_am: z.uhr.jetzt(),
            intake_id: None,
            ergebnis: AnfrageErgebnis::Abgelehnt,
            grund: Some(format!("fehlende Rechte: {}", recht.als_text())),
        };
        if let Err(e) = z.buch.anfrage(&zeile).await {
            tracing::error!(fehler = %e, "Ablehnung nicht protokolliert");
        }
        return Err(ApiFehler::Verboten(recht));
    }
    let a: IntakeJson = json_lesen(&body)?;
    if !a.parametersatz.is_object() {
        return Err(ApiFehler::Ungueltig(
            "parametersatz muss ein Objekt sein".into(),
        ));
    }
    let hoechstalter = match a.hoechstalter_s {
        Some(s) => {
            Some(time::Duration::seconds(i64::try_from(s).map_err(|_| {
                ApiFehler::Ungueltig("hoechstalter_s zu groß".into())
            })?))
        }
        None => None,
    };
    let antwort = z
        .planer
        .anfordern(&Anforderung {
            werkzeug: zugang.werkzeug.clone(),
            quelle: a.quelle.clone(),
            parametersatz: a.parametersatz,
            hoechstalter,
        })
        .await
        .map_err(intake_fehler)?;
    match antwort {
        Antwort::FrischGenug {
            abgerufen_am,
            alter,
            parametersatz,
        } => {
            #[derive(Serialize)]
            struct F {
                frisch_genug: bool,
                quelle: String,
                /// Normalisiert (bei `advisory_seite` der Satzschlüssel `url`).
                parametersatz: Value,
                #[serde(with = "rfc3339")]
                abgerufen_am: OffsetDateTime,
                alter_s: i64,
                herkunft: QuelleHerkunft,
            }
            Ok(axum::Json(F {
                herkunft: quelle_herkunft(&z, &a.quelle).await?,
                frisch_genug: true,
                quelle: a.quelle,
                parametersatz,
                abgerufen_am,
                alter_s: alter.whole_seconds(),
            })
            .into_response())
        }
        Antwort::Intake { stand, angehaengt } => {
            let stand = match a.warten_s.filter(|s| *s > 0) {
                Some(s) => z
                    .planer
                    .warten(stand.id, Duration::from_secs(s).min(z.max_warten))
                    .await
                    .map_err(intake_fehler)?,
                None => stand,
            };
            Ok((
                StatusCode::ACCEPTED,
                axum::Json(IntakeAntwort::aus(&z, stand, Some(angehaengt)).await?),
            )
                .into_response())
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WartenAbfrage {
    warten_s: Option<u64>,
}

async fn intake_stand(
    State(z): Z,
    _: Berechtigt<Lesen>,
    Path(id): Path<i64>,
    Abfrage(a): Abfrage<WartenAbfrage>,
) -> Ergebnis<Response> {
    let warten = Duration::from_secs(a.warten_s.unwrap_or(0)).min(z.max_warten);
    let mut stand = z.planer.warten(id, warten).await.map_err(intake_fehler)?;
    // Jeder Leser sieht jeden Intake: Parametersätze fremder Werkzeuge nur
    // so, wie sie im Protokoll stehen (URL ohne Abfrage).
    stand.parametersatz = z
        .planer
        .parametersatz_anzeige(&stand.quelle, &stand.parametersatz);
    Ok(axum::Json(IntakeAntwort::aus(&z, stand, None).await?).into_response())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn intake_web_braucht_eigenes_recht() {
        let z = |rechte: &[Recht]| Zugang {
            werkzeug: "w".into(),
            rechte: rechte.to_vec(),
        };
        // Normale Quelle: intake genügt.
        assert_eq!(fehlendes_intake_recht(&z(&[Recht::Intake]), false), None);
        assert_eq!(
            fehlendes_intake_recht(&z(&[Recht::Lesen]), false),
            Some(Recht::Intake)
        );
        // Web-Quelle: intake allein reicht nicht, intake_web allein auch nicht.
        assert_eq!(
            fehlendes_intake_recht(&z(&[Recht::Lesen, Recht::Intake]), true),
            Some(Recht::IntakeWeb)
        );
        assert_eq!(
            fehlendes_intake_recht(&z(&[Recht::IntakeWeb]), true),
            Some(Recht::Intake)
        );
        assert_eq!(
            fehlendes_intake_recht(&z(&[Recht::Intake, Recht::IntakeWeb]), true),
            None
        );
    }

    #[test]
    fn zu_viele_offene_ist_429() {
        let r = intake_fehler(IntakeFehler::ZuVieleOffen(5)).into_response();
        assert_eq!(r.status(), StatusCode::TOO_MANY_REQUESTS);
        let r = intake_fehler(IntakeFehler::Parametersatz("x".into())).into_response();
        assert_eq!(r.status(), StatusCode::BAD_REQUEST);
    }

    #[test]
    fn bearer_nur_aus_dem_kopf() {
        let mut h = HeaderMap::new();
        assert_eq!(bearer(&h), None);
        h.insert(
            header::AUTHORIZATION,
            HeaderValue::from_static("Bearer qw_abc"),
        );
        assert_eq!(bearer(&h), Some("qw_abc"));
        h.insert(
            header::AUTHORIZATION,
            HeaderValue::from_static("Basic qw_abc"),
        );
        assert_eq!(bearer(&h), None);
        h.insert(header::AUTHORIZATION, HeaderValue::from_static("Bearer "));
        assert_eq!(bearer(&h), None);
    }

    #[test]
    fn kopfwert_nur_ascii() {
        assert_eq!(kopfwert("CC BY 4.0"), "CC BY 4.0");
        assert_eq!(kopfwert("frei für 100%\n"), "frei f%C3%BCr 100%25%0A");
    }

    #[test]
    fn verknuepfte_gedeckelt_jungste_zuerst() {
        let t = |s: i64| OffsetDateTime::from_unix_timestamp(s).unwrap();
        let satz = |q: &str, k: &str, qz: Option<i64>| Rohsatz {
            quelle_id: q.into(),
            schluessel: k.into(),
            abgerufen_von: t(0),
            abgerufen_bis: t(0),
            aktuell: true,
            quellzeit: qz.map(t),
            inhalt: json!({}),
            pruefsumme: vec![],
            rohdatei_id: None,
        };
        let k = "CVE-2026-0001";
        let alle = vec![
            satz("ubuntu_usn", "USN-1", Some(10)),
            satz("nvd", k, None),
            satz("ghsa", "GHSA-x", None),
            satz("ubuntu_usn", "USN-2", Some(30)),
            satz("osv", "OSV-1", Some(20)),
        ];
        let namen = |v: &[Rohsatz]| v.iter().map(|s| s.schluessel.clone()).collect::<Vec<_>>();
        let (v, ab) = verknuepfte_deckeln(alle.clone(), k, 2);
        assert!(ab);
        assert_eq!(
            namen(&v),
            [k, "USN-2", "OSV-1"],
            "direkt immer, dann jüngste"
        );
        let (v, ab) = verknuepfte_deckeln(alle, k, 4);
        assert!(!ab);
        assert_eq!(namen(&v), [k, "USN-2", "OSV-1", "USN-1", "GHSA-x"]);
    }

    #[test]
    fn objektschluessel_normalisiert() {
        assert_eq!(
            objektschluessel("cve", " cve-2026-0001 ").unwrap(),
            "CVE-2026-0001"
        );
        assert!(objektschluessel("cve", "CVE-26-1").is_err());
        assert_eq!(
            objektschluessel("domain", "Example.ORG.").unwrap(),
            "example.org"
        );
        assert_eq!(
            objektschluessel("ip", "2001:DB8::1").unwrap(),
            "2001:db8::1"
        );
        assert!(objektschluessel("ip", "999.1.1.1").is_err());
        assert!(objektschluessel("opfer", "x").is_err());
    }

    #[test]
    fn cve_ids_normalisiert_und_begrenzt() {
        assert_eq!(
            cve_ids(" cve-2026-0001, CVE-2026-0002,,CVE-2026-0001 ").unwrap(),
            ["CVE-2026-0001", "CVE-2026-0002"]
        );
        assert!(cve_ids("").is_err());
        assert!(cve_ids(",,").is_err());
        assert!(cve_ids("CVE-2026-0001,kaputt").is_err());
        let genau: Vec<String> = (0..CVE_MAX).map(|i| format!("CVE-2026-{i:05}")).collect();
        assert_eq!(cve_ids(&genau.join(",")).unwrap().len(), CVE_MAX);
        let zuviel: Vec<String> = (0..=CVE_MAX).map(|i| format!("CVE-2026-{i:05}")).collect();
        assert!(cve_ids(&zuviel.join(",")).is_err());
    }

    #[test]
    fn if_none_match() {
        let mut h = HeaderMap::new();
        assert!(!etag_passt(&h, "\"ab\""));
        h.insert(
            header::IF_NONE_MATCH,
            HeaderValue::from_static("\"xy\", W/\"ab\""),
        );
        assert!(etag_passt(&h, "\"ab\""));
        assert!(!etag_passt(&h, "\"cd\""));
        h.insert(header::IF_NONE_MATCH, HeaderValue::from_static("*"));
        assert!(etag_passt(&h, "\"cd\""));
    }

    #[test]
    fn suchtext_grenzen() {
        assert_eq!(suchtext_pruefen("  Log4j  ").unwrap(), "Log4j");
        assert_eq!(suchtext_pruefen("abc").unwrap(), "abc");
        assert!(suchtext_pruefen("ab").is_err());
        assert!(suchtext_pruefen("   ab   ").is_err());
        assert!(suchtext_pruefen(&"ä".repeat(200)).is_ok());
        assert!(suchtext_pruefen(&"ä".repeat(201)).is_err());
        assert!(suchtext_pruefen("ab\0c").is_err());
        assert!(suchtext_pruefen("ab\nc").is_err());
        // SQL- und LIKE-Zeichen sind erlaubt; sie werden gebunden bzw.
        // maskiert (speicher::like_teiltext).
        assert!(suchtext_pruefen("100%' OR '1'='1").is_ok());
    }

    #[test]
    fn suche_cursor_nur_bei_vollem_limit() {
        assert_eq!(suche_start(None).unwrap(), None);
        assert!(suche_start(Some("kaputt")).is_err());
        let c = crate::cursor::suche_kodieren("r1");
        assert_eq!(suche_start(Some(&c)).unwrap().as_deref(), Some("r1"));
        assert_eq!(suche_weiter(&[], 1), None);
    }
}
