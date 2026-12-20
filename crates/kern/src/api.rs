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

use std::collections::HashMap;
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

use crate::cursor::{AenderungCursor, zeitreihe_kodieren, zeitreihe_lesen};
use time::OffsetDateTime;
use time::serde::rfc3339;

/// Standard und Obergrenze von `limit`.
pub const LIMIT_STANDARD: i64 = 1000;
pub const LIMIT_MAX: i64 = 10_000;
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
}

type Z = State<Arc<ApiZustand>>;

/// Baut den Router mit Anmeldung vor allen Routen.
pub fn router(zustand: Arc<ApiZustand>) -> Router {
    Router::new()
        .route("/v1/quellen", get(quellen))
        .route("/v1/frische", get(frische))
        .route("/v1/objekt", get(objekt))
        .route("/v1/cve", get(cve_sammel))
        .route("/v1/quellen/{quelle}/satz", get(satz))
        .route("/v1/quellen/{quelle}/stand", get(stand))
        .route("/v1/quellen/{quelle}/aenderungen", get(aenderungen))
        .route("/v1/quellen/{quelle}/liste", get(liste))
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
}

impl From<&QuelleInfo> for QuelleHerkunft {
    fn from(q: &QuelleInfo) -> Self {
        Self {
            quelle: q.id.clone(),
            name: q.name.clone(),
            anbieter: q.anbieter.clone(),
            stufe: q.stufe.clone(),
            nutzungsbedingungen: q.nutzungsbedingungen.clone(),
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

async fn objekt(
    State(z): Z,
    _: Berechtigt<Lesen>,
    Abfrage(a): Abfrage<ObjektAbfrage>,
) -> Ergebnis<Response> {
    let schluessel = objektschluessel(&a.art, &a.schluessel)?;
    let saetze = match a.stichtag {
        Some(t) => z.speicher.objekt_am_stichtag(&schluessel, t).await?,
        None => z.speicher.objekt_aktuell(&schluessel).await?,
    };
    Ok(satz_liste(&z, saetze, None).await?.into_response())
}

// --- Referenzdaten: viele CVEs auf einmal ------------------------------------------

/// Höchstzahl der CVE-IDs je Sammelabfrage.
pub const CVE_MAX: usize = 100;
/// Quellen der Sammelabfrage ohne `quellen`; fehlt eine davon in der
/// Installation, wird sie übergangen. Lizenzierte Quellen (VulnCheck) nur auf
/// ausdrücklichen Wunsch.
pub const CVE_STANDARD_QUELLEN: [&str; 3] = ["cve_org", "nvd", "cisa_kev"];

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

async fn cve_sammel(
    State(z): Z,
    _: Berechtigt<Lesen>,
    headers: HeaderMap,
    Abfrage(a): Abfrage<CveAbfrage>,
) -> Ergebnis<Response> {
    let ids = cve_ids(&a.ids)?;
    let karte = quellen_karte(&z.speicher).await?;
    let quellen: Vec<String> = match &a.quellen {
        Some(liste) => {
            let mut q: Vec<String> = Vec::new();
            for teil in liste.split(',').map(str::trim).filter(|t| !t.is_empty()) {
                if !karte.contains_key(teil) {
                    return Err(ApiFehler::Unbekannt(format!("Quelle {teil}")));
                }
                if !q.iter().any(|x| x == teil) {
                    q.push(teil.to_owned());
                }
            }
            if q.is_empty() {
                return Err(ApiFehler::Ungueltig("quellen leer".into()));
            }
            q
        }
        None => CVE_STANDARD_QUELLEN
            .iter()
            .filter(|q| karte.contains_key(**q))
            .map(|q| (*q).to_owned())
            .collect(),
    };
    let jetzt = z.uhr.jetzt();
    let mut frische: HashMap<String, speicher::Frische> = z
        .speicher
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
    let roh = z.speicher.objekte_aktuell(&ids, &quellen).await?;
    let mut je_cve: HashMap<String, Vec<Satz>> = HashMap::new();
    for s in saetze_einhuellen(&z.speicher, roh).await? {
        je_cve.entry(s.schluessel.clone()).or_default().push(s);
    }
    let daten: Vec<CveEintrag> = ids
        .into_iter()
        .map(|cve| CveEintrag {
            saetze: je_cve.remove(&cve).unwrap_or_default(),
            cve,
        })
        .collect();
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
        IntakeFehler::UnbekannteQuelle(q) => ApiFehler::Unbekannt(format!("Quelle {q}")),
        IntakeFehler::UnbekannterIntake(id) => ApiFehler::Unbekannt(format!("Intake {id}")),
        IntakeFehler::Buch(e) => ApiFehler::Intern(e.to_string()),
    }
}

async fn intake_anstossen(
    State(z): Z,
    Angemeldet(zugang): Angemeldet,
    body: Bytes,
) -> Ergebnis<Response> {
    if !zugang.darf(Recht::Intake) {
        // Ablehnung protokollieren (Werkzeug aus dem Schlüssel); die Quelle
        // nur, soweit der Aufruf sie lesbar nennt.
        let angefragt: Option<IntakeJson> = serde_json::from_slice(&body).ok();
        let zeile = Anfrageprotokoll {
            werkzeug: zugang.werkzeug.clone(),
            quelle: angefragt
                .as_ref()
                .map(|a| a.quelle.chars().take(TEXT_MAX).collect())
                .unwrap_or_else(|| "?".into()),
            parametersatz: angefragt
                .as_ref()
                .map(|a| a.parametersatz.clone())
                .filter(Value::is_object)
                .unwrap_or_else(leeres_objekt),
            hoechstalter: angefragt
                .as_ref()
                .and_then(|a| a.hoechstalter_s)
                .map(|s| time::Duration::seconds(s.min(i64::MAX as u64) as i64)),
            angefragt_am: z.uhr.jetzt(),
            intake_id: None,
            ergebnis: AnfrageErgebnis::Abgelehnt,
            grund: Some("fehlende Rechte: intake".into()),
        };
        if let Err(e) = z.buch.anfrage(&zeile).await {
            tracing::error!(fehler = %e, "Ablehnung nicht protokolliert");
        }
        return Err(ApiFehler::Verboten(Recht::Intake));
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
        } => {
            #[derive(Serialize)]
            struct F {
                frisch_genug: bool,
                quelle: String,
                #[serde(with = "rfc3339")]
                abgerufen_am: OffsetDateTime,
                alter_s: i64,
                herkunft: QuelleHerkunft,
            }
            Ok(axum::Json(F {
                herkunft: quelle_herkunft(&z, &a.quelle).await?,
                frisch_genug: true,
                quelle: a.quelle,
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
    let stand = z.planer.warten(id, warten).await.map_err(intake_fehler)?;
    Ok(axum::Json(IntakeAntwort::aus(&z, stand, None).await?).into_response())
}

#[cfg(test)]
mod tests {
    use super::*;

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
}
