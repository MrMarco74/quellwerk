//! Zugang zur API des laufenden Dienstes (nur Intake, Entwurf §5/§9.1).
//!
//! Adresse aus `[api].adresse` (`0.0.0.0` → Loopback), immer TLS: Vertrauens-
//! anker sind `webpki-roots` und das Zertifikat aus `[api].tls_zertifikat`.
//! Weil die Verbindung an eine IP geht, das Zertifikat aber auf einen Namen
//! lautet, spricht der Client `https://<name>:<port>` an und löst den Namen
//! fest auf die Adresse auf. Der Name kommt aus `--dienst-name` oder als erster
//! Name ohne Platzhalter aus dem Zertifikat. Klartext-HTTP gibt es nicht.

use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use reqwest::{StatusCode, Url};
use rustls_pki_types::CertificateDer;
use rustls_pki_types::pem::PemObject;
use serde::Deserialize;
use serde_json::Value;
use speicher::IntakeZeile;
use time::OffsetDateTime;
use time::serde::rfc3339;

use super::anzeige;
use super::konfig::KonfigAuszug;

/// Frist je Aufruf an den Dienst (ohne `warten_s`, Antworten kommen sofort).
const FRIST: Duration = Duration::from_secs(20);

/// Anzeige eines Intakes (Antwort des Dienstes oder Zeile der Datenbank).
#[derive(Debug, Clone, PartialEq)]
pub struct IntakeAnzeige {
    pub id: Option<i64>,
    pub quelle: Option<String>,
    /// `wartet`, `laeuft`, `fertig`, `fehlgeschlagen` (wie der Dienst).
    pub status: Option<String>,
    /// Klartext für den Betreiber.
    pub text: String,
    /// Endstatus erreicht oder Fehler: nicht weiter nachladen.
    pub ende: bool,
    /// Woher die Angabe stammt (`Dienst` oder `Datenbank`).
    pub herkunft: &'static str,
}

impl IntakeAnzeige {
    pub fn fehler(text: impl Into<String>) -> Self {
        Self {
            id: None,
            quelle: None,
            status: None,
            text: text.into(),
            ende: true,
            herkunft: "Oberfläche",
        }
    }
}

/// Fehler beim Aufruf des Dienstes.
#[derive(Debug, Clone, PartialEq)]
pub enum DienstFehler {
    /// Netz, TLS, Frist: Dienst nicht erreichbar.
    NichtErreichbar(String),
    /// Intake unbekannt (404 bei `GET /v1/intake/{id}`).
    Unbekannt,
    /// Jede andere Fehlerantwort, schon in Klartext.
    Antwort(String),
}

impl DienstFehler {
    pub fn text(&self) -> String {
        match self {
            DienstFehler::NichtErreichbar(g) => {
                format!("Intake nicht möglich: Dienst nicht erreichbar ({g})")
            }
            DienstFehler::Unbekannt => "Intake beim Dienst unbekannt".into(),
            DienstFehler::Antwort(t) => t.clone(),
        }
    }
}

#[derive(Deserialize)]
struct IntakeJson {
    id: i64,
    quelle: String,
    status: String,
    angehaengt: Option<bool>,
    #[serde(with = "rfc3339::option", default)]
    fruehestens: Option<OffsetDateTime>,
    #[serde(with = "rfc3339::option", default)]
    gestartet_am: Option<OffsetDateTime>,
    #[serde(with = "rfc3339::option", default)]
    abgerufen_am: Option<OffsetDateTime>,
    fehler: Option<String>,
}

#[derive(Deserialize)]
struct FrischJson {
    frisch_genug: bool,
    quelle: String,
    #[serde(with = "rfc3339")]
    abgerufen_am: OffsetDateTime,
}

#[derive(Deserialize)]
struct FehlerJson {
    fehler: String,
}

/// Klartext zu Status und Zeiten eines Intakes.
#[allow(clippy::too_many_arguments)]
fn stand_text(
    id: i64,
    status: &str,
    angehaengt: bool,
    fruehestens: Option<OffsetDateTime>,
    gestartet_am: Option<OffsetDateTime>,
    abgerufen_am: Option<OffsetDateTime>,
    fehler: Option<&str>,
) -> (String, bool) {
    let (text, ende) = match status {
        "wartet" => match fruehestens {
            Some(t) => (
                format!("eingereiht, frühestens {} UTC", anzeige::zeit(Some(t))),
                false,
            ),
            None => ("eingereiht".into(), false),
        },
        "laeuft" => (
            format!("läuft seit {} UTC", anzeige::zeit(gestartet_am)),
            false,
        ),
        "fertig" => (
            format!("fertig, abgerufen {} UTC", anzeige::zeit(abgerufen_am)),
            true,
        ),
        "fehlgeschlagen" => (
            format!("fehlgeschlagen: {}", fehler.unwrap_or("ohne Fehlertext")),
            true,
        ),
        anders => (format!("Status {anders}"), true),
    };
    if angehaengt {
        (format!("angehängt an laufenden Intake {id}; {text}"), ende)
    } else {
        (text, ende)
    }
}

/// Anzeige aus einer Zeile der Datenbank (Rückfall, wenn der Dienst den
/// Intake nicht mehr kennt, z. B. nach einem Neustart).
pub fn aus_zeile(z: &IntakeZeile) -> IntakeAnzeige {
    let (text, ende) = stand_text(
        z.id,
        &z.status,
        false,
        z.fruehestens,
        z.gestartet_am,
        z.abgerufen_am,
        z.fehler.as_deref(),
    );
    IntakeAnzeige {
        id: Some(z.id),
        quelle: Some(z.quelle_id.clone()),
        status: Some(z.status.clone()),
        // Ein offener Intake, den der Dienst nicht mehr kennt, ändert sich
        // nicht mehr von selbst: nicht endlos nachladen.
        ende: true,
        text: if ende {
            text
        } else {
            format!("{text} (laut Datenbank; der Dienst kennt den Intake nicht mehr)")
        },
        herkunft: "Datenbank",
    }
}

/// Übersetzt eine Antwort des Dienstes auf `POST /v1/intake` bzw.
/// `GET /v1/intake/{id}`.
pub fn uebersetzen(status: StatusCode, body: &[u8]) -> Result<IntakeAnzeige, DienstFehler> {
    if status.is_success() {
        if let Ok(i) = serde_json::from_slice::<IntakeJson>(body) {
            let (text, ende) = stand_text(
                i.id,
                &i.status,
                i.angehaengt == Some(true),
                i.fruehestens,
                i.gestartet_am,
                i.abgerufen_am,
                i.fehler.as_deref(),
            );
            return Ok(IntakeAnzeige {
                id: Some(i.id),
                quelle: Some(i.quelle),
                status: Some(i.status),
                text,
                ende,
                herkunft: "Dienst",
            });
        }
        if let Ok(f) = serde_json::from_slice::<FrischJson>(body)
            && f.frisch_genug
        {
            return Ok(IntakeAnzeige {
                id: None,
                quelle: Some(f.quelle),
                status: None,
                text: format!(
                    "kein Abruf nötig: Stand von {} UTC ist frisch genug",
                    anzeige::zeit(Some(f.abgerufen_am))
                ),
                ende: true,
                herkunft: "Dienst",
            });
        }
        return Err(DienstFehler::Antwort(format!(
            "unerwartete Antwort des Dienstes ({status})"
        )));
    }
    let fehler = serde_json::from_slice::<FehlerJson>(body)
        .map(|f| f.fehler)
        .unwrap_or_else(|_| "ohne Fehlertext".into());
    Err(match status {
        StatusCode::NOT_FOUND if fehler.starts_with("unbekannt: Intake") => DienstFehler::Unbekannt,
        StatusCode::NOT_FOUND => DienstFehler::Antwort(format!("abgelehnt: {fehler}")),
        StatusCode::BAD_REQUEST => DienstFehler::Antwort(format!("abgelehnt: {fehler}")),
        StatusCode::UNAUTHORIZED => DienstFehler::Antwort(
            "eigener Schlüssel der Oberfläche ungültig (zweite Instanz gestartet? \
             Oberfläche neu starten)"
                .into(),
        ),
        StatusCode::FORBIDDEN => {
            DienstFehler::Antwort("eigener Schlüssel der Oberfläche ohne Recht intake".into())
        }
        s => DienstFehler::Antwort(format!("Dienst meldet {s}: {fehler}")),
    })
}

/// Erster Name ohne Platzhalter aus dem (ersten) Zertifikat.
pub fn name_aus_zertifikat(zert: &CertificateDer<'_>) -> Option<String> {
    let ee = webpki::EndEntityCert::try_from(zert).ok()?;
    ee.valid_dns_names()
        .find(|n| !n.starts_with('*'))
        .map(str::to_owned)
}

/// HTTP-Zugang zum Dienst mit dem Schlüssel der Oberfläche.
#[derive(Clone)]
pub struct Dienst {
    client: reqwest::Client,
    basis: Url,
    schluessel: String,
}

// Kein Debug mit Schlüssel.
impl std::fmt::Debug for Dienst {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Dienst")
            .field("basis", &self.basis.as_str())
            .finish_non_exhaustive()
    }
}

/// Ziel des Dienstes ohne Schlüssel: Client, Basisadresse, Anzeige.
#[derive(Clone)]
pub struct DienstZiel {
    client: reqwest::Client,
    basis: Url,
    /// z. B. `quellwerk.example.internal:8470 → 127.0.0.1:8470`
    pub beschreibung: String,
}

// ring wie im Abrufer und im Dienst; ohne Post-Quanten-KEX (siehe abrufer::http).
#[allow(deprecated)]
fn tls_konfig(anker: &[CertificateDer<'static>]) -> Result<rustls::ClientConfig, String> {
    let mut wurzeln = rustls::RootCertStore::empty();
    wurzeln.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    for z in anker {
        wurzeln
            .add(z.clone())
            .map_err(|e| format!("Zertifikat als Vertrauensanker: {e}"))?;
    }
    Ok(rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .map_err(|e| e.to_string())?
    .with_root_certificates(wurzeln)
    .with_no_client_auth())
}

impl DienstZiel {
    /// Aus der Konfiguration; Fehler, wenn der Dienst ohne TLS läuft.
    pub fn aus_konfig(konfig: &KonfigAuszug, dienst_name: Option<&str>) -> Result<Self, String> {
        let zert = konfig.api.tls_zertifikat.as_deref().ok_or(
            "Dienst ohne TLS ([api].tls_zertifikat fehlt); Klartext-HTTP ist nicht vorgesehen",
        )?;
        Self::neu(konfig.dienst_adresse(), zert, dienst_name)
    }

    pub fn neu(
        adresse: SocketAddr,
        zert: &Path,
        dienst_name: Option<&str>,
    ) -> Result<Self, String> {
        let mut kette: Vec<CertificateDer<'static>> = CertificateDer::pem_file_iter(zert)
            .and_then(|i| i.collect::<Result<Vec<_>, _>>())
            .map_err(|e| format!("Zertifikat {}: {e}", zert.display()))?;
        // Das Serverzertifikat ist von der internen CA ausgestellt (CA:FALSE); als
        // Vertrauensanker taugt nur die CA. Liegt `ca.pem` neben dem Zertifikat,
        // kommt sie als weiterer Anker dazu (das Blatt bleibt vorn: daraus kommt der Name).
        if let Some(ca) = zert
            .parent()
            .map(|d| d.join("ca.pem"))
            .filter(|p| p.is_file())
        {
            let ca_kette = CertificateDer::pem_file_iter(&ca)
                .and_then(|i| i.collect::<Result<Vec<_>, _>>())
                .map_err(|e| format!("CA-Zertifikat {}: {e}", ca.display()))?;
            kette.extend(ca_kette);
        }
        let erstes = kette
            .first()
            .ok_or_else(|| format!("Zertifikat {}: keine Zertifikate", zert.display()))?;
        let name = match dienst_name {
            Some(n) => n.to_owned(),
            None => name_aus_zertifikat(erstes).ok_or_else(|| {
                format!(
                    "Zertifikat {} nennt keinen festen Namen (nur Platzhalter?): --dienst-name angeben",
                    zert.display()
                )
            })?,
        };
        let basis = Url::parse(&format!("https://{name}:{}/", adresse.port()))
            .map_err(|e| format!("Dienstname {name:?}: {e}"))?;
        let client = reqwest::Client::builder()
            .tls_backend_preconfigured(tls_konfig(&kette)?)
            .http1_only()
            .no_proxy()
            .https_only(true)
            .resolve(&name, adresse)
            .user_agent(concat!("quellwerk-admin/", env!("CARGO_PKG_VERSION")))
            .timeout(FRIST)
            .connect_timeout(Duration::from_secs(5))
            .build()
            .map_err(|e| format!("HTTP-Zugang: {e}"))?;
        Ok(Self {
            client,
            basis,
            beschreibung: format!("{name}:{} → {adresse}", adresse.port()),
        })
    }

    /// Für Tests gegen einen lokalen Fake-Server (auch ohne TLS).
    #[doc(hidden)]
    pub fn fuer_test(basis: Url) -> Self {
        Self {
            client: reqwest::Client::builder()
                .tls_backend_preconfigured(tls_konfig(&[]).expect("TLS"))
                .no_proxy()
                .build()
                .expect("HTTP-Zugang"),
            beschreibung: basis.to_string(),
            basis,
        }
    }

    pub fn mit_schluessel(self, schluessel: String) -> Dienst {
        Dienst {
            client: self.client,
            basis: self.basis,
            schluessel,
        }
    }
}

/// Kurzer Fehlertext ohne Adresse mit Abfrage (enthält ohnehin keinen Schlüssel).
fn netzfehler(e: &reqwest::Error) -> String {
    let mut t = if e.is_timeout() {
        "Zeitüberschreitung".to_owned()
    } else if e.is_connect() {
        "keine Verbindung".to_owned()
    } else {
        "Netzfehler".to_owned()
    };
    let mut q = std::error::Error::source(e);
    if let Some(s) = q.take() {
        t.push_str(": ");
        t.push_str(&s.to_string());
    }
    t
}

impl Dienst {
    async fn senden(
        &self,
        anfrage: reqwest::RequestBuilder,
    ) -> Result<IntakeAnzeige, DienstFehler> {
        let antwort = anfrage
            .bearer_auth(&self.schluessel)
            .send()
            .await
            .map_err(|e| DienstFehler::NichtErreichbar(netzfehler(&e)))?;
        let status = antwort.status();
        let body = antwort
            .bytes()
            .await
            .map_err(|e| DienstFehler::NichtErreichbar(netzfehler(&e)))?;
        uebersetzen(status, &body)
    }

    /// `POST /v1/intake` ohne `hoechstalter_s`: der Dienst ruft in jedem Fall ab.
    pub async fn intake_anstossen(
        &self,
        quelle: &str,
        parametersatz: &Value,
    ) -> Result<IntakeAnzeige, DienstFehler> {
        let url = self.basis.join("v1/intake").expect("feste Adresse");
        let body = serde_json::json!({ "quelle": quelle, "parametersatz": parametersatz });
        self.senden(
            self.client
                .post(url)
                .header(reqwest::header::CONTENT_TYPE, "application/json")
                .body(body.to_string()),
        )
        .await
    }

    /// `GET /v1/intake/{id}`.
    pub async fn intake_stand(&self, id: i64) -> Result<IntakeAnzeige, DienstFehler> {
        let url = self
            .basis
            .join(&format!("v1/intake/{id}"))
            .expect("feste Adresse");
        self.senden(self.client.get(url)).await
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use axum::Router;
    use axum::http::HeaderMap;
    use axum::routing::{get, post};
    use std::sync::Mutex;

    #[test]
    fn uebersetzung_der_intake_antworten() {
        let ok = StatusCode::ACCEPTED;
        let a = uebersetzen(
            ok,
            br#"{"id":5,"quelle":"nvd","status":"wartet","angehaengt":false,
                 "fruehestens":"2026-12-15T14:05:00Z","angelegt_am":"2026-12-15T14:00:00Z",
                 "gestartet_am":null,"beendet_am":null,"abgerufen_am":null,"fehler":null}"#,
        )
        .unwrap();
        assert_eq!(a.text, "eingereiht, frühestens 15.12. 14:05 UTC");
        assert!(!a.ende);
        assert_eq!(a.id, Some(5));
        let a = uebersetzen(
            ok,
            br#"{"id":7,"quelle":"nvd","status":"laeuft","angehaengt":true,
                 "fruehestens":null,"gestartet_am":"2026-12-15T14:00:00Z"}"#,
        )
        .unwrap();
        assert_eq!(
            a.text,
            "angehängt an laufenden Intake 7; läuft seit 15.12. 14:00 UTC"
        );
        let a = uebersetzen(
            StatusCode::OK,
            br#"{"id":7,"quelle":"nvd","status":"fehlgeschlagen","fehler":"HTTP 503"}"#,
        )
        .unwrap();
        assert_eq!(
            (a.text.as_str(), a.ende),
            ("fehlgeschlagen: HTTP 503", true)
        );
        let a = uebersetzen(
            StatusCode::OK,
            br#"{"frisch_genug":true,"quelle":"nvd","abgerufen_am":"2026-12-15T10:00:00Z","alter_s":5}"#,
        )
        .unwrap();
        assert!(a.text.starts_with("kein Abruf nötig") && a.ende);
    }

    #[test]
    fn uebersetzung_der_fehler() {
        let f = |s: u16, b: &[u8]| uebersetzen(StatusCode::from_u16(s).unwrap(), b).unwrap_err();
        assert_eq!(
            f(404, br#"{"fehler":"unbekannt: Intake 9"}"#),
            DienstFehler::Unbekannt
        );
        assert_eq!(
            f(404, br#"{"fehler":"unbekannt: Quelle xy"}"#).text(),
            "abgelehnt: unbekannt: Quelle xy"
        );
        assert_eq!(
            f(400, br#"{"fehler":"parametersatz muss ein Objekt sein"}"#).text(),
            "abgelehnt: parametersatz muss ein Objekt sein"
        );
        assert!(f(401, b"").text().contains("zweite Instanz"));
        assert!(f(403, b"").text().contains("ohne Recht intake"));
        assert_eq!(
            f(503, b"kein json").text(),
            "Dienst meldet 503 Service Unavailable: ohne Fehlertext"
        );
        assert!(uebersetzen(StatusCode::OK, b"{}").is_err());
    }

    #[test]
    fn datenbankzeile_als_rueckfall() {
        let z = IntakeZeile {
            id: 3,
            quelle_id: "nvd".into(),
            parametersatz: serde_json::json!({}),
            ausloeser: "anforderung".into(),
            status: "laeuft".into(),
            fruehestens: None,
            angelegt_am: OffsetDateTime::UNIX_EPOCH,
            gestartet_am: None,
            beendet_am: None,
            abgerufen_am: None,
            fehler: None,
        };
        let a = aus_zeile(&z);
        assert!(a.ende && a.text.contains("laut Datenbank") && a.herkunft == "Datenbank");
    }

    /// Fake-Dienst: merkt sich Körper und Bearer, antwortet wie die API.
    pub(crate) async fn fake() -> (Dienst, std::sync::Arc<Mutex<Vec<(String, String)>>>) {
        let gesehen = std::sync::Arc::new(Mutex::new(Vec::new()));
        let g1 = gesehen.clone();
        let g2 = gesehen.clone();
        let app = Router::new()
            .route(
                "/v1/intake",
                post(move |h: HeaderMap, body: String| async move {
                    let auth = h["authorization"].to_str().unwrap().to_owned();
                    g1.lock().unwrap().push((auth, body));
                    (
                        axum::http::StatusCode::ACCEPTED,
                        r#"{"id":42,"quelle":"cisa_kev","status":"wartet","angehaengt":true,
                            "fruehestens":null}"#,
                    )
                }),
            )
            .route(
                "/v1/intake/{id}",
                get(move |axum::extract::Path(id): axum::extract::Path<i64>, h: HeaderMap| async move {
                    g2.lock()
                        .unwrap()
                        .push((h["authorization"].to_str().unwrap().to_owned(), id.to_string()));
                    if id == 42 {
                        (
                            axum::http::StatusCode::OK,
                            r#"{"id":42,"quelle":"cisa_kev","status":"fertig",
                                "abgerufen_am":"2026-12-15T12:00:00Z"}"#
                                .to_owned(),
                        )
                    } else {
                        (
                            axum::http::StatusCode::NOT_FOUND,
                            format!(r#"{{"fehler":"unbekannt: Intake {id}"}}"#),
                        )
                    }
                }),
            );
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let basis = Url::parse(&format!("http://{}/", l.local_addr().unwrap())).unwrap();
        tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
        (
            DienstZiel::fuer_test(basis).mit_schluessel("qw_test".into()),
            gesehen,
        )
    }

    #[tokio::test]
    async fn gegen_fake_dienst() {
        let (d, gesehen) = fake().await;
        let a = d
            .intake_anstossen("cisa_kev", &serde_json::json!({"cve": "CVE-2026-1"}))
            .await
            .unwrap();
        assert_eq!(a.text, "angehängt an laufenden Intake 42; eingereiht");
        let (auth, body) = gesehen.lock().unwrap()[0].clone();
        assert_eq!(auth, "Bearer qw_test");
        let body: Value = serde_json::from_str(&body).unwrap();
        assert_eq!(
            body,
            serde_json::json!({"quelle": "cisa_kev", "parametersatz": {"cve": "CVE-2026-1"}}),
            "ohne hoechstalter_s: Abruf wird erzwungen"
        );
        assert!(d.intake_stand(42).await.unwrap().ende);
        assert_eq!(
            d.intake_stand(43).await.unwrap_err(),
            DienstFehler::Unbekannt
        );
    }

    #[tokio::test]
    async fn dienst_nicht_erreichbar() {
        // freier Port: Listener binden und sofort schließen
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let basis = Url::parse(&format!("http://{}/", l.local_addr().unwrap())).unwrap();
        drop(l);
        let d = DienstZiel::fuer_test(basis).mit_schluessel("qw_x".into());
        let e = d.intake_stand(1).await.unwrap_err();
        assert!(matches!(e, DienstFehler::NichtErreichbar(_)), "{e:?}");
        assert!(
            e.text()
                .starts_with("Intake nicht möglich: Dienst nicht erreichbar")
        );
    }

    fn testzert(name: &str) -> std::path::PathBuf {
        std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("testdaten")
            .join(name)
    }

    #[test]
    fn name_aus_dem_zertifikat_ohne_platzhalter() {
        let adresse: SocketAddr = "127.0.0.1:8470".parse().unwrap();
        let z = DienstZiel::neu(adresse, &testzert("zert_mit_namen.pem"), None).unwrap();
        assert_eq!(z.basis.as_str(), "https://quellwerk.example.internal:8470/");
        assert_eq!(
            z.beschreibung,
            "quellwerk.example.internal:8470 → 127.0.0.1:8470"
        );
        let e = DienstZiel::neu(adresse, &testzert("zert_nur_platzhalter.pem"), None)
            .err()
            .unwrap();
        assert!(e.contains("--dienst-name"), "{e}");
        let z = DienstZiel::neu(
            adresse,
            &testzert("zert_nur_platzhalter.pem"),
            Some("qw.example.internal"),
        )
        .unwrap();
        assert_eq!(z.basis.as_str(), "https://qw.example.internal:8470/");
        assert!(DienstZiel::neu(adresse, &testzert("fehlt.pem"), None).is_err());
    }

    #[test]
    fn ca_neben_dem_zertifikat_wird_geladen() {
        let adresse: SocketAddr = "127.0.0.1:8470".parse().unwrap();
        let dir = std::env::temp_dir().join(format!("qw_ca_test_{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let zert = dir.join("zertifikat.pem");
        std::fs::copy(testzert("zert_mit_namen.pem"), &zert).unwrap();
        // ohne ca.pem: wie bisher
        assert!(DienstZiel::neu(adresse, &zert, None).is_ok());
        // kaputte ca.pem wird gemeldet (sie wird also wirklich gelesen)
        std::fs::write(
            dir.join("ca.pem"),
            "-----BEGIN CERTIFICATE-----\n!!!\n-----END CERTIFICATE-----\n",
        )
        .unwrap();
        let e = DienstZiel::neu(adresse, &zert, None).err().unwrap();
        assert!(e.contains("CA-Zertifikat"), "{e}");
        // gültige ca.pem (hier dasselbe Testzertifikat): geht, Name bleibt der des Blatts
        std::fs::copy(testzert("zert_mit_namen.pem"), dir.join("ca.pem")).unwrap();
        assert!(DienstZiel::neu(adresse, &zert, None).is_ok());
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn ohne_tls_kein_ziel() {
        let k = KonfigAuszug::aus_text("[api]\nadresse = \"127.0.0.1:8470\"\n").unwrap();
        let e = DienstZiel::aus_konfig(&k, None).err().unwrap();
        assert!(e.contains("ohne TLS"));
    }
}
