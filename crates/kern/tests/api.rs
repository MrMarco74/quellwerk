//! Rechte und Herkunft der API gegen PostgreSQL + TimescaleDB (ohne Port, per
//! `oneshot` auf dem Router). `#[ignore]` ohne DATABASE_URL.
//!
//! Abnahme S1-M6: ohne Schlüssel kein Zugriff; ein Lese-Schlüssel kann weder
//! bewerten noch einen Intake anstoßen; eine Bewertung landet nur in
//! `bewertung`; jeder Datensatz einer Antwort trägt Herkunft.

use std::str::FromStr;
use std::sync::Arc;
use std::time::Duration;

use abrufer::fake::{FakeAbrufer, Protokoll};
use abrufer::{Abrufer, Auftrag, IntakeBuch, Planer, Systemuhr, Uhr};
use axum::Router;
use axum::body::Body;
use axum::http::{Method, Request, StatusCode, header};
use kern::api::{ApiZustand, router};
use kern::{DbAblage, DbBuch, Konfig, quellen_anlegen};
use modell::Recht;
use serde_json::{Value, json};
use speicher::{Rohablage, Speicher, schluessel_hash};
use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
use sqlx::{AssertSqlSafe, ConnectOptions};
use tower::ServiceExt;

const KONFIG: &str = r#"
[allgemein]
max_abrufe = 4
max_schreiben = 1

[anbieter.test]
anfragen = 100
fenster_s = 1
parallel = 2

[quelle.test_q]
anbieter = "test"
stufe = "A"
takt_s = 3600
nutzung = "offen"
"#;

const LESEN: &str = "qw_lesen0000000000000000000000000000000000000000000000000000000000";
const BEWERTEN: &str = "qw_bewerten000000000000000000000000000000000000000000000000000000";
const INTAKE: &str = "qw_intake00000000000000000000000000000000000000000000000000000000";
const OHNE_LESEN: &str = "qw_ohnelesen00000000000000000000000000000000000000000000000000000";

async fn aufruf(
    app: &Router,
    methode: Method,
    pfad: &str,
    schluessel: Option<&str>,
    body: Option<Value>,
) -> (StatusCode, Value) {
    let mut req = Request::builder().method(methode).uri(pfad);
    if let Some(s) = schluessel {
        req = req.header(header::AUTHORIZATION, format!("Bearer {s}"));
    }
    let req = match body {
        Some(b) => req
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(b.to_string())),
        None => req.body(Body::empty()),
    }
    .unwrap();
    let antwort = app.clone().oneshot(req).await.unwrap();
    let status = antwort.status();
    let bytes = axum::body::to_bytes(antwort.into_body(), 1 << 24)
        .await
        .unwrap();
    let wert = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    (status, wert)
}

/// Zeilenzahl aller Tabellen außer `bewertung` (und der Migrationsliste).
async fn bestand(s: &Speicher) -> Vec<(String, i64)> {
    let tabellen: Vec<(String,)> = sqlx::query_as(
        "SELECT table_name::text FROM information_schema.tables \
         WHERE table_schema = 'public' AND table_type = 'BASE TABLE' \
         AND table_name NOT IN ('bewertung', '_sqlx_migrations') ORDER BY 1",
    )
    .fetch_all(s.pool())
    .await
    .unwrap();
    let mut z = Vec::new();
    for (t,) in tabellen {
        let (n,): (i64,) = sqlx::query_as(AssertSqlSafe(format!("SELECT count(*) FROM \"{t}\"")))
            .fetch_one(s.pool())
            .await
            .unwrap();
        z.push((t, n));
    }
    z
}

async fn zaehlen(s: &Speicher, sql: &'static str) -> i64 {
    let (n,): (i64,) = sqlx::query_as(sql).fetch_one(s.pool()).await.unwrap();
    n
}

/// Prüft, dass jeder Datensatz `herkunft` mit Quelle, Stufe und
/// Nutzungsbedingung (Quelldaten) bzw. Werkzeug (Bewertungen) trägt.
fn herkunft_pruefen(pfad: &str, antwort: &Value) -> usize {
    let daten = antwort["daten"]
        .as_array()
        .unwrap_or_else(|| panic!("{pfad}: keine daten"));
    for d in daten {
        let h = &d["herkunft"];
        assert!(h.is_object(), "{pfad}: Datensatz ohne herkunft: {d}");
        if d["bewertung"] == json!(true) {
            assert!(h["werkzeug"].is_string(), "{pfad}: {d}");
            continue;
        }
        assert_eq!(h["quelle"], json!("test_q"), "{pfad}: {d}");
        assert_eq!(h["stufe"], json!("A"), "{pfad}: {d}");
        assert!(h["nutzungsbedingungen"].is_string(), "{pfad}: {d}");
        assert_eq!(h["nutzung"], json!("offen"), "{pfad}: {d}");
        assert!(h["anbieter"].is_string(), "{pfad}: {d}");
        if d.get("schluessel").is_some() {
            assert!(h["abgerufen_von"].is_string(), "{pfad}: {d}");
            assert!(h["rohdatei"]["sha256"].is_string(), "{pfad}: {d}");
        }
    }
    daten.len()
}

#[tokio::test]
#[ignore = "braucht DATABASE_URL (PostgreSQL 16 + TimescaleDB)"]
async fn rechte_und_herkunft() {
    let url = std::env::var("DATABASE_URL").expect("DATABASE_URL");
    let basis = PgConnectOptions::from_str(&url).unwrap();
    let name = format!("qw_kern_api_{}", std::process::id());
    let mut admin = basis.connect().await.unwrap();
    sqlx::raw_sql(AssertSqlSafe(format!("CREATE DATABASE {name}")))
        .execute(&mut admin)
        .await
        .unwrap();
    let pool = PgPoolOptions::new()
        .max_connections(4)
        .connect_with(basis.clone().database(&name))
        .await
        .unwrap();
    let speicher = Speicher::aus_pool(pool);
    speicher.migrieren().await.unwrap();
    let konfig = Konfig::aus_text(KONFIG).unwrap();
    quellen_anlegen(&speicher, &konfig).await.unwrap();
    let dir = std::env::temp_dir().join(format!("quellwerk_kern_api_{}", std::process::id()));
    let rohablage = Arc::new(Rohablage::neu(&dir).unwrap());
    let uhr: Arc<dyn Uhr> = Arc::new(Systemuhr);
    let buch: Arc<dyn IntakeBuch> = Arc::new(DbBuch {
        speicher: speicher.clone(),
    });
    let planer = Planer::neu(
        Arc::new(konfig.limits()),
        Arc::new(DbAblage {
            speicher: speicher.clone(),
            rohablage: Arc::clone(&rohablage),
        }),
        Arc::clone(&buch),
        Arc::clone(&uhr),
        konfig.planer_konfig(),
    );
    // Ein Abruf mit Datei, damit es Sätze mit Herkunft gibt.
    let p = Protokoll::neu();
    let mut fake = FakeAbrufer::neu("test_q", "test", 1, &p);
    fake.dauer = Duration::ZERO;
    fake.fester_inhalt = Some(b"a=1\nb=2\n".to_vec());
    let fake: Arc<dyn Abrufer> = Arc::new(fake);
    planer.lauf(&fake, &Auftrag::default()).await.unwrap();
    planer.anmelden(Arc::clone(&fake));

    for (werkzeug, schluessel, rechte) in [
        ("cyberlage", LESEN, &[Recht::Lesen][..]),
        ("sentinel", BEWERTEN, &[Recht::Lesen, Recht::Bewerten][..]),
        ("report", INTAKE, &[Recht::Lesen, Recht::Intake][..]),
        ("nurbewerten", OHNE_LESEN, &[Recht::Bewerten][..]),
    ] {
        speicher
            .schluessel_anlegen(werkzeug, &schluessel_hash(schluessel), rechte, None)
            .await
            .unwrap()
            .unwrap();
    }

    let app = router(Arc::new(ApiZustand {
        speicher: speicher.clone(),
        rohablage,
        planer,
        buch,
        uhr,
        max_warten: Duration::from_secs(2),
        durchsuchbar: ["test_q".to_owned()].into(),
    }));

    // Rohdatei-Kennung über eine Leseanfrage.
    let (s, satz) = aufruf(
        &app,
        Method::GET,
        "/v1/quellen/test_q/satz?schluessel=a",
        Some(LESEN),
        None,
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{satz}");
    let rohdatei = satz["daten"][0]["herkunft"]["rohdatei"]["id"]
        .as_i64()
        .unwrap();

    let lesend = [
        "/v1/quellen".to_owned(),
        "/v1/frische".to_owned(),
        "/v1/objekt?art=paket&schluessel=a".to_owned(),
        "/v1/objekt?art=paket&schluessel=a&stichtag=2099-01-01T00:00:00Z".to_owned(),
        "/v1/quellen/test_q/satz?schluessel=a".to_owned(),
        "/v1/quellen/test_q/stand".to_owned(),
        "/v1/quellen/test_q/aenderungen?seit=2000-01-01T00:00:00Z".to_owned(),
        "/v1/quellen/test_q/liste?von=2000-01-01T00:00:00Z".to_owned(),
        "/v1/quellen/test_q/suche?text=abc".to_owned(),
        "/v1/quellen/test_q/rohdateien".to_owned(),
        format!("/v1/rohdateien/{rohdatei}/inhalt"),
        "/v1/bewertungen?gegenstand_art=cve&gegenstand=CVE-2026-0001".to_owned(),
    ];
    let bewertung = json!({
        "gegenstand_art": "cve",
        "gegenstand": "CVE-2026-0001",
        "art": "ssvc",
        "inhalt": {"entscheidung": "track"},
        "modell": "lokal",
        "grundlage": [{"quelle": "test_q", "schluessel": "a"}]
    });
    let intake = json!({"quelle": "test_q", "parametersatz": {}});

    // 1. Ohne, mit falschem oder falsch übergebenem Schlüssel: 401 überall.
    let falsch = "qw_falsch000000000000000000000000000000000000000000000000000000000";
    for schluessel in [None, Some(falsch)] {
        for pfad in lesend
            .iter()
            .map(String::as_str)
            .chain(["/v1/intake/1", "/v1/gibtsnicht"])
        {
            let (s, _) = aufruf(&app, Method::GET, pfad, schluessel, None).await;
            assert_eq!(s, StatusCode::UNAUTHORIZED, "GET {pfad}");
        }
        for (pfad, body) in [("/v1/bewertungen", &bewertung), ("/v1/intake", &intake)] {
            let (s, _) = aufruf(&app, Method::POST, pfad, schluessel, Some(body.clone())).await;
            assert_eq!(s, StatusCode::UNAUTHORIZED, "POST {pfad}");
        }
    }
    let (s, _) = aufruf(
        &app,
        Method::GET,
        &format!("/v1/quellen?schluessel={LESEN}"),
        None,
        None,
    )
    .await;
    assert_eq!(
        s,
        StatusCode::UNAUTHORIZED,
        "Schlüssel in der Query zählt nicht"
    );

    // 2. Lese-Schlüssel: alles lesen, mit Herkunft in jedem Datensatz.
    let mut saetze = 0;
    for pfad in &lesend {
        let (s, antwort) = aufruf(&app, Method::GET, pfad, Some(LESEN), None).await;
        assert_eq!(s, StatusCode::OK, "GET {pfad}: {antwort}");
        if !pfad.contains("/inhalt") {
            saetze += herkunft_pruefen(pfad, &antwort);
        }
    }
    assert!(saetze >= 8, "zu wenige Datensätze geprüft: {saetze}");
    // Rohdatei: Herkunft in den Kopfzeilen.
    let req = Request::get(format!("/v1/rohdateien/{rohdatei}/inhalt"))
        .header(header::AUTHORIZATION, format!("Bearer {LESEN}"))
        .body(Body::empty())
        .unwrap();
    let antwort = app.clone().oneshot(req).await.unwrap();
    for k in [
        "x-quellwerk-quelle",
        "x-quellwerk-stufe",
        "x-quellwerk-nutzungsbedingungen",
        "x-quellwerk-herkunft-url",
        "x-quellwerk-abgerufen",
    ] {
        assert!(antwort.headers().contains_key(k), "Kopfzeile {k} fehlt");
    }

    // ... aber weder bewerten noch Intake anstoßen; die Ablehnung steht im Protokoll.
    let vorher = bestand(&speicher).await;
    let (s, _) = aufruf(
        &app,
        Method::POST,
        "/v1/bewertungen",
        Some(LESEN),
        Some(bewertung.clone()),
    )
    .await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    let (s, _) = aufruf(
        &app,
        Method::POST,
        "/v1/intake",
        Some(LESEN),
        Some(intake.clone()),
    )
    .await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    assert_eq!(
        zaehlen(&speicher, "SELECT count(*) FROM bewertung").await,
        0
    );
    assert_eq!(zaehlen(&speicher, "SELECT count(*) FROM intake").await, 0);
    let (werkzeug, ergebnis): (String, String) = sqlx::query_as(
        "SELECT werkzeug, ergebnis::text FROM intake_anfrage ORDER BY id DESC LIMIT 1",
    )
    .fetch_one(speicher.pool())
    .await
    .unwrap();
    assert_eq!(
        (werkzeug.as_str(), ergebnis.as_str()),
        ("cyberlage", "abgelehnt")
    );
    let nachher = bestand(&speicher).await;
    let geaendert: Vec<_> = vorher
        .iter()
        .zip(&nachher)
        .filter(|(a, b)| a != b)
        .map(|(a, _)| a.0.as_str())
        .collect();
    assert_eq!(geaendert, ["intake_anfrage"]);

    // 3. Schlüssel ohne Leserecht: kein lesender Aufruf.
    for pfad in lesend.iter().map(String::as_str).chain(["/v1/intake/1"]) {
        let (s, _) = aufruf(&app, Method::GET, pfad, Some(OHNE_LESEN), None).await;
        assert_eq!(s, StatusCode::FORBIDDEN, "GET {pfad}");
    }

    // 4. Bewerten: landet nur in `bewertung`, Werkzeug aus dem Schlüssel.
    let vorher = bestand(&speicher).await;
    let mut mit_werkzeug = bewertung.clone();
    mit_werkzeug["werkzeug"] = json!("cyberlage");
    let (s, _) = aufruf(
        &app,
        Method::POST,
        "/v1/bewertungen",
        Some(BEWERTEN),
        Some(mit_werkzeug),
    )
    .await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "Feld werkzeug wird abgelehnt");
    let (s, antwort) = aufruf(
        &app,
        Method::POST,
        "/v1/bewertungen",
        Some(BEWERTEN),
        Some(bewertung.clone()),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{antwort}");
    assert_eq!(antwort["werkzeug"], json!("sentinel"));
    let (s, _) = aufruf(
        &app,
        Method::POST,
        "/v1/intake",
        Some(BEWERTEN),
        Some(intake.clone()),
    )
    .await;
    assert_eq!(s, StatusCode::FORBIDDEN, "bewerten erlaubt keinen Intake");
    assert_eq!(
        zaehlen(&speicher, "SELECT count(*) FROM bewertung").await,
        1
    );
    let (w,): (String,) = sqlx::query_as("SELECT werkzeug FROM bewertung")
        .fetch_one(speicher.pool())
        .await
        .unwrap();
    assert_eq!(w, "sentinel");
    let nachher = bestand(&speicher).await;
    let geaendert: Vec<_> = vorher
        .iter()
        .zip(&nachher)
        .filter(|(a, b)| a != b)
        .map(|(a, _)| a.0.as_str())
        .collect();
    assert_eq!(geaendert, ["intake_anfrage"], "nur die Intake-Ablehnung");
    let (_, liste) = aufruf(
        &app,
        Method::GET,
        "/v1/bewertungen?gegenstand_art=cve&gegenstand=CVE-2026-0001",
        Some(LESEN),
        None,
    )
    .await;
    assert_eq!(herkunft_pruefen("bewertungen", &liste), 1);
    assert_eq!(liste["daten"][0]["herkunft"]["werkzeug"], json!("sentinel"));

    // Der Intake-Schlüssel kann nicht bewerten, aber anfordern.
    let (s, _) = aufruf(
        &app,
        Method::POST,
        "/v1/bewertungen",
        Some(INTAKE),
        Some(bewertung.clone()),
    )
    .await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    let (s, antwort) = aufruf(
        &app,
        Method::POST,
        "/v1/intake",
        Some(INTAKE),
        Some(json!({"quelle": "test_q", "warten_s": 2})),
    )
    .await;
    assert!(
        s == StatusCode::ACCEPTED || s == StatusCode::OK,
        "{s} {antwort}"
    );
    assert_eq!(antwort["herkunft"]["stufe"], json!("A"), "{antwort}");
    assert!(
        antwort["herkunft"]["nutzungsbedingungen"].is_string(),
        "{antwort}"
    );
    if s == StatusCode::ACCEPTED {
        let id = antwort["id"].as_i64().unwrap();
        let (s, stand) = aufruf(
            &app,
            Method::GET,
            &format!("/v1/intake/{id}"),
            Some(LESEN),
            None,
        )
        .await;
        assert_eq!(s, StatusCode::OK, "{stand}");
        assert_eq!(stand["herkunft"]["quelle"], json!("test_q"), "{stand}");
    }
    // Frisch genug (eben abgerufen): ebenfalls mit Herkunft.
    let (s, frisch) = aufruf(
        &app,
        Method::POST,
        "/v1/intake",
        Some(INTAKE),
        Some(json!({"quelle": "test_q", "hoechstalter_s": 86400})),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{frisch}");
    assert_eq!(frisch["herkunft"]["stufe"], json!("A"), "{frisch}");
    let (s, _) = aufruf(
        &app,
        Method::POST,
        "/v1/intake",
        Some(INTAKE),
        Some(json!({"quelle": "gibtsnicht"})),
    )
    .await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    assert_eq!(
        zaehlen(&speicher, "SELECT count(*) FROM bewertung").await,
        1
    );

    speicher.pool().close().await;
    sqlx::raw_sql(AssertSqlSafe(format!(
        "DROP DATABASE IF EXISTS {name} WITH (FORCE)"
    )))
    .execute(&mut admin)
    .await
    .unwrap();
    let _ = std::fs::remove_dir_all(&dir);
}

const KONFIG_CVE: &str = r#"
[allgemein]
max_abrufe = 4
max_schreiben = 1

[anbieter.test]
anfragen = 100
fenster_s = 1

[quelle.cve_org]
anbieter = "test"
stufe = "B"
takt_s = 3600

[quelle.cisa_kev]
anbieter = "test"
stufe = "A"
takt_s = 3600

[quelle.vulncheck_kev]
anbieter = "test"
stufe = "B"
takt_s = 3600
"#;

/// Aufruf mit Kopfzeilen; liefert Status, ETag und JSON.
async fn aufruf_kopf(
    app: &Router,
    pfad: &str,
    schluessel: &str,
    if_none_match: Option<&str>,
) -> (StatusCode, Option<String>, Value) {
    let mut req = Request::get(pfad).header(header::AUTHORIZATION, format!("Bearer {schluessel}"));
    if let Some(e) = if_none_match {
        req = req.header(header::IF_NONE_MATCH, e);
    }
    let antwort = app
        .clone()
        .oneshot(req.body(Body::empty()).unwrap())
        .await
        .unwrap();
    let status = antwort.status();
    let etag = antwort
        .headers()
        .get(header::ETAG)
        .map(|v| v.to_str().unwrap().to_owned());
    let bytes = axum::body::to_bytes(antwort.into_body(), 1 << 24)
        .await
        .unwrap();
    (
        status,
        etag,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

/// Sammelabfrage `/v1/cve`: viele CVEs auf einmal, Quellstand, ETag/304,
/// lizenzierte Quelle nur auf Wunsch, Grenzen und Rechte.
#[tokio::test]
#[ignore = "braucht DATABASE_URL (PostgreSQL 16 + TimescaleDB)"]
async fn cve_sammelabfrage() {
    let url = std::env::var("DATABASE_URL").expect("DATABASE_URL");
    let basis = PgConnectOptions::from_str(&url).unwrap();
    let name = format!("qw_kern_cve_{}", std::process::id());
    let mut admin = basis.connect().await.unwrap();
    sqlx::raw_sql(AssertSqlSafe(format!("CREATE DATABASE {name}")))
        .execute(&mut admin)
        .await
        .unwrap();
    let pool = PgPoolOptions::new()
        .max_connections(4)
        .connect_with(basis.clone().database(&name))
        .await
        .unwrap();
    let speicher = Speicher::aus_pool(pool);
    speicher.migrieren().await.unwrap();
    let konfig = Konfig::aus_text(KONFIG_CVE).unwrap();
    quellen_anlegen(&speicher, &konfig).await.unwrap();
    let dir = std::env::temp_dir().join(format!("quellwerk_kern_cve_{}", std::process::id()));
    let rohablage = Arc::new(Rohablage::neu(&dir).unwrap());
    let uhr: Arc<dyn Uhr> = Arc::new(Systemuhr);
    let buch: Arc<dyn IntakeBuch> = Arc::new(DbBuch {
        speicher: speicher.clone(),
    });
    let planer = Planer::neu(
        Arc::new(konfig.limits()),
        Arc::new(DbAblage {
            speicher: speicher.clone(),
            rohablage: Arc::clone(&rohablage),
        }),
        Arc::clone(&buch),
        Arc::clone(&uhr),
        konfig.planer_konfig(),
    );

    let t1 = time::OffsetDateTime::now_utc() - time::Duration::hours(2);
    let satz = |q: &str, k: &str, inhalt: Value| speicher::NeuerRohsatz {
        quelle_id: q.into(),
        schluessel: k.into(),
        quellzeit: None,
        inhalt,
        rohdatei_id: None,
    };
    speicher
        .rohsaetze_schreiben(
            t1,
            &[
                satz(
                    "cve_org",
                    "CVE-2026-0001",
                    json!({"dataType": "CVE_RECORD", "n": 1}),
                ),
                satz(
                    "cve_org",
                    "CVE-2026-0002",
                    json!({"dataType": "CVE_RECORD", "n": 2}),
                ),
                satz(
                    "cisa_kev",
                    "CVE-2026-0001",
                    json!({"cveID": "CVE-2026-0001"}),
                ),
                satz(
                    "vulncheck_kev",
                    "CVE-2026-0001",
                    json!({"cve": ["CVE-2026-0001"]}),
                ),
            ],
        )
        .await
        .unwrap();
    speicher.frische_erfolg("cisa_kev", t1).await.unwrap();
    speicher
        .schluessel_anlegen("yads", &schluessel_hash(LESEN), &[Recht::Lesen], None)
        .await
        .unwrap()
        .unwrap();
    speicher
        .schluessel_anlegen(
            "nurbewerten",
            &schluessel_hash(OHNE_LESEN),
            &[Recht::Bewerten],
            None,
        )
        .await
        .unwrap()
        .unwrap();
    let app = router(Arc::new(ApiZustand {
        speicher: speicher.clone(),
        rohablage,
        planer,
        buch,
        uhr,
        max_warten: Duration::from_secs(2),
        durchsuchbar: Default::default(),
    }));

    // 1. Drei IDs (eine unbekannt, eine klein geschrieben): Reihenfolge der
    //    Anfrage, Standardquellen ohne VulnCheck, Herkunft je Satz.
    let pfad = "/v1/cve?ids=cve-2026-0001,CVE-2026-0002,CVE-2026-9999";
    let (s, etag, a) = aufruf_kopf(&app, pfad, LESEN, None).await;
    assert_eq!(s, StatusCode::OK, "{a}");
    let etag = etag.expect("ETag fehlt");
    let ids: Vec<&str> = a["daten"]
        .as_array()
        .unwrap()
        .iter()
        .map(|d| d["cve"].as_str().unwrap())
        .collect();
    assert_eq!(ids, ["CVE-2026-0001", "CVE-2026-0002", "CVE-2026-9999"]);
    let quellen_1: Vec<&str> = a["daten"][0]["saetze"]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| s["quelle"].as_str().unwrap())
        .collect();
    assert_eq!(quellen_1, ["cisa_kev", "cve_org"], "ohne vulncheck_kev");
    assert_eq!(a["daten"][1]["saetze"].as_array().unwrap().len(), 1);
    assert_eq!(a["daten"][2]["saetze"], json!([]));
    for s in a["daten"][0]["saetze"].as_array().unwrap() {
        assert!(s["herkunft"]["stufe"].is_string(), "{s}");
        assert!(s["herkunft"]["abgerufen_von"].is_string(), "{s}");
    }
    // Quellstand: nvd fehlt in dieser Installation und wird übergangen.
    let stand: Vec<(&str, bool)> = a["quellen"]
        .as_array()
        .unwrap()
        .iter()
        .map(|q| {
            (
                q["quelle"].as_str().unwrap(),
                q["letzter_erfolg"].is_string(),
            )
        })
        .collect();
    assert_eq!(stand, [("cve_org", false), ("cisa_kev", true)]);

    // 2. Gleicher Stand: 304 ohne Körper; nach einer neuen Version neues ETag.
    let (s, e2, _) = aufruf_kopf(&app, pfad, LESEN, Some(&etag)).await;
    assert_eq!(s, StatusCode::NOT_MODIFIED);
    assert_eq!(e2.as_deref(), Some(etag.as_str()));
    speicher
        .rohsaetze_schreiben(
            time::OffsetDateTime::now_utc(),
            &[satz(
                "cve_org",
                "CVE-2026-0002",
                json!({"dataType": "CVE_RECORD", "n": 3}),
            )],
        )
        .await
        .unwrap();
    let (s, e3, _) = aufruf_kopf(&app, pfad, LESEN, Some(&etag)).await;
    assert_eq!(s, StatusCode::OK);
    assert_ne!(e3.as_deref(), Some(etag.as_str()));

    // 3. Lizenzierte Quelle nur ausdrücklich; unbekannte Quelle 404.
    let (s, _, a) = aufruf_kopf(
        &app,
        "/v1/cve?ids=CVE-2026-0001&quellen=vulncheck_kev",
        LESEN,
        None,
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(a["daten"][0]["saetze"][0]["quelle"], json!("vulncheck_kev"));
    let (s, _, _) = aufruf_kopf(&app, "/v1/cve?ids=CVE-2026-0001&quellen=epss", LESEN, None).await;
    assert_eq!(s, StatusCode::NOT_FOUND);

    // 4. Grenzen und Fehler: zu viele, ungültig, fehlend, unbekannter Parameter.
    let zuviel: Vec<String> = (0..=kern::api::CVE_MAX)
        .map(|i| format!("CVE-2026-{i:05}"))
        .collect();
    for p in [
        format!("/v1/cve?ids={}", zuviel.join(",")),
        "/v1/cve?ids=CVE-2026-0001,nix".to_owned(),
        "/v1/cve".to_owned(),
        "/v1/cve?ids=CVE-2026-0001&stichtag=2026-01-01T00:00:00Z".to_owned(),
    ] {
        let (s, _, a) = aufruf_kopf(&app, &p, LESEN, None).await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "{p}: {a}");
        assert!(a["fehler"].is_string(), "{p}: {a}");
    }

    // 5. Rechte: ohne Schlüssel 401, ohne Leserecht 403.
    let (s, _) = aufruf(&app, Method::GET, pfad, None, None).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    let (s, _, _) = aufruf_kopf(&app, pfad, OHNE_LESEN, None).await;
    assert_eq!(s, StatusCode::FORBIDDEN);

    speicher.pool().close().await;
    sqlx::raw_sql(AssertSqlSafe(format!(
        "DROP DATABASE IF EXISTS {name} WITH (FORCE)"
    )))
    .execute(&mut admin)
    .await
    .unwrap();
    let _ = std::fs::remove_dir_all(&dir);
}

/// Folgt `naechster_cursor` bis zur letzten Seite und sammelt die Schlüssel.
async fn alle_seiten(app: &Router, basis: &str) -> Vec<String> {
    let mut schluessel = Vec::new();
    let mut pfad = basis.to_owned();
    // Ein mitgegebener Start-Cursor gilt nur für die erste Seite.
    let basis = basis.split("&cursor=").next().unwrap_or(basis);
    for _ in 0..20 {
        let (s, a) = aufruf(app, Method::GET, &pfad, Some(LESEN), None).await;
        assert_eq!(s, StatusCode::OK, "{pfad}: {a}");
        let daten = a["daten"].as_array().unwrap();
        assert!(daten.len() <= 2, "{pfad}: {a}");
        schluessel.extend(
            daten
                .iter()
                .map(|d| d["schluessel"].as_str().unwrap().to_owned()),
        );
        match a["naechster_cursor"].as_str() {
            Some(c) => {
                assert_eq!(daten.len(), 2, "Cursor nur bei voller Seite: {a}");
                pfad = format!("{basis}&cursor={c}");
            }
            None => return schluessel,
        }
    }
    panic!("{basis}: Blättern endet nicht");
}

/// Blättern per Cursor mit Präfix-Filter: `/aenderungen` und `/liste` liefern
/// alle Sätze eines Abrufs (gleiche Abrufzeit) genau einmal, ohne die vom
/// Präfix ausgeschlossenen Zählsätze; falsche Cursor und fehlender Anfang 400.
#[tokio::test]
#[ignore = "braucht DATABASE_URL (PostgreSQL 16 + TimescaleDB)"]
async fn blaettern_mit_cursor_und_praefix() {
    let url = std::env::var("DATABASE_URL").expect("DATABASE_URL");
    let basis = PgConnectOptions::from_str(&url).unwrap();
    let name = format!("qw_kern_cursor_{}", std::process::id());
    let mut admin = basis.connect().await.unwrap();
    sqlx::raw_sql(AssertSqlSafe(format!("CREATE DATABASE {name}")))
        .execute(&mut admin)
        .await
        .unwrap();
    let pool = PgPoolOptions::new()
        .max_connections(4)
        .connect_with(basis.clone().database(&name))
        .await
        .unwrap();
    let speicher = Speicher::aus_pool(pool);
    speicher.migrieren().await.unwrap();
    let konfig = Konfig::aus_text(KONFIG).unwrap();
    quellen_anlegen(&speicher, &konfig).await.unwrap();
    let dir = std::env::temp_dir().join(format!("quellwerk_kern_cursor_{}", std::process::id()));
    let rohablage = Arc::new(Rohablage::neu(&dir).unwrap());
    let uhr: Arc<dyn Uhr> = Arc::new(Systemuhr);
    let buch: Arc<dyn IntakeBuch> = Arc::new(DbBuch {
        speicher: speicher.clone(),
    });
    let planer = Planer::neu(
        Arc::new(konfig.limits()),
        Arc::new(DbAblage {
            speicher: speicher.clone(),
            rohablage: Arc::clone(&rohablage),
        }),
        Arc::clone(&buch),
        Arc::clone(&uhr),
        konfig.planer_konfig(),
    );

    // Ein Abruf: fünf CVEs und ein Zählsatz, alle mit derselben Abrufzeit
    // und derselben Quellzeit.
    let jetzt = time::OffsetDateTime::now_utc();
    let abgerufen = jetzt - time::Duration::hours(2);
    let quellzeit = jetzt - time::Duration::hours(3);
    let cves: Vec<String> = (1..=5).map(|i| format!("CVE-2026-000{i}")).collect();
    let saetze: Vec<speicher::NeuerRohsatz> = cves
        .iter()
        .map(String::as_str)
        .chain(["quartal:2026-Q4"])
        .map(|k| speicher::NeuerRohsatz {
            quelle_id: "test_q".into(),
            schluessel: k.into(),
            quellzeit: Some(quellzeit),
            inhalt: json!({ "id": k }),
            rohdatei_id: None,
        })
        .collect();
    speicher
        .rohsaetze_schreiben(abgerufen, &saetze)
        .await
        .unwrap();
    speicher
        .schluessel_anlegen("leser", &schluessel_hash(LESEN), &[Recht::Lesen], None)
        .await
        .unwrap()
        .unwrap();
    let app = router(Arc::new(ApiZustand {
        speicher: speicher.clone(),
        rohablage,
        planer,
        buch,
        uhr,
        max_warten: Duration::from_secs(2),
        durchsuchbar: Default::default(),
    }));

    // 1. /aenderungen: Seiten zu zwei, nur CVEs, jede genau einmal, sortiert.
    let gesehen = alle_seiten(
        &app,
        "/v1/quellen/test_q/aenderungen?seit=2000-01-01T00:00:00Z&praefix=CVE-&limit=2",
    )
    .await;
    assert_eq!(gesehen, cves);
    // Cursor allein (ohne seit) reicht für Folgeseiten.
    let (s, a) = aufruf(
        &app,
        Method::GET,
        "/v1/quellen/test_q/aenderungen?seit=2000-01-01T00:00:00Z&praefix=CVE-&limit=2",
        Some(LESEN),
        None,
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{a}");
    let c = a["naechster_cursor"].as_str().expect("Cursor fehlt");
    let gesehen = alle_seiten(
        &app,
        &format!("/v1/quellen/test_q/aenderungen?praefix=CVE-&limit=2&cursor={c}"),
    )
    .await;
    assert_eq!(gesehen, cves[2..]);

    // 2. /liste: dasselbe über die Zeitreihe.
    let gesehen = alle_seiten(
        &app,
        "/v1/quellen/test_q/liste?von=2000-01-01T00:00:00Z&praefix=CVE-&limit=2",
    )
    .await;
    assert_eq!(gesehen, cves);

    // 3. Ohne Präfix ist der Zählsatz dabei (Gegenprobe zum Filter).
    let (s, a) = aufruf(
        &app,
        Method::GET,
        "/v1/quellen/test_q/aenderungen?seit=2000-01-01T00:00:00Z&limit=10",
        Some(LESEN),
        None,
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{a}");
    assert_eq!(a["daten"].as_array().unwrap().len(), 6, "{a}");
    assert!(a.get("naechster_cursor").is_none(), "Seite nicht voll: {a}");

    // 4. Fehler: unsinniger Cursor, weder seit noch cursor, leerer Präfix.
    for p in [
        "/v1/quellen/test_q/aenderungen?cursor=kaputt&limit=2",
        "/v1/quellen/test_q/aenderungen?cursor=7a7a&limit=2",
        "/v1/quellen/test_q/aenderungen?limit=2",
        "/v1/quellen/test_q/aenderungen?seit=2000-01-01T00:00:00Z&praefix=",
        "/v1/quellen/test_q/liste?von=2000-01-01T00:00:00Z&cursor=kaputt",
    ] {
        let (s, a) = aufruf(&app, Method::GET, p, Some(LESEN), None).await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "{p}: {a}");
        assert!(a["fehler"].is_string(), "{p}: {a}");
    }

    speicher.pool().close().await;
    sqlx::raw_sql(AssertSqlSafe(format!(
        "DROP DATABASE IF EXISTS {name} WITH (FORCE)"
    )))
    .execute(&mut admin)
    .await
    .unwrap();
    let _ = std::fs::remove_dir_all(&dir);
}

const KONFIG_SUCHE: &str = r#"
[allgemein]
max_abrufe = 4
max_schreiben = 1

[anbieter.test]
anfragen = 100
fenster_s = 1

[quelle.sigmahq]
anbieter = "test"
stufe = "B"
takt_s = 3600
suche = true

[quelle.cve_org]
anbieter = "test"
stufe = "B"
takt_s = 3600
"#;

/// Inhaltssuche `/v1/quellen/{quelle}/suche`: nur aktueller Stand, Teiltext
/// ohne Groß-/Kleinschreibung, Platzhalter und SQL-Zeichen wörtlich, Feld
/// `text` vor dem ganzen Inhalt, Blättern, Freischaltung und Grenzen.
#[tokio::test]
#[ignore = "braucht DATABASE_URL (PostgreSQL 16 + TimescaleDB)"]
async fn inhaltssuche() {
    let url = std::env::var("DATABASE_URL").expect("DATABASE_URL");
    let basis = PgConnectOptions::from_str(&url).unwrap();
    let name = format!("qw_kern_suche_{}", std::process::id());
    let mut admin = basis.connect().await.unwrap();
    sqlx::raw_sql(AssertSqlSafe(format!("CREATE DATABASE {name}")))
        .execute(&mut admin)
        .await
        .unwrap();
    let pool = PgPoolOptions::new()
        .max_connections(4)
        .connect_with(basis.clone().database(&name))
        .await
        .unwrap();
    let speicher = Speicher::aus_pool(pool);
    speicher.migrieren().await.unwrap();
    let konfig = Konfig::aus_text(KONFIG_SUCHE).unwrap();
    quellen_anlegen(&speicher, &konfig).await.unwrap();
    let dir = std::env::temp_dir().join(format!("quellwerk_kern_suche_{}", std::process::id()));
    let rohablage = Arc::new(Rohablage::neu(&dir).unwrap());
    let uhr: Arc<dyn Uhr> = Arc::new(Systemuhr);
    let buch: Arc<dyn IntakeBuch> = Arc::new(DbBuch {
        speicher: speicher.clone(),
    });
    let planer = Planer::neu(
        Arc::new(konfig.limits()),
        Arc::new(DbAblage {
            speicher: speicher.clone(),
            rohablage: Arc::clone(&rohablage),
        }),
        Arc::clone(&buch),
        Arc::clone(&uhr),
        konfig.planer_konfig(),
    );
    let satz = |q: &str, k: &str, inhalt: Value| speicher::NeuerRohsatz {
        quelle_id: q.into(),
        schluessel: k.into(),
        quellzeit: None,
        inhalt,
        rohdatei_id: None,
    };
    // Erster Abruf; r3 ändert sich im zweiten Abruf (alter Text darf nicht
    // mehr gefunden werden).
    let t1 = time::OffsetDateTime::now_utc() - time::Duration::hours(2);
    speicher
        .rohsaetze_schreiben(
            t1,
            &[
                satz(
                    "sigmahq",
                    "r1",
                    json!({"titel": "a", "text": "Log4Shell CVE-2021-44228 detection"}),
                ),
                satz(
                    "sigmahq",
                    "r2",
                    json!({"titel": "b", "text": "rule with 100% match_all"}),
                ),
                satz(
                    "sigmahq",
                    "r3",
                    json!({"titel": "c", "text": "alte Fassung log4j"}),
                ),
                satz(
                    "sigmahq",
                    "r4",
                    json!({"titel": "d", "text": r"C:\Temp\evil.exe log4j"}),
                ),
                satz("sigmahq", "r5", json!({"titel": "log4j nur im Titel"})),
                satz(
                    "sigmahq",
                    "r6",
                    json!({"titel": "log4j im Titel", "text": "ohne Treffer"}),
                ),
                satz("cve_org", "CVE-2021-44228", json!({"text": "log4j"})),
            ],
        )
        .await
        .unwrap();
    let t2 = t1 + time::Duration::hours(1);
    speicher
        .rohsaetze_schreiben(
            t2,
            &[satz(
                "sigmahq",
                "r3",
                json!({"titel": "c", "text": "neue Fassung"}),
            )],
        )
        .await
        .unwrap();
    speicher
        .schluessel_anlegen("report", &schluessel_hash(LESEN), &[Recht::Lesen], None)
        .await
        .unwrap()
        .unwrap();
    speicher
        .schluessel_anlegen(
            "nurbewerten",
            &schluessel_hash(OHNE_LESEN),
            &[Recht::Bewerten],
            None,
        )
        .await
        .unwrap()
        .unwrap();
    let app = router(Arc::new(ApiZustand {
        speicher: speicher.clone(),
        rohablage,
        planer,
        buch,
        uhr,
        max_warten: Duration::from_secs(2),
        durchsuchbar: konfig.suche_quellen(),
    }));
    let treffer = |a: &Value| -> Vec<String> {
        a["daten"]
            .as_array()
            .unwrap()
            .iter()
            .map(|d| d["schluessel"].as_str().unwrap().to_owned())
            .collect()
    };
    let suche = |text: &str| format!("/v1/quellen/sigmahq/suche?text={text}");

    // 1. Groß-/Kleinschreibung egal, nur aktuelle Fassung (r3 alt fehlt),
    //    Feld text vor dem ganzen Inhalt (r6 nicht über den Titel), ohne
    //    text der ganze Inhalt (r5), andere Quelle nicht (cve_org).
    let (s, a) = aufruf(&app, Method::GET, &suche("LOG4J"), Some(LESEN), None).await;
    assert_eq!(s, StatusCode::OK, "{a}");
    assert_eq!(treffer(&a), ["r4", "r5"], "{a}");
    for d in a["daten"].as_array().unwrap() {
        assert_eq!(d["herkunft"]["quelle"], json!("sigmahq"), "{d}");
        assert!(d["inhalt"].is_object(), "{d}");
    }
    let (_, a) = aufruf(
        &app,
        Method::GET,
        &suche("cve-2021-44228"),
        Some(LESEN),
        None,
    )
    .await;
    assert_eq!(treffer(&a), ["r1"], "{a}");
    let (_, a) = aufruf(
        &app,
        Method::GET,
        &suche("neue%20fassung"),
        Some(LESEN),
        None,
    )
    .await;
    assert_eq!(treffer(&a), ["r3"], "{a}");
    let (_, a) = aufruf(
        &app,
        Method::GET,
        &suche("alte%20fassung"),
        Some(LESEN),
        None,
    )
    .await;
    assert_eq!(treffer(&a), Vec::<String>::new(), "alte Fassung: {a}");

    // 2. Platzhalter sind wörtlich: "%%%" und "___" finden nicht alles,
    //    "100%" und "h_a" nur, wo sie stehen; Backslash wörtlich.
    for (text, erwartet) in [
        ("%25%25%25", &[][..]),
        ("___", &[][..]),
        ("100%25", &["r2"][..]),
        ("match_all", &["r2"][..]),
        ("1_0", &[][..]),
        ("C:%5CTemp", &["r4"][..]),
        // Doppelter Backslash wörtlich: unmaskiert träfe "\\T" das "\T" in r4.
        ("%5C%5CT", &[][..]),
        ("'%20OR%20'1'='1", &[][..]),
        ("x');%20DROP%20TABLE%20rohsatz;--", &[][..]),
    ] {
        let (s, a) = aufruf(&app, Method::GET, &suche(text), Some(LESEN), None).await;
        assert_eq!(s, StatusCode::OK, "{text}: {a}");
        assert_eq!(treffer(&a), erwartet, "{text}: {a}");
    }
    assert!(zaehlen(&speicher, "SELECT count(*) FROM rohsatz").await >= 8);

    // 3. Blättern: limit 1 über "log4j" liefert r4, dann r5, dann Ende.
    let mut gesehen = Vec::new();
    let mut pfad = format!("{}&limit=1", suche("log4j"));
    loop {
        let (s, a) = aufruf(&app, Method::GET, &pfad, Some(LESEN), None).await;
        assert_eq!(s, StatusCode::OK, "{pfad}: {a}");
        assert!(treffer(&a).len() <= 1, "{a}");
        gesehen.extend(treffer(&a));
        match a.get("naechster_cursor").and_then(Value::as_str) {
            Some(c) => pfad = format!("{}&limit=1&cursor={c}", suche("log4j")),
            None => break,
        }
        assert!(gesehen.len() < 10, "Blättern endet nicht");
    }
    assert_eq!(gesehen, ["r4", "r5"]);

    // 4. Freischaltung und Fehler: Quelle ohne suche 400, unbekannt 404,
    //    zu kurz/lang, Steuerzeichen, kaputter Cursor, zu großes limit,
    //    fehlender text, unbekannter Parameter.
    let (s, a) = aufruf(
        &app,
        Method::GET,
        "/v1/quellen/cve_org/suche?text=log4j",
        Some(LESEN),
        None,
    )
    .await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{a}");
    let (s, _) = aufruf(
        &app,
        Method::GET,
        "/v1/quellen/gibtsnicht/suche?text=log4j",
        Some(LESEN),
        None,
    )
    .await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    let lang = "x".repeat(201);
    for p in [
        suche("ab"),
        suche("%20%20ab%20%20"),
        suche(&lang),
        suche("log%004j"),
        format!("{}&cursor=kaputt", suche("log4j")),
        format!("{}&limit=501", suche("log4j")),
        format!("{}&limit=0", suche("log4j")),
        "/v1/quellen/sigmahq/suche".to_owned(),
        format!("{}&praefix=r", suche("log4j")),
    ] {
        let (s, a) = aufruf(&app, Method::GET, &p, Some(LESEN), None).await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "{p}: {a}");
    }
    // 200 Zeichen gehen.
    let (s, _) = aufruf(
        &app,
        Method::GET,
        &suche(&"x".repeat(200)),
        Some(LESEN),
        None,
    )
    .await;
    assert_eq!(s, StatusCode::OK);

    // 5. Rechte: ohne Schlüssel 401, ohne Leserecht 403.
    let (s, _) = aufruf(&app, Method::GET, &suche("log4j"), None, None).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    let (s, _) = aufruf(&app, Method::GET, &suche("log4j"), Some(OHNE_LESEN), None).await;
    assert_eq!(s, StatusCode::FORBIDDEN);

    speicher.pool().close().await;
    sqlx::raw_sql(AssertSqlSafe(format!(
        "DROP DATABASE IF EXISTS {name} WITH (FORCE)"
    )))
    .execute(&mut admin)
    .await
    .unwrap();
    let _ = std::fs::remove_dir_all(&dir);
}
