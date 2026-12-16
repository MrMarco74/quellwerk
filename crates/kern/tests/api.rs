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
