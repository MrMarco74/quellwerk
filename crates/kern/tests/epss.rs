//! EPSS gegen PostgreSQL + TimescaleDB: Ablage ersetzt den Stand ohne Rohsätze,
//! Schutz vor alten und abgeschnittenen Dateien, kurze Aufbewahrung der
//! Rohdateien, `/v1/cve` (Feld `epss`) und `/v1/epss`. `#[ignore]` ohne
//! DATABASE_URL.

use std::str::FromStr;
use std::sync::Arc;
use std::time::Duration;

use abrufer::http::{Http, HttpKonfig};
use abrufer::quellen::Epss;
use abrufer::{Ablage, IntakeBuch, Lieferung, Planer, Systemuhr, Uhr};
use axum::Router;
use axum::body::Body;
use axum::http::{Request, StatusCode, header};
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

[quelle.epss]
anbieter = "test"
takt_s = 86400
rohdatei_aufbewahrung_tage = 7

[quelle.cisa_kev]
anbieter = "test"
stufe = "A"
takt_s = 3600
"#;

const LESEN: &str = "qw_lesen0000000000000000000000000000000000000000000000000000000000";

fn datei(datum: &str, zeilen: &[(&str, f64, f64)]) -> Vec<u8> {
    let mut t = format!(
        "#model_version:v2025.03.14,score_date:{datum}T00:00:00+0000\ncve,epss,percentile\n"
    );
    for (c, s, p) in zeilen {
        t.push_str(&format!("{c},{s},{p}\n"));
    }
    t.into_bytes()
}

fn lieferung(inhalt: Vec<u8>) -> Vec<Lieferung> {
    vec![Lieferung {
        url: abrufer::quellen::epss::URL.into(),
        parametersatz: json!({}),
        inhalt,
    }]
}

async fn holen(app: &Router, pfad: &str) -> (StatusCode, Value) {
    let req = Request::get(pfad)
        .header(header::AUTHORIZATION, format!("Bearer {LESEN}"))
        .body(Body::empty())
        .unwrap();
    let antwort = app.clone().oneshot(req).await.unwrap();
    let status = antwort.status();
    let bytes = axum::body::to_bytes(antwort.into_body(), 1 << 24)
        .await
        .unwrap();
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

async fn zahl(s: &Speicher, sql: &'static str) -> i64 {
    let (n,): (i64,) = sqlx::query_as(sql).fetch_one(s.pool()).await.unwrap();
    n
}

#[tokio::test]
#[ignore = "braucht DATABASE_URL (PostgreSQL 16 + TimescaleDB)"]
async fn epss_ersetzen_aufbewahren_und_abfragen() {
    let url = std::env::var("DATABASE_URL").expect("DATABASE_URL");
    let basis = PgConnectOptions::from_str(&url).unwrap();
    let name = format!("qw_kern_epss_{}", std::process::id());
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
    let dir = std::env::temp_dir().join(format!("quellwerk_kern_epss_{}", std::process::id()));
    let rohablage = Arc::new(Rohablage::neu(&dir).unwrap());
    let ablage = DbAblage {
        speicher: speicher.clone(),
        rohablage: Arc::clone(&rohablage),
    };
    let epss = Epss::neu(
        "epss",
        "test",
        abrufer::quellen::epss::URL,
        Http::neu(&HttpKonfig::default()).unwrap(),
    );
    let tag = |d: u8| {
        time::Date::from_calendar_date(2026, time::Month::December, d)
            .unwrap()
            .with_hms(14, 0, 0)
            .unwrap()
            .assume_utc()
    };

    // 1. Erster Tag: Stand angelegt, keine Rohsätze, eine Rohdatei.
    let zehn: Vec<(String, f64, f64)> = (1..=10)
        .map(|i| {
            (
                format!("CVE-2026-{i:04}"),
                f64::from(i) / 100.0,
                f64::from(i) / 10.0,
            )
        })
        .collect();
    let zehn_ref: Vec<(&str, f64, f64)> =
        zehn.iter().map(|(c, s, p)| (c.as_str(), *s, *p)).collect();
    ablage
        .speichern(&epss, tag(10), lieferung(datei("2026-12-10", &zehn_ref)))
        .await
        .unwrap();
    assert_eq!(
        zahl(&speicher, "SELECT count(*) FROM epss_aktuell").await,
        10
    );
    assert_eq!(zahl(&speicher, "SELECT count(*) FROM rohsatz").await, 0);
    let st = speicher.epss_stand().await.unwrap().unwrap();
    assert_eq!((st.anzahl, st.datum.day()), (10, 10));

    // 2. Älterer Tag: Fehler, Stand bleibt. Abgeschnitten (< 90 %): Fehler.
    assert!(
        ablage
            .speichern(&epss, tag(11), lieferung(datei("2026-12-09", &zehn_ref)))
            .await
            .is_err()
    );
    assert!(
        ablage
            .speichern(
                &epss,
                tag(11),
                lieferung(datei("2026-12-11", &zehn_ref[..8]))
            )
            .await
            .is_err()
    );
    assert_eq!(
        speicher.epss_stand().await.unwrap().unwrap().datum.day(),
        10
    );

    // 3. Neuer Tag: ersetzt als Ganzes (eine CVE fällt weg, Werte neu).
    let mut neu = zehn_ref[1..].to_vec();
    neu.push(("CVE-2026-0011", 0.5, 0.95));
    neu.push(("CVE-2026-0002", 0.9, 0.99));
    neu.remove(0);
    ablage
        .speichern(&epss, tag(12), lieferung(datei("2026-12-12", &neu)))
        .await
        .unwrap();
    let w = speicher
        .epss_werte(&["CVE-2026-0001".into(), "CVE-2026-0002".into()])
        .await
        .unwrap();
    assert_eq!(w.len(), 1);
    assert_eq!((w[0].cve.as_str(), w[0].score), ("CVE-2026-0002", 0.9));
    assert_eq!(zahl(&speicher, "SELECT count(*) FROM rohsatz").await, 0);

    // 4. Aufbewahrung: Datei vom 10. weg (älter als 7 Tage), jüngste bleibt.
    let jetzt = tag(19);
    kern::aufraeumen(&speicher, &rohablage, jetzt, &konfig.aufbewahrung()).await;
    assert_eq!(
        zahl(
            &speicher,
            "SELECT count(*) FROM rohdatei WHERE datei_entfernt_am IS NULL"
        )
        .await,
        1
    );
    kern::aufraeumen(&speicher, &rohablage, tag(31), &konfig.aufbewahrung()).await;
    assert_eq!(
        zahl(
            &speicher,
            "SELECT count(*) FROM rohdatei WHERE datei_entfernt_am IS NULL"
        )
        .await,
        1,
        "jüngste Datei bleibt immer"
    );

    // 5. API: /v1/cve mit Feld epss, /v1/epss mit ids und Blättern.
    speicher
        .schluessel_anlegen("werkzeug", &schluessel_hash(LESEN), &[Recht::Lesen], None)
        .await
        .unwrap()
        .unwrap();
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
    let app = router(Arc::new(ApiZustand {
        speicher: speicher.clone(),
        rohablage: Arc::clone(&rohablage),
        planer,
        buch,
        uhr,
        max_warten: Duration::from_secs(2),
        durchsuchbar: Default::default(),
    }));
    let (s, a) = holen(&app, "/v1/cve?ids=CVE-2026-0002,CVE-2026-0001").await;
    assert_eq!(s, StatusCode::OK, "{a}");
    assert_eq!(a["daten"][0]["epss"]["score"], json!(0.9));
    assert_eq!(a["daten"][0]["epss"]["datum"], json!("2026-12-12"));
    assert_eq!(a["daten"][0]["epss"]["herkunft"]["quelle"], json!("epss"));
    assert_eq!(a["daten"][1]["epss"], Value::Null);
    assert!(
        a["quellen"]
            .as_array()
            .unwrap()
            .iter()
            .any(|q| q["quelle"] == "epss")
    );
    let (_, a) = holen(&app, "/v1/cve?ids=CVE-2026-0002&quellen=cisa_kev").await;
    assert_eq!(a["daten"][0]["epss"], Value::Null, "nur angefragt");

    let mut alle = Vec::new();
    let mut pfad = "/v1/epss?limit=4".to_owned();
    loop {
        let (s, a) = holen(&app, &pfad).await;
        assert_eq!(s, StatusCode::OK, "{a}");
        assert_eq!(a["stand"]["anzahl"], json!(10));
        alle.extend(
            a["daten"]
                .as_array()
                .unwrap()
                .iter()
                .map(|d| d["cve"].as_str().unwrap().to_owned()),
        );
        match a["naechster_cursor"].as_str() {
            Some(c) => pfad = format!("/v1/epss?limit=4&cursor={c}"),
            None => break,
        }
    }
    assert_eq!(alle.len(), 10);
    assert!(alle.windows(2).all(|w| w[0] < w[1]));
    let (_, a) = holen(&app, "/v1/epss?min_score=0.5").await;
    assert_eq!(a["anzahl"], json!(2));
    for p in [
        "/v1/epss?min_score=2",
        "/v1/epss?ids=CVE-2026-0002&limit=1",
        "/v1/epss?cursor=x",
    ] {
        assert_eq!(holen(&app, p).await.0, StatusCode::BAD_REQUEST, "{p}");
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
