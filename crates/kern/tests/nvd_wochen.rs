//! NVD-Wochenzählung gegen PostgreSQL + TimescaleDB: Einstufung der aktuellen
//! Version, Wochengrenze in UTC (auch bei anderer Sitzungszeitzone),
//! Vergleich mit NVDs eigener Wochenzahl und `/v1/nvd/wochen`. `#[ignore]`
//! ohne DATABASE_URL.

use std::str::FromStr;
use std::sync::Arc;
use std::time::Duration;

use abrufer::{IntakeBuch, Planer, Systemuhr, Uhr};
use axum::Router;
use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use kern::api::{ApiZustand, router};
use kern::{DbAblage, DbBuch, Konfig, quellen_anlegen};
use modell::Recht;
use serde_json::{Value, json};
use speicher::{NeuerRohsatz, Rohablage, Speicher, schluessel_hash};
use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
use sqlx::{AssertSqlSafe, ConnectOptions};
use time::OffsetDateTime;
use time::macros::datetime;
use tower::ServiceExt;

const KONFIG: &str = r#"
[allgemein]
max_abrufe = 4
max_schreiben = 1

[anbieter.test]
anfragen = 100
fenster_s = 1

[quelle.nvd]
anbieter = "test"
stufe = "B"
takt_s = 7200
"#;

const LESEN: &str = "qw_lesen0000000000000000000000000000000000000000000000000000000000";
const ADP: &str = "134c704f-9b21-4f2e-91b3-4a467353bcc0";

fn metrik(typ: &str, quelle: &str, schwere: &str) -> Value {
    json!([{ "type": typ, "source": quelle, "cvssData": { "baseSeverity": schwere } }])
}

fn cve(id: &str, veroeffentlicht: OffsetDateTime, status: &str, metrics: Value) -> NeuerRohsatz {
    NeuerRohsatz {
        quelle_id: "nvd".into(),
        schluessel: id.into(),
        quellzeit: Some(veroeffentlicht),
        inhalt: json!({ "id": id, "vulnStatus": status, "metrics": metrics }),
        rohdatei_id: None,
    }
}

fn wochenzahl(montag: &str, sonntag: &str, gesamt: i64) -> NeuerRohsatz {
    NeuerRohsatz {
        quelle_id: "nvd".into(),
        schluessel: format!("zeitraum:{montag}..{sonntag}"),
        quellzeit: Some(datetime!(2026-12-07 00:00 UTC)),
        inhalt: json!({ "von": montag, "bis": sonntag, "totalResults": gesamt }),
        rohdatei_id: None,
    }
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

#[tokio::test]
#[ignore = "braucht DATABASE_URL (PostgreSQL 16 + TimescaleDB)"]
async fn nvd_wochen_aus_dem_bestand() {
    let url = std::env::var("DATABASE_URL").expect("DATABASE_URL");
    let basis = PgConnectOptions::from_str(&url).unwrap();
    let name = format!("qw_kern_nvd_wochen_{}", std::process::id());
    let mut admin = basis.connect().await.unwrap();
    sqlx::raw_sql(AssertSqlSafe(format!("CREATE DATABASE {name}")))
        .execute(&mut admin)
        .await
        .unwrap();
    // Sitzungszeitzone nicht UTC: die Wochengrenze muss trotzdem in UTC liegen.
    sqlx::raw_sql(AssertSqlSafe(format!(
        "ALTER DATABASE {name} SET timezone TO 'Europe/Berlin'"
    )))
    .execute(&mut admin)
    .await
    .unwrap();
    let pool = PgPoolOptions::new()
        .max_connections(4)
        // sqlx setzt beim Verbinden TimeZone=UTC; erst danach umstellen.
        .after_connect(|c, _| {
            Box::pin(async move {
                sqlx::raw_sql("SET TIME ZONE 'Europe/Berlin'")
                    .execute(c)
                    .await?;
                Ok(())
            })
        })
        .connect_with(basis.clone().database(&name))
        .await
        .unwrap();
    let (tz,): (String,) = sqlx::query_as("SHOW timezone")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(tz, "Europe/Berlin", "Sitzung muss in Berliner Zeit laufen");
    let speicher = Speicher::aus_pool(pool);
    speicher.migrieren().await.unwrap();
    let konfig = Konfig::aus_text(KONFIG).unwrap();
    quellen_anlegen(&speicher, &konfig).await.unwrap();

    // 1. Bestand: Woche ab 7.12. mit NVD-, CNA-, ADP-Einstufung und einer
    //    abgelehnten CVE; Sonntag 23:30 UTC (in Berlin schon Montag) gehört
    //    noch zur Woche ab 7.12.; Woche ab 14.12. mit einer CVE ohne Einstufung.
    let t1 = datetime!(2026-12-15 10:00 UTC);
    let cna = "psirt@example.com";
    speicher
        .rohsaetze_schreiben(
            t1,
            &[
                cve(
                    "CVE-2026-0001",
                    datetime!(2026-12-07 10:00 UTC),
                    "Analyzed",
                    json!({ "cvssMetricV31": metrik("Primary", "nvd@nist.gov", "HIGH") }),
                ),
                cve(
                    "CVE-2026-0002",
                    datetime!(2026-12-13 23:30 UTC),
                    "Received",
                    json!({ "cvssMetricV31": metrik("Secondary", cna, "CRITICAL") }),
                ),
                cve(
                    "CVE-2026-0003",
                    datetime!(2026-12-14 00:30 UTC),
                    "Received",
                    json!({}),
                ),
                cve(
                    "CVE-2026-0004",
                    datetime!(2026-12-08 12:00 UTC),
                    "Rejected",
                    json!({ "cvssMetricV31": metrik("Secondary", cna, "HIGH") }),
                ),
                cve(
                    "CVE-2026-0005",
                    datetime!(2026-12-09 12:00 UTC),
                    "Awaiting Analysis",
                    json!({ "cvssMetricV31": metrik("Secondary", ADP, "MEDIUM") }),
                ),
                wochenzahl("2026-12-07", "2026-12-13", 5),
            ],
        )
        .await
        .unwrap();

    let dir = std::env::temp_dir().join(format!("quellwerk_kern_nvdw_{}", std::process::id()));
    let rohablage = Arc::new(Rohablage::neu(&dir).unwrap());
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
    let pfad = "/v1/nvd/wochen?von=2026-12-09&bis=2026-12-20";

    // Vor dem Einstufen: alles offen, Wochen mit Nullen.
    let (s, a) = holen(&app, pfad).await;
    assert_eq!(s, StatusCode::OK, "{a}");
    assert_eq!(a["nicht_eingestuft"], json!(5));
    assert_eq!(a["daten"][0]["total"], json!(0));

    // 2. Einstufen; ein zweiter Lauf hat nichts mehr zu tun.
    assert_eq!(speicher.nvd_einstufung_nachziehen().await.unwrap(), 5);
    assert_eq!(speicher.nvd_einstufung_nachziehen().await.unwrap(), 0);

    let (s, a) = holen(&app, pfad).await;
    assert_eq!(s, StatusCode::OK, "{a}");
    assert_eq!(a["nicht_eingestuft"], json!(0));
    let d = a["daten"].as_array().unwrap();
    assert_eq!(d.len(), 2, "{a}");
    let w = &d[0];
    assert_eq!(w["montag"], json!("2026-12-07"));
    let zahlen = |w: &Value| {
        [
            "CRITICAL", "HIGH", "MEDIUM", "LOW", "ohne", "total", "nvd", "cna", "adp", "rejected",
        ]
        .map(|k| w[k].as_i64().unwrap())
    };
    assert_eq!(zahlen(w), [1, 1, 1, 0, 0, 3, 1, 1, 1, 1], "{w}");
    assert_eq!(w["nvd_gesamt"], json!(5));
    assert!(w["nvd_gesamt_am"].is_string());
    assert_eq!(w["vollstaendig"], json!(false), "3 + 1 abgelehnte < 5");
    let w = &d[1];
    assert_eq!(w["montag"], json!("2026-12-14"));
    assert_eq!(zahlen(w), [0, 0, 0, 0, 1, 1, 0, 0, 0, 0], "{w}");
    assert_eq!(w["nvd_gesamt"], Value::Null);
    assert_eq!(w["vollstaendig"], Value::Null);

    // 3. Neue Version von CVE-0005 (NVD stuft LOW ein) und NVDs Wochenzahl 4:
    //    gezählt wird nur die aktuelle Version.
    let t2 = datetime!(2026-12-16 10:00 UTC);
    speicher
        .rohsaetze_schreiben(
            t2,
            &[
                cve(
                    "CVE-2026-0005",
                    datetime!(2026-12-09 12:00 UTC),
                    "Analyzed",
                    json!({
                        "cvssMetricV31": metrik("Secondary", ADP, "MEDIUM"),
                        "cvssMetricV40": metrik("Primary", "nvd@nist.gov", "LOW"),
                    }),
                ),
                wochenzahl("2026-12-07", "2026-12-13", 4),
            ],
        )
        .await
        .unwrap();
    assert_eq!(holen(&app, pfad).await.1["nicht_eingestuft"], json!(1));
    assert_eq!(speicher.nvd_einstufung_nachziehen().await.unwrap(), 1);
    let (_, a) = holen(&app, pfad).await;
    let w = &a["daten"][0];
    assert_eq!(zahlen(w), [1, 1, 0, 1, 0, 3, 2, 1, 0, 1], "{w}");
    assert_eq!(w["vollstaendig"], json!(true));

    // 4. Ungültige Abfragen.
    for p in [
        "/v1/nvd/wochen",
        "/v1/nvd/wochen?von=2026-12-20&bis=2026-12-01",
        "/v1/nvd/wochen?von=12.12.2026",
        "/v1/nvd/wochen?von=2000-01-01&bis=2026-12-20",
        "/v1/nvd/wochen?von=2026-12-01&quelle=nvd",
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
