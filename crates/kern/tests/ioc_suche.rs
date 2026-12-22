//! IOC-Suche gegen PostgreSQL + TimescaleDB: Nachziehen, Beziehungen, Rang,
//! Zählung, neue Versionen und MCP-Freigabe. `#[ignore]` ohne DATABASE_URL.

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

[quelle.urlhaus]
anbieter = "test"
stufe = "B"
takt_s = 7200

[quelle.malwarebazaar]
anbieter = "test"
stufe = "B"
takt_s = 7200

[quelle.threatfox]
anbieter = "test"
stufe = "B"
takt_s = 7200

[quelle.feodo]
anbieter = "test"
stufe = "B"
takt_s = 7200

[quelle.otx]
anbieter = "test"
stufe = "B"
takt_s = 7200
"#;

const LESEN: &str = "qw_lesen0000000000000000000000000000000000000000000000000000000000";

fn satz(
    quelle: &str,
    schluessel: &str,
    zeit: Option<OffsetDateTime>,
    inhalt: Value,
) -> NeuerRohsatz {
    NeuerRohsatz {
        quelle_id: quelle.into(),
        schluessel: schluessel.into(),
        quellzeit: zeit,
        inhalt,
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

/// `qw_ioc` aufrufen: (isError, Inhalt als JSON oder Text).
async fn werkzeug(app: &Router, argumente: Value) -> (bool, Value) {
    let rpc = json!({
        "jsonrpc": "2.0", "id": 1, "method": "tools/call",
        "params": { "name": "qw_ioc", "arguments": argumente },
    });
    let req = Request::post("/mcp")
        .header(header::AUTHORIZATION, format!("Bearer {LESEN}"))
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(rpc.to_string()))
        .unwrap();
    let antwort = app.clone().oneshot(req).await.unwrap();
    let bytes = axum::body::to_bytes(antwort.into_body(), 1 << 24)
        .await
        .unwrap();
    let a: Value = serde_json::from_slice(&bytes).unwrap();
    let r = &a["result"];
    let text = r["content"][0]["text"]
        .as_str()
        .unwrap_or_else(|| panic!("{a}"));
    let wert = serde_json::from_str(text).unwrap_or_else(|_| json!(text));
    (r["isError"] == json!(true), wert)
}

/// `(quelle, schluessel, beziehung)` der Treffer des ersten Werts.
fn treffer(a: &Value) -> Vec<(&str, &str, &str)> {
    a["daten"][0]["treffer"]
        .as_array()
        .unwrap_or_else(|| panic!("{a}"))
        .iter()
        .map(|t| {
            let f = |n: &str| t[n].as_str().unwrap();
            (f("quelle"), f("schluessel"), f("beziehung"))
        })
        .collect()
}

#[tokio::test]
#[ignore = "braucht DATABASE_URL (PostgreSQL 16 + TimescaleDB)"]
async fn ioc_suche_beziehungen_und_versionen() {
    let url = std::env::var("DATABASE_URL").expect("DATABASE_URL");
    let basis = PgConnectOptions::from_str(&url).unwrap();
    let name = format!("qw_kern_ioc_suche_{}", std::process::id());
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

    let t1 = datetime!(2026-12-15 10:00 UTC);
    let alt = Some(datetime!(2026-12-01 10:00 UTC));
    let neu = Some(datetime!(2026-12-10 10:00 UTC));
    let (sha, md5, imp) = ("a".repeat(64), "b".repeat(32), "c".repeat(32));
    let url_satz = |status: &str| {
        satz(
            "urlhaus",
            "1",
            alt,
            json!({ "id": "1", "url": "http://cdn.evil.example/x,y.exe", "url_status": status,
                    "threat": "malware_download", "tags": ["exe"],
                    "link": "https://urlhaus.example/1" }),
        )
    };
    let saetze = vec![
        url_satz("online"),
        satz(
            "urlhaus",
            "2",
            neu,
            json!({ "id": "2", "url": "https://cdn.evil.example/z" }),
        ),
        satz(
            "malwarebazaar",
            &sha,
            alt,
            json!({ "sha256_hash": sha, "md5_hash": md5, "imphash": imp, "signature": "Muster" }),
        ),
        satz(
            "threatfox",
            "10",
            alt,
            json!({ "ioc_id": "10", "ioc_value": "evil.example", "ioc_type": "domain",
                    "confidence_level": 75, "malware_printable": "Muster" }),
        ),
        satz(
            "threatfox",
            "11",
            alt,
            json!({ "ioc_id": "11", "ioc_value": "192.0.2.7:443", "ioc_type": "ip:port" }),
        ),
        satz(
            "feodo",
            "192.0.2.7:8080",
            neu,
            json!({ "ip_address": "192.0.2.7", "port": 8080, "status": "offline" }),
        ),
        // Ohne Indikator: zählt als übernommen, bleibt nicht ausstehend.
        satz("otx", "p0", alt, json!({ "id": "p0", "name": "leer" })),
        satz(
            "otx",
            "p1",
            None,
            json!({ "id": "p1", "name": "Pulse", "indikatoren": { "anzahl": 1, "auszug": [
                { "typ": "FileHash-SHA256", "wert": sha }] } }),
        ),
    ];
    speicher.rohsaetze_schreiben(t1, &saetze).await.unwrap();

    let dir = std::env::temp_dir().join(format!("quellwerk_kern_iocsuche_{}", std::process::id()));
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
    let api = router(Arc::new(ApiZustand {
        speicher: speicher.clone(),
        rohablage: Arc::clone(&rohablage),
        planer,
        buch,
        uhr,
        max_warten: Duration::from_secs(2),
        durchsuchbar: Default::default(),
    }));
    // Vor dem Nachziehen: kein Treffer, aber je Quelle als ausstehend gemeldet.
    let (s, a) = holen(&api, "/v1/ioc?werte=192.0.2.7").await;
    assert_eq!(s, StatusCode::OK, "{a}");
    assert!(treffer(&a).is_empty(), "{a}");
    assert_eq!(a["ausstehend"].as_array().unwrap().len(), 5, "{a}");
    assert_eq!(kern::ioc_suche::nachziehen(&speicher).await, 8);
    assert_eq!(kern::ioc_suche::nachziehen(&speicher).await, 0);

    // 1. Beziehungen, engste zuerst, darin die neuesten.
    for (wert, erwartet) in [
        (
            "192.0.2%5B.%5D7:443",
            vec![
                ("feodo", "192.0.2.7:8080", "exakt"),
                ("threatfox", "11", "exakt"),
            ],
        ),
        (
            "hxxps://cdn.evil%5B.%5Dexample/x,y.exe",
            vec![
                ("urlhaus", "1", "exakt"),
                ("urlhaus", "2", "url_auf_host"),
                ("threatfox", "10", "uebergeordnete_domain"),
            ],
        ),
        (
            "evil.example",
            vec![
                ("threatfox", "10", "exakt"),
                ("urlhaus", "2", "subdomain"),
                ("urlhaus", "1", "subdomain"),
            ],
        ),
        ("notevil.example", vec![]),
        (
            sha.as_str(),
            vec![
                ("malwarebazaar", sha.as_str(), "exakt"),
                ("otx", "p1", "exakt"),
            ],
        ),
        (md5.as_str(), vec![("malwarebazaar", sha.as_str(), "exakt")]),
        (
            imp.as_str(),
            vec![("malwarebazaar", sha.as_str(), "imphash")],
        ),
    ] {
        let (s, a) = holen(&api, &format!("/v1/ioc?werte={wert}")).await;
        assert_eq!(s, StatusCode::OK, "{wert}: {a}");
        assert_eq!(treffer(&a), erwartet, "{wert}: {a}");
        assert_eq!(a["daten"][0]["treffer_gesamt"], json!(erwartet.len()));
        assert_eq!(a["daten"][0]["abgeschnitten"], json!(false));
        assert_eq!(a["ausstehend"], json!([]));
        assert_eq!(a["quellen"].as_array().unwrap().len(), 5, "Frische aller");
    }

    // 2. Mehrere Werte, Zählung bei kleinem limit, nicht erkannte Werte.
    let (_, a) = holen(&api, "/v1/ioc?werte=evil.example%20unsinn&limit=1").await;
    assert_eq!(a["anzahl"], json!(2), "{a}");
    let d = &a["daten"][0];
    assert_eq!(
        (&d["treffer_gesamt"], &d["abgeschnitten"]),
        (&json!(3), &json!(true))
    );
    assert!(
        d["treffer_je_quelle"]
            .as_array()
            .unwrap()
            .contains(&json!({"quelle": "urlhaus", "beziehung": "subdomain", "treffer": 2}))
    );
    assert_eq!(d["treffer"][0]["vertrauen"], json!(75), "{d}");
    assert_eq!(a["daten"][1]["typ"], Value::Null, "{a}");

    // 3. Neue Version: Status wird aktuell, nichts doppelt.
    let t2 = datetime!(2026-12-16 10:00 UTC);
    speicher
        .rohsaetze_schreiben(t2, &[url_satz("offline")])
        .await
        .unwrap();
    assert_eq!(kern::ioc_suche::nachziehen(&speicher).await, 1);
    let (_, a) = holen(
        &api,
        "/v1/ioc?werte=http://cdn.evil.example/x,y.exe&quelle=urlhaus",
    )
    .await;
    assert_eq!(treffer(&a).len(), 2, "{a}");
    let t = &a["daten"][0]["treffer"][0];
    assert_eq!(
        (&t["status"], &t["gemeldet"]),
        (&json!("offline"), &json!("http://cdn.evil.example/x,y.exe"))
    );

    // 4. Ungültiges.
    for (q, status) in [
        ("", StatusCode::BAD_REQUEST),
        ("werte=%20", StatusCode::BAD_REQUEST),
        ("werte=192.0.2.7&limit=0", StatusCode::BAD_REQUEST),
        ("werte=192.0.2.7&quelle=nvd", StatusCode::NOT_FOUND),
    ] {
        let (s, a) = holen(&api, &format!("/v1/ioc?{q}")).await;
        assert_eq!(s, status, "{q}: {a}");
    }
    let viele = (0..21).map(|i| format!("192.0.2.{i}")).collect::<Vec<_>>();
    let (s, _) = holen(&api, &format!("/v1/ioc?werte={}", viele.join("%20"))).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);

    // 5. MCP: gesperrte Quellen tragen nichts bei, auch nicht als Zahl.
    let mcp = kern::mcp::router(Arc::new(kern::mcp::McpZustand {
        speicher: speicher.clone(),
        uhr: Arc::new(Systemuhr),
        freigegeben: ["feodo"].iter().map(|q| q.to_string()).collect(),
        durchsuchbar: Default::default(),
    }));
    let (fehler, a) = werkzeug(&mcp, json!({"werte": "192.0.2.7"})).await;
    assert!(!fehler, "{a}");
    assert_eq!(treffer(&a), [("feodo", "192.0.2.7:8080", "exakt")], "{a}");
    assert_eq!(a["daten"][0]["treffer_gesamt"], json!(1), "{a}");
    assert!(!a.to_string().contains("threatfox"), "{a}");
    let (fehler, a) = werkzeug(&mcp, json!({"werte": "192.0.2.7", "quelle": "otx"})).await;
    assert!(fehler && a.to_string().contains("unbekannt"), "{a}");

    speicher.pool().close().await;
    sqlx::raw_sql(AssertSqlSafe(format!(
        "DROP DATABASE IF EXISTS {name} WITH (FORCE)"
    )))
    .execute(&mut admin)
    .await
    .unwrap();
    let _ = std::fs::remove_dir_all(&dir);
}
