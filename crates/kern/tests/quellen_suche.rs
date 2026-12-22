//! Suche über alle Quellen gegen PostgreSQL + TimescaleDB: Nachziehen, Text,
//! Filter, Rang, Blättern, Index und MCP-Freigabe. `#[ignore]` ohne DATABASE_URL.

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

[quelle.bsi_wid]
anbieter = "test"
stufe = "B"
takt_s = 7200

[quelle.ghsa]
anbieter = "test"
stufe = "B"
takt_s = 7200

[quelle.ransomware_live]
anbieter = "test"
stufe = "B"
takt_s = 7200

[quelle.konbriefing]
anbieter = "test"
stufe = "B"
takt_s = 7200

[quelle.rss]
anbieter = "test"
stufe = "B"
takt_s = 7200

[quelle.nuclei_templates]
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

/// `qw_suche_alle` aufrufen: (isError, Inhalt als JSON oder Text).
async fn werkzeug(app: &Router, argumente: Value) -> (bool, Value) {
    let rpc = json!({
        "jsonrpc": "2.0", "id": 1, "method": "tools/call",
        "params": { "name": "qw_suche_alle", "arguments": argumente },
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

fn schluessel(a: &Value) -> Vec<&str> {
    a["daten"]
        .as_array()
        .unwrap_or_else(|| panic!("{a}"))
        .iter()
        .map(|d| d["schluessel"].as_str().unwrap())
        .collect()
}

#[tokio::test]
#[ignore = "braucht DATABASE_URL (PostgreSQL 16 + TimescaleDB)"]
async fn quellen_suche_text_filter_und_blaettern() {
    let url = std::env::var("DATABASE_URL").expect("DATABASE_URL");
    let basis = PgConnectOptions::from_str(&url).unwrap();
    let name = format!("qw_kern_quellen_suche_{}", std::process::id());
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
    let zeit = datetime!(2026-12-10 10:00 UTC);
    let wid = |id: &str, titel: &str, cve: &str, schwere: &str| {
        satz(
            "bsi_wid",
            id,
            Some(zeit),
            json!({
                "id": id, "titel": titel, "zusammenfassung": "Ein Angreifer kann Code ausführen.",
                "schweregrad": schwere, "cves": [cve], "herausgeber": "BSI",
                "produkte": { "known_affected": ["Fortinet FortiOS"] },
                "erstveroeffentlicht": "2026-12-02T23:30:00.000+00:00",
                "referenzen": [{ "category": "self", "url": "https://example.org/wid" }],
            }),
        )
    };
    let mut saetze = vec![
        satz(
            "nvd",
            "CVE-2026-0001",
            Some(zeit),
            json!({ "id": "CVE-2026-0001", "vulnStatus": "Analyzed",
                    "descriptions": [{ "lang": "en", "value": "FortiOS flaw" }] }),
        ),
        wid(
            "WID-1",
            "Fortinet FortiOS: Schwachstelle",
            "CVE-2026-0001",
            "hoch",
        ),
        wid(
            "WID-2",
            "Netzwerkprodukt: Schwachstelle",
            "CVE-2026-0002",
            "niedrig",
        ),
        satz(
            "ghsa",
            "GHSA-zurueck",
            Some(zeit),
            json!({ "ghsa_id": "GHSA-zurueck", "summary": "fortios client", "severity": "high",
                    "withdrawn_at": "2026-12-11T00:00:00Z" }),
        ),
        satz(
            "ransomware_live",
            "akira|Klinik Muster|1",
            Some(zeit),
            json!({ "post_title": "Klinik Muster", "group_name": "akira", "country": "DE",
                    "activity": "Healthcare", "description": "Uses FortiOS",
                    "post_url": "http://beispiel.onion/1" }),
        ),
        satz(
            "konbriefing",
            "Res1",
            Some(zeit),
            json!({ "titel": "Cyberangriff auf Stadt", "organisation": "Stadt Muster",
                    "land": "Deutschland", "datum": "2026-12-05", "text": "Systeme aus." }),
        ),
        // Ohne jede Zeitangabe.
        satz(
            "nuclei_templates",
            "CVE-2026-0001",
            None,
            json!({ "cve": "CVE-2026-0001", "templates": [
                { "id": "CVE-2026-0001", "name": "FortiOS - Detect", "schweregrad": "high" }] }),
        ),
    ];
    // Gleiche Zeit und gleicher Wert: das Blättern muss nach dem Schlüssel
    // trennen, auch wenn er `|` enthält.
    for i in 0..5 {
        saetze.push(satz(
            "rss",
            &format!("feed|{i}"),
            Some(zeit),
            json!({ "titel": "Wochenbericht", "link": "https://example.org/w" }),
        ));
    }
    speicher.rohsaetze_schreiben(t1, &saetze).await.unwrap();

    let dir = std::env::temp_dir().join(format!("quellwerk_kern_qsuche_{}", std::process::id()));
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
    // Vor dem Nachziehen: leer, aber als ausstehend gemeldet.
    let (s, a) = holen(&api, "/v1/suche").await;
    assert_eq!(s, StatusCode::OK, "{a}");
    assert_eq!((schluessel(&a).len(), &a["ausstehend"]), (0, &json!(11)));
    speicher.cve_suche_nachziehen().await.unwrap();
    assert_eq!(kern::quellen_suche::nachziehen(&speicher).await, 11);
    assert_eq!(kern::quellen_suche::nachziehen(&speicher).await, 0);

    // 1. Text über alle Quellen, nach Rang; zurückgezogene Sätze fehlen.
    let (_, a) = holen(&api, "/v1/suche?text=fortios").await;
    let k = schluessel(&a);
    assert_eq!(k.len(), 4, "{a}");
    assert_eq!((k[0], k[3]), ("WID-1", "akira|Klinik Muster|1"), "{a}");
    assert_eq!(a["treffer_gesamt"], json!(4));
    assert_eq!(a["ausstehend"], json!(0));
    assert_eq!(a["cve_suche"]["treffer"], json!(1), "{a}");
    let je = a["treffer_je_quelle"].as_array().unwrap();
    assert_eq!(je.len(), 3, "{a}");
    assert!(je.contains(&json!({"quelle": "bsi_wid", "treffer": 2})));
    let d = &a["daten"][0];
    assert_eq!(
        (&d["art"], &d["schwere"], &d["cves"]),
        (
            &json!("advisory"),
            &json!("HIGH"),
            &json!(["CVE-2026-0001"])
        ),
        "{d}"
    );
    assert!(!a.to_string().contains(".onion"), "kein Leakseiten-Link");

    // Der exakte Schlüssel steht vor Sätzen, die ihn nur erwähnen.
    let (_, a) = holen(&api, "/v1/suche?text=cve-2026-0001").await;
    assert_eq!(schluessel(&a), ["CVE-2026-0001", "WID-1"], "{a}");
    assert_eq!(a["daten"][0]["veroeffentlicht"], Value::Null, "undatiert");

    // 2. Filter.
    for (q, erwartet) in [
        ("art=advisory&schwere=high", vec!["WID-1"]),
        ("quelle=bsi_wid&text=netzwerkprodukt", vec!["WID-2"]),
        ("text=%22stadt%20muster%22", vec!["Res1"]),
        ("text=%22muster%20stadt%22", vec![]),
        (
            "land=Deutschland&art=vorfall&gruppe=aki",
            vec!["akira|Klinik Muster|1"],
        ),
        ("land=de&von=2026-12-05&bis=2026-12-05", vec!["Res1"]),
        ("branche=health", vec!["akira|Klinik Muster|1"]),
        // Undatierte Sätze fallen aus jedem Zeitfilter.
        ("art=exploit&bis=2026-12-31", vec![]),
        ("art=exploit", vec!["CVE-2026-0001"]),
        ("quelle=ghsa", vec![]),
    ] {
        let (s, a) = holen(&api, &format!("/v1/suche?{q}")).await;
        assert_eq!(s, StatusCode::OK, "{q}: {a}");
        assert_eq!(schluessel(&a), erwartet, "{q}: {a}");
    }

    // 3. Blättern bei gleichem Wert und gleicher Zeit: lückenlos, ohne Doppelte.
    for sort in ["relevanz", "datum"] {
        let mut gesehen: Vec<String> = Vec::new();
        let mut cursor = String::new();
        loop {
            let (s, a) = holen(
                &api,
                &format!("/v1/suche?text=wochenbericht&sort={sort}&limit=2{cursor}"),
            )
            .await;
            assert_eq!(s, StatusCode::OK, "{a}");
            gesehen.extend(schluessel(&a).iter().map(|k| k.to_string()));
            match a["naechster_cursor"].as_str() {
                Some(c) => cursor = format!("&cursor={c}"),
                None => break,
            }
            assert!(gesehen.len() < 10, "Blättern endet nicht");
        }
        gesehen.sort();
        assert_eq!(gesehen, ["feed|0", "feed|1", "feed|2", "feed|3", "feed|4"]);
    }

    // 4. Eine neue Version ersetzt die alte.
    speicher
        .rohsaetze_schreiben(
            t1 + time::Duration::hours(1),
            &[wid(
                "WID-2",
                "Netzwerkprodukt: Umbenannt",
                "CVE-2026-0002",
                "hoch",
            )],
        )
        .await
        .unwrap();
    assert_eq!(kern::quellen_suche::nachziehen(&speicher).await, 1);
    let (_, a) = holen(&api, "/v1/suche?text=netzwerkprodukt").await;
    assert_eq!(a["daten"][0]["titel"], json!("Netzwerkprodukt: Umbenannt"));
    assert_eq!(a["treffer_gesamt"], json!(1));

    // 5. Falsche Eingaben: 400, unbekannte Quellen 404.
    for q in [
        "text=",
        "art=quatsch",
        "schwere=SEVERE",
        "land=Entenhausen",
        "gruppe=a",
        "von=2026-12-02&bis=2026-12-01",
        "sort=name",
        "sort=relevanz",
        "cursor=zz",
        "limit=0",
        "hersteller=x",
    ] {
        let (s, a) = holen(&api, &format!("/v1/suche?{q}")).await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "{q}: {a}");
    }
    let (s, _) = holen(&api, "/v1/suche?quelle=nvd").await;
    assert_eq!(s, StatusCode::NOT_FOUND);

    // 6. Die Textsuche kann den Trigramm-Index nutzen (Ausdruck gleicht ihm).
    let mut tx = speicher.pool().begin().await.unwrap();
    sqlx::raw_sql("SET LOCAL enable_seqscan = off; SET LOCAL enable_indexscan = off")
        .execute(&mut *tx)
        .await
        .unwrap();
    let plan: Vec<(String,)> = sqlx::query_as(AssertSqlSafe(format!(
        "EXPLAIN SELECT 1 FROM quellen_suche q WHERE {} ILIKE '%fortios%'",
        speicher::QUELLEN_SUCHAUSDRUCK
    )))
    .fetch_all(&mut *tx)
    .await
    .unwrap();
    assert!(
        plan.iter().any(|(z,)| z.contains("quellen_suche_text_idx")),
        "{plan:?}"
    );
    tx.rollback().await.unwrap();

    // 7. MCP: gesperrte Quellen tragen nichts bei, auch nicht als Zahl.
    let mcp = kern::mcp::router(Arc::new(kern::mcp::McpZustand {
        speicher: speicher.clone(),
        uhr: Arc::new(Systemuhr),
        freigegeben: ["bsi_wid"].iter().map(|q| q.to_string()).collect(),
        durchsuchbar: Default::default(),
    }));
    let (fehler, a) = werkzeug(&mcp, json!({"text": "fortios"})).await;
    assert!(!fehler, "{a}");
    assert_eq!(schluessel(&a), ["WID-1", "WID-2"], "{a}");
    assert_eq!(a["treffer_je_quelle"].as_array().unwrap().len(), 1);
    assert_eq!(a.get("cve_suche"), None, "nvd ist gesperrt: {a}");
    let (fehler, a) = werkzeug(&mcp, json!({"quelle": "ransomware_live"})).await;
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
