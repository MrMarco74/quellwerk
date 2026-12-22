//! CVE-Suche gegen PostgreSQL + TimescaleDB: Nachziehen, Text, Filter,
//! Sortierung, Blättern, Index und MCP-Freigabe. `#[ignore]` ohne DATABASE_URL.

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

[quelle.cisa_kev]
anbieter = "test"
stufe = "B"
takt_s = 7200

[quelle.epss]
anbieter = "test"
stufe = "B"
takt_s = 7200

[quelle.exploitdb]
anbieter = "test"
stufe = "B"
takt_s = 7200

[quelle.poc_github]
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

/// NVD-Satz in der Form von API 2.0, auf die benutzten Felder gekürzt.
fn nvd(
    id: &str,
    zeit: OffsetDateTime,
    status: &str,
    text: &str,
    cpe: &str,
    wert: f64,
    stufe: &str,
) -> NeuerRohsatz {
    satz(
        "nvd",
        id,
        Some(zeit),
        json!({
            "id": id, "vulnStatus": status, "lastModified": "2026-12-15T08:00:00.000",
            "descriptions": [{ "lang": "en", "value": text }],
            "metrics": { "cvssMetricV31": [{
                "type": "Primary", "source": "nvd@nist.gov",
                "cvssData": { "baseSeverity": stufe, "baseScore": wert },
            }]},
            "weaknesses": [{ "description": [{ "lang": "en", "value": "CWE-22" }] }],
            "configurations": [{ "nodes": [{ "cpeMatch": [
                { "vulnerable": true, "criteria": format!("cpe:2.3:{cpe}:1.0:*:*:*:*:*:*:*") },
                { "vulnerable": false, "criteria": "cpe:2.3:o:linux:linux_kernel:-:*:*:*:*:*:*:*" },
            ]}]}],
        }),
    )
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

/// `qw_cve_suche` aufrufen: (isError, Inhalt als JSON oder Text).
async fn werkzeug(app: &Router, argumente: Value) -> (bool, Value) {
    let rpc = json!({
        "jsonrpc": "2.0", "id": 1, "method": "tools/call",
        "params": { "name": "qw_cve_suche", "arguments": argumente },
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

fn cves(a: &Value) -> Vec<&str> {
    a["daten"]
        .as_array()
        .unwrap_or_else(|| panic!("{a}"))
        .iter()
        .map(|d| d["cve"].as_str().unwrap())
        .collect()
}

#[tokio::test]
#[ignore = "braucht DATABASE_URL (PostgreSQL 16 + TimescaleDB)"]
async fn cve_suche_text_filter_und_blaettern() {
    let url = std::env::var("DATABASE_URL").expect("DATABASE_URL");
    let basis = PgConnectOptions::from_str(&url).unwrap();
    let name = format!("qw_kern_cve_suche_{}", std::process::id());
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
    let gleich = datetime!(2026-12-10 10:00 UTC);
    let mut saetze = vec![
        nvd(
            "CVE-2026-0001",
            datetime!(2026-12-01 10:00 UTC),
            "Analyzed",
            "A path traversal in the SSL VPN allows reading files.",
            "o:fortinet:fortios",
            9.8,
            "CRITICAL",
        ),
        nvd(
            "CVE-2026-0002",
            datetime!(2026-12-05 23:30 UTC),
            "Analyzed",
            "Traversal of a path, seen on systems next to FortiOS. 100% reliable.",
            "a:example:web_app",
            7.5,
            "HIGH",
        ),
        nvd(
            "CVE-2026-0003",
            datetime!(2026-12-06 00:00 UTC),
            "Rejected",
            "Rejected FortiOS path traversal.",
            "o:fortinet:fortios",
            9.0,
            "CRITICAL",
        ),
        satz(
            "nvd",
            "CVE-2026-0004",
            Some(datetime!(2026-12-07 10:00 UTC)),
            json!({
                "id": "CVE-2026-0004", "vulnStatus": "Received",
                "descriptions": [{ "lang": "en", "value": "Not analysed yet." }],
                "affected": [{ "affectedData": [{ "vendor": "Fortinet", "product": "FortiProxy" }] }],
            }),
        ),
        satz(
            "nvd",
            "quartal:2026-10",
            Some(gleich),
            json!({ "totalResults": 4 }),
        ),
        satz(
            "cisa_kev",
            "CVE-2026-0001",
            None,
            json!({ "cveID": "CVE-2026-0001" }),
        ),
        // Eigene Kennung, beim Schreiben über objekt_quelle verknüpft.
        satz(
            "exploitdb",
            "5000",
            None,
            json!({ "cves": ["CVE-2026-0001"] }),
        ),
        satz(
            "poc_github",
            "CVE-2026-0002",
            None,
            json!({ "id": "CVE-2026-0002" }),
        ),
    ];
    // Gleiche Zeit und gleicher Wert: das Blättern muss nach der ID trennen.
    for i in 10..15 {
        saetze.push(nvd(
            &format!("CVE-2026-00{i}"),
            gleich,
            "Analyzed",
            "Overflow.",
            "a:acme:widget",
            5.3,
            "MEDIUM",
        ));
    }
    speicher.rohsaetze_schreiben(t1, &saetze).await.unwrap();
    sqlx::raw_sql(
        "INSERT INTO epss_aktuell (cve, score, perzentil)
         VALUES ('CVE-2026-0001', 0.91, 0.99), ('CVE-2026-0002', 0.1, 0.4);",
    )
    .execute(speicher.pool())
    .await
    .unwrap();

    let dir = std::env::temp_dir().join(format!("quellwerk_kern_cves_{}", std::process::id()));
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
    let (s, a) = holen(&api, "/v1/cve/suche").await;
    assert_eq!(s, StatusCode::OK, "{a}");
    assert_eq!((cves(&a).len(), &a["ausstehend"]), (0, &json!(9)), "{a}");
    assert_eq!(speicher.cve_suche_nachziehen().await.unwrap(), 9);
    assert_eq!(speicher.cve_suche_nachziehen().await.unwrap(), 0);

    // 1. Alle Felder eines Treffers.
    let (_, a) = holen(&api, "/v1/cve/suche?text=cve-2026-0001").await;
    assert_eq!(a["ausstehend"], json!(0));
    assert_eq!(a["treffer_gesamt"], json!(1));
    let d = &a["daten"][0];
    assert_eq!(
        d["hersteller"],
        json!(["fortinet"]),
        "nur verwundbare CPE: {d}"
    );
    assert_eq!(d["produkte"], json!(["fortios"]));
    assert_eq!((&d["cvss"], &d["stufe"]), (&json!(9.8), &json!("CRITICAL")));
    assert_eq!((&d["epss"], &d["kev"]), (&json!(0.91), &json!(true)));
    assert_eq!(d["exploits"], json!(["exploitdb"]));
    assert_eq!(d["cwe"], json!(["CWE-22"]));
    assert_eq!(d["geaendert"], json!("2026-12-15T08:00:00Z"));
    assert_eq!(a["quellen"].as_array().unwrap().len(), 5, "{a}");
    assert!(a["quellen"][0]["herkunft"]["nutzungsbedingungen"].is_string());

    // 2. Text und Filter. Treffer im Produkt stehen vor neueren im Text;
    //    abgelehnte CVEs fehlen immer.
    let faelle: [(&str, &[&str]); 19] = [
        (
            "text=FORTIOS%20traversal",
            &["CVE-2026-0001", "CVE-2026-0002"],
        ),
        (
            "text=fortios&sort=datum",
            &["CVE-2026-0002", "CVE-2026-0001"],
        ),
        ("text=%22path%20traversal%22", &["CVE-2026-0001"]),
        ("text=100%25", &["CVE-2026-0002"]),
        ("text=10_%25", &[]),
        ("hersteller=Fortinet", &["CVE-2026-0004", "CVE-2026-0001"]),
        ("produkt=web_app", &["CVE-2026-0002"]),
        ("hersteller=fortios", &[]),
        ("stufe=critical,high", &["CVE-2026-0002", "CVE-2026-0001"]),
        ("min_cvss=9.8", &["CVE-2026-0001"]),
        (
            "min_epss=0.1&sort=epss",
            &["CVE-2026-0001", "CVE-2026-0002"],
        ),
        ("kev=true", &["CVE-2026-0001"]),
        ("kev=false&cwe=22&stufe=HIGH", &["CVE-2026-0002"]),
        ("exploit=true", &["CVE-2026-0002", "CVE-2026-0001"]),
        ("exploit=false&bis=2026-12-08", &["CVE-2026-0004"]),
        ("cwe=CWE-79", &[]),
        ("von=2026-12-05&bis=2026-12-05", &["CVE-2026-0002"]),
        (
            "hersteller=fortinet&min_cvss=9&kev=true&von=2026-12-01",
            &["CVE-2026-0001"],
        ),
        (
            "text=traversal&sort=cvss",
            &["CVE-2026-0001", "CVE-2026-0002"],
        ),
    ];
    for (q, erwartet) in faelle {
        let (s, a) = holen(&api, &format!("/v1/cve/suche?{q}")).await;
        assert_eq!(s, StatusCode::OK, "{q}: {a}");
        assert_eq!(cves(&a), erwartet, "{q}");
    }

    // 3. Blättern liefert in jeder Sortierung alles genau einmal.
    for sort in [
        "sort=datum",
        "sort=cvss",
        "sort=epss",
        "text=cve&sort=relevanz",
    ] {
        let (_, alle) = holen(&api, &format!("/v1/cve/suche?{sort}")).await;
        assert_eq!(cves(&alle).len(), 8, "{sort}");
        let mut gesammelt: Vec<String> = Vec::new();
        let mut cursor = String::new();
        loop {
            let (s, a) = holen(&api, &format!("/v1/cve/suche?{sort}&limit=2{cursor}")).await;
            assert_eq!(s, StatusCode::OK, "{a}");
            assert_eq!(a.get("treffer_gesamt").is_some(), cursor.is_empty());
            gesammelt.extend(cves(&a).into_iter().map(str::to_owned));
            match a["naechster_cursor"].as_str() {
                Some(c) => cursor = format!("&cursor={c}"),
                None => break,
            }
            assert!(gesammelt.len() < 20, "{sort}: endlos");
        }
        assert_eq!(gesammelt, cves(&alle), "{sort}");
    }

    // 4. Eine neue Version ersetzt die alte.
    speicher
        .rohsaetze_schreiben(
            datetime!(2026-12-16 10:00 UTC),
            &[nvd(
                "CVE-2026-0004",
                datetime!(2026-12-07 10:00 UTC),
                "Analyzed",
                "Now analysed.",
                "a:fortinet:fortiproxy",
                6.1,
                "MEDIUM",
            )],
        )
        .await
        .unwrap();
    assert_eq!(speicher.cve_suche_nachziehen().await.unwrap(), 1);
    let (_, a) = holen(&api, "/v1/cve/suche?text=fortiproxy").await;
    assert_eq!(a["daten"][0]["cvss"], json!(6.1), "{a}");

    // Die gesuchte CVE steht vor jüngeren, die sie nur nennen.
    speicher
        .rohsaetze_schreiben(
            datetime!(2026-12-16 11:00 UTC),
            &[nvd(
                "CVE-2026-0020",
                datetime!(2026-12-14 10:00 UTC),
                "Analyzed",
                "Incomplete fix for CVE-2026-0001.",
                "a:acme:cve-2026-0001-hotpatch",
                8.8,
                "HIGH",
            )],
        )
        .await
        .unwrap();
    assert_eq!(speicher.cve_suche_nachziehen().await.unwrap(), 1);
    let (_, a) = holen(&api, "/v1/cve/suche?text=cve-2026-0001").await;
    assert_eq!(cves(&a), ["CVE-2026-0001", "CVE-2026-0020"], "{a}");

    // 5. Ungültige Abfragen.
    let (_, a) = holen(&api, "/v1/cve/suche?limit=1&sort=cvss").await;
    let fremd = format!(
        "sort=epss&cursor={}",
        a["naechster_cursor"].as_str().unwrap()
    );
    for q in [
        "text=ab",
        "text=%22%20%22%20%22",
        "text=a%20b%20c%20d%20e%20f%20g%20h%20i%20j%20k",
        "hersteller=*",
        "hersteller=__",
        "produkt=a%00b",
        "stufe=SEVERE",
        "stufe=",
        "min_cvss=11",
        "min_cvss=NaN",
        "min_epss=-1",
        "cwe=XSS",
        "von=1.12.2026",
        "von=2026-12-02&bis=2026-12-01",
        "sort=name",
        "sort=relevanz",
        "cursor=zz",
        "limit=501",
        "limit=0",
        "quelle=nvd",
        &fremd,
    ] {
        let (s, a) = holen(&api, &format!("/v1/cve/suche?{q}")).await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "{q}: {a}");
    }

    // 6. Die Textsuche kann den Trigramm-Index nutzen (Ausdruck gleicht ihm).
    let mut tx = speicher.pool().begin().await.unwrap();
    sqlx::raw_sql("SET LOCAL enable_seqscan = off; SET LOCAL enable_indexscan = off")
        .execute(&mut *tx)
        .await
        .unwrap();
    let plan: Vec<(String,)> = sqlx::query_as(AssertSqlSafe(format!(
        "EXPLAIN SELECT 1 FROM cve_suche c WHERE {} ILIKE '%fortios%'",
        speicher::SUCHAUSDRUCK
    )))
    .fetch_all(&mut *tx)
    .await
    .unwrap();
    assert!(
        plan.iter().any(|(z,)| z.contains("cve_suche_text_idx")),
        "{plan:?}"
    );
    tx.rollback().await.unwrap();

    // 7. MCP: gesperrte Quellen tragen nichts bei und sind nicht filterbar.
    let mcp = |frei: &[&str]| {
        kern::mcp::router(Arc::new(kern::mcp::McpZustand {
            speicher: speicher.clone(),
            uhr: Arc::new(Systemuhr),
            freigegeben: frei.iter().map(|q| q.to_string()).collect(),
            durchsuchbar: Default::default(),
        }))
    };
    let alles = mcp(&["nvd", "epss", "cisa_kev", "exploitdb", "poc_github"]);
    let nur_nvd = mcp(&["nvd"]);
    let (fehler, a) = werkzeug(
        &alles,
        json!({"text": "fortios", "kev": true, "min_epss": 0.5}),
    )
    .await;
    assert!(!fehler, "{a}");
    assert_eq!(cves(&a), ["CVE-2026-0001"]);
    let (fehler, a) = werkzeug(&nur_nvd, json!({"text": "cve-2026-0001"})).await;
    assert!(!fehler, "{a}");
    let d = &a["daten"][0];
    assert_eq!(
        (&d["epss"], &d["kev"], &d["exploits"]),
        (&Value::Null, &Value::Null, &json!([]))
    );
    assert_eq!(a["quellen"].as_array().unwrap().len(), 1, "{a}");
    for args in [
        json!({"kev": false}),
        json!({"min_epss": 0.0}),
        json!({"sort": "epss"}),
        json!({"exploit": false}),
    ] {
        let (fehler, a) = werkzeug(&nur_nvd, args.clone()).await;
        assert!(fehler && a.to_string().contains("unbekannt"), "{args}: {a}");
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
