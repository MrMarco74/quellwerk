//! CVEs zu Produkt und Version gegen PostgreSQL + TimescaleDB: Nachziehen,
//! Urteile beider Quellen, Filter, Blättern, Index. `#[ignore]` ohne
//! DATABASE_URL.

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

/// NVD-Satz mit CPE-Treffern (`cpe`) und Herstellerangaben (`affected`).
fn nvd(nr: u32, stufe: &str, wert: f64, cpe: Value, affected: Value) -> NeuerRohsatz {
    let id = format!("CVE-2026-{nr:04}");
    satz(
        "nvd",
        &id,
        Some(datetime!(2026-12-01 10:00 UTC) + Duration::from_secs(u64::from(nr) * 60)),
        json!({
            "id": id, "vulnStatus": "Analyzed",
            "descriptions": [{ "lang": "en", "value": "Overflow." }],
            "metrics": { "cvssMetricV31": [{
                "type": "Primary", "source": "nvd@nist.gov",
                "cvssData": { "baseSeverity": stufe, "baseScore": wert },
            }]},
            "configurations": [{ "nodes": [{ "operator": "OR", "cpeMatch": cpe }] }],
            "affected": [{ "source": "psirt@example.com", "affectedData": affected }],
        }),
    )
}

fn fortios(von: &str, bis_ohne: &str) -> Value {
    json!([{
        "vulnerable": true, "criteria": "cpe:2.3:o:fortinet:fortios:*:*:*:*:*:*:*:*",
        "versionStartIncluding": von, "versionEndExcluding": bis_ohne,
    }])
}

fn cna(hersteller: &str, produkt: &str, von: &str, bis: &str) -> Value {
    json!([{
        "vendor": hersteller, "product": produkt, "defaultStatus": "unaffected",
        "versions": [{ "version": von, "lessThanOrEqual": bis, "status": "affected",
                       "versionType": "semver" }],
    }])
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
async fn produkt_und_version() {
    let url = std::env::var("DATABASE_URL").expect("DATABASE_URL");
    let basis = PgConnectOptions::from_str(&url).unwrap();
    let name = format!("qw_kern_betroffen_{}", std::process::id());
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
    let leer = || json!([]);
    let saetze = vec![
        // Nur NVD, nur Hersteller, beide einig.
        nvd(1, "CRITICAL", 9.8, fortios("7.4.0", "7.4.4"), leer()),
        nvd(
            2,
            "HIGH",
            7.5,
            leer(),
            cna("Fortinet", "FortiOS", "7.4.0", "7.4.3"),
        ),
        nvd(
            3,
            "MEDIUM",
            5.0,
            fortios("7.4.0", "7.4.5"),
            cna("Fortinet", "FortiOS", "7.4.0", "7.4.4"),
        ),
        // Beide: nicht betroffen (Zahlen-, kein Textvergleich).
        nvd(
            4,
            "HIGH",
            8.0,
            fortios("7.4.10", "7.4.12"),
            cna("Fortinet", "FortiOS", "7.4.10", "7.4.11"),
        ),
        // Widerspruch: NVD ja, Hersteller nein.
        nvd(
            5,
            "HIGH",
            8.0,
            fortios("7.0.0", "7.4.9"),
            cna("Fortinet", "FortiOS", "7.2.0", "7.2.9"),
        ),
        // Ohne auswertbare Version.
        nvd(
            6,
            "LOW",
            3.0,
            leer(),
            json!([{ "vendor": "Fortinet", "product": "FortiOS",
                     "versions": [{ "version": "n/a", "status": "affected" }] }]),
        ),
        // Gleicher Produktname, anderer Hersteller.
        nvd(
            7,
            "HIGH",
            8.0,
            leer(),
            cna("Acme", "FortiOS", "7.0.0", "7.9.0"),
        ),
        nvd(
            8,
            "HIGH",
            7.5,
            leer(),
            cna(
                "Apache Software Foundation",
                "Apache HTTP Server",
                "2.4.0",
                "2.4.58",
            ),
        ),
        // Angabe ohne Hersteller: ein Herstellerfilter darf sie nicht verstecken.
        nvd(10, "HIGH", 8.0, leer(), cna("", "Widget", "1.0", "2.0")),
        nvd(11, "HIGH", 8.0, leer(), cna("Acme", "Widget", "1.0", "2.0")),
        nvd(
            12,
            "HIGH",
            8.0,
            leer(),
            cna("Beispiel", "Widget", "1.0", "2.0"),
        ),
        // Ohne Produktangabe: gilt trotzdem als übernommen.
        nvd(9, "LOW", 2.0, leer(), leer()),
    ];
    speicher.rohsaetze_schreiben(t1, &saetze).await.unwrap();
    speicher.cve_suche_nachziehen().await.unwrap();

    let dir = std::env::temp_dir().join(format!("quellwerk_kern_betroffen_{}", std::process::id()));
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

    let ziel = "/v1/cve/betroffen?produkt=FortiOS&hersteller=fortinet&version=7.4.3";
    let (s, _) = holen(&api, ziel).await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    assert_eq!(speicher.cve_betroffen_ausstehend().await.unwrap(), 12);
    assert_eq!(
        kern::cve_betroffen::nachziehen(&speicher).await.unwrap(),
        12
    );
    assert_eq!(kern::cve_betroffen::nachziehen(&speicher).await.unwrap(), 0);
    assert_eq!(speicher.cve_betroffen_ausstehend().await.unwrap(), 0);

    // 1. Urteile, neueste zuerst; nicht betroffene fehlen, unklare gezählt.
    let (s, a) = holen(&api, ziel).await;
    assert_eq!(s, StatusCode::OK, "{a}");
    assert_eq!(
        cves(&a),
        [
            "CVE-2026-0005",
            "CVE-2026-0003",
            "CVE-2026-0002",
            "CVE-2026-0001"
        ]
    );
    assert_eq!(
        (&a["treffer_gesamt"], &a["unklar"], &a["ausstehend"]),
        (&json!(4), &json!(1), &json!(0)),
        "{a}"
    );
    assert_eq!(
        a["hersteller"],
        json!([{ "hersteller": "fortinet", "cves": 6 }])
    );
    assert_eq!(a["grenzen"].as_array().unwrap().len(), 3);
    let d = &a["daten"];
    assert_eq!(
        (&d[0]["widerspruch"], &d[1]["widerspruch"]),
        (&json!(true), &json!(false))
    );
    assert_eq!(d[1]["grundlage"].as_array().unwrap().len(), 2);
    assert_eq!(d[2]["grundlage"][0]["quelle"], "cna");
    assert_eq!(d[3]["grundlage"][0]["quelle"], "nvd");
    assert_eq!(d[3]["grundlage"][0]["behoben_ab"], "7.4.4");
    assert_eq!(
        (&d[3]["cvss"], &d[3]["urteil"]),
        (&json!(9.8), &json!("betroffen"))
    );

    // 2. Unklare auf Wunsch, Filter gelten auch für ihre Zahl.
    let (_, a) = holen(&api, &format!("{ziel}&unklare=true")).await;
    assert_eq!(cves(&a)[0], "CVE-2026-0006");
    assert_eq!(a["daten"][0]["urteil"], "unklar");
    let (_, a) = holen(&api, &format!("{ziel}&min_cvss=7&sort=cvss")).await;
    assert_eq!(
        cves(&a),
        ["CVE-2026-0001", "CVE-2026-0005", "CVE-2026-0002"]
    );
    assert_eq!(a["unklar"], 0);

    // 3. Blättern.
    let (_, a) = holen(&api, &format!("{ziel}&limit=3")).await;
    let c = a["naechster_cursor"].as_str().unwrap();
    let (_, b) = holen(&api, &format!("{ziel}&limit=3&cursor={c}")).await;
    assert_eq!((cves(&a).len(), cves(&b)), (3, vec!["CVE-2026-0001"]));
    assert_eq!(b.get("unklar"), None);

    // 4. Ohne Hersteller alle, nach Häufigkeit; andere Schreibweise des Namens.
    let (_, a) = holen(&api, "/v1/cve/betroffen?produkt=fortios&version=7.4.3").await;
    assert_eq!(cves(&a).len(), 5);
    assert_eq!(
        a["hersteller"][1],
        json!({ "hersteller": "acme", "cves": 1 })
    );
    for (p, v, n) in [("httpd", "2.4.58", 1), ("http_server", "2.4.59", 0)] {
        let (s, a) = holen(&api, &format!("/v1/cve/betroffen?produkt={p}&version={v}")).await;
        assert_eq!((s, cves(&a).len()), (StatusCode::OK, n), "{a}");
    }

    let widget = "/v1/cve/betroffen?produkt=widget&version=1.5&hersteller";
    let (_, a) = holen(&api, &format!("{widget}=acme")).await;
    assert_eq!(cves(&a), ["CVE-2026-0011", "CVE-2026-0010"], "{a}");
    let (s, a) = holen(&api, &format!("{widget}=fremd")).await;
    assert_eq!(s, StatusCode::NOT_FOUND, "{a}");

    // 5. Unbekanntes nennt Ähnliches statt einer leeren Liste.
    let (s, a) = holen(&api, "/v1/cve/betroffen?produkt=fortois&version=7.4.3").await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    assert!(a.to_string().contains("fortios"), "{a}");
    let (s2, b) = holen(&api, "/v1/cve/betroffen?produkt=forti&version=7.4.3").await;
    assert_eq!(s2, StatusCode::NOT_FOUND);
    assert!(b.to_string().contains("fortios"), "{b}");
    let (s, a) = holen(&api, &format!("{ziel}&hersteller=x")).await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{a}");
    for q in [
        "produkt=fortios",
        "produkt=fortios&version=",
        "produkt=fortios&version=*",
        "version=1",
        "produkt=fortios&version=7.4.3&sort=relevanz",
        "produkt=fortios&version=7.4.3&text=x",
    ] {
        let (s, a) = holen(&api, &format!("/v1/cve/betroffen?{q}")).await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "{q}: {a}");
    }

    // 6. Neue Version ersetzt die alten Angaben.
    let neu = nvd(1, "CRITICAL", 9.8, fortios("7.4.0", "7.4.2"), leer());
    speicher
        .rohsaetze_schreiben(datetime!(2026-12-16 10:00 UTC), &[neu])
        .await
        .unwrap();
    assert_eq!(kern::cve_betroffen::nachziehen(&speicher).await.unwrap(), 1);
    let (_, a) = holen(&api, ziel).await;
    assert_eq!(cves(&a).len(), 3, "{a}");

    // 7. Die Produktsuche kann den Index nutzen.
    let mut tx = speicher.pool().begin().await.unwrap();
    sqlx::raw_sql("SET LOCAL enable_seqscan = off")
        .execute(&mut *tx)
        .await
        .unwrap();
    let plan: Vec<(String,)> =
        sqlx::query_as("EXPLAIN SELECT 1 FROM cve_betroffen WHERE namen @> ARRAY['fortios'::text]")
            .fetch_all(&mut *tx)
            .await
            .unwrap();
    assert!(
        plan.iter()
            .any(|(z,)| z.contains("cve_betroffen_namen_idx")),
        "{plan:?}"
    );
    tx.rollback().await.unwrap();

    speicher.pool().close().await;
    sqlx::raw_sql(AssertSqlSafe(format!(
        "DROP DATABASE IF EXISTS {name} WITH (FORCE)"
    )))
    .execute(&mut admin)
    .await
    .unwrap();
    let _ = std::fs::remove_dir_all(&dir);
}
