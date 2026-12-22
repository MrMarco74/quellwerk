//! MCP (nur lesend) gegen PostgreSQL + TimescaleDB. `#[ignore]` ohne
//! DATABASE_URL.
//!
//! Abnahme S1-M7: die registrierten Werkzeuge sind gezählt und schreiben
//! nicht (Inhalt aller Tabellen vorher = nachher); Schreib- und Intake-Pfade
//! sind über MCP nicht erreichbar; VulnCheck-Daten erscheinen über MCP
//! nicht; ohne Schlüssel mit Recht `lesen` kein Zugriff; jeder Datensatz
//! trägt Herkunft.

use std::collections::BTreeSet;
use std::str::FromStr;
use std::sync::Arc;
use std::time::Duration;

use abrufer::fake::{FakeAbrufer, Protokoll};
use abrufer::{Abrufer, Auftrag, IntakeBuch, Planer, Systemuhr, Uhr};
use axum::Router;
use axum::body::Body;
use axum::http::{Method, Request, StatusCode, header};
use kern::api::{ApiZustand, router};
use kern::mcp::McpZustand;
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
suche = true
nutzung = "grauzone"

[quelle.vulncheck_kev]
anbieter = "test"
stufe = "B"
takt_s = 3600
suche = true
[quelle.epss]
anbieter = "test"
takt_s = 3600
mcp = false
"#;

const LESEN: &str = "qw_mcplesen000000000000000000000000000000000000000000000000000000";
const ALLES: &str = "qw_mcpalles000000000000000000000000000000000000000000000000000000";
const OHNE_LESEN: &str = "qw_mcpohnelesen0000000000000000000000000000000000000000000000000";

async fn senden(
    app: &Router,
    methode: Method,
    pfad: &str,
    schluessel: Option<&str>,
    body: Value,
    origin: bool,
) -> (StatusCode, Value) {
    let mut req = Request::builder()
        .method(methode)
        .uri(pfad)
        .header(header::CONTENT_TYPE, "application/json");
    if let Some(s) = schluessel {
        req = req.header(header::AUTHORIZATION, format!("Bearer {s}"));
    }
    if origin {
        req = req.header(header::ORIGIN, "https://boese.example");
    }
    let antwort = app
        .clone()
        .oneshot(req.body(Body::from(body.to_string())).unwrap())
        .await
        .unwrap();
    let status = antwort.status();
    let bytes = axum::body::to_bytes(antwort.into_body(), 1 << 24)
        .await
        .unwrap();
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

async fn rpc(app: &Router, schluessel: &str, methode: &str, params: Value) -> Value {
    let (s, a) = senden(
        app,
        Method::POST,
        "/mcp",
        Some(schluessel),
        json!({"jsonrpc": "2.0", "id": 7, "method": methode, "params": params}),
        false,
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{methode}: {a}");
    assert_eq!(a["id"], json!(7));
    a
}

/// Ergebnis eines Werkzeugs: (isError, Inhalt als JSON oder Text).
async fn werkzeug(app: &Router, name: &str, argumente: Value) -> (bool, Value) {
    let a = rpc(
        app,
        LESEN,
        "tools/call",
        json!({"name": name, "arguments": argumente}),
    )
    .await;
    let r = &a["result"];
    let text = r["content"][0]["text"]
        .as_str()
        .unwrap_or_else(|| panic!("{a}"));
    let wert = serde_json::from_str(text).unwrap_or_else(|_| json!(text));
    (r["isError"] == json!(true), wert)
}

/// Inhalt aller Tabellen als Prüfsumme je Tabelle (erkennt auch UPDATE).
async fn bestand(s: &Speicher) -> Vec<(String, Option<String>)> {
    let tabellen: Vec<(String,)> = sqlx::query_as(
        "SELECT table_name::text FROM information_schema.tables \
         WHERE table_schema = 'public' AND table_type = 'BASE TABLE' ORDER BY 1",
    )
    .fetch_all(s.pool())
    .await
    .unwrap();
    let mut z = Vec::new();
    for (t,) in tabellen {
        let (h,): (Option<String>,) = sqlx::query_as(AssertSqlSafe(format!(
            "SELECT md5(string_agg(x::text, '|' ORDER BY x::text)) FROM \"{t}\" x"
        )))
        .fetch_one(s.pool())
        .await
        .unwrap();
        z.push((t, h));
    }
    z
}

#[tokio::test]
#[ignore = "braucht DATABASE_URL (PostgreSQL 16 + TimescaleDB)"]
async fn nur_lesend_mit_herkunft_ohne_lizenzierte_quellen() {
    let url = std::env::var("DATABASE_URL").expect("DATABASE_URL");
    let basis = PgConnectOptions::from_str(&url).unwrap();
    let name = format!("qw_kern_mcp_{}", std::process::id());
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
    let dir = std::env::temp_dir().join(format!("quellwerk_kern_mcp_{}", std::process::id()));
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
    // Gleiche Schlüssel in beiden Quellen: das Objekt `a` führt beide zusammen.
    let p = Protokoll::neu();
    for quelle in ["test_q", "vulncheck_kev"] {
        let mut fake = FakeAbrufer::neu(quelle, "test", 1, &p);
        fake.dauer = Duration::ZERO;
        fake.fester_inhalt = Some(b"a=1\nb=2\n".to_vec());
        let fake: Arc<dyn Abrufer> = Arc::new(fake);
        planer.lauf(&fake, &Auftrag::default()).await.unwrap();
        planer.anmelden(fake);
    }
    for (werkzeug, schluessel, rechte) in [
        ("chat", LESEN, &[Recht::Lesen][..]),
        ("alles", ALLES, &Recht::ALLE[..]),
        ("nurbewerten", OHNE_LESEN, &[Recht::Bewerten][..]),
    ] {
        speicher
            .schluessel_anlegen(werkzeug, &schluessel_hash(schluessel), rechte, None)
            .await
            .unwrap()
            .unwrap();
    }
    assert_eq!(
        konfig.mcp_quellen(),
        BTreeSet::from(["test_q".to_owned()]),
        "VulnCheck nie freigegeben"
    );
    let mcp = kern::mcp::router(Arc::new(McpZustand {
        speicher: speicher.clone(),
        uhr: Arc::clone(&uhr),
        freigegeben: konfig.mcp_quellen(),
        durchsuchbar: konfig.suche_quellen(),
    }));
    // Gleiche Freigabe, aber ohne durchsuchbare Quellen (Schalter `suche`).
    let mcp_ohne_suche = kern::mcp::router(Arc::new(McpZustand {
        speicher: speicher.clone(),
        uhr: Arc::clone(&uhr),
        freigegeben: konfig.mcp_quellen(),
        durchsuchbar: BTreeSet::new(),
    }));
    // Wie im Dienst: API und MCP am selben Listener.
    let app = router(Arc::new(ApiZustand {
        speicher: speicher.clone(),
        rohablage,
        planer,
        buch,
        uhr,
        max_warten: Duration::from_secs(2),
        durchsuchbar: Default::default(),
    }))
    .merge(mcp.clone());

    // Gegenprobe: über die API sind beide Quellen im Objekt `a` sichtbar.
    let (s, api_objekt) = senden(
        &app,
        Method::GET,
        "/v1/objekt?art=paket&schluessel=a",
        Some(LESEN),
        Value::Null,
        false,
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(api_objekt["anzahl"], json!(2), "{api_objekt}");

    // 1. Anmeldung: ohne, mit falschem und mit Schlüssel ohne `lesen`.
    let init = json!({"jsonrpc": "2.0", "id": 1, "method": "initialize",
        "params": {"protocolVersion": "2025-06-18", "capabilities": {},
                   "clientInfo": {"name": "test", "version": "0"}}});
    let falsch = "qw_falsch000000000000000000000000000000000000000000000000000000000";
    for app in [&app, &mcp] {
        for schluessel in [None, Some(falsch)] {
            let (s, _) = senden(app, Method::POST, "/mcp", schluessel, init.clone(), false).await;
            assert_eq!(s, StatusCode::UNAUTHORIZED, "ohne gültigen Schlüssel");
        }
        let (s, _) = senden(
            app,
            Method::POST,
            "/mcp",
            Some(OHNE_LESEN),
            init.clone(),
            false,
        )
        .await;
        assert_eq!(s, StatusCode::FORBIDDEN, "Schlüssel ohne lesen");
        let (s, _) = senden(app, Method::POST, "/mcp", Some(LESEN), init.clone(), true).await;
        assert_eq!(s, StatusCode::FORBIDDEN, "Origin-Kopf");
    }

    // 2. Protokoll: initialize, Benachrichtigung, unbekannte Methode.
    let a = rpc(&app, LESEN, "initialize", init["params"].clone()).await;
    assert_eq!(a["result"]["protocolVersion"], json!("2025-06-18"));
    assert!(a["result"]["capabilities"]["tools"].is_object());
    let (s, _) = senden(
        &app,
        Method::POST,
        "/mcp",
        Some(LESEN),
        json!({"jsonrpc": "2.0", "method": "notifications/initialized"}),
        false,
    )
    .await;
    assert_eq!(s, StatusCode::ACCEPTED);
    let a = rpc(&app, LESEN, "resources/write", json!({})).await;
    assert_eq!(a["error"]["code"], json!(-32601));

    // 3. Werkzeuge gezählt, alle nur lesend.
    let a = rpc(&app, LESEN, "tools/list", json!({})).await;
    let namen: BTreeSet<&str> = a["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| {
            assert_eq!(t["annotations"]["readOnlyHint"], json!(true), "{t}");
            t["name"].as_str().unwrap()
        })
        .collect();
    let erwartet = BTreeSet::from([
        "qw_quellen",
        "qw_frische",
        "qw_objekt",
        "qw_cve",
        "qw_satz",
        "qw_stichtag",
        "qw_aenderungen",
        "qw_liste",
        "qw_suche",
        "qw_cve_suche",
        "qw_cve_betroffen",
        "qw_suche_alle",
        "qw_ioc",
    ]);
    assert_eq!(namen, erwartet);

    // 4. Jedes Werkzeug aufrufen: kein Schreiben, Herkunft überall, keine
    // VulnCheck-Daten.
    let vorher = bestand(&speicher).await;
    let aufrufe = [
        ("qw_quellen", json!({})),
        ("qw_suche_alle", json!({"text": "fortios"})),
        ("qw_frische", json!({})),
        ("qw_objekt", json!({"art": "paket", "schluessel": "a"})),
        (
            "qw_objekt",
            json!({"art": "paket", "schluessel": "a", "stichtag": "2099-01-01T00:00:00Z"}),
        ),
        ("qw_satz", json!({"quelle": "test_q", "schluessel": "a"})),
        ("qw_stichtag", json!({"quelle": "test_q"})),
        (
            "qw_aenderungen",
            json!({"quelle": "test_q", "seit": "2000-01-01T00:00:00Z"}),
        ),
        (
            "qw_liste",
            json!({"quelle": "test_q", "von": "2000-01-01T00:00:00Z", "limit": 10}),
        ),
        // Der Fake speichert JSON-Strings ("1", "2"); ohne Feld `text` wird
        // der ganze Inhalt durchsucht, also "1" samt Anführungszeichen.
        ("qw_suche", json!({"quelle": "test_q", "text": "\"1\""})),
    ];
    let mut gesehen = BTreeSet::new();
    // qw_cve liefert je CVE einen Eintrag (Sätze darin) und den Quellstand.
    let (fehler, wert) = werkzeug(
        &app,
        "qw_cve",
        json!({"ids": ["cve-2026-0001", "CVE-2026-0001"], "quellen": ["test_q"]}),
    )
    .await;
    assert!(!fehler, "qw_cve: {wert}");
    assert!(wert["hinweis"].is_string(), "qw_cve: {wert}");
    assert_eq!(wert["anzahl"], json!(1), "normalisiert, doppelt: {wert}");
    assert_eq!(wert["daten"][0]["cve"], json!("CVE-2026-0001"), "{wert}");
    assert_eq!(wert["quellen"][0]["quelle"], json!("test_q"), "{wert}");
    // Ohne quellen: Standardquellen, die es nicht gibt, fallen weg.
    let (fehler, wert) = werkzeug(&app, "qw_cve", json!({"ids": ["CVE-2026-0001"]})).await;
    assert!(!fehler, "qw_cve: {wert}");
    assert_eq!(wert["quellen"], json!([]), "{wert}");
    gesehen.insert("qw_cve");
    // Ohne freigegebene Quelle nvd: unbekannt (Treffer in tests/cve_suche.rs).
    let (fehler, wert) = werkzeug(&app, "qw_cve_suche", json!({"text": "fortios"})).await;
    assert!(
        fehler && wert.as_str().unwrap().contains("unbekannt"),
        "{wert}"
    );
    gesehen.insert("qw_cve_suche");
    let (fehler, wert) = werkzeug(
        &app,
        "qw_cve_betroffen",
        json!({"produkt": "fortios", "version": "7.4.3"}),
    )
    .await;
    assert!(
        fehler && wert.as_str().unwrap().contains("unbekannt"),
        "{wert}"
    );
    gesehen.insert("qw_cve_betroffen");
    // Ebenso ohne IOC-Quellen (Treffer in tests/ioc_suche.rs).
    let (fehler, wert) = werkzeug(&app, "qw_ioc", json!({"werte": "192.0.2.7"})).await;
    assert!(
        fehler && wert.as_str().unwrap().contains("unbekannt"),
        "{wert}"
    );
    gesehen.insert("qw_ioc");
    for (name, argumente) in aufrufe {
        let (fehler, wert) = werkzeug(&app, name, argumente).await;
        assert!(!fehler, "{name}: {wert}");
        assert!(wert["hinweis"].is_string(), "{name}: {wert}");
        assert!(
            !wert.to_string().contains("vulncheck"),
            "{name} liefert VulnCheck: {wert}"
        );
        let daten = wert["daten"].as_array().unwrap();
        // Die Testsätze haben keine Quellzeit, das Zeitfenster bleibt leer;
        // `test_q` hat kein Suchprofil (Treffer in tests/quellen_suche.rs).
        assert!(
            ["qw_liste", "qw_suche_alle"].contains(&name) || !daten.is_empty(),
            "{name}: keine Daten"
        );
        for d in daten {
            let h = &d["herkunft"];
            assert_eq!(h["quelle"], json!("test_q"), "{name}: {d}");
            assert_eq!(h["stufe"], json!("A"), "{name}: {d}");
            assert!(h["anbieter"].is_string(), "{name}: {d}");
            assert!(h["nutzungsbedingungen"].is_string(), "{name}: {d}");
            assert_eq!(h["nutzung"], json!("grauzone"), "{name}: {d}");
            if d.get("schluessel").is_some() {
                assert!(h["abgerufen_von"].is_string(), "{name}: {d}");
            }
        }
        gesehen.insert(name);
    }
    assert_eq!(gesehen, erwartet, "jedes Werkzeug aufgerufen");

    // 5. VulnCheck auch gezielt nicht: wie eine unbekannte Quelle.
    for (name, argumente) in [
        (
            "qw_satz",
            json!({"quelle": "vulncheck_kev", "schluessel": "a"}),
        ),
        ("qw_stichtag", json!({"quelle": "vulncheck_kev"})),
        (
            "qw_aenderungen",
            json!({"quelle": "vulncheck_kev", "seit": "2000-01-01T00:00:00Z"}),
        ),
        (
            "qw_liste",
            json!({"quelle": "vulncheck_kev", "von": "2000-01-01T00:00:00Z"}),
        ),
        (
            "qw_cve",
            json!({"ids": ["CVE-2026-0001"], "quellen": ["test_q", "vulncheck_kev"]}),
        ),
        // Durchsuchbar, aber nicht für MCP freigegeben: unbekannt.
        (
            "qw_suche",
            json!({"quelle": "vulncheck_kev", "text": "\"1\""}),
        ),
        ("qw_suche", json!({"quelle": "epss", "text": "abc"})),
        // EPSS hat keine Rohsätze; ohne Freigabe ebenso unbekannt.
        (
            "qw_cve",
            json!({"ids": ["CVE-2026-0001"], "quellen": ["epss"]}),
        ),
    ] {
        let (fehler, wert) = werkzeug(&app, name, argumente).await;
        assert!(fehler, "{name}: {wert}");
        assert!(
            wert.as_str().unwrap().contains("unbekannt"),
            "{name}: {wert}"
        );
    }

    // 6. Schreibende Werkzeuge gibt es nicht; ungültige Argumente sind Fehler.
    for name in ["qw_bewerten", "bewertung_schreiben", "qw_intake", "intake"] {
        let a = rpc(
            &app,
            ALLES,
            "tools/call",
            json!({"name": name, "arguments": {"quelle": "test_q"}}),
        )
        .await;
        assert_eq!(a["error"]["code"], json!(-32602), "{name}: {a}");
    }
    let (fehler, _) = werkzeug(&app, "qw_quellen", json!({"schreiben": true})).await;
    assert!(fehler, "unbekanntes Argument");
    for argumente in [
        json!({"quelle": "test_q", "text": "ab"}),
        json!({"quelle": "test_q", "text": "x".repeat(201)}),
        json!({"quelle": "test_q", "text": "a\u{0}bc"}),
        json!({"quelle": "test_q", "text": "abc", "limit": 101}),
        json!({"quelle": "test_q", "text": "abc", "cursor": "kaputt"}),
        json!({"quelle": "test_q"}),
    ] {
        let (fehler, wert) = werkzeug(&app, "qw_suche", argumente.clone()).await;
        assert!(fehler, "{argumente}: {wert}");
    }
    // Platzhalter wörtlich: "%%%" findet nichts, obwohl es Sätze gibt.
    let (fehler, wert) =
        werkzeug(&app, "qw_suche", json!({"quelle": "test_q", "text": "%%%"})).await;
    assert!(!fehler, "{wert}");
    assert_eq!(wert["daten"], json!([]), "{wert}");
    // Ohne Schalter `suche` ist die freigegebene Quelle nicht durchsuchbar.
    let a = rpc(
        &mcp_ohne_suche,
        LESEN,
        "tools/call",
        json!({"name": "qw_suche", "arguments": {"quelle": "test_q", "text": "\"1\""}}),
    )
    .await;
    assert_eq!(a["result"]["isError"], json!(true), "{a}");
    assert!(
        a["result"]["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("unbekannt"),
        "{a}"
    );

    // 7. Der MCP-Router allein kennt keine Schreib- oder Intake-Pfade, auch
    // nicht mit einem Schlüssel, der alles darf.
    let bewertung = json!({"gegenstand_art": "cve", "gegenstand": "CVE-2026-0001",
        "art": "ssvc", "inhalt": {}});
    for (pfad, body) in [
        ("/v1/bewertungen", bewertung),
        (
            "/v1/intake",
            json!({"quelle": "test_q", "parametersatz": {}}),
        ),
    ] {
        let (s, _) = senden(&mcp, Method::POST, pfad, Some(ALLES), body, false).await;
        assert_eq!(s, StatusCode::NOT_FOUND, "POST {pfad} über MCP-Router");
    }
    assert_eq!(bestand(&speicher).await, vorher, "MCP hat geschrieben");

    speicher.pool().close().await;
    sqlx::raw_sql(AssertSqlSafe(format!("DROP DATABASE {name} WITH (FORCE)")))
        .execute(&mut admin)
        .await
        .unwrap();
    let _ = std::fs::remove_dir_all(dir);
}
