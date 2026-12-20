//! Werkzeugschlüssel: Prüfung, Ablauf, Widerruf, Rotation mit Übergangsfrist
//! und Prüfung mit der Dienstrolle ohne Lesezugriff auf die Hashes.
//! Lauf wie in `historie.rs` beschrieben (`DATABASE_URL`, `--include-ignored`).

mod gemeinsam;

use gemeinsam::TestDb;
use modell::Recht;
use serde_json::json;
use speicher::{NeueBewertung, SchluesselFehler, Speicher, schluessel_hash};
use sqlx::postgres::PgPoolOptions;
use sqlx::{AssertSqlSafe, ConnectOptions};
use time::{Duration, OffsetDateTime};

#[tokio::test]
#[ignore = "braucht DATABASE_URL (PostgreSQL 16 + TimescaleDB)"]
async fn pruefen_ablauf_und_widerruf() {
    let db = TestDb::neu().await;
    let s = &db.speicher;
    let id = s
        .schluessel_anlegen("cyberlage", &schluessel_hash("qw_a"), &[Recht::Lesen], None)
        .await
        .unwrap()
        .unwrap();
    let z = s.schluessel_pruefen("qw_a").await.unwrap().unwrap();
    assert_eq!(z.werkzeug, "cyberlage");
    assert!(z.darf(Recht::Lesen) && !z.darf(Recht::Bewerten) && !z.darf(Recht::Intake));
    assert_eq!(s.schluessel_pruefen("qw_b").await.unwrap(), None);

    // abgelaufen
    s.schluessel_anlegen(
        "cyberlage",
        &schluessel_hash("qw_alt"),
        &[Recht::Lesen],
        Some(OffsetDateTime::now_utc() - Duration::minutes(1)),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(s.schluessel_pruefen("qw_alt").await.unwrap(), None);

    // widerrufen
    assert!(s.schluessel_widerrufen(id).await.unwrap());
    assert!(!s.schluessel_widerrufen(id).await.unwrap());
    assert_eq!(s.schluessel_pruefen("qw_a").await.unwrap(), None);

    // Name und Rechte geprüft
    assert_eq!(
        s.schluessel_anlegen("Böse Name", &schluessel_hash("x"), &[Recht::Lesen], None)
            .await
            .unwrap(),
        Err(SchluesselFehler::Name("Böse Name".into()))
    );
    assert_eq!(
        s.schluessel_anlegen("x", &schluessel_hash("x"), &[], None)
            .await
            .unwrap(),
        Err(SchluesselFehler::KeineRechte)
    );
    db.aufraeumen().await;
}

#[tokio::test]
#[ignore = "braucht DATABASE_URL (PostgreSQL 16 + TimescaleDB)"]
async fn rotation_mit_uebergangsfrist() {
    let db = TestDb::neu().await;
    let s = &db.speicher;
    assert_eq!(
        s.schluessel_rotieren("sentinel", &schluessel_hash("qw_n"), Duration::days(7))
            .await
            .unwrap(),
        Err(SchluesselFehler::NichtsZuRotieren("sentinel".into()))
    );
    s.schluessel_anlegen(
        "sentinel",
        &schluessel_hash("qw_1"),
        &[Recht::Lesen, Recht::Bewerten],
        None,
    )
    .await
    .unwrap()
    .unwrap();
    // Anderes Werkzeug bleibt unberührt.
    s.schluessel_anlegen("andere", &schluessel_hash("qw_x"), &[Recht::Lesen], None)
        .await
        .unwrap()
        .unwrap();

    let (_, alt) = s
        .schluessel_rotieren("sentinel", &schluessel_hash("qw_2"), Duration::days(7))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(alt, 1);
    // Während der Frist gelten beide, der neue mit denselben Rechten.
    let neu = s.schluessel_pruefen("qw_2").await.unwrap().unwrap();
    assert_eq!(neu.rechte, vec![Recht::Lesen, Recht::Bewerten]);
    assert!(s.schluessel_pruefen("qw_1").await.unwrap().is_some());
    let liste = s.schluessel_liste().await.unwrap();
    let qw1 = liste
        .iter()
        .find(|k| k.werkzeug == "sentinel" && k.gueltig_bis.is_some())
        .unwrap();
    let rest = qw1.gueltig_bis.unwrap() - OffsetDateTime::now_utc();
    assert!(
        rest > Duration::days(6) && rest <= Duration::days(7),
        "{rest}"
    );
    assert!(
        liste
            .iter()
            .any(|k| k.werkzeug == "andere" && k.gueltig_bis.is_none())
    );

    // Rotation ohne Frist: der vorige Schlüssel gilt sofort nicht mehr; ein
    // früheres Ablaufdatum (qw_1) wird nicht verlängert.
    let (_, alt) = s
        .schluessel_rotieren("sentinel", &schluessel_hash("qw_3"), Duration::ZERO)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(alt, 2);
    assert_eq!(s.schluessel_pruefen("qw_1").await.unwrap(), None);
    assert_eq!(s.schluessel_pruefen("qw_2").await.unwrap(), None);
    assert!(s.schluessel_pruefen("qw_3").await.unwrap().is_some());
    assert!(s.schluessel_pruefen("qw_x").await.unwrap().is_some());
    db.aufraeumen().await;
}

/// Die Dienstrolle prüft Schlüssel über die Funktion, liest aber keine Hashes;
/// Bewertungen schreibt sie, Migrationen sieht sie als vollständig.
#[tokio::test]
#[ignore = "braucht DATABASE_URL (PostgreSQL 16 + TimescaleDB)"]
async fn dienstrolle_prueft_ohne_hashes_zu_lesen() {
    let db = TestDb::neu().await;
    db.speicher
        .schluessel_anlegen("cyberlage", &schluessel_hash("qw_d"), &[Recht::Lesen], None)
        .await
        .unwrap()
        .unwrap();
    let rolle = format!("{}_dienst", db.name);
    sqlx::query(AssertSqlSafe(format!(
        "CREATE ROLE {rolle} LOGIN PASSWORD 'testpw' IN ROLE quellwerk_dienst"
    )))
    .execute(db.speicher.pool())
    .await
    .unwrap();
    let pool = PgPoolOptions::new()
        .max_connections(1)
        .connect_with(
            db.basis
                .clone()
                .database(&db.name)
                .username(&rolle)
                .password("testpw"),
        )
        .await
        .unwrap();
    let dienst = Speicher::aus_pool(pool.clone());

    assert_eq!(
        dienst
            .schluessel_pruefen("qw_d")
            .await
            .unwrap()
            .unwrap()
            .werkzeug,
        "cyberlage"
    );
    for sql in [
        "SELECT schluessel_hash FROM werkzeug_schluessel",
        "UPDATE werkzeug_schluessel SET widerrufen_am = NULL",
        "INSERT INTO werkzeug_schluessel (werkzeug, schluessel_hash, rechte)
         VALUES ('x', decode(repeat('00', 32), 'hex'), ARRAY['intake'])",
    ] {
        let e = sqlx::query(sql).execute(&pool).await.expect_err(sql);
        assert_eq!(
            e.as_database_error()
                .and_then(|d| d.code().map(|c| c.into_owned()))
                .as_deref(),
            Some("42501"),
            "{sql}: {e}"
        );
    }
    let id = dienst
        .bewertung_anhaengen(&NeueBewertung {
            werkzeug: "cyberlage".into(),
            gegenstand_art: "cyberlage_woche".into(),
            gegenstand: "2026-W50".into(),
            objekt_id: None,
            art: "plausibilitaet".into(),
            inhalt: json!({"ok": true}),
            modell: None,
            judge_modell: None,
            grundlage: json!([]),
        })
        .await
        .unwrap();
    assert!(id > 0);
    assert!(dienst.ausstehende_migrationen().await.unwrap().is_empty());

    pool.close().await;
    let basis = db.basis.clone();
    db.aufraeumen().await;
    let mut admin = basis.connect().await.unwrap();
    sqlx::raw_sql(AssertSqlSafe(format!("DROP ROLE IF EXISTS {rolle}")))
        .execute(&mut admin)
        .await
        .unwrap();
}

/// Migration 0014: das Recht intake_web ist speicherbar und kommt beim
/// Prüfen zurück.
#[tokio::test]
#[ignore = "braucht DATABASE_URL (PostgreSQL 16 + TimescaleDB)"]
async fn recht_intake_web() {
    let db = TestDb::neu().await;
    let s = &db.speicher;
    s.schluessel_anlegen(
        "report",
        &schluessel_hash("qw_web"),
        &[Recht::Lesen, Recht::Intake, Recht::IntakeWeb],
        None,
    )
    .await
    .unwrap()
    .unwrap();
    let z = s.schluessel_pruefen("qw_web").await.unwrap().unwrap();
    assert!(z.darf(Recht::IntakeWeb) && z.darf(Recht::Intake));
}
