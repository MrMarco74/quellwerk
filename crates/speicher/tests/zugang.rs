//! Zugangsdaten der Quellen: verschlüsselt ablegen, ersetzen, löschen, mit der
//! Dienstrolle nur lesen. Lauf wie in `historie.rs` beschrieben
//! (`DATABASE_URL`, `--include-ignored`).

mod gemeinsam;

use gemeinsam::TestDb;
use speicher::{Klartext, Speicher, Zugangsschluessel};
use sqlx::AssertSqlSafe;
use sqlx::postgres::PgPoolOptions;

const HEX: &str = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f";
const ANDERS: &str = "ff02030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f00";

#[tokio::test]
#[ignore = "braucht DATABASE_URL (PostgreSQL 16 + TimescaleDB)"]
async fn setzen_ersetzen_laden_loeschen() {
    let db = TestDb::neu().await;
    let s = &db.speicher;
    let k = Zugangsschluessel::aus_hex(HEX).unwrap();
    assert!(s.zugang_status().await.unwrap().is_empty());

    let v = k
        .versiegeln("nvd", &Klartext::neu("nvd-geheim").unwrap())
        .unwrap();
    s.zugang_setzen("nvd", &v, Some("web")).await.unwrap();
    let w = k
        .versiegeln("vulncheck_kev", &Klartext::neu("vc-geheim").unwrap())
        .unwrap();
    s.zugang_setzen("vulncheck_kev", &w, None).await.unwrap();

    let stand = s.zugang_status().await.unwrap();
    assert_eq!(
        stand.iter().map(|z| z.quelle.as_str()).collect::<Vec<_>>(),
        ["nvd", "vulncheck_kev"]
    );
    assert_eq!(stand[0].geaendert_von.as_deref(), Some("web"));
    // Klartext steht nirgends in der Tabelle.
    let (treffer,): (i64,) = sqlx::query_as(
        "SELECT count(*) FROM quellzugang WHERE position('geheim'::bytea in chiffrat) > 0",
    )
    .fetch_one(s.pool())
    .await
    .unwrap();
    assert_eq!(treffer, 0);

    let e = s.zugang_laden_alle(&k).await.unwrap();
    assert!(e.fehler.is_empty());
    assert_eq!(e.klartexte["nvd"].offenlegen(), "nvd-geheim");
    assert_eq!(e.klartexte["vulncheck_kev"].offenlegen(), "vc-geheim");

    // Ersetzen: eine Zeile, neuer Wert.
    let neu = k
        .versiegeln("nvd", &Klartext::neu("nvd-neu").unwrap())
        .unwrap();
    s.zugang_setzen("nvd", &neu, Some("web")).await.unwrap();
    let e = s.zugang_laden_alle(&k).await.unwrap();
    assert_eq!(e.klartexte.len(), 2);
    assert_eq!(e.klartexte["nvd"].offenlegen(), "nvd-neu");

    // Falscher Hauptschlüssel: alle Zeilen als Fehler, keine Klartexte.
    let falsch = Zugangsschluessel::aus_hex(ANDERS).unwrap();
    let e = s.zugang_laden_alle(&falsch).await.unwrap();
    assert!(e.klartexte.is_empty() && e.fehler.len() == 2);

    // Zeilen vertauscht (Chiffrat von nvd unter vulncheck_kev): AAD schlägt an.
    sqlx::query(
        "UPDATE quellzugang SET nonce = n.nonce, chiffrat = n.chiffrat
           FROM quellzugang n WHERE quellzugang.quelle = 'vulncheck_kev' AND n.quelle = 'nvd'",
    )
    .execute(s.pool())
    .await
    .unwrap();
    let e = s.zugang_laden_alle(&k).await.unwrap();
    assert_eq!(e.klartexte.keys().collect::<Vec<_>>(), ["nvd"]);
    assert_eq!(e.fehler.len(), 1);

    assert!(s.zugang_loeschen("nvd").await.unwrap());
    assert!(!s.zugang_loeschen("nvd").await.unwrap());
    assert_eq!(s.zugang_status().await.unwrap().len(), 1);
}

#[tokio::test]
#[ignore = "braucht DATABASE_URL (PostgreSQL 16 + TimescaleDB)"]
async fn dienstrolle_liest_nur() {
    let db = TestDb::neu().await;
    let k = Zugangsschluessel::aus_hex(HEX).unwrap();
    let v = k
        .versiegeln("nvd", &Klartext::neu("nvd-geheim").unwrap())
        .unwrap();
    db.speicher.zugang_setzen("nvd", &v, None).await.unwrap();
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
    let e = dienst.zugang_laden_alle(&k).await.unwrap();
    assert_eq!(e.klartexte["nvd"].offenlegen(), "nvd-geheim");
    for sql in [
        "DELETE FROM quellzugang",
        "UPDATE quellzugang SET geaendert_von = 'x'",
        "INSERT INTO quellzugang (quelle, nonce, chiffrat)
         VALUES ('nvd2', decode(repeat('00', 12), 'hex'), decode(repeat('00', 20), 'hex'))",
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
}
