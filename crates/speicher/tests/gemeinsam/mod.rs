//! Gemeinsame Hilfen der DB-Tests (eigene Datenbank je Test).

#![allow(dead_code)]

use std::str::FromStr;
use std::sync::atomic::{AtomicU32, Ordering};

use serde_json::Value;
use speicher::{NeueQuelle, NeuerRohsatz, Speicher};
use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
use time::{Month, OffsetDateTime};
// Test-Namen werden hier erzeugt, nicht von außen; daher AssertSqlSafe.
use sqlx::{AssertSqlSafe, ConnectOptions, Connection};

const OHNE_DB: &str =
    "braucht DATABASE_URL (PostgreSQL 16 + TimescaleDB), Lauf mit --include-ignored";

/// Rollen gelten clusterweit; Migrationen der Testdatenbanken nacheinander.
static MIGRATION_SPERRE: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
static ZAEHLER: AtomicU32 = AtomicU32::new(0);

pub struct TestDb {
    pub speicher: Speicher,
    pub name: String,
    pub basis: PgConnectOptions,
}

impl TestDb {
    pub async fn neu() -> Self {
        let url = std::env::var("DATABASE_URL").expect(OHNE_DB);
        let basis = PgConnectOptions::from_str(&url).expect("DATABASE_URL ungültig");
        let name = format!(
            "qw_test_{}_{}_{}",
            std::process::id(),
            OffsetDateTime::now_utc().unix_timestamp_nanos() / 1000,
            ZAEHLER.fetch_add(1, Ordering::Relaxed)
        );
        let mut admin = basis.connect().await.expect("Verbindung zur Test-DB");
        sqlx::raw_sql(AssertSqlSafe(format!("CREATE DATABASE {name}")))
            .execute(&mut admin)
            .await
            .unwrap();
        admin.close().await.unwrap();

        let pool = PgPoolOptions::new()
            .max_connections(4)
            .connect_with(basis.clone().database(&name))
            .await
            .unwrap();
        let speicher = Speicher::aus_pool(pool);
        {
            let _sperre = MIGRATION_SPERRE.lock().await;
            speicher.migrieren().await.expect("Migrationen");
        }
        speicher
            .quelle_speichern(&NeueQuelle {
                id: "test_kev".into(),
                name: "Testquelle".into(),
                anbieter: "test".into(),
                stufe: Some(modell::Quellstufe::A),
                nutzungsbedingungen: "intern".into(),
                nutzung: None,
            })
            .await
            .unwrap();
        Self {
            speicher,
            name,
            basis,
        }
    }

    pub async fn anzahl_rohsaetze(&self) -> i64 {
        let (n,): (i64,) = sqlx::query_as("SELECT count(*) FROM rohsatz")
            .fetch_one(self.speicher.pool())
            .await
            .unwrap();
        n
    }

    pub async fn aufraeumen(self) {
        self.speicher.pool().close().await;
        let mut admin = self.basis.connect().await.unwrap();
        sqlx::raw_sql(AssertSqlSafe(format!(
            "DROP DATABASE IF EXISTS {} WITH (FORCE)",
            self.name
        )))
        .execute(&mut admin)
        .await
        .unwrap();
    }
}

pub fn tag(t: u8) -> OffsetDateTime {
    time::Date::from_calendar_date(2026, Month::December, t)
        .unwrap()
        .with_hms(6, 0, 0)
        .unwrap()
        .assume_utc()
}

pub fn satz(schluessel: &str, inhalt: Value, quellzeit: Option<OffsetDateTime>) -> NeuerRohsatz {
    NeuerRohsatz {
        quelle_id: "test_kev".into(),
        schluessel: schluessel.into(),
        quellzeit,
        inhalt,
        rohdatei_id: None,
    }
}
