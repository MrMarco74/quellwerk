//! Erstbestand aus Cyberlage gegen PostgreSQL 16 mit TimescaleDB (S1-M8).
//!
//! Braucht `DATABASE_URL` (Superuser, z. B. der Test-Container), deshalb
//! `#[ignore]`. Die Quelldateien sind kleine synthetische Beispiele, die jeder
//! Test selbst in ein temporäres Verzeichnis schreibt.

use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::sync::atomic::{AtomicU32, Ordering};

use admin::cyberlage::{self, Bericht, QUELLE_CVE, QUELLE_NVD};
use serde_json::{Value, json};
use speicher::{NeuerRohsatz, Rohablage, Speicher};
use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
use sqlx::{AssertSqlSafe, ConnectOptions, Connection};
use time::{Month, OffsetDateTime};

const OHNE_DB: &str = "braucht DATABASE_URL (PostgreSQL 16 + TimescaleDB)";
static ZAEHLER: AtomicU32 = AtomicU32::new(0);
static MIGRATION_SPERRE: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

struct Umgebung {
    speicher: Speicher,
    name: String,
    basis: PgConnectOptions,
    verzeichnis: PathBuf,
    ablage: Rohablage,
}

fn eindeutig() -> String {
    format!(
        "{}_{}_{}",
        std::process::id(),
        OffsetDateTime::now_utc().unix_timestamp_nanos() / 1000,
        ZAEHLER.fetch_add(1, Ordering::Relaxed)
    )
}

impl Umgebung {
    async fn neu() -> Self {
        let url = std::env::var("DATABASE_URL").expect(OHNE_DB);
        let basis = PgConnectOptions::from_str(&url).expect("DATABASE_URL ungültig");
        let name = format!("qw_import_{}", eindeutig());
        let mut verbindung = basis.connect().await.unwrap();
        sqlx::raw_sql(AssertSqlSafe(format!("CREATE DATABASE {name}")))
            .execute(&mut verbindung)
            .await
            .unwrap();
        verbindung.close().await.unwrap();
        let pool = PgPoolOptions::new()
            .max_connections(4)
            .connect_with(basis.clone().database(&name))
            .await
            .unwrap();
        let speicher = Speicher::aus_pool(pool);
        {
            let _sperre = MIGRATION_SPERRE.lock().await;
            speicher.migrieren().await.unwrap();
        }
        let verzeichnis = std::env::temp_dir().join(format!("qw_import_{}", eindeutig()));
        std::fs::create_dir_all(&verzeichnis).unwrap();
        let ablage = Rohablage::neu(verzeichnis.join("roh")).unwrap();
        Self {
            speicher,
            name,
            basis,
            verzeichnis,
            ablage,
        }
    }

    fn quelle(&self) -> PathBuf {
        self.verzeichnis.join("quelle")
    }

    async fn importieren(&self, stand: OffsetDateTime) -> Bericht {
        cyberlage::importieren(&self.speicher, &self.ablage, &self.quelle(), Some(stand))
            .await
            .unwrap()
    }

    async fn zahl(&self, sql: &str) -> i64 {
        let (n,): (i64,) = sqlx::query_as(AssertSqlSafe(sql.to_owned()))
            .fetch_one(self.speicher.pool())
            .await
            .unwrap();
        n
    }

    async fn aufraeumen(self) {
        self.speicher.pool().close().await;
        let mut v = self.basis.connect().await.unwrap();
        sqlx::raw_sql(AssertSqlSafe(format!(
            "DROP DATABASE IF EXISTS {} WITH (FORCE)",
            self.name
        )))
        .execute(&mut v)
        .await
        .unwrap();
        let _ = std::fs::remove_dir_all(&self.verzeichnis);
    }
}

fn schreiben(pfad: &Path, inhalt: &Value) {
    std::fs::create_dir_all(pfad.parent().unwrap()).unwrap();
    std::fs::write(pfad, serde_json::to_vec(inhalt).unwrap()).unwrap();
}

/// Synthetische Quelldateien im Aufbau von Cyberlage.
fn quelldateien(wurzel: &Path) {
    // Seed: 3 Einträge, davon einer ungültig; CVE-2024-3400 auch im Cache.
    schreiben(
        &wurzel.join("cve_published_seed.json"),
        &json!({"CVE-2024-3400": "2024-04-12", "CVE-2023-4966": "2023-10-10", "CVE-XXXX-1": "2024-01-01"}),
    );
    // Cache: 3 Einträge, einer ohne Datum.
    schreiben(
        &wurzel.join("cache/cve_published.json"),
        &json!({"CVE-2024-3400": "2024-04-12", "CVE-2021-44228": "2021-12-10", "CVE-2026-0001": null}),
    );
    // NVD-Quartale: 2 gültige, 1 ungültiger Schlüssel.
    schreiben(
        &wurzel.join("cache/cve_published_quartale.json"),
        &json!({"2025-Q1": 12000, "2025-Q2": 11000, "2025-Q9": 1}),
    );
    for (kw, stand) in [("2026-49", "2026-12-05"), ("2026-50", "2026-12-12")] {
        schreiben(
            &wurzel.join(format!("kw/{kw}/mapdata.json")),
            &json!({"summary": {"stand": format!("{stand}T17:30:00+00:00"),
                                "fenster_bis": stand, "ransomware_7d": 100},
                    "countries": []}),
        );
        std::fs::write(wurzel.join(format!("kw/{kw}/index.html")), "<html></html>").unwrap();
    }
    std::fs::create_dir_all(wurzel.join("kw/kein-name")).unwrap();
}

fn tag(t: u8) -> OffsetDateTime {
    time::Date::from_calendar_date(2026, Month::December, t)
        .unwrap()
        .with_hms(6, 0, 0)
        .unwrap()
        .assume_utc()
}

/// Echter Abruf: Inhalt wie ein CVE-Datensatz bzw. eine NVD-Zählabfrage.
fn echt(quelle: &str, schluessel: &str, inhalt: Value) -> NeuerRohsatz {
    NeuerRohsatz {
        quelle_id: quelle.into(),
        schluessel: schluessel.into(),
        quellzeit: None,
        inhalt,
        rohdatei_id: None,
    }
}

fn cve_datensatz(cve: &str) -> Value {
    json!({"dataType": "CVE_RECORD", "cveMetadata": {"cveId": cve, "state": "PUBLISHED",
           "datePublished": "2024-04-12T08:15:00.000Z"}})
}

#[tokio::test]
#[ignore = "braucht DATABASE_URL (PostgreSQL 16 + TimescaleDB)"]
async fn zaehlabgleich_und_wiederholbar() {
    let u = Umgebung::neu().await;
    quelldateien(&u.quelle());

    let b = u.importieren(tag(8)).await;
    let cve = b.cve.as_ref().unwrap();
    // Vereinigung: 3400, 4966, 44228, 0001 (ungültige ID verworfen).
    assert_eq!(cve.schluessel.len(), 4);
    assert_eq!((cve.neu, cve.unveraendert, cve.uebersprungen), (4, 0, 0));
    assert_eq!(
        b.nvd.as_ref().unwrap().schluessel,
        ["quartal:2025-Q1", "quartal:2025-Q2"]
    );
    assert_eq!(
        b.wochen.as_ref().unwrap().schluessel,
        ["2026-W49", "2026-W50"]
    );

    let abgleich = cyberlage::abgleichen(&u.speicher, &b).await.unwrap();
    assert!(abgleich.iter().all(|z| z.stimmt), "{abgleich:?}");
    let zahlen: Vec<(Option<u64>, u64)> =
        abgleich.iter().map(|z| (z.quelle, z.datenbank)).collect();
    assert_eq!(zahlen, [(Some(4), 4), (Some(2), 2), (Some(2), 2)]);
    println!("{}", cyberlage::ausgabe(&b, &abgleich));

    // Herkunft: Rohdateien mit relativen Namen und Herkunftstext, Dateien abgelegt.
    let herkunft: Vec<(String, Value)> =
        sqlx::query_as("SELECT herkunft_url, parametersatz FROM rohdatei ORDER BY herkunft_url")
            .fetch_all(u.speicher.pool())
            .await
            .unwrap();
    assert_eq!(herkunft.len(), 3);
    for (url, p) in &herkunft {
        assert!(url.starts_with("import:cyberlage/"), "{url}");
        assert!(!url.contains(&*u.verzeichnis.to_string_lossy()), "{url}");
        assert_eq!(
            p["herkunft"],
            json!("Import aus Cyberlage, Stand 2026-12-08")
        );
    }
    assert_eq!(std::fs::read_dir(u.ablage.wurzel()).unwrap().count(), 3);
    // Frische bleibt unberührt (erster echter Abruf wird nicht verschoben).
    assert_eq!(u.zahl("SELECT count(*) FROM frische").await, 0);
    // Bewertung: Werkzeug, Zeitpunkt aus summary.stand, Woche als Grundlage.
    let (zeitpunkt, grundlage): (OffsetDateTime, Value) = sqlx::query_as(
        "SELECT zeitpunkt, grundlage FROM bewertung
          WHERE werkzeug = 'cyberlage' AND gegenstand = '2026-W50'",
    )
    .fetch_one(u.speicher.pool())
    .await
    .unwrap();
    assert_eq!(
        zeitpunkt,
        tag(12)
            .replace_hour(17)
            .unwrap()
            .replace_minute(30)
            .unwrap()
    );
    assert_eq!(grundlage[0]["schluessel"], json!("2026-W50"));

    // Zweiter Lauf: nichts kommt doppelt.
    let (roh, staende, bew) = (
        u.zahl("SELECT count(*) FROM rohsatz").await,
        u.zahl("SELECT count(*) FROM rohsatz_stand").await,
        u.zahl("SELECT count(*) FROM bewertung").await,
    );
    assert_eq!((roh, staende, bew), (6, 6, 2));
    let b2 = u.importieren(tag(8)).await;
    assert_eq!(b2.cve.as_ref().unwrap().neu, 0);
    assert_eq!(b2.cve.as_ref().unwrap().unveraendert, 4);
    assert_eq!(b2.wochen.as_ref().unwrap().neu, 0);
    assert_eq!(u.zahl("SELECT count(*) FROM rohsatz").await, roh);
    assert_eq!(u.zahl("SELECT count(*) FROM rohsatz_stand").await, staende);
    assert_eq!(u.zahl("SELECT count(*) FROM bewertung").await, bew);
    assert_eq!(u.zahl("SELECT count(*) FROM rohdatei").await, 3);
    let abgleich = cyberlage::abgleichen(&u.speicher, &b2).await.unwrap();
    assert!(abgleich.iter().all(|z| z.stimmt), "{abgleich:?}");

    u.aufraeumen().await;
}

#[tokio::test]
#[ignore = "braucht DATABASE_URL (PostgreSQL 16 + TimescaleDB)"]
async fn stand_am_tag_x_vor_dem_ersten_abruf() {
    let u = Umgebung::neu().await;
    quelldateien(&u.quelle());
    u.importieren(tag(8)).await;
    let s = &u.speicher;

    // Vor dem ersten Abruf: Stand am Tag 9 sind die Importdaten.
    let vorher = s
        .am_stichtag(QUELLE_CVE, "CVE-2024-3400", tag(9))
        .await
        .unwrap()
        .unwrap();
    assert!(cyberlage::ist_import(&vorher.inhalt));
    assert_eq!(
        vorher.inhalt["cveMetadata"]["datePublished"],
        json!("2024-04-12")
    );
    let alle = s.quelle_am_stichtag(QUELLE_CVE, tag(9), 100).await.unwrap();
    assert_eq!(alle.len(), 4);
    assert!(alle.iter().all(|r| cyberlage::ist_import(&r.inhalt)));
    let quartal = s
        .am_stichtag(QUELLE_NVD, "quartal:2025-Q1", tag(9))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(quartal.inhalt["totalResults"], json!(12000));
    // Vor dem Stand des Imports gab es nichts.
    assert!(
        s.am_stichtag(QUELLE_CVE, "CVE-2024-3400", tag(7))
            .await
            .unwrap()
            .is_none()
    );

    // Erster echter Abruf am Tag 10, gleiche Zahl bei NVD: trotzdem neue Version.
    s.rohsaetze_schreiben(
        tag(10),
        &[
            echt(QUELLE_CVE, "CVE-2024-3400", cve_datensatz("CVE-2024-3400")),
            echt(
                QUELLE_NVD,
                "quartal:2025-Q1",
                json!({"von": "2025-01-01", "bis": "2025-03-31", "totalResults": 12000}),
            ),
        ],
    )
    .await
    .unwrap();
    for (q, k) in [
        (QUELLE_CVE, "CVE-2024-3400"),
        (QUELLE_NVD, "quartal:2025-Q1"),
    ] {
        let aktuell = s.aktuell(q, k).await.unwrap().unwrap();
        assert!(!cyberlage::ist_import(&aktuell.inhalt), "{k}");
        assert_eq!(aktuell.abgerufen_von, tag(10));
        // Import bleibt in der Historie und ist Stand am Tag 9.
        let tag9 = s.am_stichtag(q, k, tag(9)).await.unwrap().unwrap();
        assert!(cyberlage::ist_import(&tag9.inhalt), "{k}");
        assert_eq!(tag9.abgerufen_bis, tag(10));
        let versionen = u
            .zahl(&format!(
                "SELECT count(*) FROM rohsatz WHERE schluessel = '{k}'"
            ))
            .await;
        assert_eq!(versionen, 2, "{k}");
    }
    // Nicht abgerufene Schlüssel bleiben beim Import.
    let rest = s
        .aktuell(QUELLE_CVE, "CVE-2023-4966")
        .await
        .unwrap()
        .unwrap();
    assert!(cyberlage::ist_import(&rest.inhalt));

    u.aufraeumen().await;
}

#[tokio::test]
#[ignore = "braucht DATABASE_URL (PostgreSQL 16 + TimescaleDB)"]
async fn echter_abruf_wird_nie_ueberschrieben() {
    let u = Umgebung::neu().await;
    quelldateien(&u.quelle());
    let s = &u.speicher;
    s.quelle_sicherstellen(QUELLE_CVE).await.unwrap();
    s.quelle_sicherstellen(QUELLE_NVD).await.unwrap();

    // Echter Abruf vor dem Stand des Imports (Tag 5) und danach (Tag 10).
    s.rohsaetze_schreiben(
        tag(5),
        &[echt(
            QUELLE_CVE,
            "CVE-2024-3400",
            cve_datensatz("CVE-2024-3400"),
        )],
    )
    .await
    .unwrap();
    s.rohsaetze_schreiben(
        tag(10),
        &[echt(
            QUELLE_CVE,
            "CVE-2021-44228",
            cve_datensatz("CVE-2021-44228"),
        )],
    )
    .await
    .unwrap();

    let b = u.importieren(tag(8)).await;
    let cve = b.cve.as_ref().unwrap();
    assert_eq!((cve.neu, cve.uebersprungen), (2, 2));
    for (k, t) in [("CVE-2024-3400", tag(5)), ("CVE-2021-44228", tag(10))] {
        let aktuell = s.aktuell(QUELLE_CVE, k).await.unwrap().unwrap();
        assert!(
            !cyberlage::ist_import(&aktuell.inhalt),
            "{k}: Import wurde aktuell"
        );
        assert_eq!(aktuell.abgerufen_von, t, "{k}");
        let versionen = u
            .zahl(&format!(
                "SELECT count(*) FROM rohsatz WHERE schluessel = '{k}'"
            ))
            .await;
        assert_eq!(versionen, 1, "{k}");
    }
    let abgleich = cyberlage::abgleichen(s, &b).await.unwrap();
    assert!(abgleich[0].stimmt, "{abgleich:?}");
    assert!(
        abgleich[0].detail.contains("schon echter Abruf 2"),
        "{abgleich:?}"
    );

    // Ein jüngerer Import ersetzt einen älteren, aber nie einen echten Abruf.
    let b2 = u.importieren(tag(9)).await;
    assert_eq!(b2.cve.as_ref().unwrap().uebersprungen, 2);
    let a = s
        .aktuell(QUELLE_CVE, "CVE-2023-4966")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(a.abgerufen_von, tag(9));
    assert!(!cyberlage::ist_import(
        &s.aktuell(QUELLE_CVE, "CVE-2024-3400")
            .await
            .unwrap()
            .unwrap()
            .inhalt
    ));

    u.aufraeumen().await;
}
