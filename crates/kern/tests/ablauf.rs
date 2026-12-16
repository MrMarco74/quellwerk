//! Durchstich gegen PostgreSQL + TimescaleDB: Fake-Abrufer -> Limits -> Rohablage
//! -> Rohsätze -> Frische. `#[ignore]` ohne DATABASE_URL (Lauf wie bei speicher).

use std::str::FromStr;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use abrufer::fake::{FakeAbrufer, Protokoll};
use abrufer::{Ablage, Abrufer, Auftrag, Planer, Uhr};
use kern::{DbAblage, DbBuch, Konfig, quellen_anlegen};
use speicher::{Rohablage, Speicher};
use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
use sqlx::{AssertSqlSafe, ConnectOptions};
use time::OffsetDateTime;

struct FesteUhr(Mutex<OffsetDateTime>);

impl Uhr for FesteUhr {
    fn jetzt(&self) -> OffsetDateTime {
        *self.0.lock().unwrap()
    }
}

const KONFIG: &str = r#"
[allgemein]
max_abrufe = 4
max_schreiben = 1

[anbieter.test]
anfragen = 10
fenster_s = 1
parallel = 2

[quelle.test_q]
anbieter = "test"
stufe = "A"
takt_s = 3600
"#;

async fn zaehlen(s: &Speicher, sql: &'static str) -> i64 {
    let (n,): (i64,) = sqlx::query_as(sql).fetch_one(s.pool()).await.unwrap();
    n
}

#[tokio::test]
#[ignore = "braucht DATABASE_URL (PostgreSQL 16 + TimescaleDB)"]
async fn abruf_bis_in_die_datenbank() {
    let url = std::env::var("DATABASE_URL").expect("DATABASE_URL");
    let basis = PgConnectOptions::from_str(&url).unwrap();
    let name = format!("qw_kern_{}", std::process::id());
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
    let dir = std::env::temp_dir().join(format!("quellwerk_kern_{}", std::process::id()));
    let rohablage = Arc::new(Rohablage::neu(&dir).unwrap());
    let start = OffsetDateTime::from_unix_timestamp(1_797_228_000).unwrap();
    let uhr = Arc::new(FesteUhr(Mutex::new(start)));
    let ablage = Arc::new(DbAblage {
        speicher: speicher.clone(),
        rohablage: Arc::clone(&rohablage),
    });
    let planer = Planer::neu(
        Arc::new(konfig.limits()),
        Arc::clone(&ablage) as Arc<dyn Ablage>,
        Arc::new(DbBuch {
            speicher: speicher.clone(),
        }),
        Arc::clone(&uhr) as Arc<dyn Uhr>,
        konfig.planer_konfig(),
    );

    // Zwei Seiten mit identischem Inhalt, darin ein doppelter Schlüssel.
    let p = Protokoll::neu();
    let mut fake = FakeAbrufer::neu("test_q", "test", 2, &p);
    fake.dauer = Duration::ZERO;
    fake.fester_inhalt = Some(b"a=1\nb=2\na=3\n".to_vec());
    let fake = Arc::new(fake);
    let abrufer: Arc<dyn Abrufer> = Arc::clone(&fake) as Arc<dyn Abrufer>;

    let zeit = planer.lauf(&abrufer, &Auftrag::default()).await.unwrap();
    ablage.erfolg("test_q", zeit).await.unwrap();
    assert_eq!(zaehlen(&speicher, "SELECT count(*) FROM rohdatei").await, 1);
    assert_eq!(zaehlen(&speicher, "SELECT count(*) FROM rohsatz").await, 2);
    assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 1);
    let a = speicher.aktuell("test_q", "a").await.unwrap().unwrap();
    assert_eq!(a.inhalt, serde_json::json!("3"));
    assert!(a.rohdatei_id.is_some());

    // Gleicher Inhalt eine Stunde später: keine neue Datei, kein neuer Satz.
    *uhr.0.lock().unwrap() = start + Duration::from_secs(3600);
    planer.lauf(&abrufer, &Auftrag::default()).await.unwrap();
    assert_eq!(zaehlen(&speicher, "SELECT count(*) FROM rohdatei").await, 1);
    assert_eq!(zaehlen(&speicher, "SELECT count(*) FROM rohsatz").await, 2);

    // Ausfall: nichts geschrieben, letzter Stand bleibt, Frische zeigt den Fehler.
    *uhr.0.lock().unwrap() = start + Duration::from_secs(7200);
    fake.fehlschlaege.store(1, Ordering::SeqCst);
    let e = planer
        .lauf(&abrufer, &Auftrag::default())
        .await
        .unwrap_err();
    ablage
        .fehler("test_q", uhr.jetzt(), e.to_string())
        .await
        .unwrap();
    let f = speicher.frische("test_q").await.unwrap().unwrap();
    assert_eq!(f.letzter_erfolg, Some(start));
    assert_eq!(f.fehler_in_folge, 1);
    assert_eq!(
        speicher
            .aktuell("test_q", "a")
            .await
            .unwrap()
            .unwrap()
            .inhalt,
        serde_json::json!("3")
    );

    speicher.pool().close().await;
    sqlx::raw_sql(AssertSqlSafe(format!(
        "DROP DATABASE IF EXISTS {name} WITH (FORCE)"
    )))
    .execute(&mut admin)
    .await
    .unwrap();
    std::fs::remove_dir_all(&dir).unwrap();
}

/// Intake auf Anforderung mit DbBuch: Zusammenlegung, Status und Protokoll in
/// der Datenbank, Höchstalter aus `intake`.
#[tokio::test]
#[ignore = "braucht DATABASE_URL (PostgreSQL 16 + TimescaleDB)"]
async fn intake_auf_anforderung_in_der_datenbank() {
    use abrufer::{Anforderung, AnfrageErgebnis, Antwort, IntakeStatus};

    let url = std::env::var("DATABASE_URL").expect("DATABASE_URL");
    let basis = PgConnectOptions::from_str(&url).unwrap();
    let name = format!("qw_kern_intake_{}", std::process::id());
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
    let dir = std::env::temp_dir().join(format!("quellwerk_kern_intake_{}", std::process::id()));
    let rohablage = Arc::new(Rohablage::neu(&dir).unwrap());
    let start = OffsetDateTime::from_unix_timestamp(1_797_228_000).unwrap();
    let uhr = Arc::new(FesteUhr(Mutex::new(start)));
    let planer = Planer::neu(
        Arc::new(konfig.limits()),
        Arc::new(DbAblage {
            speicher: speicher.clone(),
            rohablage,
        }),
        Arc::new(DbBuch {
            speicher: speicher.clone(),
        }),
        Arc::clone(&uhr) as Arc<dyn Uhr>,
        konfig.planer_konfig(),
    );
    let p = Protokoll::neu();
    let mut fake = FakeAbrufer::neu("test_q", "test", 1, &p);
    fake.dauer = Duration::from_millis(200);
    planer.anmelden(Arc::new(fake));

    let anf = |werkzeug: &str, hoechstalter| Anforderung {
        werkzeug: werkzeug.into(),
        quelle: "test_q".into(),
        parametersatz: serde_json::json!({}),
        hoechstalter,
    };
    let mut ids = Vec::new();
    for w in ["sentinel", "cyberlage", "report"] {
        match planer.anfordern(&anf(w, None)).await.unwrap() {
            Antwort::Intake { stand, .. } => ids.push(stand.id),
            a => panic!("{a:?}"),
        }
    }
    assert!(ids.iter().all(|i| *i == ids[0]));
    let e = planer
        .warten(ids[0], Duration::from_secs(10))
        .await
        .unwrap();
    assert_eq!(e.status, IntakeStatus::Fertig);
    assert_eq!(p.anfragen().len(), 1);
    // Nach dem Ende aus der Datenbank, gleicher Stand.
    assert_eq!(planer.stand(ids[0]).await.unwrap(), e);
    assert_eq!(zaehlen(&speicher, "SELECT count(*) FROM rohsatz").await, 1);
    assert_eq!(
        speicher
            .frische("test_q")
            .await
            .unwrap()
            .unwrap()
            .letzter_erfolg,
        Some(start)
    );

    *uhr.0.lock().unwrap() = start + Duration::from_secs(3600);
    let a = planer
        .anfordern(&anf("sentinel", Some(time::Duration::days(2))))
        .await
        .unwrap();
    assert!(matches!(a, Antwort::FrischGenug { abgerufen_am, .. } if abgerufen_am == start));
    assert_eq!(p.anfragen().len(), 1);

    let zeilen: Vec<(Option<i64>, String, String)> =
        sqlx::query_as("SELECT intake_id, werkzeug, ergebnis FROM intake_anfrage ORDER BY id")
            .fetch_all(speicher.pool())
            .await
            .unwrap();
    let id = Some(ids[0]);
    assert_eq!(
        zeilen,
        vec![
            (
                id,
                "sentinel".into(),
                AnfrageErgebnis::Neu.als_text().into()
            ),
            (id, "cyberlage".into(), "angehaengt".into()),
            (id, "report".into(), "angehaengt".into()),
            (None, "sentinel".into(), "frisch_genug".into()),
        ]
    );

    // Unbekannte Quelle (steht nicht in `quelle`): abgelehnt und protokolliert.
    let mut f = anf("cyberlage", None);
    f.quelle = "gibt_es_nicht".into();
    assert!(matches!(
        planer.anfordern(&f).await,
        Err(abrufer::IntakeFehler::UnbekannteQuelle(_))
    ));
    let (quelle, ergebnis, grund, intake_id): (String, String, Option<String>, Option<i64>) =
        sqlx::query_as(
            "SELECT quelle_id, ergebnis, grund, intake_id FROM intake_anfrage
              ORDER BY id DESC LIMIT 1",
        )
        .fetch_one(speicher.pool())
        .await
        .unwrap();
    assert_eq!(
        (quelle.as_str(), ergebnis.as_str()),
        ("gibt_es_nicht", "abgelehnt")
    );
    assert!(grund.unwrap().contains("unbekannte Quelle"));
    assert_eq!(intake_id, None);

    speicher.pool().close().await;
    sqlx::raw_sql(AssertSqlSafe(format!(
        "DROP DATABASE IF EXISTS {name} WITH (FORCE)"
    )))
    .execute(&mut admin)
    .await
    .unwrap();
    std::fs::remove_dir_all(&dir).unwrap();
}

/// DbBuch, dessen Endstatus-Schreiben (fertig, fehlgeschlagen) immer scheitert.
struct EndeKaputt(DbBuch);

impl abrufer::IntakeBuch for EndeKaputt {
    fn anlegen<'a>(
        &'a self,
        stand: &'a abrufer::IntakeStand,
    ) -> abrufer::Zukunft<'a, Result<abrufer::IntakeId, abrufer::AblageFehler>> {
        self.0.anlegen(stand)
    }

    fn aktualisieren<'a>(
        &'a self,
        stand: &'a abrufer::IntakeStand,
    ) -> abrufer::Zukunft<'a, Result<(), abrufer::AblageFehler>> {
        if stand.status.beendet() {
            return Box::pin(async { Err("simulierter Schreibfehler".into()) });
        }
        self.0.aktualisieren(stand)
    }

    fn stand(
        &self,
        id: abrufer::IntakeId,
    ) -> abrufer::Zukunft<'_, Result<Option<abrufer::IntakeStand>, abrufer::AblageFehler>> {
        self.0.stand(id)
    }

    fn letzter_erfolg<'a>(
        &'a self,
        quelle: &'a str,
        parametersatz: &'a serde_json::Value,
    ) -> abrufer::Zukunft<'a, Result<Option<OffsetDateTime>, abrufer::AblageFehler>> {
        self.0.letzter_erfolg(quelle, parametersatz)
    }

    fn anfrage<'a>(
        &'a self,
        zeile: &'a abrufer::Anfrageprotokoll,
    ) -> abrufer::Zukunft<'a, Result<(), abrufer::AblageFehler>> {
        self.0.anfrage(zeile)
    }
}

/// Endstatus nicht in die Datenbank geschrieben: die Zeile bleibt auf `laeuft`,
/// trotzdem startet die nächste Anforderung für denselben Schlüssel einen neuen
/// Intake (kein Neustart nötig); die alte Zeile ist als verwaist beendet.
#[tokio::test]
#[ignore = "braucht DATABASE_URL (PostgreSQL 16 + TimescaleDB)"]
async fn endstatus_verloren_naechste_anforderung_startet_neu() {
    use abrufer::{Anforderung, Antwort, IntakeStatus};

    let url = std::env::var("DATABASE_URL").expect("DATABASE_URL");
    let basis = PgConnectOptions::from_str(&url).unwrap();
    let name = format!("qw_kern_verwaist_{}", std::process::id());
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
    let dir = std::env::temp_dir().join(format!("quellwerk_kern_verwaist_{}", std::process::id()));
    let rohablage = Arc::new(Rohablage::neu(&dir).unwrap());
    let start = OffsetDateTime::from_unix_timestamp(1_797_228_000).unwrap();
    let uhr = Arc::new(FesteUhr(Mutex::new(start)));
    let planer = Planer::neu(
        Arc::new(konfig.limits()),
        Arc::new(DbAblage {
            speicher: speicher.clone(),
            rohablage,
        }),
        Arc::new(EndeKaputt(DbBuch {
            speicher: speicher.clone(),
        })),
        Arc::clone(&uhr) as Arc<dyn Uhr>,
        konfig.planer_konfig(),
    );
    let p = Protokoll::neu();
    let mut fake = FakeAbrufer::neu("test_q", "test", 1, &p);
    fake.dauer = Duration::from_millis(50);
    planer.anmelden(Arc::new(fake));
    let anf = Anforderung {
        werkzeug: "sentinel".into(),
        quelle: "test_q".into(),
        parametersatz: serde_json::json!({}),
        hoechstalter: None,
    };
    let id = |a: Antwort| match a {
        Antwort::Intake { stand, angehaengt } => {
            assert!(!angehaengt);
            stand.id
        }
        a => panic!("{a:?}"),
    };

    let alt = id(planer.anfordern(&anf).await.unwrap());
    let e = planer.warten(alt, Duration::from_secs(30)).await.unwrap();
    assert_eq!(e.status, IntakeStatus::Fertig);
    let (status,): (String,) = sqlx::query_as("SELECT status FROM intake WHERE id = $1")
        .bind(alt)
        .fetch_one(speicher.pool())
        .await
        .unwrap();
    assert_eq!(
        status, "laeuft",
        "Endstatus darf hier nicht geschrieben sein"
    );

    *uhr.0.lock().unwrap() = start + Duration::from_secs(60);
    let neu = id(planer.anfordern(&anf).await.unwrap());
    assert_ne!(neu, alt);
    planer.warten(neu, Duration::from_secs(30)).await.unwrap();
    assert_eq!(p.anfragen().len(), 2);
    let alt_zeile = speicher.intake(alt).await.unwrap().unwrap();
    assert_eq!(alt_zeile.status, "fehlgeschlagen");
    assert_eq!(alt_zeile.fehler.as_deref(), Some(speicher::VERWAIST));
    assert_eq!(
        alt_zeile.beendet_am,
        Some(start + time::Duration::seconds(60))
    );

    speicher.pool().close().await;
    sqlx::raw_sql(AssertSqlSafe(format!(
        "DROP DATABASE IF EXISTS {name} WITH (FORCE)"
    )))
    .execute(&mut admin)
    .await
    .unwrap();
    std::fs::remove_dir_all(&dir).unwrap();
}
