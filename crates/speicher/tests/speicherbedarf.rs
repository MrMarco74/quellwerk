//! DB-Tests der Messung des Speicherbedarfs je Quelle (Platte, Datenbank).

mod gemeinsam;

use std::sync::atomic::{AtomicU32, Ordering};

use gemeinsam::{TestDb, tag};
use serde_json::json;
use speicher::{NeueQuelle, NeueRohdatei, NeuerRohsatz, Rohablage, Speicher};
use sqlx::AssertSqlSafe;
use sqlx::postgres::PgPoolOptions;

static ZAEHLER: AtomicU32 = AtomicU32::new(0);

fn saetze(quelle: &str, n: usize) -> Vec<NeuerRohsatz> {
    (0..n)
        .map(|i| {
            // Wenig wiederholter Inhalt, damit die Kompression ihn nicht auf
            // fast nichts zusammendrückt.
            let text: String = (0..40)
                .map(|k| format!("{:x}", (i * 7919 + k * 104_729) as u64 * 2_654_435_761))
                .collect();
            NeuerRohsatz {
                quelle_id: quelle.into(),
                schluessel: format!("{quelle}-{i}"),
                quellzeit: None,
                inhalt: json!({ "text": text, "i": i }),
                rohdatei_id: None,
            }
        })
        .collect()
}

/// Misst als Dienstrolle (nicht als Superuser): komprimierte Chunks werden je
/// Quelle aufgeteilt, ohne zu entpacken; fehlende Dateien werden gezählt;
/// EPSS bekommt seine Tabellen; die Übersicht liest die Messung.
#[tokio::test]
#[ignore = "braucht DATABASE_URL (PostgreSQL 16 + TimescaleDB)"]
async fn speicherbedarf_je_quelle_mit_komprimierten_chunks() {
    let db = TestDb::neu().await;
    let s = &db.speicher;
    for id in ["test_b", "epss", "leer"] {
        s.quelle_speichern(&NeueQuelle {
            id: id.into(),
            name: id.into(),
            anbieter: "test".into(),
            stufe: None,
            nutzungsbedingungen: "intern".into(),
            nutzung: None,
        })
        .await
        .unwrap();
    }
    s.rohsaetze_schreiben(tag(1), &saetze("test_kev", 600))
        .await
        .unwrap();
    s.rohsaetze_schreiben(tag(1), &saetze("test_b", 200))
        .await
        .unwrap();
    let (n,): (i64,) =
        sqlx::query_as("SELECT count(compress_chunk(c)) FROM show_chunks('rohsatz') c")
            .fetch_one(s.pool())
            .await
            .unwrap();
    assert!(n >= 1);
    let (offen,): (i64,) = sqlx::query_as(
        "SELECT count(*) FROM timescaledb_information.chunks
          WHERE hypertable_name = 'rohsatz' AND NOT is_compressed",
    )
    .fetch_one(s.pool())
    .await
    .unwrap();
    assert_eq!(offen, 0, "alle Chunks komprimiert");

    let dir = std::env::temp_dir().join(format!(
        "quellwerk_dbtest_bedarf_{}_{}",
        std::process::id(),
        ZAEHLER.fetch_add(1, Ordering::Relaxed)
    ));
    let ablage = Rohablage::neu(&dir).unwrap();
    let params = json!({});
    let ablegen = |quelle: &'static str, inhalt: &'static [u8]| {
        let params = &params;
        let ablage = &ablage;
        async move {
            s.rohdatei_ablegen(
                ablage,
                &NeueRohdatei {
                    quelle_id: quelle,
                    herkunft_url: "https://example.org/x",
                    parametersatz: params,
                    abgerufen_am: tag(1),
                    inhalt,
                },
            )
            .await
            .unwrap()
        }
    };
    let bleibt = ablegen("test_kev", b"datei eins fuer test_kev, bleibt liegen").await;
    let weg = ablegen("test_kev", b"datei zwei fuer test_kev, wird geloescht").await;
    let b = ablegen("test_b", b"datei fuer test_b").await;
    std::fs::remove_file(ablage.pfad(&weg.sha256)).unwrap();
    let groesse = |sha: &[u8; 32]| std::fs::metadata(ablage.pfad(sha)).unwrap().len() as i64;

    // Login-Rolle mit den Rechten des Dienstes.
    let rolle = format!("{}_dienst", db.name);
    sqlx::query(AssertSqlSafe(format!(
        "CREATE ROLE {rolle} LOGIN PASSWORD 'testpw' IN ROLE quellwerk_dienst"
    )))
    .execute(s.pool())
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

    let m = dienst
        .speicherbedarf_messen(&dir, tag(2))
        .await
        .expect("Messung als Dienstrolle");

    let kev = &m["test_kev"];
    let tb = &m["test_b"];
    assert_eq!(kev.datei_bytes, groesse(&bleibt.sha256));
    assert_eq!(kev.dateien_fehlend, 1);
    assert_eq!(
        (tb.datei_bytes, tb.dateien_fehlend),
        (groesse(&b.sha256), 0)
    );

    // Ohne die komprimierten Chunks bliebe nur der Anteil an den kleinen
    // Tabellen; der allein ist kleiner als die Summe dieser Tabellen.
    let (klein,): (i64,) = sqlx::query_as(
        "SELECT (pg_total_relation_size('rohsatz_stand') + pg_total_relation_size('rohdatei')
                 + pg_total_relation_size('objekt_quelle'))::int8",
    )
    .fetch_one(s.pool())
    .await
    .unwrap();
    assert!(
        kev.db_bytes > klein,
        "komprimierte Chunks fehlen: {} <= {klein}",
        kev.db_bytes
    );
    let verhaeltnis = kev.db_bytes as f64 / tb.db_bytes as f64;
    assert!(
        (2.0..=4.5).contains(&verhaeltnis),
        "600 zu 200 Sätzen, gemessen {verhaeltnis:.2}"
    );
    assert!(
        m["epss"].db_bytes > 0,
        "EPSS-Tabellen zählen zur Quelle epss"
    );
    assert_eq!(m["leer"].db_bytes + m["leer"].datei_bytes, 0);

    // Die Übersicht liest die Momentaufnahme; eine zweite Messung ersetzt sie.
    let stand = s.datenstand().await.unwrap();
    let z = stand.iter().find(|d| d.quelle_id == "test_kev").unwrap();
    assert_eq!(z.datei_bytes, Some(kev.datei_bytes));
    assert_eq!(z.db_bytes, Some(kev.db_bytes));
    assert_eq!(z.speicher_gemessen_am, Some(tag(2)));
    dienst.speicherbedarf_messen(&dir, tag(3)).await.unwrap();
    let (zeilen, am): (i64, time::OffsetDateTime) =
        sqlx::query_as("SELECT count(*), max(gemessen_am) FROM quelle_speicher")
            .fetch_one(s.pool())
            .await
            .unwrap();
    assert_eq!((zeilen, am), (4, tag(3)));

    // Neue, unkomprimierte Sätze zählen auch (Weg über ONLY <chunk>). Der
    // Zuwachs muss größer sein, als die kleinen Tabellen allein hergeben.
    s.rohsaetze_schreiben(tag(4), &saetze("test_b", 2200).split_off(200))
        .await
        .unwrap();
    let neu = dienst.speicherbedarf_messen(&dir, tag(4)).await.unwrap();
    let (klein_neu,): (i64,) = sqlx::query_as(
        "SELECT (pg_total_relation_size('rohsatz_stand') + pg_total_relation_size('rohdatei')
                 + pg_total_relation_size('objekt_quelle'))::int8",
    )
    .fetch_one(s.pool())
    .await
    .unwrap();
    let zuwachs = neu["test_b"].db_bytes - tb.db_bytes;
    assert!(
        zuwachs > klein_neu,
        "unkomprimierte Sätze fehlen: Zuwachs {zuwachs} <= {klein_neu}"
    );

    pool.close().await;
    sqlx::query(AssertSqlSafe(format!("DROP ROLE {rolle}")))
        .execute(s.pool())
        .await
        .ok();
    let _ = std::fs::remove_dir_all(&dir);
    db.aufraeumen().await;
}
