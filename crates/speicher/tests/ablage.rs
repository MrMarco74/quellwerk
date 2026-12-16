//! DB-Tests S1-M2: Stapelschreiben, doppelte Schlüssel, Rohablage, Aufräumjob,
//! Frische. Lauf wie `historie.rs` (DATABASE_URL, `--include-ignored`).

mod gemeinsam;

use std::path::PathBuf;
use std::sync::atomic::{AtomicU32, Ordering};

use gemeinsam::{TestDb, satz, tag};
use serde_json::json;
use speicher::{NeueRohdatei, NeuerRohsatz, Rohablage, SchreibErgebnis};
use time::{Duration, OffsetDateTime};

static ZAEHLER: AtomicU32 = AtomicU32::new(0);

fn testverzeichnis() -> PathBuf {
    std::env::temp_dir().join(format!(
        "quellwerk_dbtest_{}_{}",
        std::process::id(),
        ZAEHLER.fetch_add(1, Ordering::Relaxed)
    ))
}

#[tokio::test]
#[ignore = "braucht DATABASE_URL (PostgreSQL 16 + TimescaleDB)"]
async fn doppelte_schluessel_im_abruf_letzter_gewinnt() {
    let db = TestDb::neu().await;
    let s = &db.speicher;
    let e = s
        .rohsaetze_schreiben(
            tag(1),
            &[
                satz("a", json!(1), None),
                satz("b", json!(1), None),
                satz("a", json!(2), None),
                satz("a", json!(3), None),
            ],
        )
        .await
        .unwrap();
    assert_eq!(
        e,
        SchreibErgebnis {
            neu: 2,
            unveraendert: 0,
            doppelt: 2
        }
    );
    let a = s.aktuell("test_kev", "a").await.unwrap().unwrap();
    assert_eq!(a.inhalt, json!(3));
    assert_eq!(db.anzahl_rohsaetze().await, 2);
    db.aufraeumen().await;
}

#[tokio::test]
#[ignore = "braucht DATABASE_URL (PostgreSQL 16 + TimescaleDB)"]
async fn gleiche_abrufzeit_zweiter_aufruf() {
    let db = TestDb::neu().await;
    let s = &db.speicher;
    s.rohsaetze_schreiben(tag(1), &[satz("a", json!(1), None)])
        .await
        .unwrap();
    // Gleicher Inhalt zur gleichen Zeit: unverändert, kein Fehler.
    let e = s
        .rohsaetze_schreiben(tag(1), &[satz("a", json!(1), None)])
        .await
        .unwrap();
    assert_eq!(e.unveraendert, 1);
    // Anderer Inhalt zur gleichen Zeit: sauberer Fehler statt PK-Verletzung.
    let f = s
        .rohsaetze_schreiben(tag(1), &[satz("a", json!(2), None)])
        .await
        .unwrap_err();
    assert!(
        matches!(f, speicher::Fehler::GleicheAbrufzeit { .. }),
        "{f}"
    );
    assert_eq!(db.anzahl_rohsaetze().await, 1);
    db.aufraeumen().await;
}

/// Mehr Sätze als ein Stapel: Schreibregel gilt über Stapelgrenzen hinweg.
#[tokio::test]
#[ignore = "braucht DATABASE_URL (PostgreSQL 16 + TimescaleDB)"]
async fn grosser_abruf_in_stapeln() {
    let db = TestDb::neu().await;
    let s = &db.speicher;
    let n = 25_000;
    let erster: Vec<NeuerRohsatz> = (0..n)
        .map(|i| {
            satz(
                &format!("CVE-2026-{i:05}"),
                json!({"epss": i}),
                Some(tag(1)),
            )
        })
        .collect();
    let t = std::time::Instant::now();
    let e1 = s.rohsaetze_schreiben(tag(2), &erster).await.unwrap();
    let dauer1 = t.elapsed();
    assert_eq!((e1.neu, e1.unveraendert), (n as u64, 0));

    let zweiter: Vec<NeuerRohsatz> = (0..n)
        .map(|i| {
            let wert = if i % 250 == 0 { i + 1 } else { i };
            satz(
                &format!("CVE-2026-{i:05}"),
                json!({"epss": wert}),
                Some(tag(1)),
            )
        })
        .collect();
    let t = std::time::Instant::now();
    let e2 = s.rohsaetze_schreiben(tag(3), &zweiter).await.unwrap();
    let dauer2 = t.elapsed();
    assert_eq!((e2.neu, e2.unveraendert), (100, n as u64 - 100));
    assert_eq!(db.anzahl_rohsaetze().await, n as i64 + 100);
    eprintln!("{n} Sätze: Erstschreiben {dauer1:?}, Abgleich {dauer2:?}");

    let alt = s
        .am_stichtag("test_kev", "CVE-2026-00250", tag(2))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        (alt.inhalt, alt.abgerufen_bis),
        (json!({"epss": 250}), tag(3))
    );
    db.aufraeumen().await;
}

/// Identische Datei wird nur einmal abgelegt (Datei und Zeile).
#[tokio::test]
#[ignore = "braucht DATABASE_URL (PostgreSQL 16 + TimescaleDB)"]
async fn identische_rohdatei_nur_einmal() {
    let db = TestDb::neu().await;
    let s = &db.speicher;
    let dir = testverzeichnis();
    let ablage = Rohablage::neu(&dir).unwrap();
    let params = json!({});
    let inhalt = br#"{"vulnerabilities":[]}"#;
    let datei = |t: OffsetDateTime| NeueRohdatei {
        quelle_id: "test_kev",
        herkunft_url: "https://example.org/kev.json",
        parametersatz: &params,
        abgerufen_am: t,
        inhalt,
    };
    let a = s.rohdatei_ablegen(&ablage, &datei(tag(1))).await.unwrap();
    let b = s.rohdatei_ablegen(&ablage, &datei(tag(2))).await.unwrap();
    assert_eq!(a.rohdatei_id, b.rohdatei_id);
    assert!(a.neu_geschrieben && !b.neu_geschrieben);

    let (zeilen, erst, zuletzt): (i64, OffsetDateTime, OffsetDateTime) = sqlx::query_as(
        "SELECT count(*), min(erstmals_abgerufen), max(zuletzt_abgerufen) FROM rohdatei",
    )
    .fetch_one(s.pool())
    .await
    .unwrap();
    assert_eq!((zeilen, erst, zuletzt), (1, tag(1), tag(2)));
    assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 1);
    assert_eq!(ablage.lesen(&a.sha256).await.unwrap(), inhalt);

    std::fs::remove_dir_all(&dir).unwrap();
    db.aufraeumen().await;
}

/// 90 Tage, danach eine Datei je Woche. Rohsätze verweisen weiter auf die Zeile.
#[tokio::test]
#[ignore = "braucht DATABASE_URL (PostgreSQL 16 + TimescaleDB)"]
async fn aufraeumen_behaelt_eine_datei_je_woche() {
    let db = TestDb::neu().await;
    let s = &db.speicher;
    let dir = testverzeichnis();
    let ablage = Rohablage::neu(&dir).unwrap();
    let params = json!({});
    // Montag, 2026-06-01 00:00 UTC; 14 Tagesdateien = zwei volle Wochen.
    let montag = OffsetDateTime::from_unix_timestamp(1_780_272_000).unwrap();
    assert_eq!(montag.weekday(), time::Weekday::Monday);
    let mut ids = Vec::new();
    for tag_nr in 0..14 {
        let inhalt = format!("Stand {tag_nr}");
        let a = s
            .rohdatei_ablegen(
                &ablage,
                &NeueRohdatei {
                    quelle_id: "test_kev",
                    herkunft_url: "https://example.org/kev.json",
                    parametersatz: &params,
                    abgerufen_am: montag + Duration::days(tag_nr) + Duration::hours(6),
                    inhalt: inhalt.as_bytes(),
                },
            )
            .await
            .unwrap();
        ids.push(a);
    }
    // Ein Rohsatz zeigt auf eine Datei, die weggeräumt wird (Dienstag Woche 1).
    s.rohsaetze_schreiben(
        montag + Duration::days(1) + Duration::hours(6),
        &[NeuerRohsatz {
            rohdatei_id: Some(ids[1].rohdatei_id),
            ..satz("CVE-2026-0001", json!(1), None)
        }],
    )
    .await
    .unwrap();

    // Noch keine 90 Tage alt: nichts passiert.
    let frueh = montag + Duration::days(60);
    assert_eq!(
        s.rohdateien_aufraeumen(&ablage, frueh, Duration::days(90))
            .await
            .unwrap(),
        0
    );
    let jetzt = montag + Duration::days(200);
    let entfernt = s
        .rohdateien_aufraeumen(&ablage, jetzt, Duration::days(90))
        .await
        .unwrap();
    assert_eq!(entfernt, 12);
    // Übrig: jeweils der Sonntag (jüngste Datei) beider Wochen.
    let mut uebrig: Vec<_> = std::fs::read_dir(&dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .collect();
    uebrig.sort();
    let mut erwartet = vec![
        speicher::dateiname(&ids[6].sha256),
        speicher::dateiname(&ids[13].sha256),
    ];
    erwartet.sort();
    assert_eq!(uebrig, erwartet);
    // Zeilen bleiben (Herkunft), Rohsatz verweist weiter.
    let (zeilen, markiert): (i64, i64) =
        sqlx::query_as("SELECT count(*), count(datei_entfernt_am) FROM rohdatei")
            .fetch_one(s.pool())
            .await
            .unwrap();
    assert_eq!((zeilen, markiert), (14, 12));
    let satz = s
        .aktuell("test_kev", "CVE-2026-0001")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(satz.rohdatei_id, Some(ids[1].rohdatei_id));
    // Zweiter Lauf ist idempotent.
    assert_eq!(
        s.rohdateien_aufraeumen(&ablage, jetzt, Duration::days(90))
            .await
            .unwrap(),
        0
    );

    // Kommt ein weggeräumter Inhalt wieder, wird die Datei neu geschrieben.
    let wieder = s
        .rohdatei_ablegen(
            &ablage,
            &NeueRohdatei {
                quelle_id: "test_kev",
                herkunft_url: "https://example.org/kev.json",
                parametersatz: &params,
                abgerufen_am: jetzt,
                inhalt: b"Stand 1",
            },
        )
        .await
        .unwrap();
    assert_eq!(wieder.rohdatei_id, ids[1].rohdatei_id);
    assert!(wieder.neu_geschrieben);
    assert_eq!(ablage.lesen(&wieder.sha256).await.unwrap(), b"Stand 1");
    let (markiert,): (Option<OffsetDateTime>,) =
        sqlx::query_as("SELECT datei_entfernt_am FROM rohdatei WHERE id = $1")
            .bind(wieder.rohdatei_id)
            .fetch_one(s.pool())
            .await
            .unwrap();
    assert_eq!(markiert, None);

    std::fs::remove_dir_all(&dir).unwrap();
    db.aufraeumen().await;
}

#[tokio::test]
#[ignore = "braucht DATABASE_URL (PostgreSQL 16 + TimescaleDB)"]
async fn frische_erfolg_und_fehler() {
    let db = TestDb::neu().await;
    let s = &db.speicher;
    assert!(s.frische("test_kev").await.unwrap().is_none());
    s.frische_erfolg("test_kev", tag(1)).await.unwrap();
    s.frische_fehler("test_kev", tag(2), "HTTP 503")
        .await
        .unwrap();
    s.frische_fehler("test_kev", tag(3), "HTTP 503")
        .await
        .unwrap();
    let f = s.frische("test_kev").await.unwrap().unwrap();
    assert_eq!(f.letzter_erfolg, Some(tag(1)));
    assert_eq!(f.letzter_fehler, Some(tag(3)));
    assert_eq!(f.letzter_versuch, Some(tag(3)));
    assert_eq!(f.fehler_in_folge, 2);
    assert_eq!(f.fehlertext.as_deref(), Some("HTTP 503"));
    assert_eq!(f.alter(tag(4)), Some(Duration::days(3)));
    s.frische_erfolg("test_kev", tag(4)).await.unwrap();
    let f = s.frische("test_kev").await.unwrap().unwrap();
    assert_eq!((f.fehler_in_folge, f.letzter_erfolg), (0, Some(tag(4))));
    assert_eq!(s.frische_alle().await.unwrap().len(), 1);
    db.aufraeumen().await;
}
