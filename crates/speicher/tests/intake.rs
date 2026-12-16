//! DB-Tests S1-M3: Intake-Status, eindeutiger offener Intake, Höchstalter je
//! Parametersatz, Protokoll, Neustart. Lauf wie `historie.rs`.

mod gemeinsam;

use gemeinsam::{TestDb, tag};
use serde_json::{Value, json};
use speicher::{IntakeZeile, NeueIntakeAnfrage};
use time::Duration;

fn zeile(parametersatz: Value) -> IntakeZeile {
    IntakeZeile {
        id: 0,
        quelle_id: "test_kev".into(),
        parametersatz,
        ausloeser: "anforderung".into(),
        status: "wartet".into(),
        fruehestens: Some(tag(1) + Duration::minutes(30)),
        angelegt_am: tag(1),
        gestartet_am: None,
        beendet_am: None,
        abgerufen_am: None,
        fehler: None,
    }
}

async fn zaehlen(db: &TestDb, sql: &'static str) -> i64 {
    let (n,): (i64,) = sqlx::query_as(sql)
        .fetch_one(db.speicher.pool())
        .await
        .unwrap();
    n
}

#[tokio::test]
#[ignore = "braucht DATABASE_URL (PostgreSQL 16 + TimescaleDB)"]
async fn status_und_ein_offener_intake_je_schluessel() {
    let db = TestDb::neu().await;
    let s = &db.speicher;
    let mut z = zeile(json!({"a": 1, "b": 2}));
    z.id = s.intake_anlegen(&z).await.unwrap();
    assert_eq!(s.intake(z.id).await.unwrap().unwrap(), z);

    // Der eindeutige Index gilt weiter: ein zweiter offener Intake für denselben
    // Satz (andere Feldreihenfolge) kommt direkt nicht hinein.
    assert!(
        sqlx::query(
            "INSERT INTO intake (quelle_id, parametersatz, status) VALUES ('test_kev', $1, 'wartet')"
        )
        .bind(json!({"b": 2, "a": 1}))
        .execute(s.pool())
        .await
        .is_err()
    );
    // Anderer Parametersatz: erlaubt.
    s.intake_anlegen(&zeile(json!({"a": 2}))).await.unwrap();

    // "fertig" nur mit Abrufzeit.
    z.status = "fertig".into();
    assert!(s.intake_aktualisieren(&z).await.is_err());
    z.gestartet_am = Some(tag(1));
    z.beendet_am = Some(tag(1) + Duration::seconds(5));
    z.abgerufen_am = Some(tag(1));
    s.intake_aktualisieren(&z).await.unwrap();
    assert_eq!(s.intake(z.id).await.unwrap().unwrap(), z);

    // Beendet: neuer Intake für denselben Schlüssel möglich.
    s.intake_anlegen(&zeile(json!({"a": 1, "b": 2})))
        .await
        .unwrap();
    assert_eq!(s.intake(9999).await.unwrap(), None);
    db.aufraeumen().await;
}

/// Endstatus nie geschrieben (Zeile hängt auf `laeuft`): die nächste Anlage für
/// denselben Schlüssel beendet sie als verwaist, statt am Index zu scheitern.
/// Offene Zeilen anderer Schlüssel bleiben unberührt.
#[tokio::test]
#[ignore = "braucht DATABASE_URL (PostgreSQL 16 + TimescaleDB)"]
async fn verwaiste_offene_zeile_wird_bei_anlage_beendet() {
    let db = TestDb::neu().await;
    let s = &db.speicher;
    let mut alt = zeile(json!({"a": 1}));
    alt.id = s.intake_anlegen(&alt).await.unwrap();
    alt.status = "laeuft".into();
    alt.gestartet_am = Some(tag(1));
    s.intake_aktualisieren(&alt).await.unwrap();
    let mut anderer = zeile(json!({"a": 2}));
    anderer.id = s.intake_anlegen(&anderer).await.unwrap();

    let mut neu = zeile(json!({"a": 1}));
    neu.angelegt_am = tag(2);
    neu.id = s.intake_anlegen(&neu).await.unwrap();
    assert_ne!(neu.id, alt.id);

    let a = s.intake(alt.id).await.unwrap().unwrap();
    assert_eq!(a.status, "fehlgeschlagen");
    assert_eq!(a.beendet_am, Some(tag(2)));
    assert_eq!(a.fehler.as_deref(), Some(speicher::VERWAIST));
    assert_eq!(s.intake(neu.id).await.unwrap().unwrap(), neu);
    assert_eq!(s.intake(anderer.id).await.unwrap().unwrap(), anderer);
    db.aufraeumen().await;
}

#[tokio::test]
#[ignore = "braucht DATABASE_URL (PostgreSQL 16 + TimescaleDB)"]
async fn letzter_erfolg_je_parametersatz() {
    let db = TestDb::neu().await;
    let s = &db.speicher;
    assert_eq!(
        s.intake_letzter_erfolg("test_kev", &json!({}))
            .await
            .unwrap(),
        None
    );
    for (tag_nr, status) in [(1, "fertig"), (2, "fertig"), (3, "fehlgeschlagen")] {
        let mut z = zeile(json!({}));
        z.id = s.intake_anlegen(&z).await.unwrap();
        z.status = status.into();
        z.beendet_am = Some(tag(tag_nr));
        z.abgerufen_am = (status == "fertig").then(|| tag(tag_nr));
        s.intake_aktualisieren(&z).await.unwrap();
    }
    assert_eq!(
        s.intake_letzter_erfolg("test_kev", &json!({}))
            .await
            .unwrap(),
        Some(tag(2))
    );
    assert_eq!(
        s.intake_letzter_erfolg("test_kev", &json!({"x": 1}))
            .await
            .unwrap(),
        None
    );
    db.aufraeumen().await;
}

#[tokio::test]
#[ignore = "braucht DATABASE_URL (PostgreSQL 16 + TimescaleDB)"]
async fn anfrage_protokoll_und_neustart() {
    let db = TestDb::neu().await;
    let s = &db.speicher;
    let mut z = zeile(json!({}));
    z.id = s.intake_anlegen(&z).await.unwrap();
    let p = json!({});
    let anfrage = |intake_id, ergebnis| NeueIntakeAnfrage {
        intake_id,
        werkzeug: "sentinel",
        quelle_id: "test_kev",
        parametersatz: &p,
        hoechstalter: Some(Duration::days(2)),
        angefragt_am: tag(1),
        ergebnis,
        grund: None,
    };
    s.intake_anfrage_protokollieren(&anfrage(Some(z.id), "neu"))
        .await
        .unwrap();
    s.intake_anfrage_protokollieren(&anfrage(None, "frisch_genug"))
        .await
        .unwrap();
    // Unbekanntes Ergebnis und "neu" ohne Intake: abgelehnt.
    assert!(
        s.intake_anfrage_protokollieren(&anfrage(Some(z.id), "egal"))
            .await
            .is_err()
    );
    assert!(
        s.intake_anfrage_protokollieren(&anfrage(None, "neu"))
            .await
            .is_err()
    );
    let (werkzeug, h): (String, sqlx::postgres::types::PgInterval) =
        sqlx::query_as("SELECT werkzeug, hoechstalter FROM intake_anfrage WHERE ergebnis = 'neu'")
            .fetch_one(s.pool())
            .await
            .unwrap();
    assert_eq!(werkzeug, "sentinel");
    assert_eq!((h.days, h.microseconds), (0, 2 * 86_400_000_000));
    assert_eq!(zaehlen(&db, "SELECT count(*) FROM intake_anfrage").await, 2);

    // Abgelehnt: mit Grund, ohne Intake, Quelle muss nicht in `quelle` stehen.
    let abgelehnt = NeueIntakeAnfrage {
        quelle_id: "gibt_es_nicht",
        grund: Some("unbekannte Quelle gibt_es_nicht"),
        ..anfrage(None, "abgelehnt")
    };
    s.intake_anfrage_protokollieren(&abgelehnt).await.unwrap();
    // Ohne Grund, mit Intake, oder Grund bei angenommener Anforderung: abgelehnt.
    assert!(
        s.intake_anfrage_protokollieren(&anfrage(None, "abgelehnt"))
            .await
            .is_err()
    );
    assert!(
        s.intake_anfrage_protokollieren(&NeueIntakeAnfrage {
            intake_id: Some(z.id),
            ..abgelehnt.clone()
        })
        .await
        .is_err()
    );
    assert!(
        s.intake_anfrage_protokollieren(&NeueIntakeAnfrage {
            grund: Some("x"),
            ..anfrage(Some(z.id), "neu")
        })
        .await
        .is_err()
    );
    let (quelle, grund): (String, Option<String>) =
        sqlx::query_as("SELECT quelle_id, grund FROM intake_anfrage WHERE ergebnis = 'abgelehnt'")
            .fetch_one(s.pool())
            .await
            .unwrap();
    assert_eq!(quelle, "gibt_es_nicht");
    assert_eq!(grund.as_deref(), Some("unbekannte Quelle gibt_es_nicht"));
    sqlx::query("DELETE FROM intake_anfrage WHERE ergebnis = 'abgelehnt'")
        .execute(s.pool())
        .await
        .unwrap();

    // Neustart: offener Intake wird beendet, der Schlüssel ist wieder frei.
    assert_eq!(s.intakes_nach_neustart_beenden(tag(2)).await.unwrap(), 1);
    let alt = s.intake(z.id).await.unwrap().unwrap();
    assert_eq!(alt.status, "fehlgeschlagen");
    assert_eq!(alt.beendet_am, Some(tag(2)));
    s.intake_anlegen(&zeile(json!({}))).await.unwrap();
    db.aufraeumen().await;
}

/// Aufbewahrung: alte beendete Intakes und alte Protokollzeilen gehen, offene
/// und junge bleiben; ein Intake mit Protokollzeile bleibt, bis diese geht.
#[tokio::test]
#[ignore = "braucht DATABASE_URL (PostgreSQL 16 + TimescaleDB)"]
async fn aufraeumen_loescht_alte_beendete_intakes() {
    let db = TestDb::neu().await;
    let s = &db.speicher;
    let jetzt = tag(1) + Duration::days(40);
    let anlegen = |p: Value, status: &'static str, beendet: Option<time::OffsetDateTime>| {
        let mut z = zeile(p);
        async move {
            z.id = s.intake_anlegen(&z).await.unwrap();
            if status != "wartet" {
                z.status = status.into();
                z.beendet_am = beendet;
                z.abgerufen_am = (status == "fertig").then_some(tag(1));
                s.intake_aktualisieren(&z).await.unwrap();
            }
            z.id
        }
    };
    let alt_fertig = anlegen(json!({"n": 1}), "fertig", Some(tag(1))).await;
    let alt_fehler = anlegen(json!({"n": 2}), "fehlgeschlagen", Some(tag(1))).await;
    let jung = anlegen(json!({"n": 3}), "fertig", Some(jetzt - Duration::days(5))).await;
    let offen_alt = anlegen(json!({"n": 4}), "wartet", None).await;
    let mit_protokoll = anlegen(json!({"n": 5}), "fertig", Some(tag(1))).await;
    let p = json!({"n": 5});
    s.intake_anfrage_protokollieren(&NeueIntakeAnfrage {
        intake_id: Some(mit_protokoll),
        werkzeug: "sentinel",
        quelle_id: "test_kev",
        parametersatz: &p,
        hoechstalter: None,
        angefragt_am: tag(1),
        ergebnis: "neu",
        grund: None,
    })
    .await
    .unwrap();
    let vorhanden = |id| async move { s.intake(id).await.unwrap().is_some() };

    let (anfragen, intakes) = s
        .intakes_aufraeumen(jetzt, Duration::days(30), Duration::days(180))
        .await
        .unwrap();
    assert_eq!((anfragen, intakes), (0, 2));
    assert!(!vorhanden(alt_fertig).await);
    assert!(!vorhanden(alt_fehler).await);
    assert!(vorhanden(jung).await);
    assert!(vorhanden(offen_alt).await);
    assert!(vorhanden(mit_protokoll).await);

    // 200 Tage später: Protokollzeile weg, damit auch ihr Intake; der offene
    // Intake bleibt trotz seines Alters, der junge ist jetzt alt.
    let spaeter = tag(1) + Duration::days(200);
    let (anfragen, intakes) = s
        .intakes_aufraeumen(spaeter, Duration::days(30), Duration::days(180))
        .await
        .unwrap();
    assert_eq!((anfragen, intakes), (1, 2));
    assert!(!vorhanden(mit_protokoll).await);
    assert!(!vorhanden(jung).await);
    assert!(vorhanden(offen_alt).await);
    assert_eq!(zaehlen(&db, "SELECT count(*) FROM intake").await, 1);
    db.aufraeumen().await;
}

/// Der jüngste erfolgreiche geplante Intake je Quelle und Parametersatz bleibt
/// auch nach Ablauf der Frist (letzter Erfolg für die NVD-Änderungsabfrage);
/// ältere geplante und angeforderte gehen wie bisher.
#[tokio::test]
#[ignore = "braucht DATABASE_URL (PostgreSQL 16 + TimescaleDB)"]
async fn aufraeumen_behaelt_letzten_geplanten_erfolg() {
    let db = TestDb::neu().await;
    let s = &db.speicher;
    let anlegen = |p: Value, ausloeser: &'static str, tage: i64| {
        let mut z = zeile(p);
        async move {
            z.ausloeser = ausloeser.into();
            z.id = s.intake_anlegen(&z).await.unwrap();
            z.status = "fertig".into();
            z.abgerufen_am = Some(tag(1) + Duration::days(tage));
            z.beendet_am = z.abgerufen_am;
            s.intake_aktualisieren(&z).await.unwrap();
            z.id
        }
    };
    let p = json!({"art": "geaendert", "tage": 8});
    let alt = anlegen(p.clone(), "planer", 0).await;
    let letzter = anlegen(p.clone(), "planer", 7).await;
    let angefordert = anlegen(p.clone(), "anforderung", 8).await;
    let anderer = anlegen(json!({"art": "quartale_aktuell"}), "planer", 0).await;
    let vorhanden = |id| async move { s.intake(id).await.unwrap().is_some() };

    // 200 Tage nach dem letzten Erfolg (langer Ausfall).
    let jetzt = tag(1) + Duration::days(200);
    let (_, intakes) = s
        .intakes_aufraeumen(jetzt, Duration::days(30), Duration::days(180))
        .await
        .unwrap();
    assert_eq!(intakes, 2);
    assert!(!vorhanden(alt).await);
    assert!(!vorhanden(angefordert).await);
    assert!(vorhanden(letzter).await);
    assert!(vorhanden(anderer).await);
    assert_eq!(
        s.intake_letzter_erfolg("test_kev", &p).await.unwrap(),
        Some(tag(1) + Duration::days(7))
    );
    db.aufraeumen().await;
}
