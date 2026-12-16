//! DB-Tests der Abfragen für die Oberfläche: Datenstand je Quelle und die
//! jüngsten Intakes einer Quelle. Lauf wie `historie.rs`.

mod gemeinsam;

use gemeinsam::{TestDb, satz, tag};
use serde_json::json;
use speicher::{IntakeZeile, NeueQuelle, NeueRohdatei, Rohablage};
use time::Duration;

#[tokio::test]
#[ignore = "braucht DATABASE_URL (PostgreSQL 16 + TimescaleDB)"]
async fn datenstand_zaehlt_saetze_und_letzte_aenderung() {
    let db = TestDb::neu().await;
    let s = &db.speicher;
    s.quelle_speichern(&NeueQuelle {
        id: "leer".into(),
        name: "Leere Quelle".into(),
        anbieter: "test".into(),
        stufe: None,
        nutzungsbedingungen: "intern".into(),
    })
    .await
    .unwrap();
    // zwei Schlüssel, einer davon in zwei Versionen: zwei aktuelle Sätze
    s.rohsaetze_schreiben(
        tag(1),
        &[satz("a", json!(1), None), satz("b", json!(1), None)],
    )
    .await
    .unwrap();
    s.rohsaetze_schreiben(tag(2), &[satz("a", json!(2), None)])
        .await
        .unwrap();
    let dir = std::env::temp_dir().join(format!("qw_oberflaeche_{}", std::process::id()));
    let ablage = Rohablage::neu(&dir).unwrap();
    for (t, inhalt) in [(1, b"eins".as_slice()), (3, b"zwei"), (4, b"eins")] {
        s.rohdatei_ablegen(
            &ablage,
            &NeueRohdatei {
                quelle_id: "test_kev",
                herkunft_url: "https://example.org/x",
                parametersatz: &json!({}),
                abgerufen_am: tag(t),
                inhalt,
            },
        )
        .await
        .unwrap();
    }
    let stand = s.datenstand().await.unwrap();
    assert_eq!(stand.len(), 2);
    assert_eq!(stand[0].quelle_id, "leer");
    assert_eq!(stand[0].saetze, 0);
    assert_eq!(stand[0].letzte_aenderung, None);
    assert_eq!(stand[1].quelle_id, "test_kev");
    assert_eq!(stand[1].saetze, 2);
    // Tag 4 lieferte nur bekannten Inhalt: letzte Änderung bleibt Tag 3.
    assert_eq!(stand[1].letzte_aenderung, Some(tag(3)));
    let _ = std::fs::remove_dir_all(&dir);
    db.aufraeumen().await;
}

#[tokio::test]
#[ignore = "braucht DATABASE_URL (PostgreSQL 16 + TimescaleDB)"]
async fn intakes_der_quelle_juengste_zuerst() {
    let db = TestDb::neu().await;
    let s = &db.speicher;
    for i in 0..3 {
        let mut z = IntakeZeile {
            id: 0,
            quelle_id: "test_kev".into(),
            parametersatz: json!({ "n": i }),
            ausloeser: "anforderung".into(),
            status: "wartet".into(),
            fruehestens: None,
            angelegt_am: tag(1) + Duration::hours(i),
            gestartet_am: None,
            beendet_am: None,
            abgerufen_am: None,
            fehler: None,
        };
        z.id = s.intake_anlegen(&z).await.unwrap();
        z.status = "fertig".into();
        z.abgerufen_am = Some(z.angelegt_am);
        s.intake_aktualisieren(&z).await.unwrap();
    }
    let l = s.intakes_der_quelle("test_kev", 2).await.unwrap();
    assert_eq!(l.len(), 2);
    assert_eq!(l[0].parametersatz, json!({ "n": 2 }));
    assert_eq!(l[1].parametersatz, json!({ "n": 1 }));
    assert!(s.intakes_der_quelle("fremd", 5).await.unwrap().is_empty());
    db.aufraeumen().await;
}
