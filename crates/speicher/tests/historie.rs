//! Tests gegen PostgreSQL 16 mit TimescaleDB.
//!
//! Die Tests brauchen `DATABASE_URL` (Superuser, z. B. der Test-Container) und
//! sind deshalb `#[ignore]`; ohne Datenbank bleibt `cargo test` grün. Lauf:
//!
//! ```text
//! docker run -d --name quellwerk-test-db --restart=no -p 127.0.0.1:55432:5432 \
//!     -e POSTGRES_PASSWORD=testpw timescale/timescaledb:2.32.3-pg16
//! DATABASE_URL=postgres://postgres:testpw@127.0.0.1:55432/postgres \
//!     cargo test -p speicher -- --include-ignored
//! ```
//!
//! Jeder Test legt eine eigene Datenbank an und löscht sie am Ende.

mod gemeinsam;

use gemeinsam::{TestDb, satz, tag};
use serde_json::json;
use speicher::{NeueBewertung, SatzFilter, SchreibErgebnis, Speicher, ZeitreiheCursor};
use sqlx::postgres::PgPoolOptions;
use sqlx::{AssertSqlSafe, ConnectOptions};
use time::{Duration, OffsetDateTime};

#[tokio::test]
#[ignore = "braucht DATABASE_URL (PostgreSQL 16 + TimescaleDB)"]
async fn stand_am_tag_x_nach_drei_aenderungen() {
    let db = TestDb::neu().await;
    let s = &db.speicher;
    let k = "CVE-2026-0001";

    s.rohsaetze_schreiben(tag(1), &[satz(k, json!({"v": 1}), None)])
        .await
        .unwrap();
    // unveränderter Abruf dazwischen
    s.rohsaetze_schreiben(tag(2), &[satz(k, json!({"v": 1}), None)])
        .await
        .unwrap();
    s.rohsaetze_schreiben(tag(4), &[satz(k, json!({"v": 2}), None)])
        .await
        .unwrap();
    s.rohsaetze_schreiben(tag(7), &[satz(k, json!({"v": 3}), None)])
        .await
        .unwrap();
    assert_eq!(db.anzahl_rohsaetze().await, 3);

    let am = |t| async move { s.am_stichtag("test_kev", k, t).await.unwrap() };
    let v = |r: Option<speicher::Rohsatz>| r.map(|r| r.inhalt["v"].as_i64().unwrap());

    assert_eq!(v(am(tag(1) - Duration::seconds(1)).await), None);
    assert_eq!(v(am(tag(1)).await), Some(1));
    assert_eq!(v(am(tag(3)).await), Some(1));
    assert_eq!(v(am(tag(4) - Duration::seconds(1)).await), Some(1));
    assert_eq!(v(am(tag(4)).await), Some(2));
    assert_eq!(v(am(tag(6)).await), Some(2));
    assert_eq!(v(am(tag(7)).await), Some(3));
    assert_eq!(v(am(tag(20)).await), Some(3));

    // Gültigkeitsende: nächste Version bzw. zuletzt gesehen
    let v1 = am(tag(3)).await.unwrap();
    assert_eq!(v1.abgerufen_von, tag(1));
    assert_eq!(v1.abgerufen_bis, tag(4));
    assert!(!v1.aktuell);
    let v2 = am(tag(5)).await.unwrap();
    assert_eq!((v2.abgerufen_von, v2.abgerufen_bis), (tag(4), tag(7)));

    let jetzt = s.aktuell("test_kev", k).await.unwrap().unwrap();
    assert_eq!(jetzt.inhalt, json!({"v": 3}));
    assert!(jetzt.aktuell);
    assert_eq!(jetzt.abgerufen_bis, tag(7));

    // ganze Quelle am Stichtag
    s.rohsaetze_schreiben(tag(5), &[satz("CVE-2026-0002", json!({"v": 9}), None)])
        .await
        .unwrap();
    let stand = s
        .quelle_am_stichtag("test_kev", tag(6), 1000)
        .await
        .unwrap();
    let paare: Vec<_> = stand
        .iter()
        .map(|r| (r.schluessel.as_str(), r.inhalt["v"].as_i64().unwrap()))
        .collect();
    assert_eq!(paare, vec![("CVE-2026-0001", 2), ("CVE-2026-0002", 9)]);

    db.aufraeumen().await;
}

#[tokio::test]
#[ignore = "braucht DATABASE_URL (PostgreSQL 16 + TimescaleDB)"]
async fn unveraenderter_abruf_erzeugt_keine_neue_zeile() {
    let db = TestDb::neu().await;
    let s = &db.speicher;
    let k = "CVE-2026-0001";
    let qz = Some(tag(1));

    let e1 = s
        .rohsaetze_schreiben(tag(1), &[satz(k, json!({"a": 1, "b": [1, 2]}), qz)])
        .await
        .unwrap();
    let e2 = s
        .rohsaetze_schreiben(tag(2), &[satz(k, json!({"a": 1, "b": [1, 2]}), qz)])
        .await
        .unwrap();
    // andere Schlüsselreihenfolge, gleicher Inhalt
    let e3 = s
        .rohsaetze_schreiben(tag(3), &[satz(k, json!({"b": [1, 2], "a": 1}), qz)])
        .await
        .unwrap();

    assert_eq!(db.anzahl_rohsaetze().await, 1);
    assert_eq!(
        (e1, e2, e3),
        (
            SchreibErgebnis {
                neu: 1,
                unveraendert: 0,
                doppelt: 0
            },
            SchreibErgebnis {
                neu: 0,
                unveraendert: 1,
                doppelt: 0
            },
            SchreibErgebnis {
                neu: 0,
                unveraendert: 1,
                doppelt: 0
            },
        )
    );
    let (gesehen,): (OffsetDateTime,) = sqlx::query_as(
        "SELECT zuletzt_gesehen FROM rohsatz_stand WHERE quelle_id = 'test_kev' AND schluessel = $1",
    )
    .bind(k)
    .fetch_one(s.pool())
    .await
    .unwrap();
    assert_eq!(gesehen, tag(3));
    let jetzt = s.aktuell("test_kev", k).await.unwrap().unwrap();
    assert_eq!((jetzt.abgerufen_von, jetzt.abgerufen_bis), (tag(1), tag(3)));

    db.aufraeumen().await;
}

#[tokio::test]
#[ignore = "braucht DATABASE_URL (PostgreSQL 16 + TimescaleDB)"]
async fn rueckdatierter_abruf_wird_abgelehnt() {
    let db = TestDb::neu().await;
    let s = &db.speicher;
    s.rohsaetze_schreiben(tag(5), &[satz("x", json!(1), None)])
        .await
        .unwrap();
    let fehler = s
        .rohsaetze_schreiben(tag(4), &[satz("x", json!(2), None)])
        .await
        .unwrap_err();
    assert!(matches!(fehler, speicher::Fehler::Rueckdatiert { .. }));
    assert_eq!(db.anzahl_rohsaetze().await, 1);
    db.aufraeumen().await;
}

#[tokio::test]
#[ignore = "braucht DATABASE_URL (PostgreSQL 16 + TimescaleDB)"]
async fn zeitreihe_nach_quellzeit_und_aenderungen_seit() {
    let db = TestDb::neu().await;
    let s = &db.speicher;
    // Abrufzeit und Quellzeit laufen auseinander: Tag 10 holt zwei ältere Einträge.
    s.rohsaetze_schreiben(
        tag(10),
        &[
            satz("CVE-A", json!({"n": 1}), Some(tag(2))),
            satz("CVE-B", json!({"n": 1}), Some(tag(8))),
        ],
    )
    .await
    .unwrap();
    s.rohsaetze_schreiben(
        tag(12),
        &[
            satz("CVE-A", json!({"n": 1}), Some(tag(2))),
            satz("CVE-B", json!({"n": 2}), Some(tag(11))),
            satz("CVE-C", json!({"n": 1}), Some(tag(1))),
        ],
    )
    .await
    .unwrap();

    let reihe = s
        .zeitreihe(
            "test_kev",
            &SatzFilter::default(),
            tag(1),
            tag(9),
            None,
            1000,
        )
        .await
        .unwrap();
    let r: Vec<_> = reihe
        .iter()
        .map(|r| (r.schluessel.as_str(), r.quellzeit.unwrap()))
        .collect();
    assert_eq!(
        r,
        vec![("CVE-C", tag(1)), ("CVE-A", tag(2)), ("CVE-B", tag(8))]
    );
    let nur_b = s
        .zeitreihe(
            "test_kev",
            &SatzFilter {
                schluessel: Some("CVE-B"),
                praefix: None,
            },
            tag(1),
            tag(20),
            None,
            1000,
        )
        .await
        .unwrap();
    assert_eq!(nur_b.len(), 2);

    let seit = s
        .aenderungen_seit("test_kev", tag(10), None, None, 1000)
        .await
        .unwrap();
    let neu: Vec<_> = seit.iter().map(|r| r.schluessel.as_str()).collect();
    assert_eq!(neu, vec!["CVE-B", "CVE-C"]);
    assert_eq!(
        s.aenderungen_seit("test_kev", tag(9), None, None, 1000)
            .await
            .unwrap()
            .len(),
        4
    );

    db.aufraeumen().await;
}

#[tokio::test]
#[ignore = "braucht DATABASE_URL (PostgreSQL 16 + TimescaleDB)"]
async fn blaettern_ohne_verlust_bei_gleicher_abrufzeit() {
    let db = TestDb::neu().await;
    let s = &db.speicher;
    // Ein Abruf mit 7 CVEs und einem Zählsatz: alle teilen die Abrufzeit.
    let mut saetze: Vec<_> = (0..7)
        .map(|i| satz(&format!("CVE-{i}"), json!({"n": i}), Some(tag(3))))
        .collect();
    saetze.push(satz("quartal:2026-Q4", json!({"n": 1}), Some(tag(3))));
    s.rohsaetze_schreiben(tag(5), &saetze).await.unwrap();

    // /aenderungen seitenweise mit Limit 3 und Präfix-Filter.
    let mut gesehen = Vec::new();
    let mut nach: Option<String> = None;
    let mut seit = tag(4);
    for _ in 0..10 {
        let seite = s
            .aenderungen_seit("test_kev", seit, nach.as_deref(), Some("CVE-"), 3)
            .await
            .unwrap();
        gesehen.extend(seite.iter().map(|r| r.schluessel.clone()));
        if seite.len() < 3 {
            break;
        }
        let l = seite.last().unwrap();
        seit = l.abgerufen_von;
        nach = Some(l.schluessel.clone());
    }
    let soll: Vec<String> = (0..7).map(|i| format!("CVE-{i}")).collect();
    assert_eq!(gesehen, soll);

    // /liste seitenweise (alle haben dieselbe Quellzeit).
    let mut gesehen = Vec::new();
    let mut cursor: Option<ZeitreiheCursor> = None;
    let filter = SatzFilter {
        schluessel: None,
        praefix: Some("CVE-"),
    };
    for _ in 0..10 {
        let seite = s
            .zeitreihe("test_kev", &filter, tag(1), tag(9), cursor.as_ref(), 3)
            .await
            .unwrap();
        gesehen.extend(seite.iter().map(|r| r.schluessel.clone()));
        if seite.len() < 3 {
            break;
        }
        let l = seite.last().unwrap();
        cursor = Some(ZeitreiheCursor {
            quellzeit: l.quellzeit.unwrap(),
            schluessel: l.schluessel.clone(),
            abgerufen_von: l.abgerufen_von,
        });
    }
    assert_eq!(gesehen, soll);
    db.aufraeumen().await;
}

#[tokio::test]
#[ignore = "braucht DATABASE_URL (PostgreSQL 16 + TimescaleDB)"]
async fn schreibregel_und_abfragen_auf_komprimierten_chunks() {
    let db = TestDb::neu().await;
    let s = &db.speicher;
    s.rohsaetze_schreiben(tag(1), &[satz("k", json!({"v": 1}), None)])
        .await
        .unwrap();
    let (n,): (i64,) =
        sqlx::query_as("SELECT count(compress_chunk(c)) FROM show_chunks('rohsatz') c")
            .fetch_one(s.pool())
            .await
            .unwrap();
    assert!(n >= 1, "kein Chunk komprimiert");

    s.rohsaetze_schreiben(tag(2), &[satz("k", json!({"v": 1}), None)])
        .await
        .unwrap();
    assert_eq!(db.anzahl_rohsaetze().await, 1);
    s.rohsaetze_schreiben(tag(3), &[satz("k", json!({"v": 2}), None)])
        .await
        .unwrap();
    assert_eq!(db.anzahl_rohsaetze().await, 2);
    let alt = s
        .am_stichtag("test_kev", "k", tag(2))
        .await
        .unwrap()
        .unwrap();
    assert_eq!((alt.inhalt, alt.abgerufen_bis), (json!({"v": 1}), tag(3)));
    db.aufraeumen().await;
}

/// Meldet sich als Login-Rolle mit `quellwerk_bewerten` an und prüft die Rechte.
#[tokio::test]
#[ignore = "braucht DATABASE_URL (PostgreSQL 16 + TimescaleDB)"]
async fn rolle_bewerten_kann_rohsatz_nicht_aendern() {
    let db = TestDb::neu().await;
    db.speicher
        .rohsaetze_schreiben(tag(1), &[satz("CVE-2026-0001", json!({"v": 1}), None)])
        .await
        .unwrap();

    let rolle = format!("{}_bewerter", db.name);
    sqlx::query(AssertSqlSafe(format!(
        "CREATE ROLE {rolle} LOGIN PASSWORD 'testpw' IN ROLE quellwerk_bewerten"
    )))
    .execute(db.speicher.pool())
    .await
    .unwrap();

    let opts = db
        .basis
        .clone()
        .database(&db.name)
        .username(&rolle)
        .password("testpw");
    let pool = PgPoolOptions::new()
        .max_connections(1)
        .connect_with(opts)
        .await
        .unwrap();
    let als_bewerter = Speicher::aus_pool(pool.clone());

    let verboten = [
        "UPDATE rohsatz SET inhalt = '{\"v\": 99}'",
        "DELETE FROM rohsatz",
        "INSERT INTO rohsatz (quelle_id, schluessel, abgerufen_von, inhalt, pruefsumme)
         VALUES ('test_kev', 'x', now(), '{}', decode(repeat('00', 32), 'hex'))",
        "UPDATE rohsatz_stand SET zuletzt_gesehen = now()",
        "DELETE FROM rohsatz_stand",
        "UPDATE quelle SET stufe = 'D'",
        "INSERT INTO rohdatei (sha256, groesse, quelle_id, herkunft_url, dateipfad,
                               erstmals_abgerufen, zuletzt_abgerufen)
         VALUES (decode(repeat('00', 32), 'hex'), 0, 'test_kev', 'x', 'x', now(), now())",
        "UPDATE bewertung SET art = 'x'",
        "DELETE FROM bewertung",
        "SELECT * FROM werkzeug_schluessel",
    ];
    for sql in verboten {
        let fehler = sqlx::query(sql)
            .execute(&pool)
            .await
            .expect_err(&format!("erlaubt, sollte verboten sein: {sql}"));
        let code = fehler
            .as_database_error()
            .and_then(|e| e.code().map(|c| c.into_owned()));
        assert_eq!(
            code.as_deref(),
            Some("42501"),
            "kein Rechtefehler bei {sql}: {fehler}"
        );
    }

    // Gegenprobe: lesen und Bewertung anhängen geht.
    let roh = als_bewerter
        .aktuell("test_kev", "CVE-2026-0001")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(roh.inhalt, json!({"v": 1}));
    let id = als_bewerter
        .bewertung_anhaengen(&NeueBewertung {
            werkzeug: "testwerkzeug".into(),
            gegenstand_art: "cve".into(),
            gegenstand: "CVE-2026-0001".into(),
            objekt_id: None,
            art: "ssvc".into(),
            inhalt: json!({"entscheidung": "track"}),
            modell: None,
            judge_modell: None,
            grundlage: json!([{"quelle": "test_kev", "schluessel": "CVE-2026-0001",
                               "abgerufen_von": roh.abgerufen_von
                .format(&time::format_description::well_known::Rfc3339).unwrap()}]),
        })
        .await
        .unwrap();
    assert!(id > 0);

    // Rohsatz unverändert
    let nachher = db
        .speicher
        .aktuell("test_kev", "CVE-2026-0001")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(nachher, roh);
    assert_eq!(db.anzahl_rohsaetze().await, 1);

    pool.close().await;
    let name = db.name.clone();
    let basis = db.basis.clone();
    db.aufraeumen().await;
    let mut admin = basis.connect().await.unwrap();
    sqlx::raw_sql(AssertSqlSafe(format!(
        "DROP ROLE IF EXISTS {name}_bewerter"
    )))
    .execute(&mut admin)
    .await
    .unwrap();
}

/// KEV-CVEs, die bei CVE.org fehlen oder dort zu alt sind, sind fällig.
#[tokio::test]
#[ignore = "braucht DATABASE_URL (PostgreSQL 16 + TimescaleDB)"]
async fn schluessel_faellig_fehlend_oder_alt() {
    let db = TestDb::neu().await;
    let s = &db.speicher;
    s.quelle_speichern(&speicher::NeueQuelle {
        id: "test_cve".into(),
        name: "Testquelle CVE".into(),
        anbieter: "test".into(),
        stufe: None,
        nutzungsbedingungen: "intern".into(),
        nutzung: None,
    })
    .await
    .unwrap();
    s.rohsaetze_schreiben(
        tag(10),
        &[
            satz("CVE-1", json!(1), None),
            satz("CVE-2", json!(1), None),
            satz("CVE-3", json!(1), None),
        ],
    )
    .await
    .unwrap();
    let cve = |k: &str| speicher::NeuerRohsatz {
        quelle_id: "test_cve".into(),
        ..satz(k, json!(1), None)
    };
    // CVE-1 alt (Tag 1), CVE-2 frisch (Tag 9), CVE-3 fehlt.
    s.rohsaetze_schreiben(tag(1), &[cve("CVE-1")])
        .await
        .unwrap();
    s.rohsaetze_schreiben(tag(9), &[cve("CVE-2")])
        .await
        .unwrap();
    let faellig = s
        .schluessel_faellig("test_kev", "test_cve", tag(3), tag(10))
        .await
        .unwrap();
    assert_eq!(faellig, ["CVE-1", "CVE-3"]);
    db.aufraeumen().await;
}

/// Eine KEV-CVE, die CVE.org nicht kennt (404), ist erst nach 1, 3, 7, dann je
/// 7 Tagen wieder fällig; ist sie gefunden, verschwindet die Merkzeile.
#[tokio::test]
#[ignore = "braucht DATABASE_URL (PostgreSQL 16 + TimescaleDB)"]
async fn unbekannte_schluessel_mit_rueckoff() {
    let db = TestDb::neu().await;
    let s = &db.speicher;
    s.quelle_speichern(&speicher::NeueQuelle {
        id: "test_cve".into(),
        name: "Testquelle CVE".into(),
        anbieter: "test".into(),
        stufe: None,
        nutzungsbedingungen: "intern".into(),
        nutzung: None,
    })
    .await
    .unwrap();
    s.rohsaetze_schreiben(
        tag(1),
        &[satz("CVE-1", json!(1), None), satz("CVE-2", json!(1), None)],
    )
    .await
    .unwrap();
    let faellig = |jetzt: time::OffsetDateTime| async move {
        s.schluessel_faellig(
            "test_kev",
            "test_cve",
            jetzt - time::Duration::days(7),
            jetzt,
        )
        .await
        .unwrap()
    };
    assert_eq!(faellig(tag(2)).await, ["CVE-1", "CVE-2"]);

    // Fehlschläge an Tag 2, 3, 6, 13, 20: nächster Versuch +1, +3, +7, +7, +7.
    let mut jetzt = tag(2);
    for (n, warten) in [(1, 1), (2, 3), (3, 7), (4, 7), (5, 7)] {
        let (anzahl, naechster) = s.fehlt_melden("test_cve", "CVE-2", jetzt).await.unwrap();
        assert_eq!(anzahl, n);
        assert_eq!(naechster, jetzt + time::Duration::days(warten));
        assert_eq!(faellig(jetzt).await, ["CVE-1"], "nach Fehlschlag {n}");
        let kurz_davor = naechster - time::Duration::minutes(1);
        assert_eq!(
            faellig(kurz_davor).await,
            ["CVE-1"],
            "vor Versuch {}",
            n + 1
        );
        assert_eq!(
            faellig(naechster).await,
            ["CVE-1", "CVE-2"],
            "Versuch {}",
            n + 1
        );
        jetzt = naechster;
    }

    // Gefunden: Datensatz da, Merkzeile wird bereinigt; nur noch die Nachprüfung zählt.
    let cve2 = speicher::NeuerRohsatz {
        quelle_id: "test_cve".into(),
        ..satz("CVE-2", json!(1), None)
    };
    s.rohsaetze_schreiben(jetzt, &[cve2]).await.unwrap();
    assert_eq!(s.fehlt_bereinigen("test_cve").await.unwrap(), 1);
    assert_eq!(faellig(jetzt).await, ["CVE-1"]);
    assert_eq!(
        faellig(jetzt + time::Duration::days(8)).await,
        ["CVE-1", "CVE-2"]
    );
    db.aufraeumen().await;
}

/// Importierte CVE.org-Sätze sind sofort fällig (auch ohne KEV-Bezug und mit
/// frischem Stand), aber höchstens `limit` je Aufruf; nach einem echten Abruf
/// nicht mehr wegen des Imports. Eine unbekannte importierte CVE behält ihren
/// Rückoff.
#[tokio::test]
#[ignore = "braucht DATABASE_URL (PostgreSQL 16 + TimescaleDB)"]
async fn import_faellig_bis_echter_abruf() {
    let db = TestDb::neu().await;
    let s = &db.speicher;
    s.quelle_speichern(&speicher::NeueQuelle {
        id: "test_cve".into(),
        name: "Testquelle CVE".into(),
        anbieter: "test".into(),
        stufe: None,
        nutzungsbedingungen: "intern".into(),
        nutzung: None,
    })
    .await
    .unwrap();
    let cve = |k: &str, inhalt: serde_json::Value| speicher::NeuerRohsatz {
        quelle_id: "test_cve".into(),
        ..satz(k, inhalt, None)
    };
    let import = json!({ "quellwerk_import": { "werkzeug": "test" } });
    let keys = ["CVE-1", "CVE-2", "CVE-3", "CVE-4", "CVE-5"];
    let saetze: Vec<_> = keys.iter().map(|k| cve(k, import.clone())).collect();
    s.rohsaetze_importieren(tag(9), &saetze).await.unwrap();

    // Importstand ist frisch (Tag 9 von 10), kein KEV-Bezug: nur die
    // Importregel macht ihn fällig.
    assert!(
        s.schluessel_faellig("test_kev", "test_cve", tag(3), tag(10))
            .await
            .unwrap()
            .is_empty()
    );
    assert_eq!(
        s.import_faellig("test_cve", tag(10), 100).await.unwrap(),
        keys
    );
    // Stapelgrenze.
    assert_eq!(
        s.import_faellig("test_cve", tag(10), 2).await.unwrap(),
        ["CVE-1", "CVE-2"]
    );

    // Echter Abruf für CVE-1: nicht mehr wegen des Imports fällig.
    s.rohsaetze_schreiben(tag(10), &[cve("CVE-1", json!({ "echt": 1 }))])
        .await
        .unwrap();
    assert_eq!(
        s.import_faellig("test_cve", tag(10), 2).await.unwrap(),
        ["CVE-2", "CVE-3"]
    );

    // CVE-2 unbekannt (404): Rückoff gilt, Bereinigen löscht ihn nicht, nur
    // weil ein Importstand existiert.
    s.fehlt_melden("test_cve", "CVE-2", tag(10)).await.unwrap();
    s.fehlt_bereinigen("test_cve").await.unwrap();
    assert_eq!(
        s.import_faellig("test_cve", tag(10), 100).await.unwrap(),
        ["CVE-3", "CVE-4", "CVE-5"]
    );
    db.aufraeumen().await;
}

#[tokio::test]
#[ignore = "braucht DATABASE_URL (PostgreSQL 16 + TimescaleDB)"]
async fn cve_verweise_fuehren_eigene_kennungen_zusammen() {
    let db = TestDb::neu().await;
    let s = &db.speicher;
    for id in ["ghsa", "ubuntu_usn"] {
        s.quelle_speichern(&speicher::NeueQuelle {
            id: id.into(),
            name: id.into(),
            anbieter: "test".into(),
            stufe: Some(modell::Quellstufe::B),
            nutzungsbedingungen: "intern".into(),
            nutzung: None,
        })
        .await
        .unwrap();
    }
    let k = "CVE-2026-0001";
    let mit = |q: &str, schluessel: &str, inhalt| speicher::NeuerRohsatz {
        quelle_id: q.into(),
        ..satz(schluessel, inhalt, None)
    };
    s.rohsaetze_schreiben(tag(1), &[satz(k, json!({"v": 1}), None)])
        .await
        .unwrap();
    s.rohsaetze_schreiben(
        tag(2),
        &[
            mit(
                "ghsa",
                "GHSA-aaaa-bbbb-cccc",
                json!({"cve_id": "cve-2026-0001"}),
            ),
            mit(
                "ubuntu_usn",
                "USN-1-1",
                json!({"cves": [k, "CVE-2026-0002"]}),
            ),
            mit("ubuntu_usn", "USN-2-1", json!({"cves": [k]})),
        ],
    )
    .await
    .unwrap();

    let schluessel = |v: Vec<speicher::Rohsatz>| {
        v.into_iter()
            .map(|r| format!("{}/{}", r.quelle_id, r.schluessel))
            .collect::<Vec<_>>()
    };
    // Eine Quelle kann mehrere Sätze beitragen (zwei USNs).
    let alle = vec![
        "ghsa/GHSA-aaaa-bbbb-cccc",
        "test_kev/CVE-2026-0001",
        "ubuntu_usn/USN-1-1",
        "ubuntu_usn/USN-2-1",
    ];
    assert_eq!(schluessel(s.objekt_aktuell("cve", k).await.unwrap()), alle);
    assert_eq!(
        schluessel(s.objekt_aktuell("cve", "CVE-2026-0002").await.unwrap()),
        vec!["ubuntu_usn/USN-1-1"]
    );
    // Am Stichtag nur, was es damals schon gab.
    assert_eq!(
        schluessel(s.objekt_am_stichtag("cve", k, tag(1)).await.unwrap()),
        vec!["test_kev/CVE-2026-0001"]
    );
    assert_eq!(
        schluessel(s.objekt_am_stichtag("cve", k, tag(3)).await.unwrap()),
        alle
    );
    // Nachtrag ist wiederholbar und findet nichts Neues.
    let (gelesen, neu, letzter) = s.verweise_nachtragen("ubuntu_usn", None, 1).await.unwrap();
    assert_eq!((gelesen, neu, letzter.as_deref()), (1, 0, Some("USN-1-1")));
    let (gelesen, neu, _) = s
        .verweise_nachtragen("ubuntu_usn", Some("USN-1-1"), 10)
        .await
        .unwrap();
    assert_eq!((gelesen, neu), (1, 0));

    db.aufraeumen().await;
}
