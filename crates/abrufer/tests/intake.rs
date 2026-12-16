//! Intake auf Anforderung: Zusammenlegung, Warteschlange, `fruehestens`,
//! Höchstalter, Zusammenspiel mit dem Scheduler. Angehaltene Tokio-Uhr.

use std::collections::HashMap;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use abrufer::fake::{FakeAbrufer, Protokoll, RamBuch};
use abrufer::{
    Ablage, AblageFehler, Abrufer, AnbieterKonfig, Anforderung, AnfrageErgebnis, Antwort,
    Ausloeser, IntakeFehler, IntakeStand, IntakeStatus, Lieferung, Limits, Planeintrag, Planer,
    PlanerKonfig, Simuhr, Zukunft,
};
use serde_json::{Value, json};
use time::OffsetDateTime;
use tokio::sync::watch;

/// 2026-12-14 06:00 UTC.
fn basis() -> OffsetDateTime {
    OffsetDateTime::from_unix_timestamp(1_797_228_000).unwrap()
}

fn sek(s: i64) -> OffsetDateTime {
    basis() + time::Duration::seconds(s)
}

#[derive(Default)]
struct RamAblage {
    gespeichert: Mutex<usize>,
    erfolge: Mutex<Vec<OffsetDateTime>>,
    fehler: Mutex<Vec<OffsetDateTime>>,
}

impl Ablage for RamAblage {
    fn letzter_erfolg<'a>(
        &'a self,
        _quelle: &'a str,
    ) -> Zukunft<'a, Result<Option<OffsetDateTime>, AblageFehler>> {
        Box::pin(async move { Ok(None) })
    }

    fn speichern<'a>(
        &'a self,
        _abrufer: &'a dyn Abrufer,
        _zeit: OffsetDateTime,
        _lieferungen: Vec<Lieferung>,
    ) -> Zukunft<'a, Result<(), AblageFehler>> {
        Box::pin(async move {
            *self.gespeichert.lock().unwrap() += 1;
            Ok(())
        })
    }

    fn erfolg<'a>(
        &'a self,
        _quelle: &'a str,
        zeit: OffsetDateTime,
    ) -> Zukunft<'a, Result<(), AblageFehler>> {
        Box::pin(async move {
            self.erfolge.lock().unwrap().push(zeit);
            Ok(())
        })
    }

    fn fehler<'a>(
        &'a self,
        _quelle: &'a str,
        zeit: OffsetDateTime,
        _text: String,
    ) -> Zukunft<'a, Result<(), AblageFehler>> {
        Box::pin(async move {
            self.fehler.lock().unwrap().push(zeit);
            Ok(())
        })
    }
}

struct Aufbau {
    planer: Arc<Planer>,
    ablage: Arc<RamAblage>,
    buch: Arc<RamBuch>,
    protokoll: Arc<Protokoll>,
    fake: Arc<FakeAbrufer>,
}

/// Quelle `q` beim Anbieter `anb` mit `anfragen` je `fenster_s`, Abrufdauer `dauer_s`.
fn aufbau(anfragen: u32, fenster_s: u64, dauer_s: u64) -> Aufbau {
    let limits = Arc::new(Limits::neu(
        8,
        HashMap::from([(
            "anb".to_owned(),
            AnbieterKonfig {
                anfragen,
                fenster: Duration::from_secs(fenster_s),
                parallel: 4,
            },
        )]),
        AnbieterKonfig::VORSICHTIG,
    ));
    let ablage = Arc::new(RamAblage::default());
    let buch = RamBuch::neu();
    let planer = Planer::neu(
        limits,
        Arc::clone(&ablage) as Arc<dyn Ablage>,
        Arc::clone(&buch) as _,
        Arc::new(Simuhr::neu(basis())),
        PlanerKonfig {
            rueckoff_start: Duration::from_secs(60),
            max_schreiben: 2,
        },
    );
    let protokoll = Protokoll::neu();
    let mut fake = FakeAbrufer::neu("q", "anb", 1, &protokoll);
    fake.dauer = Duration::from_secs(dauer_s);
    let fake = Arc::new(fake);
    planer.anmelden(Arc::clone(&fake) as Arc<dyn Abrufer>);
    Aufbau {
        planer,
        ablage,
        buch,
        protokoll,
        fake,
    }
}

fn anforderung(parametersatz: Value, hoechstalter: Option<time::Duration>) -> Anforderung {
    Anforderung {
        werkzeug: "test".into(),
        quelle: "q".into(),
        parametersatz,
        hoechstalter,
    }
}

fn intake(antwort: Antwort) -> (IntakeStand, bool) {
    match antwort {
        Antwort::Intake { stand, angehaengt } => (stand, angehaengt),
        a => panic!("Intake erwartet, bekam {a:?}"),
    }
}

async fn anfordern_und_warten(planer: &Arc<Planer>, a: &Anforderung) -> IntakeStand {
    let (stand, _) = intake(planer.anfordern(a).await.unwrap());
    planer
        .warten(stand.id, Duration::from_secs(7200))
        .await
        .unwrap()
}

/// 10 gleichzeitige Anforderungen derselben Quelle und desselben
/// Parametersatzes: genau ein Abruf, 10 identische Ergebnisse.
#[tokio::test(start_paused = true)]
async fn zehn_gleichzeitige_anforderungen_ein_abruf() {
    let a = aufbau(100, 1, 1);
    let mut set = tokio::task::JoinSet::new();
    for _ in 0..10 {
        let planer = Arc::clone(&a.planer);
        set.spawn(async move {
            anfordern_und_warten(&planer, &anforderung(json!({"jahr": 2026}), None)).await
        });
    }
    let ergebnisse: Vec<IntakeStand> = set.join_all().await;

    assert_eq!(a.protokoll.anfragen().len(), 1, "genau ein Abruf");
    assert_eq!(ergebnisse.len(), 10);
    assert!(ergebnisse.iter().all(|e| *e == ergebnisse[0]));
    assert_eq!(ergebnisse[0].status, IntakeStatus::Fertig);
    assert_eq!(ergebnisse[0].abgerufen_am, Some(basis()));
    assert_eq!(a.buch.intakes().len(), 1);

    let log = a.buch.anfragen();
    assert_eq!(log.len(), 10, "jede Anforderung protokolliert");
    let neu = log
        .iter()
        .filter(|z| z.ergebnis == AnfrageErgebnis::Neu)
        .count();
    assert_eq!(neu, 1);
    assert!(log.iter().all(|z| z.intake_id == Some(ergebnisse[0].id)
        && z.werkzeug == "test"
        && z.angefragt_am == basis()));
}

/// Verschiedene Parametersätze sind verschiedene Intakes; dieselbe Quelle
/// arbeitet sie nacheinander ab (Warteschlange je Quelle).
#[tokio::test(start_paused = true)]
async fn parametersaetze_getrennt_und_warteschlange_je_quelle() {
    let a = aufbau(100, 1, 10);
    let (s1, _) = intake(
        a.planer
            .anfordern(&anforderung(json!({"a": 1, "b": 2}), None))
            .await
            .unwrap(),
    );
    let (s2, h2) = intake(
        a.planer
            .anfordern(&anforderung(json!({"b": 3}), None))
            .await
            .unwrap(),
    );
    // Gleicher Inhalt, andere Feldreihenfolge: angehängt.
    let (s3, h3) = intake(
        a.planer
            .anfordern(&anforderung(json!({"b": 2, "a": 1}), None))
            .await
            .unwrap(),
    );
    assert!(!h2);
    assert_ne!(s1.id, s2.id);
    assert!(h3);
    assert_eq!(s3.id, s1.id);

    tokio::time::sleep(Duration::from_secs(5)).await;
    assert_eq!(
        a.planer.stand(s1.id).await.unwrap().status,
        IntakeStatus::Laeuft
    );
    assert_eq!(
        a.planer.stand(s2.id).await.unwrap().status,
        IntakeStatus::Wartet
    );

    let e2 = a
        .planer
        .warten(s2.id, Duration::from_secs(60))
        .await
        .unwrap();
    let e1 = a.planer.stand(s1.id).await.unwrap();
    assert_eq!(e1.status, IntakeStatus::Fertig);
    assert_eq!(e2.status, IntakeStatus::Fertig);
    assert_eq!(e2.gestartet_am, e1.beendet_am, "erst nach dem ersten");
    assert_eq!(a.protokoll.anfragen().len(), 2);
}

/// Anforderung während der Sperrfrist: `fruehestens` nennt das Ende der
/// Sperrfrist, der Abruf erfolgt genau dann.
#[tokio::test(start_paused = true)]
async fn sperrfrist_liefert_fruehestens() {
    // Ein Abruf je 30 Minuten (wie ransomware.live).
    let a = aufbau(1, 1800, 1);
    let erster = anfordern_und_warten(&a.planer, &anforderung(json!({}), None)).await;
    assert_eq!(erster.fruehestens, None);
    assert_eq!(erster.gestartet_am, Some(basis()));

    let (s, angehaengt) = intake(
        a.planer
            .anfordern(&anforderung(json!({}), None))
            .await
            .unwrap(),
    );
    assert!(!angehaengt);
    assert_eq!(s.status, IntakeStatus::Wartet);
    // Die Marke wird beim Start des ersten Abrufs gestempelt.
    assert_eq!(s.fruehestens, Some(sek(1800)));
    assert_eq!(a.buch.intakes()[1].fruehestens, Some(sek(1800)));

    // Warten mit zu kurzem Zeitlimit: weiterhin wartend, gleicher Zeitpunkt.
    let zwischen = a
        .planer
        .warten(s.id, Duration::from_secs(60))
        .await
        .unwrap();
    assert_eq!(zwischen.status, IntakeStatus::Wartet);
    assert_eq!(zwischen.fruehestens, Some(sek(1800)));
    // Angehängte bekommen denselben Zeitpunkt.
    let (s2, h) = intake(
        a.planer
            .anfordern(&anforderung(json!({}), None))
            .await
            .unwrap(),
    );
    assert!(h);
    assert_eq!(s2.fruehestens, Some(sek(1800)));

    let fertig = a
        .planer
        .warten(s.id, Duration::from_secs(3600))
        .await
        .unwrap();
    assert_eq!(fertig.status, IntakeStatus::Fertig);
    assert_eq!(fertig.gestartet_am, Some(sek(1800)));
    let starts = a.protokoll.anfragen();
    assert_eq!(starts.len(), 2);
    assert_eq!(starts[1].start - starts[0].start, Duration::from_secs(1800));
}

/// `fruehestens` rechnet die Vorgänger in der Warteschlange der Quelle ein:
/// mit zwei Vorgängern liegt er zwei Slots später als ohne.
#[tokio::test(start_paused = true)]
async fn fruehestens_mit_vorgaengern_in_der_warteschlange() {
    // Ein Abruf je 60 Sekunden.
    let ohne = aufbau(1, 60, 1);
    let (allein, _) = intake(
        ohne.planer
            .anfordern(&anforderung(json!({"p": 0}), None))
            .await
            .unwrap(),
    );
    assert_eq!(allein.fruehestens, None);

    let a = aufbau(1, 60, 1);
    let mut staende = Vec::new();
    for p in 1..=3 {
        let (s, angehaengt) = intake(
            a.planer
                .anfordern(&anforderung(json!({ "p": p }), None))
                .await
                .unwrap(),
        );
        assert!(!angehaengt);
        staende.push(s);
    }
    assert_eq!(staende[0].fruehestens, None);
    assert_eq!(staende[1].fruehestens, Some(sek(60)));
    assert_eq!(staende[2].fruehestens, Some(sek(120)));
    assert!(staende[2].fruehestens > allein.fruehestens);

    // Die Schätzung trifft hier (eine Seite je Abruf): Start nach zwei Slots.
    let dritter = a
        .planer
        .warten(staende[2].id, Duration::from_secs(600))
        .await
        .unwrap();
    assert_eq!(dritter.status, IntakeStatus::Fertig);
    assert_eq!(dritter.gestartet_am, Some(sek(120)));
}

/// Ein laufender Vorgänger hat seine Marke schon gestempelt und zählt nicht
/// doppelt: nur der nächste freie Slot.
#[tokio::test(start_paused = true)]
async fn fruehestens_zaehlt_laufenden_vorgaenger_nicht_doppelt() {
    let a = aufbau(1, 60, 10);
    let (erster, _) = intake(
        a.planer
            .anfordern(&anforderung(json!({"p": 1}), None))
            .await
            .unwrap(),
    );
    tokio::time::sleep(Duration::from_secs(5)).await;
    assert_eq!(
        a.planer.stand(erster.id).await.unwrap().status,
        IntakeStatus::Laeuft
    );
    let (zweiter, _) = intake(
        a.planer
            .anfordern(&anforderung(json!({"p": 2}), None))
            .await
            .unwrap(),
    );
    assert_eq!(zweiter.fruehestens, Some(sek(60)));
    let fertig = a
        .planer
        .warten(zweiter.id, Duration::from_secs(600))
        .await
        .unwrap();
    assert_eq!(fertig.gestartet_am, Some(sek(60)));
}

/// Höchstalter: frischer Bestand startet keinen Intake.
#[tokio::test(start_paused = true)]
async fn hoechstalter_verhindert_abruf() {
    let a = aufbau(100, 1, 1);
    let erster = anfordern_und_warten(&a.planer, &anforderung(json!({}), None)).await;
    assert_eq!(erster.status, IntakeStatus::Fertig);
    tokio::time::sleep(Duration::from_secs(3600)).await;

    let antwort = a
        .planer
        .anfordern(&anforderung(json!({}), Some(time::Duration::days(2))))
        .await
        .unwrap();
    assert_eq!(
        antwort,
        Antwort::FrischGenug {
            abgerufen_am: basis(),
            alter: time::Duration::seconds(3601),
        }
    );
    tokio::time::sleep(Duration::from_secs(10)).await;
    assert_eq!(a.protokoll.anfragen().len(), 1, "kein zweiter Abruf");
    let letzte = a.buch.anfragen().pop().unwrap();
    assert_eq!(letzte.ergebnis, AnfrageErgebnis::FrischGenug);
    assert_eq!(letzte.intake_id, None);
    assert_eq!(letzte.hoechstalter, Some(time::Duration::days(2)));

    // Höchstalter je Parametersatz: anderer Satz hat keinen Bestand.
    let anderer = anfordern_und_warten(
        &a.planer,
        &anforderung(json!({"x": 1}), Some(time::Duration::days(2))),
    )
    .await;
    assert_eq!(anderer.status, IntakeStatus::Fertig);
    // Älter als das Höchstalter: neuer Intake.
    let neu = anfordern_und_warten(
        &a.planer,
        &anforderung(json!({}), Some(time::Duration::minutes(30))),
    )
    .await;
    assert_eq!(neu.status, IntakeStatus::Fertig);
    assert_eq!(a.protokoll.anfragen().len(), 3);
}

/// Anforderung während eines geplanten Laufs hängt sich an ihn an.
#[tokio::test(start_paused = true)]
async fn anforderung_haengt_an_geplanten_lauf() {
    let a = aufbau(100, 1, 10);
    let (stopp_tx, stopp) = watch::channel(false);
    let mut set = a.planer.starten(
        vec![Planeintrag {
            abrufer: Arc::clone(&a.fake) as Arc<dyn Abrufer>,
            takt: Duration::from_secs(3600),
            parametersatz: json!({}),
        }],
        stopp,
    );
    tokio::time::sleep(Duration::from_secs(2)).await;
    let (s, angehaengt) = intake(
        a.planer
            .anfordern(&anforderung(json!({}), None))
            .await
            .unwrap(),
    );
    assert!(angehaengt);
    assert_eq!(s.ausloeser, Ausloeser::Planer);
    assert_eq!(s.status, IntakeStatus::Laeuft);
    let e = a
        .planer
        .warten(s.id, Duration::from_secs(60))
        .await
        .unwrap();
    assert_eq!(e.status, IntakeStatus::Fertig);
    assert_eq!(a.protokoll.anfragen().len(), 1);
    assert_eq!(a.buch.intakes().len(), 1);
    assert_eq!(*a.ablage.erfolge.lock().unwrap(), vec![basis()]);
    stopp_tx.send(true).unwrap();
    while set.join_next().await.is_some() {}
}

/// Umgekehrt: ein fälliger geplanter Lauf hängt sich an den angeforderten an.
#[tokio::test(start_paused = true)]
async fn geplanter_lauf_haengt_an_anforderung() {
    let a = aufbau(100, 1, 10);
    let (s, _) = intake(
        a.planer
            .anfordern(&anforderung(json!({}), None))
            .await
            .unwrap(),
    );
    tokio::time::sleep(Duration::from_secs(2)).await;
    let (stopp_tx, stopp) = watch::channel(false);
    let mut set = a.planer.starten(
        vec![Planeintrag {
            abrufer: Arc::clone(&a.fake) as Arc<dyn Abrufer>,
            takt: Duration::from_secs(3600),
            parametersatz: json!({}),
        }],
        stopp,
    );
    tokio::time::sleep(Duration::from_secs(30)).await;
    assert_eq!(a.protokoll.anfragen().len(), 1);
    let intakes = a.buch.intakes();
    assert_eq!(intakes.len(), 1);
    assert_eq!(intakes[0].id, s.id);
    assert_eq!(intakes[0].ausloeser, Ausloeser::Anforderung);
    // Nächster geplanter Lauf im Takt nach dem angehängten.
    tokio::time::sleep(Duration::from_secs(3600)).await;
    assert_eq!(a.protokoll.anfragen().len(), 2);
    assert_eq!(a.buch.intakes()[1].ausloeser, Ausloeser::Planer);
    stopp_tx.send(true).unwrap();
    while set.join_next().await.is_some() {}
}

/// Fehlschlag erreicht alle Wartenden; die nächste Anforderung startet neu.
#[tokio::test(start_paused = true)]
async fn fehlschlag_an_alle_danach_neuer_intake() {
    let a = aufbau(100, 1, 1);
    a.fake.fehlschlaege.store(1, Ordering::SeqCst);
    let mut set = tokio::task::JoinSet::new();
    for _ in 0..3 {
        let planer = Arc::clone(&a.planer);
        set.spawn(
            async move { anfordern_und_warten(&planer, &anforderung(json!({}), None)).await },
        );
    }
    let ergebnisse = set.join_all().await;
    assert!(ergebnisse.iter().all(|e| *e == ergebnisse[0]));
    assert_eq!(ergebnisse[0].status, IntakeStatus::Fehlgeschlagen);
    assert!(
        ergebnisse[0]
            .fehler
            .as_deref()
            .unwrap()
            .contains("simulierter Fehler")
    );
    assert_eq!(a.ablage.fehler.lock().unwrap().len(), 1);
    assert_eq!(*a.ablage.gespeichert.lock().unwrap(), 0);
    // Abfrage nach dem Ende kommt aus dem Buch.
    assert_eq!(
        a.planer.stand(ergebnisse[0].id).await.unwrap(),
        ergebnisse[0]
    );

    let neu = anfordern_und_warten(&a.planer, &anforderung(json!({}), None)).await;
    assert_ne!(neu.id, ergebnisse[0].id);
    assert_eq!(neu.status, IntakeStatus::Fertig);
    assert_eq!(a.protokoll.anfragen().len(), 2);
}

/// Endstatus erst im dritten Versuch geschrieben: steht trotzdem im Buch.
#[tokio::test(start_paused = true)]
async fn endstatus_wird_wiederholt() {
    let a = aufbau(100, 1, 1);
    a.buch.endstatus_fehlschlaege.store(2, Ordering::SeqCst);
    let e = anfordern_und_warten(&a.planer, &anforderung(json!({}), None)).await;
    assert_eq!(e.status, IntakeStatus::Fertig);
    assert_eq!(a.buch.intakes()[0].status, IntakeStatus::Fertig);
    assert_eq!(a.buch.endstatus_fehlschlaege.load(Ordering::SeqCst), 0);
}

/// Endstatus endgültig nicht geschrieben: die Zeile bleibt offen, die nächste
/// Anforderung für denselben Schlüssel startet trotzdem einen neuen Intake.
#[tokio::test(start_paused = true)]
async fn endstatus_verloren_naechste_anforderung_startet_neu() {
    let a = aufbau(100, 1, 1);
    a.buch
        .endstatus_fehlschlaege
        .store(usize::MAX, Ordering::SeqCst);
    let alt = anfordern_und_warten(&a.planer, &anforderung(json!({}), None)).await;
    assert_eq!(alt.status, IntakeStatus::Fertig);
    assert_eq!(a.buch.intakes()[0].status, IntakeStatus::Laeuft);

    a.buch.endstatus_fehlschlaege.store(0, Ordering::SeqCst);
    let (neu, angehaengt) = intake(
        a.planer
            .anfordern(&anforderung(json!({}), None))
            .await
            .unwrap(),
    );
    assert!(!angehaengt);
    assert_ne!(neu.id, alt.id);
    let fertig = a
        .planer
        .warten(neu.id, Duration::from_secs(60))
        .await
        .unwrap();
    assert_eq!(fertig.status, IntakeStatus::Fertig);
    assert_eq!(a.buch.intakes()[0].status, IntakeStatus::Fehlgeschlagen);
    assert_eq!(a.protokoll.anfragen().len(), 2);
}

#[tokio::test(start_paused = true)]
async fn unbekannte_quelle_und_unbekannter_intake() {
    let a = aufbau(100, 1, 1);
    let mut f = anforderung(json!({}), None);
    f.quelle = "gibt_es_nicht".into();
    assert!(matches!(
        a.planer.anfordern(&f).await,
        Err(IntakeFehler::UnbekannteQuelle(_))
    ));
    // Abgelehnte Anforderung steht mit Grund im Protokoll, ohne Intake.
    let zeilen = a.buch.anfragen();
    assert_eq!(zeilen.len(), 1);
    assert_eq!(zeilen[0].ergebnis, AnfrageErgebnis::Abgelehnt);
    assert_eq!(zeilen[0].quelle, "gibt_es_nicht");
    assert_eq!(zeilen[0].werkzeug, "test");
    assert_eq!(zeilen[0].angefragt_am, basis());
    assert_eq!(zeilen[0].intake_id, None);
    assert!(
        zeilen[0]
            .grund
            .as_deref()
            .unwrap()
            .contains("unbekannte Quelle")
    );
    assert!(a.buch.intakes().is_empty());
    assert!(matches!(
        a.planer.stand(42).await,
        Err(IntakeFehler::UnbekannterIntake(42))
    ));
}
