//! Intake auf Anforderung: Zusammenlegung, Warteschlange, `fruehestens`,
//! Höchstalter, Zusammenspiel mit dem Scheduler. Angehaltene Tokio-Uhr.

use std::collections::HashMap;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use abrufer::fake::{FakeAbrufer, Protokoll, RamBuch};
use abrufer::{
    Ablage, AblageFehler, AbrufFehler, Abrufer, AnbieterKonfig, Anforderung, AnfrageErgebnis,
    Antwort, Auftrag, Ausloeser, Datensatz, IntakeFehler, IntakeStand, IntakeStatus, Lieferung,
    Limits, Planeintrag, Planer, PlanerKonfig, Seite, Seitenanfrage, Simuhr, Wiederholung, Zukunft,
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
            parametersatz: json!({}),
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
            uhrzeiten: Vec::new(),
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
            uhrzeiten: Vec::new(),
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

/// Quelle nur auf Anforderung, die den Parametersatz prüft und normalisiert
/// (wie `advisory_seite`): `{"url": "…"}`, klein geschrieben.
struct Normalisierend(Arc<FakeAbrufer>);

impl Abrufer for Normalisierend {
    fn quelle_id(&self) -> &str {
        "norm"
    }
    fn anbieter(&self) -> &str {
        self.0.anbieter()
    }
    fn seiten<'a>(
        &'a self,
        auftrag: &'a Auftrag,
    ) -> Zukunft<'a, Result<Vec<Seitenanfrage>, AbrufFehler>> {
        self.0.seiten(auftrag)
    }
    fn seite_holen<'a>(&'a self, a: &'a Seitenanfrage) -> Zukunft<'a, Result<Seite, AbrufFehler>> {
        self.0.seite_holen(a)
    }
    fn zerlegen(&self, l: &Lieferung) -> Result<Vec<Datensatz>, AbrufFehler> {
        self.0.zerlegen(l)
    }
    fn wiederholung(&self) -> Wiederholung {
        Wiederholung::KEINE
    }
    fn nur_auf_anforderung(&self) -> bool {
        true
    }
    fn standard_hoechstalter(&self) -> Option<time::Duration> {
        Some(time::Duration::hours(24))
    }
    fn parametersatz_pruefen(&self, p: &Value) -> Result<Value, AbrufFehler> {
        match p.get("url").and_then(Value::as_str) {
            Some(u) if p.as_object().is_some_and(|o| o.len() == 1) && !u.contains("intern") => {
                Ok(json!({"url": u.to_lowercase()}))
            }
            _ => Err(AbrufFehler::Parametersatz("url ungültig".into())),
        }
    }
    fn max_offen_je_werkzeug(&self) -> Option<usize> {
        Some(2)
    }
    fn parametersatz_fuer_protokoll(&self, p: &Value, abgelehnt: bool) -> Value {
        if abgelehnt {
            return json!({"url": "(gekürzt)"});
        }
        let u = p["url"].as_str().unwrap_or("");
        json!({"url": u.split('?').next().unwrap_or("")})
    }
}

/// Wie [`Normalisierend`], aber mit knappem Kontingent: höchstens 60 s
/// Wartezeit auf das Anbieterlimit, dazu ein eigenes, abschaltbares
/// Kontingent.
struct Knapp(Normalisierend, std::sync::atomic::AtomicBool);

impl Abrufer for Knapp {
    fn quelle_id(&self) -> &str {
        self.0.quelle_id()
    }
    fn anbieter(&self) -> &str {
        self.0.anbieter()
    }
    fn seiten<'a>(
        &'a self,
        auftrag: &'a Auftrag,
    ) -> Zukunft<'a, Result<Vec<Seitenanfrage>, AbrufFehler>> {
        self.0.seiten(auftrag)
    }
    fn seite_holen<'a>(&'a self, a: &'a Seitenanfrage) -> Zukunft<'a, Result<Seite, AbrufFehler>> {
        self.0.seite_holen(a)
    }
    fn zerlegen(&self, l: &Lieferung) -> Result<Vec<Datensatz>, AbrufFehler> {
        self.0.zerlegen(l)
    }
    fn nur_auf_anforderung(&self) -> bool {
        true
    }
    fn parametersatz_pruefen(&self, p: &Value) -> Result<Value, AbrufFehler> {
        self.0.parametersatz_pruefen(p)
    }
    fn max_wartezeit(&self) -> Option<Duration> {
        Some(Duration::from_secs(60))
    }
    fn kontingent_pruefen(&self) -> Result<(), String> {
        if self.1.load(Ordering::SeqCst) {
            Err("Tagesgrenze erreicht".into())
        } else {
            Ok(())
        }
    }
}

/// Anzeige eines Intakes: Parametersatz wie im Protokoll (ohne Abfrage).
#[tokio::test(start_paused = true)]
async fn parametersatz_anzeige_wie_protokoll() {
    let a = aufbau(100, 1, 1);
    a.planer
        .anmelden(Arc::new(Normalisierend(Arc::clone(&a.fake))) as Arc<dyn Abrufer>);
    let p = json!({"url": "https://a.example/x?token=geheim"});
    assert_eq!(
        a.planer.parametersatz_anzeige("norm", &p),
        json!({"url": "https://a.example/x"})
    );
    // Unbekannte Quelle: unverändert.
    assert_eq!(a.planer.parametersatz_anzeige("fremd", &p), p);
}

/// Erschöpftes Kontingent: die Anforderung wird sofort abgelehnt
/// (protokolliert), statt bis zum nächsten freien Platz zu warten.
#[tokio::test(start_paused = true)]
async fn erschoepftes_kontingent_sofort_abgelehnt() {
    // Eine Anfrage je Tag beim Anbieter.
    let a = aufbau(1, 86_400, 1);
    let knapp = Arc::new(Knapp(
        Normalisierend(Arc::clone(&a.fake)),
        std::sync::atomic::AtomicBool::new(false),
    ));
    a.planer.anmelden(Arc::clone(&knapp) as Arc<dyn Abrufer>);
    let s = anfordern_und_warten(&a.planer, &norm("https://a.example/", "w")).await;
    assert_eq!(s.status, IntakeStatus::Fertig);
    // Marke verbraucht: der nächste Platz läge einen Tag später.
    match a.planer.anfordern(&norm("https://b.example/", "w")).await {
        Err(IntakeFehler::Kontingent(t)) => assert!(t.contains("min"), "{t}"),
        x => panic!("Kontingent erwartet, bekam {x:?}"),
    }
    let letzte = a.buch.anfragen().pop().unwrap();
    assert_eq!(letzte.ergebnis, AnfrageErgebnis::Abgelehnt);
    // Nach dem Fenster ist das Anbieterlimit wieder frei, aber das eigene
    // Kontingent der Quelle erschöpft.
    tokio::time::advance(Duration::from_secs(86_400)).await;
    knapp.1.store(true, Ordering::SeqCst);
    assert!(matches!(
        a.planer.anfordern(&norm("https://b.example/", "w")).await,
        Err(IntakeFehler::Kontingent(_))
    ));
    knapp.1.store(false, Ordering::SeqCst);
    intake(
        a.planer
            .anfordern(&norm("https://b.example/", "w"))
            .await
            .unwrap(),
    );
}

/// Parametersatz-Prüfung vor dem Intake: Ablehnung ohne Intake (protokolliert),
/// Zusammenlegung und Höchstalter über den normalisierten Satz, Standard-
/// Höchstalter der Quelle ohne eigenes der Anforderung.
#[tokio::test(start_paused = true)]
async fn parametersatz_pruefen_normalisiert_und_lehnt_ab() {
    let a = aufbau(100, 1, 1);
    a.planer
        .anmelden(Arc::new(Normalisierend(Arc::clone(&a.fake))) as Arc<dyn Abrufer>);
    let mut f = anforderung(json!({"url": "https://intern/"}), None);
    f.quelle = "norm".into();
    assert!(matches!(
        a.planer.anfordern(&f).await,
        Err(IntakeFehler::Parametersatz(_))
    ));
    let zeilen = a.buch.anfragen();
    assert_eq!(zeilen.len(), 1);
    assert_eq!(zeilen[0].ergebnis, AnfrageErgebnis::Abgelehnt);
    assert!(a.buch.intakes().is_empty());
    assert!(a.protokoll.anfragen().is_empty());

    // Zwei Schreibweisen derselben URL: ein Abruf, normalisierter Satz.
    let mut x = anforderung(json!({"url": "HTTPS://A.example/"}), None);
    x.quelle = "norm".into();
    let mut y = x.clone();
    y.parametersatz = json!({"url": "https://a.example/"});
    let (s1, _) = intake(a.planer.anfordern(&x).await.unwrap());
    let (s2, angehaengt) = intake(a.planer.anfordern(&y).await.unwrap());
    assert_eq!(s1.id, s2.id);
    assert!(angehaengt);
    assert_eq!(s1.parametersatz, json!({"url": "https://a.example/"}));
    let fertig = a
        .planer
        .warten(s1.id, Duration::from_secs(600))
        .await
        .unwrap();
    assert_eq!(fertig.status, IntakeStatus::Fertig);
    assert_eq!(a.protokoll.anfragen().len(), 1);

    // Ohne eigenes Höchstalter gilt das der Quelle (24 h): kein neuer Abruf.
    tokio::time::sleep(Duration::from_secs(3600)).await;
    let antwort = a.planer.anfordern(&x).await.unwrap();
    assert!(
        matches!(&antwort, Antwort::FrischGenug { parametersatz, .. } if *parametersatz == json!({"url": "https://a.example/"})),
        "{antwort:?}"
    );
    // Eigenes, kürzeres Höchstalter geht vor.
    let mut z = x.clone();
    z.hoechstalter = Some(time::Duration::minutes(10));
    let neu = anfordern_und_warten(&a.planer, &z).await;
    assert_eq!(neu.status, IntakeStatus::Fertig);
    assert_eq!(a.protokoll.anfragen().len(), 2);
}

fn norm(url: &str, werkzeug: &str) -> Anforderung {
    Anforderung {
        werkzeug: werkzeug.into(),
        quelle: "norm".into(),
        parametersatz: json!({ "url": url }),
        hoechstalter: None,
    }
}

/// Quelle auf Anforderung: ein Fehlschlag steht nur im Intake, die
/// Fehlerreihe der Quelle (Ampel) bleibt leer.
#[tokio::test(start_paused = true)]
async fn auf_anforderung_fehlschlag_ohne_fehlerreihe() {
    let a = aufbau(100, 1, 1);
    a.planer
        .anmelden(Arc::new(Normalisierend(Arc::clone(&a.fake))) as Arc<dyn Abrufer>);
    a.fake.fehlschlaege.store(1, Ordering::SeqCst);
    let s = anfordern_und_warten(&a.planer, &norm("https://a.example/", "w")).await;
    assert_eq!(s.status, IntakeStatus::Fehlgeschlagen);
    assert!(s.fehler.is_some());
    assert!(a.ablage.fehler.lock().unwrap().is_empty());
}

/// Höchstens `max_offen_je_werkzeug` offene Intakes je Werkzeug; Anhängen
/// und andere Werkzeuge zählen nicht; nach dem Ende wieder frei.
#[tokio::test(start_paused = true)]
async fn obergrenze_offener_intakes_je_werkzeug() {
    let a = aufbau(100, 1, 1);
    a.planer
        .anmelden(Arc::new(Normalisierend(Arc::clone(&a.fake))) as Arc<dyn Abrufer>);
    let (s1, _) = intake(
        a.planer
            .anfordern(&norm("https://a.example/", "w"))
            .await
            .unwrap(),
    );
    intake(
        a.planer
            .anfordern(&norm("https://b.example/", "w"))
            .await
            .unwrap(),
    );
    assert!(matches!(
        a.planer.anfordern(&norm("https://c.example/", "w")).await,
        Err(IntakeFehler::ZuVieleOffen(2))
    ));
    let letzte = a.buch.anfragen().pop().unwrap();
    assert_eq!(letzte.ergebnis, AnfrageErgebnis::Abgelehnt);
    // Anhängen an einen offenen geht.
    let (s1b, angehaengt) = intake(
        a.planer
            .anfordern(&norm("https://a.example/", "w"))
            .await
            .unwrap(),
    );
    assert!(angehaengt && s1b.id == s1.id);
    // Anderes Werkzeug hat eigenes Kontingent.
    intake(
        a.planer
            .anfordern(&norm("https://c.example/", "anderes"))
            .await
            .unwrap(),
    );
    assert_eq!(a.buch.intakes().len(), 3);
    // Nach dem Ende wieder frei.
    a.planer
        .warten(s1.id, Duration::from_secs(600))
        .await
        .unwrap();
    intake(
        a.planer
            .anfordern(&norm("https://d.example/", "w"))
            .await
            .unwrap(),
    );
}

/// Ins Anfrageprotokoll kommt der Parametersatz nur in der Form, die die
/// Quelle fürs Protokoll vorgibt (erlaubt: ohne Abfrage; abgelehnt: gekürzt).
#[tokio::test(start_paused = true)]
async fn anfrageprotokoll_ohne_geheimnisse() {
    let a = aufbau(100, 1, 1);
    a.planer
        .anmelden(Arc::new(Normalisierend(Arc::clone(&a.fake))) as Arc<dyn Abrufer>);
    assert!(
        a.planer
            .anfordern(&norm("https://intern/?token=geheim", "w"))
            .await
            .is_err()
    );
    intake(
        a.planer
            .anfordern(&norm("https://a.example/x?token=geheim", "w"))
            .await
            .unwrap(),
    );
    let zeilen = a.buch.anfragen();
    assert_eq!(zeilen.len(), 2);
    assert_eq!(zeilen[0].parametersatz, json!({"url": "(gekürzt)"}));
    assert_eq!(
        zeilen[1].parametersatz,
        json!({"url": "https://a.example/x"})
    );
    // Der Intake selbst behält den vollen Satz (Schlüssel des Abrufs).
    assert_eq!(
        a.buch.intakes()[0].parametersatz,
        json!({"url": "https://a.example/x?token=geheim"})
    );
}
