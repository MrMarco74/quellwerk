//! Scheduler mit Fake-Abrufer, Ablage im RAM und angehaltener Tokio-Uhr.

use std::collections::HashMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use abrufer::fake::{FakeAbrufer, Protokoll, RamBuch};
use abrufer::{
    Ablage, AblageFehler, Abrufer, AnbieterKonfig, Lieferung, Limits, Planeintrag, Planer,
    PlanerKonfig, Simuhr, Zukunft,
};
use serde_json::{Value, json};
use time::OffsetDateTime;
use tokio::sync::watch;

/// 2026-12-14 06:00 UTC.
fn basis() -> OffsetDateTime {
    OffsetDateTime::from_unix_timestamp(1_797_228_000).unwrap()
}

#[derive(Default)]
struct RamAblage {
    /// Aktueller Stand je Schlüssel (letzter guter Abruf).
    saetze: Mutex<HashMap<String, Value>>,
    erfolge: Mutex<Vec<(String, OffsetDateTime)>>,
    fehler: Mutex<Vec<(String, OffsetDateTime)>>,
    letzter_erfolg: Mutex<Option<OffsetDateTime>>,
    schreibdauer: Duration,
    schreibend: AtomicUsize,
    schreib_spitze: AtomicUsize,
}

impl Ablage for RamAblage {
    fn letzter_erfolg<'a>(
        &'a self,
        _quelle: &'a str,
    ) -> Zukunft<'a, Result<Option<OffsetDateTime>, AblageFehler>> {
        Box::pin(async move { Ok(*self.letzter_erfolg.lock().unwrap()) })
    }

    fn speichern<'a>(
        &'a self,
        abrufer: &'a dyn Abrufer,
        _zeit: OffsetDateTime,
        lieferungen: Vec<Lieferung>,
    ) -> Zukunft<'a, Result<(), AblageFehler>> {
        Box::pin(async move {
            let n = self.schreibend.fetch_add(1, Ordering::SeqCst) + 1;
            self.schreib_spitze.fetch_max(n, Ordering::SeqCst);
            tokio::time::sleep(self.schreibdauer).await;
            self.schreibend.fetch_sub(1, Ordering::SeqCst);
            let mut saetze = self.saetze.lock().unwrap();
            for l in &lieferungen {
                for d in abrufer.zerlegen(l)? {
                    saetze.insert(d.schluessel, d.inhalt);
                }
            }
            Ok(())
        })
    }

    fn erfolg<'a>(
        &'a self,
        quelle: &'a str,
        zeit: OffsetDateTime,
    ) -> Zukunft<'a, Result<(), AblageFehler>> {
        Box::pin(async move {
            self.erfolge.lock().unwrap().push((quelle.to_owned(), zeit));
            Ok(())
        })
    }

    fn fehler<'a>(
        &'a self,
        quelle: &'a str,
        zeit: OffsetDateTime,
        _text: String,
    ) -> Zukunft<'a, Result<(), AblageFehler>> {
        Box::pin(async move {
            self.fehler.lock().unwrap().push((quelle.to_owned(), zeit));
            Ok(())
        })
    }
}

fn limits() -> Arc<Limits> {
    Arc::new(Limits::neu(
        16,
        HashMap::new(),
        AnbieterKonfig {
            anfragen: 100,
            fenster: Duration::from_secs(1),
            parallel: 8,
        },
    ))
}

fn planer(ablage: &Arc<RamAblage>, max_schreiben: usize) -> Arc<Planer> {
    Planer::neu(
        limits(),
        Arc::clone(ablage) as Arc<dyn Ablage>,
        RamBuch::neu(),
        Arc::new(Simuhr::neu(basis())),
        PlanerKonfig {
            rueckoff_start: Duration::from_secs(60),
            max_schreiben,
        },
    )
}

fn eintrag(abrufer: &Arc<FakeAbrufer>, takt_s: u64) -> Planeintrag {
    Planeintrag {
        abrufer: Arc::clone(abrufer) as Arc<dyn Abrufer>,
        takt: Duration::from_secs(takt_s),
        uhrzeiten: Vec::new(),
        parametersatz: json!({}),
    }
}

fn sekunden(t: OffsetDateTime) -> i64 {
    (t - basis()).whole_seconds()
}

/// Takt je Quelle; nach Fehlern Rückoff, der letzte gute Stand bleibt.
#[tokio::test(start_paused = true)]
async fn takt_rueckoff_und_letzter_stand_bleibt() {
    let p = Protokoll::neu();
    let ablage = Arc::new(RamAblage::default());
    let pl = planer(&ablage, 2);
    let fake = Arc::new(FakeAbrufer::neu("q", "anb", 1, &p));
    let (stopp_tx, stopp) = watch::channel(false);
    let mut set = pl.starten(vec![eintrag(&fake, 3600)], stopp);

    // Erster Lauf sofort (kein letzter Erfolg), Abruf dauert 1 s.
    tokio::time::sleep(Duration::from_secs(10)).await;
    assert_eq!(ablage.saetze.lock().unwrap().get("q-0"), Some(&json!("0")));

    // Ab jetzt schlagen drei Abrufe fehl.
    fake.fehlschlaege.store(3, Ordering::SeqCst);
    fake.runde.store(1, Ordering::SeqCst);
    // Lauf 2 bei t=3600, Fehler -> Rückoff 60 s, 120 s, 240 s.
    tokio::time::sleep(Duration::from_secs(3600 + 60 + 120 + 240 + 20)).await;

    let fehler: Vec<i64> = ablage
        .fehler
        .lock()
        .unwrap()
        .iter()
        .map(|f| sekunden(f.1))
        .collect();
    assert_eq!(fehler, vec![3601, 3662, 3783]);
    // Erfolg nach dem dritten Fehler; vorher galt durchgehend der alte Stand.
    let erfolge: Vec<i64> = ablage
        .erfolge
        .lock()
        .unwrap()
        .iter()
        .map(|e| sekunden(e.1))
        .collect();
    assert_eq!(erfolge, vec![0, 4023]);
    assert_eq!(ablage.saetze.lock().unwrap().get("q-0"), Some(&json!("1")));

    stopp_tx.send(true).unwrap();
    while set.join_next().await.is_some() {}
}

/// Letzter Stand bleibt bei Ausfall: Fehler schreibt nichts.
#[tokio::test(start_paused = true)]
async fn fehler_schreibt_nichts() {
    let p = Protokoll::neu();
    let ablage = Arc::new(RamAblage::default());
    let pl = planer(&ablage, 1);
    let fake: Arc<dyn Abrufer> = {
        let f = FakeAbrufer::neu("q", "anb", 2, &p);
        f.fehlschlaege.store(1, Ordering::SeqCst);
        Arc::new(f)
    };
    let r = pl.lauf(&fake, &abrufer::Auftrag::default()).await;
    assert!(r.is_err());
    assert!(ablage.saetze.lock().unwrap().is_empty());
}

/// Nach Neustart richtet sich der erste Lauf nach dem letzten Erfolg.
#[tokio::test(start_paused = true)]
async fn neustart_wartet_bis_takt_seit_letztem_erfolg() {
    let p = Protokoll::neu();
    let ablage = Arc::new(RamAblage::default());
    *ablage.letzter_erfolg.lock().unwrap() = Some(basis() - Duration::from_secs(1000));
    let pl = planer(&ablage, 1);
    let fake = Arc::new(FakeAbrufer::neu("q", "anb", 1, &p));
    let (stopp_tx, stopp) = watch::channel(false);
    let mut set = pl.starten(vec![eintrag(&fake, 3600)], stopp);
    tokio::time::sleep(Duration::from_secs(2590)).await;
    assert!(p.anfragen().is_empty());
    tokio::time::sleep(Duration::from_secs(20)).await;
    assert_eq!(p.anfragen().len(), 1);
    stopp_tx.send(true).unwrap();
    while set.join_next().await.is_some() {}
}

/// Die globale Obergrenze gleichzeitiger Schreibvorgänge hält.
#[tokio::test(start_paused = true)]
async fn schreib_obergrenze_haelt() {
    let p = Protokoll::neu();
    let ablage = Arc::new(RamAblage {
        schreibdauer: Duration::from_secs(5),
        ..Default::default()
    });
    let pl = planer(&ablage, 2);
    let eintraege: Vec<_> = (0..6)
        .map(|i| {
            eintrag(
                &Arc::new(FakeAbrufer::neu(&format!("q{i}"), &format!("a{i}"), 1, &p)),
                3600,
            )
        })
        .collect();
    let (stopp_tx, stopp) = watch::channel(false);
    let mut set = pl.starten(eintraege, stopp);
    tokio::time::sleep(Duration::from_secs(60)).await;
    assert_eq!(ablage.erfolge.lock().unwrap().len(), 6);
    assert_eq!(ablage.schreib_spitze.load(Ordering::SeqCst), 2);
    stopp_tx.send(true).unwrap();
    while set.join_next().await.is_some() {}
}

fn eintrag_mit_uhrzeit(abrufer: &Arc<FakeAbrufer>, takt_s: u64, uhrzeit: &str) -> Planeintrag {
    Planeintrag {
        uhrzeiten: vec![abrufer::uhrzeit_lesen(uhrzeit).unwrap()],
        ..eintrag(abrufer, takt_s)
    }
}

/// Feste Uhrzeit zusätzlich zum Takt: Lauf um 07:00 trotz 24-h-Takt; scheitert
/// er, greift der Rückoff (kein Dauerfeuer auf die verstrichene Uhrzeit).
#[tokio::test(start_paused = true)]
async fn feste_uhrzeit_zusaetzlich_zum_takt_mit_rueckoff() {
    let p = Protokoll::neu();
    let ablage = Arc::new(RamAblage::default());
    let pl = planer(&ablage, 1);
    let fake = Arc::new(FakeAbrufer::neu("q", "anb", 1, &p));
    let (stopp_tx, stopp) = watch::channel(false);
    // basis = 06:00 UTC; erster Lauf sofort, dann 07:00 (t = 3600).
    let mut set = pl.starten(vec![eintrag_mit_uhrzeit(&fake, 86_400, "07:00")], stopp);
    tokio::time::sleep(Duration::from_secs(10)).await;
    fake.fehlschlaege.store(2, Ordering::SeqCst);
    // 07:00 scheitert, Rückoff 60 s, 120 s, dann Erfolg; danach bis zum
    // nächsten Tag Ruhe.
    tokio::time::sleep(Duration::from_secs(7 * 3600)).await;

    let fehler: Vec<i64> = ablage
        .fehler
        .lock()
        .unwrap()
        .iter()
        .map(|f| sekunden(f.1))
        .collect();
    assert_eq!(fehler, vec![3601, 3662]);
    let erfolge: Vec<i64> = ablage
        .erfolge
        .lock()
        .unwrap()
        .iter()
        .map(|e| sekunden(e.1))
        .collect();
    assert_eq!(erfolge, vec![0, 3782]);

    stopp_tx.send(true).unwrap();
    while set.join_next().await.is_some() {}
}

/// Nach Neustart: ist seit dem letzten Erfolg eine feste Uhrzeit verstrichen,
/// läuft die Quelle sofort, auch wenn der Takt noch nicht um ist.
#[tokio::test(start_paused = true)]
async fn neustart_nach_verstrichener_uhrzeit_laeuft_sofort() {
    let p = Protokoll::neu();
    let ablage = Arc::new(RamAblage::default());
    // letzter Erfolg 04:00, Uhrzeit 05:00, jetzt 06:00.
    *ablage.letzter_erfolg.lock().unwrap() = Some(basis() - Duration::from_secs(7200));
    let pl = planer(&ablage, 1);
    let fake = Arc::new(FakeAbrufer::neu("q", "anb", 1, &p));
    let (stopp_tx, stopp) = watch::channel(false);
    let mut set = pl.starten(vec![eintrag_mit_uhrzeit(&fake, 86_400, "05:00")], stopp);
    tokio::time::sleep(Duration::from_secs(5)).await;
    assert_eq!(p.anfragen().len(), 1);
    // Uhrzeit noch nicht erreicht (07:00): wartet.
    stopp_tx.send(true).unwrap();
    while set.join_next().await.is_some() {}

    let p = Protokoll::neu();
    let ablage = Arc::new(RamAblage::default());
    *ablage.letzter_erfolg.lock().unwrap() = Some(basis() - Duration::from_secs(7200));
    let pl = planer(&ablage, 1);
    let fake = Arc::new(FakeAbrufer::neu("q", "anb", 1, &p));
    let (stopp_tx, stopp) = watch::channel(false);
    let mut set = pl.starten(vec![eintrag_mit_uhrzeit(&fake, 86_400, "07:00")], stopp);
    tokio::time::sleep(Duration::from_secs(3590)).await;
    assert!(p.anfragen().is_empty());
    tokio::time::sleep(Duration::from_secs(20)).await;
    assert_eq!(p.anfragen().len(), 1);
    stopp_tx.send(true).unwrap();
    while set.join_next().await.is_some() {}
}
