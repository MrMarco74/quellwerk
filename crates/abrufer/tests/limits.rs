//! Limits mit Fake-Abrufer und angehaltener Tokio-Uhr (keine Datenbank).
//!
//! Die Tests prüfen nicht nur "höchstens", sondern auch, dass die Grenze
//! tatsächlich erreicht wird; sonst würde eine fehlende Grenze nicht auffallen.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use abrufer::fake::{FakeAbrufer, Protokoll};
use abrufer::{AbrufFehler, Abrufer, AnbieterKonfig, Auftrag, Limits, abrufen};
use tokio::time::Instant;

fn konfig(anfragen: u32, fenster_s: u64, parallel: usize) -> AnbieterKonfig {
    AnbieterKonfig {
        anfragen,
        fenster: Duration::from_secs(fenster_s),
        parallel,
    }
}

fn limits(max_abrufe: usize, anbieter: &[(&str, AnbieterKonfig)]) -> Arc<Limits> {
    let karte: HashMap<_, _> = anbieter.iter().map(|(n, k)| (n.to_string(), *k)).collect();
    Arc::new(Limits::neu(max_abrufe, karte, AnbieterKonfig::VORSICHTIG))
}

fn fake(quelle: &str, anbieter: &str, seiten: usize, p: &Arc<Protokoll>) -> Arc<dyn Abrufer> {
    Arc::new(FakeAbrufer::neu(quelle, anbieter, seiten, p))
}

/// Zwei Quellen desselben Anbieters überschreiten das gemeinsame Limit nie.
#[tokio::test(start_paused = true)]
async fn zwei_quellen_eines_anbieters_teilen_das_limit() {
    let p = Protokoll::neu();
    let l = limits(64, &[("nvd", konfig(5, 10, 64))]);
    let a = fake("nvd_cve", "nvd", 20, &p);
    let b = fake("nvd_cpe", "nvd", 20, &p);
    let auftrag = Auftrag::default();

    let start = Instant::now();
    let (ra, rb) = tokio::join!(abrufen(&l, &a, &auftrag), abrufen(&l, &b, &auftrag));
    assert_eq!(ra.unwrap().len(), 20);
    assert_eq!(rb.unwrap().len(), 20);

    let anfragen = p.anfragen();
    assert_eq!(anfragen.len(), 40);
    // Gemeinsames Limit: in keinem 10-s-Fenster mehr als 5 Anfragen an "nvd".
    let max = p.max_im_fenster("nvd", Duration::from_secs(10));
    assert_eq!(max, 5, "Limit je Anbieter verletzt oder nie erreicht");
    // 40 Anfragen bei 5 je 10 s: die letzte startet frühestens nach 70 s.
    let letzte = anfragen.iter().map(|a| a.start).max().unwrap();
    assert!(letzte - start >= Duration::from_secs(70));
    // Beide Quellen kamen zum Zug.
    for q in ["nvd_cve", "nvd_cpe"] {
        assert_eq!(anfragen.iter().filter(|a| a.quelle == q).count(), 20);
    }
}

/// Verschiedene Anbieter bremsen sich nicht gegenseitig.
#[tokio::test(start_paused = true)]
async fn verschiedene_anbieter_sind_unabhaengig() {
    let p = Protokoll::neu();
    let l = limits(64, &[("a", konfig(1, 60, 1)), ("b", konfig(10, 1, 10))]);
    let langsam = fake("q_a", "a", 2, &p);
    let schnell = fake("q_b", "b", 10, &p);
    let auftrag = Auftrag::default();
    let start = Instant::now();
    let (_, rb) = tokio::join!(abrufen(&l, &langsam, &auftrag), async {
        let r = abrufen(&l, &schnell, &auftrag).await;
        (r, start.elapsed())
    });
    let (rb, dauer) = rb;
    assert_eq!(rb.unwrap().len(), 10);
    assert!(
        dauer <= Duration::from_secs(2),
        "Anbieter b wurde gebremst: {dauer:?}"
    );
}

/// Die globale Obergrenze gleichzeitiger Abrufe hält über alle Anbieter.
#[tokio::test(start_paused = true)]
async fn globale_obergrenze_haelt() {
    let p = Protokoll::neu();
    let anbieter: Vec<(String, AnbieterKonfig)> = (0..6)
        .map(|i| (format!("anb{i}"), konfig(1000, 1, 100)))
        .collect();
    let karte: Vec<(&str, AnbieterKonfig)> =
        anbieter.iter().map(|(n, k)| (n.as_str(), *k)).collect();
    let l = limits(4, &karte);
    let auftrag = Auftrag::default();

    let abrufer: Vec<_> = (0..6)
        .map(|i| fake(&format!("q{i}"), &format!("anb{i}"), 5, &p))
        .collect();
    let mut set = tokio::task::JoinSet::new();
    for a in abrufer {
        let l = Arc::clone(&l);
        let auftrag = auftrag.clone();
        set.spawn(async move { abrufen(&l, &a, &auftrag).await });
    }
    while let Some(r) = set.join_next().await {
        assert_eq!(r.unwrap().unwrap().len(), 5);
    }
    assert_eq!(p.anfragen().len(), 30);
    assert_eq!(
        p.spitze(),
        4,
        "globale Obergrenze verletzt oder nie erreicht"
    );
}

/// Seiten einer Quelle laufen parallel bis zum Anbieterlimit.
#[tokio::test(start_paused = true)]
async fn seiten_parallel_bis_anbieterlimit() {
    let p = Protokoll::neu();
    let l = limits(32, &[("nvd", konfig(10, 30, 10))]);
    let a = fake("nvd_cve", "nvd", 10, &p);
    let start = Instant::now();
    let r = abrufen(&l, &a, &Auftrag::default()).await.unwrap();
    assert_eq!(r.len(), 10);
    // Reihenfolge der Lieferungen = Seitenreihenfolge.
    assert_eq!(r[3].url, "fake://nvd_cve/3");
    assert_eq!(p.spitze(), 10);
    assert!(start.elapsed() <= Duration::from_secs(1));
}

/// Ein Seitenfehler bricht den Abruf ab.
#[tokio::test(start_paused = true)]
async fn seitenfehler_bricht_abruf_ab() {
    let p = Protokoll::neu();
    let l = limits(4, &[("x", konfig(10, 1, 2))]);
    let f = FakeAbrufer::neu("q", "x", 6, &p);
    f.fehlschlaege.store(1, std::sync::atomic::Ordering::SeqCst);
    let a: Arc<dyn Abrufer> = Arc::new(f);
    let e = abrufen(&l, &a, &Auftrag::default()).await.unwrap_err();
    assert!(matches!(e, AbrufFehler::Abruf { .. }));
}

/// Ein 429 mit `Retry-After` hält den ganzen Anbieter zurück, nicht nur die
/// betroffene Seite: keine andere Seite startet vor Ablauf der Wartezeit.
#[tokio::test(start_paused = true)]
async fn drosselung_pausiert_den_ganzen_anbieter() {
    let p = Protokoll::neu();
    let l = limits(4, &[("x", konfig(1, 1, 1))]);
    let f = FakeAbrufer::neu("q", "x", 4, &p);
    f.drosseln.store(1, std::sync::atomic::Ordering::SeqCst);
    let a: Arc<dyn Abrufer> = Arc::new(f);
    let start = Instant::now();
    let r = abrufen(&l, &a, &Auftrag::default()).await.unwrap();
    assert_eq!(r.len(), 4);
    let anfragen = p.anfragen();
    // 4 Seiten + 1 Wiederholung
    assert_eq!(anfragen.len(), 5);
    // Erste Anfrage bei 0 s, Antwort 429 bei 1 s, Pause 30 s: danach nichts
    // vor 31 s (ohne Pause liefe die nächste Seite schon bei 1 s).
    for a in &anfragen[1..] {
        assert!(
            a.start - start >= Duration::from_secs(31),
            "Anfrage nach {:?} trotz Pause",
            a.start - start
        );
    }
}

/// Eine Pause wird verlängert, nie verkürzt, und gilt auch für `fruehestens`.
#[tokio::test(start_paused = true)]
async fn pause_wird_nur_verlaengert() {
    let l = limits(4, &[("x", konfig(5, 1, 1))]);
    let a = l.anbieter("x");
    let t0 = Instant::now();
    a.pausieren(t0, Duration::from_secs(30));
    a.pausieren(t0, Duration::from_secs(10));
    assert_eq!(a.naechster_slot(t0), t0 + Duration::from_secs(30));
    assert_eq!(
        a.naechster_slot(t0 + Duration::from_secs(31)),
        t0 + Duration::from_secs(31)
    );
}

/// `fruehestens` nennt den Zeitpunkt, ab dem der Anbieter wieder frei ist.
#[tokio::test(start_paused = true)]
async fn fruehestens_nach_verbrauchtem_limit() {
    let p = Protokoll::neu();
    let l = limits(4, &[("rlive", konfig(1, 1800, 1))]);
    let a = fake("ransomware_live", "rlive", 1, &p);
    let start = Instant::now();
    assert_eq!(l.fruehestens("rlive", 0), start);
    abrufen(&l, &a, &Auftrag::default()).await.unwrap();
    assert_eq!(l.fruehestens("rlive", 0), start + Duration::from_secs(1800));
}
