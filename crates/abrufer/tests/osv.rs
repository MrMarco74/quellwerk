//! OSV-Abrufer gegen einen lokalen HTTP-Server: Änderungsliste per `Range`
//! angelesen und bei Bedarf vergrößert, Änderungen seit letztem Erfolg, MAL-
//! Schalter, Obergrenze je Lauf mit Rest im nächsten Lauf, Vollbestand in
//! Stücken, 404 eines Eintrags, Parametersätze.

mod mock;

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use abrufer::fake::RamBuch;
use abrufer::http::{Http, HttpKonfig};
use abrufer::quellen::Osv;
use abrufer::{
    AbrufFehler, Abrufer, AnbieterKonfig, Auftrag, Ausloeser, Datensatz, IntakeBuch, IntakeStand,
    IntakeStatus, Limits, Simuhr, Wiederholung, abrufen,
};
use mock::{Anfrage, Antwort, Mock};
use serde_json::{Value, json};
use time::macros::datetime;
use time::{OffsetDateTime, format_description::well_known::Rfc3339};

const EINTRAG: &[u8] = include_bytes!("../../parser/tests/fixtures/osv_eintrag.json");
const JETZT: OffsetDateTime = datetime!(2026-12-20 06:00 UTC);

const SCHNELL: Wiederholung = Wiederholung {
    versuche: 2,
    basis: Duration::from_millis(10),
    hoechstens: Duration::from_millis(100),
};

fn limits() -> Arc<Limits> {
    let mut m = HashMap::new();
    m.insert(
        "osv".to_owned(),
        AnbieterKonfig {
            anfragen: 1000,
            fenster: Duration::from_secs(1),
            // Nacheinander: die Reihenfolge der Anfragen ist prüfbar.
            parallel: 1,
        },
    );
    Arc::new(Limits::neu(8, m, AnbieterKonfig::VORSICHTIG))
}

fn osv(basis: &str) -> Osv {
    let http = Http::neu(&HttpKonfig {
        zeitlimit: Duration::from_secs(10),
        ..Default::default()
    })
    .unwrap();
    Osv::neu(
        "osv",
        "osv",
        &format!("{basis}/"),
        Arc::new(Simuhr::neu(JETZT)),
        http,
    )
    .mit_wiederholung(SCHNELL)
}

/// Eintrag `i` wurde vor `i` Stunden minus 30 Minuten geändert (die Simuhr
/// läuft mit, Grenzen sollen nicht genau auf einem Eintrag liegen); jeder
/// dritte ist MAL.
fn id(i: u64) -> String {
    if i % 3 == 2 {
        format!("MAL-2026-{i:04}")
    } else {
        format!("GHSA-{i:04}")
    }
}

fn zeit(i: u64) -> String {
    (JETZT - time::Duration::hours(i as i64) + time::Duration::minutes(30))
        .format(&Rfc3339)
        .unwrap()
}

/// Änderungsliste mit `n` Einträgen, neueste zuerst.
fn liste(n: u64) -> Vec<u8> {
    (0..n)
        .map(|i| format!("{},{}\n", zeit(i), id(i)))
        .collect::<String>()
        .into_bytes()
}

fn eintrag(name: &str) -> Vec<u8> {
    let i: u64 = name.rsplit('-').next().unwrap().parse().unwrap();
    serde_json::to_vec(&json!({
        "schema_version": "1.7.3", "id": name, "modified": zeit(i),
        "published": "2026-01-01T00:00:00Z", "affected": [],
    }))
    .unwrap()
}

/// `bytes=0-N` wie der Bucket (206, über das Ende hinaus: ganze Datei).
fn bereich(a: &Anfrage, datei: Vec<u8>) -> Antwort {
    match a.kopf.get("range") {
        Some(r) => {
            let ende: usize = r.strip_prefix("bytes=0-").unwrap().parse().unwrap();
            let teil = datei[..(ende + 1).min(datei.len())].to_vec();
            Antwort {
                status: 206,
                ..Antwort::ok(teil)
            }
        }
        None => Antwort::ok(datei),
    }
}

async fn server(n: u64) -> Mock {
    Mock::starten(move |a| {
        let pfad = a.pfad.strip_prefix("/PyPI/").unwrap_or("");
        if pfad == "modified_id.csv" {
            return bereich(a, liste(n));
        }
        match pfad.strip_suffix(".json") {
            Some("GHSA-0004") => Antwort::status(404),
            Some(name) => Antwort::ok(eintrag(name)),
            None => Antwort::status(404),
        }
    })
    .await
}

async fn alles(a: &Arc<dyn Abrufer>, p: Value) -> Result<Vec<Datensatz>, AbrufFehler> {
    let mut saetze = Vec::new();
    for l in abrufen(&limits(), a, &Auftrag { parametersatz: p }).await? {
        saetze.extend(a.zerlegen(&l)?);
    }
    Ok(saetze)
}

fn schluessel(s: &[Datensatz]) -> Vec<&str> {
    s.iter().map(|s| s.schluessel.as_str()).collect()
}

fn bereiche(m: &Mock) -> Vec<String> {
    m.anfragen()
        .iter()
        .filter(|a| a.pfad.ends_with(".csv"))
        .map(|a| a.kopf.get("range").cloned().unwrap_or_default())
        .collect()
}

async fn buch_mit_erfolg(p: &Value, abgerufen: OffsetDateTime) -> Arc<RamBuch> {
    let buch = RamBuch::neu();
    let mut stand = IntakeStand {
        id: 0,
        quelle: "osv".into(),
        parametersatz: p.clone(),
        ausloeser: Ausloeser::Planer,
        status: IntakeStatus::Wartet,
        fruehestens: None,
        angelegt_am: abgerufen,
        gestartet_am: None,
        beendet_am: None,
        abgerufen_am: None,
        fehler: None,
    };
    stand.id = buch.anlegen(&stand).await.unwrap();
    stand.status = IntakeStatus::Fertig;
    stand.beendet_am = Some(abgerufen);
    stand.abgerufen_am = Some(abgerufen);
    buch.aktualisieren(&stand).await.unwrap();
    buch
}

#[tokio::test]
async fn echter_eintrag_kodierter_pfad() {
    let m = Mock::starten(|a| {
        if a.pfad.ends_with(".csv") {
            bereich(
                a,
                b"2026-12-09T20:11:04.144213056Z,GHSA-6h9h-5c4r-fqgf\n".to_vec(),
            )
        } else {
            Antwort::ok(EINTRAG)
        }
    })
    .await;
    let a: Arc<dyn Abrufer> = Arc::new(osv(&m.basis));
    let p = json!({ "art": "geaendert", "oekosystem": "Red Hat", "tage": 30 });
    let s = alles(&a, p).await.unwrap();
    assert_eq!(schluessel(&s), ["GHSA-6h9h-5c4r-fqgf"]);
    assert_eq!(
        s[0].quellzeit,
        Some(datetime!(2026-12-09 20:11:04.144213056 UTC))
    );
    let pfade: Vec<String> = m.anfragen().iter().map(|a| a.pfad.clone()).collect();
    assert_eq!(
        pfade,
        [
            "/Red%20Hat/modified_id.csv",
            "/Red%20Hat/GHSA-6h9h-5c4r-fqgf.json"
        ]
    );
}

#[tokio::test]
async fn aenderungen_ohne_erfolg_aeltere_zuerst_ohne_mal() {
    let m = server(200).await;
    let a: Arc<dyn Abrufer> = Arc::new(osv(&m.basis));
    // Ohne Erfolg 1 Tag zurück: Einträge 0..=24 (vor 0..24 h), ohne MAL, ohne
    // den verschwundenen GHSA-0004.
    let s = alles(
        &a,
        json!({ "art": "geaendert", "oekosystem": "PyPI", "tage": 1 }),
    )
    .await
    .unwrap();
    let erwartet: Vec<String> = (0..=24)
        .rev()
        .filter(|i| i % 3 != 2 && *i != 4)
        .map(id)
        .collect();
    assert_eq!(schluessel(&s), erwartet);
    // Der erste Ausschnitt (32 KiB) reicht.
    assert_eq!(bereiche(&m), ["bytes=0-32767"]);
}

#[tokio::test]
async fn ausschnitt_waechst_bis_zum_beginn() {
    let m = server(200).await;
    // Gut 32 Bytes je Zeile: 100 Bytes sind 3 Zeilen, 800 gut 20, 6400 knapp 200.
    let a: Arc<dyn Abrufer> = Arc::new(osv(&m.basis).mit_ausschnitt(100));
    let s = alles(
        &a,
        json!({ "art": "geaendert", "oekosystem": "PyPI", "tage": 2, "mal": true }),
    )
    .await
    .unwrap();
    // 0..=48 mit MAL, ohne 404.
    assert_eq!(s.len(), 48);
    assert_eq!(s[0].schluessel, id(48));
    assert_eq!(bereiche(&m), ["bytes=0-99", "bytes=0-799", "bytes=0-6399"]);
    // Datei kleiner als der Ausschnitt: ganz gelesen, auch bei tage = 30.
    let m = server(20).await;
    let a: Arc<dyn Abrufer> = Arc::new(osv(&m.basis).mit_ausschnitt(100));
    let s = alles(
        &a,
        json!({ "art": "geaendert", "oekosystem": "PyPI", "tage": 30, "mal": true }),
    )
    .await
    .unwrap();
    assert_eq!(s.len(), 19);
    assert_eq!(bereiche(&m), ["bytes=0-99", "bytes=0-799"]);
}

#[tokio::test]
async fn seit_letztem_erfolg_mit_ueberlappung() {
    let m = server(200).await;
    let p = json!({ "art": "geaendert", "oekosystem": "PyPI", "ueberlappung_s": 3600 });
    // Letzter Erfolg vor 5 h, minus 1 h: Einträge 0..=6.
    let buch = buch_mit_erfolg(&p, JETZT - time::Duration::hours(5)).await;
    let a: Arc<dyn Abrufer> = Arc::new(osv(&m.basis).mit_buch(buch));
    let s = alles(&a, p).await.unwrap();
    assert_eq!(
        schluessel(&s),
        ["GHSA-0006", "GHSA-0003", "GHSA-0001", "GHSA-0000"]
    );
}

#[tokio::test]
async fn obergrenze_rest_im_naechsten_lauf() {
    let m = server(200).await;
    let p = json!({ "art": "geaendert", "oekosystem": "PyPI", "tage": 1, "max": 5 });
    let a: Arc<dyn Abrufer> = Arc::new(osv(&m.basis));
    // Offen ohne MAL, älteste zuerst: 24 22 21 19 18 | 16 15 …
    let s1 = alles(&a, p.clone()).await.unwrap();
    assert_eq!(
        schluessel(&s1),
        [
            "GHSA-0024",
            "GHSA-0022",
            "GHSA-0021",
            "GHSA-0019",
            "GHSA-0018"
        ]
    );
    // Ohne Buch gilt wieder "1 Tag zurück" (älter als der gemerkte Rest bei
    // Eintrag 18): dieselben fünf. Mit Buch beginnt der Lauf beim Rest (siehe
    // rueckstand_reicht_ueber_den_rueckblick_hinaus).
    let s2 = alles(&a, p.clone()).await.unwrap();
    assert_eq!(
        schluessel(&s2),
        [
            "GHSA-0024",
            "GHSA-0022",
            "GHSA-0021",
            "GHSA-0019",
            "GHSA-0018"
        ]
    );
    // Ohne Obergrenze: alle 16 (17 ohne MAL, einer 404).
    let p2 = json!({ "art": "geaendert", "oekosystem": "PyPI", "tage": 1, "max": 100 });
    let s3 = alles(&a, p2.clone()).await.unwrap();
    assert_eq!(s3.len(), 16);
    // Danach (kein Rückstand mehr) wieder nur das normale Fenster.
    let s4 = alles(&a, p2).await.unwrap();
    assert_eq!(s4.len(), 16);
}

#[tokio::test]
async fn rueckstand_reicht_ueber_den_rueckblick_hinaus() {
    let m = server(200).await;
    let a: Arc<dyn Abrufer> = Arc::new(osv(&m.basis));
    // Lauf 1: 3 Tage zurück, max 5 → bis Eintrag 66.
    let p = json!({ "art": "geaendert", "oekosystem": "PyPI", "tage": 3, "max": 5 });
    let s1 = alles(&a, p).await.unwrap();
    assert_eq!(s1[0].schluessel, "GHSA-0072");
    assert_eq!(s1[4].schluessel, "GHSA-0066");
    // Lauf 2 mit nur einem Tag Rückblick beginnt trotzdem bei Eintrag 66.
    let p = json!({ "art": "geaendert", "oekosystem": "PyPI", "tage": 1, "max": 100 });
    let s2 = alles(&a, p).await.unwrap();
    assert_eq!(s2[0].schluessel, "GHSA-0066");
    assert!(schluessel(&s2).contains(&"GHSA-0000"));
}

#[tokio::test]
async fn vollbestand_in_stuecken_nach_id() {
    let m = server(30).await;
    let a: Arc<dyn Abrufer> = Arc::new(osv(&m.basis));
    // Ohne MAL 20 IDs (GHSA-0000, -0001, -0003, …), nach Namen sortiert.
    let s1 = alles(
        &a,
        json!({ "art": "voll", "oekosystem": "PyPI", "start": 0, "anzahl": 8 }),
    )
    .await
    .unwrap();
    // GHSA-0004 ist verschwunden (404, kein Satz).
    assert_eq!(
        schluessel(&s1),
        [
            "GHSA-0000",
            "GHSA-0001",
            "GHSA-0003",
            "GHSA-0006",
            "GHSA-0007",
            "GHSA-0009",
            "GHSA-0010"
        ]
    );
    // Die Liste wird ganz und ohne Range gelesen.
    assert_eq!(bereiche(&m), [""]);
    let s3 = alles(
        &a,
        json!({ "art": "voll", "oekosystem": "PyPI", "start": 16, "anzahl": 8 }),
    )
    .await
    .unwrap();
    assert_eq!(
        schluessel(&s3),
        ["GHSA-0024", "GHSA-0025", "GHSA-0027", "GHSA-0028"]
    );
    // Jenseits des Bestands: nur die Liste.
    let s = alles(
        &a,
        json!({ "art": "voll", "oekosystem": "PyPI", "start": 100 }),
    )
    .await
    .unwrap();
    assert!(s.is_empty());
    // Mit MAL: 30 IDs, MAL-… sortiert nach GHSA-….
    let s = alles(
        &a,
        json!({ "art": "voll", "oekosystem": "PyPI", "start": 19, "anzahl": 2, "mal": true }),
    )
    .await
    .unwrap();
    assert_eq!(schluessel(&s), ["GHSA-0028", "MAL-2026-0002"]);
}

#[tokio::test]
async fn falsche_parametersaetze() {
    let m = server(10).await;
    let a: Arc<dyn Abrufer> = Arc::new(osv(&m.basis));
    for p in [
        json!({}),
        json!({ "art": "geaendert" }),
        json!({ "art": "geaendert", "oekosystem": "" }),
        json!({ "art": "geaendert", "oekosystem": "../x" }),
        json!({ "art": "geaendert", "oekosystem": ".." }),
        json!({ "art": "geaendert", "oekosystem": "PyPI", "max": 0 }),
        json!({ "art": "geaendert", "oekosystem": "PyPI", "mal": "ja" }),
        json!({ "art": "geaendert", "oekosystem": "PyPI", "start": 0 }),
        json!({ "art": "voll", "oekosystem": "PyPI", "anzahl": 10001 }),
        json!({ "art": "voll", "oekosystem": "PyPI", "tage": 1 }),
        json!({ "art": "alles", "oekosystem": "PyPI" }),
    ] {
        let e = a
            .seiten(&Auftrag {
                parametersatz: p.clone(),
            })
            .await;
        assert!(matches!(e, Err(AbrufFehler::Parametersatz(_))), "{p}");
    }
    assert!(m.anfragen().is_empty());
}
