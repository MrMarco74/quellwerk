//! EUVD-Abrufer gegen einen lokalen HTTP-Server: Änderungen seit dem letzten
//! Erfolg (Datum minus Reserve, Kappungen), Vollbestand in Stücken, Liste der
//! ausgenutzten Lücken komplett und mit Schutz gegen wirkungslosen Filter.

mod mock;

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use abrufer::fake::RamBuch;
use abrufer::http::{Http, HttpKonfig};
use abrufer::quellen::{Euvd, EuvdAusgenutzt};
use abrufer::{
    AbrufFehler, Abrufer, AnbieterKonfig, Auftrag, Ausloeser, Datensatz, IntakeBuch, IntakeStand,
    IntakeStatus, Limits, Simuhr, Wiederholung, abrufen,
};
use mock::{Antwort, Mock};
use serde_json::{Value, json};
use time::macros::datetime;

const SEITE: &[u8] = include_bytes!("../../parser/tests/fixtures/euvd_seite.json");
const AUSGENUTZT: &[u8] = include_bytes!("../../parser/tests/fixtures/euvd_ausgenutzt.json");

const SCHNELL: Wiederholung = Wiederholung {
    versuche: 2,
    basis: Duration::from_millis(10),
    hoechstens: Duration::from_millis(100),
};

fn limits() -> Arc<Limits> {
    let mut m = HashMap::new();
    m.insert(
        "enisa".to_owned(),
        AnbieterKonfig {
            anfragen: 1000,
            fenster: Duration::from_secs(1),
            parallel: 2,
        },
    );
    Arc::new(Limits::neu(8, m, AnbieterKonfig::VORSICHTIG))
}

fn http() -> Http {
    Http::neu(&HttpKonfig {
        zeitlimit: Duration::from_secs(10),
        ..Default::default()
    })
    .unwrap()
}

fn euvd(m: &Mock, buch: Option<Arc<RamBuch>>) -> Arc<dyn Abrufer> {
    let a = Euvd::neu(
        "euvd",
        "enisa",
        &format!("{}/api/search", m.basis),
        Arc::new(Simuhr::neu(datetime!(2026-12-20 06:00 UTC))),
        http(),
    )
    .mit_wiederholung(SCHNELL);
    Arc::new(match buch {
        Some(b) => a.mit_buch(b),
        None => a,
    })
}

fn ausgenutzt(m: &Mock) -> Arc<dyn Abrufer> {
    Arc::new(
        EuvdAusgenutzt::neu(
            "euvd_exploited",
            "enisa",
            &format!("{}/api/search", m.basis),
            http(),
        )
        .mit_wiederholung(SCHNELL),
    )
}

/// Bestand von `gesamt` Einträgen, neueste Änderung zuerst. Wie die echte API:
/// `size` über 100 wird gekappt, unbekannte Parameter werden ignoriert.
fn server(gesamt: u64) -> impl Fn(&mock::Anfrage) -> Antwort {
    move |a| {
        let size: u64 = a.param("size").unwrap().parse::<u64>().unwrap().min(100);
        let seite: u64 = a.param("page").unwrap().parse().unwrap();
        let mit_ausgenutzt = a.param("exploited") == Some("true");
        let items: Vec<Value> = (seite * size..((seite + 1) * size).min(gesamt))
            .map(|i| {
                let mut e = json!({
                    "id": format!("EUVD-2026-{}", gesamt - i),
                    "aliases": format!("CVE-2026-{}\n", 1000 + gesamt - i),
                    "dateUpdated": "Dec 19, 2026, 3:04:05 PM",
                });
                if mit_ausgenutzt {
                    e["exploitedSince"] = json!("Dec 2, 2026, 12:00:00 AM");
                }
                e
            })
            .collect();
        Antwort::ok(serde_json::to_vec(&json!({ "items": items, "total": gesamt })).unwrap())
    }
}

async fn alles(a: &Arc<dyn Abrufer>, p: Value) -> Result<Vec<Datensatz>, AbrufFehler> {
    let mut saetze = Vec::new();
    for l in abrufen(&limits(), a, &Auftrag { parametersatz: p }).await? {
        saetze.extend(a.zerlegen(&l)?);
    }
    Ok(saetze)
}

/// (Seite, fromUpdatedDate) aller Anfragen, sortiert; prüft `size=100`.
fn seiten(m: &Mock) -> Vec<(u64, Option<String>)> {
    let mut v: Vec<(u64, Option<String>)> = m
        .anfragen()
        .iter()
        .map(|a| {
            assert_eq!(a.param("size"), Some("100"));
            (
                a.param("page").unwrap().parse().unwrap(),
                a.param("fromUpdatedDate").map(str::to_owned),
            )
        })
        .collect();
    v.sort();
    v
}

async fn buch_mit_erfolg(p: &Value, abgerufen: time::OffsetDateTime) -> Arc<RamBuch> {
    let buch = RamBuch::neu();
    let mut stand = IntakeStand {
        id: 0,
        quelle: "euvd".into(),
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

fn ab(tag: &str) -> Option<String> {
    Some(tag.to_owned())
}

#[tokio::test]
async fn geaendert_ohne_buch_und_seit_letztem_erfolg() {
    // Ohne Buch: 2 Tage zurück → 18.12.
    let m = Mock::starten(server(250)).await;
    let saetze = alles(&euvd(&m, None), json!({ "art": "geaendert" }))
        .await
        .unwrap();
    assert_eq!(
        seiten(&m),
        [
            (0, ab("2026-12-18")),
            (1, ab("2026-12-18")),
            (2, ab("2026-12-18"))
        ]
    );
    assert_eq!(saetze.len(), 250);
    assert_eq!(saetze[0].schluessel, "EUVD-2026-250");
    assert_eq!(
        saetze[0].quellzeit,
        Some(datetime!(2026-12-19 15:04:05 UTC))
    );
    assert_eq!(saetze[0].inhalt["cves"], json!(["CVE-2026-1250"]));

    // Letzter Erfolg 20.12. 00:30, Überlappung 1 h → 19.12. 23:30 → 19.12.
    let p = json!({ "art": "geaendert", "tage": 2, "ueberlappung_s": 3600 });
    let buch = buch_mit_erfolg(&p, datetime!(2026-12-20 00:30 UTC)).await;
    let m = Mock::starten(server(30)).await;
    alles(&euvd(&m, Some(buch)), p.clone()).await.unwrap();
    assert_eq!(seiten(&m), [(0, ab("2026-12-19"))]);

    // Erfolg 20.12. 03:00 → 20.12.
    let buch = buch_mit_erfolg(&p, datetime!(2026-12-20 03:00 UTC)).await;
    let m = Mock::starten(server(30)).await;
    alles(&euvd(&m, Some(buch)), p).await.unwrap();
    assert_eq!(seiten(&m), [(0, ab("2026-12-20"))]);
}

#[tokio::test]
async fn geaendert_kappt_rueckblick_und_treffer() {
    // Letzter Erfolg vor 40 Tagen: gekappt auf 14 Tage → 6.12.
    let p = json!({ "art": "geaendert" });
    let buch = buch_mit_erfolg(&p, datetime!(2026-11-10 00:00 UTC)).await;
    let m = Mock::starten(server(5)).await;
    alles(&euvd(&m, Some(buch)), p).await.unwrap();
    assert_eq!(seiten(&m), [(0, ab("2026-12-06"))]);

    // Mehr als 60 Seiten Treffer: nur die neuesten 60 Seiten.
    let m = Mock::starten(server(12_345)).await;
    let saetze = alles(&euvd(&m, None), json!({ "art": "geaendert" }))
        .await
        .unwrap();
    assert_eq!(m.anfragen().len(), 60);
    assert_eq!(saetze.len(), 6000);
    assert_eq!(saetze[0].schluessel, "EUVD-2026-12345");
}

#[tokio::test]
async fn zeitraum_zum_nachholen() {
    let m = Mock::starten(server(150)).await;
    let p = json!({ "art": "zeitraum", "von": "2026-11-30", "bis": "2026-12-01" });
    let saetze = alles(&euvd(&m, None), p).await.unwrap();
    assert_eq!(saetze.len(), 150);
    let mut a: Vec<(String, String, String)> = m
        .anfragen()
        .iter()
        .map(|a| {
            (
                a.param("page").unwrap().to_owned(),
                a.param("fromUpdatedDate").unwrap().to_owned(),
                a.param("toUpdatedDate").unwrap().to_owned(),
            )
        })
        .collect();
    a.sort();
    let erwartet = |s: &str| {
        (
            s.to_owned(),
            "2026-11-30".to_owned(),
            "2026-12-01".to_owned(),
        )
    };
    assert_eq!(a, [erwartet("0"), erwartet("1")]);

    // Zu viele Treffer: Fehler statt Kappung (Zeitraum teilen).
    let m = Mock::starten(server(6001)).await;
    let p = json!({ "art": "zeitraum", "von": "2026-12-01", "bis": "2026-12-01" });
    let e = alles(&euvd(&m, None), p).await.unwrap_err();
    assert!(matches!(e, AbrufFehler::Parametersatz(_)), "{e:?}");
    assert_eq!(m.anfragen().len(), 1);
}

#[tokio::test]
async fn voll_in_stuecken() {
    let m = Mock::starten(server(1234)).await;
    let saetze = alles(
        &euvd(&m, None),
        json!({ "art": "voll", "start": 3, "seiten": 4 }),
    )
    .await
    .unwrap();
    assert_eq!(seiten(&m), [(3, None), (4, None), (5, None), (6, None)]);
    assert_eq!(saetze.len(), 400);
    assert_eq!(saetze[0].schluessel, "EUVD-2026-934");

    // Letztes Stück kürzer, Stück hinter dem Bestand nur die leere erste Seite.
    let m = Mock::starten(server(1234)).await;
    let saetze = alles(&euvd(&m, None), json!({ "art": "voll", "start": 10 }))
        .await
        .unwrap();
    assert_eq!(seiten(&m), [(10, None), (11, None), (12, None)]);
    assert_eq!(saetze.len(), 234);
    let m = Mock::starten(server(1234)).await;
    assert!(
        alles(&euvd(&m, None), json!({ "art": "voll", "start": 99 }))
            .await
            .unwrap()
            .is_empty()
    );
    assert_eq!(m.anfragen().len(), 1);
}

#[tokio::test]
async fn echte_seiten() {
    let m = Mock::starten(|_| Antwort::ok(SEITE)).await;
    // total 448 728, aber Vollbestand mit seiten=1: nur die eine Seite.
    let saetze = alles(&euvd(&m, None), json!({ "art": "voll", "seiten": 1 }))
        .await
        .unwrap();
    assert_eq!(saetze.len(), 4);
    assert_eq!(
        m.anfragen()[0].kopf.get("accept").map(String::as_str),
        Some("application/json")
    );

    let m = Mock::starten(|a| {
        // Echte Liste hat total 1896 → 19 Seiten; jede liefert die Fixture.
        assert_eq!(a.param("exploited"), Some("true"));
        Antwort::ok(AUSGENUTZT)
    })
    .await;
    let saetze = alles(&ausgenutzt(&m), json!({})).await.unwrap();
    assert_eq!(m.anfragen().len(), 19);
    assert_eq!(saetze.len(), 19 * 3);
    assert_eq!(saetze[0].schluessel, "EUVD-2026-161176");
}

#[tokio::test]
async fn ausgenutzt_ganze_liste_und_schutz() {
    let m = Mock::starten(server(250)).await;
    let saetze = alles(&ausgenutzt(&m), json!({})).await.unwrap();
    assert_eq!(seiten(&m), [(0, None), (1, None), (2, None)]);
    assert_eq!(saetze.len(), 250);
    assert_eq!(saetze[0].inhalt["ausgenutzt_seit"], "2026-12-02T00:00:00Z");

    // Wirkungsloser Filter (ganze Datenbank): Fehler statt Kappung.
    let m = Mock::starten(server(448_728)).await;
    let e = alles(&ausgenutzt(&m), json!({})).await.unwrap_err();
    assert!(matches!(e, AbrufFehler::Zerlegen(_)), "{e:?}");
    assert_eq!(m.anfragen().len(), 1);

    // Einträge ohne exploitedSince (Filter ignoriert): Zerlegen schlägt fehl.
    let m = Mock::starten(|_| {
        Antwort::ok(br#"{"items": [{"id": "EUVD-2026-1"}], "total": 1}"#.to_vec())
    })
    .await;
    let e = alles(&ausgenutzt(&m), json!({})).await.unwrap_err();
    assert!(matches!(e, AbrufFehler::Zerlegen(_)), "{e:?}");
}

#[tokio::test]
async fn falsche_parametersaetze() {
    let m = Mock::starten(server(10)).await;
    let a = euvd(&m, None);
    for p in [
        json!({}),
        json!({ "art": "neu" }),
        json!({ "art": "geaendert", "tage": 0 }),
        json!({ "art": "geaendert", "tage": 15 }),
        json!({ "art": "geaendert", "ueberlappung_s": 90_000 }),
        json!({ "art": "geaendert", "von": "2026-12-01" }),
        json!({ "art": "voll", "seiten": 21 }),
        json!({ "art": "zeitraum", "von": "2026-12-01" }),
        json!({ "art": "zeitraum", "von": "2026-12-02", "bis": "2026-12-01" }),
        json!({ "art": "zeitraum", "von": "2026-10-31", "bis": "2026-12-01" }),
        json!({ "art": "zeitraum", "von": "1.12.2026", "bis": "2026-12-01" }),
        json!({ "art": "voll", "start": -1 }),
    ] {
        let e = alles(&a, p.clone()).await.unwrap_err();
        assert!(matches!(e, AbrufFehler::Parametersatz(_)), "{p}: {e:?}");
    }
    let e = alles(&ausgenutzt(&m), json!({ "art": "voll" }))
        .await
        .unwrap_err();
    assert!(matches!(e, AbrufFehler::Parametersatz(_)), "{e:?}");
    assert!(m.anfragen().is_empty());
}
