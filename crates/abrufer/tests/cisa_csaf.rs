//! CISA-CSAF-Abrufer (`cisa_ics_csaf`) gegen einen lokalen HTTP-Server:
//! Auswahl über `changes.csv`, Zeitfenster seit dem letzten Erfolg, Rückstand,
//! Byte-Grenze, Erstbestand je Jahr und Teil, Einzeldokument, Parametersätze.

mod mock;

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use abrufer::fake::RamBuch;
use abrufer::http::{Http, HttpKonfig};
use abrufer::quellen::CisaCsaf;
use abrufer::{
    AbrufFehler, Abrufer, AnbieterKonfig, Auftrag, Ausloeser, IntakeBuch, IntakeStand,
    IntakeStatus, Limits, Simuhr, Wiederholung, abrufen,
};
use mock::{Antwort, Mock};
use serde_json::{Value, json};
use time::OffsetDateTime;
use time::macros::datetime;

const DOKUMENT: &[u8] = include_bytes!("../../parser/tests/fixtures/cisa_csaf_neu.json");
const LISTE: &[u8] = include_bytes!("../../parser/tests/fixtures/cisa_csaf_changes_ot.csv");
const PRAEFIX: &str = "/csaf_files/OT/white/";

/// Jetzt laut Simuhr: 2026-12-20 10:00 UTC.
const JETZT: OffsetDateTime = datetime!(2026-12-20 10:00 UTC);

const SCHNELL: Wiederholung = Wiederholung {
    versuche: 2,
    basis: Duration::from_millis(10),
    hoechstens: Duration::from_millis(100),
};

fn limits() -> Arc<Limits> {
    let mut m = HashMap::new();
    m.insert(
        "cisa_csaf".to_owned(),
        AnbieterKonfig {
            anfragen: 1000,
            fenster: Duration::from_secs(1),
            parallel: 1,
        },
    );
    Arc::new(Limits::neu(8, m, AnbieterKonfig::VORSICHTIG))
}

async fn server() -> Mock {
    Mock::starten(|a| match a.pfad.strip_prefix(PRAEFIX) {
        Some("changes.csv") => Antwort::ok(LISTE),
        Some(p) if p.ends_with("-99.json") => Antwort::status(404),
        Some(_) => Antwort::ok(DOKUMENT),
        None => Antwort::status(404),
    })
    .await
}

fn bauen(m: &Mock) -> CisaCsaf {
    let http = Http::neu(&HttpKonfig {
        zeitlimit: Duration::from_secs(10),
        ..Default::default()
    })
    .unwrap();
    CisaCsaf::neu(
        "cisa_ics_csaf",
        "cisa_csaf",
        &format!("{}{PRAEFIX}", m.basis),
        Arc::new(Simuhr::neu(JETZT)),
        http,
    )
    .mit_wiederholung(SCHNELL)
}

fn abrufer(m: &Mock) -> Arc<dyn Abrufer> {
    Arc::new(bauen(m))
}

async fn abruf(a: &Arc<dyn Abrufer>, p: &Value) -> Result<Vec<String>, AbrufFehler> {
    let lieferungen = abrufen(
        &limits(),
        a,
        &Auftrag {
            parametersatz: p.clone(),
        },
    )
    .await?;
    let mut schluessel = Vec::new();
    for l in &lieferungen {
        schluessel.extend(a.zerlegen(l)?.into_iter().map(|s| s.schluessel));
    }
    Ok(schluessel)
}

/// Angefragte Pfade ohne Präfix, seit dem letzten Aufruf.
fn pfade(m: &Mock, schon: &mut usize) -> Vec<String> {
    let alle = m.anfragen();
    let neu = alle[*schon..]
        .iter()
        .map(|a| a.pfad.trim_start_matches(PRAEFIX).to_owned())
        .collect();
    *schon = alle.len();
    neu
}

async fn erfolg(buch: &RamBuch, p: &Value, abgerufen: OffsetDateTime) {
    let mut stand = IntakeStand {
        id: 0,
        quelle: "cisa_ics_csaf".into(),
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
}

#[tokio::test]
async fn geaendert_ohne_erfolg_drei_tage_aelteste_zuerst() {
    let m = server().await;
    let a = abrufer(&m);
    let mut n = 0;
    let s = abruf(&a, &json!({ "art": "geaendert" })).await.unwrap();
    // Ab 2026-12-17 10:00; die unbrauchbaren Zeilen (Pfad mit "..", ohne
    // Datum) werden nie angefragt.
    assert_eq!(
        pfade(&m, &mut n),
        [
            "changes.csv",
            "2026/icsma-26-351-02.json",
            "2026/icsa-26-351-09.json"
        ]
    );
    // Der Schlüssel kommt aus dem Dokument (hier immer dasselbe).
    assert_eq!(s, ["ICSA-26-351-09", "ICSA-26-351-09"]);
    let kopf = |i: usize| m.anfragen()[i].kopf.get("accept").cloned();
    assert_eq!(kopf(0).as_deref(), Some("text/csv"));
    assert_eq!(kopf(1).as_deref(), Some("application/json"));
}

#[tokio::test]
async fn rueckstand_und_wiederholung_nach_fehllauf() {
    let m = server().await;
    let p = json!({ "art": "geaendert", "hoechstens": 1, "ueberlappung_s": 3600 });
    let buch = RamBuch::neu();
    erfolg(&buch, &p, datetime!(2026-12-17 21:00 UTC)).await;
    let a: Arc<dyn Abrufer> = Arc::new(bauen(&m).mit_buch(buch.clone()));
    let mut n = 0;
    // Lauf 1 (ab 20:00): zwei Kandidaten, nur der älteste.
    assert_eq!(abruf(&a, &p).await.unwrap().len(), 1);
    assert_eq!(pfade(&m, &mut n)[1..], ["2026/icsma-26-351-02.json"]);
    // Lauf 1 erfolgreich: Lauf 2 holt den Rückstand trotz neuem Erfolg.
    erfolg(&buch, &p, JETZT).await;
    assert_eq!(abruf(&a, &p).await.unwrap().len(), 1);
    assert_eq!(pfade(&m, &mut n)[1..], ["2026/icsa-26-351-09.json"]);
    // Lauf 2 ohne Erfolg: Lauf 3 wiederholt.
    assert_eq!(abruf(&a, &p).await.unwrap().len(), 1);
    assert_eq!(pfade(&m, &mut n)[1..], ["2026/icsa-26-351-09.json"]);
    erfolg(&buch, &p, JETZT + time::Duration::minutes(1)).await;
    assert!(abruf(&a, &p).await.unwrap().is_empty());
    assert_eq!(pfade(&m, &mut n), ["changes.csv"]);
}

/// Standard-Überlappung 2 Tage wie bei CSAF: nach einem Erfolg am 17.12.
/// 21:00 beginnt das Fenster am 15.12. 21:00.
#[tokio::test]
async fn standard_ueberlappung_zwei_tage() {
    let m = server().await;
    let p = json!({ "art": "geaendert" });
    let buch = RamBuch::neu();
    erfolg(&buch, &p, datetime!(2026-12-17 21:00 UTC)).await;
    let a: Arc<dyn Abrufer> = Arc::new(bauen(&m).mit_buch(buch.clone()));
    let mut n = 0;
    assert_eq!(abruf(&a, &p).await.unwrap().len(), 4);
    assert_eq!(
        pfade(&m, &mut n)[1..],
        [
            "2025/icsa-25-100-03.json",
            "2026/icsa-26-351-01.json",
            "2026/icsma-26-351-02.json",
            "2026/icsa-26-351-09.json"
        ]
    );
}

#[tokio::test]
async fn byte_grenze_laesst_rest_ohne_anfrage_aus() {
    let m = server().await;
    let a: Arc<dyn Abrufer> = Arc::new(bauen(&m).mit_budget(1));
    let mut n = 0;
    assert_eq!(
        abruf(&a, &json!({ "art": "geaendert" }))
            .await
            .unwrap()
            .len(),
        1
    );
    assert_eq!(
        pfade(&m, &mut n),
        ["changes.csv", "2026/icsma-26-351-02.json"]
    );
}

#[tokio::test]
async fn erstbestand_nach_jahr_und_teil() {
    let m = server().await;
    let a = abrufer(&m);
    let mut n = 0;
    assert_eq!(abruf(&a, &json!({ "jahr": 2026 })).await.unwrap().len(), 3);
    assert_eq!(
        pfade(&m, &mut n)[1..],
        [
            "2026/icsa-26-351-01.json",
            "2026/icsma-26-351-02.json",
            "2026/icsa-26-351-09.json"
        ]
    );
    // Teil 0 von 2: gerade Nummern (2635102).
    let p = json!({ "jahr": 2026, "teile": 2, "teil": 0 });
    assert_eq!(abruf(&a, &p).await.unwrap().len(), 1);
    assert_eq!(pfade(&m, &mut n)[1..], ["2026/icsma-26-351-02.json"]);
    // Updates mit Buchstaben gehören zum Jahr ihres Verzeichnisses.
    assert_eq!(abruf(&a, &json!({ "jahr": 2016 })).await.unwrap().len(), 1);
    assert_eq!(pfade(&m, &mut n)[1..], ["2016/icsa-16-287-07a.json"]);
    assert!(
        abruf(&a, &json!({ "jahr": 2010 }))
            .await
            .unwrap()
            .is_empty()
    );
}

#[tokio::test]
async fn zeitraum_von_bis() {
    let m = server().await;
    let a = abrufer(&m);
    let mut n = 0;
    let p = json!({ "von": "2026-12-16T00:00:00Z", "bis": "2026-12-17T12:00:00Z" });
    assert_eq!(abruf(&a, &p).await.unwrap().len(), 2);
    assert_eq!(
        pfade(&m, &mut n)[1..],
        ["2025/icsa-25-100-03.json", "2026/icsa-26-351-01.json"]
    );
}

#[tokio::test]
async fn einzelnes_dokument_und_404() {
    let m = server().await;
    let a = abrufer(&m);
    let mut n = 0;
    let p = json!({ "dokument": "2026/icsa-26-351-09.json" });
    assert_eq!(abruf(&a, &p).await.unwrap(), ["ICSA-26-351-09"]);
    assert_eq!(pfade(&m, &mut n), ["2026/icsa-26-351-09.json"]);
    let p = json!({ "dokument": "2026/icsa-26-351-99.json" });
    assert!(abruf(&a, &p).await.unwrap().is_empty());
}

#[tokio::test]
async fn kaputtes_dokument_warnt_ohne_fehler() {
    let m = Mock::starten(|a| match a.pfad.strip_prefix(PRAEFIX) {
        Some("changes.csv") => Antwort::ok(LISTE),
        _ => Antwort::ok(&b"{\"document\": 1}"[..]),
    })
    .await;
    let a = abrufer(&m);
    assert!(
        abruf(&a, &json!({ "jahr": 2026 }))
            .await
            .unwrap()
            .is_empty()
    );
}

#[tokio::test]
async fn kaputte_liste_ist_fehler() {
    let m = Mock::starten(|_| Antwort::ok(&b"<html>Wartung</html>"[..])).await;
    let a = abrufer(&m);
    let r = abruf(&a, &json!({ "art": "geaendert" })).await;
    assert!(matches!(r, Err(AbrufFehler::Zerlegen(_))), "{r:?}");
}

#[tokio::test]
async fn ungueltige_parametersaetze_ohne_anfrage() {
    let m = server().await;
    let a = abrufer(&m);
    for p in [
        json!({}),
        json!({ "art": "alles" }),
        json!({ "art": "geaendert", "tage": 0 }),
        json!({ "art": "geaendert", "tage": 31 }),
        json!({ "art": "geaendert", "hoechstens": 0 }),
        json!({ "art": "geaendert", "ueberlappung_s": 7 * 86400 + 1 }),
        json!({ "art": "geaendert", "url": "http://anderswo.example/" }),
        json!({ "dokument": "../changes.csv" }),
        json!({ "dokument": "2026/../../geheim.json" }),
        json!({ "dokument": "https://anderswo.example/2026/icsa-26-351-09.json" }),
        json!({ "dokument": "2026/rhsa-2026_1.json" }),
        json!({ "dokument": "2026/icsa-26-351-09.json", "jahr": 2026 }),
        json!({ "jahr": "2026" }),
        json!({ "jahr": 2026, "teile": 2, "teil": 2 }),
        json!({ "jahr": 2026, "teile": 0 }),
        json!({ "von": "2026-12-19T00:00:00Z" }),
        json!({ "von": "2026-12-20T00:00:00Z", "bis": "2026-12-19T00:00:00Z" }),
    ] {
        let r = abruf(&a, &p).await;
        assert!(
            matches!(r, Err(AbrufFehler::Parametersatz(_))),
            "{p}: {r:?}"
        );
    }
    assert!(m.anfragen().is_empty());
}
