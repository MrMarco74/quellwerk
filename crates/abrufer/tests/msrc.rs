//! MSRC-Abrufer gegen einen lokalen HTTP-Server: Auswahl der Dokumente über
//! die Übersicht, Reihenfolge, 404 für noch nicht erschienene Dokumente,
//! Parametersätze.

mod mock;

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use abrufer::http::{Http, HttpKonfig};
use abrufer::quellen::Msrc;
use abrufer::{
    AbrufFehler, Abrufer, AnbieterKonfig, Auftrag, Limits, Simuhr, Wiederholung, abrufen,
};
use mock::{Antwort, Mock};
use serde_json::{Value, json};
use time::macros::datetime;

const DOKUMENT: &[u8] = include_bytes!("../../parser/tests/fixtures/msrc_cvrf.json");
const UEBERSICHT: &[u8] = include_bytes!("../../parser/tests/fixtures/msrc_updates.json");

const SCHNELL: Wiederholung = Wiederholung {
    versuche: 2,
    basis: Duration::from_millis(10),
    hoechstens: Duration::from_millis(100),
};

fn limits() -> Arc<Limits> {
    let mut m = HashMap::new();
    m.insert(
        "microsoft".to_owned(),
        AnbieterKonfig {
            anfragen: 1000,
            fenster: Duration::from_secs(1),
            // Nacheinander: die Reihenfolge der Anfragen ist prüfbar.
            parallel: 1,
        },
    );
    Arc::new(Limits::neu(8, m, AnbieterKonfig::VORSICHTIG))
}

/// Übersicht und Dokument 2026-Dec; alle anderen Dokumente 404.
async fn server() -> Mock {
    Mock::starten(|a| match a.pfad.as_str() {
        "/cvrf/v3.0/updates" => Antwort::ok(UEBERSICHT),
        "/cvrf/v3.0/cvrf/2026-Dec" => Antwort::ok(DOKUMENT),
        _ => Antwort::status(404),
    })
    .await
}

fn msrc(m: &Mock) -> Arc<dyn Abrufer> {
    let http = Http::neu(&HttpKonfig {
        zeitlimit: Duration::from_secs(10),
        ..Default::default()
    })
    .unwrap();
    Arc::new(
        Msrc::neu(
            "msrc",
            "microsoft",
            &format!("{}/cvrf/v3.0/", m.basis),
            Arc::new(Simuhr::neu(datetime!(2026-12-20 06:00 UTC))),
            http,
        )
        .mit_wiederholung(SCHNELL),
    )
}

async fn abruf(a: &Arc<dyn Abrufer>, p: Value) -> Result<(Vec<String>, usize), AbrufFehler> {
    let lieferungen = abrufen(&limits(), a, &Auftrag { parametersatz: p }).await?;
    let mut anzahl = 0;
    for l in &lieferungen {
        anzahl += a.zerlegen(l)?.len();
    }
    Ok((lieferungen.into_iter().map(|l| l.url).collect(), anzahl))
}

fn pfade(m: &Mock) -> Vec<String> {
    m.anfragen().into_iter().map(|a| a.pfad).collect()
}

#[tokio::test]
async fn aktuell_laufender_und_voriger_monat_aelteste_zuerst() {
    let m = server().await;
    let a = msrc(&m);
    let (urls, saetze) = abruf(&a, json!({ "art": "aktuell", "monate": 2 }))
        .await
        .unwrap();
    // Oktober liegt außerhalb; das Sonderdokument Dec-2026 (3.12.) gehört dazu.
    assert_eq!(
        pfade(&m),
        [
            "/cvrf/v3.0/updates",
            "/cvrf/v3.0/cvrf/2026-Nov",
            "/cvrf/v3.0/cvrf/Dec-2026",
            "/cvrf/v3.0/cvrf/2026-Dec",
        ]
    );
    // Lieferungen in Anfragereihenfolge: das jüngste Dokument zuletzt.
    assert!(urls.last().unwrap().ends_with("/2026-Dec"));
    // Nur 2026-Dec liefert Sätze (zwei CVEs), 404 ist kein Fehler.
    assert_eq!(saetze, 2);
    for anfrage in m.anfragen() {
        assert_eq!(
            anfrage.kopf.get("accept").map(String::as_str),
            Some("application/json")
        );
    }
}

#[tokio::test]
async fn aktuell_nur_laufender_monat() {
    let m = server().await;
    let a = msrc(&m);
    abruf(&a, json!({ "art": "aktuell", "monate": 1 }))
        .await
        .unwrap();
    assert_eq!(
        pfade(&m),
        [
            "/cvrf/v3.0/updates",
            "/cvrf/v3.0/cvrf/Dec-2026",
            "/cvrf/v3.0/cvrf/2026-Dec",
        ]
    );
}

#[tokio::test]
async fn quartal_als_erstbestand() {
    let m = server().await;
    let a = msrc(&m);
    let (_, saetze) = abruf(&a, json!({ "quartal": "2026-Q4" })).await.unwrap();
    assert_eq!(pfade(&m).len(), 5);
    assert_eq!(saetze, 2);
}

#[tokio::test]
async fn einzelnes_dokument_direkt() {
    let m = server().await;
    let a = msrc(&m);
    let (_, saetze) = abruf(&a, json!({ "monat": "2026-Dec" })).await.unwrap();
    assert_eq!(pfade(&m), ["/cvrf/v3.0/cvrf/2026-Dec"]);
    assert_eq!(saetze, 2);
    // Noch nicht erschienen: keine Sätze, kein Fehler.
    let (_, saetze) = abruf(&a, json!({ "monat": "2027-Jan" })).await.unwrap();
    assert_eq!(saetze, 0);
}

#[tokio::test]
async fn kaputte_uebersicht_ist_fehler() {
    let m = Mock::starten(|_| Antwort::ok(&b"{\"value\": []}"[..])).await;
    let a = msrc(&m);
    let r = abruf(&a, json!({ "art": "aktuell" })).await;
    assert!(matches!(r, Err(AbrufFehler::Zerlegen(_))), "{r:?}");
}

#[tokio::test]
async fn ungueltige_parametersaetze_ohne_anfrage() {
    let m = server().await;
    let a = msrc(&m);
    for p in [
        json!({}),
        json!({ "art": "alles" }),
        json!({ "art": "aktuell", "monate": 0 }),
        json!({ "art": "aktuell", "monate": 25 }),
        json!({ "art": "aktuell", "tage": 3 }),
        json!({ "monat": "../updates" }),
        json!({ "monat": 3 }),
        json!({ "monat": "2026-Dec", "quartal": "2026-Q4" }),
        json!({ "quartal": "2026-Q5" }),
    ] {
        let r = abruf(&a, p.clone()).await;
        assert!(
            matches!(r, Err(AbrufFehler::Parametersatz(_))),
            "{p}: {r:?}"
        );
    }
    assert!(m.anfragen().is_empty());
}
