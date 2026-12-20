//! Abrufer Debian Security Tracker und Alpine secdb gegen einen lokalen
//! HTTP-Server: Teile, gzip, Zweige, Index-Seite, 404, Parametersätze.

mod mock;

use std::collections::{BTreeSet, HashMap};
use std::sync::Arc;
use std::time::Duration;

use abrufer::http::{Http, HttpKonfig};
use abrufer::quellen::{Alpine, Debian};
use abrufer::{AbrufFehler, Abrufer, AnbieterKonfig, Auftrag, Limits, Wiederholung, abrufen};
use mock::{Antwort, Mock};
use serde_json::{Value, json};

const DEBIAN_GZ: &[u8] = include_bytes!("../../parser/tests/fixtures/debian_tracker.json.gz");
const ALPINE: &[u8] = include_bytes!("../../parser/tests/fixtures/alpine_secdb.json");
const ALPINE_INDEX: &[u8] = include_bytes!("../../parser/tests/fixtures/alpine_index.html");

const SCHNELL: Wiederholung = Wiederholung {
    versuche: 2,
    basis: Duration::from_millis(10),
    hoechstens: Duration::from_millis(100),
};

fn http() -> Http {
    Http::neu(&HttpKonfig {
        zeitlimit: Duration::from_secs(10),
        ..Default::default()
    })
    .unwrap()
}

fn limits() -> Arc<Limits> {
    let mut m = HashMap::new();
    for a in ["debian", "alpine"] {
        m.insert(
            a.to_owned(),
            AnbieterKonfig {
                anfragen: 1000,
                fenster: Duration::from_secs(1),
                parallel: 1,
            },
        );
    }
    Arc::new(Limits::neu(8, m, AnbieterKonfig::VORSICHTIG))
}

async fn abruf(a: &Arc<dyn Abrufer>, p: Value) -> Result<(Vec<Value>, Vec<String>), AbrufFehler> {
    let lieferungen = abrufen(&limits(), a, &Auftrag { parametersatz: p }).await?;
    let mut schluessel = Vec::new();
    let mut herkunft = Vec::new();
    for l in &lieferungen {
        herkunft.push(l.parametersatz.clone());
        schluessel.extend(a.zerlegen(l)?.into_iter().map(|d| d.schluessel));
    }
    Ok((herkunft, schluessel))
}

fn debian(m: &Mock) -> Arc<dyn Abrufer> {
    Arc::new(
        Debian::neu(
            "debian_tracker",
            "debian",
            &format!("{}/tracker/data/json", m.basis),
            http(),
        )
        .mit_wiederholung(SCHNELL),
    )
}

fn alpine(m: &Mock) -> Arc<dyn Abrufer> {
    Arc::new(Alpine::neu("alpine_secdb", "alpine", &m.basis, http()).mit_wiederholung(SCHNELL))
}

#[tokio::test]
async fn debian_teile_ergeben_zusammen_den_vollbestand() {
    let m = Mock::starten(|a| match a.pfad.as_str() {
        "/tracker/data/json" => Antwort::ok(DEBIAN_GZ).mit_kopf("content-encoding", "gzip"),
        _ => Antwort::status(404),
    })
    .await;
    let a = debian(&m);
    let mut alle = BTreeSet::new();
    let mut summe = 0;
    for teil in 1..=4 {
        let (herkunft, schluessel) = abruf(&a, json!({ "teil": teil, "teile": 4 }))
            .await
            .unwrap();
        assert_eq!(herkunft, [json!({ "teil": teil, "teile": 4 })]);
        summe += schluessel.len();
        alle.extend(schluessel);
    }
    assert_eq!(summe, 6);
    assert_eq!(alle.len(), 6);
    assert!(alle.contains("TEMP-0331720-9168FE"));
    assert_eq!(m.anfragen().len(), 4);
    for anfrage in m.anfragen() {
        assert_eq!(
            anfrage.kopf.get("accept-encoding").map(String::as_str),
            Some("gzip")
        );
    }
}

#[tokio::test]
async fn debian_ungueltige_parametersaetze_ohne_anfrage() {
    let m = Mock::starten(|_| Antwort::ok(DEBIAN_GZ)).await;
    let a = debian(&m);
    for p in [
        json!({}),
        json!({ "teil": 1 }),
        json!({ "teile": 8 }),
        json!({ "teil": 0, "teile": 8 }),
        json!({ "teil": 9, "teile": 8 }),
        json!({ "teil": 1, "teile": 2 }),
        json!({ "teil": 1, "teile": 65 }),
        json!({ "teil": "1", "teile": 8 }),
        json!({ "teil": 1, "teile": 8, "release": "bookworm" }),
    ] {
        let r = abruf(&a, p.clone()).await;
        assert!(
            matches!(r, Err(AbrufFehler::Parametersatz(_))),
            "{p}: {r:?}"
        );
    }
    assert!(m.anfragen().is_empty());
}

#[tokio::test]
async fn debian_kaputte_datei_ist_fehler() {
    let m = Mock::starten(|_| Antwort::ok(&b"<html>Wartung</html>"[..])).await;
    let r = abruf(&debian(&m), json!({ "teil": 1, "teile": 4 })).await;
    assert!(matches!(r, Err(AbrufFehler::Zerlegen(_))), "{r:?}");
}

/// v3.22/main liefert die Fixture, alles andere 404 außer der Index-Seite.
async fn alpine_server() -> Mock {
    Mock::starten(|a| match a.pfad.as_str() {
        "/" => Antwort::ok(ALPINE_INDEX),
        "/v3.22/main.json" => Antwort::ok(ALPINE),
        _ => Antwort::status(404),
    })
    .await
}

#[tokio::test]
async fn alpine_zweig_holt_main_und_community() {
    let m = alpine_server().await;
    let (herkunft, schluessel) = abruf(&alpine(&m), json!({ "zweig": "v3.22" }))
        .await
        .unwrap();
    let pfade: Vec<String> = m.anfragen().into_iter().map(|a| a.pfad).collect();
    assert_eq!(pfade, ["/v3.22/main.json", "/v3.22/community.json"]);
    assert_eq!(
        herkunft,
        [
            json!({ "zweig": "v3.22", "repo": "main" }),
            json!({ "zweig": "v3.22", "repo": "community" })
        ]
    );
    // community: 404, keine Sätze, kein Fehler.
    assert_eq!(
        schluessel,
        [
            "v3.22/main/amavis",
            "v3.22/main/busybox",
            "v3.22/main/openssl"
        ]
    );
}

#[tokio::test]
async fn alpine_ein_repo() {
    let m = alpine_server().await;
    let (_, schluessel) = abruf(&alpine(&m), json!({ "zweig": "v3.22", "repo": "main" }))
        .await
        .unwrap();
    assert_eq!(m.anfragen().len(), 1);
    assert_eq!(schluessel.len(), 3);
}

#[tokio::test]
async fn alpine_alle_zweige_ueber_den_index() {
    let m = alpine_server().await;
    let (herkunft, schluessel) = abruf(&alpine(&m), json!({ "art": "alle" })).await.unwrap();
    let pfade: Vec<String> = m.anfragen().into_iter().map(|a| a.pfad).collect();
    assert_eq!(pfade[0], "/");
    // Index plus je Zweig zwei Dateien.
    assert_eq!(pfade.len() % 2, 1);
    assert!(pfade.len() > 40, "{}", pfade.len());
    assert!(pfade.contains(&"/edge/community.json".to_owned()));
    assert!(pfade.contains(&"/v3.2/main.json".to_owned()));
    assert_eq!(herkunft[0], json!({ "art": "alle" }));
    assert!(herkunft.contains(&json!({ "zweig": "v3.22", "repo": "main" })));
    assert_eq!(schluessel.len(), 3);
}

#[tokio::test]
async fn alpine_ungueltige_parametersaetze_ohne_anfrage() {
    let m = alpine_server().await;
    let a = alpine(&m);
    for p in [
        json!({}),
        json!({ "zweig": "3.22" }),
        json!({ "zweig": "../x" }),
        json!({ "zweig": "v3.22", "repo": "testing" }),
        json!({ "zweig": "v3.22", "tage": 1 }),
        json!({ "art": "aktuell" }),
        json!({ "art": "alle", "zweig": "v3.22" }),
    ] {
        let r = abruf(&a, p.clone()).await;
        assert!(
            matches!(r, Err(AbrufFehler::Parametersatz(_))),
            "{p}: {r:?}"
        );
    }
    assert!(m.anfragen().is_empty());
}
