//! Ubuntu-USN-Abrufer gegen einen lokalen HTTP-Server: Blättern im Takt bis
//! aus dem Zeitfenster, Vollbestand in Stücken (älteste zuerst),
//! Parametersätze.

mod mock;

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use abrufer::http::{Http, HttpKonfig};
use abrufer::quellen::UbuntuUsn;
use abrufer::{
    AbrufFehler, Abrufer, AnbieterKonfig, Auftrag, Datensatz, Limits, Simuhr, Wiederholung, abrufen,
};
use mock::{Antwort, Mock};
use serde_json::{Value, json};
use time::macros::datetime;

const SEITE: &[u8] = include_bytes!("../../parser/tests/fixtures/ubuntu_usn.json");

const SCHNELL: Wiederholung = Wiederholung {
    versuche: 2,
    basis: Duration::from_millis(10),
    hoechstens: Duration::from_millis(100),
};

fn limits() -> Arc<Limits> {
    let mut m = HashMap::new();
    m.insert(
        "canonical".to_owned(),
        AnbieterKonfig {
            anfragen: 1000,
            fenster: Duration::from_secs(1),
            parallel: 2,
        },
    );
    Arc::new(Limits::neu(8, m, AnbieterKonfig::VORSICHTIG))
}

fn usn(m: &Mock) -> Arc<dyn Abrufer> {
    let http = Http::neu(&HttpKonfig {
        zeitlimit: Duration::from_secs(10),
        ..Default::default()
    })
    .unwrap();
    Arc::new(
        UbuntuUsn::neu(
            "ubuntu_usn",
            "canonical",
            &format!("{}/security/notices.json", m.basis),
            Arc::new(Simuhr::neu(datetime!(2026-12-20 06:00 UTC))),
            http,
        )
        .mit_wiederholung(SCHNELL),
    )
}

/// Bestand von `gesamt` Notices; Nummer i ist `stunden_je` Stunden älter als
/// i − 1 (neueste: 20.12.2026 05:00). Sortierung nach `order`.
fn server(gesamt: u64, stunden_je: i64) -> impl Fn(&mock::Anfrage) -> Antwort {
    move |a| {
        let limit: u64 = a.param("limit").unwrap().parse().unwrap();
        if limit > 20 {
            return Antwort::status(422);
        }
        let offset: u64 = a.param("offset").unwrap().parse().unwrap();
        let aelteste_zuerst = a.param("order") == Some("oldest");
        let notices: Vec<Value> = (offset..(offset + limit).min(gesamt))
            .map(|pos| {
                // Rang 0 = neueste.
                let rang = if aelteste_zuerst { gesamt - 1 - pos } else { pos };
                let zeit = datetime!(2026-12-20 05:00 UTC) - time::Duration::hours(rang as i64 * stunden_je);
                json!({
                    "id": format!("USN-{}-1", gesamt - rang),
                    "title": "paket vulnerability",
                    "published": zeit.format(&time::format_description::well_known::Rfc3339).unwrap().trim_end_matches('Z'),
                    "cves": [{ "id": "CVE-2026-1234", "notices_ids": ["USN-1-1"] }],
                    "cves_ids": ["CVE-2026-1234"],
                })
            })
            .collect();
        Antwort::ok(
            serde_json::to_vec(&json!({
                "notices": notices, "offset": offset, "limit": limit, "total_results": gesamt,
            }))
            .unwrap(),
        )
    }
}

async fn alles(a: &Arc<dyn Abrufer>, p: Value) -> Result<Vec<Datensatz>, AbrufFehler> {
    let mut saetze = Vec::new();
    for l in abrufen(&limits(), a, &Auftrag { parametersatz: p }).await? {
        saetze.extend(a.zerlegen(&l)?);
    }
    Ok(saetze)
}

fn offsets(m: &Mock) -> Vec<(u64, String)> {
    let mut v: Vec<(u64, String)> = m
        .anfragen()
        .iter()
        .map(|a| {
            assert_eq!(a.param("limit"), Some("20"));
            (
                a.param("offset").unwrap().parse().unwrap(),
                a.param("order").unwrap().to_owned(),
            )
        })
        .collect();
    v.sort();
    v
}

#[tokio::test]
async fn aktuell_blaettert_bis_aus_dem_fenster() {
    // Alle 2 h eine Notice: 3 Tage = 36 Notices, also Seiten 0, 20 (bis 40).
    let m = Mock::starten(server(500, 2)).await;
    let a = usn(&m);
    let saetze = alles(&a, json!({ "art": "aktuell", "tage": 3 }))
        .await
        .unwrap();
    assert_eq!(offsets(&m), [(0, "newest".into()), (20, "newest".into())]);
    // Ganze Seiten werden abgelegt, auch Einträge knapp vor dem Fenster.
    assert_eq!(saetze.len(), 40);
    assert_eq!(saetze[0].schluessel, "USN-500-1");
    assert_eq!(saetze[0].quellzeit, Some(datetime!(2026-12-20 05:00 UTC)));
    assert_eq!(saetze[0].inhalt["cves"], json!(["CVE-2026-1234"]));
}

#[tokio::test]
async fn aktuell_endet_am_bestandsende() {
    let m = Mock::starten(server(25, 1)).await;
    let a = usn(&m);
    let saetze = alles(&a, json!({ "art": "aktuell", "tage": 90 }))
        .await
        .unwrap();
    assert_eq!(offsets(&m), [(0, "newest".into()), (20, "newest".into())]);
    assert_eq!(saetze.len(), 25);
}

#[tokio::test]
async fn voll_in_stuecken_aelteste_zuerst() {
    let m = Mock::starten(server(130, 1)).await;
    let a = usn(&m);
    let saetze = alles(&a, json!({ "art": "voll", "start": 40, "seiten": 3 }))
        .await
        .unwrap();
    assert_eq!(
        offsets(&m),
        [
            (40, "oldest".into()),
            (60, "oldest".into()),
            (80, "oldest".into())
        ]
    );
    assert_eq!(saetze.len(), 60);
    // Älteste zuerst: Offset 40 ist die 41. Notice.
    assert_eq!(saetze[0].schluessel, "USN-41-1");

    // Letztes Stück kürzer, Stück hinter dem Bestand nur die leere erste Seite.
    let m = Mock::starten(server(130, 1)).await;
    let a = usn(&m);
    assert_eq!(
        alles(&a, json!({ "art": "voll", "start": 120 }))
            .await
            .unwrap()
            .len(),
        10
    );
    assert_eq!(offsets(&m), [(120, "oldest".into())]);
    let m = Mock::starten(server(130, 1)).await;
    let a = usn(&m);
    assert!(
        alles(&a, json!({ "art": "voll", "start": 500 }))
            .await
            .unwrap()
            .is_empty()
    );
}

#[tokio::test]
async fn echte_seite() {
    let m = Mock::starten(|_| Antwort::ok(SEITE)).await;
    let a = usn(&m);
    // Die echte Seite hat 3 Einträge (< 20): kein Weiterblättern.
    let saetze = alles(&a, json!({ "art": "aktuell" })).await.unwrap();
    let ids: Vec<&str> = saetze.iter().map(|s| s.schluessel.as_str()).collect();
    assert_eq!(ids, ["USN-9886-1", "LSN-0123-1"]);
    assert_eq!(m.anfragen().len(), 1);
    assert_eq!(
        m.anfragen()[0].kopf.get("accept").map(String::as_str),
        Some("application/json")
    );
}

#[tokio::test]
async fn falsche_parametersaetze() {
    let m = Mock::starten(server(10, 1)).await;
    let a = usn(&m);
    for p in [
        json!({}),
        json!({ "art": "neu" }),
        json!({ "art": "aktuell", "tage": 0 }),
        json!({ "art": "aktuell", "tage": 91 }),
        json!({ "art": "aktuell", "monate": 1 }),
        json!({ "art": "voll", "seiten": 51 }),
        json!({ "art": "voll", "start": -1 }),
    ] {
        let e = alles(&a, p.clone()).await.unwrap_err();
        assert!(matches!(e, AbrufFehler::Parametersatz(_)), "{p}: {e:?}");
    }
    assert!(m.anfragen().is_empty());
}
