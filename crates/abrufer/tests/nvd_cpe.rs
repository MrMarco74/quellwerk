//! NVD-CPE-Abrufer gegen einen lokalen HTTP-Server: Blättern, Vollbestand in
//! Stücken, Änderungen seit letztem Erfolg mit gekapptem Rückblick,
//! Parametersätze, API-Schlüssel.

mod mock;

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use abrufer::fake::RamBuch;
use abrufer::http::{Geheimnis, Http, HttpKonfig};
use abrufer::quellen::NvdCpe;
use abrufer::{
    AbrufFehler, Abrufer, AnbieterKonfig, Auftrag, Ausloeser, Datensatz, IntakeBuch, IntakeStand,
    IntakeStatus, Limits, Simuhr, Wiederholung, abrufen,
};
use mock::{Antwort, Mock};
use serde_json::{Value, json};
use time::macros::datetime;

const SEITE: &[u8] = include_bytes!("../../parser/tests/fixtures/nvd_cpe.json");

const SCHNELL: Wiederholung = Wiederholung {
    versuche: 2,
    basis: Duration::from_millis(10),
    hoechstens: Duration::from_millis(100),
};

fn limits() -> Arc<Limits> {
    let mut m = HashMap::new();
    m.insert(
        "nist".to_owned(),
        AnbieterKonfig {
            anfragen: 1000,
            fenster: Duration::from_secs(1),
            parallel: 2,
        },
    );
    Arc::new(Limits::neu(8, m, AnbieterKonfig::VORSICHTIG))
}

fn cpe(basis: &str, schluessel: Option<&str>) -> NvdCpe {
    let http = Http::neu(&HttpKonfig {
        zeitlimit: Duration::from_secs(10),
        ..Default::default()
    })
    .unwrap();
    NvdCpe::neu(
        "nvd_cpe",
        "nist",
        &format!("{basis}/rest/json/cpes/2.0"),
        schluessel.and_then(Geheimnis::neu),
        Arc::new(Simuhr::neu(datetime!(2026-12-20 06:00 UTC))),
        http,
    )
    .mit_wiederholung(SCHNELL)
}

/// CPE-Seite mit `anzahl` Namen ab `start` von insgesamt `gesamt`.
fn seite(start: u64, anzahl: u64, gesamt: u64) -> Vec<u8> {
    let v: Vec<Value> = (start..start + anzahl)
        .map(|i| {
            json!({ "cpe": {
                "deprecated": false,
                "cpeName": format!("cpe:2.3:a:hersteller:produkt:{}:*:*:*:*:*:*:*", i + 1),
                "cpeNameId": format!("ID-{i}"),
                "lastModified": "2026-12-19T01:32:29.810",
                "created": "2026-12-19T01:32:29.810",
                "titles": [{ "title": format!("Hersteller Produkt {}", i + 1), "lang": "en" }],
            }})
        })
        .collect();
    serde_json::to_vec(&json!({
        "resultsPerPage": anzahl, "startIndex": start, "totalResults": gesamt,
        "format": "NVD_CPE", "version": "2.0", "products": v,
    }))
    .unwrap()
}

async fn server(gesamt: u64) -> Mock {
    Mock::starten(move |a| {
        let start: u64 = a.param("startIndex").unwrap_or("0").parse().unwrap();
        let je: u64 = a
            .param("resultsPerPage")
            .unwrap_or("10000")
            .parse()
            .unwrap();
        let anzahl = je.min(gesamt.saturating_sub(start));
        Antwort::ok(seite(start, anzahl, gesamt))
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

fn starts(m: &Mock) -> Vec<u64> {
    let mut v: Vec<u64> = m
        .anfragen()
        .iter()
        .map(|a| a.param("startIndex").unwrap().parse().unwrap())
        .collect();
    v.sort();
    v
}

fn lastmod_fenster(m: &Mock) -> Vec<(String, String)> {
    let mut f: Vec<(String, String)> = m
        .anfragen()
        .iter()
        .map(|a| {
            (
                a.param("lastModStartDate").unwrap().to_owned(),
                a.param("lastModEndDate").unwrap().to_owned(),
            )
        })
        .collect();
    f.sort();
    f.dedup();
    f
}

async fn buch_mit_erfolg(p: &Value, abgerufen: time::OffsetDateTime) -> Arc<RamBuch> {
    let buch = RamBuch::neu();
    let mut stand = IntakeStand {
        id: 0,
        quelle: "nvd_cpe".into(),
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
async fn echte_seite_mit_api_schluessel() {
    let m = Mock::starten(|_| Antwort::ok(SEITE)).await;
    let a: Arc<dyn Abrufer> = Arc::new(cpe(&m.basis, Some("geheim")));
    let saetze = alles(&a, json!({ "art": "voll", "seiten": 1 }))
        .await
        .unwrap();
    assert_eq!(saetze.len(), 3);
    assert_eq!(
        saetze[2].schluessel,
        "cpe:2.3:a:oracle:solaris:11:*:*:*:*:*:*:*"
    );
    let an = &m.anfragen()[0];
    assert_eq!(an.pfad, "/rest/json/cpes/2.0");
    assert_eq!(an.param("resultsPerPage"), Some("10000"));
    assert_eq!(an.kopf.get("apikey").map(String::as_str), Some("geheim"));
}

#[tokio::test]
async fn vollbestand_in_stuecken() {
    let m = server(9).await;
    let a: Arc<dyn Abrufer> = Arc::new(cpe(&m.basis, None).mit_seitengroesse(2));
    // Stück 1: zwei Seiten ab 0 → Namen 1..=4, ohne Datumsfilter.
    let s1 = alles(&a, json!({ "art": "voll", "seiten": 2 }))
        .await
        .unwrap();
    assert_eq!(starts(&m), vec![0, 2]);
    assert!(
        m.anfragen()
            .iter()
            .all(|a| a.param("lastModStartDate").is_none())
    );
    assert_eq!(s1.len(), 4);
    // Letztes Stück an totalResults gekappt: eine Seite mit einem Namen.
    let s3 = alles(&a, json!({ "art": "voll", "start": 8, "seiten": 2 }))
        .await
        .unwrap();
    assert_eq!(starts(&m), vec![0, 2, 8]);
    assert_eq!(
        s3.iter().map(|s| s.schluessel.as_str()).collect::<Vec<_>>(),
        ["cpe:2.3:a:hersteller:produkt:9:*:*:*:*:*:*:*"]
    );
    // Jenseits des Bestands: nur die leere erste Seite.
    let leer = alles(&a, json!({ "art": "voll", "start": 20 }))
        .await
        .unwrap();
    assert!(leer.is_empty());
    assert_eq!(starts(&m), vec![0, 2, 8, 20]);
}

#[tokio::test]
async fn aenderungen_blaettern_ohne_erfolg_fester_rueckblick() {
    let m = server(5).await;
    let a: Arc<dyn Abrufer> = Arc::new(cpe(&m.basis, None).mit_seitengroesse(2));
    let saetze = alles(&a, json!({ "art": "geaendert" })).await.unwrap();
    assert_eq!(saetze.len(), 5);
    assert_eq!(starts(&m), vec![0, 2, 4]);
    // Standard: 2 Tage zurück.
    assert_eq!(
        lastmod_fenster(&m),
        vec![(
            "2026-12-18T06:00:00.000Z".into(),
            "2026-12-20T06:00:00.000Z".into()
        )]
    );
}

#[tokio::test]
async fn aenderungen_seit_letztem_erfolg() {
    let p = json!({ "art": "geaendert", "tage": 2 });
    let buch = buch_mit_erfolg(&p, datetime!(2026-12-12 06:00 UTC)).await;
    let m = server(0).await;
    let a: Arc<dyn Abrufer> = Arc::new(cpe(&m.basis, None).mit_buch(buch));
    alles(&a, p).await.unwrap();
    assert_eq!(
        lastmod_fenster(&m),
        vec![(
            "2026-12-12T05:00:00.000Z".into(),
            "2026-12-20T06:00:00.000Z".into()
        )]
    );
}

/// Letzter Erfolg vor 200 Tagen: Rückblick auf 30 Tage gekappt (Speicher),
/// die Lücke schließt ein Vollbestand.
#[tokio::test]
async fn langer_ausfall_rueckblick_gekappt() {
    let p = json!({ "art": "geaendert", "tage": 2 });
    let buch = buch_mit_erfolg(&p, datetime!(2026-06-03 06:00 UTC)).await;
    let m = server(0).await;
    let a: Arc<dyn Abrufer> = Arc::new(cpe(&m.basis, None).mit_buch(buch));
    alles(&a, p).await.unwrap();
    assert_eq!(
        lastmod_fenster(&m),
        vec![(
            "2026-11-20T06:00:00.000Z".into(),
            "2026-12-20T06:00:00.000Z".into()
        )]
    );
}

#[tokio::test]
async fn ungueltige_parameter() {
    let m = server(9).await;
    let a: Arc<dyn Abrufer> = Arc::new(cpe(&m.basis, None));
    for p in [
        json!({}),
        json!({ "art": "quartale_aktuell" }),
        json!({ "cve": "CVE-2026-0001" }),
        json!({ "art": "voll", "seiten": 0 }),
        json!({ "art": "voll", "seiten": 6 }),
        json!({ "art": "voll", "start": -1 }),
        json!({ "art": "voll", "start": "0" }),
        json!({ "art": "voll", "tage": 2 }),
        json!({ "art": "geaendert", "tage": 0 }),
        json!({ "art": "geaendert", "tage": 31 }),
        json!({ "art": "geaendert", "seiten": 2 }),
    ] {
        let e = alles(&a, p.clone()).await.unwrap_err();
        assert!(matches!(e, AbrufFehler::Parametersatz(_)), "{p}: {e}");
    }
    assert!(m.anfragen().is_empty());
}
