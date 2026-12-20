//! Abrufer Cisco PSIRT (RSS), Broadcom VMSA (POST-JSON), Fortinet PSIRT und
//! Oracle CPU (RSS plus CSAF je Advisory) und Ivanti (RSS) gegen einen
//! lokalen HTTP-Server: echte Antworten, Blättern im Takt bis aus dem
//! Zeitfenster, Erstbestand in Stücken, Parametersätze, Herkunft je Seite,
//! Schutz vor fremden CSAF-Links.

mod mock;

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use abrufer::http::{Http, HttpKonfig};
use abrufer::quellen::{BroadcomVmsa, CiscoPsirt, FortinetPsirt, IvantiAdvisory, OracleCpu};
use abrufer::{
    AbrufFehler, Abrufer, AnbieterKonfig, Auftrag, Datensatz, Lieferung, Limits, Simuhr,
    Wiederholung, abrufen,
};
use mock::{Antwort, Mock};
use serde_json::{Value, json};
use time::macros::datetime;

const CISCO: &[u8] = include_bytes!("../../parser/tests/fixtures/cisco_psirt.xml");
const BC_VC: &[u8] = include_bytes!("../../parser/tests/fixtures/broadcom_vc.json");
const FORTI: &str = include_str!("../../parser/tests/fixtures/fortinet_psirt.xml");
const FORTI_CSAF: &[u8] = include_bytes!("../../parser/tests/fixtures/fortinet_fg-ir-26-280.json");
const ORACLE: &[u8] = include_bytes!("../../parser/tests/fixtures/oracle_rss.xml");
const ORACLE_CSAF: &[u8] = include_bytes!("../../parser/tests/fixtures/oracle_cspunov2026.json");
const IVANTI: &[u8] = include_bytes!("../../parser/tests/fixtures/ivanti_advisory.xml");

const SCHNELL: Wiederholung = Wiederholung {
    versuche: 2,
    basis: Duration::from_millis(10),
    hoechstens: Duration::from_millis(100),
};

fn limits() -> Arc<Limits> {
    let mut m = HashMap::new();
    for a in ["cisco", "broadcom", "fortinet", "oracle", "ivanti"] {
        m.insert(
            a.to_owned(),
            AnbieterKonfig {
                anfragen: 1000,
                fenster: Duration::from_secs(1),
                parallel: 2,
            },
        );
    }
    Arc::new(Limits::neu(8, m, AnbieterKonfig::VORSICHTIG))
}

fn http() -> Http {
    Http::neu(&HttpKonfig {
        zeitlimit: Duration::from_secs(10),
        ..Default::default()
    })
    .unwrap()
}

fn cisco(m: &Mock) -> Arc<dyn Abrufer> {
    Arc::new(
        CiscoPsirt::neu(
            "cisco_psirt",
            "cisco",
            &format!(
                "{}/security/center/psirtrss20/CiscoSecurityAdvisory.xml",
                m.basis
            ),
            http(),
        )
        .mit_wiederholung(SCHNELL),
    )
}

fn broadcom(m: &Mock) -> Arc<dyn Abrufer> {
    Arc::new(
        BroadcomVmsa::neu(
            "broadcom_vmsa",
            "broadcom",
            &format!("{}/securityadvisory/getSecurityAdvisoryList", m.basis),
            Arc::new(Simuhr::neu(datetime!(2026-12-20 06:00 UTC))),
            http(),
        )
        .mit_wiederholung(SCHNELL),
    )
}

async fn lieferungen(a: &Arc<dyn Abrufer>, p: Value) -> Result<Vec<Lieferung>, AbrufFehler> {
    abrufen(&limits(), a, &Auftrag { parametersatz: p }).await
}

async fn alles(a: &Arc<dyn Abrufer>, p: Value) -> Result<Vec<Datensatz>, AbrufFehler> {
    let mut saetze = Vec::new();
    for l in lieferungen(a, p).await? {
        saetze.extend(a.zerlegen(&l)?);
    }
    Ok(saetze)
}

#[tokio::test]
async fn cisco_echter_feed() {
    let m = Mock::starten(|_| Antwort::ok(CISCO)).await;
    let a = cisco(&m);
    let saetze = alles(&a, json!({})).await.unwrap();
    assert_eq!(saetze.len(), 4);
    assert_eq!(saetze[0].schluessel, "cisco-sa-nginx-nov-2026-e8jska2s");
    assert_eq!(
        saetze[0].quellzeit,
        Some(datetime!(2026-12-17 20:53:21 UTC))
    );
    let anfragen = m.anfragen();
    assert_eq!(anfragen.len(), 1);
    assert_eq!(anfragen[0].methode, "GET");
    // Ehrlicher User-Agent, keine Browser-Kennung.
    let ua = anfragen[0].kopf.get("user-agent").unwrap();
    assert!(ua.starts_with("quellwerk/"), "{ua}");
    assert!(anfragen[0].kopf["accept"].contains("rss+xml"));
}

#[tokio::test]
async fn cisco_sperre_und_parametersaetze() {
    let m = Mock::starten(|_| Antwort::status(403)).await;
    let a = cisco(&m);
    let e = alles(&a, json!({})).await.unwrap_err();
    assert!(matches!(e, AbrufFehler::Abruf { .. }), "{e:?}");
    // Kein Wiederholen bei 403 ohne Retry-After.
    assert_eq!(m.anfragen().len(), 1);
    let e = alles(&a, json!({ "art": "voll" })).await.unwrap_err();
    assert!(matches!(e, AbrufFehler::Parametersatz(_)), "{e:?}");
}

/// Segment mit `gesamt` Advisories; Rang 0 ist die zuletzt aktualisierte
/// (20.12.2026 05:00), jede weitere `stunden_je` Stunden älter. Sortiert nach
/// `updated` (desc/asc) oder `published` (asc, hier gleich `updated`).
fn server(gesamt: u64, stunden_je: i64) -> impl Fn(&mock::Anfrage) -> Antwort {
    move |a| {
        assert_eq!(a.methode, "POST");
        let b = a.json();
        let segment = b["segment"].as_str().unwrap();
        let gesamt = if ["VC", "VT", "VA", "VE"].contains(&segment) {
            gesamt
        } else {
            0
        };
        let seite = b["pageNumber"].as_u64().unwrap();
        let groesse = b["pageSize"].as_u64().unwrap();
        let aufsteigend = b["sortInfo"]["order"] == "asc";
        let liste: Vec<Value> = (seite * groesse..((seite + 1) * groesse).min(gesamt))
            .map(|pos| {
                let rang = if aufsteigend { gesamt - 1 - pos } else { pos };
                let zeit = datetime!(2026-12-20 05:00 UTC)
                    - time::Duration::hours(rang as i64 * stunden_je);
                let nummer = gesamt - rang;
                json!({
                    "title": format!("VMSA-2026-{nummer:04}: Produkt"),
                    "documentId": format!("{segment}DSA{nummer}"),
                    "notificationId": nummer,
                    "affectedCve": "CVE-2026-1234",
                    "published": "17 December 2026",
                    "updated": zeit
                        .format(&time::format_description::well_known::Rfc3339)
                        .unwrap()
                        .trim_end_matches('Z'),
                    "severity": "HIGH",
                    "totalRecords": null,
                })
            })
            .collect();
        Antwort::ok(
            serde_json::to_vec(&json!({
                "success": true,
                "data": { "list": liste, "pageInfo": { "totalCount": gesamt, "currentPage": seite } },
            }))
            .unwrap(),
        )
    }
}

/// (Seite, Größe, Spalte, Reihenfolge, Segment) je Anfrage, sortiert.
fn seiten(m: &Mock) -> Vec<(u64, u64, String, String, String)> {
    let mut v: Vec<_> = m
        .anfragen()
        .iter()
        .map(|a| {
            let b = a.json();
            assert_eq!(b["searchVal"], "");
            (
                b["pageNumber"].as_u64().unwrap(),
                b["pageSize"].as_u64().unwrap(),
                b["sortInfo"]["column"].as_str().unwrap().to_owned(),
                b["sortInfo"]["order"].as_str().unwrap().to_owned(),
                b["segment"].as_str().unwrap().to_owned(),
            )
        })
        .collect();
    v.sort();
    v
}

fn neu(seite: u64) -> (u64, u64, String, String, String) {
    (seite, 100, "updated".into(), "desc".into(), "VC".into())
}

fn alt(seite: u64, segment: &str) -> (u64, u64, String, String, String) {
    (seite, 500, "published".into(), "asc".into(), segment.into())
}

#[tokio::test]
async fn broadcom_aktuell_blaettert_bis_aus_dem_fenster() {
    // Alle 2 h eine Änderung: 7 Tage = 84 Einträge, Seite 0 (100) reicht.
    let m = Mock::starten(server(1000, 2)).await;
    let a = broadcom(&m);
    let saetze = alles(&a, json!({ "art": "aktuell", "segment": "VC" }))
        .await
        .unwrap();
    assert_eq!(seiten(&m), [neu(0)]);
    assert_eq!(saetze.len(), 100);
    assert_eq!(saetze[0].schluessel, "VMSA-2026-1000");
    assert_eq!(saetze[0].quellzeit, Some(datetime!(2026-12-20 05:00 UTC)));
    assert_eq!(saetze[0].inhalt["segment"], "VC");

    // Stündlich: 7 Tage = 168 Einträge, also Seiten 0 und 1 (bis 200).
    let m = Mock::starten(server(1000, 1)).await;
    let a = broadcom(&m);
    let saetze = alles(&a, json!({ "art": "aktuell", "segment": "VC", "tage": 7 }))
        .await
        .unwrap();
    assert_eq!(seiten(&m), [neu(0), neu(1)]);
    assert_eq!(saetze.len(), 200);

    // Bestandsende vor dem Fenster: 150 Einträge, Seiten 0 und 1.
    let m = Mock::starten(server(150, 1)).await;
    let a = broadcom(&m);
    let saetze = alles(&a, json!({ "art": "aktuell", "segment": "VC", "tage": 90 }))
        .await
        .unwrap();
    assert_eq!(seiten(&m), [neu(0), neu(1)]);
    assert_eq!(saetze.len(), 150);
}

#[tokio::test]
async fn broadcom_voll_in_stuecken_aelteste_zuerst() {
    // 2 436 Einträge (wie VT): Seiten zu 500, ab Seite 1 zwei Seiten.
    let m = Mock::starten(server(2436, 1)).await;
    let a = broadcom(&m);
    let l = lieferungen(
        &a,
        json!({ "art": "voll", "segment": "VT", "start": 1, "seiten": 2 }),
    )
    .await
    .unwrap();
    assert_eq!(seiten(&m), [alt(1, "VT"), alt(2, "VT")]);
    // Herkunft: jede Seite unter ihrem Parametersatz mit Seitennummer.
    assert_eq!(
        l[0].parametersatz,
        json!({ "art": "voll", "segment": "VT", "start": 1, "seiten": 2, "seite": 1 })
    );
    assert_eq!(l[1].parametersatz["seite"], 2);
    let saetze: Vec<Datensatz> = l.iter().flat_map(|l| a.zerlegen(l).unwrap()).collect();
    assert_eq!(saetze.len(), 1000);
    // Älteste zuerst: Position 500 ist die 501. Advisory.
    assert_eq!(saetze[0].schluessel, "VMSA-2026-0501");
    assert_eq!(saetze[0].inhalt["segment"], "VT");

    // Ganzes Segment mit Standardwerten: Seiten 0 bis 4 (die letzte kürzer).
    let m = Mock::starten(server(2436, 1)).await;
    let a = broadcom(&m);
    let saetze = alles(&a, json!({ "art": "voll", "segment": "VT" }))
        .await
        .unwrap();
    assert_eq!(seiten(&m), (0..5).map(|s| alt(s, "VT")).collect::<Vec<_>>());
    assert_eq!(saetze.len(), 2436);

    // Stück hinter dem Bestand: nur die leere erste Seite.
    let m = Mock::starten(server(347, 1)).await;
    let a = broadcom(&m);
    let saetze = alles(&a, json!({ "art": "voll", "segment": "VC", "start": 3 }))
        .await
        .unwrap();
    assert!(saetze.is_empty());
    assert_eq!(seiten(&m), [alt(3, "VC")]);
}

#[tokio::test]
async fn broadcom_echte_seite_als_post() {
    let m =
        Mock::starten(|_| Antwort::ok(BC_VC).mit_kopf("Content-Type", "text/html;charset=UTF-8"))
            .await;
    let a = broadcom(&m);
    // Die echte Seite hat 3 Einträge (< 100): kein Weiterblättern.
    let saetze = alles(&a, json!({ "art": "aktuell", "segment": "VC" }))
        .await
        .unwrap();
    let ids: Vec<&str> = saetze.iter().map(|s| s.schluessel.as_str()).collect();
    assert_eq!(ids, ["VMSA-2026-0012", "VMSA-2026-0013", "VMSA-2026-0009"]);
    let anfragen = m.anfragen();
    assert_eq!(anfragen.len(), 1);
    let r = &anfragen[0];
    assert_eq!(r.methode, "POST");
    assert_eq!(r.pfad, "/securityadvisory/getSecurityAdvisoryList");
    assert_eq!(r.kopf["content-type"], "application/json");
    assert_eq!(r.kopf["accept"], "application/json");
    assert!(r.kopf["user-agent"].starts_with("quellwerk/"));
    assert_eq!(
        r.json(),
        json!({
            "pageNumber": 0, "pageSize": 100, "searchVal": "", "segment": "VC",
            "sortInfo": { "column": "updated", "order": "desc" },
        })
    );
}

#[tokio::test]
async fn broadcom_leeres_segment_und_fehlerantwort() {
    // Ein Segment ohne Einträge (die API meldet unbekannte so) ist ein Fehler.
    let m = Mock::starten(server(0, 1)).await;
    let a = broadcom(&m);
    let e = alles(&a, json!({ "art": "aktuell", "segment": "VE" }))
        .await
        .unwrap_err();
    assert!(matches!(e, AbrufFehler::Zerlegen(_)), "{e:?}");
    let m = Mock::starten(|_| Antwort::ok(&br#"{"success":false,"data":null}"#[..])).await;
    let a = broadcom(&m);
    let e = alles(&a, json!({ "art": "voll", "segment": "VA" }))
        .await
        .unwrap_err();
    assert!(matches!(e, AbrufFehler::Zerlegen(_)), "{e:?}");
}

#[tokio::test]
async fn broadcom_falsche_parametersaetze() {
    let m = Mock::starten(server(10, 1)).await;
    let a = broadcom(&m);
    for p in [
        json!({}),
        json!({ "art": "aktuell" }),
        json!({ "art": "aktuell", "segment": "" }),
        json!({ "art": "aktuell", "segment": "XX" }),
        json!({ "art": "aktuell", "segment": "vc" }),
        json!({ "art": "aktuell", "segment": "VC", "tage": 0 }),
        json!({ "art": "aktuell", "segment": "VC", "tage": 91 }),
        json!({ "art": "aktuell", "segment": "VC", "start": 0 }),
        json!({ "art": "voll", "segment": "VT", "seiten": 21 }),
        json!({ "art": "voll", "segment": "VT", "start": -1 }),
        json!({ "art": "neu", "segment": "VC" }),
    ] {
        let e = alles(&a, p.clone()).await.unwrap_err();
        assert!(matches!(e, AbrufFehler::Parametersatz(_)), "{p}: {e:?}");
    }
    assert!(m.anfragen().is_empty());
}

// --- Fortinet -----------------------------------------------------------------

fn simuhr() -> Arc<Simuhr> {
    Arc::new(Simuhr::neu(datetime!(2026-12-20 06:00 UTC)))
}

/// Feed mit CSAF-Links auf den Mock (der fremde Host bleibt fremd); unter
/// `/psirt/` gibt es nur das Dokument zu FG-IR-26-280, sonst 404.
/// `falsche_id`: das Dokument weist sich mit einer anderen Kennung aus.
async fn fortinet_mock(falsche_id: bool) -> Mock {
    Mock::starten(move |a| {
        if a.pfad == "/rss/ir.xml" {
            // Die Basis kennt der Handler erst über den Host-Kopf.
            let basis = format!("http://{}", a.kopf["host"]);
            let feed = FORTI.replace(
                "https://filestore.fortinet.com/fortiguard/psirt/",
                &format!("{basis}/psirt/"),
            );
            Antwort::ok(feed.into_bytes())
        } else if a.pfad.starts_with("/psirt/") && a.pfad.ends_with("_fg-ir-26-280.json") {
            if falsche_id {
                let t = String::from_utf8(FORTI_CSAF.to_vec())
                    .unwrap()
                    .replace("\"FG-IR-26-280\"", "\"FG-IR-26-999\"");
                Antwort::ok(t.into_bytes())
            } else {
                Antwort::ok(FORTI_CSAF)
            }
        } else {
            Antwort::status(404)
        }
    })
    .await
}

fn fortinet(m: &Mock) -> Arc<dyn Abrufer> {
    Arc::new(
        FortinetPsirt::neu(
            "fortinet_psirt",
            "fortinet",
            &format!("{}/rss/ir.xml", m.basis),
            &format!("{}/psirt/", m.basis),
            simuhr(),
            http(),
        )
        .mit_wiederholung(SCHNELL),
    )
}

#[tokio::test]
async fn fortinet_csaf_im_fenster_fremde_links_nie() {
    let m = fortinet_mock(false).await;
    let a = fortinet(&m);
    let saetze = alles(&a, json!({ "art": "aktuell", "tage": 14 }))
        .await
        .unwrap();
    let pfade: Vec<String> = m.anfragen().into_iter().map(|a| a.pfad).collect();
    // Feed + drei CSAF-Dokumente; der fremde Host wird nie gefragt.
    assert_eq!(pfade.len(), 4, "{pfade:?}");
    assert_eq!(pfade[0], "/rss/ir.xml");
    assert!(pfade[1..].iter().all(|p| p.starts_with("/psirt/")));
    assert!(!pfade.iter().any(|p| p.contains("fg-ir-26-291")));
    let mut ids: Vec<(&str, &str)> = saetze
        .iter()
        .map(|s| {
            (
                s.schluessel.as_str(),
                s.inhalt["herkunft"].as_str().unwrap(),
            )
        })
        .collect();
    ids.sort();
    // 280 aus dem CSAF, 292/297 fehlen (404), 293 ohne und 291 mit fremdem
    // Link aus dem Feed.
    assert_eq!(
        ids,
        [
            ("FG-IR-26-280", "csaf"),
            ("FG-IR-26-291", "feed"),
            ("FG-IR-26-293", "feed")
        ]
    );
    let csaf = saetze
        .iter()
        .find(|s| s.schluessel == "FG-IR-26-280")
        .unwrap();
    assert!(!csaf.inhalt["cves"].as_array().unwrap().is_empty());
}

#[tokio::test]
async fn fortinet_fenster_und_parametersaetze() {
    let m = fortinet_mock(false).await;
    let a = fortinet(&m);
    // Nur FG-IR-26-280 (Revised 18.12.) liegt in den letzten 5 Tagen.
    let l = lieferungen(&a, json!({ "art": "aktuell", "tage": 5 }))
        .await
        .unwrap();
    assert_eq!(l.len(), 2);
    assert_eq!(l[1].parametersatz["advisory"], "FG-IR-26-280");
    assert_eq!(m.anfragen().len(), 2);
    let m = fortinet_mock(false).await;
    let a = fortinet(&m);
    lieferungen(&a, json!({ "art": "voll" })).await.unwrap();
    assert_eq!(m.anfragen().len(), 4);
    for p in [
        json!({}),
        json!({ "art": "aktuell", "tage": 0 }),
        json!({ "art": "aktuell", "tage": 366 }),
        json!({ "art": "voll", "tage": 3 }),
    ] {
        let e = lieferungen(&a, p.clone()).await.unwrap_err();
        assert!(matches!(e, AbrufFehler::Parametersatz(_)), "{p}: {e:?}");
    }
}

#[tokio::test]
async fn fortinet_dokument_mit_fremder_kennung_ergibt_keinen_satz() {
    let m = fortinet_mock(true).await;
    let a = fortinet(&m);
    let saetze = alles(&a, json!({ "art": "aktuell", "tage": 5 }))
        .await
        .unwrap();
    assert!(
        saetze.iter().all(|s| s.inhalt["herkunft"] == "feed"),
        "{saetze:?}"
    );
    assert!(!saetze.iter().any(|s| s.schluessel == "FG-IR-26-280"));
}

// --- Oracle -------------------------------------------------------------------

fn oracle(m: &Mock) -> Arc<dyn Abrufer> {
    Arc::new(
        OracleCpu::neu(
            "oracle_cpu",
            "oracle",
            &format!("{}/rss-otn-sec.xml", m.basis),
            &format!("{}/docs/", m.basis),
            simuhr(),
            http(),
        )
        .mit_wiederholung(SCHNELL),
    )
}

async fn oracle_mock() -> Mock {
    Mock::starten(|a| match a.pfad.as_str() {
        "/rss-otn-sec.xml" => Antwort::ok(ORACLE),
        "/docs/cspunov2026csaf.json" => Antwort::ok(ORACLE_CSAF),
        _ => Antwort::status(404),
    })
    .await
}

#[tokio::test]
async fn oracle_aktuell_csaf_aus_guid_alerts_aus_feed() {
    let m = oracle_mock().await;
    let a = oracle(&m);
    let saetze = alles(&a, json!({ "art": "aktuell", "tage": 45 }))
        .await
        .unwrap();
    let pfade: Vec<String> = m.anfragen().into_iter().map(|a| a.pfad).collect();
    // Dezember und November liegen im Fenster, Oktober nicht.
    assert_eq!(
        pfade,
        [
            "/rss-otn-sec.xml",
            "/docs/cspudec2026csaf.json",
            "/docs/cspunov2026csaf.json"
        ]
    );
    let mut ids: Vec<&str> = saetze.iter().map(|s| s.schluessel.as_str()).collect();
    ids.sort();
    assert_eq!(ids.len(), 5, "{ids:?}");
    assert!(ids.contains(&"cspunov2026"));
    assert!(ids.contains(&"alert-cve-2026-35273"));
    // CPUs mit CSAF kommen nie aus dem Feed, auch ausserhalb des Fensters.
    assert!(!ids.contains(&"cpuoct2026"));
    let nov = saetze
        .iter()
        .find(|s| s.schluessel == "cspunov2026")
        .unwrap();
    assert_eq!(nov.inhalt["herkunft"], "csaf");
}

#[tokio::test]
async fn oracle_voll_je_jahr_und_parametersaetze() {
    let m = oracle_mock().await;
    let a = oracle(&m);
    let l = lieferungen(&a, json!({ "art": "voll", "jahr": 2026 }))
        .await
        .unwrap();
    // Feed + Dezember, November, Oktober.
    assert_eq!(l.len(), 4);
    assert_eq!(m.anfragen().len(), 4);
    let m = oracle_mock().await;
    let a = oracle(&m);
    let l = lieferungen(&a, json!({ "art": "voll", "jahr": 2025 }))
        .await
        .unwrap();
    assert_eq!(l.len(), 1);
    for p in [
        json!({}),
        json!({ "art": "voll" }),
        json!({ "art": "voll", "jahr": 2021 }),
        json!({ "art": "aktuell", "tage": 401 }),
    ] {
        let e = lieferungen(&a, p.clone()).await.unwrap_err();
        assert!(matches!(e, AbrufFehler::Parametersatz(_)), "{p}: {e:?}");
    }
}

// --- Ivanti -------------------------------------------------------------------

#[tokio::test]
async fn ivanti_ganzer_feed() {
    let m = Mock::starten(|_| Antwort::ok(IVANTI)).await;
    let a: Arc<dyn Abrufer> = Arc::new(
        IvantiAdvisory::neu(
            "ivanti_advisory",
            "ivanti",
            &format!("{}/blog/topics/security-advisory/rss", m.basis),
            http(),
        )
        .mit_wiederholung(SCHNELL),
    );
    let saetze = alles(&a, json!({})).await.unwrap();
    assert_eq!(saetze.len(), 3);
    assert!(saetze.iter().all(|s| s.quellzeit.is_some()));
    assert_eq!(m.anfragen().len(), 1);
    let e = alles(&a, json!({ "art": "voll" })).await.unwrap_err();
    assert!(matches!(e, AbrufFehler::Parametersatz(_)), "{e:?}");
}
