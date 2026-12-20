//! Echte Abrufer gegen einen lokalen HTTP-Server: Blättern, Änderungsfenster,
//! Quartale, Wiederholung nach 429/5xx, Anbieterlimit, Geheimnisse.
//! Echte Zeit (kein `start_paused`: echte Sockets und Zeitlimits).

mod mock;

use std::collections::{BTreeSet, HashMap};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use abrufer::fake::RamBuch;
use abrufer::http::{Geheimnis, Http, HttpKonfig};
use abrufer::quellen::{CisaKev, CveOrg, CveVorrat, Nvd, VulnCheck};
use abrufer::{
    AbrufFehler, Abrufer, AnbieterKonfig, Auftrag, Ausloeser, Datensatz, IntakeBuch, IntakeStand,
    IntakeStatus, Limits, Simuhr, Wiederholung, Zukunft, abrufen,
};
use mock::{Antwort, Mock};
use serde_json::{Value, json};
use time::macros::datetime;

const KEV: &[u8] = include_bytes!("../../parser/tests/fixtures/cisa_kev.json");
const CVE_ORG: &[u8] = include_bytes!("../../parser/tests/fixtures/cve_org.json");
const NVD_CVE: &[u8] = include_bytes!("../../parser/tests/fixtures/nvd_cve.json");
const NVD_ZAHL: &[u8] = include_bytes!("../../parser/tests/fixtures/nvd_zahl.json");
const VC_META: &[u8] = include_bytes!("../../parser/tests/fixtures/vulncheck_backup.json");
const VC_ZIP: &[u8] = include_bytes!("../../parser/tests/fixtures/vulncheck_kev.zip");

const SCHNELL: Wiederholung = Wiederholung {
    versuche: 3,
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

fn limits(anbieter: &str, anfragen: u32, fenster: Duration, parallel: usize) -> Arc<Limits> {
    let mut m = HashMap::new();
    m.insert(
        anbieter.to_owned(),
        AnbieterKonfig {
            anfragen,
            fenster,
            parallel,
        },
    );
    Arc::new(Limits::neu(8, m, AnbieterKonfig::VORSICHTIG))
}

fn offen(anbieter: &str) -> Arc<Limits> {
    limits(anbieter, 1000, Duration::from_secs(1), 8)
}

fn auftrag(p: Value) -> Auftrag {
    Auftrag { parametersatz: p }
}

async fn alles(
    limits: &Arc<Limits>,
    a: &Arc<dyn Abrufer>,
    p: Value,
) -> Result<Vec<Datensatz>, AbrufFehler> {
    let mut saetze = Vec::new();
    for l in abrufen(limits, a, &auftrag(p)).await? {
        saetze.extend(a.zerlegen(&l)?);
    }
    Ok(saetze)
}

fn nvd(basis: &str, schluessel: Option<&str>) -> Nvd {
    Nvd::neu(
        "nvd",
        "nist",
        &format!("{basis}/rest/json/cves/2.0"),
        schluessel.and_then(Geheimnis::neu),
        Arc::new(Simuhr::neu(datetime!(2026-12-14 06:00 UTC))),
        http(),
    )
    .mit_wiederholung(SCHNELL)
}

/// NVD-Seite mit `anzahl` CVEs ab `start` von insgesamt `gesamt`.
fn nvd_seite(start: u64, anzahl: u64, gesamt: u64) -> Vec<u8> {
    let v: Vec<Value> = (start..start + anzahl)
        .map(|i| {
            json!({ "cve": {
                "id": format!("CVE-2026-{:05}", i + 1),
                "published": "2026-12-01T10:00:00.000",
                "lastModified": "2026-12-10T10:00:00.000",
            }})
        })
        .collect();
    serde_json::to_vec(&json!({
        "resultsPerPage": anzahl, "startIndex": start, "totalResults": gesamt,
        "format": "NVD_CVE", "version": "2.0", "vulnerabilities": v,
    }))
    .unwrap()
}

/// Server, der NVD-Änderungsabfragen seitenweise beantwortet.
async fn nvd_server(gesamt: u64, verzoegerung: Duration) -> Mock {
    Mock::starten(move |a| {
        let start: u64 = a.param("startIndex").unwrap_or("0").parse().unwrap();
        let je: u64 = a.param("resultsPerPage").unwrap_or("2000").parse().unwrap();
        let anzahl = je.min(gesamt.saturating_sub(start));
        Antwort::ok(nvd_seite(start, anzahl, gesamt)).verzoegert(verzoegerung)
    })
    .await
}

#[tokio::test]
async fn kev_gesamtdatei() {
    let m = Mock::starten(|_| Antwort::ok(KEV)).await;
    let a: Arc<dyn Abrufer> = Arc::new(
        CisaKev::neu("cisa_kev", "cisa", &format!("{}/kev.json", m.basis), http())
            .mit_wiederholung(SCHNELL),
    );
    let saetze = alles(&offen("cisa"), &a, json!({})).await.unwrap();
    assert_eq!(saetze.len(), 4);
    assert_eq!(m.anfragen().len(), 1);
    assert_eq!(m.anfragen()[0].pfad, "/kev.json");
}

#[tokio::test]
async fn nvd_blaettert_parallel_bis_zum_anbieterlimit() {
    let m = nvd_server(9, Duration::from_millis(50)).await;
    let a: Arc<dyn Abrufer> = Arc::new(nvd(&m.basis, None).mit_seitengroesse(2));
    let saetze = alles(
        &limits("nist", 100, Duration::from_secs(1), 2),
        &a,
        json!({ "art": "geaendert", "tage": 8 }),
    )
    .await
    .unwrap();
    // 9 Treffer, Seiten zu 2: startIndex 0, 2, 4, 6, 8.
    let starts: BTreeSet<String> = m
        .anfragen()
        .iter()
        .map(|a| a.param("startIndex").unwrap().to_owned())
        .collect();
    assert_eq!(starts, ["0", "2", "4", "6", "8"].map(String::from).into());
    let schluessel: BTreeSet<_> = saetze.iter().map(|s| s.schluessel.clone()).collect();
    assert_eq!(schluessel.len(), 9);
    // Folgeseiten liefen parallel, aber nie mehr als `parallel = 2`.
    assert_eq!(m.spitze(), 2, "Spitze {}", m.spitze());
}

#[tokio::test]
async fn nvd_vollbestand_in_stuecken_ohne_datumsfilter() {
    let m = nvd_server(9, Duration::ZERO).await;
    let a: Arc<dyn Abrufer> = Arc::new(nvd(&m.basis, None).mit_seitengroesse(2));
    let starts = |m: &Mock| -> Vec<u64> {
        let mut v: Vec<u64> = m
            .anfragen()
            .iter()
            .map(|a| a.param("startIndex").unwrap().parse().unwrap())
            .collect();
        v.sort();
        v
    };
    // Stück 1: zwei Seiten ab 0 (Seiten zu 2) → CVEs 1..=4.
    let s1 = alles(&offen("nist"), &a, json!({ "art": "voll", "seiten": 2 }))
        .await
        .unwrap();
    assert_eq!(starts(&m), vec![0, 2]);
    for an in m.anfragen() {
        assert!(an.param("lastModStartDate").is_none());
        assert!(an.param("pubStartDate").is_none());
    }
    // Stück 3 (ab 8): an totalResults = 9 gekappt, eine Seite.
    let s3 = alles(
        &offen("nist"),
        &a,
        json!({ "art": "voll", "start": 8, "seiten": 2 }),
    )
    .await
    .unwrap();
    assert_eq!(starts(&m), vec![0, 2, 8]);
    let mut schluessel: Vec<_> = s1.iter().chain(&s3).map(|s| s.schluessel.clone()).collect();
    schluessel.sort();
    assert_eq!(
        schluessel,
        [
            "CVE-2026-00001",
            "CVE-2026-00002",
            "CVE-2026-00003",
            "CVE-2026-00004",
            "CVE-2026-00009"
        ]
    );
    // Stück jenseits des Bestands: nur die leere erste Seite.
    let leer = alles(
        &offen("nist"),
        &a,
        json!({ "art": "voll", "start": 20, "seiten": 2 }),
    )
    .await
    .unwrap();
    assert!(leer.is_empty());
    assert_eq!(starts(&m), vec![0, 2, 8, 20]);
}

#[tokio::test]
async fn nvd_vollbestand_ungueltige_parameter() {
    let m = nvd_server(9, Duration::ZERO).await;
    let a: Arc<dyn Abrufer> = Arc::new(nvd(&m.basis, None));
    for p in [
        json!({ "art": "voll", "seiten": 0 }),
        json!({ "art": "voll", "seiten": 51 }),
        json!({ "art": "voll", "start": -1 }),
        json!({ "art": "voll", "start": "0" }),
    ] {
        let e = alles(&offen("nist"), &a, p.clone()).await.unwrap_err();
        assert!(matches!(e, AbrufFehler::Parametersatz(_)), "{p}: {e}");
    }
    assert!(m.anfragen().is_empty());
}

#[tokio::test]
async fn nvd_aenderungsfenster_hoechstens_120_tage() {
    let m = nvd_server(0, Duration::ZERO).await;
    let a: Arc<dyn Abrufer> = Arc::new(nvd(&m.basis, None));
    let saetze = alles(
        &offen("nist"),
        &a,
        json!({ "art": "geaendert", "tage": 200 }),
    )
    .await
    .unwrap();
    assert!(saetze.is_empty());
    let mut fenster: Vec<(String, String)> = m
        .anfragen()
        .iter()
        .map(|a| {
            (
                a.param("lastModStartDate").unwrap().to_owned(),
                a.param("lastModEndDate").unwrap().to_owned(),
            )
        })
        .collect();
    fenster.sort();
    assert_eq!(
        fenster,
        vec![
            (
                "2026-05-28T06:00:00.000Z".into(),
                "2026-09-25T06:00:00.000Z".into()
            ),
            (
                "2026-09-25T06:00:00.000Z".into(),
                "2026-12-14T06:00:00.000Z".into()
            ),
        ]
    );
}

/// Buch mit einem erfolgreichen Intake für Quelle und Parametersatz.
async fn buch_mit_erfolg(p: &Value, abgerufen: time::OffsetDateTime) -> Arc<RamBuch> {
    let buch = RamBuch::neu();
    let mut stand = IntakeStand {
        id: 0,
        quelle: "nvd".into(),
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

/// lastMod-Fenster aller Anfragen, sortiert.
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
    f
}

/// Letzter Erfolg vor 20 Tagen (Ausfall länger als der feste Rückblick von 8
/// Tagen): das Fenster beginnt beim letzten Erfolg minus einer Stunde.
#[tokio::test]
async fn nvd_aenderungen_seit_letztem_erfolg_ohne_luecke() {
    let p = json!({ "art": "geaendert", "tage": 8 });
    let buch = buch_mit_erfolg(&p, datetime!(2026-11-24 06:00 UTC)).await;
    let m = nvd_server(0, Duration::ZERO).await;
    let a: Arc<dyn Abrufer> = Arc::new(nvd(&m.basis, None).mit_buch(buch));
    alles(&offen("nist"), &a, p).await.unwrap();
    assert_eq!(
        lastmod_fenster(&m),
        vec![(
            "2026-11-24T05:00:00.000Z".into(),
            "2026-12-14T06:00:00.000Z".into()
        )]
    );
}

/// Letzter Erfolg vor 200 Tagen: lückenlos in Fenster zu höchstens 120 Tagen.
/// Ohne Erfolg im Buch gilt der feste Rückblick.
#[tokio::test]
async fn nvd_langer_ausfall_geteilt_ohne_erfolg_fester_rueckblick() {
    let p = json!({ "art": "geaendert", "tage": 8, "ueberlappung_s": 0 });
    let buch = buch_mit_erfolg(&p, datetime!(2026-05-28 06:00 UTC)).await;
    let m = nvd_server(0, Duration::ZERO).await;
    let a: Arc<dyn Abrufer> = Arc::new(nvd(&m.basis, None).mit_buch(buch));
    alles(&offen("nist"), &a, p.clone()).await.unwrap();
    assert_eq!(
        lastmod_fenster(&m),
        vec![
            (
                "2026-05-28T06:00:00.000Z".into(),
                "2026-09-25T06:00:00.000Z".into()
            ),
            (
                "2026-09-25T06:00:00.000Z".into(),
                "2026-12-14T06:00:00.000Z".into()
            ),
        ]
    );

    // Anderer Parametersatz im Buch zählt nicht: fester Rückblick von 8 Tagen.
    let buch = buch_mit_erfolg(
        &json!({ "art": "quartale_aktuell" }),
        datetime!(2026-12-13 06:00 UTC),
    )
    .await;
    let m = nvd_server(0, Duration::ZERO).await;
    let a: Arc<dyn Abrufer> = Arc::new(nvd(&m.basis, None).mit_buch(buch));
    alles(&offen("nist"), &a, p).await.unwrap();
    assert_eq!(
        lastmod_fenster(&m),
        vec![(
            "2026-12-06T06:00:00.000Z".into(),
            "2026-12-14T06:00:00.000Z".into()
        )]
    );
}

#[tokio::test]
async fn nvd_quartale_und_einzel_cve_mit_schluessel() {
    let m = Mock::starten(|a| {
        if a.param("cveId").is_some() {
            Antwort::ok(NVD_CVE)
        } else {
            Antwort::ok(NVD_ZAHL)
        }
    })
    .await;
    let n = nvd(&m.basis, Some("nvd-schluessel"));
    assert!(!format!("{n:?}").contains("nvd-schluessel"));
    let a: Arc<dyn Abrufer> = Arc::new(n);
    let l = offen("nist");

    let saetze = alles(&l, &a, json!({ "art": "quartale_aktuell" }))
        .await
        .unwrap();
    let schluessel: BTreeSet<_> = saetze.iter().map(|s| s.schluessel.as_str()).collect();
    assert_eq!(
        schluessel,
        ["quartal:2026-Q2", "quartal:2026-Q3", "quartal:2026-Q4"].into()
    );
    let q4 = m
        .anfragen()
        .into_iter()
        .find(|a| a.param("pubStartDate") == Some("2026-10-01T00:00:00.000"))
        .expect("Abfrage Q4");
    assert_eq!(q4.param("pubEndDate"), Some("2026-12-31T23:59:59.999"));
    assert_eq!(q4.param("resultsPerPage"), Some("1"));

    let saetze = alles(&l, &a, json!({ "art": "wochen_aktuell", "wochen": 2 }))
        .await
        .unwrap();
    let schluessel: BTreeSet<_> = saetze.iter().map(|s| s.schluessel.as_str()).collect();
    assert_eq!(
        schluessel,
        [
            "zeitraum:2026-12-07..2026-12-13",
            "zeitraum:2026-12-14..2026-12-20"
        ]
        .into()
    );
    assert!(
        alles(&l, &a, json!({ "art": "wochen_aktuell", "wochen": 0 }))
            .await
            .is_err()
    );

    let saetze = alles(&l, &a, json!({ "cve": "CVE-2024-3400" }))
        .await
        .unwrap();
    assert_eq!(saetze[0].schluessel, "CVE-2024-3400");
    // API-Schlüssel als Kopfzeile, nie in der Adresse.
    for anfrage in m.anfragen() {
        assert_eq!(
            anfrage.kopf.get("apikey").map(String::as_str),
            Some("nvd-schluessel")
        );
        assert!(
            !anfrage
                .abfrage
                .values()
                .any(|v| v.contains("nvd-schluessel"))
        );
    }
}

#[tokio::test]
async fn nvd_ohne_schluessel_ohne_kopfzeile() {
    let m = Mock::starten(|_| Antwort::ok(NVD_CVE)).await;
    let a: Arc<dyn Abrufer> = Arc::new(nvd(&m.basis, None));
    alles(&offen("nist"), &a, json!({ "cve": "CVE-2024-3400" }))
        .await
        .unwrap();
    assert!(!m.anfragen()[0].kopf.contains_key("apikey"));
}

#[tokio::test]
async fn wiederholung_nach_429_und_5xx() {
    let zaehler = Arc::new(AtomicUsize::new(0));
    let z = Arc::clone(&zaehler);
    let m = Mock::starten(move |_| match z.fetch_add(1, Ordering::SeqCst) {
        0 => Antwort::status(429).mit_kopf("Retry-After", "0"),
        1 => Antwort::status(503),
        _ => Antwort::ok(KEV),
    })
    .await;
    let a: Arc<dyn Abrufer> =
        Arc::new(CisaKev::neu("cisa_kev", "cisa", &m.basis, http()).mit_wiederholung(SCHNELL));
    let saetze = alles(&offen("cisa"), &a, json!({})).await.unwrap();
    assert_eq!(saetze.len(), 4);
    assert_eq!(m.anfragen().len(), 3);
}

#[tokio::test]
async fn dauerhafter_5xx_gibt_nach_den_versuchen_auf() {
    let m = Mock::starten(|_| Antwort::status(500)).await;
    let a: Arc<dyn Abrufer> =
        Arc::new(CisaKev::neu("cisa_kev", "cisa", &m.basis, http()).mit_wiederholung(SCHNELL));
    let e = alles(&offen("cisa"), &a, json!({})).await.unwrap_err();
    assert!(matches!(e, AbrufFehler::Wiederholbar { .. }), "{e}");
    assert_eq!(m.anfragen().len(), 1 + SCHNELL.versuche as usize);
}

#[tokio::test]
async fn andere_4xx_werden_nicht_wiederholt() {
    let m = Mock::starten(|_| Antwort::status(403)).await;
    let a: Arc<dyn Abrufer> =
        Arc::new(CisaKev::neu("cisa_kev", "cisa", &m.basis, http()).mit_wiederholung(SCHNELL));
    let e = alles(&offen("cisa"), &a, json!({})).await.unwrap_err();
    assert!(matches!(e, AbrufFehler::Abruf { .. }), "{e}");
    assert_eq!(m.anfragen().len(), 1);
}

/// Wiederholungen holen je Versuch eine neue Erlaubnis: auch mit 429 bleibt
/// das gleitende Anbieterlimit eingehalten.
#[tokio::test]
async fn anbieterlimit_gilt_auch_fuer_wiederholungen() {
    let fenster = Duration::from_millis(400);
    let zaehler = Arc::new(AtomicUsize::new(0));
    let z = Arc::clone(&zaehler);
    let m = Mock::starten(move |a| {
        // Jede zweite Anfrage wird zunächst mit 429 abgewiesen.
        if z.fetch_add(1, Ordering::SeqCst) % 2 == 1 {
            return Antwort::status(429).mit_kopf("Retry-After", "0");
        }
        let start: u64 = a.param("startIndex").unwrap().parse().unwrap();
        Antwort::ok(nvd_seite(start, 1u64.min(6 - start), 6))
    })
    .await;
    let a: Arc<dyn Abrufer> = Arc::new(nvd(&m.basis, None).mit_seitengroesse(1).mit_wiederholung(
        Wiederholung {
            versuche: 5,
            ..SCHNELL
        },
    ));
    let saetze = alles(
        &limits("nist", 3, fenster, 4),
        &a,
        json!({ "art": "geaendert", "tage": 1 }),
    )
    .await
    .unwrap();
    assert_eq!(saetze.len(), 6);
    assert!(m.anfragen().len() > 6, "es gab Wiederholungen");
    // Der Server sieht die Anfragen einige Millisekunden nach der Vergabe der
    // Marke (Verbindungsaufbau schwankt); gemessen wird darum mit 50 ms Spiel.
    // Ohne Limit kämen alle Seiten und Wiederholungen weit innerhalb davon an.
    let messfenster = fenster - Duration::from_millis(50);
    assert!(
        m.max_im_fenster(messfenster) <= 3,
        "{} Anfragen in {messfenster:?}",
        m.max_im_fenster(messfenster)
    );
}

#[tokio::test]
async fn vulncheck_token_nur_an_die_api() {
    let dl = Mock::starten(|_| Antwort::ok(VC_ZIP)).await;
    let download = format!("{}/vulncheck-kev.zip?X-Amz-Signature=geheim", dl.basis);
    let meta = String::from_utf8(VC_META.to_vec()).unwrap().replace(
        "https://downloads.example.org/vulncheck-kev.zip?X-Amz-Signature=platzhalter&X-Amz-Expires=900",
        &download,
    );
    let api = Mock::starten(move |_| Antwort::ok(meta.clone())).await;
    let api_url = format!("{}/v3/backup/vulncheck-kev", api.basis);
    let vc = VulnCheck::neu(
        "vulncheck_kev",
        "vulncheck",
        &api_url,
        Geheimnis::neu("vc-token").unwrap(),
        http(),
    )
    .mit_wiederholung(SCHNELL);
    assert!(!format!("{vc:?}").contains("vc-token"));
    let a: Arc<dyn Abrufer> = Arc::new(vc);
    let lieferungen = abrufen(&offen("vulncheck"), &a, &Auftrag::default())
        .await
        .unwrap();
    assert_eq!(lieferungen.len(), 2);
    assert_eq!(
        api.anfragen()[0]
            .kopf
            .get("authorization")
            .map(String::as_str),
        Some("Bearer vc-token")
    );
    let dl_anfrage = &dl.anfragen()[0];
    assert!(!dl_anfrage.kopf.contains_key("authorization"));
    assert_eq!(dl_anfrage.param("X-Amz-Signature"), Some("geheim"));
    // Weder Herkunft noch abgelegte Metadaten tragen die Signatur.
    for l in &lieferungen {
        assert!(!l.url.contains("geheim"), "{}", l.url);
        assert!(!String::from_utf8_lossy(&l.inhalt).contains("geheim"));
    }
    let saetze: Vec<_> = lieferungen
        .iter()
        .flat_map(|l| a.zerlegen(l).unwrap())
        .collect();
    assert_eq!(saetze.len(), 3);
}

#[tokio::test]
async fn cve_org_stapel_mit_unbekannter_cve() {
    let m = Mock::starten(|a| {
        if a.pfad.ends_with("CVE-2024-3400") {
            Antwort::ok(CVE_ORG)
        } else {
            Antwort::status(404)
        }
    })
    .await;
    let a: Arc<dyn Abrufer> = Arc::new(
        CveOrg::neu("cve_org", "mitre", &format!("{}/api/cve", m.basis), http())
            .mit_wiederholung(SCHNELL),
    );
    let saetze = alles(
        &offen("mitre"),
        &a,
        json!({ "cves": ["CVE-2024-3400", "CVE-2099-0001", "kaputt"] }),
    )
    .await
    .unwrap();
    assert_eq!(saetze.len(), 1);
    assert_eq!(saetze[0].schluessel, "CVE-2024-3400");
    // Die ungültige ID wird gar nicht erst abgefragt.
    assert_eq!(m.anfragen().len(), 2);
    assert!(
        m.anfragen()
            .iter()
            .all(|a| a.pfad.starts_with("/api/cve/CVE-"))
    );
}

#[tokio::test]
async fn fehlformat_ist_fehler() {
    let m = Mock::starten(|_| Antwort::ok("<html>Wartung</html>")).await;
    let a: Arc<dyn Abrufer> = Arc::new(CisaKev::neu("cisa_kev", "cisa", &m.basis, http()));
    let e = alles(&offen("cisa"), &a, json!({})).await.unwrap_err();
    assert!(matches!(e, AbrufFehler::Zerlegen(_)), "{e}");
}

/// Fester CVE-Vorrat; merkt sich die verlangte Nachprüffrist und die als
/// unbekannt gemeldeten CVEs.
#[derive(Default)]
struct Vorrat(
    Vec<String>,
    std::sync::Mutex<Option<Duration>>,
    std::sync::Mutex<Vec<String>>,
);

impl CveVorrat for Vorrat {
    fn kev_faellig<'a>(
        &'a self,
        nachpruefen: Duration,
    ) -> Zukunft<'a, Result<Vec<String>, AbrufFehler>> {
        *self.1.lock().unwrap() = Some(nachpruefen);
        Box::pin(async move { Ok(self.0.clone()) })
    }

    fn nicht_gefunden<'a>(&'a self, cve: &'a str) -> Zukunft<'a, Result<(), AbrufFehler>> {
        self.2.lock().unwrap().push(cve.to_owned());
        Box::pin(async { Ok(()) })
    }
}

/// 404 von CVE.org geht an den Vorrat (dort Rückoff), gefundene nicht.
#[tokio::test]
async fn cve_org_meldet_unbekannte_cves_an_den_vorrat() {
    let m = Mock::starten(|a| {
        if a.pfad.ends_with("CVE-2024-3400") {
            Antwort::ok(CVE_ORG)
        } else {
            Antwort::status(404)
        }
    })
    .await;
    let vorrat = Arc::new(Vorrat(
        vec!["CVE-2024-3400".into(), "CVE-2099-0001".into()],
        Default::default(),
        Default::default(),
    ));
    let a: Arc<dyn Abrufer> = Arc::new(
        CveOrg::neu("cve_org", "mitre", &format!("{}/api/cve/", m.basis), http())
            .mit_vorrat(vorrat.clone()),
    );
    let saetze = alles(&offen("mitre"), &a, json!({ "art": "kev" }))
        .await
        .unwrap();
    assert_eq!(saetze.len(), 1);
    assert_eq!(*vorrat.2.lock().unwrap(), ["CVE-2099-0001"]);
}

#[tokio::test]
async fn cve_org_kev_cves_aus_dem_vorrat_je_seite_eigener_parametersatz() {
    let m = Mock::starten(|_| Antwort::ok(CVE_ORG)).await;
    let vorrat = Arc::new(Vorrat(
        vec!["CVE-2024-3400".into(), "CVE-2024-0001".into()],
        Default::default(),
        Default::default(),
    ));
    let a: Arc<dyn Abrufer> = Arc::new(
        CveOrg::neu("cve_org", "mitre", &format!("{}/api/cve/", m.basis), http())
            .mit_vorrat(vorrat.clone()),
    );
    let lieferungen = abrufen(
        &offen("mitre"),
        &a,
        &auftrag(json!({ "art": "kev", "nachpruefen_tage": 3 })),
    )
    .await
    .unwrap();
    assert_eq!(
        *vorrat.1.lock().unwrap(),
        Some(Duration::from_secs(3 * 86400))
    );
    let p: Vec<_> = lieferungen
        .iter()
        .map(|l| l.parametersatz.clone())
        .collect();
    assert_eq!(
        p,
        [
            json!({ "cve": "CVE-2024-3400" }),
            json!({ "cve": "CVE-2024-0001" })
        ]
    );
    assert_eq!(m.anfragen().len(), 2);
}

#[tokio::test]
async fn cve_org_kev_ohne_vorrat_ist_fehler() {
    let a: Arc<dyn Abrufer> = Arc::new(CveOrg::neu(
        "cve_org",
        "mitre",
        "http://127.0.0.1:9/",
        http(),
    ));
    let e = alles(&offen("mitre"), &a, json!({ "art": "kev" }))
        .await
        .unwrap_err();
    assert!(matches!(e, AbrufFehler::Parametersatz(_)), "{e}");
}

/// Ein unverstandener Parametersatz darf nicht als Abruf ohne Daten "gelingen".
#[tokio::test]
async fn unbekannter_parametersatz_ist_fehler_ohne_anfrage() {
    let m = Mock::starten(|_| Antwort::ok(KEV)).await;
    let faelle: Vec<(Arc<dyn Abrufer>, Value)> = vec![
        (Arc::new(nvd(&m.basis, None)), json!({})),
        (Arc::new(nvd(&m.basis, None)), json!({ "art": "alles" })),
        (
            Arc::new(nvd(&m.basis, None)),
            json!({ "quartal": "2026-Q5" }),
        ),
        (Arc::new(nvd(&m.basis, None)), json!({ "cve": "kaputt" })),
        (
            Arc::new(CveOrg::neu("cve_org", "mitre", &m.basis, http())),
            json!({}),
        ),
        (
            Arc::new(CisaKev::neu("cisa_kev", "cisa", &m.basis, http())),
            json!({ "x": 1 }),
        ),
    ];
    for (a, p) in faelle {
        let e = alles(&offen(a.anbieter()), &a, p.clone())
            .await
            .unwrap_err();
        assert!(matches!(e, AbrufFehler::Parametersatz(_)), "{p}: {e}");
    }
    assert!(m.anfragen().is_empty());
}

/// Vorrat mit KEV- und Import-CVEs; merkt sich die verlangte Stapelgrenze.
struct ImportVorrat(Vec<String>, std::sync::Mutex<Option<u64>>);

impl CveVorrat for ImportVorrat {
    fn kev_faellig<'a>(&'a self, _: Duration) -> Zukunft<'a, Result<Vec<String>, AbrufFehler>> {
        Box::pin(async { Ok(vec!["CVE-2024-3400".into()]) })
    }

    fn import_faellig<'a>(&'a self, limit: u64) -> Zukunft<'a, Result<Vec<String>, AbrufFehler>> {
        *self.1.lock().unwrap() = Some(limit);
        let n = usize::try_from(limit).unwrap();
        Box::pin(async move { Ok(self.0.iter().take(n).cloned().collect()) })
    }
}

/// Import-CVEs folgen den KEV-CVEs, doppelte nur einmal, Stapel nach
/// `import_stapel` (Standard 300), 0 schaltet ab.
#[tokio::test]
async fn cve_org_holt_import_cves_nach_kev_begrenzt() {
    let m = Mock::starten(|_| Antwort::ok(CVE_ORG)).await;
    let vorrat = Arc::new(ImportVorrat(
        vec![
            "CVE-2024-3400".into(),
            "CVE-2020-0001".into(),
            "CVE-2020-0002".into(),
        ],
        Default::default(),
    ));
    let a: Arc<dyn Abrufer> = Arc::new(
        CveOrg::neu("cve_org", "mitre", &format!("{}/api/cve/", m.basis), http())
            .mit_vorrat(vorrat.clone()),
    );
    let cves = |l: Vec<abrufer::Lieferung>| -> Vec<String> {
        l.iter()
            .map(|l| l.parametersatz["cve"].as_str().unwrap().to_owned())
            .collect()
    };
    let l = abrufen(&offen("mitre"), &a, &auftrag(json!({ "art": "kev" })))
        .await
        .unwrap();
    assert_eq!(*vorrat.1.lock().unwrap(), Some(300));
    assert_eq!(cves(l), ["CVE-2024-3400", "CVE-2020-0001", "CVE-2020-0002"]);
    let l = abrufen(
        &offen("mitre"),
        &a,
        &auftrag(json!({ "art": "kev", "import_stapel": 2 })),
    )
    .await
    .unwrap();
    assert_eq!(cves(l), ["CVE-2024-3400", "CVE-2020-0001"]);
    *vorrat.1.lock().unwrap() = None;
    let l = abrufen(
        &offen("mitre"),
        &a,
        &auftrag(json!({ "art": "kev", "import_stapel": 0 })),
    )
    .await
    .unwrap();
    assert_eq!(*vorrat.1.lock().unwrap(), None);
    assert_eq!(cves(l), ["CVE-2024-3400"]);
}
