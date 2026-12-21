//! Abrufer der Anreicherungsquellen gegen einen lokalen HTTP-Server:
//! Vulnrichment (Repo-Archiv gestreamt, Erstbestand in Teilen, Änderungen
//! seit dem letzten Erfolg), Project Zero (CSV), Sekoia AI Threat Watch (JSON
//! Feed), endoflife.date (JSON) und Repology (nur gezielt, Tagesgrenze).

mod mock;

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use abrufer::fake::RamBuch;
use abrufer::http::{Http, HttpKonfig};
use abrufer::quellen::{AiThreatWatch, EndOfLife, P0Itw, Repology, Vulnrichment};
use abrufer::{
    AbrufFehler, Abrufer, AnbieterKonfig, Auftrag, Ausloeser, Datensatz, IntakeBuch, IntakeStand,
    IntakeStatus, Lieferung, Limits, Uhr, Wiederholung, abrufen,
};
use mock::{Antwort, Mock};
use parser::tar::testhilfe::tar_gz;
use serde_json::{Value, json};
use time::OffsetDateTime;
use time::macros::datetime;

const VR: &[(&str, &[u8])] = &[
    (
        "2021/44xxx/CVE-2021-44228",
        include_bytes!("../../parser/tests/fixtures/vulnrichment/CVE-2021-44228.json"),
    ),
    (
        "2024/3xxx/CVE-2024-3400",
        include_bytes!("../../parser/tests/fixtures/vulnrichment/CVE-2024-3400.json"),
    ),
    (
        "1999/0xxx/CVE-1999-0006",
        include_bytes!("../../parser/tests/fixtures/vulnrichment/CVE-1999-0006.json"),
    ),
    (
        "2025/0xxx/CVE-2025-0001",
        include_bytes!("../../parser/tests/fixtures/vulnrichment/CVE-2025-0001.json"),
    ),
    (
        "2025/32xxx/CVE-2025-32355",
        include_bytes!("../../parser/tests/fixtures/vulnrichment/CVE-2025-32355.json"),
    ),
    (
        "2024/10xxx/CVE-2024-10096",
        include_bytes!("../../parser/tests/fixtures/vulnrichment/CVE-2024-10096.json"),
    ),
];
const P0: &[u8] = include_bytes!("../../parser/tests/fixtures/p0_itw.csv");
const ATW: &[u8] = include_bytes!("../../parser/tests/fixtures/ai_threat_watch.json");
const EOL: &[u8] = include_bytes!("../../parser/tests/fixtures/endoflife.json");
const REPOLOGY: &[u8] = include_bytes!("../../parser/tests/fixtures/repology_zstd.json");

const SCHNELL: Wiederholung = Wiederholung {
    versuche: 2,
    basis: Duration::from_millis(10),
    hoechstens: Duration::from_millis(100),
};

/// Uhr, die der Test stellt.
#[derive(Debug)]
struct Stelluhr(Mutex<OffsetDateTime>);

impl Stelluhr {
    fn neu(t: OffsetDateTime) -> Arc<Self> {
        Arc::new(Self(Mutex::new(t)))
    }
    fn stellen(&self, t: OffsetDateTime) {
        *self.0.lock().unwrap() = t;
    }
}

impl Uhr for Stelluhr {
    fn jetzt(&self) -> OffsetDateTime {
        *self.0.lock().unwrap()
    }
}

fn limits() -> Arc<Limits> {
    let mut m = HashMap::new();
    for a in [
        "github_archiv",
        "project_zero",
        "sekoia",
        "endoflife",
        "repology",
    ] {
        m.insert(
            a.to_owned(),
            AnbieterKonfig {
                anfragen: 1000,
                fenster: Duration::from_secs(1),
                parallel: 1,
            },
        );
    }
    Arc::new(Limits::neu(4, m, AnbieterKonfig::VORSICHTIG))
}

fn http() -> Http {
    Http::neu(&HttpKonfig {
        zeitlimit: Duration::from_secs(10),
        ..Default::default()
    })
    .unwrap()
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

fn schluessel(saetze: &[Datensatz]) -> Vec<String> {
    let mut s: Vec<String> = saetze.iter().map(|d| d.schluessel.clone()).collect();
    s.sort();
    s
}

/// Pseudozufällige, kaum komprimierbare Bytes (damit das Archiv in vielen
/// Netzstücken ankommt).
fn rauschen(n: usize) -> Vec<u8> {
    let mut x: u64 = 0x2545_f491_4f6c_dd1d;
    (0..n)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x as u8
        })
        .collect()
}

fn archiv() -> Vec<u8> {
    let fuellung = rauschen(3 * 1024 * 1024);
    let pfade: Vec<(String, &[u8])> = VR
        .iter()
        .map(|(p, b)| (format!("vulnrichment-develop/{p}.json"), *b))
        .collect();
    let mut dateien: Vec<(&str, &[u8])> = vec![("vulnrichment-develop/fuellung.bin", &fuellung)];
    dateien.extend(pfade.iter().map(|(p, b)| (p.as_str(), *b)));
    tar_gz(&dateien)
}

fn vulnrichment(m: &Mock, uhr: Arc<dyn Uhr>) -> Vulnrichment {
    Vulnrichment::neu(
        "vulnrichment",
        "github_archiv",
        &format!("{}/cisagov/vulnrichment/tar.gz/refs/heads/develop", m.basis),
        uhr,
        http(),
    )
    .mit_wiederholung(SCHNELL)
}

async fn buch_mit_erfolg(p: &Value, abgerufen: OffsetDateTime) -> Arc<RamBuch> {
    let buch = RamBuch::neu();
    let mut stand = IntakeStand {
        id: 0,
        quelle: "vulnrichment".into(),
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
async fn vulnrichment_erstbestand_in_teilen_gestreamt() {
    let gz = archiv();
    assert!(
        gz.len() > 3_000_000,
        "Archiv groß genug für viele Netzstücke"
    );
    let m = Mock::starten(move |_| Antwort::ok(gz.clone())).await;
    let a: Arc<dyn Abrufer> = Arc::new(vulnrichment(
        &m,
        Stelluhr::neu(datetime!(2026-12-20 1:00 UTC)),
    ));

    let l = lieferungen(&a, json!({"art": "voll", "teil": 1, "teile": 1}))
        .await
        .unwrap();
    assert_eq!(l.len(), 1);
    let kopf: Value = serde_json::from_slice(&l[0].inhalt).unwrap();
    assert_eq!(kopf["vulnrichment"]["dateien"], 6);
    assert_eq!(kopf["vulnrichment"]["ohne_adp"], 1);
    assert_eq!(kopf["vulnrichment"]["fehlerhaft"], 0);
    // Abgelegt wird die Lieferung, nicht das Archiv.
    assert!(l[0].inhalt.len() < 100_000);
    let alle = schluessel(&a.zerlegen(&l[0]).unwrap());
    assert_eq!(
        alle,
        [
            "CVE-1999-0006",
            "CVE-2021-44228",
            "CVE-2024-3400",
            "CVE-2025-0001",
            "CVE-2025-32355"
        ]
    );

    let mut teile = Vec::new();
    for teil in 1..=3 {
        teile.extend(
            alles(&a, json!({"art": "voll", "teil": teil, "teile": 3}))
                .await
                .unwrap(),
        );
    }
    assert_eq!(schluessel(&teile), alle);
    let anfragen = m.anfragen();
    assert_eq!(anfragen.len(), 4);
    assert!(
        anfragen
            .iter()
            .all(|r| r.pfad == "/cisagov/vulnrichment/tar.gz/refs/heads/develop")
    );
}

#[tokio::test]
async fn vulnrichment_parametersaetze() {
    let m = Mock::starten(|_| Antwort::ok(b"x".to_vec())).await;
    let a: Arc<dyn Abrufer> = Arc::new(vulnrichment(
        &m,
        Stelluhr::neu(datetime!(2026-12-20 1:00 UTC)),
    ));
    for p in [
        json!({}),
        json!({"art": "voll", "teil": 0, "teile": 3}),
        json!({"art": "voll", "teil": 4, "teile": 3}),
        json!({"art": "voll", "teil": 1, "teile": 65}),
        json!({"art": "voll", "jahr": 2024}),
        json!({"art": "geaendert", "tage": 31}),
        json!({"art": "geaendert", "ueberlappung_s": 100000}),
        json!({"art": "alles"}),
    ] {
        let e = lieferungen(&a, p.clone()).await.unwrap_err();
        assert!(matches!(e, AbrufFehler::Parametersatz(_)), "{p}: {e:?}");
    }
    assert!(m.anfragen().is_empty());
}

#[tokio::test]
async fn vulnrichment_aenderungen_seit_letztem_erfolg() {
    let gz = archiv();
    let m = Mock::starten(move |_| Antwort::ok(gz.clone())).await;
    let p = json!({"art": "geaendert", "tage": 2});
    // Letzter Erfolg 2025-10-21 23:10: Log4Shell (Record 23:25) und
    // CVE-2025-32355 (ADP 2026-03) sind neuer; PAN-OS (Record 23:05) fällt
    // nur durch die Überlappung von einer Stunde hinein.
    let buch = buch_mit_erfolg(&p, datetime!(2025-10-21 23:10 UTC)).await;
    let uhr = Stelluhr::neu(datetime!(2026-12-20 1:00 UTC));
    let a: Arc<dyn Abrufer> = Arc::new(vulnrichment(&m, uhr.clone()).mit_buch(buch));
    let s = alles(&a, p.clone()).await.unwrap();
    assert_eq!(
        schluessel(&s),
        ["CVE-2021-44228", "CVE-2024-3400", "CVE-2025-32355"]
    );
    let ohne_ueberlappung = json!({"art": "geaendert", "tage": 2, "ueberlappung_s": 0});
    let buch = buch_mit_erfolg(&ohne_ueberlappung, datetime!(2025-10-21 23:10 UTC)).await;
    let a: Arc<dyn Abrufer> = Arc::new(vulnrichment(&m, uhr.clone()).mit_buch(buch));
    let s = alles(&a, ohne_ueberlappung).await.unwrap();
    assert_eq!(schluessel(&s), ["CVE-2021-44228", "CVE-2025-32355"]);

    // Ohne Erfolg im Buch: `tage` zurück ab jetzt.
    uhr.stellen(datetime!(2026-03-08 0:00 UTC));
    let a: Arc<dyn Abrufer> = Arc::new(vulnrichment(&m, uhr.clone()));
    let s = alles(&a, p).await.unwrap();
    assert_eq!(schluessel(&s), ["CVE-2025-32355"]);
    // Nichts geändert ist ein gültiger, leerer Lauf.
    uhr.stellen(datetime!(2027-01-01 0:00 UTC));
    let s = alles(&a, json!({"art": "geaendert"})).await.unwrap();
    assert!(s.is_empty());
}

#[tokio::test]
async fn vulnrichment_fehler_beim_holen() {
    let m = Mock::starten(|_| Antwort::status(502)).await;
    let a: Arc<dyn Abrufer> = Arc::new(vulnrichment(
        &m,
        Stelluhr::neu(datetime!(2026-12-20 1:00 UTC)),
    ));
    let e = lieferungen(&a, json!({"art": "voll"})).await.unwrap_err();
    assert!(matches!(e, AbrufFehler::Wiederholbar { .. }), "{e:?}");
    assert_eq!(m.anfragen().len(), 3, "zwei Wiederholungen");

    // Kein Archiv (z. B. eine HTML-Seite) und abgeschnittenes Archiv: endgültig.
    let m = Mock::starten(|_| Antwort::ok(b"<html>Fehler</html>".to_vec())).await;
    let a: Arc<dyn Abrufer> = Arc::new(vulnrichment(
        &m,
        Stelluhr::neu(datetime!(2026-12-20 1:00 UTC)),
    ));
    let e = lieferungen(&a, json!({"art": "voll"})).await.unwrap_err();
    assert!(matches!(e, AbrufFehler::Zerlegen(_)), "{e:?}");
    let mut halb = archiv();
    halb.truncate(halb.len() / 2);
    let m = Mock::starten(move |_| Antwort::ok(halb.clone())).await;
    let a: Arc<dyn Abrufer> = Arc::new(vulnrichment(
        &m,
        Stelluhr::neu(datetime!(2026-12-20 1:00 UTC)),
    ));
    let e = lieferungen(&a, json!({"art": "voll"})).await.unwrap_err();
    assert!(matches!(e, AbrufFehler::Zerlegen(_)), "{e:?}");
}

#[tokio::test]
async fn p0_tabelle_als_csv() {
    let m = Mock::starten(|_| Antwort::ok(P0)).await;
    let a: Arc<dyn Abrufer> = Arc::new(
        P0Itw::neu(
            "p0_itw",
            "project_zero",
            &format!("{}/spreadsheets/d/x/export?format=csv&gid=1", m.basis),
            http(),
        )
        .mit_wiederholung(SCHNELL),
    );
    let s = alles(&a, json!({})).await.unwrap();
    assert_eq!(s.len(), 8);
    assert_eq!(s[0].inhalt["cves"], json!([s[0].schluessel]));
    let r = &m.anfragen()[0];
    assert_eq!(r.param("format"), Some("csv"));
    assert!(r.kopf["accept"].contains("text/csv"));
    let e = alles(&a, json!({"teil": 1})).await.unwrap_err();
    assert!(matches!(e, AbrufFehler::Parametersatz(_)), "{e:?}");

    let m = Mock::starten(|_| Antwort::ok(b"<html>Anmelden</html>".to_vec())).await;
    let a: Arc<dyn Abrufer> = Arc::new(P0Itw::neu("p0_itw", "project_zero", &m.basis, http()));
    let e = alles(&a, json!({})).await.unwrap_err();
    assert!(matches!(e, AbrufFehler::Zerlegen(_)), "{e:?}");
}

#[tokio::test]
async fn ai_threat_watch_ganzer_feed() {
    let m = Mock::starten(|_| Antwort::ok(ATW)).await;
    let a: Arc<dyn Abrufer> = Arc::new(
        AiThreatWatch::neu(
            "ai_threat_watch",
            "sekoia",
            &format!("{}/feed.json", m.basis),
            http(),
        )
        .mit_wiederholung(SCHNELL),
    );
    let s = alles(&a, json!({})).await.unwrap();
    assert_eq!(s.len(), 6);
    assert!(s[0].schluessel.starts_with("2026-12-21-"));
    assert_eq!(s[3].inhalt["cves"], json!(["CVE-2026-155920"]));
    let r = &m.anfragen()[0];
    assert_eq!(r.pfad, "/feed.json");
    assert!(r.kopf["accept"].contains("application/feed+json"));
    let e = alles(&a, json!({"teil": 1})).await.unwrap_err();
    assert!(matches!(e, AbrufFehler::Parametersatz(_)), "{e:?}");

    let m = Mock::starten(|_| Antwort::ok(b"<html>Anmelden</html>".to_vec())).await;
    let a: Arc<dyn Abrufer> = Arc::new(AiThreatWatch::neu(
        "ai_threat_watch",
        "sekoia",
        &m.basis,
        http(),
    ));
    let e = alles(&a, json!({})).await.unwrap_err();
    assert!(matches!(e, AbrufFehler::Zerlegen(_)), "{e:?}");
}

#[tokio::test]
async fn endoflife_alle_produkte() {
    let m = Mock::starten(|_| Antwort::ok(EOL)).await;
    let a: Arc<dyn Abrufer> = Arc::new(EndOfLife::neu(
        "endoflife",
        "endoflife",
        &format!("{}/api/v1/products/full", m.basis),
        http(),
    ));
    let s = alles(&a, json!({})).await.unwrap();
    assert_eq!(schluessel(&s), ["nginx", "python", "windows-server"]);
    assert_eq!(m.anfragen()[0].pfad, "/api/v1/products/full");
}

fn repology(m: &Mock, uhr: Arc<dyn Uhr>) -> Repology {
    Repology::neu(
        "repology",
        "repology",
        &format!("{}/api/v1", m.basis),
        uhr,
        http(),
    )
    .mit_wiederholung(SCHNELL)
}

#[tokio::test]
async fn repology_nur_gezielt() {
    let m = Mock::starten(|r| match r.pfad.as_str() {
        "/api/v1/project/zstd" => Antwort::ok(REPOLOGY),
        "/api/v1/project/leer" => Antwort::ok(b"[]".to_vec()),
        _ => Antwort::status(404),
    })
    .await;
    let a: Arc<dyn Abrufer> = Arc::new(repology(&m, Stelluhr::neu(datetime!(2026-12-20 1:00 UTC))));
    // Nur auf Anforderung, ohne Planeintrag; `{}` ist kein gültiger Satz.
    assert!(a.nur_auf_anforderung());
    assert!(matches!(
        a.parametersatz_pruefen(&json!({})),
        Err(AbrufFehler::Parametersatz(_))
    ));
    assert_eq!(
        a.parametersatz_pruefen(&json!({"projekt": "zstd"}))
            .unwrap(),
        json!({"projekt": "zstd"})
    );
    assert!(m.anfragen().is_empty());

    let s = alles(&a, json!({"projekt": "zstd"})).await.unwrap();
    assert_eq!(schluessel(&s), ["zstd"]);
    assert_eq!(s[0].inhalt["anzahl"], 12);
    assert!(
        alles(&a, json!({"projekt": "leer"}))
            .await
            .unwrap()
            .is_empty()
    );
    assert!(
        alles(&a, json!({"projekt": "gibtsnicht"}))
            .await
            .unwrap()
            .is_empty()
    );
    assert_eq!(m.anfragen().len(), 3);

    for p in [
        json!({"projekt": "../repositories"}),
        json!({"projekt": "a/b"}),
        json!({"projekt": "Zstd"}),
        json!({"projekt": 1}),
        json!({"projekt": "zstd", "alle": true}),
        json!({"repo": "debian_13"}),
    ] {
        let e = lieferungen(&a, p.clone()).await.unwrap_err();
        assert!(matches!(e, AbrufFehler::Parametersatz(_)), "{p}: {e:?}");
        let e = a.parametersatz_pruefen(&p).unwrap_err();
        assert!(matches!(e, AbrufFehler::Parametersatz(_)), "{p}: {e:?}");
    }
    assert_eq!(m.anfragen().len(), 3);
}

#[tokio::test]
async fn repology_tagesgrenze() {
    let m = Mock::starten(|_| Antwort::ok(REPOLOGY)).await;
    let uhr = Stelluhr::neu(datetime!(2026-12-20 1:00 UTC));
    let a: Arc<dyn Abrufer> = Arc::new(repology(&m, uhr.clone()).mit_tagesgrenze(2));
    let p = json!({"projekt": "zstd"});
    alles(&a, p.clone()).await.unwrap();
    alles(&a, p.clone()).await.unwrap();
    let e = alles(&a, p.clone()).await.unwrap_err();
    assert!(matches!(e, AbrufFehler::Abruf { .. }), "{e:?}");
    assert_eq!(m.anfragen().len(), 2);
    // Die Anforderung wird schon vor dem Intake abgelehnt.
    assert!(a.kontingent_pruefen().is_err());
    assert_eq!(a.max_offen_je_werkzeug(), Some(3));
    assert_eq!(a.standard_hoechstalter(), Some(time::Duration::days(7)));
    // Am nächsten UTC-Tag wieder frei.
    uhr.stellen(datetime!(2026-12-21 0:00 UTC));
    assert!(a.kontingent_pruefen().is_ok());
    alles(&a, p).await.unwrap();
    assert_eq!(m.anfragen().len(), 3);
}
