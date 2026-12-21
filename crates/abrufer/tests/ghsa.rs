//! GHSA-Abrufer gegen einen lokalen HTTP-Server: Cursor-Paginierung über den
//! `Link`-Kopf, Token als Bearer (nur mit Token), Seitendeckel mit lautem
//! Fehler, Folgelink auf fremden Host, Änderungen seit letztem Erfolg,
//! erschöpftes Kontingent (403) als wiederholbar, Einzelabruf, Parametersätze.

mod mock;

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use abrufer::fake::RamBuch;
use abrufer::http::{Geheimnis, Http, HttpKonfig};
use abrufer::quellen::Ghsa;
use abrufer::{
    AbrufFehler, Abrufer, AnbieterKonfig, Auftrag, Ausloeser, Datensatz, IntakeBuch, IntakeStand,
    IntakeStatus, Limits, Simuhr, Wiederholung, abrufen,
};
use mock::{Anfrage, Antwort, Mock};
use serde_json::{Value, json};
use time::OffsetDateTime;
use time::macros::datetime;

const SEITE: &[u8] = include_bytes!("../../parser/tests/fixtures/ghsa_seite.json");
const JETZT: OffsetDateTime = datetime!(2026-12-20 06:00 UTC);

const SCHNELL: Wiederholung = Wiederholung {
    versuche: 2,
    basis: Duration::from_millis(10),
    hoechstens: Duration::from_millis(100),
};

fn limits() -> Arc<Limits> {
    let mut m = HashMap::new();
    m.insert(
        "github".to_owned(),
        AnbieterKonfig {
            anfragen: 1000,
            fenster: Duration::from_secs(1),
            parallel: 1,
        },
    );
    Arc::new(Limits::neu(8, m, AnbieterKonfig::VORSICHTIG))
}

fn ghsa(basis: &str, token: Option<&str>) -> Ghsa {
    let http = Http::neu(&HttpKonfig {
        zeitlimit: Duration::from_secs(10),
        ..Default::default()
    })
    .unwrap();
    Ghsa::neu(
        "ghsa",
        "github",
        &format!("{basis}/advisories"),
        token.and_then(Geheimnis::neu),
        Arc::new(Simuhr::neu(JETZT)),
        http,
    )
    .mit_wiederholung(SCHNELL)
}

/// Seite mit einem Advisory `GHSA-000n-aaaa-bbbb`.
fn seite(n: u64) -> Vec<u8> {
    let mut v: Value = serde_json::from_slice(SEITE).unwrap();
    let mut a = v[0].take();
    a["ghsa_id"] = json!(format!("GHSA-000{n}-aaaa-bbbb"));
    serde_json::to_vec(&json!([a])).unwrap()
}

/// Server mit `n` Seiten; der Cursor steht in `after`. `fremd` lässt den
/// Folgelink der ersten Seite auf einen anderen Host zeigen.
async fn server(n: u64, fremd: bool) -> Mock {
    let basis = Arc::new(std::sync::Mutex::new(String::new()));
    let b = basis.clone();
    let m = Mock::starten(move |a: &Anfrage| {
        let nr: u64 = a.param("after").map_or(1, |c| c.parse().unwrap());
        let mut antwort = Antwort::ok(seite(nr));
        if nr < n {
            let host = if fremd {
                "http://anderswo.invalid".to_owned()
            } else {
                b.lock().unwrap().clone()
            };
            antwort = antwort.mit_kopf(
                "link",
                &format!(
                    "<{host}/advisories?type=reviewed&per_page=100&after={}>; rel=\"next\"",
                    nr + 1
                ),
            );
        }
        antwort
    })
    .await;
    *basis.lock().unwrap() = m.basis.clone();
    m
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

async fn buch_mit_erfolg(p: &Value, abgerufen: OffsetDateTime) -> Arc<RamBuch> {
    let buch = RamBuch::neu();
    let mut stand = IntakeStand {
        id: 0,
        quelle: "ghsa".into(),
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
async fn quartal_folgt_dem_cursor_mit_token() {
    let m = server(3, false).await;
    let a: Arc<dyn Abrufer> = Arc::new(ghsa(&m.basis, Some("geheim")));
    let s = alles(&a, json!({ "quartal": "2023-Q1" })).await.unwrap();
    assert_eq!(
        schluessel(&s),
        [
            "GHSA-0001-aaaa-bbbb",
            "GHSA-0002-aaaa-bbbb",
            "GHSA-0003-aaaa-bbbb"
        ]
    );
    assert!(s[0].inhalt.get("credits").is_none());
    let anfragen = m.anfragen();
    assert_eq!(anfragen.len(), 3);
    let erste = &anfragen[0];
    assert_eq!(erste.pfad, "/advisories");
    assert_eq!(erste.param("type"), Some("reviewed"));
    assert_eq!(erste.param("published"), Some("2023-01-01..2023-03-31"));
    assert_eq!(erste.param("sort"), Some("published"));
    assert_eq!(erste.param("direction"), Some("asc"));
    assert_eq!(erste.param("per_page"), Some("100"));
    assert_eq!(anfragen[2].param("after"), Some("3"));
    for a in &anfragen {
        assert_eq!(
            a.kopf.get("authorization").map(String::as_str),
            Some("Bearer geheim")
        );
        assert_eq!(
            a.kopf.get("accept").map(String::as_str),
            Some("application/vnd.github+json")
        );
        assert_eq!(
            a.kopf.get("x-github-api-version").map(String::as_str),
            Some("2022-11-28")
        );
    }
}

#[tokio::test]
async fn ohne_token_kein_authorization_kopf() {
    let m = server(1, false).await;
    let a: Arc<dyn Abrufer> = Arc::new(ghsa(&m.basis, None));
    let p = json!({ "art": "veroeffentlicht", "von": "2022-05-01", "bis": "2022-05-31" });
    let s = alles(&a, p).await.unwrap();
    assert_eq!(s.len(), 1);
    let anfragen = m.anfragen();
    assert_eq!(
        anfragen[0].param("published"),
        Some("2022-05-01..2022-05-31")
    );
    assert!(!anfragen[0].kopf.contains_key("authorization"));

    // Zeitpunkte für dichte Tage (Mai 2022).
    let p = json!({
        "art": "veroeffentlicht", "von": "2022-05-17T00:00:00Z", "bis": "2022-05-17T06:00:00+02:00"
    });
    alles(&a, p).await.unwrap();
    assert_eq!(
        m.anfragen()[1].param("published"),
        Some("2022-05-17T00:00:00Z..2022-05-17T04:00:00Z")
    );
}

#[tokio::test]
async fn seitendeckel_scheitert_laut() {
    let m = server(3, false).await;
    let a: Arc<dyn Abrufer> = Arc::new(ghsa(&m.basis, None));
    let e = alles(&a, json!({ "quartal": "2022-Q2", "seiten": 2 }))
        .await
        .unwrap_err();
    assert!(e.to_string().contains("Zeitraum teilen"), "{e}");
    // Die Meldung nennt, ab wann ein weiteres Stück weitermacht
    // (published_at des letzten Advisories der letzten Seite).
    assert!(
        e.to_string()
            .contains(r#"weiter mit {"art": "veroeffentlicht", "von": "2026-12-18T23:21:04Z""#),
        "{e}"
    );
    assert_eq!(m.anfragen().len(), 2);
}

/// Ohne `seiten` holt ein Quartal bis 100 Seiten (2022-Q2 hat rund 57),
/// früher scheiterte es schon nach 40.
#[tokio::test]
async fn quartal_standard_bis_100_seiten() {
    let m = server(57, false).await;
    let a: Arc<dyn Abrufer> = Arc::new(ghsa(&m.basis, Some("geheim")));
    let s = alles(&a, json!({ "quartal": "2022-Q2" })).await.unwrap();
    assert_eq!(s.len(), 57);
    assert_eq!(m.anfragen().len(), 57);

    let m = server(101, false).await;
    let a: Arc<dyn Abrufer> = Arc::new(ghsa(&m.basis, Some("geheim")));
    let e = alles(&a, json!({ "quartal": "2022-Q2" }))
        .await
        .unwrap_err();
    assert!(e.to_string().contains("mehr als 100 Seiten"), "{e}");
    assert_eq!(m.anfragen().len(), 100);
}

#[tokio::test]
async fn folgelink_auf_fremden_host_wird_abgelehnt() {
    let m = server(2, true).await;
    let a: Arc<dyn Abrufer> = Arc::new(ghsa(&m.basis, Some("geheim")));
    let e = alles(&a, json!({ "quartal": "2023-Q1" }))
        .await
        .unwrap_err();
    assert!(e.to_string().contains("fremden Host"), "{e}");
    assert_eq!(m.anfragen().len(), 1);
}

#[tokio::test]
async fn aenderungen_seit_letztem_erfolg() {
    let m = server(1, false).await;
    let p = json!({ "art": "geaendert" });
    let buch = buch_mit_erfolg(&p, datetime!(2026-12-19 18:00 UTC)).await;
    let a: Arc<dyn Abrufer> = Arc::new(ghsa(&m.basis, None).mit_buch(buch));
    alles(&a, p).await.unwrap();
    let anfragen = m.anfragen();
    let bereich = anfragen[0].param("updated").unwrap();
    // Beginn = letzter Erfolg − 3600 s, Ende = jetzt (die Simuhr läuft mit).
    assert!(
        bereich.starts_with("2026-12-19T17:00:00Z..2026-12-20T06:00:"),
        "{bereich}"
    );
    assert_eq!(anfragen[0].param("sort"), Some("updated"));

    // Ohne bekannten Erfolg: 8 Tage zurück.
    let m = server(1, false).await;
    let a: Arc<dyn Abrufer> = Arc::new(ghsa(&m.basis, None));
    alles(&a, json!({ "art": "geaendert" })).await.unwrap();
    let bereich = m.anfragen()[0].param("updated").unwrap().to_owned();
    assert!(bereich.starts_with("2026-12-12T06:00:"), "{bereich}");
}

#[tokio::test]
async fn erschoepftes_kontingent_ist_wiederholbar() {
    let m = Mock::starten(|_| {
        Antwort::status(403)
            .mit_kopf("x-ratelimit-remaining", "0")
            .mit_kopf("x-ratelimit-reset", "0")
    })
    .await;
    let a: Arc<dyn Abrufer> = Arc::new(ghsa(&m.basis, None));
    let e = alles(&a, json!({ "quartal": "2023-Q1" }))
        .await
        .unwrap_err();
    assert!(matches!(e, AbrufFehler::Wiederholbar { .. }), "{e:?}");
    // Erstversuch plus zwei Wiederholungen.
    assert_eq!(m.anfragen().len(), 3);

    // 403 mit Retry-After (sekundäre Grenze) ebenso.
    let m = Mock::starten(|_| Antwort::status(403).mit_kopf("retry-after", "0")).await;
    let a: Arc<dyn Abrufer> = Arc::new(ghsa(&m.basis, None));
    let e = alles(&a, json!({ "quartal": "2023-Q1" }))
        .await
        .unwrap_err();
    assert!(matches!(e, AbrufFehler::Wiederholbar { .. }), "{e:?}");
    assert_eq!(m.anfragen().len(), 3);

    // Ein anderes 403 ist endgültig.
    let m = Mock::starten(|_| Antwort::status(403)).await;
    let a: Arc<dyn Abrufer> = Arc::new(ghsa(&m.basis, None));
    let e = alles(&a, json!({ "quartal": "2023-Q1" }))
        .await
        .unwrap_err();
    assert!(matches!(e, AbrufFehler::Abruf { .. }), "{e:?}");
    assert_eq!(m.anfragen().len(), 1);
}

#[tokio::test]
async fn einzelabruf_und_404() {
    let m = Mock::starten(|a| {
        if a.pfad == "/advisories/GHSA-74m8-whmf-rxrq" {
            let v: Value = serde_json::from_slice(SEITE).unwrap();
            Antwort::ok(serde_json::to_vec(&v[1]).unwrap())
        } else {
            Antwort::status(404)
        }
    })
    .await;
    let a: Arc<dyn Abrufer> = Arc::new(ghsa(&m.basis, None));
    let s = alles(&a, json!({ "ghsa": "GHSA-74m8-whmf-rxrq" }))
        .await
        .unwrap();
    assert_eq!(schluessel(&s), ["GHSA-74m8-whmf-rxrq"]);
    let s = alles(&a, json!({ "ghsa": "GHSA-0000-0000-0000" }))
        .await
        .unwrap();
    assert!(s.is_empty());
}

#[tokio::test]
async fn ungueltige_parametersaetze() {
    let a: Arc<dyn Abrufer> = Arc::new(ghsa("http://127.0.0.1:9", None));
    for p in [
        json!({}),
        json!({ "art": "voll" }),
        json!({ "quartal": "2023-Q5" }),
        json!({ "quartal": "2023-Q1", "seiten": 0 }),
        json!({ "quartal": "2023-Q1", "seiten": 101 }),
        json!({ "art": "veroeffentlicht", "von": "2022-05-17", "bis": "2022-05-17T06:00:00Z" }),
        json!({ "art": "veroeffentlicht", "von": "2022-05-17T06:00:00Z", "bis": "2022-05-17T00:00:00Z" }),
        json!({ "quartal": "2023-Q1", "oekosystem": "npm" }),
        json!({ "art": "veroeffentlicht", "von": "2022-05-31", "bis": "2022-05-01" }),
        json!({ "art": "veroeffentlicht", "von": "2022-05-01" }),
        json!({ "ghsa": "CVE-2026-1" }),
        json!({ "ghsa": "../x" }),
    ] {
        let e = a
            .seiten(&Auftrag {
                parametersatz: p.clone(),
            })
            .await
            .unwrap_err();
        assert!(matches!(e, AbrufFehler::Parametersatz(_)), "{p}: {e:?}");
    }
}
