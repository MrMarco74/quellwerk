//! Generischer RSS/Atom-Abrufer gegen einen lokalen HTTP-Server: ein Feed je
//! Parametersatz, ein kaputter Feed bricht die anderen nicht ab, und nur
//! konfigurierte Adressen werden abgerufen (kein SSRF über Parametersätze).

mod mock;

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use abrufer::http::{Http, HttpKonfig};
use abrufer::quellen::{Rss, rss};
use abrufer::{
    AbrufFehler, Abrufer, AnbieterKonfig, Auftrag, Datensatz, Limits, Wiederholung, abrufen,
};
use mock::{Antwort, Mock};
use serde_json::{Value, json};

const RSS2: &[u8] = include_bytes!("../../parser/tests/fixtures/rss_rss2.xml");
const ATOM: &[u8] = include_bytes!("../../parser/tests/fixtures/rss_atom.xml");

const SCHNELL: Wiederholung = Wiederholung {
    versuche: 2,
    basis: Duration::from_millis(10),
    hoechstens: Duration::from_millis(100),
};

fn limits() -> Arc<Limits> {
    let mut m = HashMap::new();
    m.insert(
        "rss".to_owned(),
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

/// Vier Feeds: gut (RSS), atom, weg (404), html (Fehlerseite statt Feed).
fn saetze(m: &Mock) -> Vec<Value> {
    ["gut", "atom", "weg", "html"]
        .iter()
        .map(|id| json!({ "id": id, "url": format!("{}/{id}.xml", m.basis), "nutzung": "offen" }))
        .collect()
}

fn server() -> impl Fn(&mock::Anfrage) -> Antwort {
    |a| match a.pfad.as_str() {
        "/gut.xml" => Antwort::ok(RSS2),
        "/atom.xml" => Antwort::ok(ATOM),
        "/html.xml" => Antwort::ok(&b"<!DOCTYPE html><html><body>Access Denied</body></html>"[..]),
        _ => Antwort::status(404),
    }
}

fn abrufer(m: &Mock) -> Arc<dyn Abrufer> {
    let feeds = rss::feeds_lesen("rss", &saetze(m)).unwrap();
    Arc::new(Rss::neu("rss", "rss", feeds, http()).mit_wiederholung(SCHNELL))
}

async fn alles(a: &Arc<dyn Abrufer>, p: Value) -> Result<Vec<Datensatz>, AbrufFehler> {
    let mut v = Vec::new();
    for l in abrufen(&limits(), a, &Auftrag { parametersatz: p }).await? {
        v.extend(a.zerlegen(&l)?);
    }
    Ok(v)
}

#[tokio::test]
async fn jeder_feed_fuer_sich() {
    let m = Mock::starten(server()).await;
    let a = abrufer(&m);
    let mut ergebnisse = Vec::new();
    for p in saetze(&m) {
        ergebnisse.push(alles(&a, p).await);
    }
    // Kaputte Feeds liefern ihren eigenen Fehler, die guten laufen trotzdem.
    let gut = ergebnisse[0].as_ref().unwrap();
    assert_eq!(gut.len(), 3);
    assert!(gut[0].schluessel.starts_with("gut:"));
    assert_eq!(gut[0].inhalt["nutzung"], "offen");
    assert_eq!(ergebnisse[1].as_ref().unwrap().len(), 2);
    let weg = ergebnisse[2].as_ref().unwrap_err();
    assert!(matches!(weg, AbrufFehler::Abruf { .. }), "{weg:?}");
    let html = ergebnisse[3].as_ref().unwrap_err();
    assert!(matches!(html, AbrufFehler::Zerlegen(_)), "{html:?}");
    assert!(html.to_string().contains("weder RSS noch Atom"), "{html}");

    let anfragen = m.anfragen();
    assert_eq!(anfragen.len(), 4, "404 wird nicht wiederholt");
    let ua = &anfragen[0].kopf["user-agent"];
    assert!(ua.starts_with("quellwerk/"), "{ua}");
    assert!(anfragen[0].kopf["accept"].contains("atom+xml"));
}

#[tokio::test]
async fn nur_konfigurierte_adressen() {
    let m = Mock::starten(server()).await;
    let a = abrufer(&m);
    let fremd = format!("{}/fremd.xml", m.basis);
    for p in [
        json!({ "id": "unbekannt", "url": fremd }),
        json!({ "id": "unbekannt" }),
        json!({ "id": "gut", "url": fremd }),
        json!({ "id": "gut", "url": "http://169.254.169.254/latest/meta-data" }),
        json!({ "url": fremd }),
        json!({ "id": "gut", "ziel": fremd }),
        json!({}),
    ] {
        let e = alles(&a, p.clone()).await.unwrap_err();
        assert!(matches!(e, AbrufFehler::Parametersatz(_)), "{p}: {e:?}");
    }
    // Abgelehnt, bevor irgendetwas abgerufen wurde.
    assert!(m.anfragen().is_empty());

    // Die Kennung allein genügt; geholt wird die konfigurierte Adresse.
    assert_eq!(alles(&a, json!({ "id": "gut" })).await.unwrap().len(), 3);
    let anfragen = m.anfragen();
    assert_eq!(anfragen.len(), 1);
    assert_eq!(anfragen[0].pfad, "/gut.xml");
}
