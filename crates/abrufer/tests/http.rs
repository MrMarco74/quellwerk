//! HTTP-Zugang gegen lokale Server: Byte-Grenze je Antwort (mit und ohne
//! `Content-Length`) und geprüfte Weiterleitungen für Adressen aus Fremddaten.

mod mock;

use std::time::Duration;

use abrufer::AbrufFehler;
use abrufer::http::{Http, HttpKonfig};
use mock::{Antwort, Mock};
use reqwest::Url;
use reqwest::header::HeaderMap;

fn http() -> Http {
    Http::neu(&HttpKonfig {
        zeitlimit: Duration::from_secs(10),
        ..Default::default()
    })
    .unwrap()
}

fn zu_gross(e: &AbrufFehler) -> bool {
    matches!(e, AbrufFehler::Abruf { grund, .. } if grund.contains("größer als"))
}

#[tokio::test]
async fn grenze_mit_laenge_lehnt_vorab_ab() {
    let m = Mock::starten(|_| Antwort::ok(vec![b'x'; 2000])).await;
    let url = format!("{}/datei", m.basis);
    let e = http()
        .mit_grenze(1000)
        .holen(&url, HeaderMap::new(), false)
        .await
        .unwrap_err();
    assert!(zu_gross(&e), "{e}");
    // Genau an der Grenze geht es noch.
    let ok = http()
        .mit_grenze(2000)
        .holen(&url, HeaderMap::new(), false)
        .await;
    assert_eq!(ok.unwrap().unwrap().len(), 2000);
}

#[tokio::test]
async fn grenze_ohne_laenge_bricht_beim_lesen_ab() {
    let m = Mock::starten(|_| Antwort::ok(vec![b'x'; 200_000]).ohne_laenge()).await;
    let url = format!("{}/datei", m.basis);
    let e = http()
        .mit_grenze(100_000)
        .holen(&url, HeaderMap::new(), false)
        .await
        .unwrap_err();
    assert!(zu_gross(&e), "{e}");
    let ok = http().holen(&url, HeaderMap::new(), false).await;
    assert_eq!(ok.unwrap().unwrap().len(), 200_000);
}

fn gleicher_ursprung(neu: &Url, alt: &Url) -> bool {
    neu.origin() == alt.origin()
}

#[tokio::test]
async fn weiterleitung_auf_fremdes_ziel_wird_nicht_verfolgt() {
    let fremd = Mock::starten(|_| Antwort::ok("geheim")).await;
    let ziel = format!("{}/beute", fremd.basis);
    let quelle = Mock::starten(move |_| Antwort::status(302).mit_kopf("location", &ziel)).await;
    let mut kopf = HeaderMap::new();
    kopf.insert("x-schluessel", "abc".parse().unwrap());
    let e = http()
        .holen_geprueft(
            &format!("{}/doc", quelle.basis),
            kopf,
            false,
            &gleicher_ursprung,
        )
        .await
        .unwrap_err();
    assert!(
        matches!(&e, AbrufFehler::Abruf { grund, .. } if grund.contains("nicht erlaubt")),
        "{e}"
    );
    assert!(fremd.anfragen().is_empty(), "fremdes Ziel wurde angefragt");
}

#[tokio::test]
async fn erlaubte_weiterleitung_wird_verfolgt_und_begrenzt() {
    let m = Mock::starten(|a| match a.pfad.as_str() {
        "/alt" => Antwort::status(301).mit_kopf("location", "/neu"),
        "/neu" => Antwort::ok(vec![b'y'; 5000]),
        // Endlosschleife
        _ => Antwort::status(302).mit_kopf("location", "/kreis"),
    })
    .await;
    let inhalt = http()
        .holen_geprueft(
            &format!("{}/alt", m.basis),
            HeaderMap::new(),
            false,
            &gleicher_ursprung,
        )
        .await
        .unwrap()
        .unwrap();
    assert_eq!(inhalt.len(), 5000);
    // Byte-Grenze gilt auch hier.
    let e = http()
        .mit_grenze(100)
        .holen_geprueft(
            &format!("{}/alt", m.basis),
            HeaderMap::new(),
            false,
            &gleicher_ursprung,
        )
        .await
        .unwrap_err();
    assert!(zu_gross(&e), "{e}");
    let e = http()
        .holen_geprueft(
            &format!("{}/kreis", m.basis),
            HeaderMap::new(),
            false,
            &gleicher_ursprung,
        )
        .await
        .unwrap_err();
    assert!(e.to_string().contains("Weiterleitungen"), "{e}");
}

#[tokio::test]
async fn kein_referer() {
    let m = Mock::starten(|a| match a.pfad.as_str() {
        "/a" => Antwort::status(302).mit_kopf("location", "/b"),
        _ => Antwort::ok("ok"),
    })
    .await;
    http()
        .holen(&format!("{}/a", m.basis), HeaderMap::new(), false)
        .await
        .unwrap();
    let anfragen = m.anfragen();
    assert_eq!(anfragen.len(), 2);
    assert!(anfragen.iter().all(|a| !a.kopf.contains_key("referer")));
}
