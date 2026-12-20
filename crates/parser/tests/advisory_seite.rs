//! Parser-Tests Advisory-Seiten: gleiche Textextraktion wie der
//! Blue-Team-Report-Builder. Die erwarteten `.txt` hat dessen Klasse `_Text`
//! (Python `HTMLParser`) aus den gekürzten echten Seiten erzeugt.

use parser::advisory_seite::{self, Abrufkopf, Art};
use serde_json::json;

const SEITEN: &[(&str, &[u8], &str)] = &[
    (
        "nginx",
        include_bytes!("fixtures/advisory_nginx.html"),
        include_str!("fixtures/advisory_nginx.txt"),
    ),
    (
        "apache",
        include_bytes!("fixtures/advisory_apache.html"),
        include_str!("fixtures/advisory_apache.txt"),
    ),
    (
        "ubuntu",
        include_bytes!("fixtures/advisory_ubuntu.html"),
        include_str!("fixtures/advisory_ubuntu.txt"),
    ),
];

#[test]
fn text_wie_im_report_builder() {
    for (name, html, erwartet) in SEITEN {
        assert_eq!(advisory_seite::text_aus_html(html), *erwartet, "{name}");
    }
}

#[test]
fn zeichenreferenzen_rcdata_und_steuerzeichen_wie_python() {
    let html =
        b"<p>A&#x41;&copy B</p><br/>\x1c x \x1c<textarea><b>t</b></textarea><title>T&amp;</title>";
    assert_eq!(
        advisory_seite::text_aus_html(html),
        "AA\u{a9} B x <b>t</b> T&"
    );
}

fn kopf(art: Art) -> Abrufkopf {
    Abrufkopf {
        url: "https://advisory.example/a?b=1".into(),
        endadresse: "https://advisory.example/z".into(),
        http_status: 200,
        inhaltstyp: Some("text/html; charset=utf-8".into()),
        weiterleitungen: 1,
        art,
    }
}

#[test]
fn satz_html() {
    let roh = advisory_seite::roh_schreiben(
        &kopf(Art::Html),
        b"<html><nav>Menue CVE-2020-0001</nav><p>Fix fuer CVE-2026-12345 und cve-2026-12345.</p></html>",
    );
    let s = advisory_seite::zerlegen(&roh).unwrap();
    assert_eq!(s.schluessel, "https://advisory.example/a?b=1");
    assert_eq!(s.quellzeit, None);
    assert_eq!(s.inhalt["status"], "ok");
    assert_eq!(
        s.inhalt["text"],
        "Fix fuer CVE-2026-12345 und cve-2026-12345."
    );
    assert_eq!(s.inhalt["cves"], json!(["CVE-2026-12345"]));
    assert_eq!(s.inhalt["endadresse"], "https://advisory.example/z");
    assert_eq!(s.inhalt["weiterleitungen"], 1);
    assert_eq!(s.inhalt["text_gekuerzt"], false);
    assert!(s.inhalt.get("hinweis").is_none());
}

#[test]
fn satz_pdf_uebersprungen() {
    let roh = advisory_seite::roh_schreiben(&kopf(Art::Pdf), b"");
    let s = advisory_seite::zerlegen(&roh).unwrap();
    assert_eq!(s.inhalt["status"], "pdf_uebersprungen");
    assert_eq!(s.inhalt["hinweis"], "PDF, nicht ausgewertet");
    assert_eq!(s.inhalt["text"], "");
}

#[test]
fn langer_text_wird_gekuerzt() {
    let mut html = b"<p>".to_vec();
    html.extend(std::iter::repeat_n(
        b'x',
        advisory_seite::TEXT_MAX_ZEICHEN + 5,
    ));
    // CVE hinter der Kürzung wird trotzdem gefunden.
    html.extend(b" cve-2024-3400");
    let roh = advisory_seite::roh_schreiben(&kopf(Art::Html), &html);
    let s = advisory_seite::zerlegen(&roh).unwrap();
    assert_eq!(s.inhalt["text_gekuerzt"], true);
    assert_eq!(s.inhalt["cves"], json!(["CVE-2024-3400"]));
    assert_eq!(s.inhalt["zeichen"], advisory_seite::TEXT_MAX_ZEICHEN + 19);
    assert_eq!(
        s.inhalt["text"].as_str().unwrap().len(),
        advisory_seite::TEXT_MAX_ZEICHEN
    );
}
