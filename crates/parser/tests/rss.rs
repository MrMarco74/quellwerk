//! Parser-Tests des generischen RSS/Atom-Abrufers mit künstlichen Feeds,
//! nachgebaut nach den Eigenheiten echter Feeds (Stand 20.12.2026):
//! - `rss_rss2.xml`: RSS 2.0 mit BOM, Zeilenumbruch nach `<rss`, Attribut am
//!   `<item>` (wie MSRC), CDATA, `content:encoded`, `dc:date`, Kommentar,
//!   Eintrag ohne Titel/Link und doppelte GUID.
//! - `rss_atom.xml`: Atom mit `xmlns`, mehreren Links, `type="html"`.
//! - `rss_rdf.xml`: RSS 1.0 (RDF) mit `rdf:about`.

use parser::rss::{self, Feed};
use serde_json::json;
use time::macros::datetime;

const RSS2: &[u8] = include_bytes!("fixtures/rss_rss2.xml");
const ATOM: &[u8] = include_bytes!("fixtures/rss_atom.xml");
const RDF: &[u8] = include_bytes!("fixtures/rss_rdf.xml");

fn feed(id: &str) -> Feed<'_> {
    Feed {
        id,
        name: Some("Beispiel"),
        nutzung: Some("grauzone"),
    }
}

#[test]
fn rss2_eintraege_felder_und_warnungen() {
    let z = rss::zerlegen(RSS2, &feed("bsp"), 200).unwrap();
    assert_eq!(z.saetze.len(), 3, "{:?}", z.warnungen);
    // Ohne Titel/Link und doppelte GUID werden übersprungen, nicht verschwiegen.
    assert_eq!(z.warnungen.len(), 2, "{:?}", z.warnungen);
    assert!(
        z.saetze
            .iter()
            .all(|s| s.schluessel.starts_with("bsp:") && s.schluessel.len() == "bsp:".len() + 16)
    );

    let a = &z.saetze[0].inhalt;
    assert_eq!(
        a["titel"],
        "Kritische Lücke in Beispiel-Server & Proxy (CVE-2026-10001)"
    );
    assert_eq!(a["link"], "https://feed.example/artikel/1?utm_source=rss");
    assert_eq!(a["guid"], "beispiel-1");
    assert_eq!(a["datum"], "2026-12-20T15:26:44Z");
    assert_eq!(a["zusammenfassung"], "Ein Angreifer kann Code ausführen.");
    assert_eq!(a["kategorien"], json!(["Schwachstellen", "Server"]));
    // CVEs aus Titel und Volltext, nicht aus der Kanalbeschreibung.
    assert_eq!(a["cves"], json!(["CVE-2026-10001", "CVE-2026-10002"]));
    assert_eq!(a["feed"], "bsp");
    assert_eq!(a["feed_name"], "Beispiel");
    assert_eq!(a["nutzung"], "grauzone");
    // Kein Volltext und kein Autor im Satz.
    let text = a.to_string();
    assert!(!text.contains("Volltext"), "{text}");
    assert!(!text.contains("Erika"), "{text}");
    assert_eq!(
        z.saetze[0].quellzeit,
        Some(datetime!(2026-12-20 15:26:44 UTC))
    );

    let b = &z.saetze[1].inhalt;
    assert_eq!(b["datum"], "2026-12-09T09:00:00Z");
    assert_eq!(b["zusammenfassung"], "Escaped HTML mit CVE-2026-20002.");
    assert_eq!(b["cves"], json!(["CVE-2026-20002"]));

    let c = &z.saetze[2].inhalt;
    assert_eq!(c["link"], "https://feed.example/artikel/3");
    assert!(c["datum"].is_null());
    assert!(z.saetze[2].quellzeit.is_none());
}

#[test]
fn schluessel_stabil_und_je_feed_getrennt() {
    let a = rss::zerlegen(RSS2, &feed("eins"), 200).unwrap();
    let b = rss::zerlegen(RSS2, &feed("eins"), 200).unwrap();
    let c = rss::zerlegen(RSS2, &feed("zwei"), 200).unwrap();
    let ka: Vec<_> = a.saetze.iter().map(|s| s.schluessel.clone()).collect();
    let kb: Vec<_> = b.saetze.iter().map(|s| s.schluessel.clone()).collect();
    assert_eq!(ka, kb);
    assert_eq!(
        ka[0].strip_prefix("eins:"),
        c.saetze[0].schluessel.strip_prefix("zwei:")
    );
    assert_ne!(ka[0], ka[1]);
}

#[test]
fn atom_link_id_und_zeiten() {
    let z = rss::zerlegen(ATOM, &feed("atom"), 200).unwrap();
    assert!(z.warnungen.is_empty(), "{:?}", z.warnungen);
    assert_eq!(z.saetze.len(), 2);
    let a = &z.saetze[0].inhalt;
    assert_eq!(a["titel"], "Update für Beispiel schließt CVE-2026-30003");
    assert_eq!(a["link"], "https://atom.example/news/1.html");
    assert_eq!(a["guid"], "urn:bid:1");
    assert_eq!(a["datum"], "2026-12-18T08:00:00Z");
    assert_eq!(a["aktualisiert"], "2026-12-20T14:19:00Z");
    assert_eq!(a["zusammenfassung"], "Kurztext & mehr.");
    assert_eq!(a["kategorien"], json!(["Patches"]));
    assert_eq!(a["cves"], json!(["CVE-2026-30003", "CVE-2026-30004"]));
    assert_eq!(z.saetze[0].quellzeit, Some(datetime!(2026-12-20 14:19 UTC)));
    assert!(!a.to_string().contains("Max"));

    let b = &z.saetze[1].inhalt;
    assert_eq!(b["datum"], "2026-12-16T18:47:34Z");
    assert_eq!(b["cves"], json!([]));
}

#[test]
fn rdf_rss10() {
    let z = rss::zerlegen(RDF, &feed("rdf"), 200).unwrap();
    assert_eq!(z.saetze.len(), 1, "{:?}", z.warnungen);
    let a = &z.saetze[0].inhalt;
    assert_eq!(a["titel"], "RDF-Eintrag");
    assert_eq!(a["guid"], "https://rdf.example/a/1");
    assert_eq!(a["datum"], "2026-12-17T07:00:00Z");
}

#[test]
fn hoechstens_begrenzt() {
    let z = rss::zerlegen(RSS2, &feed("bsp"), 1).unwrap();
    assert_eq!(z.saetze.len(), 1);
    assert_eq!(z.saetze[0].inhalt["guid"], "beispiel-1");
}

#[test]
fn kaputte_feeds_sind_fehler() {
    let html = b"<!DOCTYPE html><html><body>Access Denied</body></html>";
    let e = rss::zerlegen(html, &feed("x"), 200)
        .unwrap_err()
        .to_string();
    assert!(e.contains("weder RSS noch Atom"), "{e}");
    assert!(rss::zerlegen(b"", &feed("x"), 200).is_err());
    // Einträge vorhanden, aber keiner brauchbar.
    let leer = b"<rss><channel><item><description>x</description></item></channel></rss>";
    assert!(rss::zerlegen(leer, &feed("x"), 200).is_err());
}

#[test]
fn leerer_feed_ist_kein_fehler() {
    let z = rss::zerlegen(
        b"<rss version=\"2.0\"><channel><title>t</title></channel></rss>",
        &feed("x"),
        200,
    )
    .unwrap();
    assert!(z.saetze.is_empty());
}

#[test]
fn feed_ids() {
    assert!(rss::feed_id_gueltig("sans_isc"));
    assert!(!rss::feed_id_gueltig(""));
    assert!(!rss::feed_id_gueltig("Sans"));
    assert!(!rss::feed_id_gueltig("a:b"));
    assert!(!rss::feed_id_gueltig(&"a".repeat(41)));
}
