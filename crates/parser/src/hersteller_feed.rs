//! Gemeinsame Bausteine der Hersteller-Advisories Fortinet, Oracle und Ivanti:
//! RSS-Einträge lesen (ohne XML-Bibliothek, wie bei Cisco), Zeiten nach
//! RFC 2822 und Felder aus CSAF-Dokumenten (2.0 `scores`, 2.1 `metrics`).
//!
//! Absichtlich ein eigenes Modul: die Hersteller-Parser teilen es, ohne die
//! Helfer der übrigen Quellen anzufassen.

use std::collections::BTreeSet;

use serde_json::Value;
use time::OffsetDateTime;
use time::format_description::well_known::{Rfc2822, Rfc3339};

use crate::{Ergebnis, entitaeten_ersetzen, format, zeit};

/// Entfernt XML-Kommentare.
fn ohne_kommentare(text: &str) -> String {
    let mut aus = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(a) = rest.find("<!--") {
        aus.push_str(&rest[..a]);
        match rest[a..].find("-->") {
            Some(e) => rest = &rest[a + e + 3..],
            None => rest = "",
        }
    }
    aus.push_str(rest);
    aus
}

/// Inhalt des ersten Elements `<name>…</name>` (auch `<name attr…>`, auch mit
/// Namensraum wie `csaf:link`), getrimmt, mit ersetzten Entitäten; CDATA wird
/// unverändert übernommen.
pub(crate) fn element(item: &str, name: &str) -> Option<String> {
    let offen = format!("<{name}");
    let zu = format!("</{name}>");
    let mut suche = item;
    let start = loop {
        let a = suche.find(&offen)?;
        let nach = &suche[a + offen.len()..];
        // `<link` darf nicht `<linkx` treffen.
        if nach.starts_with('>') || nach.starts_with(char::is_whitespace) {
            break &nach[nach.find('>')? + 1..];
        }
        suche = nach;
    };
    let roh = &start[..start.find(&zu)?];
    let t = roh.trim();
    if let Some(innen) = t
        .strip_prefix("<![CDATA[")
        .and_then(|r| r.strip_suffix("]]>"))
    {
        return Some(innen.to_owned());
    }
    Some(entitaeten_ersetzen(t))
}

/// Die `<item>`-Blöcke eines RSS-2.0-Feeds (ohne Kommentare). Kein RSS ist
/// ein Fehler.
pub(crate) fn eintraege(text: &str, wo: &str) -> Ergebnis<Vec<String>> {
    if !text.contains("<rss") || !text.contains("<channel") {
        return Err(format(format!("{wo}: kein RSS (rss/channel fehlt)")));
    }
    let text = ohne_kommentare(text);
    let mut aus = Vec::new();
    let mut rest = text.as_str();
    while let Some(a) = rest.find("<item>") {
        let ab = &rest[a + 6..];
        let Some(e) = ab.find("</item>") else {
            return Err(format(format!("{wo}: <item> ohne Ende")));
        };
        aus.push(ab[..e].to_owned());
        rest = &ab[e + 7..];
    }
    Ok(aus)
}

/// Text als UTF-8, sonst Fehler mit Quellenname.
pub(crate) fn utf8<'a>(bytes: &'a [u8], wo: &str) -> Ergebnis<&'a str> {
    std::str::from_utf8(bytes).map_err(|e| format(format!("{wo}: kein UTF-8: {e}")))
}

/// Liest `pubDate` nach RFC 2822 (`Wed, 09 Dec 2026 00:00:00 -0700`); die
/// Zone `Z` (Ivanti) gilt als UTC. Andere Formate wie [`zeit::zeitpunkt`].
pub fn rfc2822(text: &str) -> Ergebnis<OffsetDateTime> {
    let t = text.trim();
    if let Ok(z) = OffsetDateTime::parse(t, &Rfc2822) {
        return Ok(z);
    }
    for zone in [" Z", " UTC", " UT", " GMT"] {
        if let Some(r) = t.strip_suffix(zone)
            && let Ok(z) = OffsetDateTime::parse(&format!("{r} +0000"), &Rfc2822)
        {
            return Ok(z);
        }
    }
    zeit::zeitpunkt(t)
}

pub(crate) fn rfc3339(z: OffsetDateTime) -> String {
    z.format(&Rfc3339).expect("formatierbar")
}

/// Kopf eines CSAF-Dokuments.
#[derive(Debug, Clone)]
pub(crate) struct CsafKopf {
    pub id: String,
    pub titel: Option<String>,
    pub veroeffentlicht: Option<OffsetDateTime>,
    pub aktualisiert: Option<OffsetDateTime>,
    pub version: Option<String>,
}

pub(crate) fn csaf_kopf(doc: &Value, wo: &str) -> Ergebnis<CsafKopf> {
    let d = doc
        .get("document")
        .ok_or_else(|| format(format!("{wo}: kein CSAF ('document' fehlt)")))?;
    let t = &d["tracking"];
    let id = t["id"]
        .as_str()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| format(format!("{wo}: 'document.tracking.id' fehlt")))?
        .to_owned();
    let zeitfeld = |f: &str| t[f].as_str().and_then(|s| zeit::zeitpunkt(s).ok());
    Ok(CsafKopf {
        id,
        titel: d["title"].as_str().map(|s| s.trim().to_owned()),
        veroeffentlicht: zeitfeld("initial_release_date"),
        aktualisiert: zeitfeld("current_release_date"),
        version: t["version"].as_str().map(str::to_owned),
    })
}

/// Eine CVSS-Bewertung (v3 bevorzugt, sonst v4/v2) aus einem Eintrag von
/// `scores` (CSAF 2.0) bzw. `metrics[].content` (CSAF 2.1).
fn bewertung(inhalt: &Value) -> Option<(f64, Option<String>, Option<String>)> {
    ["cvss_v3", "cvss_v4", "cvss_v2"].iter().find_map(|art| {
        let c = inhalt.get(art)?;
        let wert = c["baseScore"].as_f64()?;
        Some((
            wert,
            c["vectorString"].as_str().map(str::to_owned),
            c["baseSeverity"].as_str().map(str::to_owned),
        ))
    })
}

/// Je Schwachstelle: CVE (falls vorhanden) und die höchste Bewertung.
#[derive(Debug, Clone)]
pub(crate) struct CsafSchwachstelle {
    pub cve: Option<String>,
    pub cvss: Option<(f64, Option<String>, Option<String>)>,
}

pub(crate) fn csaf_schwachstellen(doc: &Value) -> Vec<CsafSchwachstelle> {
    let Some(vs) = doc["vulnerabilities"].as_array() else {
        return Vec::new();
    };
    vs.iter()
        .map(|v| {
            let cve = v["cve"]
                .as_str()
                .map(str::trim)
                .filter(|c| crate::cve_id_gueltig(c))
                .map(str::to_owned);
            let inhalte = v["scores"]
                .as_array()
                .into_iter()
                .flatten()
                .chain(
                    v["metrics"]
                        .as_array()
                        .into_iter()
                        .flatten()
                        .map(|m| &m["content"]),
                )
                .filter_map(bewertung);
            let cvss = inhalte.fold(None, |best: Option<(f64, _, _)>, b| match best {
                Some(x) if x.0 >= b.0 => Some(x),
                _ => Some(b),
            });
            CsafSchwachstelle { cve, cvss }
        })
        .collect()
}

/// Namen der Produktzweige (`product_name`, ersatzweise `product_family`),
/// sortiert und ohne Doppelte.
pub(crate) fn csaf_produkte(doc: &Value) -> Vec<String> {
    fn sammeln(b: &Value, kat: &str, aus: &mut BTreeSet<String>) {
        for x in b["branches"].as_array().into_iter().flatten() {
            if x["category"] == kat
                && let Some(n) = x["name"].as_str()
            {
                aus.insert(n.trim().to_owned());
            }
            sammeln(x, kat, aus);
        }
    }
    let mut aus = BTreeSet::new();
    sammeln(&doc["product_tree"], "product_name", &mut aus);
    if aus.is_empty() {
        sammeln(&doc["product_tree"], "product_family", &mut aus);
    }
    aus.into_iter().collect()
}

/// Schweregrad-Wort zu einem CVSS-Wert (CVSS v3: 9,0 kritisch usw.).
pub(crate) fn schweregrad(wert: f64) -> &'static str {
    match wert {
        w if w >= 9.0 => "CRITICAL",
        w if w >= 7.0 => "HIGH",
        w if w >= 4.0 => "MEDIUM",
        w if w > 0.0 => "LOW",
        _ => "NONE",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use time::macros::datetime;

    #[test]
    fn zeiten() {
        assert_eq!(
            rfc2822("Wed, 09 Dec 2026 00:00:00 -0700").unwrap(),
            datetime!(2026-12-09 07:00 UTC)
        );
        assert_eq!(
            rfc2822("Tue, 08 Dec 2026 15:11:59 Z").unwrap(),
            datetime!(2026-12-08 15:11:59 UTC)
        );
        assert_eq!(
            rfc2822("Sat, 4 Oct 2025 12:30:54 -0700").unwrap(),
            datetime!(2025-10-04 19:30:54 UTC)
        );
        assert_eq!(
            rfc2822("2026-12-18 00:00:00").unwrap(),
            datetime!(2026-12-18 0:00 UTC)
        );
        assert!(rfc2822("gestern").is_err());
    }

    #[test]
    fn elemente() {
        let item = "<title>A &amp; B</title><csaf:link>https://x/a.json</csaf:link>\
                    <linkx>n</linkx><link>l</link>";
        assert_eq!(element(item, "title").as_deref(), Some("A & B"));
        assert_eq!(
            element(item, "csaf:link").as_deref(),
            Some("https://x/a.json")
        );
        assert_eq!(element(item, "link").as_deref(), Some("l"));
        assert_eq!(element(item, "guid"), None);
    }

    #[test]
    fn csaf_felder() {
        let doc = json!({
            "document": {"title": " T ", "tracking": {"id": "X-1",
                "initial_release_date": "2026-12-09T00:00:00",
                "current_release_date": "2026-12-18T00:00:00-07:00", "version": "3"}},
            "product_tree": {"branches": [{"category": "vendor", "name": "V", "branches": [
                {"category": "product_name", "name": "B"},
                {"category": "product_family", "name": "F", "branches": [
                    {"category": "product_name", "name": "A"}]}]}]},
            "vulnerabilities": [
                {"cve": "CVE-2026-1111", "scores": [{"cvss_v3": {"baseScore": 5.0}},
                    {"cvss_v3": {"baseScore": 7.5, "vectorString": "CVSS:3.1/x"}}]},
                {"cve": "kaputt", "metrics": [{"content": {"cvss_v3": {"baseScore": 9.8,
                    "baseSeverity": "CRITICAL"}}}]},
                {}
            ]
        });
        let k = csaf_kopf(&doc, "t").unwrap();
        assert_eq!(k.id, "X-1");
        assert_eq!(k.titel.as_deref(), Some("T"));
        assert_eq!(k.veroeffentlicht, Some(datetime!(2026-12-09 0:00 UTC)));
        assert_eq!(k.aktualisiert, Some(datetime!(2026-12-18 07:00 UTC)));
        assert_eq!(csaf_produkte(&doc), ["A", "B"]);
        let s = csaf_schwachstellen(&doc);
        assert_eq!(s.len(), 3);
        assert_eq!(s[0].cve.as_deref(), Some("CVE-2026-1111"));
        assert_eq!(s[0].cvss.as_ref().unwrap().0, 7.5);
        assert_eq!(s[1].cve, None);
        assert_eq!(s[1].cvss.as_ref().unwrap().0, 9.8);
        assert!(s[2].cvss.is_none());
        assert!(csaf_kopf(&json!({"document": {"tracking": {}}}), "t").is_err());
        assert_eq!(schweregrad(9.8), "CRITICAL");
        assert_eq!(schweregrad(4.0), "MEDIUM");
    }
}
