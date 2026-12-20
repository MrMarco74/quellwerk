//! Fortinet PSIRT-Advisories (FortiGuard): RSS-Feed
//! `https://www.fortiguard.com/rss/ir.xml` (die jüngsten 50 Advisories) und je
//! Advisory ein CSAF-Dokument auf `filestore.fortinet.com`.
//!
//! Geprüft am 20.12.2026: Fortinet hat keine `provider-metadata.json` (weder
//! unter `www.fortiguard.com` noch `fortiguard.fortinet.com`) und steht nicht
//! im BSI-Lister; der generische CSAF-Abruf findet die Dokumente also nicht.
//! Jeder Feed-Eintrag nennt sein CSAF-Dokument aber in `<csaf:link>`
//! (CSAF 2.1, etwa 4 KB) und zusätzlich ein CVRF-1.2-Dokument.
//!
//! Feed-Eintrag: `title`, `link` (`…/psirt/FG-IR-26-280`), `description`
//! (HTML in CDATA mit "CVSSv3 Score: 9.8", Zusammenfassung und
//! "Revised on 2026-12-18 00:00:00"), `pubDate` (RFC 2822, Erstveröffentlichung),
//! `csaf:link`, `cvrf:link`. CVEs stehen im Feed nur selten (im Titel oder
//! Text), deshalb kommen die Sätze aus dem CSAF.
//!
//! Wer einen Satz liefert, hängt nur am Eintrag selbst, nie an einem
//! Zeitfenster (sonst wechselte ein Satz zwischen zwei Fassungen):
//! - Einträge mit gültigem CSAF-Link ([`csaf_gueltig`]): nur das CSAF-Dokument
//!   ([`csaf_zerlegen`]), der Feed liefert für sie nichts.
//! - Einträge ohne (gültigen) CSAF-Link: ein Satz aus dem Feed
//!   ([`feed_zerlegen`]).
//!
//! Schlüssel = Advisory-Kennung `FG-IR-JJ-NNN`, Quellzeit = letzte Revision.
//! Inhalt: `id`, `titel`, `link`, `veroeffentlicht`, `aktualisiert`, `cvss`
//! (höchster Basiswert), `cvss_vektor`, `schweregrad`, `cves`, `produkte` und
//! aus dem CSAF zusätzlich `version`, `schwachstellen` (je CVE Wert und
//! Vektor), `zusammenfassung`, `csaf` (Adresse des Dokuments).

use serde_json::{Map, Value, json};
use time::OffsetDateTime;

use crate::hersteller_feed::{
    csaf_kopf, csaf_produkte, csaf_schwachstellen, eintraege, element, rfc2822, rfc3339,
    schweregrad, utf8,
};
use crate::{Ergebnis, Satz, Zerlegung, cves_im_text, format, json as json_lesen, zeit};

/// Ablage der CSAF-Dokumente; nur Links darunter werden geholt.
pub const CSAF_BASIS: &str = "https://filestore.fortinet.com/fortiguard/psirt/";
/// Detailseite eines Advisories.
pub const SEITE: &str = "https://fortiguard.fortinet.com/psirt/";

/// Prüft eine Advisory-Kennung `FG-IR-JJ-N…` (zweistelliges Jahr, 1–5 Ziffern).
pub fn id_gueltig(id: &str) -> bool {
    let Some(r) = id.strip_prefix("FG-IR-") else {
        return false;
    };
    let mut teile = r.split('-');
    let (Some(jahr), Some(nr), None) = (teile.next(), teile.next(), teile.next()) else {
        return false;
    };
    jahr.len() == 2
        && jahr.bytes().all(|b| b.is_ascii_digit())
        && (1..=5).contains(&nr.len())
        && nr.bytes().all(|b| b.is_ascii_digit())
}

/// Ein CSAF-Link wird nur geholt, wenn er direkt unter `basis` liegt (endet
/// auf `/`) und der Dateiname nur aus Buchstaben, Ziffern, `.`, `-`, `_`
/// besteht und auf `.json` endet: keine fremden Hosts, keine Pfadsprünge,
/// keine Abfrageteile.
pub fn csaf_gueltig(url: &str, basis: &str) -> bool {
    url.strip_prefix(basis).is_some_and(|name| {
        basis.ends_with('/')
            && name.ends_with(".json")
            && name.len() <= 300
            && !name.contains("..")
            && name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
    })
}

/// Ein Eintrag des Feeds.
#[derive(Debug, Clone, PartialEq)]
pub struct Eintrag {
    pub id: String,
    pub titel: String,
    pub link: String,
    pub csaf: Option<String>,
    pub veroeffentlicht: OffsetDateTime,
    /// "Revised on …" aus der Beschreibung, sonst `pubDate`.
    pub aktualisiert: OffsetDateTime,
    pub cvss: Option<f64>,
    pub beschreibung: String,
}

/// Text hinter `marke` bis zum nächsten Tag, ohne Leerraum.
fn nach_marke<'a>(text: &'a str, marke: &str) -> Option<&'a str> {
    let ab = &text[text.find(marke)? + marke.len()..];
    // Über schließende Tags direkt hinter der Marke hinweg (`</strong>`).
    let ab = ab.trim_start();
    let ab = match ab.strip_prefix("</") {
        Some(r) => r[r.find('>')? + 1..].trim_start(),
        None => ab,
    };
    let ende = ab.find('<').unwrap_or(ab.len());
    let w = ab[..ende].trim();
    (!w.is_empty()).then_some(w)
}

fn eintrag(item: &str) -> Result<Eintrag, String> {
    let link = element(item, "link").unwrap_or_default();
    let id = link
        .split(['?', '#'])
        .next()
        .unwrap_or_default()
        .trim_end_matches('/')
        .rsplit('/')
        .next()
        .unwrap_or_default()
        .to_owned();
    if !id_gueltig(&id) {
        return Err(format!("keine FG-IR-Kennung im link ('{link}')"));
    }
    let veroeffentlicht = element(item, "pubDate")
        .and_then(|t| rfc2822(&t).ok())
        .ok_or_else(|| format!("{id}: 'pubDate' fehlt oder ist unlesbar"))?;
    let beschreibung = element(item, "description").unwrap_or_default();
    let revidiert = nach_marke(&beschreibung, "Revised on").and_then(|t| zeit::zeitpunkt(t).ok());
    let cvss = nach_marke(&beschreibung, "CVSSv3 Score:").and_then(|t| t.parse::<f64>().ok());
    Ok(Eintrag {
        titel: element(item, "title").unwrap_or_default(),
        csaf: element(item, "csaf:link"),
        aktualisiert: revidiert.unwrap_or(veroeffentlicht).max(veroeffentlicht),
        veroeffentlicht,
        cvss,
        beschreibung,
        link,
        id,
    })
}

/// Liest den Feed: brauchbare Einträge und Warnungen zu übersprungenen.
/// Kein RSS oder kein brauchbarer Eintrag ist ein Fehler.
pub fn liste(bytes: &[u8]) -> Ergebnis<(Vec<Eintrag>, Vec<String>)> {
    let wo = "Fortinet PSIRT";
    let items = eintraege(utf8(bytes, wo)?, wo)?;
    let mut z = Zerlegung::default();
    let mut uebersprungen = 0;
    let mut aus = Vec::new();
    for (i, item) in items.iter().enumerate() {
        match eintrag(item) {
            Ok(e) => aus.push(e),
            Err(w) => z.warnen(&mut uebersprungen, format!("{wo} Eintrag {i}: {w}")),
        }
    }
    z.abschliessen(wo, uebersprungen);
    if aus.is_empty() {
        return Err(format(format!(
            "{wo}: kein brauchbarer Eintrag ({})",
            z.warnungen.join("; ")
        )));
    }
    Ok((aus, z.warnungen))
}

/// Sätze aus dem Feed, nur für Einträge ohne gültigen CSAF-Link (die übrigen
/// kommen aus [`csaf_zerlegen`]). Ein Feed, in dem alle Einträge CSAF haben,
/// liefert keine Sätze und keinen Fehler.
pub fn feed_zerlegen(bytes: &[u8], csaf_basis: &str) -> Ergebnis<Zerlegung> {
    let (eintraege, warnungen) = liste(bytes)?;
    let mut z = Zerlegung {
        saetze: Vec::new(),
        warnungen,
    };
    for e in eintraege {
        match &e.csaf {
            Some(u) if csaf_gueltig(u, csaf_basis) => continue,
            Some(u) => z.warnungen.push(format!(
                "Fortinet PSIRT {}: CSAF-Link außerhalb {csaf_basis} nicht geholt ('{u}'), Satz aus dem Feed",
                e.id
            )),
            None => {}
        }
        let mut cves = cves_im_text(&e.titel);
        cves.extend(cves_im_text(&e.beschreibung));
        cves.sort();
        cves.dedup();
        let mut m = Map::new();
        m.insert("id".into(), Value::from(e.id.as_str()));
        m.insert("titel".into(), Value::from(e.titel));
        m.insert("link".into(), Value::from(e.link));
        m.insert(
            "veroeffentlicht".into(),
            Value::from(rfc3339(e.veroeffentlicht)),
        );
        m.insert("aktualisiert".into(), Value::from(rfc3339(e.aktualisiert)));
        if let Some(c) = e.cvss {
            m.insert("cvss".into(), json!(c));
            m.insert("schweregrad".into(), Value::from(schweregrad(c)));
        }
        m.insert("cves".into(), json!(cves));
        m.insert("produkte".into(), json!([]));
        m.insert("beschreibung".into(), Value::from(e.beschreibung));
        m.insert("herkunft".into(), Value::from("feed"));
        z.saetze.push(Satz {
            schluessel: e.id,
            quellzeit: Some(e.aktualisiert),
            inhalt: Value::Object(m),
        });
    }
    Ok(z)
}

/// Ein Satz aus einem CSAF-Dokument. `erwartet` ist die Kennung aus dem
/// Feed-Eintrag, der auf das Dokument zeigte; weicht `tracking.id` ab, ist das
/// ein Fehler (kein Satz unter fremdem Schlüssel).
pub fn csaf_zerlegen(bytes: &[u8], erwartet: &str, url: &str) -> Ergebnis<Zerlegung> {
    let wo = "Fortinet CSAF";
    let doc = json_lesen(bytes)?;
    let k = csaf_kopf(&doc, wo)?;
    if !id_gueltig(&k.id) {
        return Err(format(format!("{wo}: Kennung '{}' ungültig", k.id)));
    }
    if k.id != erwartet {
        return Err(format(format!(
            "{wo}: Dokument nennt '{}', erwartet war '{erwartet}'",
            k.id
        )));
    }
    let schwach = csaf_schwachstellen(&doc);
    let mut cves: Vec<String> = schwach.iter().filter_map(|s| s.cve.clone()).collect();
    cves.sort();
    cves.dedup();
    let hoechste =
        schwach
            .iter()
            .filter_map(|s| s.cvss.as_ref())
            .fold(None, |b: Option<&(f64, _, _)>, x| match b {
                Some(y) if y.0 >= x.0 => Some(y),
                _ => Some(x),
            });
    let zusammenfassung = doc["vulnerabilities"]
        .as_array()
        .into_iter()
        .flatten()
        .flat_map(|v| {
            v["notes"]
                .as_array()
                .into_iter()
                .flatten()
                .filter(|n| n["category"] == "summary")
                .chain(v["references"].as_array().into_iter().flatten())
        })
        .find_map(|n| n["text"].as_str().or_else(|| n["summary"].as_str()))
        .map(|s| s.trim().to_owned());
    let quellzeit = k.aktualisiert.or(k.veroeffentlicht);
    let mut m = Map::new();
    m.insert("id".into(), Value::from(k.id.as_str()));
    m.insert("titel".into(), json!(k.titel));
    m.insert("link".into(), Value::from(format!("{SEITE}{}", k.id)));
    if let Some(t) = k.veroeffentlicht {
        m.insert("veroeffentlicht".into(), Value::from(rfc3339(t)));
    }
    if let Some(t) = quellzeit {
        m.insert("aktualisiert".into(), Value::from(rfc3339(t)));
    }
    if let Some(v) = k.version {
        m.insert("version".into(), Value::from(v));
    }
    if let Some((wert, vektor, grad)) = hoechste {
        m.insert("cvss".into(), json!(wert));
        if let Some(v) = vektor {
            m.insert("cvss_vektor".into(), Value::from(v.as_str()));
        }
        let grad = grad
            .as_deref()
            .map(str::to_uppercase)
            .unwrap_or_else(|| schweregrad(*wert).to_owned());
        m.insert("schweregrad".into(), Value::from(grad));
    }
    m.insert("cves".into(), json!(cves));
    m.insert("produkte".into(), json!(csaf_produkte(&doc)));
    m.insert(
        "schwachstellen".into(),
        Value::Array(
            schwach
                .iter()
                .map(|s| {
                    json!({
                        "cve": s.cve,
                        "cvss": s.cvss.as_ref().map(|c| c.0),
                        "cvss_vektor": s.cvss.as_ref().and_then(|c| c.1.clone()),
                    })
                })
                .collect(),
        ),
    );
    if let Some(s) = zusammenfassung {
        m.insert("zusammenfassung".into(), Value::from(s));
    }
    m.insert("csaf".into(), Value::from(url));
    m.insert("herkunft".into(), Value::from("csaf"));
    Ok(Zerlegung {
        saetze: vec![Satz {
            schluessel: k.id,
            quellzeit,
            inhalt: Value::Object(m),
        }],
        warnungen: Vec::new(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ids() {
        for (id, ok) in [
            ("FG-IR-26-280", true),
            ("FG-IR-19-1", true),
            ("FG-IR-2026-280", false),
            ("FG-IR-26-", false),
            ("FG-IR-26-280-1", false),
            ("fg-ir-26-280", false),
            ("", false),
        ] {
            assert_eq!(id_gueltig(id), ok, "{id}");
        }
    }

    #[test]
    fn csaf_links() {
        let b = CSAF_BASIS;
        assert!(csaf_gueltig(
            "https://filestore.fortinet.com/fortiguard/psirt/csaf_x-y_fg-ir-26-280.json",
            b
        ));
        for schlecht in [
            "https://filestore.fortinet.com.boese.example/fortiguard/psirt/a.json",
            "https://filestore.fortinet.com/fortiguard/psirt/../x/a.json",
            "https://filestore.fortinet.com/fortiguard/psirt/unter/a.json",
            "https://filestore.fortinet.com/fortiguard/psirt/a.json?x=1",
            "https://filestore.fortinet.com/fortiguard/psirt/a.xml",
            "http://filestore.fortinet.com/fortiguard/psirt/a.json",
            "https://boese.example/a.json",
        ] {
            assert!(!csaf_gueltig(schlecht, b), "{schlecht}");
        }
        // Eine Basis ohne Schrägstrich am Ende ließe Nachbarpfade zu.
        assert!(!csaf_gueltig("https://h/psirtx.json", "https://h/psirt"));
    }

    #[test]
    fn marken() {
        let d = "<p>\n <strong>\n  CVSSv3 Score:\n </strong>\n 9.8\n</p><p><em>Revised on 2026-12-18 00:00:00</em></p>";
        assert_eq!(nach_marke(d, "CVSSv3 Score:"), Some("9.8"));
        assert_eq!(nach_marke(d, "Revised on"), Some("2026-12-18 00:00:00"));
        assert_eq!(nach_marke(d, "fehlt"), None);
    }
}
