//! Cisco Security Advisories als RSS 2.0
//! (`https://sec.cloudapps.cisco.com/security/center/psirtrss20/CiscoSecurityAdvisory.xml`).
//!
//! Der Feed nennt die jüngsten 50 Advisories, zuletzt aktualisierte zuerst. Je
//! `<item>`: `title`, `link` (mit Zählparametern `vs_f=…`), `description`
//! (HTML, einmal XML-escaped), `pubDate` (`2026-12-17 20:53:21.0`, ohne
//! Zeitzone), `pubVersion` (`1.12`) und `guid` (saubere Advisory-Adresse).
//! `pubDate` ist die letzte Aktualisierung, nicht die Erstveröffentlichung
//! (geprüft 20.12.2026: das nginx-Advisory vom November steht mit Version 1.12
//! am 17.12.). Die Zeit gilt als UTC (Annahme; viele Einträge stehen auf
//! 16:00:00, Ciscos übliche Veröffentlichungszeit in GMT).
//!
//! Ein Satz je Advisory, Schlüssel = letzter Pfadteil von `guid`
//! (`cisco-sa-…`, Meraki erscheint als `cisco-sa-meraki-…`), Quellzeit =
//! `pubDate`. Ein Eintrag ohne `cisco-sa-`-Kennung oder ohne lesbares
//! `pubDate` wird mit Warnung übersprungen.
//!
//! Inhalt: die Felder der Quelle (`title`, `link`, `guid`, `pubDate`,
//! `pubVersion`, `description` mit ersetzten XML-Entitäten, also als HTML),
//! dazu
//! - `id`: die Advisory-Kennung (= Schlüssel),
//! - `aktualisiert`: `pubDate` als RFC 3339,
//! - `schweregrad`: "Security Impact Rating" aus dem Anhang der Beschreibung
//!   (`Critical`, `High`, `Medium`, `Low`, `Informational`), sonst fehlt das Feld,
//! - `cves`: CVE-IDs aus der Zeile `CVE:` im Anhang (sortiert, ohne Doppelte;
//!   leer, wenn die Zeile fehlt, etwa bei Informational-Hinweisen).
//!
//! Betroffene Produkte und CVSS stehen nicht im Feed (nur auf der Detailseite
//! bzw. im CSAF unter `www.cisco.com`, das automatische Abrufe mit 403 sperrt).

use serde_json::{Map, Value};
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

use crate::{Ergebnis, Satz, Zerlegung, cves_im_text, entitaeten_ersetzen, format, zeit};

/// Präfix der Advisory-Kennungen.
pub const PRAEFIX: &str = "cisco-sa-";

/// Prüft eine Advisory-Kennung: `cisco-sa-`, dann Buchstaben, Ziffern, `-`, `_`.
pub fn id_gueltig(id: &str) -> bool {
    id.strip_prefix(PRAEFIX).is_some_and(|r| {
        !r.is_empty()
            && r.len() <= 120
            && r.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    })
}

/// Entfernt XML-Kommentare (`<!-- I2R 9899 -->` steht in jedem Eintrag).
fn ohne_kommentare(text: &str) -> String {
    let mut aus = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(a) = rest.find("<!--") {
        aus.push_str(&rest[..a]);
        match rest[a..].find("-->") {
            Some(e) => rest = &rest[a + e + 3..],
            None => {
                rest = "";
            }
        }
    }
    aus.push_str(rest);
    aus
}

/// Inhalt des ersten Elements `<name>…</name>` (auch `<name attr…>`), mit
/// ersetzten Entitäten; CDATA wird unverändert übernommen.
fn element(item: &str, name: &str) -> Option<String> {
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

/// Wert hinter `marke` bis zum nächsten Tag (`&lt;`/`<`) oder Zeilenende.
fn anhang<'a>(beschreibung: &'a str, marke: &str) -> Option<&'a str> {
    let ab = &beschreibung[beschreibung.rfind(marke)? + marke.len()..];
    let ende = ab
        .find(['<', '\n', '\r'])
        .into_iter()
        .chain(ab.find("&lt;"))
        .min()
        .unwrap_or(ab.len());
    let wert = ab[..ende].trim();
    (!wert.is_empty()).then_some(wert)
}

/// Die `<item>`-Blöcke des Feeds (ohne Kommentare).
fn eintraege(text: &str) -> Ergebnis<Vec<String>> {
    if !text.contains("<rss") || !text.contains("<channel") {
        return Err(format("Cisco PSIRT: kein RSS (rss/channel fehlt)"));
    }
    let text = ohne_kommentare(text);
    let mut aus = Vec::new();
    let mut rest = text.as_str();
    while let Some(a) = rest.find("<item>") {
        let ab = &rest[a + 6..];
        let Some(e) = ab.find("</item>") else {
            return Err(format("Cisco PSIRT: <item> ohne Ende"));
        };
        aus.push(ab[..e].to_owned());
        rest = &ab[e + 7..];
    }
    Ok(aus)
}

fn satz(item: &str, id: String, zeit: OffsetDateTime) -> Satz {
    let mut inhalt = Map::new();
    inhalt.insert("id".into(), Value::from(id.as_str()));
    for feld in [
        "title",
        "link",
        "guid",
        "pubDate",
        "pubVersion",
        "description",
    ] {
        if let Some(w) = element(item, feld) {
            inhalt.insert(feld.to_owned(), Value::from(w));
        }
    }
    inhalt.insert(
        "aktualisiert".into(),
        Value::from(zeit.format(&Rfc3339).expect("formatierbar")),
    );
    let beschreibung = element(item, "description").unwrap_or_default();
    if let Some(s) = anhang(&beschreibung, "Security Impact Rating:") {
        inhalt.insert("schweregrad".into(), Value::from(s));
    }
    // Die Zeile "CVE:" im Anhang (nicht die Erwähnungen im Fließtext).
    let cves = anhang(&beschreibung, "&gt;CVE:")
        .or_else(|| anhang(&beschreibung, ">CVE:"))
        .map(cves_im_text)
        .unwrap_or_default();
    inhalt.insert(
        "cves".into(),
        Value::Array(cves.into_iter().map(Value::from).collect()),
    );
    Satz {
        schluessel: id,
        quellzeit: Some(zeit),
        inhalt: Value::Object(inhalt),
    }
}

/// Zerlegt den Feed in Sätze je Advisory. Ein Feed ohne Einträge ist ein
/// Fehler (der echte Feed hat immer 50).
pub fn zerlegen(bytes: &[u8]) -> Ergebnis<Zerlegung> {
    let text =
        std::str::from_utf8(bytes).map_err(|e| format(format!("Cisco PSIRT: kein UTF-8: {e}")))?;
    let items = eintraege(text)?;
    if items.is_empty() {
        return Err(format("Cisco PSIRT: Feed ohne Einträge"));
    }
    let wo = "Cisco PSIRT";
    let mut z = Zerlegung::default();
    let mut uebersprungen = 0;
    for (i, item) in items.iter().enumerate() {
        let quelle = element(item, "guid").or_else(|| element(item, "link"));
        let id = quelle
            .as_deref()
            .map(|u| u.split(['?', '#']).next().unwrap_or_default())
            .and_then(|u| u.trim_end_matches('/').rsplit('/').next())
            .unwrap_or_default()
            .to_owned();
        if !id_gueltig(&id) {
            z.warnen(
                &mut uebersprungen,
                format!("{wo} Eintrag {i}: keine cisco-sa-Kennung in guid/link ('{id}')"),
            );
            continue;
        }
        let zeit = match element(item, "pubDate").map(|t| zeit::zeitpunkt(&t)) {
            Some(Ok(t)) => t,
            _ => {
                z.warnen(
                    &mut uebersprungen,
                    format!("{wo} {id}: 'pubDate' fehlt oder ist unlesbar"),
                );
                continue;
            }
        };
        z.saetze.push(satz(item, id, zeit));
    }
    z.abschliessen(wo, uebersprungen);
    if z.saetze.is_empty() {
        return Err(format(format!(
            "{wo}: kein brauchbarer Eintrag ({})",
            z.warnungen.join("; ")
        )));
    }
    Ok(z)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ids() {
        for (id, ok) in [
            ("cisco-sa-nginx-nov-2026-e8jska2s", true),
            ("cisco-sa-meraki-mx-vpn-dos-QTRHzG2", true),
            ("cisco-sa-20180328-smi2", true),
            ("cisco-sa-", false),
            ("CiscoSecurityAdvisory", false),
            ("cisco-sa-a b", false),
            ("", false),
        ] {
            assert_eq!(id_gueltig(id), ok, "{id}");
        }
    }

    #[test]
    fn elemente_und_anhang() {
        let item = "<title>A &amp; B</title><link>x?vs_f=1</link><linkx>n</linkx>\
                    <description><![CDATA[<p>roh</p>]]></description>";
        assert_eq!(element(item, "title").as_deref(), Some("A & B"));
        assert_eq!(element(item, "link").as_deref(), Some("x?vs_f=1"));
        assert_eq!(element(item, "description").as_deref(), Some("<p>roh</p>"));
        assert_eq!(element(item, "guid"), None);
        let b = "<p>Text CVE: CVE-2026-1111</p>\n&lt;br/&gt;Security Impact Rating:  High\n\
                 &lt;br/&gt;CVE: CVE-2026-2222,CVE-2026-3333\n";
        assert_eq!(anhang(b, "Security Impact Rating:"), Some("High"));
        assert_eq!(anhang(b, "&gt;CVE:"), Some("CVE-2026-2222,CVE-2026-3333"));
        assert_eq!(ohne_kommentare("a<!-- x -->b<!-- y"), "ab");
    }
}
