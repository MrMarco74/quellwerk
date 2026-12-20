//! Ivanti-Sicherheitsmeldungen über den RSS-Feed der Blog-Rubrik "Security
//! Advisory" (`https://www.ivanti.com/blog/topics/security-advisory/rss`).
//!
//! Geprüft am 20.12.2026: Ivanti hat keine `provider-metadata.json` (CSAF)
//! und keinen eigenen Advisory-Feed; die Advisories selbst stehen im
//! Kundenforum `forums.ivanti.com` (Salesforce-Oberfläche, für automatische
//! Abrufe ungeeignet). Der Blog-Feed (19 Einträge) bringt zu jedem Patchtag
//! (zweiter Dienstag im Monat) und zu Sondermeldungen einen Beitrag, der die
//! betroffenen Produkte nennt und auf die Forum-Advisories verlinkt.
//!
//! Ein Satz je Beitrag, Schlüssel = letzter Pfadteil von `link`
//! (`december-2026-security-update`), Quellzeit = `pubDate`. Inhalt: `id`,
//! `titel`, `link`, `guid`, `veroeffentlicht`, `cves` (aus Titel, Text und den
//! Advisory-Adressen), `advisories` (je verlinktem Forum-Advisory Titel und
//! Adresse), `produkte` (Titel der verlinkten Advisories, meist Produktnamen),
//! `beschreibung` (HTML). Schweregrad und CVSS stehen nicht im Feed (nur in
//! den Forum-Advisories) und fehlen deshalb.

use std::collections::BTreeSet;

use serde_json::{Map, Value, json};

use crate::hersteller_feed::{eintraege, element, rfc2822, rfc3339, utf8};
use crate::{Ergebnis, Satz, Zerlegung, cves_im_text, entitaeten_ersetzen, format};

/// Nur Verweise auf diesen Host gelten als Advisory.
pub const FORUM: &str = "https://forums.ivanti.com/";

/// Prüft einen Schlüssel: Kleinbuchstaben, Ziffern, `-`, höchstens 150 Zeichen.
pub fn id_gueltig(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 150
        && id
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

/// Verweise `<a href="…">Text</a>` auf das Forum, in Reihenfolge, ohne Doppelte.
fn advisories(html: &str) -> Vec<(String, String)> {
    let mut aus = Vec::new();
    let mut gesehen = BTreeSet::new();
    let mut rest = html;
    while let Some(a) = rest.find("<a ") {
        rest = &rest[a + 3..];
        let Some(ende_tag) = rest.find('>') else {
            break;
        };
        let tag = &rest[..ende_tag];
        let Some(h) = tag.find("href=\"") else {
            continue;
        };
        let href = &tag[h + 6..];
        let href = &href[..href.find('"').unwrap_or(href.len())];
        let nach = &rest[ende_tag + 1..];
        let text = &nach[..nach.find("</a>").unwrap_or(0)];
        let href = entitaeten_ersetzen(href);
        if href.starts_with(FORUM) && gesehen.insert(href.clone()) {
            let text = entitaeten_ersetzen(text)
                .split_whitespace()
                .collect::<Vec<_>>()
                .join(" ");
            aus.push((text, href));
        }
    }
    aus
}

/// Zerlegt den Feed in Sätze je Beitrag. Ein Feed ohne brauchbaren Eintrag ist
/// ein Fehler.
pub fn zerlegen(bytes: &[u8]) -> Ergebnis<Zerlegung> {
    let wo = "Ivanti Security Advisory";
    let items = eintraege(utf8(bytes, wo)?, wo)?;
    let mut z = Zerlegung::default();
    let mut uebersprungen = 0;
    for (i, item) in items.iter().enumerate() {
        let link = element(item, "link").unwrap_or_default();
        let id = link
            .split(['?', '#'])
            .next()
            .unwrap_or_default()
            .trim_end_matches('/')
            .rsplit('/')
            .next()
            .unwrap_or_default()
            .to_ascii_lowercase();
        if !link.starts_with("https://www.ivanti.com/") || !id_gueltig(&id) {
            z.warnen(
                &mut uebersprungen,
                format!("{wo} Eintrag {i}: kein brauchbarer Schlüssel im link ('{link}')"),
            );
            continue;
        }
        let Some(zeit) = element(item, "pubDate").and_then(|t| rfc2822(&t).ok()) else {
            z.warnen(
                &mut uebersprungen,
                format!("{wo} {id}: 'pubDate' fehlt oder ist unlesbar"),
            );
            continue;
        };
        let titel = element(item, "title").unwrap_or_default();
        // Die Beschreibung ist einmal XML-escaped, element() liefert HTML.
        let beschreibung = element(item, "description").unwrap_or_default();
        let adv = advisories(&beschreibung);
        let mut cves: BTreeSet<String> = cves_im_text(&titel).into_iter().collect();
        cves.extend(cves_im_text(&beschreibung));
        // Forum-Adressen schreiben CVEs als `CVE-2026-141275`.
        for (_, href) in &adv {
            cves.extend(cves_im_text(&href.to_ascii_uppercase()));
        }
        let mut m = Map::new();
        m.insert("id".into(), Value::from(id.as_str()));
        m.insert("titel".into(), Value::from(titel));
        m.insert("link".into(), Value::from(link.as_str()));
        if let Some(g) = element(item, "guid") {
            m.insert("guid".into(), Value::from(g));
        }
        m.insert("veroeffentlicht".into(), Value::from(rfc3339(zeit)));
        m.insert("cves".into(), json!(cves));
        m.insert(
            "produkte".into(),
            json!(
                adv.iter()
                    .map(|(t, _)| t.as_str())
                    .filter(|t| !t.is_empty())
                    .collect::<BTreeSet<_>>()
            ),
        );
        m.insert(
            "advisories".into(),
            Value::Array(
                adv.iter()
                    .map(|(t, h)| json!({"titel": t, "link": h}))
                    .collect(),
            ),
        );
        m.insert("beschreibung".into(), Value::from(beschreibung));
        z.saetze.push(Satz {
            schluessel: id,
            quellzeit: Some(zeit),
            inhalt: Value::Object(m),
        });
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
    fn verweise() {
        let h = r#"<li><a href="https://forums.ivanti.com/s/article/A-CVE-2026-1">Ivanti &amp; X</a></li>
                   <a href="https://www.ivanti.com/x">Blog</a><a class="k" href="https://forums.ivanti.com/s/article/A-CVE-2026-1">doppelt</a>
                   <a href="https://forums.ivanti.com.boese.example/s">fremd</a>"#;
        assert_eq!(
            advisories(h),
            [(
                "Ivanti & X".to_owned(),
                "https://forums.ivanti.com/s/article/A-CVE-2026-1".to_owned()
            )]
        );
    }

    #[test]
    fn ids() {
        assert!(id_gueltig("december-2026-security-update"));
        assert!(!id_gueltig("Dec 2026"));
        assert!(!id_gueltig(""));
    }
}
