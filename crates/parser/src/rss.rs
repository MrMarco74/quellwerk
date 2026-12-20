//! Generische RSS-/Atom-Feeds (RSS 2.0, RSS 1.0/RDF, Atom 1.0).
//!
//! Ein Satz je Eintrag (`<item>` bzw. `<entry>`). Schlüssel =
//! `<feed>:<h>`, wobei `<h>` die ersten 16 Hex-Zeichen von SHA-256 über die
//! stabile Kennung des Eintrags sind: `guid` (RSS 2.0), `id` (Atom),
//! `rdf:about` (RSS 1.0), sonst der Link, sonst Titel und Datum. So bleibt der
//! Schlüssel gleich, wenn der Feed Titel oder Text nachbessert (dann entsteht
//! eine neue Fassung desselben Satzes).
//!
//! Inhalt (nur Metadaten und Kurztext, kein Volltext):
//! - `feed`: Kennung des Feeds aus der Konfiguration, `feed_name` (falls gesetzt),
//! - `titel`: Text (Entitäten ersetzt, bei Atom `type="html"` ohne Markup),
//! - `link`: Adresse des Artikels (Atom: `link` mit `rel="alternate"` oder ohne `rel`),
//! - `guid`: die Kennung, aus der der Schlüssel entsteht,
//! - `datum`: Veröffentlichung als RFC 3339 (`pubDate`, `dc:date`, Atom
//!   `published`, sonst `updated`); Quellzeit ist Atom `updated`, sonst `datum`,
//! - `zusammenfassung`: `description`/`summary` als Text ohne HTML, Leerraum
//!   zusammengezogen, höchstens [`ZUSAMMENFASSUNG_MAX`] Zeichen (`content:encoded`
//!   und Atom `content` werden nie gespeichert),
//! - `kategorien`: `category` (RSS: Text, Atom: `term`), ohne Doppelte,
//! - `cves`: CVE-IDs aus Titel, Beschreibung und Volltext (sofern vorhanden;
//!   gelesen, aber nicht gespeichert), sortiert und ohne Doppelte,
//! - `nutzung`: Einordnung des Feeds aus der Konfiguration (falls gesetzt).
//!
//! Autorennamen werden bewusst nicht übernommen.
//!
//! Robustheit: kein XML-Parser, sondern ein toleranter Scanner (Feeds sind oft
//! nicht wohlgeformt). Kommentare werden entfernt, CDATA bleibt wörtlich.
//! Kein UTF-8: verlustbehaftet gelesen. Eine Antwort ohne `<rss`, `<rdf:RDF`
//! oder `<feed` (etwa eine HTML-Fehlerseite) ist ein Fehler, ebenso ein Feed,
//! dessen Einträge alle unbrauchbar sind. Ein leerer Feed liefert keine Sätze.
//! Einträge ohne Titel und Link werden mit Warnung übersprungen, doppelte
//! Schlüssel im selben Abruf ebenfalls. Höchstens `hoechstens` Einträge in
//! Dokumentreihenfolge (Feeds stehen fast immer jüngste zuerst).

use std::collections::BTreeSet;

use html5gum::{DefaultEmitter, Token, Tokenizer};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

use crate::{Ergebnis, Satz, Zerlegung, cves_im_text, entitaeten_ersetzen, format, zeit};

/// Höchstlänge der Zusammenfassung in Zeichen.
pub const ZUSAMMENFASSUNG_MAX: usize = 500;
/// Höchstlänge des Titels in Zeichen.
pub const TITEL_MAX: usize = 400;
/// Höchstzahl der Kategorien je Eintrag.
pub const KATEGORIEN_MAX: usize = 10;
/// Standard für die Zahl der Einträge je Abruf.
pub const HOECHSTENS: usize = 200;

/// Angaben zum Feed aus der Konfiguration.
#[derive(Debug, Clone, Default)]
pub struct Feed<'a> {
    pub id: &'a str,
    pub name: Option<&'a str>,
    pub nutzung: Option<&'a str>,
}

/// Prüft eine Feed-Kennung: 1 bis 40 Zeichen aus `a-z`, `0-9`, `_`.
pub fn feed_id_gueltig(id: &str) -> bool {
    (1..=40).contains(&id.len())
        && id
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
}

#[derive(Debug, Clone, Copy, PartialEq)]
enum Art {
    Rss,
    Rdf,
    Atom,
}

/// Entfernt XML-Kommentare außerhalb von CDATA.
fn ohne_kommentare(text: &str) -> String {
    let mut aus = String::with_capacity(text.len());
    let mut rest = text;
    loop {
        let k = rest.find("<!--");
        let c = rest.find("<![CDATA[");
        match (k, c) {
            (Some(k), c) if c.is_none_or(|c| k < c) => {
                aus.push_str(&rest[..k]);
                rest = match rest[k..].find("-->") {
                    Some(e) => &rest[k + e + 3..],
                    None => "",
                };
            }
            (_, Some(c)) => {
                let ende = rest[c..].find("]]>").map_or(rest.len(), |e| c + e + 3);
                aus.push_str(&rest[..ende]);
                rest = &rest[ende..];
            }
            _ => {
                aus.push_str(rest);
                return aus;
            }
        }
    }
}

/// Position des nächsten Start-Tags `<name` (danach `>`, `/` oder Leerraum)
/// ab `ab`; liefert (Beginn des Tags, Ende des Start-Tags hinter `>`,
/// selbstschließend).
fn start_tag(text: &str, name: &str, ab: usize) -> Option<(usize, usize, bool)> {
    let offen = format!("<{name}");
    let mut such = ab;
    loop {
        let a = such + text.get(such..)?.find(&offen)?;
        let nach = a + offen.len();
        let folgt = text[nach..].chars().next();
        if matches!(folgt, Some(c) if c == '>' || c == '/' || c.is_whitespace()) {
            let ende = nach + text[nach..].find('>')?;
            let selbst = text[..ende].ends_with('/');
            return Some((a, ende + 1, selbst));
        }
        such = nach;
    }
}

/// Die Blöcke aller Elemente `name` (Attribute + Inhalt) in `text`.
fn bloecke<'a>(text: &'a str, name: &str) -> Vec<(&'a str, &'a str)> {
    let zu = format!("</{name}>");
    let mut aus = Vec::new();
    let mut ab = 0;
    while let Some((a, inhalt_ab, selbst)) = start_tag(text, name, ab) {
        let attrs = &text[a + 1 + name.len()..inhalt_ab - 1];
        if selbst {
            aus.push((attrs.trim_end_matches('/'), ""));
            ab = inhalt_ab;
            continue;
        }
        let Some(e) = text[inhalt_ab..].find(&zu) else {
            break;
        };
        aus.push((attrs, &text[inhalt_ab..inhalt_ab + e]));
        ab = inhalt_ab + e + zu.len();
    }
    aus
}

/// Erstes Element `name` in `block`: (Attribute, Inhalt).
fn element<'a>(block: &'a str, name: &str) -> Option<(&'a str, &'a str)> {
    let zu = format!("</{name}>");
    let (a, inhalt_ab, selbst) = start_tag(block, name, 0)?;
    let attrs = &block[a + 1 + name.len()..inhalt_ab - 1];
    if selbst {
        return Some((attrs.trim_end_matches('/'), ""));
    }
    let e = block[inhalt_ab..].find(&zu)?;
    Some((attrs, &block[inhalt_ab..inhalt_ab + e]))
}

/// Wert eines Attributs (`name="…"` oder `name='…'`), Entitäten ersetzt.
fn attribut(attrs: &str, name: &str) -> Option<String> {
    let mut rest = attrs;
    while let Some(p) = rest.find(name) {
        let vor_ok = p == 0 || rest[..p].ends_with(char::is_whitespace);
        let nach = rest[p + name.len()..].trim_start();
        if vor_ok && let Some(nach) = nach.strip_prefix('=') {
            let nach = nach.trim_start();
            let q = nach.chars().next()?;
            if q == '"' || q == '\'' {
                let w = &nach[1..];
                return Some(entitaeten_ersetzen(&w[..w.find(q)?]));
            }
        }
        rest = &rest[p + name.len()..];
    }
    None
}

/// Text eines Elementinhalts: CDATA wörtlich, sonst Entitäten ersetzt.
fn text_von(inhalt: &str) -> String {
    let mut aus = String::new();
    let mut rest = inhalt;
    while let Some(a) = rest.find("<![CDATA[") {
        aus.push_str(&entitaeten_ersetzen(&rest[..a]));
        let ab = &rest[a + 9..];
        let e = ab.find("]]>").unwrap_or(ab.len());
        aus.push_str(&ab[..e]);
        rest = ab.get(e + 3..).unwrap_or("");
    }
    aus.push_str(&entitaeten_ersetzen(rest));
    aus.trim().to_owned()
}

/// Sichtbarer Text eines HTML-Schnipsels: ohne Tags, `script`/`style`,
/// Leerraum zusammengezogen.
pub fn html_zu_text(html: &str) -> String {
    let mut emitter = DefaultEmitter::default();
    emitter.naively_switch_states(true);
    let mut aus = String::with_capacity(html.len().min(4096));
    let mut versteckt = 0usize;
    for token in Tokenizer::new_with_emitter(html, emitter) {
        let Ok(token) = token;
        match token {
            Token::StartTag(t) => {
                let n = t.name.as_slice();
                if (n == b"script" || n == b"style") && !t.self_closing {
                    versteckt += 1;
                }
                aus.push(' ');
            }
            Token::EndTag(t) => {
                let n = t.name.as_slice();
                if n == b"script" || n == b"style" {
                    versteckt = versteckt.saturating_sub(1);
                }
                aus.push(' ');
            }
            Token::String(s) if versteckt == 0 => {
                aus.push_str(&String::from_utf8_lossy(&s.value));
            }
            _ => {}
        }
    }
    glatt(&aus)
}

/// Leerraum zusammenziehen und trimmen.
fn glatt(text: &str) -> String {
    text.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// Kürzt auf `max` Zeichen (mit `…`).
fn kuerzen(text: String, max: usize) -> String {
    match text.char_indices().nth(max) {
        Some((i, _)) => format!("{}…", text[..i].trim_end()),
        None => text,
    }
}

/// Erstes vorhandenes Element aus `namen` als Text.
fn erstes(block: &str, namen: &[&str]) -> Option<(String, String)> {
    namen.iter().find_map(|n| {
        let (attrs, inhalt) = element(block, n)?;
        let t = text_von(inhalt);
        (!t.is_empty()).then(|| (attrs.to_owned(), t))
    })
}

fn zeit_aus(block: &str, namen: &[&str]) -> Option<OffsetDateTime> {
    namen.iter().find_map(|n| {
        let (_, inhalt) = element(block, n)?;
        zeit::zeitpunkt(&text_von(inhalt)).ok()
    })
}

fn atom_link(block: &str) -> Option<String> {
    let mut erster = None;
    for (attrs, inhalt) in bloecke(block, "link") {
        let href = attribut(attrs, "href").or_else(|| {
            let t = text_von(inhalt);
            (!t.is_empty()).then_some(t)
        });
        let Some(href) = href else { continue };
        match attribut(attrs, "rel").as_deref() {
            None | Some("alternate") => return Some(href),
            _ => {
                erster.get_or_insert(href);
            }
        }
    }
    erster
}

fn kurz_hash(text: &str) -> String {
    let d = Sha256::digest(text.as_bytes());
    d.iter().take(8).map(|b| format!("{b:02x}")).collect()
}

/// Ein Eintrag als Satz; `None` ohne Titel und Link.
fn eintrag(art: Art, attrs: &str, block: &str, feed: &Feed<'_>) -> Option<Satz> {
    let atom = art == Art::Atom;
    let titel = erstes(block, &["title"]).map(|(a, t)| {
        let html = atom && attribut(&a, "type").is_some_and(|t| t == "html" || t == "xhtml");
        let t = if html { html_zu_text(&t) } else { glatt(&t) };
        kuerzen(t, TITEL_MAX)
    });
    let link = if atom {
        atom_link(block)
    } else {
        erstes(block, &["link"])
            .map(|(_, t)| t)
            .or_else(|| attribut(attrs, "rdf:about"))
            .or_else(|| {
                erstes(block, &["guid"])
                    .map(|(_, t)| t)
                    .filter(|g| g.starts_with("https://") || g.starts_with("http://"))
            })
    };
    if titel.is_none() && link.is_none() {
        return None;
    }
    let guid = if atom {
        erstes(block, &["id"]).map(|(_, t)| t)
    } else {
        erstes(block, &["guid"])
            .map(|(_, t)| t)
            .or_else(|| attribut(attrs, "rdf:about"))
    };
    let datum = if atom {
        zeit_aus(block, &["published", "updated", "issued", "modified"])
    } else {
        zeit_aus(
            block,
            &["pubDate", "dc:date", "a10:updated", "atom:updated"],
        )
    };
    let aktualisiert = if atom {
        zeit_aus(block, &["updated", "modified"])
    } else {
        None
    };
    let beschreibung = erstes(block, &["description", "summary", "dc:description"])
        .map(|(_, t)| html_zu_text(&t))
        .unwrap_or_default();
    // Volltext nur für die CVE-Suche, nie im Satz.
    let volltext = erstes(block, &["content:encoded", "content"])
        .map(|(_, t)| t)
        .unwrap_or_default();

    let kennung = guid.clone().or_else(|| link.clone()).unwrap_or_else(|| {
        format!(
            "{}|{}",
            titel.as_deref().unwrap_or_default(),
            datum.map(|d| d.unix_timestamp()).unwrap_or_default()
        )
    });
    let schluessel = format!("{}:{}", feed.id, kurz_hash(&kennung));

    let mut cves = BTreeSet::new();
    for t in [
        titel.as_deref().unwrap_or_default(),
        &beschreibung,
        &volltext,
    ] {
        cves.extend(cves_im_text(&t.to_ascii_uppercase()));
    }
    let mut kategorien: Vec<String> = Vec::new();
    for (a, inhalt) in bloecke(block, "category") {
        let k = attribut(a, "term").unwrap_or_else(|| glatt(&text_von(inhalt)));
        if !k.is_empty() && k.chars().count() <= 100 && !kategorien.contains(&k) {
            kategorien.push(k);
        }
    }
    kategorien.truncate(KATEGORIEN_MAX);

    let rfc = |t: OffsetDateTime| {
        Value::from(
            t.to_offset(time::UtcOffset::UTC)
                .format(&Rfc3339)
                .expect("formatierbar"),
        )
    };
    let mut m = Map::new();
    m.insert("feed".into(), Value::from(feed.id));
    if let Some(n) = feed.name {
        m.insert("feed_name".into(), Value::from(n));
    }
    if let Some(t) = &titel {
        m.insert("titel".into(), Value::from(t.as_str()));
    }
    if let Some(l) = &link {
        m.insert("link".into(), Value::from(l.as_str()));
    }
    if let Some(g) = &guid {
        m.insert("guid".into(), Value::from(kuerzen(g.clone(), 500)));
    }
    if let Some(d) = datum {
        m.insert("datum".into(), rfc(d));
    }
    if let Some(a) = aktualisiert {
        m.insert("aktualisiert".into(), rfc(a));
    }
    if !beschreibung.is_empty() {
        m.insert(
            "zusammenfassung".into(),
            Value::from(kuerzen(beschreibung, ZUSAMMENFASSUNG_MAX)),
        );
    }
    m.insert(
        "kategorien".into(),
        Value::Array(kategorien.into_iter().map(Value::from).collect()),
    );
    m.insert(
        "cves".into(),
        Value::Array(cves.into_iter().map(Value::from).collect()),
    );
    if let Some(n) = feed.nutzung {
        m.insert("nutzung".into(), Value::from(n));
    }
    Some(Satz {
        schluessel,
        quellzeit: aktualisiert.or(datum),
        inhalt: Value::Object(m),
    })
}

/// Zerlegt einen Feed in Sätze je Eintrag (höchstens `hoechstens`).
pub fn zerlegen(bytes: &[u8], feed: &Feed<'_>, hoechstens: usize) -> Ergebnis<Zerlegung> {
    let wo = format!("RSS {}", feed.id);
    let roh = String::from_utf8_lossy(bytes);
    let text = ohne_kommentare(roh.trim_start_matches('\u{feff}'));
    // Das Wurzelelement ist das erste der drei (Inhalte können die anderen nennen).
    let art = [
        ("rss", Art::Rss),
        ("rdf:RDF", Art::Rdf),
        ("feed", Art::Atom),
    ]
    .into_iter()
    .filter_map(|(n, a)| start_tag(&text, n, 0).map(|(pos, _, _)| (pos, a)))
    .min_by_key(|(pos, _)| *pos)
    .map(|(_, a)| a);
    let Some(art) = art else {
        let anfang: String = glatt(&text).chars().take(80).collect();
        return Err(format(format!(
            "{wo}: weder RSS noch Atom (Anfang: '{anfang}')"
        )));
    };
    let name = if art == Art::Atom { "entry" } else { "item" };
    let alle = bloecke(&text, name);
    let mut z = Zerlegung::default();
    let mut uebersprungen = 0;
    let mut gesehen = BTreeSet::new();
    let mut brauchbar = 0usize;
    for (i, (attrs, block)) in alle.iter().enumerate() {
        if z.saetze.len() >= hoechstens {
            break;
        }
        let Some(s) = eintrag(art, attrs, block, feed) else {
            z.warnen(
                &mut uebersprungen,
                format!("{wo} Eintrag {i}: weder Titel noch Link"),
            );
            continue;
        };
        brauchbar += 1;
        if !gesehen.insert(s.schluessel.clone()) {
            z.warnen(
                &mut uebersprungen,
                format!("{wo} Eintrag {i}: Schlüssel {} doppelt", s.schluessel),
            );
            continue;
        }
        z.saetze.push(s);
    }
    z.abschliessen(&wo, uebersprungen);
    if !alle.is_empty() && brauchbar == 0 {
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
    fn tags_und_attribute() {
        let b = "<linkx>n</linkx><link rel=\"self\" href=\"s\"/>\
                 <link href='a&amp;b' rel=\"alternate\" />";
        assert_eq!(atom_link(b).as_deref(), Some("a&b"));
        assert_eq!(
            atom_link("<link rel=\"self\" href=\"s\"/>").as_deref(),
            Some("s")
        );
        assert_eq!(
            element("<titlex>a</titlex><title>b</title>", "title")
                .unwrap()
                .1,
            "b"
        );
        assert_eq!(
            attribut("xrel=\"x\" rel=\"y\"", "rel").as_deref(),
            Some("y")
        );
        assert_eq!(
            text_von("a &amp; <![CDATA[<b>&amp;</b>]]> c"),
            "a & <b>&amp;</b> c"
        );
        assert_eq!(
            ohne_kommentare("a<!-- <item> -->b<![CDATA[<!-- x -->]]>c"),
            "ab<![CDATA[<!-- x -->]]>c"
        );
    }

    #[test]
    fn html_und_kuerzen() {
        assert_eq!(
            html_zu_text(
                "<p>Hallo&nbsp;<b>Welt</b></p><script>x()</script>\n<div>Ende &amp; gut</div>"
            ),
            "Hallo Welt Ende & gut"
        );
        assert_eq!(kuerzen("abcdef".into(), 3), "abc…");
        assert_eq!(kuerzen("äöü".into(), 3), "äöü");
        assert!(feed_id_gueltig("heise_security"));
        assert!(!feed_id_gueltig("Heise"));
        assert!(!feed_id_gueltig(""));
        assert!(!feed_id_gueltig("a/b"));
    }
}
