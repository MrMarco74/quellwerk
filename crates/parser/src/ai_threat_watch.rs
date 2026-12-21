//! Sekoia „AI Threat Watch“ (ai-threat.watch): Meldungen über KI-gestützte
//! Angriffe und Angriffe auf KI-Systeme als JSON Feed 1.1 (`feed.json`, der
//! ganze Bestand in einer Datei, alle 2 h neu erzeugt).
//!
//! Ein Satz je Eintrag in `items`. Schlüssel ist der Anker der Eintrags-ID
//! (`https://ai-threat.watch/#2026-12-21-…` → `2026-12-21-…`, Datum vorn, so
//! filtert `praefix=2026-12` nach Monat); passt der Anker nicht (fehlt, andere
//! Zeichen als `a-z0-9-`, über [`SCHLUESSEL_MAX`] Zeichen), die ersten 16
//! Hex-Zeichen von SHA-256 der ID. Quellzeit `date_published`, sonst
//! `date_modified`.
//!
//! Inhalt: `id`, `link` (Originalbericht, nur http/https), `titel`,
//! `zusammenfassung` (`content_text`, von Sekoia per LLM geschrieben),
//! `veroeffentlicht`, `geaendert`, `kategorie` (`ai-enabled` oder
//! `ai-targeted`, wie geliefert), `quelle` (`name`, `domain`, `typ`),
//! `akteure`, `werkzeuge` (`malware`), `cves` (nur gültige CVE-IDs),
//! `zuordnung` (je Eintrag `land`, `von`, `sicherheit`, wie geliefert, auch
//! `not-stated`), `auch` (weitere Berichte: `name`, `domain`, `link`),
//! `landmark`, `tags`. Fehlende Texte werden `null`, fehlende Listen leer.
//!
//! Kein JSON, kein Objekt, fehlende oder leere `items` (z. B. eine HTML-Seite
//! statt des Feeds) sind Fehler. Einträge ohne ID oder Titel und Doppelte
//! werden mit Warnung übersprungen (bei Doppelten bleibt der erste).

use std::collections::HashSet;

use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};

use crate::{Ergebnis, Satz, Zerlegung, cve_id_gueltig, format, json, zeit};

/// Größte erwartete Datei (Dezember 2026: gut 500 Einträge, 720 KB).
pub const MAX_BYTES: usize = 32 * 1024 * 1024;

/// Längster Anker, der als Schlüssel dient (Dezember 2026 höchstens 76).
pub const SCHLUESSEL_MAX: usize = 200;

const WO: &str = "AI Threat Watch";

/// Getrimmter Text oder `null`.
fn wert(v: Option<&Value>) -> Value {
    match v.and_then(Value::as_str).map(str::trim) {
        Some(t) if !t.is_empty() => Value::String(t.to_owned()),
        _ => Value::Null,
    }
}

/// Liste von Texten (getrimmt, ohne leere); anderes wird ausgelassen.
fn texte(v: Option<&Value>) -> Vec<String> {
    v.and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .filter_map(Value::as_str)
                .map(str::trim)
                .filter(|t| !t.is_empty())
                .map(str::to_owned)
                .collect()
        })
        .unwrap_or_default()
}

/// Link nur mit http/https, sonst `null`.
fn link(v: Option<&Value>) -> Value {
    match wert(v) {
        Value::String(s)
            if s.get(..8)
                .is_some_and(|p| p.eq_ignore_ascii_case("https://"))
                || s.get(..7)
                    .is_some_and(|p| p.eq_ignore_ascii_case("http://")) =>
        {
            Value::String(s)
        }
        _ => Value::Null,
    }
}

/// Schlüssel aus der Eintrags-ID (siehe Moduldoku).
pub fn schluessel(id: &str) -> String {
    match id.split_once('#') {
        Some((_, anker))
            if (1..=SCHLUESSEL_MAX).contains(&anker.len())
                && anker
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-') =>
        {
            anker.to_owned()
        }
        _ => Sha256::digest(id.as_bytes())
            .iter()
            .take(8)
            .map(|b| format!("{b:02x}"))
            .collect(),
    }
}

/// Ein Eintrag als Inhalt; `Err` mit Grund, wenn er übersprungen wird.
fn eintrag(e: &Value) -> Result<(String, Option<time::OffsetDateTime>, Value), String> {
    if !e.is_object() {
        return Err("kein Objekt".into());
    }
    let Value::String(id) = wert(e.get("id")) else {
        return Err("Feld 'id' fehlt".into());
    };
    let titel = wert(e.get("title"));
    if titel.is_null() {
        return Err(format!("{id}: Feld 'title' fehlt"));
    }
    let atw = e.get("_atw").cloned().unwrap_or(Value::Null);
    let quelle = atw.get("source");
    let zuordnung: Vec<Value> = atw
        .get("attribution")
        .and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .filter(|z| z.is_object())
                .map(|z| {
                    json!({
                        "land": wert(z.get("country")),
                        "von": wert(z.get("claimed_by")),
                        "sicherheit": wert(z.get("confidence")),
                    })
                })
                .collect()
        })
        .unwrap_or_default();
    let auch: Vec<Value> = atw
        .get("also")
        .and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .filter(|z| z.is_object())
                .map(|z| {
                    json!({
                        "name": wert(z.get("name")),
                        "domain": wert(z.get("domain")),
                        "link": link(z.get("url")),
                    })
                })
                .collect()
        })
        .unwrap_or_default();
    let mut cves: Vec<String> = texte(atw.get("vulnerabilities"))
        .into_iter()
        .map(|c| c.to_ascii_uppercase())
        .filter(|c| cve_id_gueltig(c))
        .collect();
    cves.sort();
    cves.dedup();

    let veroeffentlicht = wert(e.get("date_published"));
    let geaendert = wert(e.get("date_modified"));
    let quellzeit = [&veroeffentlicht, &geaendert]
        .into_iter()
        .filter_map(Value::as_str)
        .find_map(|t| zeit::zeitpunkt(t).ok());

    let mut inhalt = Map::new();
    inhalt.insert("id".into(), Value::String(id.clone()));
    inhalt.insert("link".into(), link(e.get("url")));
    inhalt.insert("titel".into(), titel);
    inhalt.insert("zusammenfassung".into(), wert(e.get("content_text")));
    inhalt.insert("veroeffentlicht".into(), veroeffentlicht);
    inhalt.insert("geaendert".into(), geaendert);
    inhalt.insert("kategorie".into(), wert(atw.get("category")));
    inhalt.insert(
        "quelle".into(),
        json!({
            "name": wert(quelle.and_then(|q| q.get("name"))),
            "domain": wert(quelle.and_then(|q| q.get("domain"))),
            "typ": wert(quelle.and_then(|q| q.get("type"))),
        }),
    );
    inhalt.insert("akteure".into(), json!(texte(atw.get("actors"))));
    inhalt.insert("werkzeuge".into(), json!(texte(atw.get("malware"))));
    inhalt.insert("cves".into(), json!(cves));
    inhalt.insert("zuordnung".into(), Value::Array(zuordnung));
    inhalt.insert("auch".into(), Value::Array(auch));
    inhalt.insert(
        "landmark".into(),
        Value::Bool(atw.get("landmark").and_then(Value::as_bool) == Some(true)),
    );
    inhalt.insert("tags".into(), json!(texte(e.get("tags"))));
    Ok((schluessel(&id), quellzeit, Value::Object(inhalt)))
}

/// Zerlegt den ganzen Feed.
pub fn zerlegen(bytes: &[u8]) -> Ergebnis<Zerlegung> {
    if bytes.len() > MAX_BYTES {
        return Err(format(format!("{WO}: über {MAX_BYTES} Bytes")));
    }
    let wurzel = json(bytes)?;
    if !wurzel.is_object() {
        return Err(format(format!("{WO}: kein JSON-Objekt")));
    }
    let version = wurzel.get("version").and_then(Value::as_str).unwrap_or("");
    if !version.starts_with("https://jsonfeed.org/version/") {
        return Err(format(format!(
            "{WO}: kein JSON Feed (version {version:?})"
        )));
    }
    let liste = wurzel
        .get("items")
        .and_then(Value::as_array)
        .ok_or_else(|| format(format!("{WO}: Feld 'items' fehlt oder ist keine Liste")))?;
    if liste.is_empty() {
        return Err(format(format!("{WO}: 'items' ist leer")));
    }

    let mut z = Zerlegung::default();
    let mut uebersprungen = 0;
    let mut gesehen = HashSet::new();
    for (i, e) in liste.iter().enumerate() {
        match eintrag(e) {
            Ok((schluessel, quellzeit, inhalt)) => {
                if !gesehen.insert(schluessel.clone()) {
                    z.warnen(
                        &mut uebersprungen,
                        format!("{WO} Eintrag {i}: Schlüssel {schluessel} doppelt, erster bleibt"),
                    );
                    continue;
                }
                z.saetze.push(Satz {
                    schluessel,
                    quellzeit,
                    inhalt,
                });
            }
            Err(grund) => z.warnen(&mut uebersprungen, format!("{WO} Eintrag {i}: {grund}")),
        }
    }
    z.abschliessen(WO, uebersprungen);
    if z.saetze.is_empty() {
        return Err(format(format!("{WO}: kein einziger gültiger Eintrag")));
    }
    Ok(z)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn schluessel_aus_anker_sonst_hash() {
        assert_eq!(
            schluessel("https://ai-threat.watch/#2026-12-21-abc-def"),
            "2026-12-21-abc-def"
        );
        for ohne in [
            "https://ai-threat.watch/x",
            "https://ai-threat.watch/#",
            "https://ai-threat.watch/#Gross",
            "https://ai-threat.watch/#a/b",
        ] {
            let s = schluessel(ohne);
            assert_eq!(s.len(), 16, "{ohne}");
            assert!(s.bytes().all(|b| b.is_ascii_hexdigit()), "{ohne}");
        }
        let lang = format!("x#{}", "a".repeat(SCHLUESSEL_MAX + 1));
        assert_eq!(schluessel(&lang).len(), 16);
    }

    #[test]
    fn links_nur_http() {
        for (roh, ok) in [
            ("https://a.example/x", true),
            ("HTTP://a.example", true),
            ("javascript:alert(1)", false),
            ("", false),
            ("ftp://a", false),
        ] {
            assert_eq!(!link(Some(&json!(roh))).is_null(), ok, "{roh}");
        }
        assert!(link(None).is_null());
    }
}
