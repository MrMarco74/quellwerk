//! SearXNG-Suche mit `format=json`: Meldungen aus `results`.
//!
//! Ein Satz je Treffer mit Link, Schlüssel der Link. Inhalt Titel, Link,
//! Inhaltsanriss, Suchmaschinen und Datum (`publishedDate`, falls lesbar, dann
//! auch Quellzeit). Treffer ohne Link oder Titel werden mit Warnung
//! übersprungen. Keine Treffer sind erlaubt (Warnung).

use std::collections::HashSet;

use serde_json::{Value, json};

use crate::{Ergebnis, Satz, Zerlegung, format, json as json_lesen, zeit};

pub fn zerlegen(bytes: &[u8]) -> Ergebnis<Zerlegung> {
    let wurzel = json_lesen(bytes)?;
    let liste = wurzel
        .get("results")
        .and_then(Value::as_array)
        .ok_or_else(|| format("SearXNG: Feld 'results' fehlt oder ist keine Liste"))?;
    let mut z = Zerlegung::default();
    if liste.is_empty() {
        z.warnungen.push("SearXNG: keine Treffer".into());
        return Ok(z);
    }
    let mut uebersprungen = 0;
    let mut gesehen = HashSet::new();
    for (i, t) in liste.iter().enumerate() {
        let wo = format!("SearXNG Treffer {i}");
        let feld = |n: &str| {
            t.get(n)
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
        };
        let (Some(link), Some(titel)) = (feld("url"), feld("title")) else {
            z.warnen(&mut uebersprungen, format!("{wo}: url oder title fehlt"));
            continue;
        };
        if !(link.starts_with("https://") || link.starts_with("http://")) {
            z.warnen(&mut uebersprungen, format!("{wo}: kein http(s)-Link"));
            continue;
        }
        if !gesehen.insert(link.to_owned()) {
            continue;
        }
        let quellzeit = feld("publishedDate").and_then(|d| zeit::zeitpunkt(d).ok());
        z.saetze.push(Satz {
            schluessel: link.to_owned(),
            quellzeit,
            inhalt: json!({
                "titel": titel,
                "link": link,
                "anriss": feld("content"),
                "datum": feld("publishedDate"),
                "maschinen": t.get("engines"),
            }),
        });
    }
    z.abschliessen("SearXNG", uebersprungen);
    Ok(z)
}
