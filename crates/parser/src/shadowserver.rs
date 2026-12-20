//! Shadowserver Reports-API: Berichtsliste (`reports/list`, JSON) und die
//! Berichte selbst (CSV von `dl.shadowserver.org`).
//!
//! Ein Satz je Berichtzeile, Schlüssel `<Dateiname>#<Zeilennummer>` (der
//! Dateiname enthält Datum und Berichtsart; ein erneuter Abruf derselben Datei
//! ergibt dieselben Schlüssel und damit keine neuen Fassungen). Quellzeit die
//! Spalte `timestamp` der Zeile, sonst das Berichtsdatum. Inhalt: Bericht,
//! Art, Datei, Datum und die nicht leeren Spalten der Zeile (Werte höchstens
//! [`MAX_WERT`] Zeichen), dazu `cves` aus der Spalte `tag` (Shadowserver
//! schreibt dort etwa `cve-2021-44228`). Mehr als [`MAX_ZEILEN`] Zeilen je
//! Bericht werden mit Warnung abgeschnitten.
//!
//! Die Berichte nennen eigene Adressen des Betreibers: die Quelle ist fest von
//! MCP ausgeschlossen.

use std::collections::BTreeSet;

use serde_json::{Map, Value, json};

use crate::{Ergebnis, Satz, Zerlegung, cve_id_gueltig, format, json};

pub const MAX_ZEILEN: usize = 5000;
pub const MAX_WERT: usize = 500;
/// Längste zulässige Berichtskennung (Teil der Download-Adresse).
const MAX_ID: usize = 200;

/// Ein Eintrag der Berichtsliste.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Bericht {
    pub id: String,
    pub datei: String,
    pub bericht: String,
    pub datum: String,
    pub typ: Option<String>,
}

impl Bericht {
    /// Metadaten als JSON (Herkunft der Download-Seite, Eingabe von
    /// [`bericht_zerlegen`]).
    pub fn als_json(&self) -> Value {
        json!({
            "datei": self.datei,
            "bericht": self.bericht,
            "datum": self.datum,
            "typ": self.typ,
        })
    }
}

/// Kennung, die gefahrlos an die Download-Adresse gehängt werden kann: nur
/// Buchstaben, Ziffern und `-_?=.~`, kein `/`, kein `..`, nicht leer.
pub fn id_gueltig(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= MAX_ID
        && !id.contains("..")
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_?=.~".contains(&b))
}

/// Berichtsliste. Einträge ohne gültige Kennung oder Dateinamen werden mit
/// Warnung übersprungen; die Antwort muss eine Liste sein (ein Fehlerobjekt
/// wie `{"error": …}` ist ein Fehler).
pub fn liste(bytes: &[u8]) -> Ergebnis<(Vec<Bericht>, Vec<String>)> {
    let v = json(bytes)?;
    let Some(a) = v.as_array() else {
        let grund = v
            .get("error")
            .and_then(Value::as_str)
            .unwrap_or("keine Liste");
        return Err(format(format!(
            "Shadowserver-Liste: {}",
            kuerzen(grund, 200)
        )));
    };
    let mut berichte = Vec::new();
    let mut warnungen = Vec::new();
    for (i, e) in a.iter().enumerate() {
        let t = |f: &str| e.get(f).and_then(Value::as_str).map(str::trim);
        match (t("id"), t("file")) {
            (Some(id), Some(datei)) if id_gueltig(id) && !datei.is_empty() => {
                berichte.push(Bericht {
                    id: id.to_owned(),
                    datei: kuerzen(datei, 300),
                    bericht: t("report").unwrap_or("").to_owned(),
                    datum: t("timestamp").unwrap_or("").to_owned(),
                    typ: t("type").map(str::to_owned),
                });
            }
            _ => warnungen.push(format!(
                "Shadowserver-Liste: Eintrag {i} ohne gültige id/file"
            )),
        }
    }
    Ok((berichte, warnungen))
}

/// Ein Bericht (CSV mit Kopfzeile). `meta` wie [`Bericht::als_json`].
pub fn bericht_zerlegen(bytes: &[u8], meta: &Value) -> Ergebnis<Zerlegung> {
    let datei = meta
        .get("datei")
        .and_then(Value::as_str)
        .filter(|d| !d.is_empty())
        .ok_or_else(|| format("Shadowserver: Bericht ohne Dateinamen"))?;
    let text = String::from_utf8_lossy(bytes);
    let mut zeilen = csv_zeilen(&text);
    let mut z = Zerlegung::default();
    let Some(kopf) = zeilen.next() else {
        // Leerer Bericht: nichts zu melden.
        return Ok(z);
    };
    let kopf: Vec<String> = kopf.into_iter().map(|k| k.trim().to_owned()).collect();
    let datum = meta.get("datum").and_then(Value::as_str).unwrap_or("");
    let berichtszeit = crate::zeit::zeitpunkt(datum).ok().or_else(|| {
        crate::zeit::datum(datum)
            .ok()
            .map(|d| d.midnight().assume_utc())
    });
    let mut gesamt = 0usize;
    for (n, felder) in zeilen.enumerate() {
        if felder.iter().all(|f| f.trim().is_empty()) {
            continue;
        }
        gesamt += 1;
        if z.saetze.len() >= MAX_ZEILEN {
            continue;
        }
        let mut zeile = Map::new();
        let mut cves = BTreeSet::new();
        let mut quellzeit = berichtszeit;
        for (k, w) in kopf.iter().zip(felder.iter()) {
            let w = w.trim();
            if k.is_empty() || w.is_empty() {
                continue;
            }
            if k == "timestamp"
                && let Ok(t) = crate::zeit::zeitpunkt(w)
            {
                quellzeit = Some(t);
            }
            if k == "tag" {
                for teil in w.split([';', ',', ' ']) {
                    let c = teil.trim().to_ascii_uppercase();
                    if cve_id_gueltig(&c) {
                        cves.insert(c);
                    }
                }
            }
            zeile.insert(k.clone(), json!(kuerzen(w, MAX_WERT)));
        }
        let mut inhalt = Map::new();
        for f in ["bericht", "typ", "datei", "datum"] {
            inhalt.insert(f.into(), meta.get(f).cloned().unwrap_or(Value::Null));
        }
        inhalt.insert("zeile".into(), Value::Object(zeile));
        inhalt.insert("cves".into(), json!(cves));
        z.saetze.push(Satz {
            schluessel: format!("{datei}#{}", n + 1),
            quellzeit,
            inhalt: Value::Object(inhalt),
        });
    }
    if gesamt > MAX_ZEILEN {
        z.warnungen.push(format!(
            "Shadowserver {datei}: {gesamt} Zeilen, nur die ersten {MAX_ZEILEN} übernommen"
        ));
    }
    Ok(z)
}

/// CSV nach RFC 4180: Felder in `"…"` dürfen Trennzeichen, Zeilenumbrüche und
/// `""` (ein Anführungszeichen) enthalten; CRLF und LF als Zeilenende.
pub fn csv_zeilen(text: &str) -> impl Iterator<Item = Vec<String>> + '_ {
    let mut zeichen = text.chars().peekable();
    std::iter::from_fn(move || {
        zeichen.peek()?;
        let mut felder = Vec::new();
        let mut feld = String::new();
        let mut in_anf = false;
        loop {
            match zeichen.next() {
                None => {
                    felder.push(std::mem::take(&mut feld));
                    return Some(felder);
                }
                Some('"') if in_anf => {
                    if zeichen.peek() == Some(&'"') {
                        zeichen.next();
                        feld.push('"');
                    } else {
                        in_anf = false;
                    }
                }
                Some('"') if feld.is_empty() => in_anf = true,
                Some(',') if !in_anf => felder.push(std::mem::take(&mut feld)),
                Some('\r') if !in_anf && zeichen.peek() == Some(&'\n') => {}
                Some('\n') if !in_anf => {
                    felder.push(std::mem::take(&mut feld));
                    return Some(felder);
                }
                Some(c) => feld.push(c),
            }
        }
    })
}

fn kuerzen(s: &str, max: usize) -> String {
    match s.char_indices().nth(max) {
        Some((pos, _)) => format!("{}…", &s[..pos]),
        None => s.to_owned(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn csv_mit_anfuehrungszeichen() {
        let z: Vec<Vec<String>> = csv_zeilen("a,b,c\r\n1,\"x, \"\"y\"\"\nz\",3\n\n4,,").collect();
        assert_eq!(z[0], ["a", "b", "c"]);
        assert_eq!(z[1], ["1", "x, \"y\"\nz", "3"]);
        assert_eq!(z[2], [""]);
        assert_eq!(z[3], ["4", "", ""]);
        assert_eq!(z.len(), 4);
        assert_eq!(csv_zeilen("").count(), 0);
    }

    #[test]
    fn kennungen() {
        assert!(id_gueltig(
            "AuN6n7yZK90sdflkjdlLKTOkspksg?HjgX1lI_hAdsKHmVanG_Og"
        ));
        for falsch in [
            "",
            "a/b",
            "../x",
            "..",
            "a..b",
            "a b",
            "a#b",
            "http://x",
            &"a".repeat(201),
        ] {
            assert!(!id_gueltig(falsch), "{falsch}");
        }
    }
}
