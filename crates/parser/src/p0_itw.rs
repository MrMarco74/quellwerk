//! Google Project Zero "0day In the Wild": öffentliche Tabelle (Google
//! Sheet), Blatt "All" als CSV-Export.
//!
//! Spalten (über den Kopf gefunden, Reihenfolge egal): `CVE`, `Vendor`,
//! `Product`, `Type`, `Description`, `Date Discovered`, `Date Patched`,
//! `Advisory`, `Analysis URL`, `Root Cause Analysis`, `Reported By`. Pflicht
//! sind `CVE`, `Vendor` und `Product`.
//!
//! Ein Satz je CVE (Schlüssel die CVE-ID, Quellzeit `Date Patched`, falls ein
//! Datum). Inhalt: `cve`, `hersteller`, `produkt`, `typ`, `beschreibung`,
//! `entdeckt`, `gepatcht`, `advisory`, `analyse_url`, `ursachenanalyse`,
//! `gemeldet_von`, `cves` (`[cve]`). Platzhalter der Tabelle (`???`, `-`,
//! leer) werden `null`. Leere Zeilen (der Export hat Tausende) zählen nicht;
//! Zeilen ohne gültige CVE-ID (z. B. `-`) und Doppelte werden mit Warnung
//! übersprungen (bei Doppelten bleibt die erste).

use serde_json::{Map, Value};

use crate::{Ergebnis, Satz, Zerlegung, cve_id_gueltig, format, zeit};

/// Größte erwartete Datei (Dezember 2026: gut 250 KB, davon viele Leerzeilen).
pub const MAX_BYTES: usize = 32 * 1024 * 1024;

/// Spalte der Tabelle → Feld im Satz.
const SPALTEN: &[(&str, &str)] = &[
    ("Vendor", "hersteller"),
    ("Product", "produkt"),
    ("Type", "typ"),
    ("Description", "beschreibung"),
    ("Date Discovered", "entdeckt"),
    ("Date Patched", "gepatcht"),
    ("Advisory", "advisory"),
    ("Analysis URL", "analyse_url"),
    ("Root Cause Analysis", "ursachenanalyse"),
    ("Reported By", "gemeldet_von"),
];

/// Zerlegt CSV nach RFC 4180 (Felder in `"…"` mit `""` als Anführungszeichen,
/// Zeilenumbrüche in Feldern, `\n` oder `\r\n` als Zeilenende).
pub fn csv_zeilen(text: &str) -> Ergebnis<Vec<Vec<String>>> {
    let mut zeilen = Vec::new();
    let mut zeile = Vec::new();
    let mut feld = String::new();
    let mut in_anf = false;
    let mut zeichen = text.chars().peekable();
    let mut leer = true;
    while let Some(c) = zeichen.next() {
        leer = false;
        if in_anf {
            match c {
                '"' if zeichen.peek() == Some(&'"') => {
                    zeichen.next();
                    feld.push('"');
                }
                '"' => in_anf = false,
                _ => feld.push(c),
            }
            continue;
        }
        match c {
            '"' if feld.is_empty() => in_anf = true,
            ',' => zeile.push(std::mem::take(&mut feld)),
            '\r' if zeichen.peek() == Some(&'\n') => {}
            '\n' => {
                zeile.push(std::mem::take(&mut feld));
                zeilen.push(std::mem::take(&mut zeile));
                leer = true;
            }
            _ => feld.push(c),
        }
    }
    if in_anf {
        return Err(format("CSV: Anführungszeichen nicht geschlossen"));
    }
    if !leer {
        zeile.push(feld);
        zeilen.push(zeile);
    }
    Ok(zeilen)
}

/// Platzhalter der Tabelle als `null`, sonst der getrimmte Text.
fn wert(roh: &str) -> Value {
    match roh.trim() {
        "" | "???" | "-" | "?" => Value::Null,
        t => Value::String(t.to_owned()),
    }
}

/// Zerlegt den CSV-Export.
pub fn zerlegen(bytes: &[u8]) -> Ergebnis<Zerlegung> {
    if bytes.len() > MAX_BYTES {
        return Err(format(format!("Project Zero: über {MAX_BYTES} Bytes")));
    }
    let text =
        std::str::from_utf8(bytes).map_err(|e| format(format!("Project Zero: kein UTF-8: {e}")))?;
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    let zeilen = csv_zeilen(text)?;
    let kopf = zeilen
        .first()
        .ok_or_else(|| format("Project Zero: leere Datei"))?;
    let spalte = |name: &str| kopf.iter().position(|k| k.trim() == name);
    let cve_spalte = spalte("CVE").ok_or_else(|| {
        format(format!(
            "Project Zero: Spalte 'CVE' fehlt (Kopf: {kopf:?}; kein CSV-Export der Tabelle?)"
        ))
    })?;
    let mut felder = Vec::new();
    for (name, feld) in SPALTEN {
        match spalte(name) {
            Some(i) => felder.push((i, *feld)),
            None if matches!(*name, "Vendor" | "Product") => {
                return Err(format(format!("Project Zero: Spalte '{name}' fehlt")));
            }
            None => {}
        }
    }

    let mut z = Zerlegung::default();
    let mut uebersprungen = 0;
    let mut gesehen = std::collections::HashSet::new();
    for (nr, zeile) in zeilen.iter().enumerate().skip(1) {
        // Leerzeilen der Tabelle (auch die Füllzeile `-,,,…`) still überspringen.
        if zeile.iter().all(|f| matches!(f.trim(), "" | "-")) {
            continue;
        }
        let cve = zeile.get(cve_spalte).map(|c| c.trim()).unwrap_or_default();
        if !cve_id_gueltig(cve) {
            z.warnen(
                &mut uebersprungen,
                format!("Zeile {}: keine gültige CVE-ID {cve:?}", nr + 1),
            );
            continue;
        }
        if !gesehen.insert(cve.to_owned()) {
            z.warnen(
                &mut uebersprungen,
                format!("Zeile {}: {cve} doppelt, erste Zeile bleibt", nr + 1),
            );
            continue;
        }
        let mut inhalt = Map::new();
        inhalt.insert("cve".into(), cve.into());
        for (i, feld) in &felder {
            inhalt.insert(
                (*feld).into(),
                wert(zeile.get(*i).map(String::as_str).unwrap_or_default()),
            );
        }
        inhalt.insert("cves".into(), Value::Array(vec![cve.into()]));
        let quellzeit = inhalt
            .get("gepatcht")
            .and_then(Value::as_str)
            .and_then(|d| zeit::datum(d).ok())
            .map(|d| d.midnight().assume_utc());
        z.saetze.push(Satz {
            schluessel: cve.to_owned(),
            quellzeit,
            inhalt: Value::Object(inhalt),
        });
    }
    z.abschliessen("Project Zero", uebersprungen);
    if z.saetze.is_empty() {
        return Err(format("Project Zero: keine einzige Zeile mit CVE"));
    }
    Ok(z)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn csv_nach_rfc4180() {
        let z = csv_zeilen("a,\"b,\"\"c\"\"\",d\r\n\"x\ny\",,\n\nletzte").unwrap();
        assert_eq!(
            z,
            vec![
                vec!["a", "b,\"c\"", "d"],
                vec!["x\ny", "", ""],
                vec![""],
                vec!["letzte"],
            ]
        );
        assert!(csv_zeilen("a,\"offen").is_err());
        assert!(csv_zeilen("").unwrap().is_empty());
    }

    #[test]
    fn platzhalter_werden_null() {
        for p in ["", " ", "???", "-", "?"] {
            assert_eq!(wert(p), Value::Null, "{p:?}");
        }
        assert_eq!(wert(" 2024-01-02 "), "2024-01-02");
    }
}
