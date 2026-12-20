//! nuclei-templates: Index `cves.json` aus dem Repo
//! `projectdiscovery/nuclei-templates`.
//!
//! Die Datei ist NDJSON, eine Zeile je Template mit CVE-Bezug
//! (`{"ID": "CVE-…", "Info": {"Name", "Severity", "Description",
//! "Classification": {"CVSSScore"}}, "file_path": "http/cves/…yaml"}`);
//! Dezember 2026: 5 026 Zeilen, je CVE eine.
//!
//! Ein Satz je CVE (Schlüssel die CVE-Kennung, ohne Quellzeit). Inhalt: `cve`
//! und `templates`, eine Liste (falls eine CVE später mehrere Templates hat),
//! je Template `id`, `pfad`, `schweregrad`, `name` und `cvss` (Text wie in der
//! Datei), sortiert nach `pfad`. Die Beschreibung bleibt weg (steht in den
//! CVE-Quellen).
//!
//! Eine Zeile ohne gültige CVE-ID oder ohne `file_path` wird mit Warnung
//! übersprungen; kein Satz ist ein Fehler.

use std::collections::BTreeMap;

use serde_json::{Value, json};

use crate::{Ergebnis, Satz, Zerlegung, cve_id_gueltig, format};

/// Zerlegt `cves.json`.
pub fn zerlegen(bytes: &[u8]) -> Ergebnis<Zerlegung> {
    let text = String::from_utf8_lossy(bytes);
    let mut z = Zerlegung::default();
    let mut uebersprungen = 0usize;
    let mut je_cve: BTreeMap<String, Vec<Value>> = BTreeMap::new();
    for (nr, zeile) in text.lines().enumerate() {
        let zeile = zeile.trim();
        if zeile.is_empty() {
            continue;
        }
        let wo = format!("nuclei-templates Zeile {}", nr + 1);
        let t: Value = match serde_json::from_str(zeile) {
            Ok(t) => t,
            Err(e) => {
                z.warnen(&mut uebersprungen, format!("{wo}: kein JSON: {e}"));
                continue;
            }
        };
        let Some(cve) = t
            .get("ID")
            .and_then(Value::as_str)
            .map(|id| id.trim().to_ascii_uppercase())
            .filter(|id| cve_id_gueltig(id))
        else {
            z.warnen(&mut uebersprungen, format!("{wo}: keine gültige CVE-ID"));
            continue;
        };
        let Some(pfad) = t.get("file_path").and_then(Value::as_str) else {
            z.warnen(&mut uebersprungen, format!("{wo}: 'file_path' fehlt"));
            continue;
        };
        let info = &t["Info"];
        let cvss = match &info["Classification"]["CVSSScore"] {
            Value::String(s) => Some(s.clone()),
            Value::Number(n) => Some(n.to_string()),
            _ => None,
        };
        je_cve.entry(cve).or_default().push(json!({
            "id": t["ID"],
            "pfad": pfad,
            "schweregrad": info.get("Severity").and_then(Value::as_str),
            "name": info.get("Name").and_then(Value::as_str),
            "cvss": cvss,
        }));
    }
    z.abschliessen("nuclei-templates", uebersprungen);
    if je_cve.is_empty() {
        return Err(format("nuclei-templates: keine Zeile mit CVE"));
    }
    z.saetze = je_cve
        .into_iter()
        .map(|(cve, mut templates)| {
            templates.sort_by(|a, b| a["pfad"].as_str().cmp(&b["pfad"].as_str()));
            templates.dedup_by(|a, b| a["pfad"] == b["pfad"]);
            Satz {
                inhalt: json!({ "cve": cve, "templates": templates }),
                schluessel: cve,
                quellzeit: None,
            }
        })
        .collect();
    Ok(z)
}
