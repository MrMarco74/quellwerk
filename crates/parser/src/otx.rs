//! AlienVault OTX: abonnierte Pulses (`/api/v1/pulses/subscribed`, Seite mit
//! `results`) oder ein einzelner Pulse (`/api/v1/pulses/<id>`).
//!
//! Ein Satz je Pulse, Schlüssel die Pulse-ID (24 Hex-Zeichen), Quellzeit
//! `modified` (ohne Zeitzone geliefert, gemeint ist UTC). Inhalt gekürzt:
//! Name, Beschreibung (höchstens [`MAX_BESCHREIBUNG`] Zeichen), Tags,
//! Malware-Familien, ATT&CK-IDs, Referenzen, CVEs, TLP und die Indikatoren
//! gezählt (je Typ) mit einem Auszug der ersten [`MAX_INDIKATOREN`]. Ein Pulse
//! kann Tausende Indikatoren haben; der Satz bleibt klein.
//!
//! Nicht übernommen: Autor (`author_name`, `author`), das sind Konten von
//! Personen.
//!
//! Formen: `malware_families` und `attack_ids` kommen als Liste von Texten
//! (Pulse-Listen) oder von Objekten (`{"id", "display_name"}`, in
//! Indikator-Antworten); beides wird zu Texten. TLP heißt mal `tlp`, mal `TLP`.
//!
//! CVEs: Indikatoren vom Typ `CVE` und Tags, die eine CVE-ID sind
//! (`cve-2024-3400` wird zu `CVE-2024-3400`); keine Suche in der Beschreibung.

use std::collections::{BTreeMap, BTreeSet};

use serde_json::{Map, Value, json};

use crate::{Ergebnis, Satz, Zerlegung, cve_id_gueltig, format, json, text};

pub const MAX_BESCHREIBUNG: usize = 2000;
pub const MAX_INDIKATOREN: usize = 50;
/// Höchstens so viele Einträge je Liste (Tags, Referenzen, …).
pub const MAX_LISTE: usize = 100;

/// Seite der abonnierten Pulses oder ein einzelner Pulse.
pub fn zerlegen(bytes: &[u8]) -> Ergebnis<Zerlegung> {
    let v = json(bytes)?;
    let mut z = Zerlegung::default();
    let mut uebersprungen = 0;
    let pulses: Vec<&Value> = match v.get("results") {
        Some(Value::Array(a)) => a.iter().collect(),
        Some(_) => return Err(format("OTX: 'results' ist keine Liste")),
        None if v.get("id").is_some() => vec![&v],
        None => return Err(format("OTX: weder 'results' noch Pulse")),
    };
    for (i, p) in pulses.into_iter().enumerate() {
        match pulse(p) {
            Ok(s) => z.saetze.push(s),
            Err(e) => z.warnen(&mut uebersprungen, format!("OTX-Pulse {i}: {e}")),
        }
    }
    z.abschliessen("OTX", uebersprungen);
    Ok(z)
}

/// Folgeseite aus dem Feld `next` (Adresse oder `null`).
pub fn naechste(bytes: &[u8]) -> Ergebnis<Option<String>> {
    let v = json(bytes)?;
    Ok(v.get("next")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .map(str::to_owned))
}

/// `true` für eine Pulse-ID (24 Hex-Zeichen, klein).
pub fn pulse_id_gueltig(id: &str) -> bool {
    id.len() == 24
        && id
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn pulse(p: &Value) -> Ergebnis<Satz> {
    let id = text(p, "id", "Pulse")?;
    if !pulse_id_gueltig(id) {
        return Err(format(format!("ungültige Pulse-ID '{id}'")));
    }
    let name = text(p, "name", "Pulse")?;
    let modified = p.get("modified").and_then(Value::as_str);
    let quellzeit = modified.map(crate::zeit::zeitpunkt).transpose()?;
    let tags = texte(p.get("tags"));
    let indikatoren = p
        .get("indicators")
        .and_then(Value::as_array)
        .map(Vec::as_slice)
        .unwrap_or_default();

    let mut cves = BTreeSet::new();
    let mut typen: BTreeMap<String, u64> = BTreeMap::new();
    let mut auszug = Vec::new();
    for ind in indikatoren {
        let typ = ind.get("type").and_then(Value::as_str).unwrap_or("?");
        let wert = ind.get("indicator").and_then(Value::as_str).unwrap_or("");
        *typen.entry(typ.to_owned()).or_default() += 1;
        if typ.eq_ignore_ascii_case("CVE") {
            let c = wert.trim().to_ascii_uppercase();
            if cve_id_gueltig(&c) {
                cves.insert(c);
            }
        }
        if auszug.len() < MAX_INDIKATOREN {
            auszug.push(json!({ "typ": typ, "wert": kuerzen(wert, 500) }));
        }
    }
    for t in &tags {
        let c = t.trim().to_ascii_uppercase();
        if cve_id_gueltig(&c) {
            cves.insert(c);
        }
    }

    let mut inhalt = Map::new();
    inhalt.insert("id".into(), json!(id));
    inhalt.insert("name".into(), json!(name));
    inhalt.insert(
        "link".into(),
        json!(format!("https://otx.alienvault.com/pulse/{id}")),
    );
    if let Some(d) = p.get("description").and_then(Value::as_str)
        && !d.trim().is_empty()
    {
        inhalt.insert("beschreibung".into(), json!(kuerzen(d, MAX_BESCHREIBUNG)));
    }
    let tlp = p
        .get("tlp")
        .and_then(Value::as_str)
        .or_else(|| p.get("TLP").and_then(Value::as_str))
        .map(str::to_ascii_lowercase);
    inhalt.insert("tlp".into(), json!(tlp));
    for (feld, ziel) in [("created", "erstellt"), ("modified", "geaendert")] {
        if let Some(t) = p.get(feld).and_then(Value::as_str) {
            inhalt.insert(ziel.into(), json!(t));
        }
    }
    if let Some(r) = p.get("revision").and_then(Value::as_u64) {
        inhalt.insert("revision".into(), json!(r));
    }
    if let Some(a) = p.get("adversary").and_then(Value::as_str)
        && !a.trim().is_empty()
    {
        inhalt.insert("gegner".into(), json!(kuerzen(a, 300)));
    }
    inhalt.insert("tags".into(), json!(tags));
    inhalt.insert(
        "malware_familien".into(),
        json!(texte(p.get("malware_families"))),
    );
    inhalt.insert("attack_ids".into(), json!(attack_ids(p.get("attack_ids"))));
    inhalt.insert("referenzen".into(), json!(texte(p.get("references"))));
    inhalt.insert("laender".into(), json!(texte(p.get("targeted_countries"))));
    inhalt.insert("branchen".into(), json!(texte(p.get("industries"))));
    inhalt.insert("cves".into(), json!(cves));
    inhalt.insert(
        "indikatoren".into(),
        json!({
            "anzahl": indikatoren.len(),
            "typen": typen,
            "auszug": auszug,
            "gekuerzt": indikatoren.len() > MAX_INDIKATOREN,
            "weitere_bei_otx": p.get("more_indicators").and_then(Value::as_bool).unwrap_or(false),
        }),
    );
    Ok(Satz {
        schluessel: id.to_owned(),
        quellzeit,
        inhalt: Value::Object(inhalt),
    })
}

/// Liste von Texten oder Objekten (`display_name`, sonst `name`, sonst `id`).
fn texte(v: Option<&Value>) -> Vec<String> {
    v.and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .filter_map(|e| match e {
                    Value::String(s) => Some(s.as_str()),
                    Value::Object(o) => ["display_name", "name", "id"]
                        .iter()
                        .find_map(|k| o.get(*k).and_then(Value::as_str)),
                    _ => None,
                })
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .take(MAX_LISTE)
                .map(|s| kuerzen(s, 500))
                .collect()
        })
        .unwrap_or_default()
}

/// ATT&CK-IDs: Texte oder Objekte mit `id`.
fn attack_ids(v: Option<&Value>) -> Vec<String> {
    v.and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .filter_map(|e| match e {
                    Value::String(s) => Some(s.as_str()),
                    Value::Object(o) => o.get("id").and_then(Value::as_str),
                    _ => None,
                })
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .take(MAX_LISTE)
                .map(|s| kuerzen(s, 50))
                .collect()
        })
        .unwrap_or_default()
}

fn kuerzen(s: &str, max: usize) -> String {
    match s.char_indices().nth(max) {
        Some((pos, _)) => format!("{}…", &s[..pos]),
        None => s.to_owned(),
    }
}
