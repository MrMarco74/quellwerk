//! GreyNoise (kostenlose Community-Stufe), nur auf Anforderung:
//!
//! - IP (`/v3/community/<ip>`): ein Satz mit Schlüssel `ip:<adresse>`,
//!   Quellzeit `last_seen` (Datum). Felder: `noise` (in den letzten 90 Tagen
//!   beim Scannen gesehen), `riot` (bekannter harmloser Dienst),
//!   `classification`, `name`, `link`, `last_seen`, `message`. Eine nie
//!   gesehene Adresse beantwortet GreyNoise mit 404 und demselben Rumpf
//!   (`noise = false`); der Abrufer bildet ihn nach (der Rumpf eines 404 geht
//!   im HTTP-Client verloren).
//! - CVE (`/v1/cve/<CVE-ID>`): ein Satz mit der CVE-ID als Schlüssel (die
//!   zusammengeführte Sicht findet ihn darüber), ohne Quellzeit. Übernommen
//!   werden die Blöcke, die der Zugang liefert (`details`, je nach Stufe auch
//!   `timeline`, `exploitation_details`, `exploitation_stats`,
//!   `exploitation_activity`); Texte gekürzt.

use serde_json::{Map, Value, json};

use crate::{Ergebnis, Satz, cve_id_gueltig, format, json};

/// Blöcke der CVE-Antwort, die übernommen werden.
const CVE_BLOECKE: &[&str] = &[
    "details",
    "timeline",
    "exploitation_details",
    "exploitation_stats",
    "exploitation_activity",
];

pub fn zerlegen(bytes: &[u8]) -> Ergebnis<Vec<Satz>> {
    let v = json(bytes)?;
    if let Some(ip) = v.get("ip").and_then(Value::as_str) {
        return Ok(vec![ip_satz(ip, &v)?]);
    }
    if let Some(id) = v.get("id").and_then(Value::as_str) {
        return Ok(vec![cve_satz(id, &v)?]);
    }
    Err(format("GreyNoise: weder 'ip' noch 'id'"))
}

fn ip_satz(ip: &str, v: &Value) -> Ergebnis<Satz> {
    let adresse: std::net::IpAddr = ip
        .trim()
        .parse()
        .map_err(|_| format(format!("GreyNoise: keine IP-Adresse '{ip}'")))?;
    let mut inhalt = Map::new();
    inhalt.insert("ip".into(), json!(adresse.to_string()));
    for feld in ["noise", "riot"] {
        inhalt.insert(
            feld.into(),
            json!(v.get(feld).and_then(Value::as_bool).unwrap_or(false)),
        );
    }
    for feld in ["classification", "name", "link", "last_seen", "message"] {
        if let Some(t) = v.get(feld).and_then(Value::as_str) {
            inhalt.insert(feld.into(), json!(kuerzen(t, 500)));
        }
    }
    let quellzeit = v
        .get("last_seen")
        .and_then(Value::as_str)
        .filter(|t| !t.is_empty())
        .map(crate::zeit::zeitpunkt)
        .transpose()?;
    Ok(Satz {
        schluessel: format!("ip:{adresse}"),
        quellzeit,
        inhalt: Value::Object(inhalt),
    })
}

fn cve_satz(id: &str, v: &Value) -> Ergebnis<Satz> {
    let id = id.trim().to_ascii_uppercase();
    if !cve_id_gueltig(&id) {
        return Err(format(format!("GreyNoise: keine CVE-ID '{id}'")));
    }
    let mut inhalt = Map::new();
    inhalt.insert("id".into(), json!(id));
    for b in CVE_BLOECKE {
        if let Some(block) = v.get(*b) {
            inhalt.insert((*b).into(), texte_kuerzen(block));
        }
    }
    Ok(Satz {
        schluessel: id,
        quellzeit: None,
        inhalt: Value::Object(inhalt),
    })
}

/// Kürzt alle Texte eines Werts auf 2000 Zeichen und Listen auf 100 Einträge.
fn texte_kuerzen(v: &Value) -> Value {
    match v {
        Value::String(s) => json!(kuerzen(s, 2000)),
        Value::Array(a) => Value::Array(a.iter().take(100).map(texte_kuerzen).collect()),
        Value::Object(o) => Value::Object(
            o.iter()
                .map(|(k, w)| (k.clone(), texte_kuerzen(w)))
                .collect(),
        ),
        andere => andere.clone(),
    }
}

fn kuerzen(s: &str, max: usize) -> String {
    match s.char_indices().nth(max) {
        Some((pos, _)) => format!("{}…", &s[..pos]),
        None => s.to_owned(),
    }
}
