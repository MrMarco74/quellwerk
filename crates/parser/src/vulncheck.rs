//! VulnCheck KEV/XDB: Backup über `/v3/backup/vulncheck-kev`.
//!
//! Zwei Schritte: die API liefert Metadaten mit einer zeitlich begrenzten,
//! signierten Download-Adresse ([`backup_url`]); dort liegt ein ZIP mit einer
//! JSON-Liste ([`zerlegen_zip`]). Die signierte Adresse ist ein Geheimnis auf
//! Zeit: [`metadaten_ohne_url`] entfernt sie, bevor die Metadaten abgelegt werden.
//!
//! Ein Eintrag nennt eine Liste `cve`; ein Satz entsteht je CVE, Einträge zur
//! selben CVE werden zusammengelegt (`eintraege`). Quellzeit ist das früheste
//! `date_added` der Einträge, ersatzweise das früheste der Ausnutzungsmeldungen
//! (`vulncheck_reported_exploitation`) und XDB-Einträge (`vulncheck_xdb`).
//!
//! Der Aufbau ist der dokumentierten Schnittstelle nachgebildet; die Fixtures
//! sind synthetisch (lizenzierte Quelle).

use std::collections::BTreeMap;
use std::io::{Cursor, Read};

use serde_json::{Value, json as j};
use time::OffsetDateTime;

use crate::{Ergebnis, ParseFehler, Satz, cve_id_gueltig, format, json, zeit};

/// Obergrenze entpackter Daten (Schutz vor ZIP-Bomben).
pub const MAX_ENTPACKT: u64 = 512 * 1024 * 1024;

fn backup_eintrag(wurzel: &Value) -> Ergebnis<&Value> {
    wurzel
        .get("data")
        .and_then(Value::as_array)
        .and_then(|d| d.first())
        .ok_or_else(|| format("VulnCheck-Backup: 'data' fehlt oder ist leer"))
}

/// Signierte Download-Adresse aus den Backup-Metadaten.
pub fn backup_url(bytes: &[u8]) -> Ergebnis<String> {
    let wurzel = json(bytes)?;
    let url = backup_eintrag(&wurzel)?
        .get("url")
        .and_then(Value::as_str)
        .filter(|u| u.starts_with("https://") || u.starts_with("http://"))
        .ok_or_else(|| format("VulnCheck-Backup: 'url' fehlt oder ist keine Adresse"))?;
    Ok(url.to_owned())
}

/// Metadaten ohne die signierte Adresse (zum Ablegen in der Rohschicht).
pub fn metadaten_ohne_url(bytes: &[u8]) -> Ergebnis<Vec<u8>> {
    let mut wurzel = json(bytes)?;
    backup_eintrag(&wurzel)?;
    // Alle Download-Links sind signiert und laufen ab ("url", "url_cloudfront",
    // "url_<region>", "url_expires", "url_ttl_minutes"); "_benchmark" misst nur die
    // Antwortzeit. Beides darf weder in die Rohablage noch in die Prüfsumme.
    if let Some(obj) = wurzel.as_object_mut() {
        obj.remove("_benchmark");
    }
    if let Some(daten) = wurzel.get_mut("data").and_then(Value::as_array_mut) {
        for d in daten.iter_mut().filter_map(Value::as_object_mut) {
            d.retain(|k, _| !k.starts_with("url"));
        }
    }
    serde_json::to_vec(&wurzel).map_err(|e| ParseFehler::Json(e.to_string()))
}

/// Zerlegt das Backup-ZIP (alle enthaltenen JSON-Dateien).
pub fn zerlegen_zip(bytes: &[u8]) -> Ergebnis<Vec<Satz>> {
    let mut archiv =
        zip::ZipArchive::new(Cursor::new(bytes)).map_err(|e| ParseFehler::Zip(e.to_string()))?;
    let mut eintraege = Vec::new();
    let mut dateien = 0usize;
    let mut gesamt = 0u64;
    for i in 0..archiv.len() {
        let datei = archiv
            .by_index(i)
            .map_err(|e| ParseFehler::Zip(e.to_string()))?;
        let name = datei.name().map_err(|e| ParseFehler::Zip(e.to_string()))?;
        if !datei.is_file() || !name.ends_with(".json") {
            continue;
        }
        let mut inhalt = Vec::new();
        datei
            .take(MAX_ENTPACKT - gesamt + 1)
            .read_to_end(&mut inhalt)
            .map_err(|e| ParseFehler::Zip(e.to_string()))?;
        gesamt += inhalt.len() as u64;
        if gesamt > MAX_ENTPACKT {
            return Err(ParseFehler::Zip("entpackt größer als erlaubt".into()));
        }
        dateien += 1;
        match json(&inhalt)? {
            Value::Array(liste) => eintraege.extend(liste),
            Value::Object(mut o) => match o.remove("data") {
                Some(Value::Array(liste)) => eintraege.extend(liste),
                _ => return Err(format("VulnCheck: JSON-Datei ohne Liste")),
            },
            _ => return Err(format("VulnCheck: JSON-Datei ohne Liste")),
        }
    }
    if dateien == 0 {
        return Err(format("VulnCheck: keine JSON-Datei im ZIP"));
    }
    zerlegen_eintraege(eintraege)
}

/// Zerlegt die Einträge (Inhalt der JSON-Datei im ZIP).
pub fn zerlegen_eintraege(eintraege: Vec<Value>) -> Ergebnis<Vec<Satz>> {
    if eintraege.is_empty() {
        return Err(format("VulnCheck: keine Einträge"));
    }
    let mut je_cve: BTreeMap<String, Vec<Value>> = BTreeMap::new();
    for (i, eintrag) in eintraege.into_iter().enumerate() {
        let cves = eintrag
            .get("cve")
            .and_then(Value::as_array)
            .filter(|c| !c.is_empty())
            .ok_or_else(|| format(format!("VulnCheck Eintrag {i}: 'cve' fehlt oder ist leer")))?;
        let mut ids = Vec::with_capacity(cves.len());
        for c in cves {
            let id = c
                .as_str()
                .filter(|id| cve_id_gueltig(id))
                .ok_or_else(|| format(format!("VulnCheck Eintrag {i}: ungültige CVE {c}")))?;
            ids.push(id.to_owned());
        }
        for id in ids {
            je_cve.entry(id).or_default().push(eintrag.clone());
        }
    }
    je_cve
        .into_iter()
        .map(|(cve, eintraege)| {
            let quellzeit = frueheste_zeit(&eintraege)?;
            Ok(Satz {
                inhalt: j!({ "cve": cve, "eintraege": eintraege }),
                schluessel: cve,
                quellzeit,
            })
        })
        .collect()
}

fn frueheste_zeit(eintraege: &[Value]) -> Ergebnis<Option<OffsetDateTime>> {
    let mut oben = Vec::new();
    let mut unten = Vec::new();
    for e in eintraege {
        if let Some(t) = e.get("date_added").and_then(Value::as_str) {
            oben.push(zeit::zeitpunkt(t)?);
        }
        for liste in ["vulncheck_reported_exploitation", "vulncheck_xdb"] {
            for m in e.get(liste).and_then(Value::as_array).into_iter().flatten() {
                if let Some(t) = m.get("date_added").and_then(Value::as_str) {
                    unten.push(zeit::zeitpunkt(t)?);
                }
            }
        }
    }
    Ok(oben.into_iter().min().or_else(|| unten.into_iter().min()))
}
