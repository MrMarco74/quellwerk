//! Metasploit: Modul-Metadaten `db/modules_metadata_base.json` aus dem Repo
//! `rapid7/metasploit-framework`.
//!
//! Die Datei ist ein Objekt Modul-Schlüssel → Modul (Dezember 2026: 7 298
//! Module, rund 11 MB). Ein Satz je Modul, Schlüssel `fullname`
//! (`exploit/windows/smb/ms17_010_eternalblue`; der Objektschlüssel der Datei
//! ersetzt `/` durch `_` und taugt nicht). Quellzeit `mod_time`
//! (`2025-05-21 08:32:40 +0000`).
//!
//! Inhalt: `fullname`, `name`, `type`, `rank` (Zahl), `disclosure_date`,
//! `description`, `references`, `platform`, `arch`, `rport`, `check` (das
//! Modul hat eine Prüfung ohne Ausnutzung), `post_auth`, `default_credential`,
//! `notes`, `aliases`, `path`, `mod_time`; dazu abgeleitet `rang` (Text zu
//! `rank`: Manual … Excellent) und `cves` (aus `references`, nur gültige
//! Kennungen). Ohne `author` (Personennamen, Mailadressen) und ohne Felder, die
//! nur Metasploit selbst braucht (`autofilter_*`, `targets`, `actions`, …).
//!
//! Ein Modul ohne `fullname` oder kein Objekt wird mit Warnung übersprungen;
//! kein brauchbares Modul ist ein Fehler.

use std::collections::{BTreeMap, BTreeSet};

use serde_json::{Map, Value, json};
use time::OffsetDateTime;
use time::macros::format_description;

use crate::{Ergebnis, Satz, Zerlegung, cve_id_gueltig, format, json, zeit};

/// Felder, die unverändert in den Inhalt gehen (falls vorhanden).
const UEBERNOMMEN: &[&str] = &[
    "fullname",
    "name",
    "type",
    "rank",
    "disclosure_date",
    "description",
    "references",
    "platform",
    "arch",
    "rport",
    "check",
    "post_auth",
    "default_credential",
    "notes",
    "aliases",
    "path",
    "mod_time",
];

/// Text zum Rang (Metasploit `Msf::RankingName`).
pub fn rang_text(rank: i64) -> Option<&'static str> {
    Some(match rank {
        0 => "Manual",
        100 => "Low",
        200 => "Average",
        300 => "Normal",
        400 => "Good",
        500 => "Great",
        600 => "Excellent",
        _ => return None,
    })
}

/// `mod_time` (`2025-05-21 08:32:40 +0000`), sonst die üblichen Formate.
fn modulzeit(text: &str) -> Option<OffsetDateTime> {
    let mit_versatz = format_description!(
        version = 2,
        "[year]-[month]-[day] [hour]:[minute]:[second] [offset_hour sign:mandatory][offset_minute]"
    );
    OffsetDateTime::parse(text.trim(), mit_versatz)
        .ok()
        .or_else(|| zeit::zeitpunkt(text).ok())
}

/// CVE-Kennungen aus `references` (`CVE-2017-0144`, daneben `URL-…`, `MSB-…`).
fn cves(referenzen: Option<&Value>) -> Vec<String> {
    referenzen
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .map(|r| r.trim().to_ascii_uppercase())
        .filter(|r| cve_id_gueltig(r))
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect()
}

/// Zerlegt `modules_metadata_base.json`.
pub fn zerlegen(bytes: &[u8]) -> Ergebnis<Zerlegung> {
    let Value::Object(module) = json(bytes)? else {
        return Err(format("Metasploit: Wurzel ist kein Objekt"));
    };
    let mut z = Zerlegung::default();
    let mut uebersprungen = 0usize;
    let mut je_modul: BTreeMap<String, Satz> = BTreeMap::new();
    for (schluessel, modul) in module {
        let wo = format!("Metasploit Modul '{schluessel}'");
        let Some(m) = modul.as_object() else {
            z.warnen(&mut uebersprungen, format!("{wo}: kein Objekt"));
            continue;
        };
        let Some(fullname) = m
            .get("fullname")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|f| !f.is_empty())
        else {
            z.warnen(&mut uebersprungen, format!("{wo}: 'fullname' fehlt"));
            continue;
        };
        let mut inhalt = Map::new();
        for f in UEBERNOMMEN {
            if let Some(v) = m.get(*f) {
                inhalt.insert((*f).to_owned(), v.clone());
            }
        }
        inhalt.insert("fullname".into(), json!(fullname));
        let rang = m.get("rank").and_then(Value::as_i64).and_then(rang_text);
        inhalt.insert("rang".into(), json!(rang));
        inhalt.insert("cves".into(), json!(cves(m.get("references"))));
        let quellzeit = m
            .get("mod_time")
            .and_then(Value::as_str)
            .and_then(modulzeit);
        if je_modul.contains_key(fullname) {
            z.warnen(
                &mut uebersprungen,
                format!("{wo}: 'fullname' {fullname} doppelt"),
            );
            continue;
        }
        je_modul.insert(
            fullname.to_owned(),
            Satz {
                schluessel: fullname.to_owned(),
                quellzeit,
                inhalt: Value::Object(inhalt),
            },
        );
    }
    z.abschliessen("Metasploit", uebersprungen);
    if je_modul.is_empty() {
        return Err(format("Metasploit: kein brauchbares Modul"));
    }
    z.saetze = je_modul.into_values().collect();
    Ok(z)
}

#[cfg(test)]
mod tests {
    use super::*;
    use time::macros::datetime;

    #[test]
    fn modulzeit_mit_versatz() {
        assert_eq!(
            modulzeit("2025-05-21 08:32:40 +0000"),
            Some(datetime!(2025-05-21 08:32:40 UTC))
        );
        assert_eq!(
            modulzeit("2025-05-21 10:32:40 +0200"),
            Some(datetime!(2025-05-21 08:32:40 UTC))
        );
        assert_eq!(modulzeit("gestern"), None);
    }

    #[test]
    fn raenge() {
        assert_eq!(rang_text(600), Some("Excellent"));
        assert_eq!(rang_text(0), Some("Manual"));
        assert_eq!(rang_text(350), None);
    }
}
