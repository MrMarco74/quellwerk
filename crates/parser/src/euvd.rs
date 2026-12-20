//! EUVD – European Vulnerability Database der ENISA
//! (`https://euvdservices.enisa.europa.eu/api/search`).
//!
//! Eine Seite hat `items` und `total`. Zeiten stehen als englischer Text ohne
//! Versatz (`Dec 20, 2026, 8:01:02 AM`); `datePublished`/`dateUpdated` sind UTC
//! (gegengeprüft mit CVE.org), ebenso `exploitedSince` (Tagesdatum, 0 Uhr).
//! `aliases` und `references` sind Texte mit je einem Eintrag pro Zeile.
//!
//! - [`zerlegen`]: ein Satz je Eintrag, Schlüssel = EUVD-ID (`EUVD-2026-162215`),
//!   Quellzeit `dateUpdated` (sonst `datePublished`). Inhalt: alle Felder der
//!   Quelle unverändert (`id`, `enisaUuid`, `description`, `datePublished`,
//!   `dateUpdated`, `baseScore`, `baseScoreVersion`, `baseScoreVector`,
//!   `references`, `aliases`, `assigner`, `epss`, `exploitedSince`,
//!   `enisaIdProduct`, `enisaIdVendor`), dazu `aliase` (Liste), `cves` und
//!   `ghsa` (Aliase nach Art), `referenzen` (Liste) und die Zeiten als
//!   RFC 3339 (`veroeffentlicht`, `geaendert`, `ausgenutzt_seit`).
//! - [`ausgenutzt`]: Liste der ausgenutzten Lücken (`exploited=true`), ein
//!   schlanker Satz je Eintrag (`id`, `enisaUuid`, `aliase`, `cves`, `ghsa`,
//!   `exploitedSince`, `ausgenutzt_seit`), Quellzeit `exploitedSince`. Ohne
//!   `epss`, `dateUpdated` und Beschreibung: diese Sätze werden bei jedem Lauf
//!   vollständig neu gelesen, und das täglich neue `epss` gäbe sonst jedem
//!   Eintrag täglich eine neue Fassung. Ein Eintrag ohne `exploitedSince` ist
//!   ein Fehler der ganzen Seite (dann wirkt der Filter nicht).

use serde_json::{Map, Value, json as j};
use time::format_description::well_known::Rfc3339;
use time::macros::format_description;
use time::{OffsetDateTime, PrimitiveDateTime};

use crate::{Ergebnis, Satz, Zerlegung, cve_id_gueltig, format, json};

/// Kopf einer Seite: Gesamtzahl und Zahl der Einträge.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Seite {
    pub gesamt: u64,
    pub anzahl: usize,
}

/// Prüft eine EUVD-ID (`EUVD-JJJJ-N…`).
pub fn id_gueltig(id: &str) -> bool {
    let Some(rest) = id.strip_prefix("EUVD-") else {
        return false;
    };
    let Some((jahr, nummer)) = rest.split_once('-') else {
        return false;
    };
    jahr.len() == 4
        && jahr.bytes().all(|b| b.is_ascii_digit())
        && !nummer.is_empty()
        && nummer.len() <= 10
        && nummer.bytes().all(|b| b.is_ascii_digit())
}

/// Zeit der EUVD (`Dec 20, 2026, 8:01:02 AM`, UTC). Schmale und geschützte
/// Leerzeichen (neuere Java-Formatierer) gelten als Leerzeichen.
pub fn zeit(text: &str) -> Ergebnis<OffsetDateTime> {
    let t: String = text
        .trim()
        .chars()
        .map(|c| {
            if c == '\u{202f}' || c == '\u{a0}' {
                ' '
            } else {
                c
            }
        })
        .collect();
    PrimitiveDateTime::parse(
        &t,
        format_description!(
            version = 2,
            "[month repr:short] [day padding:none], [year], [hour repr:12 padding:none]:[minute]:[second] [period]"
        ),
    )
    .map(PrimitiveDateTime::assume_utc)
    .map_err(|_| format(format!("EUVD: unlesbare Zeit '{text}'")))
}

fn items(wurzel: &Value) -> Ergebnis<&Vec<Value>> {
    wurzel
        .get("items")
        .and_then(Value::as_array)
        .ok_or_else(|| format("EUVD: Feld 'items' fehlt oder ist keine Liste"))
}

/// Kopf einer Seite.
pub fn seite(bytes: &[u8]) -> Ergebnis<Seite> {
    let wurzel = json(bytes)?;
    let anzahl = items(&wurzel)?.len();
    let gesamt = wurzel
        .get("total")
        .and_then(Value::as_u64)
        .ok_or_else(|| format("EUVD: Feld 'total' fehlt"))?;
    Ok(Seite { gesamt, anzahl })
}

/// Zeilen eines Textfelds, ohne Leerzeilen.
fn zeilen(v: &Value, feld: &str) -> Vec<String> {
    v.get(feld)
        .and_then(Value::as_str)
        .unwrap_or_default()
        .lines()
        .map(str::trim)
        .filter(|z| !z.is_empty())
        .map(str::to_owned)
        .collect()
}

fn rfc3339(z: OffsetDateTime) -> Value {
    Value::from(z.format(&Rfc3339).expect("formatierbar"))
}

/// Zeitfeld als RFC 3339; fehlt es, `Ok(None)`, unlesbar ist ein Fehler.
fn zeitfeld(v: &Value, feld: &str) -> Ergebnis<Option<OffsetDateTime>> {
    v.get(feld).and_then(Value::as_str).map(zeit).transpose()
}

/// Aliase, CVEs und GHSA-IDs eines Eintrags.
fn aliase(v: &Value, inhalt: &mut Map<String, Value>) {
    let aliase = zeilen(v, "aliases");
    let cves: Vec<&String> = aliase.iter().filter(|a| cve_id_gueltig(a)).collect();
    let ghsa: Vec<&String> = aliase.iter().filter(|a| a.starts_with("GHSA-")).collect();
    inhalt.insert("cves".into(), j!(cves));
    inhalt.insert("ghsa".into(), j!(ghsa));
    inhalt.insert("aliase".into(), j!(aliase));
}

/// Gemeinsame Schleife: prüft die ID, überspringt Unbrauchbares mit Warnung.
fn je_eintrag(
    bytes: &[u8],
    wo: &str,
    mut satz: impl FnMut(&Value, &str) -> Ergebnis<Option<Satz>>,
) -> Ergebnis<Zerlegung> {
    let wurzel = json(bytes)?;
    let mut z = Zerlegung::default();
    let mut uebersprungen = 0;
    for (i, v) in items(&wurzel)?.iter().enumerate() {
        let Some(id) = v.get("id").and_then(Value::as_str) else {
            z.warnen(
                &mut uebersprungen,
                format!("{wo} Eintrag {i}: Feld 'id' fehlt"),
            );
            continue;
        };
        if !id_gueltig(id) {
            z.warnen(
                &mut uebersprungen,
                format!("{wo} Eintrag {i}: ungültige ID '{id}', übersprungen"),
            );
            continue;
        }
        match satz(v, id) {
            Ok(Some(s)) => z.saetze.push(s),
            Ok(None) => {}
            Err(crate::ParseFehler::Format(f)) => {
                z.warnen(&mut uebersprungen, format!("{wo} {id}: {f}"));
            }
            Err(e) => return Err(e),
        }
    }
    z.abschliessen(wo, uebersprungen);
    Ok(z)
}

/// Zerlegt eine Suchseite in Sätze je EUVD-ID. Ein Eintrag mit unlesbarer
/// Zeit wird mit Warnung übersprungen.
pub fn zerlegen(bytes: &[u8]) -> Ergebnis<Zerlegung> {
    je_eintrag(bytes, "EUVD", |v, id| {
        let mut inhalt = v.as_object().cloned().unwrap_or_default();
        let veroeffentlicht = zeitfeld(v, "datePublished")?;
        let geaendert = zeitfeld(v, "dateUpdated")?;
        let seit = zeitfeld(v, "exploitedSince")?;
        aliase(v, &mut inhalt);
        inhalt.insert("referenzen".into(), j!(zeilen(v, "references")));
        for (feld, z) in [
            ("veroeffentlicht", veroeffentlicht),
            ("geaendert", geaendert),
            ("ausgenutzt_seit", seit),
        ] {
            if let Some(z) = z {
                inhalt.insert(feld.into(), rfc3339(z));
            }
        }
        Ok(Some(Satz {
            schluessel: id.to_owned(),
            quellzeit: geaendert.or(veroeffentlicht),
            inhalt: Value::Object(inhalt),
        }))
    })
}

/// Zerlegt eine Seite der Liste ausgenutzter Lücken (`exploited=true`).
pub fn ausgenutzt(bytes: &[u8]) -> Ergebnis<Zerlegung> {
    // Ohne exploitedSince wirkt der Filter nicht: ganze Seite ist ein Fehler.
    let wurzel = json(bytes)?;
    if let Some(ohne) = items(&wurzel)?
        .iter()
        .find(|v| v.get("exploitedSince").and_then(Value::as_str).is_none())
    {
        return Err(format(format!(
            "EUVD ausgenutzt: Eintrag {} ohne 'exploitedSince' (Filter exploited=true wirkt nicht?)",
            ohne.get("id").and_then(Value::as_str).unwrap_or("?")
        )));
    }
    je_eintrag(bytes, "EUVD ausgenutzt", |v, id| {
        let seit = zeitfeld(v, "exploitedSince")?;
        let mut inhalt = Map::new();
        for feld in ["id", "enisaUuid", "exploitedSince"] {
            if let Some(w) = v.get(feld) {
                inhalt.insert(feld.into(), w.clone());
            }
        }
        aliase(v, &mut inhalt);
        if let Some(s) = seit {
            inhalt.insert("ausgenutzt_seit".into(), rfc3339(s));
        }
        Ok(Some(Satz {
            schluessel: id.to_owned(),
            quellzeit: seit,
            inhalt: Value::Object(inhalt),
        }))
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use time::macros::datetime;

    #[test]
    fn ids() {
        for (id, ok) in [
            ("EUVD-2026-162215", true),
            ("EUVD-2020-1", true),
            ("EUVD-26-1", false),
            ("EUVD-2026-", false),
            ("CVE-2026-1234", false),
            ("EUVD-2026-12a", false),
            ("", false),
        ] {
            assert_eq!(id_gueltig(id), ok, "{id}");
        }
    }

    #[test]
    fn zeiten() {
        let faelle = [
            (
                "Dec 20, 2026, 8:01:02 AM",
                datetime!(2026-12-20 08:01:02 UTC),
            ),
            (
                "Dec 19, 2026, 11:41:10 PM",
                datetime!(2026-12-19 23:41:10 UTC),
            ),
            ("Dec 2, 2026, 12:00:00 AM", datetime!(2026-12-02 00:00 UTC)),
            (
                "Aug 4, 2024, 12:31:59 PM",
                datetime!(2024-08-04 12:31:59 UTC),
            ),
            (
                "Dec 20, 2026, 8:01:02\u{202f}AM",
                datetime!(2026-12-20 08:01:02 UTC),
            ),
        ];
        for (text, erwartet) in faelle {
            assert_eq!(zeit(text).unwrap(), erwartet, "{text}");
        }
        for falsch in ["2026-12-20T08:01:02Z", "Dez 20, 2026, 8:01:02 AM", ""] {
            assert!(zeit(falsch).is_err(), "{falsch}");
        }
    }
}
