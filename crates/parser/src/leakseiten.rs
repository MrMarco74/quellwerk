//! Leak-Seiten von Ransomware-Gruppen, gesammelt von ransomware.live
//! (`victims.json`, Gesamtliste) und RansomLook (`/api/last/N`, letzte N Tage).
//!
//! Beide liefern eine JSON-Liste von Einträgen mit `group_name`, `post_title`
//! und `discovered`. Ein Satz je Eintrag, Schlüssel
//! `<gruppe>|<titel>|<discovered als RFC 3339 UTC>`, Quellzeit `discovered`,
//! Inhalt der ganze Eintrag. Einträge ohne diese Felder werden mit Warnung
//! übersprungen; doppelte Schlüssel innerhalb einer Lieferung ebenso.
//!
//! ransomware.live ist nie leer (leere Liste = Fehlformat), RansomLook kann in
//! ruhigen Zeiten leer sein (Warnung).

use std::collections::HashSet;

use serde_json::Value;
use time::UtcOffset;
use time::format_description::well_known::Rfc3339;

use crate::{Ergebnis, Satz, Zerlegung, format, json, zeit};

/// ransomware.live `victims.json`.
pub fn ransomware_live(bytes: &[u8]) -> Ergebnis<Zerlegung> {
    zerlegen(bytes, "ransomware.live", false)
}

/// RansomLook `/api/last/N`.
pub fn ransomlook(bytes: &[u8]) -> Ergebnis<Zerlegung> {
    zerlegen(bytes, "RansomLook", true)
}

fn feld<'a>(v: &'a Value, name: &str) -> Option<&'a str> {
    v.get(name)
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
}

fn zerlegen(bytes: &[u8], quelle: &str, leer_erlaubt: bool) -> Ergebnis<Zerlegung> {
    let wurzel = json(bytes)?;
    let liste = wurzel
        .as_array()
        .ok_or_else(|| format(format!("{quelle}: keine Liste")))?;
    let mut z = Zerlegung::default();
    if liste.is_empty() {
        if leer_erlaubt {
            z.warnungen.push(format!("{quelle}: Liste ist leer"));
            return Ok(z);
        }
        return Err(format(format!("{quelle}: Liste ist leer")));
    }
    let mut gesehen = HashSet::new();
    let mut uebersprungen = 0;
    for (i, eintrag) in liste.iter().enumerate() {
        let wo = format!("{quelle} Eintrag {i}");
        let (Some(gruppe), Some(titel), Some(entdeckt)) = (
            feld(eintrag, "group_name"),
            feld(eintrag, "post_title"),
            feld(eintrag, "discovered"),
        ) else {
            z.warnen(
                &mut uebersprungen,
                format!("{wo}: group_name, post_title oder discovered fehlt"),
            );
            continue;
        };
        let quellzeit = match zeit::zeitpunkt(entdeckt) {
            Ok(t) => t,
            Err(e) => {
                z.warnen(&mut uebersprungen, format!("{wo}: discovered: {e}"));
                continue;
            }
        };
        let normiert = quellzeit
            .to_offset(UtcOffset::UTC)
            .format(&Rfc3339)
            .map_err(|e| format(format!("{wo}: Zeit: {e}")))?;
        let schluessel = format!("{gruppe}|{titel}|{normiert}");
        if !gesehen.insert(schluessel.clone()) {
            z.warnen(&mut uebersprungen, format!("{wo}: doppelt"));
            continue;
        }
        z.saetze.push(Satz {
            schluessel,
            quellzeit: Some(quellzeit),
            inhalt: eintrag.clone(),
        });
    }
    z.abschliessen(quelle, uebersprungen);
    if z.saetze.is_empty() {
        return Err(format(format!("{quelle}: kein brauchbarer Eintrag")));
    }
    Ok(z)
}
