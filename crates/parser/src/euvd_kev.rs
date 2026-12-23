//! ENISA EUVD: Liste der ausgenutzten Lücken mit Herkunft (`/api/kev/dump`).
//!
//! Die Datei ist eine JSON-Liste, ein Eintrag je CVE (`{"cveId", "euvdId",
//! "dateAdded": "JJJJ-MM-TT", "sources": ["cisa_kev", "eukev_kev"]}`);
//! 23.12.2026: 1 898 Einträge, davon 1 736 nur aus dem CISA-Katalog, 130 aus
//! beiden und 32 nur aus dem EU-Katalog.
//!
//! Zweck: `herkunft` zeigt, ob ein Eintrag eine eigene Meldung der EU ist oder
//! aus dem Katalog der CISA übernommen wurde. Ohne dieses Feld sähe eine
//! Übernahme wie ein zweiter Beleg aus.
//!
//! Ein Satz je CVE (Schlüssel die CVE-Kennung, Quellzeit `dateAdded`). Inhalt:
//! `cve`, `euvd_id`, `hersteller` und `produkt` (nur bei einem Teil der Einträge,
//! sonst `null`), `aufgenommen` und `herkunft` (Werte wie in der Quelle,
//! sortiert). `aufgenommen` ist das Datum der EUVD, nicht das der CISA. Ein unbekannter Herkunftswert bleibt erhalten und wird gemeldet.
//! Ein Eintrag ohne gültige CVE-ID, ohne lesbares Datum oder ohne Herkunft wird
//! mit Warnung übersprungen; kein Satz ist ein Fehler.

use std::collections::{BTreeMap, BTreeSet};

use serde_json::{Value, json};

use crate::{Ergebnis, ParseFehler, Satz, Zerlegung, cve_id_gueltig, format, zeit};

/// Bekannte Werte in `sources` (Stand Dezember 2026).
pub const HERKUNFT_BEKANNT: [&str; 2] = ["cisa_kev", "eukev_kev"];

/// Zerlegt `/api/kev/dump`.
pub fn zerlegen(bytes: &[u8]) -> Ergebnis<Zerlegung> {
    let liste: Vec<Value> =
        serde_json::from_slice(bytes).map_err(|e| ParseFehler::Json(format!("EUVD-KEV: {e}")))?;
    let mut z = Zerlegung::default();
    let mut uebersprungen = 0usize;
    let mut unbekannt: BTreeSet<String> = BTreeSet::new();
    let mut je_cve: BTreeMap<String, Satz> = BTreeMap::new();
    for (nr, e) in liste.iter().enumerate() {
        let wo = format!("EUVD-KEV Eintrag {}", nr + 1);
        let Some(cve) = e
            .get("cveId")
            .and_then(Value::as_str)
            .map(|id| id.trim().to_ascii_uppercase())
            .filter(|id| cve_id_gueltig(id))
        else {
            z.warnen(&mut uebersprungen, format!("{wo}: keine gültige CVE-ID"));
            continue;
        };
        let Some(aufgenommen) = e
            .get("dateAdded")
            .and_then(Value::as_str)
            .and_then(|d| zeit::datum(d).ok())
        else {
            z.warnen(
                &mut uebersprungen,
                format!("{wo} ({cve}): 'dateAdded' fehlt oder ist kein Datum"),
            );
            continue;
        };
        let herkunft: BTreeSet<&str> = e
            .get("sources")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .collect();
        if herkunft.is_empty() {
            z.warnen(
                &mut uebersprungen,
                format!("{wo} ({cve}): 'sources' fehlt oder ist leer"),
            );
            continue;
        }
        if je_cve.contains_key(&cve) {
            z.warnen(&mut uebersprungen, format!("{wo}: {cve} doppelt"));
            continue;
        }
        unbekannt.extend(
            herkunft
                .iter()
                .filter(|h| !HERKUNFT_BEKANNT.contains(*h))
                .map(|h| (*h).to_owned()),
        );
        je_cve.insert(
            cve.clone(),
            Satz {
                inhalt: json!({
                    "cve": cve,
                    "euvd_id": e.get("euvdId").and_then(Value::as_str),
                    "hersteller": e.get("vendorProject").and_then(Value::as_str),
                    "produkt": e.get("product").and_then(Value::as_str),
                    "aufgenommen": aufgenommen.to_string(),
                    "herkunft": herkunft,
                }),
                schluessel: cve,
                quellzeit: Some(aufgenommen.midnight().assume_utc()),
            },
        );
    }
    z.abschliessen("EUVD-KEV", uebersprungen);
    if !unbekannt.is_empty() {
        let werte: Vec<String> = unbekannt.into_iter().take(10).collect();
        z.warnungen.push(format!(
            "EUVD-KEV: unbekannte Herkunft {} (übernommen)",
            werte.join(", ")
        ));
    }
    if je_cve.is_empty() {
        return Err(format("EUVD-KEV: kein Eintrag mit CVE"));
    }
    z.saetze = je_cve.into_values().collect();
    Ok(z)
}
