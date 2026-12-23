//! EZB: Verluste durch Zahlungsbetrug je Land, Zahlungsart und Träger des
//! Schadens (Datensatz `PLB` der EZB-Datenschnittstelle, CSV).
//!
//! 23.12.2026: 486 Reihen zu 8 Halbjahren (2022-S1 bis 2025-S2), 3 816 Zeilen.
//! Ein Satz je Reihe und Halbjahr (Schlüssel `<KEY>|<TIME_PERIOD>`, ohne
//! Quellzeit: die Datei nennt kein Veröffentlichungsdatum). Inhalt: `reihe`,
//! `zeitraum`, `titel` (Klartext der EZB), die Codes `gebiet`, `zahlungsart`,
//! `rolle`, `traeger`, `betrugsart`, dazu `wert`, `einheit`, `zehnerpotenz`
//! (6 = Millionen), `status` und `hinweis`.
//!
//! **Fehlende Werte sind nie 0.** Ein leeres `OBS_VALUE` wird `wert: null`; den
//! Grund nennt `status` nach der EZB-Codeliste `CL_OBS_STATUS`: `A` normal,
//! `P` vorläufig, `Q` fehlt, unterdrückt, `M` fehlt, kann nicht existieren.
//! Für Deutschland waren am 23.12.2026 alle Werte unterdrückt (`Q`).
//!
//! Die Spalten werden über ihren Namen gefunden. Eine fehlende Pflichtspalte
//! ist ein Fehler, ebenso eine Datei ohne Satz. Zeilen ohne Reihe oder
//! Zeitraum oder mit unlesbarem Wert werden mit Warnung übersprungen.

use std::collections::BTreeMap;

use serde_json::{Number, json};

use crate::exploitdb::csv_zeilen;
use crate::{Ergebnis, Satz, Zerlegung, format};

/// Zerlegt `PLB?format=csvdata`.
pub fn zerlegen(bytes: &[u8]) -> Ergebnis<Zerlegung> {
    let text = String::from_utf8_lossy(bytes);
    let mut zeilen = csv_zeilen(text.trim_start_matches('\u{feff}'))?.into_iter();
    let kopf = zeilen.next().ok_or_else(|| format("EZB: leere Datei"))?;
    let spalte = |name: &str| {
        kopf.iter()
            .position(|k| k.trim() == name)
            .ok_or_else(|| format(format!("EZB: Spalte '{name}' fehlt")))
    };
    let reihe = spalte("KEY")?;
    let zeitraum = spalte("TIME_PERIOD")?;
    let wert = spalte("OBS_VALUE")?;
    let status = spalte("OBS_STATUS")?;
    let titel = spalte("TITLE")?;
    let gebiet = spalte("REF_AREA")?;
    let zahlungsart = spalte("TYP_TRNSCTN")?;
    let rolle = spalte("RL_TRNSCTN")?;
    let traeger = spalte("LBLTY_BRR")?;
    let betrugsart = spalte("FRD_TYP")?;
    let einheit = spalte("UNIT_MEASURE")?;
    let potenz = spalte("UNIT_MULT")?;
    let hinweis = spalte("COMMENT_OBS")?;

    let mut z = Zerlegung::default();
    let mut uebersprungen = 0usize;
    let mut saetze: BTreeMap<String, Satz> = BTreeMap::new();
    for (nr, zeile) in zeilen.enumerate() {
        // Datensatz, nicht Dateizeile: Felder dürfen Umbrüche enthalten.
        let wo = format!("EZB Datensatz {}", nr + 1);
        if zeile.len() != kopf.len() {
            z.warnen(
                &mut uebersprungen,
                format!("{wo}: {} statt {} Felder", zeile.len(), kopf.len()),
            );
            continue;
        }
        let feld = |i: usize| Some(zeile[i].trim()).filter(|t| !t.is_empty());
        let (Some(r), Some(t)) = (feld(reihe), feld(zeitraum)) else {
            z.warnen(
                &mut uebersprungen,
                format!("{wo}: Reihe oder Zeitraum fehlt"),
            );
            continue;
        };
        let zahl = match feld(wert) {
            None => None,
            Some(w) => match w.parse::<f64>().ok().and_then(Number::from_f64) {
                Some(n) => Some(n),
                None => {
                    z.warnen(
                        &mut uebersprungen,
                        format!("{wo} ({r}, {t}): Wert ist keine Zahl"),
                    );
                    continue;
                }
            },
        };
        // Ohne Zehnerpotenz wäre ein Wert um Größenordnungen falsch lesbar.
        let exponent = feld(potenz).and_then(|p| p.parse::<i64>().ok());
        if zahl.is_some() && exponent.is_none() {
            z.warnen(
                &mut uebersprungen,
                format!("{wo} ({r}, {t}): Wert ohne lesbares UNIT_MULT"),
            );
            continue;
        }
        let schluessel = format!("{r}|{t}");
        if saetze.contains_key(&schluessel) {
            z.warnen(&mut uebersprungen, format!("{wo}: {schluessel} doppelt"));
            continue;
        }
        let inhalt = json!({
            "reihe": r,
            "zeitraum": t,
            "titel": feld(titel),
            "gebiet": feld(gebiet),
            "zahlungsart": feld(zahlungsart),
            "rolle": feld(rolle),
            "traeger": feld(traeger),
            "betrugsart": feld(betrugsart),
            "wert": zahl,
            "einheit": feld(einheit),
            "zehnerpotenz": exponent,
            "status": feld(status),
            "hinweis": feld(hinweis),
        });
        saetze.insert(
            schluessel.clone(),
            Satz {
                schluessel,
                quellzeit: None,
                inhalt,
            },
        );
    }
    z.abschliessen("EZB", uebersprungen);
    if saetze.is_empty() {
        return Err(format("EZB: keine Zeile mit Reihe und Zeitraum"));
    }
    z.saetze = saetze.into_values().collect();
    Ok(z)
}
