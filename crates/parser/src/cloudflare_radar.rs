//! Cloudflare Radar (`/client/v4/radar/attacks/...`): eine Antwort je
//! Abfrage (fester Parametersatz). `success` muss `true` sein, der Satz ist
//! `result` unter dem Schlüssel des Parametersatzes.

use serde_json::Value;
use time::OffsetDateTime;

use crate::{Ergebnis, Satz, format, json};

/// Zerlegt eine Antwort; `schluessel` benennt die Abfrage, `quellzeit` ist
/// das Ende ihres Zeitfensters.
pub fn zerlegen(
    bytes: &[u8],
    schluessel: &str,
    quellzeit: Option<OffsetDateTime>,
) -> Ergebnis<Satz> {
    let wurzel = json(bytes)?;
    if wurzel.get("success").and_then(Value::as_bool) != Some(true) {
        let fehler = wurzel
            .get("errors")
            .map(Value::to_string)
            .unwrap_or_default();
        return Err(format(format!(
            "Cloudflare Radar: success ist nicht true {}",
            fehler.chars().take(300).collect::<String>()
        )));
    }
    let result = wurzel
        .get("result")
        .filter(|r| r.is_object())
        .ok_or_else(|| format("Cloudflare Radar: 'result' fehlt oder ist kein Objekt"))?;
    Ok(Satz {
        schluessel: schluessel.to_owned(),
        quellzeit,
        inhalt: result.clone(),
    })
}
