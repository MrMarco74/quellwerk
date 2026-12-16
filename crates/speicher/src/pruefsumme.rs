//! Prüfsumme des normalisierten Inhalts.
//!
//! Normalisiert heißt: kompaktes JSON, Objektschlüssel sortiert (rekursiv). Damit
//! erzeugt dieselbe Information in anderer Schlüsselreihenfolge keinen neuen Satz.
//! Flüchtige Felder (Abrufzeit o. Ä.) gehören nicht in den Inhalt; das ist Aufgabe
//! des Parsers.

use serde_json::Value;
use sha2::{Digest, Sha256};

/// sha256 über die normalisierte Form von `inhalt`.
pub fn pruefsumme(inhalt: &Value) -> [u8; 32] {
    let mut puffer = Vec::new();
    normalisiert_schreiben(inhalt, &mut puffer);
    Sha256::digest(&puffer).into()
}

fn normalisiert_schreiben(wert: &Value, aus: &mut Vec<u8>) {
    match wert {
        Value::Object(map) => {
            let mut eintraege: Vec<_> = map.iter().collect();
            eintraege.sort_unstable_by(|a, b| a.0.cmp(b.0));
            aus.push(b'{');
            for (i, (k, v)) in eintraege.into_iter().enumerate() {
                if i > 0 {
                    aus.push(b',');
                }
                // Serialisieren eines Strings kann nicht fehlschlagen.
                aus.extend_from_slice(&serde_json::to_vec(k).unwrap_or_default());
                aus.push(b':');
                normalisiert_schreiben(v, aus);
            }
            aus.push(b'}');
        }
        Value::Array(liste) => {
            aus.push(b'[');
            for (i, v) in liste.iter().enumerate() {
                if i > 0 {
                    aus.push(b',');
                }
                normalisiert_schreiben(v, aus);
            }
            aus.push(b']');
        }
        andere => aus.extend_from_slice(&serde_json::to_vec(andere).unwrap_or_default()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn schluesselreihenfolge_egal() {
        let a = json!({"b": 1, "a": {"y": [1, 2], "x": "z"}});
        let b = json!({"a": {"x": "z", "y": [1, 2]}, "b": 1});
        assert_eq!(pruefsumme(&a), pruefsumme(&b));
    }

    #[test]
    fn inhalt_zaehlt() {
        assert_ne!(
            pruefsumme(&json!({"epss": 0.1})),
            pruefsumme(&json!({"epss": 0.2}))
        );
        // Reihenfolge in Listen ist Inhalt.
        assert_ne!(pruefsumme(&json!([1, 2])), pruefsumme(&json!([2, 1])));
    }

    #[test]
    fn normalform_ist_kompakt_und_sortiert() {
        let mut aus = Vec::new();
        normalisiert_schreiben(&json!({"b": [true, null], "a": "ä\""}), &mut aus);
        assert_eq!(
            String::from_utf8(aus).unwrap(),
            r#"{"a":"ä\"","b":[true,null]}"#
        );
    }
}
