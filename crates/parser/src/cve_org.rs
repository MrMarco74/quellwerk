//! CVE.org: ein CVE-Datensatz im Format CVE JSON 5 (`/api/cve/<CVE-ID>`).
//!
//! Schlüssel `cveMetadata.cveId`, Quellzeit `cveMetadata.datePublished`. Ein
//! zurückgezogener Datensatz (`state` REJECTED) hat oft kein `datePublished`
//! und wird ohne Quellzeit übernommen.

use serde_json::Value;

use crate::{Ergebnis, Satz, cve_id_gueltig, format, json, text, zeit};

/// Zerlegt einen Einzeldatensatz.
pub fn zerlegen(bytes: &[u8]) -> Ergebnis<Vec<Satz>> {
    let wurzel = json(bytes)?;
    Ok(vec![satz(&wurzel)?])
}

/// Ein CVE-Datensatz als Satz.
pub fn satz(datensatz: &Value) -> Ergebnis<Satz> {
    if datensatz.get("dataType").and_then(Value::as_str) != Some("CVE_RECORD") {
        return Err(format("CVE.org: 'dataType' ist nicht CVE_RECORD"));
    }
    let meta = datensatz
        .get("cveMetadata")
        .ok_or_else(|| format("CVE.org: 'cveMetadata' fehlt"))?;
    let cve = text(meta, "cveId", "CVE.org cveMetadata")?;
    if !cve_id_gueltig(cve) {
        return Err(format(format!("CVE.org: ungültige CVE-ID '{cve}'")));
    }
    let state = text(meta, "state", "CVE.org cveMetadata")?;
    let quellzeit = match meta.get("datePublished").and_then(Value::as_str) {
        Some(t) => Some(zeit::zeitpunkt(t)?),
        None if state == "REJECTED" => None,
        None => return Err(format(format!("CVE.org {cve}: 'datePublished' fehlt"))),
    };
    Ok(Satz {
        schluessel: cve.to_owned(),
        quellzeit,
        inhalt: datensatz.clone(),
    })
}
