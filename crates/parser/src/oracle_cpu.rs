//! Oracle Critical Patch Updates (CPU, vierteljährlich), Critical Security
//! Patch Updates (CSPU, monatlich) und Security Alerts.
//!
//! Liste: RSS `https://www.oracle.com/ocom/groups/public/@otn/documents/webcontent/rss-otn-sec.xml`
//! (geprüft 20.12.2026: 132 Einträge zurück bis 2005, je Eintrag nur `title`,
//! `link`, `pubDate`, `guid`). Seit April 2022 gibt es je CPU/CSPU ein
//! CSAF-Dokument unter `https://www.oracle.com/docs/tech/security-alerts/<name>csaf.json`
//! (Weiterleitung nach `/a/tech/docs/…`, etwa 2 MB mit rund 950
//! Schwachstellen); `<name>` ist die `guid` klein geschrieben (`CPUOct2026` →
//! `cpuoct2026`). Eine `provider-metadata.json` hat Oracle nicht, der
//! generische CSAF-Abruf findet die Dokumente also nicht. Security Alerts
//! haben kein CSAF (404), ihre CVE steht im Titel.
//!
//! Der Dateiname kommt bewusst aus der `guid`, nicht aus `link`: der Eintrag
//! "December 2026" zeigt im Feed auf die Seite vom November.
//!
//! Wer einen Satz liefert, hängt nur am Eintrag selbst:
//! - CPU/CSPU ab April 2022 ([`csaf_name`]): nur das CSAF-Dokument
//!   ([`csaf_zerlegen`]); Schlüssel = Name (`cpuoct2026`).
//! - alle anderen (Security Alerts, ältere CPUs): ein Satz aus dem Feed
//!   ([`feed_zerlegen`]); Schlüssel bei älteren CPUs die `guid` klein
//!   (`cpujan2013`), sonst der Dateiname der Seite ohne `.html`
//!   (`alert-cve-2025-61882`), sonst die `guid`.
//!
//! Inhalt: `id`, `titel`, `link`, `veroeffentlicht`, `art` (`cpu`, `cspu`,
//! `alert`, `sonstige`), `cves`; aus dem CSAF zusätzlich `aktualisiert`,
//! `version`, `cvss` (höchster Basiswert), `schweregrad`, `produkte`,
//! `schwachstellen` (je CVE höchster Wert und Vektor), `csaf`.

use std::collections::{BTreeMap, BTreeSet};

use serde_json::{Map, Value, json};
use time::OffsetDateTime;

use crate::hersteller_feed::{
    csaf_kopf, csaf_produkte, csaf_schwachstellen, eintraege, element, rfc2822, rfc3339,
    schweregrad, utf8,
};
use crate::{Ergebnis, Satz, Zerlegung, cves_im_text, format, json as json_lesen};

/// Verzeichnis der CSAF-Dokumente.
pub const CSAF_BASIS: &str = "https://www.oracle.com/docs/tech/security-alerts/";
/// Seiten der Advisories.
pub const SEITE: &str = "https://www.oracle.com/security-alerts/";
/// Erstes CPU mit CSAF-Dokument (Jahr, Monat).
pub const CSAF_AB: (u16, u8) = (2022, 4);

const MONATE: [&str; 12] = [
    "jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec",
];

/// Zerlegt eine CPU/CSPU-Kennung (`CPUOct2026`, `cspudec2026`) in Art, Jahr
/// und Monat.
fn cpu_kennung(guid: &str) -> Option<(&'static str, u16, u8)> {
    let g = guid.trim().to_ascii_lowercase();
    let (art, rest) = if let Some(r) = g.strip_prefix("cspu") {
        ("cspu", r)
    } else {
        ("cpu", g.strip_prefix("cpu")?)
    };
    if rest.len() != 7 || !rest.is_char_boundary(3) {
        return None;
    }
    let (mon, jahr) = rest.split_at(3);
    let monat = MONATE.iter().position(|m| *m == mon)? as u8 + 1;
    if !jahr.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    Some((art, jahr.parse().ok()?, monat))
}

/// Name des CSAF-Dokuments zu einer `guid` (klein geschrieben), wenn es eine
/// CPU/CSPU-Kennung ab [`CSAF_AB`] ist; sonst `None`.
pub fn csaf_name(guid: &str) -> Option<String> {
    let (art, jahr, monat) = cpu_kennung(guid)?;
    ((jahr, monat) >= CSAF_AB).then(|| format!("{art}{}{jahr}", MONATE[monat as usize - 1]))
}

/// Ein Eintrag des Feeds.
#[derive(Debug, Clone, PartialEq)]
pub struct Eintrag {
    pub guid: String,
    pub titel: String,
    pub link: String,
    pub veroeffentlicht: OffsetDateTime,
    /// Name des CSAF-Dokuments (siehe [`csaf_name`]).
    pub csaf: Option<String>,
}

impl Eintrag {
    /// Jahr der Erstveröffentlichung (für den Erstbestand nach Jahren).
    pub fn jahr(&self) -> i32 {
        self.veroeffentlicht.year()
    }
}

fn sauber(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 100
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// Schlüssel eines Feed-Satzes: bei CPU-Kennungen die `guid` klein, sonst
/// der Seitenname ohne `.html`, sonst die `guid`.
fn feed_schluessel(e: &Eintrag) -> Option<String> {
    // Ältere CPUs: die Kennung ist sauberer als der Seitenname
    // (`cpujan2013-1515902.html`).
    if cpu_kennung(&e.guid).is_some() {
        return Some(e.guid.trim().to_ascii_lowercase());
    }
    let name = e
        .link
        .trim()
        .split(['?', '#'])
        .next()
        .unwrap_or_default()
        .trim_end_matches('/')
        .rsplit('/')
        .next()
        .unwrap_or_default();
    let name = name
        .strip_suffix(".html")
        .or_else(|| name.strip_suffix(".htm"))
        .unwrap_or(name)
        .to_ascii_lowercase();
    if sauber(&name) {
        return Some(name);
    }
    let g = e.guid.trim().to_ascii_lowercase();
    sauber(&g).then_some(g)
}

fn art(e: &Eintrag) -> &'static str {
    if let Some((a, _, _)) = cpu_kennung(&e.guid) {
        a
    } else if e.guid.to_ascii_lowercase().starts_with("alert") || e.titel.contains("Security Alert")
    {
        "alert"
    } else {
        "sonstige"
    }
}

/// Liest den Feed; Einträge ohne lesbares `pubDate` werden mit Warnung
/// übersprungen. Kein brauchbarer Eintrag ist ein Fehler.
pub fn liste(bytes: &[u8]) -> Ergebnis<(Vec<Eintrag>, Vec<String>)> {
    let wo = "Oracle Security Alerts";
    let items = eintraege(utf8(bytes, wo)?, wo)?;
    let mut z = Zerlegung::default();
    let mut uebersprungen = 0;
    let mut aus = Vec::new();
    for (i, item) in items.iter().enumerate() {
        let guid = element(item, "guid").unwrap_or_default();
        let Some(veroeffentlicht) = element(item, "pubDate").and_then(|t| rfc2822(&t).ok()) else {
            z.warnen(
                &mut uebersprungen,
                format!("{wo} Eintrag {i} ('{guid}'): 'pubDate' fehlt oder ist unlesbar"),
            );
            continue;
        };
        aus.push(Eintrag {
            csaf: csaf_name(&guid),
            titel: element(item, "title")
                .map(|t| t.split_whitespace().collect::<Vec<_>>().join(" "))
                .unwrap_or_default(),
            link: element(item, "link").unwrap_or_default(),
            veroeffentlicht,
            guid,
        });
    }
    z.abschliessen(wo, uebersprungen);
    if aus.is_empty() {
        return Err(format(format!(
            "{wo}: kein brauchbarer Eintrag ({})",
            z.warnungen.join("; ")
        )));
    }
    Ok((aus, z.warnungen))
}

/// Sätze aus dem Feed für alle Einträge ohne CSAF-Dokument. Doppelte
/// Schlüssel werden mit Warnung übersprungen (der erste, also jüngste, gilt).
pub fn feed_zerlegen(bytes: &[u8]) -> Ergebnis<Zerlegung> {
    let wo = "Oracle Security Alerts";
    let (eintraege, warnungen) = liste(bytes)?;
    let mut z = Zerlegung {
        saetze: Vec::new(),
        warnungen,
    };
    let mut gesehen = BTreeSet::new();
    let mut uebersprungen = 0;
    for e in eintraege.iter().filter(|e| e.csaf.is_none()) {
        let Some(id) = feed_schluessel(e) else {
            z.warnen(
                &mut uebersprungen,
                format!("{wo} '{}': kein brauchbarer Schlüssel", e.guid),
            );
            continue;
        };
        if !gesehen.insert(id.clone()) {
            z.warnen(
                &mut uebersprungen,
                format!("{wo} '{id}': doppelt im Feed, übersprungen"),
            );
            continue;
        }
        let mut m = Map::new();
        m.insert("id".into(), Value::from(id.as_str()));
        m.insert("titel".into(), Value::from(e.titel.as_str()));
        m.insert("link".into(), Value::from(e.link.trim()));
        m.insert("guid".into(), Value::from(e.guid.as_str()));
        m.insert(
            "veroeffentlicht".into(),
            Value::from(rfc3339(e.veroeffentlicht)),
        );
        m.insert("art".into(), Value::from(art(e)));
        m.insert("cves".into(), json!(cves_im_text(&e.titel)));
        m.insert("produkte".into(), json!([]));
        m.insert("herkunft".into(), Value::from("feed"));
        z.saetze.push(Satz {
            schluessel: id,
            quellzeit: Some(e.veroeffentlicht),
            inhalt: Value::Object(m),
        });
    }
    z.abschliessen(wo, uebersprungen);
    Ok(z)
}

/// Ein Satz aus dem CSAF-Dokument `name` (siehe [`csaf_name`]). Das Dokument
/// muss sich als `<name>csaf` ausweisen, sonst ist es ein Fehler.
pub fn csaf_zerlegen(bytes: &[u8], name: &str, url: &str) -> Ergebnis<Zerlegung> {
    let wo = "Oracle CSAF";
    let doc = json_lesen(bytes)?;
    let k = csaf_kopf(&doc, wo)?;
    let erwartet = format!("{name}csaf");
    if !k.id.eq_ignore_ascii_case(&erwartet) || csaf_name(name).as_deref() != Some(name) {
        return Err(format(format!(
            "{wo}: Dokument nennt '{}', erwartet war '{erwartet}'",
            k.id
        )));
    }
    let mut je_cve: BTreeMap<String, (Option<f64>, Option<String>)> = BTreeMap::new();
    let mut hoechste: Option<(f64, Option<String>)> = None;
    for s in csaf_schwachstellen(&doc) {
        let wert = s.cvss.as_ref().map(|c| c.0);
        if let Some((w, _, g)) = &s.cvss
            && hoechste.as_ref().is_none_or(|h| *w > h.0)
        {
            hoechste = Some((*w, g.clone()));
        }
        if let Some(cve) = s.cve {
            let eintrag = je_cve.entry(cve).or_insert((None, None));
            if wert > eintrag.0 {
                *eintrag = (wert, s.cvss.and_then(|c| c.1));
            }
        }
    }
    let link = doc["document"]["references"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|r| r["url"].as_str())
        .find(|u| u.starts_with(SEITE) && u.ends_with(".html"))
        .map(str::to_owned)
        .unwrap_or_else(|| format!("{SEITE}{name}.html"));
    let (art, _, _) = cpu_kennung(name).expect("oben geprüft");
    let quellzeit = k.aktualisiert.or(k.veroeffentlicht);
    let mut m = Map::new();
    m.insert("id".into(), Value::from(name));
    m.insert("titel".into(), json!(k.titel));
    m.insert("link".into(), Value::from(link));
    m.insert("art".into(), Value::from(art));
    if let Some(t) = k.veroeffentlicht {
        m.insert("veroeffentlicht".into(), Value::from(rfc3339(t)));
    }
    if let Some(t) = quellzeit {
        m.insert("aktualisiert".into(), Value::from(rfc3339(t)));
    }
    if let Some(v) = k.version {
        m.insert("version".into(), Value::from(v));
    }
    if let Some((w, g)) = hoechste {
        m.insert("cvss".into(), json!(w));
        let g = g
            .map(|g| g.to_uppercase())
            .unwrap_or_else(|| schweregrad(w).to_owned());
        m.insert("schweregrad".into(), Value::from(g));
    }
    m.insert("cves".into(), json!(je_cve.keys().collect::<Vec<_>>()));
    m.insert("produkte".into(), json!(csaf_produkte(&doc)));
    m.insert(
        "schwachstellen".into(),
        Value::Array(
            je_cve
                .iter()
                .map(|(c, (w, v))| json!({"cve": c, "cvss": w, "cvss_vektor": v}))
                .collect(),
        ),
    );
    m.insert("csaf".into(), Value::from(url));
    m.insert("herkunft".into(), Value::from("csaf"));
    Ok(Zerlegung {
        saetze: vec![Satz {
            schluessel: name.to_owned(),
            quellzeit,
            inhalt: Value::Object(m),
        }],
        warnungen: Vec::new(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn csaf_namen() {
        for (guid, name) in [
            ("CPUOct2026", Some("cpuoct2026")),
            ("CSPUDec2026", Some("cspudec2026")),
            ("cpuapr2022", Some("cpuapr2022")),
            ("CPUJan2022", None),
            ("cpujan2013", None),
            ("JavaCPUJun2013", None),
            ("alertcve202635273", None),
            ("CPUOkt2026", None),
            ("CPUOct20x6", None),
            ("1263406073", None),
            ("", None),
        ] {
            assert_eq!(csaf_name(guid).as_deref(), name, "{guid}");
        }
    }

    #[test]
    fn schluessel_aus_link_sonst_guid() {
        let mut e = Eintrag {
            guid: "alertcve202561882".into(),
            titel: "Oracle Security Alert for CVE-2025-61882".into(),
            link: "https://www.oracle.com/security-alerts/alert-cve-2025-61882.html\n".into(),
            veroeffentlicht: OffsetDateTime::UNIX_EPOCH,
            csaf: None,
        };
        assert_eq!(feed_schluessel(&e).as_deref(), Some("alert-cve-2025-61882"));
        assert_eq!(art(&e), "alert");
        e.link = "https://www.oracle.com/x/{boese}/".into();
        assert_eq!(feed_schluessel(&e).as_deref(), Some("alertcve202561882"));
        e.guid = "{e97c2ccd-ff0f}".into();
        assert_eq!(feed_schluessel(&e), None);
    }
}
