//! MITRE ATT&CK als STIX-2.1-Bundle aus `mitre-attack/attack-stix-data`
//! (`<domäne>-attack/<domäne>-attack.json`, Domänen `enterprise`, `ics`,
//! `mobile`).
//!
//! Das Enterprise-Bundle ist groß (Dezember 2026: 55 MB, 26 699 Objekte, davon
//! 21 822 Beziehungen). Es wird darum nicht als `serde_json::Value` geladen,
//! sondern gestreamt: ein Besucher geht die Liste `objects` Element für
//! Element durch, liest je Objekt nur die benötigten Felder in eine kleine
//! Struktur und behält nur Techniken, Taktiken, Gruppen, Software,
//! Maßnahmen, Kampagnen, die Sammlung und die `revoked-by`-Beziehungen.
//!
//! Ein Satz je Objekt mit ATT&CK-Kennung (erste `external_references` mit
//! `source_name = mitre-attack`), Schlüssel = Kennung:
//! - `T1234`, `T1234.001` – Technik (`attack-pattern`),
//! - `TA0001` – Taktik (`x-mitre-tactic`),
//! - `G0001` – Gruppe (`intrusion-set`),
//! - `S0001` – Software (`malware`, `tool`),
//! - `M1036` – Maßnahme (`course-of-action`),
//! - `C0001` – Kampagne (`campaign`).
//!
//! Ältere, veraltete oder zurückgezogene Objekte aus ICS und Mobile nennen
//! ihre Kennung unter `mitre-ics-attack` bzw. `mitre-mobile-attack`; ihre
//! Nummern überschneiden sich mit Enterprise (ICS `S0017` EKANS gegen
//! Enterprise `S0017` BISCUIT). Sie erhalten darum den Vorsatz `ics:` bzw.
//! `mobile:` (`ics:S0017`, `mobile:T1425`).
//!
//! Die Kennung muss zum Typ passen: alte Maßnahmen-Objekte tragen die
//! Kennung ihrer Technik (`T1174` als `course-of-action`, 224 Stück, alle
//! veraltet) und werden übergangen, sonst gäbe es doppelte Schlüssel. Bleibt
//! eine Kennung doppelt, gilt das nicht zurückgezogene, nicht veraltete,
//! zuletzt geänderte Objekt (mit Warnung).
//!
//! Inhalt (alle Typen): `id`, `typ` (`technik`, `taktik`, `gruppe`,
//! `software`, `massnahme`, `kampagne`), `stix_id`, `name`, `beschreibung`
//! (erster Absatz ohne `(Citation: …)`, höchstens [`MAX_BESCHREIBUNG`]
//! Zeichen), `domaenen`, `version` (`x_mitre_version`), `url`, `deprecated`,
//! `revoked`, `ersetzt_durch` (Kennung laut `revoked-by`, sonst `null`),
//! `erstellt`, `geaendert` (zugleich Quellzeit). Dazu je Typ:
//! - Technik: `taktiken` (`[{id, name, kurzname}]` aus `kill_chain_phases`,
//!   aufgelöst über die Taktiken desselben Bundles), `plattformen`,
//!   `subtechnik`, `eltern` (`T1234` bei `T1234.001`),
//! - Taktik: `kurzname` (`x_mitre_shortname`),
//! - Gruppe und Kampagne: `aliase`,
//! - Software: `art` (`malware`/`tool`), `aliase` (`x_mitre_aliases`),
//!   `plattformen`.
//!
//! Gruppen, Software und Kampagnen stehen oft in mehreren Bundles; der Inhalt
//! hängt nur vom Objekt ab (nicht von der Domäne des Bundles), damit
//! wechselnde Abrufe keine neuen Fassungen erzeugen. Dazu der Satz
//! `_sammlung:<Name>` (etwa `_sammlung:Enterprise ATT&CK`) mit Version und
//! Änderungszeit der Sammlung.

use std::collections::HashMap;
use std::fmt;

use serde::Deserialize;
use serde::de::{DeserializeSeed, Deserializer, IgnoredAny, MapAccess, SeqAccess, Visitor};
use serde_json::{Value, json};

use crate::{Ergebnis, ParseFehler, Satz, Zerlegung, format, zeit};

/// Höchstlänge der Kurzbeschreibung in Zeichen.
pub const MAX_BESCHREIBUNG: usize = 600;

/// Bekannte Domänen (Teil des Pfads im Repository).
pub const DOMAENEN: [&str; 3] = ["enterprise", "ics", "mobile"];

#[derive(Deserialize, Default)]
struct Verweis {
    source_name: Option<String>,
    external_id: Option<String>,
    url: Option<String>,
}

#[derive(Deserialize)]
struct Phase {
    kill_chain_name: Option<String>,
    phase_name: Option<String>,
}

#[derive(Deserialize)]
struct Objekt {
    #[serde(rename = "type")]
    typ: String,
    id: String,
    name: Option<String>,
    description: Option<String>,
    external_references: Option<Vec<Verweis>>,
    kill_chain_phases: Option<Vec<Phase>>,
    x_mitre_platforms: Option<Vec<String>>,
    x_mitre_domains: Option<Vec<String>>,
    x_mitre_version: Option<String>,
    x_mitre_deprecated: Option<bool>,
    revoked: Option<bool>,
    x_mitre_is_subtechnique: Option<bool>,
    x_mitre_shortname: Option<String>,
    aliases: Option<Vec<String>>,
    x_mitre_aliases: Option<Vec<String>>,
    created: Option<String>,
    modified: Option<String>,
    relationship_type: Option<String>,
    source_ref: Option<String>,
    target_ref: Option<String>,
}

/// Typen mit eigener Kennung: (STIX-Typ, Typ im Satz, Präfix).
const TYPEN: [(&str, &str, &str); 7] = [
    ("attack-pattern", "technik", "T"),
    ("x-mitre-tactic", "taktik", "TA"),
    ("intrusion-set", "gruppe", "G"),
    ("malware", "software", "S"),
    ("tool", "software", "S"),
    ("course-of-action", "massnahme", "M"),
    ("campaign", "kampagne", "C"),
];

/// Prüft eine ATT&CK-Kennung gegen das Präfix: Präfix, vier Ziffern, bei
/// Techniken optional `.` und drei Ziffern.
pub fn kennung_passt(kennung: &str, praefix: &str) -> bool {
    let Some(rest) = kennung.strip_prefix(praefix) else {
        return false;
    };
    let (haupt, unter) = match rest.split_once('.') {
        Some((h, u)) if praefix == "T" => (h, Some(u)),
        Some(_) => return false,
        None => (rest, None),
    };
    let ziffern = |s: &str, n: usize| s.len() == n && s.bytes().all(|b| b.is_ascii_digit());
    ziffern(haupt, 4) && unter.is_none_or(|u| ziffern(u, 3))
}

/// Vorsatz der Kennung je `source_name`: leer für `mitre-attack`, `ics:` und
/// `mobile:` für die alten, domäneneigenen Quellnamen (nur veraltete oder
/// zurückgezogene Objekte; ihre Nummern überschneiden sich mit Enterprise,
/// etwa ICS `S0017` EKANS und Enterprise `S0017` BISCUIT). Andere Quellnamen
/// (Literatur) tragen keine Kennung.
fn quellpraefix(source_name: &str) -> Option<&'static str> {
    match source_name {
        "mitre-attack" => Some(""),
        "mitre-ics-attack" => Some("ics:"),
        "mitre-mobile-attack" => Some("mobile:"),
        _ => None,
    }
}

/// Kill-Chain-Name einer Domäne (`enterprise-attack` → `mitre-attack`).
fn kette(domaene: &str) -> Option<&'static str> {
    match domaene {
        "enterprise-attack" => Some("mitre-attack"),
        "ics-attack" => Some("mitre-ics-attack"),
        "mobile-attack" => Some("mitre-mobile-attack"),
        _ => None,
    }
}

/// Erster Absatz ohne Zitatmarken, Leerraum zusammengefasst, gekürzt.
pub fn kurzbeschreibung(text: &str) -> String {
    let absatz = text
        .split("\n\n")
        .find(|a| !a.trim().is_empty())
        .unwrap_or("");
    let mut ohne = String::with_capacity(absatz.len());
    let mut rest = absatz;
    while let Some(pos) = rest.find("(Citation:") {
        ohne.push_str(&rest[..pos]);
        match rest[pos..].find(')') {
            Some(e) => rest = &rest[pos + e + 1..],
            None => rest = "",
        }
    }
    ohne.push_str(rest);
    let t = ohne.split_whitespace().collect::<Vec<_>>().join(" ");
    let t = t.replace(" .", ".").replace(" ,", ",");
    if t.chars().count() <= MAX_BESCHREIBUNG {
        return t;
    }
    let mut s: String = t.chars().take(MAX_BESCHREIBUNG - 1).collect();
    s.truncate(s.trim_end().len());
    s.push('…');
    s
}

/// Behaltenes Objekt mit Kennung.
struct Kandidat {
    kennung: String,
    typ: &'static str,
    stix: Objekt,
    url: Option<String>,
}

#[derive(Default)]
struct Sammler {
    kandidaten: Vec<Kandidat>,
    /// (Kill-Chain, Kurzname) → (Kennung, Name) der Taktiken.
    taktiken: HashMap<(String, String), (String, String)>,
    /// STIX-ID → Kennung (alle behaltenen Objekte).
    kennungen: HashMap<String, String>,
    /// zurückgezogen (STIX-ID) → Ersatz (STIX-ID).
    ersetzt: HashMap<String, String>,
    sammlung: Option<Objekt>,
    objekte: usize,
    uebergangen: usize,
}

impl Sammler {
    fn aufnehmen(&mut self, o: Objekt) {
        self.objekte += 1;
        if o.typ == "relationship" {
            if o.relationship_type.as_deref() == Some("revoked-by")
                && let (Some(q), Some(z)) = (o.source_ref, o.target_ref)
            {
                self.ersetzt.insert(q, z);
            }
            return;
        }
        if o.typ == "x-mitre-collection" {
            self.sammlung = Some(o);
            return;
        }
        let Some(&(_, typ, praefix)) = TYPEN.iter().find(|(t, _, _)| *t == o.typ) else {
            return;
        };
        let verweis = o
            .external_references
            .as_deref()
            .unwrap_or_default()
            .iter()
            .find_map(|v| Some((v, quellpraefix(v.source_name.as_deref()?)?)));
        let Some((verweis, vorsatz)) = verweis else {
            self.uebergangen += 1;
            return;
        };
        let Some(roh) = verweis.external_id.as_deref() else {
            self.uebergangen += 1;
            return;
        };
        if !kennung_passt(roh, praefix) {
            self.uebergangen += 1;
            return;
        }
        let kennung = format!("{vorsatz}{roh}");
        let verweis = Some(verweis);
        let url = verweis.and_then(|v| v.url.clone());
        if typ == "taktik"
            && let (Some(kurz), Some(name)) = (&o.x_mitre_shortname, &o.name)
        {
            for d in o.x_mitre_domains.as_deref().unwrap_or_default() {
                if let Some(k) = kette(d) {
                    self.taktiken.insert(
                        (k.to_owned(), kurz.clone()),
                        (kennung.clone(), name.clone()),
                    );
                }
            }
        }
        self.kennungen.insert(o.id.clone(), kennung.clone());
        self.kandidaten.push(Kandidat {
            kennung,
            typ,
            stix: o,
            url,
        });
    }
}

struct ObjekteSeed<'a>(&'a mut Sammler);

impl<'de> DeserializeSeed<'de> for ObjekteSeed<'_> {
    type Value = ();
    fn deserialize<D: Deserializer<'de>>(self, d: D) -> Result<(), D::Error> {
        d.deserialize_seq(self)
    }
}

impl<'de> Visitor<'de> for ObjekteSeed<'_> {
    type Value = ();
    fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str("Liste von STIX-Objekten")
    }
    fn visit_seq<A: SeqAccess<'de>>(self, mut s: A) -> Result<(), A::Error> {
        while let Some(o) = s.next_element::<Objekt>()? {
            self.0.aufnehmen(o);
        }
        Ok(())
    }
}

struct BundleSeed<'a>(&'a mut Sammler);

impl<'de> DeserializeSeed<'de> for BundleSeed<'_> {
    type Value = (bool, Option<String>);
    fn deserialize<D: Deserializer<'de>>(self, d: D) -> Result<Self::Value, D::Error> {
        d.deserialize_map(self)
    }
}

impl<'de> Visitor<'de> for BundleSeed<'_> {
    /// (Liste `objects` gefunden, `type` des Bundles)
    type Value = (bool, Option<String>);
    fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str("STIX-Bundle (Objekt)")
    }
    fn visit_map<A: MapAccess<'de>>(self, mut m: A) -> Result<Self::Value, A::Error> {
        let mut objekte = false;
        let mut typ = None;
        while let Some(k) = m.next_key::<String>()? {
            match k.as_str() {
                "objects" => {
                    m.next_value_seed(ObjekteSeed(&mut *self.0))?;
                    objekte = true;
                }
                "type" => typ = Some(m.next_value::<String>()?),
                _ => {
                    m.next_value::<IgnoredAny>()?;
                }
            }
        }
        Ok((objekte, typ))
    }
}

/// Zerlegt ein ATT&CK-Bundle.
pub fn zerlegen(bytes: &[u8]) -> Ergebnis<Zerlegung> {
    let mut sammler = Sammler::default();
    let mut d = serde_json::Deserializer::from_slice(bytes);
    let (objekte, typ) = BundleSeed(&mut sammler)
        .deserialize(&mut d)
        .map_err(|e| ParseFehler::Json(e.to_string()))?;
    d.end().map_err(|e| ParseFehler::Json(e.to_string()))?;
    if typ.as_deref() != Some("bundle") || !objekte {
        return Err(format("ATT&CK: kein STIX-Bundle mit 'objects'"));
    }

    let mut z = Zerlegung::default();
    let mut uebersprungen = 0usize;
    // Doppelte Kennungen: das beste Objekt gewinnt.
    let mut beste: HashMap<String, usize> = HashMap::new();
    let rang = |k: &Kandidat| {
        (
            !k.stix.revoked.unwrap_or(false),
            !k.stix.x_mitre_deprecated.unwrap_or(false),
            k.stix.modified.clone(),
        )
    };
    for (i, k) in sammler.kandidaten.iter().enumerate() {
        match beste.get(&k.kennung) {
            None => {
                beste.insert(k.kennung.clone(), i);
            }
            Some(&j) => {
                z.warnen(
                    &mut uebersprungen,
                    format!("ATT&CK: {} doppelt, ein Objekt übergangen", k.kennung),
                );
                if rang(k) > rang(&sammler.kandidaten[j]) {
                    beste.insert(k.kennung.clone(), i);
                }
            }
        }
    }
    let mut indizes: Vec<usize> = beste.into_values().collect();
    indizes.sort_unstable();

    for i in indizes {
        let k = &sammler.kandidaten[i];
        z.saetze.push(satz(k, &sammler, &mut z.warnungen));
    }
    if z.saetze.is_empty() {
        return Err(format(format!(
            "ATT&CK: kein Objekt mit Kennung unter {} Objekten",
            sammler.objekte
        )));
    }
    z.saetze.sort_by(|a, b| a.schluessel.cmp(&b.schluessel));
    if let Some(s) = &sammler.sammlung
        && let Some(name) = &s.name
    {
        z.saetze.insert(
            0,
            Satz {
                schluessel: format!("_sammlung:{name}"),
                quellzeit: s.modified.as_deref().and_then(|m| zeit::zeitpunkt(m).ok()),
                inhalt: json!({
                    "name": name,
                    "version": s.x_mitre_version,
                    "stix_id": s.id,
                    "geaendert": s.modified,
                    "beschreibung": s.description.as_deref().map(kurzbeschreibung),
                }),
            },
        );
    }
    z.abschliessen("ATT&CK", uebersprungen);
    Ok(z)
}

fn satz(k: &Kandidat, s: &Sammler, warnungen: &mut Vec<String>) -> Satz {
    let o = &k.stix;
    let liste = |v: &Option<Vec<String>>| v.clone().unwrap_or_default();
    let mut inhalt = json!({
        "id": k.kennung,
        "typ": k.typ,
        "stix_id": o.id,
        "name": o.name,
        "beschreibung": o.description.as_deref().map(kurzbeschreibung),
        "domaenen": liste(&o.x_mitre_domains),
        "version": o.x_mitre_version,
        "url": k.url,
        "deprecated": o.x_mitre_deprecated.unwrap_or(false),
        "revoked": o.revoked.unwrap_or(false),
        "ersetzt_durch": s.ersetzt.get(&o.id).and_then(|z| s.kennungen.get(z)),
        "erstellt": o.created,
        "geaendert": o.modified,
    });
    match k.typ {
        "technik" => {
            let mut taktiken = Vec::new();
            for p in o.kill_chain_phases.as_deref().unwrap_or_default() {
                let (Some(kette), Some(kurz)) = (&p.kill_chain_name, &p.phase_name) else {
                    continue;
                };
                match s.taktiken.get(&(kette.clone(), kurz.clone())) {
                    Some((id, name)) => {
                        taktiken.push(json!({ "id": id, "name": name, "kurzname": kurz }));
                    }
                    None => {
                        if warnungen.len() < crate::MAX_WARNUNGEN {
                            warnungen.push(format!(
                                "ATT&CK: {}: Taktik {kette}/{kurz} nicht im Bundle",
                                k.kennung
                            ));
                        }
                        taktiken.push(json!({ "id": null, "name": null, "kurzname": kurz }));
                    }
                }
            }
            inhalt["taktiken"] = Value::Array(taktiken);
            inhalt["plattformen"] = json!(liste(&o.x_mitre_platforms));
            inhalt["subtechnik"] = json!(o.x_mitre_is_subtechnique.unwrap_or(false));
            inhalt["eltern"] = json!(k.kennung.rsplit_once('.').map(|(h, _)| h));
        }
        "taktik" => inhalt["kurzname"] = json!(o.x_mitre_shortname),
        "gruppe" | "kampagne" => inhalt["aliase"] = json!(liste(&o.aliases)),
        "software" => {
            inhalt["art"] = json!(o.typ);
            inhalt["aliase"] = json!(liste(&o.x_mitre_aliases));
            inhalt["plattformen"] = json!(liste(&o.x_mitre_platforms));
        }
        _ => {}
    }
    Satz {
        schluessel: k.kennung.clone(),
        quellzeit: o.modified.as_deref().and_then(|m| zeit::zeitpunkt(m).ok()),
        inhalt,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kennungen() {
        for (k, p, ok) in [
            ("T1059", "T", true),
            ("T1059.001", "T", true),
            ("T1059.01", "T", false),
            ("TA0001", "TA", true),
            ("TA0001", "T", false),
            ("G0016", "G", true),
            ("G0016.001", "G", false),
            ("S0002", "S", true),
            ("M1036", "M", true),
            ("T1174", "M", false),
            ("C0024", "C", true),
            ("C024", "C", false),
        ] {
            assert_eq!(kennung_passt(k, p), ok, "{k} {p}");
        }
    }

    #[test]
    fn kurzbeschreibung_ohne_zitate() {
        assert_eq!(
            kurzbeschreibung(
                "Adversaries may abuse X.(Citation: A B) Also Y (Citation: C).\n\nZweiter Absatz."
            ),
            "Adversaries may abuse X. Also Y."
        );
        let lang = "a ".repeat(400);
        let k = kurzbeschreibung(&lang);
        assert_eq!(k.chars().count(), MAX_BESCHREIBUNG);
        assert!(k.ends_with('…'));
    }
}
