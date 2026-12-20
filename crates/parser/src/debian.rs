//! Debian Security Tracker: Gesamtdatei `/tracker/data/json`.
//!
//! Aufbau: ein JSON-Objekt Quellpaket → Kennung → Eintrag mit `description`,
//! `scope`, `debianbug` (alle optional) und `releases` (Release → `status`,
//! `urgency`, `fixed_version`, `repositories`, `nodsa`, `nodsa_reason`,
//! `next_point_update`). Dieselbe CVE steht bei jedem betroffenen Quellpaket.
//!
//! `repositories` (aktuelle Paketversion je Suite) wird nicht übernommen und gar
//! nicht erst eingelesen (serde überspringt unbekannte Felder): Es ist eine
//! Eigenschaft des Pakets, nicht der CVE, steht bei jeder CVE des Pakets erneut
//! und ändert sich bei jedem Upload (ein `linux`-Upload ergäbe ~24 000 neue
//! Satzversionen).
//!
//! Ein Satz je Kennung, Schlüssel = Kennung: CVE-IDs und die Tracker-eigenen
//! `TEMP-<Bugnummer>-<Prüfwert>` (Probleme ohne CVE, gut 1 %). TEMP-Einträge
//! bleiben, weil sie echte Behebungsstände tragen; wer nur CVEs will, filtert
//! auf das Präfix. Andere Kennungen werden übersprungen und als Warnung genannt.
//!
//! Inhalt je Kennung: `description` und `scope` (beim ersten Quellpaket, das sie
//! nennt; in der echten Datei stimmen sie über alle Pakete überein) und
//! `pakete`: Quellpaket → `{debianbug?, releases}` mit den Release-Angaben
//! unverändert (Namen wie im Tracker, fehlende Felder fehlen auch hier).
//! Unbekannte Felder fallen weg, die Rohdatei behält sie. Die Datei hat keine
//! Zeitangaben, die Sätze also keine Quellzeit.
//!
//! Speicher: die Datei (gut 100 MB, gzip knapp 18 MB) wird gestreamt und Paket
//! für Paket typisiert gelesen, nie als ganzes `Value`. Trotzdem brauchen die
//! Sätze aller ~75 000 Kennungen als `Value` gut 750 MB (viele kleine Maps).
//! Darum zerlegt ein Aufruf nur einen **Teil** der Kennungen: [`teil_von`]
//! ordnet jede Kennung fest einem von `teile` Teilen zu (FNV-1a, unabhängig von
//! Bau und Lauf), Einträge anderer Teile werden schon beim Lesen verworfen.
//!
//! Eingabe gzip-komprimiert (Kennung `1f 8b`) oder ungepackt.

use std::collections::BTreeMap;
use std::fmt;
use std::io::{BufReader, Read};

use serde::Deserialize;
use serde::de::{self, DeserializeSeed, Deserializer, IgnoredAny, MapAccess, Visitor};
use serde_json::{Map, Value};

use crate::{Ergebnis, ParseFehler, Satz, Zerlegung, cve_id_gueltig, format};

/// Obergrenze der entpackten Größe (Schutz vor gzip-Bomben). Die echte Datei
/// hat entpackt gut 100 MB.
pub const MAX_ENTPACKT: u64 = 1024 * 1024 * 1024;

/// Höchstzahl der Teile.
pub const MAX_TEILE: u32 = 64;

/// Teil (0-basiert, `< teile`) einer Kennung: FNV-1a (32 Bit) modulo `teile`.
pub fn teil_von(kennung: &str, teile: u32) -> u32 {
    let mut h: u32 = 0x811c_9dc5;
    for b in kennung.bytes() {
        h ^= u32::from(b);
        h = h.wrapping_mul(0x0100_0193);
    }
    h % teile.max(1)
}

#[derive(Deserialize)]
struct Eintrag {
    #[serde(default)]
    description: Option<String>,
    #[serde(default)]
    scope: Option<String>,
    #[serde(default)]
    debianbug: Option<u64>,
    releases: BTreeMap<String, Release>,
}

#[derive(Deserialize)]
struct Release {
    status: String,
    #[serde(default)]
    urgency: Option<String>,
    #[serde(default)]
    fixed_version: Option<String>,
    #[serde(default)]
    nodsa: Option<String>,
    #[serde(default)]
    nodsa_reason: Option<String>,
    /// In der echten Datei ein Wahrheitswert.
    #[serde(default)]
    next_point_update: Option<bool>,
}

impl Release {
    fn wert(self) -> Value {
        let mut m = Map::new();
        m.insert("status".into(), self.status.into());
        let mut text = |feld: &str, w: Option<String>| {
            if let Some(w) = w {
                m.insert(feld.into(), w.into());
            }
        };
        text("urgency", self.urgency);
        text("fixed_version", self.fixed_version);
        text("nodsa", self.nodsa);
        text("nodsa_reason", self.nodsa_reason);
        if let Some(n) = self.next_point_update {
            m.insert("next_point_update".into(), n.into());
        }
        m.into()
    }
}

/// Sammelt die Pakete je Kennung.
#[derive(Default)]
struct Kennung {
    description: Option<String>,
    scope: Option<String>,
    pakete: Map<String, Value>,
}

/// Prüft eine Tracker-Kennung ohne CVE: `TEMP-` und dann nur Ziffern,
/// Großbuchstaben, Bindestriche (höchstens 64 Zeichen).
pub fn temp_kennung_gueltig(id: &str) -> bool {
    id.len() <= 64
        && id.strip_prefix("TEMP-").is_some_and(|r| {
            !r.is_empty()
                && r.bytes()
                    .all(|b| b.is_ascii_digit() || b.is_ascii_uppercase() || b == b'-')
        })
}

struct Sammlung {
    /// 0-basierter Teil und Anzahl der Teile.
    teil: u32,
    teile: u32,
    kennungen: BTreeMap<String, Kennung>,
    pakete: usize,
    uebersprungen: usize,
    z: Zerlegung,
}

impl Sammlung {
    /// Gehört die Kennung zu diesem Teil? Unbrauchbare Kennungen dieses Teils
    /// werden als Warnung genannt.
    fn nehmen(&mut self, paket: &str, id: &str) -> bool {
        if teil_von(id, self.teile) != self.teil {
            return false;
        }
        if !cve_id_gueltig(id) && !temp_kennung_gueltig(id) {
            self.z.warnen(
                &mut self.uebersprungen,
                format!("Debian {paket}: unbekannte Kennung '{id}'"),
            );
            return false;
        }
        true
    }

    fn eintrag(&mut self, paket: &str, id: String, e: Eintrag) {
        let k = self.kennungen.entry(id).or_default();
        if k.description.is_none() {
            k.description = e.description;
        }
        if k.scope.is_none() {
            k.scope = e.scope;
        }
        let releases: Map<String, Value> =
            e.releases.into_iter().map(|(r, w)| (r, w.wert())).collect();
        let mut p = Map::new();
        if let Some(bug) = e.debianbug {
            p.insert("debianbug".into(), bug.into());
        }
        p.insert("releases".into(), releases.into());
        k.pakete.insert(paket.to_owned(), p.into());
    }
}

/// Oberste Ebene: Quellpaket → Einträge.
struct Wurzel<'s>(&'s mut Sammlung);

impl<'de> Visitor<'de> for Wurzel<'_> {
    type Value = ();

    fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str("ein Objekt Quellpaket → Kennung → Eintrag")
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<(), A::Error> {
        while let Some(paket) = map.next_key::<String>()? {
            self.0.pakete += 1;
            map.next_value_seed(Paket {
                name: &paket,
                s: self.0,
            })?;
        }
        Ok(())
    }
}

/// Einträge eines Quellpakets; Kennungen anderer Teile werden nur überlesen,
/// so liegt nie ein ganzes Paket (`linux`: ~24 000 Einträge) typisiert vor.
struct Paket<'p, 's> {
    name: &'p str,
    s: &'s mut Sammlung,
}

impl<'de> DeserializeSeed<'de> for Paket<'_, '_> {
    type Value = ();

    fn deserialize<D: Deserializer<'de>>(self, d: D) -> Result<(), D::Error> {
        d.deserialize_map(self)
    }
}

impl<'de> Visitor<'de> for Paket<'_, '_> {
    type Value = ();

    fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str("ein Objekt Kennung → Eintrag")
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<(), A::Error> {
        while let Some(id) = map.next_key::<String>()? {
            if self.s.nehmen(self.name, &id) {
                let e: Eintrag = map.next_value().map_err(|e| {
                    de::Error::custom(format_args!("Debian {} {id}: {e}", self.name))
                })?;
                self.s.eintrag(self.name, id, e);
            } else {
                map.next_value::<IgnoredAny>()?;
            }
        }
        Ok(())
    }
}

/// Liest höchstens [`MAX_ENTPACKT`] Bytes, mehr ist ein Fehler.
struct Begrenzt<R>(std::io::Take<R>);

impl<R: Read> Read for Begrenzt<R> {
    fn read(&mut self, puffer: &mut [u8]) -> std::io::Result<usize> {
        let n = self.0.read(puffer)?;
        if n == 0 && self.0.limit() == 0 {
            return Err(std::io::Error::other(format!(
                "entpackt größer als {MAX_ENTPACKT} Bytes"
            )));
        }
        Ok(n)
    }
}

fn lesen<R: Read>(leser: R, s: &mut Sammlung) -> Ergebnis<()> {
    let leser = BufReader::with_capacity(1 << 16, Begrenzt(leser.take(MAX_ENTPACKT)));
    let mut de = serde_json::Deserializer::from_reader(leser);
    de.deserialize_map(Wurzel(s))
        .and_then(|()| de.end())
        .map_err(|e| ParseFehler::Json(e.to_string()))
}

/// Zerlegt Teil `teil` (1-basiert) von `teile` der Gesamtdatei; ein Satz je
/// Kennung dieses Teils, nach Kennung sortiert.
pub fn zerlegen(bytes: &[u8], teil: u32, teile: u32) -> Ergebnis<Zerlegung> {
    if teile == 0 || teile > MAX_TEILE || teil == 0 || teil > teile {
        return Err(format(format!(
            "Debian: Teil {teil} von {teile} ungültig (1 ≤ teil ≤ teile ≤ {MAX_TEILE})"
        )));
    }
    let mut s = Sammlung {
        teil: teil - 1,
        teile,
        kennungen: BTreeMap::new(),
        pakete: 0,
        uebersprungen: 0,
        z: Zerlegung::default(),
    };
    if bytes.starts_with(&[0x1f, 0x8b]) {
        lesen(flate2::read::MultiGzDecoder::new(bytes), &mut s)?;
    } else {
        lesen(bytes, &mut s)?;
    }
    if s.pakete == 0 {
        return Err(format("Debian: keine Quellpakete in der Datei"));
    }
    let Sammlung {
        kennungen,
        uebersprungen,
        mut z,
        ..
    } = s;
    if kennungen.is_empty() && uebersprungen > 0 {
        return Err(format("Debian: keine brauchbare Kennung in der Datei"));
    }
    z.saetze.reserve(kennungen.len());
    for (id, k) in kennungen {
        let mut inhalt = Map::new();
        inhalt.insert("description".into(), k.description.into());
        inhalt.insert("scope".into(), k.scope.into());
        inhalt.insert("pakete".into(), k.pakete.into());
        z.saetze.push(Satz {
            schluessel: id,
            quellzeit: None,
            inhalt: inhalt.into(),
        });
    }
    z.abschliessen("Debian", uebersprungen);
    Ok(z)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn teile_fest_und_gleichmaessig() {
        // Feste Werte: ändert sich die Zuordnung, wandern Sätze zwischen Teilen.
        assert_eq!(teil_von("CVE-2024-3400", 8), teil_von("CVE-2024-3400", 8));
        assert_eq!(teil_von("", 8), 0x811c_9dc5 % 8);
        assert_eq!(teil_von("a", 1_000_000), 0xe40c_292c % 1_000_000);
        let mut zaehler = [0u32; 8];
        for n in 0..8000 {
            zaehler[teil_von(&format!("CVE-2025-{n:05}"), 8) as usize] += 1;
        }
        assert!(
            zaehler.iter().all(|&z| (800..1200).contains(&z)),
            "{zaehler:?}"
        );
    }

    #[test]
    fn temp_kennungen() {
        for (id, ok) in [
            ("TEMP-0331720-9168FE", true),
            ("TEMP-0000000-1E0E6D", true),
            ("TEMP-", false),
            ("TEMP-abc", false),
            ("CVE-2024-1234", false),
            ("TEMP-1/../x", false),
        ] {
            assert_eq!(temp_kennung_gueltig(id), ok, "{id}");
        }
    }
}
