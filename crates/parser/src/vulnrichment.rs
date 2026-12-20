//! CISA Vulnrichment (`github.com/cisagov/vulnrichment`): CVE-Records (CVE
//! JSON 5) mit dem ADP-Container "CISA ADP Vulnrichment" (`shortName`
//! `CISA-ADP`), je CVE eine Datei `<jahr>/<n>xxx/CVE-….json`.
//!
//! Zwei Schritte:
//! - [`archiv_lesen`]: liest das Repo-Archiv (`tar.gz` von GitHub) streamend,
//!   Datei für Datei, und behält je CVE nur einen kleinen [`auszug`] aus dem
//!   CISA-ADP-Container, gefiltert nach [`Auswahl`] (Teil des Bestands oder
//!   seit einem Zeitpunkt geändert). Nie mehr als eine Datei im Speicher.
//! - [`zerlegen`]: die daraus gebaute Lieferung (`{"vulnrichment": {…},
//!   "eintraege": [Auszug, …]}`) in Sätze, Schlüssel die CVE-ID, Quellzeit
//!   `adp_aktualisiert`.
//!
//! Der Auszug: `cve`, `status` (`PUBLISHED`/`REJECTED`), `cve_aktualisiert`
//! (`cveMetadata.dateUpdated`), `adp_aktualisiert` (ADP
//! `providerMetadata.dateUpdated`), `ssvc` (`exploitation`, `automatable`,
//! `technical_impact` klein geschrieben, dazu `version`, `zeitpunkt`, `rolle`;
//! `null` ohne SSVC), `kev` (`date_added`, `reference`; `null`, wenn die CVE
//! nicht in KEV steht), `cvss` (je Metrik `version`, `vector`, `score`,
//! `schweregrad`), `cwes` (`id`, `beschreibung`), `cpes` (höchstens
//! [`MAX_CPES`], `cpes_gekuerzt`), `cves` (`[cve]`, für die gemeinsame
//! CVE-Suche). Das vollständige Record (mit CNA-Container) liefert bei Bedarf
//! `cve_org`.

use std::io::Read;

use serde_json::{Map, Value, json};
use time::OffsetDateTime;

use crate::tar::{Begrenzt, TarLeser};
use crate::{Ergebnis, Satz, Zerlegung, cve_id_gueltig, format, json, text, zeit};

/// Größte Einzeldatei (gemessen Dezember 2026: knapp 10 MB, fast alle unter
/// 20 KB). Größere werden mit Warnung übersprungen.
pub const MAX_DATEI: u64 = 32 * 1024 * 1024;
/// Obergrenze des entpackten Archivs (Schutz vor gzip-Bomben; Dezember 2026
/// gut 1,7 GB).
pub const MAX_ENTPACKT: u64 = 16 * 1024 * 1024 * 1024;
/// Höchstens so viele CPEs je Auszug.
pub const MAX_CPES: usize = 200;
/// Höchstzahl der Teile des Erstbestands.
pub const MAX_TEILE: u32 = 64;
/// `shortName` des Vulnrichment-Containers.
pub const ADP_KENNUNG: &str = "CISA-ADP";

/// Welche Dateien [`archiv_lesen`] behält.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Auswahl {
    /// Teil `teil` (ab 1) von `teile`: feste Zuordnung je CVE-ID (FNV-1a wie
    /// bei Debian), entschieden schon am Dateinamen (nicht behaltene Dateien
    /// werden nicht gelesen).
    Teil { teil: u32, teile: u32 },
    /// Nur CVEs, deren ADP-Container oder Record seit diesem Zeitpunkt
    /// geändert wurde (der spätere der beiden Zeitstempel zählt).
    Seit(OffsetDateTime),
}

impl Auswahl {
    pub fn pruefen(&self) -> Ergebnis<()> {
        match *self {
            Self::Teil { teil, teile }
                if teile == 0 || teile > MAX_TEILE || teil == 0 || teil > teile =>
            {
                Err(format(format!(
                    "Vulnrichment: Teil {teil} von {teile} ungültig (1 ≤ teil ≤ teile ≤ {MAX_TEILE})"
                )))
            }
            _ => Ok(()),
        }
    }
}

/// Ergebnis eines Archivdurchlaufs.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct Archivergebnis {
    /// Ausgewählte Auszüge, in Archivreihenfolge.
    pub eintraege: Vec<Value>,
    /// CVE-Dateien im Archiv.
    pub dateien: u64,
    /// Gelesen, aber ohne CISA-ADP-Container (meist zurückgezogene CVEs).
    pub ohne_adp: u64,
    /// Nicht lesbar, zu groß oder unpassend (gezählt, mit Warnung).
    pub fehlerhaft: u64,
    pub warnungen: Vec<String>,
}

impl Archivergebnis {
    fn warnen(&mut self, text: String) {
        self.fehlerhaft += 1;
        if self.warnungen.len() < crate::MAX_WARNUNGEN {
            self.warnungen.push(text);
        }
    }
}

/// CVE-ID aus einem Archivpfad (`…/2024/3xxx/CVE-2024-3400.json`), sonst `None`.
pub fn cve_aus_pfad(pfad: &str) -> Option<&str> {
    let datei = pfad.rsplit('/').next()?;
    let cve = datei.strip_suffix(".json")?;
    cve_id_gueltig(cve).then_some(cve)
}

/// Teil (0-basiert) einer CVE-ID.
pub fn teil_von(cve: &str, teile: u32) -> u32 {
    crate::debian::teil_von(cve, teile)
}

/// Liest ein Repo-Archiv (`tar.gz`) und behält die Auszüge laut `auswahl`.
/// Ein kaputtes Archiv ist ein Fehler; einzelne unbrauchbare Dateien werden
/// gezählt und übersprungen. Ein Archiv ohne eine einzige CVE-Datei ist ein
/// Fehler (falsches Archiv).
pub fn archiv_lesen<R: Read>(quelle: R, auswahl: Auswahl) -> Ergebnis<Archivergebnis> {
    archiv_lesen_begrenzt(quelle, auswahl, MAX_ENTPACKT)
}

/// [`archiv_lesen`] mit eigener Grenze für das entpackte Archiv (für Tests).
/// Mehr als `entpackt_max` Bytes sind ein Fehler, kein stilles Ende.
#[doc(hidden)]
pub fn archiv_lesen_begrenzt<R: Read>(
    quelle: R,
    auswahl: Auswahl,
    entpackt_max: u64,
) -> Ergebnis<Archivergebnis> {
    auswahl.pruefen()?;
    let gz = Begrenzt::neu(flate2::read::MultiGzDecoder::new(quelle), entpackt_max);
    let mut tar = TarLeser::neu(std::io::BufReader::with_capacity(1 << 16, gz));
    let mut erg = Archivergebnis::default();
    let archivfehler = |e: std::io::Error| format(format!("Vulnrichment-Archiv: {e}"));
    while let Some(eintrag) = tar.naechster().map_err(archivfehler)? {
        let Some(cve) = cve_aus_pfad(&eintrag.name) else {
            continue;
        };
        erg.dateien += 1;
        if let Auswahl::Teil { teil, teile } = auswahl
            && teil_von(cve, teile) != teil - 1
        {
            continue;
        }
        if eintrag.groesse > MAX_DATEI {
            erg.warnen(format!(
                "{}: {} Bytes, über der Grenze {MAX_DATEI}",
                eintrag.name, eintrag.groesse
            ));
            continue;
        }
        let cve = cve.to_owned();
        let daten = tar.lesen(MAX_DATEI).map_err(archivfehler)?;
        let datensatz = match json(&daten) {
            Ok(v) => v,
            Err(e) => {
                erg.warnen(format!("{}: {e}", eintrag.name));
                continue;
            }
        };
        let a = match auszug(&datensatz) {
            Ok(Some(a)) => a,
            Ok(None) => {
                erg.ohne_adp += 1;
                continue;
            }
            Err(e) => {
                erg.warnen(format!("{}: {e}", eintrag.name));
                continue;
            }
        };
        if a["cve"] != cve.as_str() {
            erg.warnen(format!("{}: Record nennt {}", eintrag.name, a["cve"]));
            continue;
        }
        if let Auswahl::Seit(seit) = auswahl
            && !geaendert_seit(&a, seit)
        {
            continue;
        }
        erg.eintraege.push(a);
    }
    if erg.dateien == 0 {
        return Err(format("Vulnrichment-Archiv ohne CVE-Dateien"));
    }
    if erg.fehlerhaft > crate::MAX_WARNUNGEN as u64 {
        erg.warnungen.push(format!(
            "Vulnrichment-Archiv: insgesamt {} Dateien übersprungen",
            erg.fehlerhaft
        ));
    }
    Ok(erg)
}

/// Ob ADP-Container oder Record seit `seit` geändert wurden. Unlesbare
/// Zeitstempel zählen als geändert (lieber einmal zu viel).
fn geaendert_seit(auszug: &Value, seit: OffsetDateTime) -> bool {
    let mut bekannt = false;
    for feld in ["adp_aktualisiert", "cve_aktualisiert"] {
        if let Some(t) = auszug.get(feld).and_then(Value::as_str) {
            match zeit::zeitpunkt(t) {
                Ok(t) if t >= seit => return true,
                Ok(_) => bekannt = true,
                Err(_) => return true,
            }
        }
    }
    !bekannt
}

/// Der CISA-ADP-Container eines Records, falls vorhanden.
fn adp_container(datensatz: &Value) -> Option<&Value> {
    datensatz
        .pointer("/containers/adp")
        .and_then(Value::as_array)?
        .iter()
        .find(|c| {
            c.pointer("/providerMetadata/shortName")
                .and_then(Value::as_str)
                == Some(ADP_KENNUNG)
        })
}

/// Auszug aus einem CVE-Record; `None` ohne CISA-ADP-Container. Fehler, wenn
/// es kein CVE-Record ist.
pub fn auszug(datensatz: &Value) -> Ergebnis<Option<Value>> {
    if datensatz.get("dataType").and_then(Value::as_str) != Some("CVE_RECORD") {
        return Err(format("Vulnrichment: 'dataType' ist nicht CVE_RECORD"));
    }
    let meta = datensatz
        .get("cveMetadata")
        .ok_or_else(|| format("Vulnrichment: 'cveMetadata' fehlt"))?;
    let cve = text(meta, "cveId", "Vulnrichment cveMetadata")?;
    if !cve_id_gueltig(cve) {
        return Err(format(format!("Vulnrichment: ungültige CVE-ID '{cve}'")));
    }
    let Some(adp) = adp_container(datensatz) else {
        return Ok(None);
    };
    let adp_aktualisiert = adp
        .pointer("/providerMetadata/dateUpdated")
        .and_then(Value::as_str)
        .ok_or_else(|| format(format!("Vulnrichment {cve}: ADP ohne dateUpdated")))?;
    zeit::zeitpunkt(adp_aktualisiert)?;

    let mut ssvc = Value::Null;
    let mut kev = Value::Null;
    let mut cvss = Vec::new();
    for metrik in adp
        .get("metrics")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        if let Some(o) = metrik.get("other") {
            let inhalt = o.get("content").unwrap_or(&Value::Null);
            match o.get("type").and_then(Value::as_str) {
                Some("ssvc") => ssvc = ssvc_lesen(inhalt),
                Some("kev") => {
                    kev = json!({
                        "date_added": inhalt.get("dateAdded"),
                        "reference": inhalt.get("reference"),
                    })
                }
                _ => {}
            }
        }
        for (feld, m) in metrik.as_object().into_iter().flatten() {
            if feld.starts_with("cvssV") {
                cvss.push(json!({
                    "version": m.get("version"),
                    "vector": m.get("vectorString"),
                    "score": m.get("baseScore"),
                    "schweregrad": m.get("baseSeverity"),
                }));
            }
        }
    }

    let mut cwes = Vec::new();
    for pt in adp
        .get("problemTypes")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        for d in pt
            .get("descriptions")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            let id = d.get("cweId").and_then(Value::as_str);
            let beschreibung = d.get("description").and_then(Value::as_str);
            if id.is_some() || beschreibung.is_some() {
                cwes.push(json!({ "id": id, "beschreibung": beschreibung }));
            }
        }
    }

    let mut cpes: Vec<&str> = Vec::new();
    let mut gekuerzt = false;
    for a in adp
        .get("affected")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        for c in a
            .get("cpes")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
        {
            if cpes.contains(&c) {
                continue;
            }
            if cpes.len() == MAX_CPES {
                gekuerzt = true;
                break;
            }
            cpes.push(c);
        }
    }

    let mut aus = Map::new();
    aus.insert("cve".into(), cve.into());
    aus.insert(
        "status".into(),
        meta.get("state").cloned().unwrap_or_default(),
    );
    aus.insert(
        "cve_aktualisiert".into(),
        meta.get("dateUpdated").cloned().unwrap_or_default(),
    );
    aus.insert("adp_aktualisiert".into(), adp_aktualisiert.into());
    aus.insert("ssvc".into(), ssvc);
    aus.insert("kev".into(), kev);
    aus.insert("cvss".into(), cvss.into());
    aus.insert("cwes".into(), cwes.into());
    aus.insert("cpes".into(), json!(cpes));
    aus.insert("cpes_gekuerzt".into(), gekuerzt.into());
    aus.insert("cves".into(), json!([cve]));
    Ok(Some(Value::Object(aus)))
}

/// SSVC-Entscheidungspunkte; Werte klein geschrieben (der Bestand enthält
/// vereinzelt `None`/`Total`).
fn ssvc_lesen(inhalt: &Value) -> Value {
    let mut punkte = Map::new();
    for option in inhalt
        .get("options")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        for (name, wert) in option.as_object().into_iter().flatten() {
            let schluessel = match name.to_ascii_lowercase().as_str() {
                "exploitation" => "exploitation",
                "automatable" => "automatable",
                "technical impact" => "technical_impact",
                _ => continue,
            };
            if let Some(w) = wert.as_str() {
                punkte.insert(schluessel.into(), w.to_ascii_lowercase().into());
            }
        }
    }
    for k in ["exploitation", "automatable", "technical_impact"] {
        punkte.entry(k).or_insert(Value::Null);
    }
    punkte.insert(
        "version".into(),
        inhalt.get("version").cloned().unwrap_or_default(),
    );
    punkte.insert(
        "zeitpunkt".into(),
        inhalt.get("timestamp").cloned().unwrap_or_default(),
    );
    punkte.insert(
        "rolle".into(),
        inhalt.get("role").cloned().unwrap_or_default(),
    );
    Value::Object(punkte)
}

/// Zerlegt eine Lieferung (`{"vulnrichment": {…}, "eintraege": […]}`). Leere
/// `eintraege` sind gültig (keine Änderungen); ein Eintrag ohne CVE-ID oder
/// mit unlesbarer Zeit wird mit Warnung übersprungen.
pub fn zerlegen(bytes: &[u8]) -> Ergebnis<Zerlegung> {
    let wurzel = json(bytes)?;
    if !wurzel.get("vulnrichment").is_some_and(Value::is_object) {
        return Err(format("Vulnrichment: Kopf 'vulnrichment' fehlt"));
    }
    let eintraege = wurzel
        .get("eintraege")
        .and_then(Value::as_array)
        .ok_or_else(|| format("Vulnrichment: 'eintraege' fehlt oder ist keine Liste"))?;
    let mut z = Zerlegung::default();
    // Warnungen aus dem Archivdurchlauf (übersprungene Dateien) weiterreichen.
    if let Some(w) = wurzel
        .pointer("/vulnrichment/warnungen")
        .and_then(Value::as_array)
    {
        z.warnungen.extend(
            w.iter()
                .filter_map(Value::as_str)
                .take(crate::MAX_WARNUNGEN)
                .map(|t| format!("Archiv: {t}")),
        );
    }
    let mut uebersprungen = 0;
    for e in eintraege {
        let cve = e.get("cve").and_then(Value::as_str).unwrap_or_default();
        if !cve_id_gueltig(cve) {
            z.warnen(
                &mut uebersprungen,
                format!("Eintrag ohne gültige CVE-ID: {cve:?}"),
            );
            continue;
        }
        let quellzeit = match e
            .get("adp_aktualisiert")
            .and_then(Value::as_str)
            .map(zeit::zeitpunkt)
        {
            Some(Ok(t)) => Some(t),
            _ => {
                z.warnen(
                    &mut uebersprungen,
                    format!("{cve}: adp_aktualisiert unlesbar"),
                );
                continue;
            }
        };
        z.saetze.push(Satz {
            schluessel: cve.to_owned(),
            quellzeit,
            inhalt: e.clone(),
        });
    }
    z.abschliessen("Vulnrichment", uebersprungen);
    Ok(z)
}
