//! Red Hat CSAF 2.0 (`https://security.access.redhat.com/data/csaf/v2`):
//! Advisories (`/advisories/`, RHSA/RHBA/RHEA) und VEX (`/vex/`, je CVE).
//!
//! - Änderungsliste ([`aenderungen`], `changes.csv` je Verzeichnis): ohne
//!   Kopfzeile, zwei Spalten in Anführungszeichen, Pfad und Zeitstempel
//!   (`"2026/rhsa-2026_1234.json","2026-12-20T09:19:08+00:00"`), absteigend nach
//!   Zeit sortiert, jeder Pfad genau einmal. Eine Prüfsummenspalte gibt es
//!   (Stand 20.12.2026) nicht. Liefert keine Sätze, nur die Auswahl.
//! - Advisory ([`advisory_zerlegen`]): ein Satz, Schlüssel = `document.tracking.id`
//!   (`RHSA-2026:1234`). Nicht aus dem Dateinamen: einige Advisories liegen in
//!   einem Jahresverzeichnis, das nicht zu ihrer ID passt.
//! - VEX ([`vex_zerlegen`]): ein Satz je Eintrag in `vulnerabilities` (praktisch
//!   immer genau einer), Schlüssel = CVE-ID.
//!
//! **Inhalt reduziert.** Die Dokumente sind groß (VEX bis über 40 MB, weil
//! jede Paket- und Container-Variante je Architektur als eigene Produkt-ID in
//! `product_tree`, `product_status`, `scores`, `threats`, `flags` und
//! `remediations` steht). Das Original liegt als Rohdatei vor; der Satz hält
//! die Angaben kompakt:
//! - `produktstatus`: je Kategorie (`fixed`, `known_affected`,
//!   `known_not_affected`, `under_investigation`, …) die Plattformen (Name,
//!   ID, CPE) mit ihren Komponenten. Komponenten ohne Architektur; gibt es zu
//!   einer Plattform Quellpakete (`.src`), stehen nur diese da (ein Quellpaket
//!   statt Dutzender Unterpakete), sonst alle außer `-debuginfo`/`-debugsource`.
//!   Container-Abbilder ohne Digest und ohne `registry.redhat.io/`.
//! - `anzahl_ids`: Zahl der Produkt-IDs je Kategorie im Original.
//! - `gesamtstatus` (nur VEX): `fixed`, wenn es eine behobene Plattform gibt,
//!   sonst `affected`, `under_investigation`, `not_affected`, `unknown`.
//! - `scores`, `threats`, `flags`, `remediations`: ohne Produkt-ID-Listen, statt
//!   dessen die Namen der betroffenen Plattformen; Remediations mit gleicher
//!   Kategorie, Beschreibung und URL zusammengelegt.
//! - `notes`, `references`, `cwe`, `ids`, `acknowledgments` unverändert.
//!
//! Angaben, die sich bei jeder Neuerzeugung ändern (`tracking.generator`,
//! `current_release_date`, `version`, Revision "Last generated version"),
//! stehen bewusst nicht im Satz: Red Hat erzeugt regelmäßig alle Dokumente
//! neu, sonst entstünde jedes Mal eine neue Fassung jedes Satzes. Quellzeit
//! und `aktualisiert` sind die jüngste inhaltliche Revision.

use std::collections::{BTreeMap, BTreeSet, HashMap};

use serde_json::{Map, Value, json as j};
use time::OffsetDateTime;

use crate::csaf::{
    Abhilfe, Bedrohung, Bewertung, Kopf, Markierung, Produktbaum, Schwachstelle, Text, Tracking,
    Zweig, lesen, liste, optional,
};
use crate::{Ergebnis, Satz, Zerlegung, cve_id_gueltig, format, zeit};

/// Revision, die nur die Neuerzeugung eines Dokuments markiert.
const NUR_ERZEUGT: &str = "Last generated version";

/// Eine Zeile der Änderungsliste.
#[derive(Debug, Clone, PartialEq)]
pub struct Eintrag {
    pub pfad: String,
    pub zeit: OffsetDateTime,
}

/// Prüft einen Dokumentpfad (`2026/rhsa-2026_1234.json`,
/// `2026/cve-2026-1234.json`). Er wird Teil der URL.
pub fn pfad_gueltig(pfad: &str) -> bool {
    pfad_nummer(pfad).is_some()
}

/// Laufende Nummer eines Dokumentpfads (`…_1234.json`, `…-1234.json` → 1234).
pub fn pfad_nummer(pfad: &str) -> Option<u64> {
    if pfad.len() > 64 {
        return None;
    }
    let (jahr, datei) = pfad.split_once('/')?;
    if jahr.len() != 4 || !jahr.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let name = datei.strip_suffix(".json")?;
    let (art, rest) = name.split_once('-')?;
    let (jahr_id, nummer) = match art {
        "rhsa" | "rhba" | "rhea" => rest.split_once('_')?,
        "cve" => rest.split_once('-')?,
        _ => return None,
    };
    let ziffern = |t: &str| !t.is_empty() && t.bytes().all(|b| b.is_ascii_digit());
    if jahr_id.len() != 4 || !ziffern(jahr_id) || !ziffern(nummer) || nummer.len() > 12 {
        return None;
    }
    nummer.parse().ok()
}

/// Zerlegt eine `changes.csv`. Zeilen, die nicht passen, werden übersprungen
/// (und gezählt); ohne eine gültige Zeile ist die Liste ein Fehler.
pub fn aenderungen(bytes: &[u8]) -> Ergebnis<(Vec<Eintrag>, usize)> {
    let (liste, falsch) = crate::csaf::aenderungen_mit(bytes, pfad_gueltig)?;
    let eintraege = liste
        .into_iter()
        .map(|e| Eintrag {
            pfad: e.adresse,
            zeit: e.zeit,
        })
        .collect();
    Ok((eintraege, falsch))
}

// ---------------------------------------------------------------------------
// Auflösung der Produkt-IDs.

/// Plattform (oberste Produkt-ID) mit Namen und CPE.
struct Plattform<'d> {
    name: &'d str,
    cpe: Option<&'d str>,
}

/// Produkt-ID → (Plattform-ID, Komponente) über `relationships`; Namen aus
/// dem `branches`-Baum.
struct Aufloesung<'d> {
    plattformen: HashMap<&'d str, Plattform<'d>>,
    beziehungen: HashMap<&'d str, (&'d str, &'d str)>,
}

impl<'d> Aufloesung<'d> {
    fn neu(baum: &'d Produktbaum<'_>) -> Self {
        fn zweige<'d>(
            liste: &'d [Zweig<'_>],
            ziel: &mut HashMap<&'d str, Plattform<'d>>,
            tiefe: usize,
        ) {
            if tiefe > 16 {
                return;
            }
            for z in liste {
                // Nur Plattformen (product_name); Paketvarianten
                // (product_version) heißen wie ihre ID und blähen nur auf.
                if let Some(p) = &z.product
                    && z.category.as_deref() != Some("product_version")
                {
                    ziel.entry(p.product_id.as_ref()).or_insert(Plattform {
                        name: p.name.as_ref(),
                        cpe: p
                            .product_identification_helper
                            .as_ref()
                            .and_then(|k| k.cpe.as_deref()),
                    });
                }
                zweige(&z.branches, ziel, tiefe + 1);
            }
        }
        let mut plattformen = HashMap::new();
        zweige(&baum.branches, &mut plattformen, 0);
        let beziehungen = baum
            .relationships
            .iter()
            .map(|b| {
                (
                    b.full_product_name.product_id.as_ref(),
                    (
                        b.relates_to_product_reference.as_ref(),
                        b.product_reference.as_ref(),
                    ),
                )
            })
            .collect();
        Self {
            plattformen,
            beziehungen,
        }
    }

    /// (Plattform-ID, Komponente) einer Produkt-ID.
    fn teile<'x>(&self, id: &'x str) -> (&'x str, Option<&'x str>)
    where
        'd: 'x,
    {
        match self.beziehungen.get(id) {
            Some((plattform, komponente)) => (plattform, Some(komponente)),
            None => (id, None),
        }
    }

    fn name<'x>(&self, plattform: &'x str) -> &'x str
    where
        'd: 'x,
    {
        self.plattformen
            .get(plattform)
            .map_or(plattform, |p| p.name)
    }

    /// Sortierte, eindeutige Plattformnamen zu Produkt-IDs.
    fn plattformnamen<'x>(&'x self, ids: &'x [Text<'_>]) -> Vec<String> {
        ids.iter()
            .map(|id| self.name(self.teile(id.as_ref()).0))
            .collect::<BTreeSet<&str>>()
            .into_iter()
            .map(str::to_owned)
            .collect()
    }
}

/// Architekturen, die als Endung an RPM-Komponenten hängen.
const ARCHITEKTUREN: [&str; 13] = [
    "x86_64", "aarch64", "ppc64le", "s390x", "src", "noarch", "i686", "i386", "ppc64", "ppc",
    "s390", "ia64", "armv7hl",
];

/// Komponente ohne Architektur bzw. Container-Abbild ohne Digest und Registry.
fn komponente(k: &str) -> String {
    if let Some((abbild, _)) = k.split_once("@sha256:") {
        return abbild
            .strip_prefix("registry.redhat.io/")
            .unwrap_or(abbild)
            .to_owned();
    }
    if let Some((rest, arch)) = k.rsplit_once('.')
        && ARCHITEKTUREN.contains(&arch)
    {
        return rest.to_owned();
    }
    k.to_owned()
}

fn ist_debug(k: &str) -> bool {
    k.contains("-debuginfo-") || k.contains("-debugsource-")
}

/// Produktstatus kompakt: je Kategorie die Plattformen mit Komponenten.
fn produktstatus(
    a: &Aufloesung<'_>,
    status: &BTreeMap<Text<'_>, BTreeSet<&str>>,
) -> (Map<String, Value>, Map<String, Value>) {
    let mut kompakt = Map::new();
    let mut anzahl = Map::new();
    for (kategorie, ids) in status {
        anzahl.insert(kategorie.to_string(), j!(ids.len()));
        let mut je_plattform: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
        for id in ids {
            let (plattform, komp) = a.teile(id);
            let liste = je_plattform.entry(plattform).or_default();
            if let Some(k) = komp {
                liste.push(k);
            }
        }
        let eintraege: Vec<Value> = je_plattform
            .into_iter()
            .map(|(plattform, komps)| {
                let quellen = komps.iter().any(|k| k.ends_with(".src"));
                let komponenten: BTreeSet<String> = komps
                    .iter()
                    .filter(|k| {
                        if quellen {
                            k.ends_with(".src")
                        } else {
                            !ist_debug(k)
                        }
                    })
                    .map(|k| komponente(k))
                    .collect();
                let p = a.plattformen.get(plattform);
                let mut e = Map::new();
                e.insert("produkt".into(), j!(a.name(plattform)));
                e.insert("produkt_id".into(), j!(plattform));
                if let Some(cpe) = p.and_then(|p| p.cpe) {
                    e.insert("cpe".into(), j!(cpe));
                }
                e.insert("komponenten".into(), j!(komponenten));
                Value::Object(e)
            })
            .collect();
        kompakt.insert(kategorie.to_string(), Value::Array(eintraege));
    }
    (kompakt, anzahl)
}

fn scores(a: &Aufloesung<'_>, s: &[Bewertung<'_>]) -> Vec<Value> {
    s.iter()
        .map(|b| {
            let mut m = Map::new();
            optional(&mut m, "cvss_v2", b.cvss_v2.clone());
            optional(&mut m, "cvss_v3", b.cvss_v3.clone());
            optional(&mut m, "cvss_v4", b.cvss_v4.clone());
            m.insert("produkte".into(), j!(a.plattformnamen(&b.products)));
            Value::Object(m)
        })
        .collect()
}

fn threats(a: &Aufloesung<'_>, t: &[Bedrohung<'_>]) -> Vec<Value> {
    t.iter()
        .map(|b| {
            let mut m = Map::new();
            m.insert("category".into(), j!(b.category));
            optional(&mut m, "details", b.details.as_ref().map(|d| j!(d)));
            optional(&mut m, "date", b.date.as_ref().map(|d| j!(d)));
            m.insert("produkte".into(), j!(a.plattformnamen(&b.product_ids)));
            Value::Object(m)
        })
        .collect()
}

fn flags(a: &Aufloesung<'_>, f: &[Markierung<'_>]) -> Vec<Value> {
    f.iter()
        .map(|b| {
            let mut m = Map::new();
            m.insert("label".into(), j!(b.label));
            optional(&mut m, "date", b.date.as_ref().map(|d| j!(d)));
            m.insert("produkte".into(), j!(a.plattformnamen(&b.product_ids)));
            Value::Object(m)
        })
        .collect()
}

/// Remediations, gleiche (Kategorie, Beschreibung, URL) zusammengelegt.
fn remediations<'x>(a: &Aufloesung<'_>, r: impl Iterator<Item = &'x Abhilfe<'x>>) -> Vec<Value> {
    type Schluessel<'s> = (&'s str, Option<&'s str>, Option<&'s str>);
    let mut reihenfolge: Vec<Schluessel<'x>> = Vec::new();
    let mut gruppen: HashMap<Schluessel<'x>, (Option<&'x str>, BTreeSet<String>)> = HashMap::new();
    for b in r {
        let s = (b.category.as_ref(), b.details.as_deref(), b.url.as_deref());
        let g = gruppen.entry(s).or_insert_with(|| {
            reihenfolge.push(s);
            (b.date.as_deref(), BTreeSet::new())
        });
        g.1.extend(a.plattformnamen(&b.product_ids));
    }
    reihenfolge
        .into_iter()
        .map(|s| {
            let (datum, produkte) = &gruppen[&s];
            let mut m = Map::new();
            m.insert("category".into(), j!(s.0));
            optional(&mut m, "details", s.1.map(|d| j!(d)));
            optional(&mut m, "url", s.2.map(|u| j!(u)));
            optional(&mut m, "date", datum.map(|d| j!(d)));
            m.insert("produkte".into(), j!(produkte));
            Value::Object(m)
        })
        .collect()
}

/// Jüngste inhaltliche Revision (ohne "Last generated version"), sonst
/// `current_release_date`, sonst `initial_release_date`.
fn aktualisiert(t: &Tracking<'_>) -> Option<(String, OffsetDateTime)> {
    let revisionen = t
        .revision_history
        .iter()
        .filter(|r| r.summary.as_deref() != Some(NUR_ERZEUGT))
        .filter_map(|r| {
            zeit::zeitpunkt(&r.date)
                .ok()
                .map(|z| (r.date.to_string(), z))
        })
        .max_by_key(|(_, z)| *z);
    revisionen.or_else(|| {
        [&t.current_release_date, &t.initial_release_date]
            .into_iter()
            .flatten()
            .find_map(|d| zeit::zeitpunkt(d).ok().map(|z| (d.to_string(), z)))
    })
}

/// Gemeinsamer Kopf beider Satzarten.
fn kopf(d: &Kopf<'_>, m: &mut Map<String, Value>) -> Option<OffsetDateTime> {
    let t = &d.tracking;
    optional(m, "titel", d.title.as_ref().map(|t| j!(t)));
    optional(
        m,
        "schweregrad",
        d.aggregate_severity
            .as_ref()
            .and_then(|s| s.get("text"))
            .cloned(),
    );
    m.insert("dokument".into(), j!(t.id));
    optional(m, "status", t.status.as_ref().map(|s| j!(s)));
    optional(
        m,
        "erstveroeffentlicht",
        t.initial_release_date.as_ref().map(|s| j!(s)),
    );
    let neu = aktualisiert(t);
    optional(m, "aktualisiert", neu.as_ref().map(|(s, _)| j!(s)));
    optional(
        m,
        "tlp",
        d.distribution
            .as_ref()
            .and_then(|v| v.pointer("/tlp/label"))
            .cloned(),
    );
    neu.map(|(_, z)| z)
}

/// Gesamtstatus nach der Logik der bisherigen CyberPulse-Auswertung.
fn gesamtstatus(status: &BTreeMap<Text<'_>, BTreeSet<&str>>) -> &'static str {
    let hat = |k: &str| status.get(k).is_some_and(|ids| !ids.is_empty());
    if hat("fixed") {
        "fixed"
    } else if hat("known_affected") || hat("first_affected") || hat("last_affected") {
        "affected"
    } else if hat("under_investigation") {
        "under_investigation"
    } else if hat("known_not_affected") {
        "not_affected"
    } else {
        "unknown"
    }
}

fn status_von<'x>(
    v: impl Iterator<Item = &'x Schwachstelle<'x>>,
) -> BTreeMap<Text<'x>, BTreeSet<&'x str>> {
    let mut status: BTreeMap<Text<'x>, BTreeSet<&'x str>> = BTreeMap::new();
    for s in v {
        for (k, ids) in &s.product_status {
            status
                .entry(k.clone())
                .or_default()
                .extend(ids.iter().map(AsRef::as_ref));
        }
    }
    status
}

/// Angaben einer Schwachstelle ohne Produktstatus.
fn schwachstelle(a: &Aufloesung<'_>, s: &Schwachstelle<'_>, m: &mut Map<String, Value>) {
    optional(m, "cve", s.cve.as_ref().map(|c| j!(c)));
    optional(m, "title", s.title.as_ref().map(|t| j!(t)));
    optional(m, "cwe", s.cwe.clone());
    optional(m, "discovery_date", s.discovery_date.clone());
    optional(m, "release_date", s.release_date.clone());
    liste(m, "notes", s.notes.clone());
    liste(m, "references", s.references.clone());
    liste(m, "ids", s.ids.clone());
    liste(m, "acknowledgments", s.acknowledgments.clone());
    liste(m, "scores", scores(a, &s.scores));
    liste(m, "threats", threats(a, &s.threats));
    liste(m, "flags", flags(a, &s.flags));
}

/// Zerlegt ein VEX-Dokument: ein Satz je CVE.
pub fn vex_zerlegen(bytes: &[u8]) -> Ergebnis<Zerlegung> {
    let d = lesen(bytes)?;
    let a = Aufloesung::neu(&d.product_tree);
    let mut z = Zerlegung::default();
    let mut uebersprungen = 0usize;
    let wo = format!("Red Hat VEX {}", d.document.tracking.id);
    for s in &d.vulnerabilities {
        let cve = s.cve.as_deref().unwrap_or(d.document.tracking.id.as_ref());
        if !cve_id_gueltig(cve) {
            z.warnen(
                &mut uebersprungen,
                format!("{wo}: Eintrag ohne gültige CVE ('{cve}') übersprungen"),
            );
            continue;
        }
        let mut m = Map::new();
        let quellzeit = kopf(&d.document, &mut m);
        schwachstelle(&a, s, &mut m);
        m.insert("cve".into(), j!(cve));
        let status = status_von(std::iter::once(s));
        m.insert("gesamtstatus".into(), j!(gesamtstatus(&status)));
        let (kompakt, anzahl) = produktstatus(&a, &status);
        m.insert("produktstatus".into(), Value::Object(kompakt));
        m.insert("anzahl_ids".into(), Value::Object(anzahl));
        liste(
            &mut m,
            "remediations",
            remediations(&a, s.remediations.iter()),
        );
        z.saetze.push(Satz {
            schluessel: cve.to_owned(),
            quellzeit,
            inhalt: Value::Object(m),
        });
    }
    z.abschliessen(&wo, uebersprungen);
    if z.saetze.is_empty() && uebersprungen == 0 {
        z.warnungen
            .push(format!("{wo}: keine Schwachstelle im Dokument"));
    }
    Ok(z)
}

/// Prüft eine Advisory-ID (`RHSA-2026:1234`, auch RHBA/RHEA).
pub fn advisory_id_gueltig(id: &str) -> bool {
    let Some((art, rest)) = id.split_once('-') else {
        return false;
    };
    let Some((jahr, nummer)) = rest.split_once(':') else {
        return false;
    };
    matches!(art, "RHSA" | "RHBA" | "RHEA")
        && jahr.len() == 4
        && jahr.bytes().all(|b| b.is_ascii_digit())
        && !nummer.is_empty()
        && nummer.len() <= 12
        && nummer.bytes().all(|b| b.is_ascii_digit())
}

/// Zerlegt ein Advisory: ein Satz, Schlüssel = Advisory-ID.
pub fn advisory_zerlegen(bytes: &[u8]) -> Ergebnis<Zerlegung> {
    let d = lesen(bytes)?;
    let id = d.document.tracking.id.as_ref();
    if !advisory_id_gueltig(id) {
        return Err(format(format!("Red Hat Advisory: ungültige ID '{id}'")));
    }
    let a = Aufloesung::neu(&d.product_tree);
    let mut m = Map::new();
    let quellzeit = kopf(&d.document, &mut m);
    m.insert("id".into(), j!(id));
    m.insert("typ".into(), j!(&id[..4]));
    let zusammenfassung = d
        .document
        .notes
        .iter()
        .find(|n| n.get("category").and_then(Value::as_str) == Some("summary"))
        .and_then(|n| n.get("text"))
        .cloned();
    optional(&mut m, "zusammenfassung", zusammenfassung);
    // Die Nutzungsbedingungen stehen in jedem Dokument gleich.
    let notes: Vec<Value> = d
        .document
        .notes
        .iter()
        .filter(|n| n.get("category").and_then(Value::as_str) != Some("legal_disclaimer"))
        .cloned()
        .collect();
    liste(&mut m, "notes", notes);
    liste(&mut m, "references", d.document.references.clone());
    let cves: BTreeSet<&str> = d
        .vulnerabilities
        .iter()
        .filter_map(|s| s.cve.as_deref())
        .collect();
    m.insert("cves".into(), j!(cves));
    let schwachstellen: Vec<Value> = d
        .vulnerabilities
        .iter()
        .map(|s| {
            let mut v = Map::new();
            schwachstelle(&a, s, &mut v);
            Value::Object(v)
        })
        .collect();
    m.insert("schwachstellen".into(), Value::Array(schwachstellen));
    let status = status_von(d.vulnerabilities.iter());
    let (kompakt, anzahl) = produktstatus(&a, &status);
    m.insert("produktstatus".into(), Value::Object(kompakt));
    m.insert("anzahl_ids".into(), Value::Object(anzahl));
    liste(
        &mut m,
        "remediations",
        remediations(&a, d.vulnerabilities.iter().flat_map(|s| &s.remediations)),
    );
    let mut z = Zerlegung::default();
    z.saetze.push(Satz {
        schluessel: id.to_owned(),
        quellzeit,
        inhalt: Value::Object(m),
    });
    Ok(z)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pfade() {
        assert_eq!(pfad_nummer("2026/rhsa-2026_1234.json"), Some(1234));
        assert_eq!(pfad_nummer("2025/rhsa-2024_6122.json"), Some(6122));
        assert_eq!(pfad_nummer("2001/rhba-2001_14.json"), Some(14));
        assert_eq!(pfad_nummer("2026/cve-2026-84445.json"), Some(84445));
        for falsch in [
            "",
            "2026/../x.json",
            "2026/rhsa-2026_12a.json",
            "2026/cve-2026-1.jsonx",
            "26/cve-2026-1.json",
            "2026/ghsa-2026-1.json",
            "/2026/cve-2026-1.json",
            "2026/cve-2026-1234/../.json",
        ] {
            assert!(!pfad_gueltig(falsch), "{falsch}");
        }
    }

    #[test]
    fn advisory_ids() {
        assert!(advisory_id_gueltig("RHSA-2026:1234"));
        assert!(advisory_id_gueltig("RHBA-2001:014"));
        assert!(!advisory_id_gueltig("RHXA-2026:1"));
        assert!(!advisory_id_gueltig("RHSA-26:1"));
        assert!(!advisory_id_gueltig("RHSA-2026:"));
    }

    #[test]
    fn komponenten() {
        assert_eq!(
            komponente("kernel-0:5.14.0-427.el9.x86_64"),
            "kernel-0:5.14.0-427.el9"
        );
        assert_eq!(
            komponente("kernel-0:5.14.0-427.el9.src"),
            "kernel-0:5.14.0-427.el9"
        );
        assert_eq!(
            komponente("registry.redhat.io/openshift4/ose-cli@sha256:abc_amd64"),
            "openshift4/ose-cli"
        );
        assert_eq!(
            komponente("rhai/assisted-installer-rhel9"),
            "rhai/assisted-installer-rhel9"
        );
        assert_eq!(komponente("kernel"), "kernel");
    }

    #[test]
    fn aenderungsliste() {
        let csv = b"\"2026/rhsa-2026_2.json\",\"2026-12-20T09:19:08+00:00\"\n\
                    kaputt\n\
                    \"2026/rhsa-2026_1.json\",\"2026-12-19T01:00:00+00:00\"\n";
        let (e, falsch) = aenderungen(csv).unwrap();
        assert_eq!(falsch, 1);
        assert_eq!(e.len(), 2);
        assert_eq!(e[0].pfad, "2026/rhsa-2026_2.json");
        assert!(aenderungen(b"kaputt\n").is_err());
    }
}
