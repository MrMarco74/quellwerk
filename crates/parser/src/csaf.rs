//! CSAF 2.0 allgemein: Aggregator-Verzeichnis, Anbieter-Metadaten,
//! Dokumentlisten (`changes.csv` eines Verzeichnisses, ROLIE-Feed) und die
//! reduzierte Fassung eines Advisories. Genutzt von `csaf_aggregator`
//! (beliebige Anbieter des BSI-Aggregators) und `bsi_wid`; Red Hat
//! ([`crate::redhat_csaf`]) teilt sich die typisierte Sicht auf ein Dokument
//! und die Zerlegung der `changes.csv`.
//!
//! - Aggregator ([`aggregator`], `aggregator.json`): Anbieter (`csaf_providers`)
//!   und Herausgeber (`csaf_publishers`) mit der Adresse ihrer
//!   `provider-metadata.json`. Die Kennung eines Anbieters ([`kennungen`]) ist
//!   die Kennzeichnung seiner Domain (`cert-portal.siemens.com` → `siemens`,
//!   `www.se.com` → `se`), aus der Metadaten-Adresse und aus
//!   `publisher.namespace`.
//! - Anbieter-Metadaten ([`metadaten`]): Verzeichnisse (`directory_url`) und
//!   ROLIE-Feeds. Nur TLP:WHITE/CLEAR (Feeds ohne passendes `tlp_label`,
//!   Verzeichnisse mit `green`/`amber`/`red` im Pfad bleiben weg), keine
//!   VEX-Verzeichnisse oder -Feeds (ein Dokument je CVE, sehr viele). Gibt es
//!   ein Verzeichnis, gelten nur die Verzeichnisse (Feeds listen dieselben
//!   Dokumente).
//! - Listen: [`aenderungen_mit`] (`changes.csv`, Pfad und Zeit, Pfad geprüft
//!   mit [`pfad_sicher`]) und [`rolie_liste`] (Feed-Einträge mit `updated`
//!   und `content.src` bzw. Link `self`).
//! - Advisory ([`advisory_zerlegen`]): ein Satz, Schlüssel `tracking.id`,
//!   wahlweise mit Präfix (`siemens:SSA-579716`).
//!
//! **Inhalt reduziert** (das Original liegt als Rohdatei vor): `id`, `titel`,
//! `kategorie`, `sprache`, `herausgeber`, `version`, `status`,
//! `erstveroeffentlicht`, `aktualisiert` (`current_release_date`), `tlp`,
//! `schweregrad` (`aggregate_severity`, sonst der höchste CVSS-Schweregrad,
//! `schweregrad_quelle` sagt welcher), `cvss_max`, `cves`, `zusammenfassung`
//! (Notiz `summary`), `schwachstellen` (je CVE Titel, CWE, höchster CVSS),
//! `produkte` (je Status-Kategorie die Produktnamen, höchstens
//! [`PRODUKTE_MAX`]) mit `anzahl_produkte`, `referenzen` (höchstens
//! [`REFERENZEN_MAX`]). `tracking.generator` fehlt bewusst (ändert sich bei
//! jeder Neuerzeugung).

use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet, HashMap};

use serde::Deserialize;
use serde_json::{Map, Value, json as j};
use time::OffsetDateTime;

use crate::{Ergebnis, ParseFehler, Satz, Zerlegung, cve_id_gueltig, format, zeit};

// ---------------------------------------------------------------------------
// Typisierte Sicht auf ein CSAF-Dokument. Strings werden aus dem Puffer
// geliehen; Produkt-ID-Listen sind der größte Teil großer Dokumente.

pub(crate) type Text<'a> = Cow<'a, str>;

#[derive(Deserialize)]
pub(crate) struct Dokument<'a> {
    #[serde(borrow)]
    pub(crate) document: Kopf<'a>,
    #[serde(borrow, default)]
    pub(crate) product_tree: Produktbaum<'a>,
    #[serde(borrow, default)]
    pub(crate) vulnerabilities: Vec<Schwachstelle<'a>>,
}

#[derive(Deserialize)]
pub(crate) struct Kopf<'a> {
    #[serde(borrow, default)]
    pub(crate) category: Option<Text<'a>>,
    #[serde(borrow, default)]
    pub(crate) lang: Option<Text<'a>>,
    #[serde(default)]
    pub(crate) publisher: Option<Value>,
    #[serde(borrow, default)]
    pub(crate) title: Option<Text<'a>>,
    #[serde(default)]
    pub(crate) aggregate_severity: Option<Value>,
    #[serde(default)]
    pub(crate) notes: Vec<Value>,
    #[serde(default)]
    pub(crate) references: Vec<Value>,
    #[serde(default)]
    pub(crate) distribution: Option<Value>,
    #[serde(borrow)]
    pub(crate) tracking: Tracking<'a>,
}

#[derive(Deserialize)]
pub(crate) struct Tracking<'a> {
    #[serde(borrow)]
    pub(crate) id: Text<'a>,
    #[serde(borrow, default)]
    pub(crate) version: Option<Text<'a>>,
    #[serde(borrow, default)]
    pub(crate) status: Option<Text<'a>>,
    #[serde(borrow, default)]
    pub(crate) initial_release_date: Option<Text<'a>>,
    #[serde(borrow, default)]
    pub(crate) current_release_date: Option<Text<'a>>,
    #[serde(borrow, default)]
    pub(crate) revision_history: Vec<Revision<'a>>,
}

#[derive(Deserialize)]
pub(crate) struct Revision<'a> {
    #[serde(borrow)]
    pub(crate) date: Text<'a>,
    #[serde(borrow, default)]
    pub(crate) summary: Option<Text<'a>>,
}

#[derive(Deserialize, Default)]
pub(crate) struct Produktbaum<'a> {
    #[serde(borrow, default)]
    pub(crate) branches: Vec<Zweig<'a>>,
    #[serde(borrow, default)]
    pub(crate) relationships: Vec<Beziehung<'a>>,
    #[serde(borrow, default)]
    pub(crate) full_product_names: Vec<Produkt<'a>>,
}

#[derive(Deserialize)]
pub(crate) struct Zweig<'a> {
    #[serde(borrow, default)]
    pub(crate) category: Option<Text<'a>>,
    #[serde(borrow, default)]
    pub(crate) product: Option<Produkt<'a>>,
    #[serde(borrow, default)]
    pub(crate) branches: Vec<Zweig<'a>>,
}

#[derive(Deserialize)]
pub(crate) struct Produkt<'a> {
    #[serde(borrow)]
    pub(crate) name: Text<'a>,
    #[serde(borrow)]
    pub(crate) product_id: Text<'a>,
    #[serde(borrow, default)]
    pub(crate) product_identification_helper: Option<Kennung<'a>>,
}

#[derive(Deserialize)]
pub(crate) struct Kennung<'a> {
    #[serde(borrow, default)]
    pub(crate) cpe: Option<Text<'a>>,
}

#[derive(Deserialize)]
pub(crate) struct Beziehung<'a> {
    #[serde(borrow)]
    pub(crate) full_product_name: VollerName<'a>,
    #[serde(borrow)]
    pub(crate) product_reference: Text<'a>,
    #[serde(borrow)]
    pub(crate) relates_to_product_reference: Text<'a>,
}

#[derive(Deserialize)]
pub(crate) struct VollerName<'a> {
    #[serde(borrow, default)]
    pub(crate) name: Option<Text<'a>>,
    #[serde(borrow)]
    pub(crate) product_id: Text<'a>,
}

#[derive(Deserialize)]
pub(crate) struct Schwachstelle<'a> {
    #[serde(borrow, default)]
    pub(crate) cve: Option<Text<'a>>,
    #[serde(borrow, default)]
    pub(crate) title: Option<Text<'a>>,
    #[serde(default)]
    pub(crate) cwe: Option<Value>,
    #[serde(default)]
    pub(crate) discovery_date: Option<Value>,
    #[serde(default)]
    pub(crate) release_date: Option<Value>,
    #[serde(default)]
    pub(crate) notes: Vec<Value>,
    #[serde(default)]
    pub(crate) references: Vec<Value>,
    #[serde(default)]
    pub(crate) ids: Vec<Value>,
    #[serde(default)]
    pub(crate) acknowledgments: Vec<Value>,
    #[serde(borrow, default)]
    pub(crate) product_status: BTreeMap<Text<'a>, Vec<Text<'a>>>,
    #[serde(borrow, default)]
    pub(crate) scores: Vec<Bewertung<'a>>,
    #[serde(borrow, default)]
    pub(crate) threats: Vec<Bedrohung<'a>>,
    #[serde(borrow, default)]
    pub(crate) flags: Vec<Markierung<'a>>,
    #[serde(borrow, default)]
    pub(crate) remediations: Vec<Abhilfe<'a>>,
}

#[derive(Deserialize)]
pub(crate) struct Bewertung<'a> {
    #[serde(default)]
    pub(crate) cvss_v2: Option<Value>,
    #[serde(default)]
    pub(crate) cvss_v3: Option<Value>,
    #[serde(default)]
    pub(crate) cvss_v4: Option<Value>,
    #[serde(borrow, default)]
    pub(crate) products: Vec<Text<'a>>,
}

#[derive(Deserialize)]
pub(crate) struct Bedrohung<'a> {
    #[serde(borrow)]
    pub(crate) category: Text<'a>,
    #[serde(borrow, default)]
    pub(crate) details: Option<Text<'a>>,
    #[serde(borrow, default)]
    pub(crate) date: Option<Text<'a>>,
    #[serde(borrow, default)]
    pub(crate) product_ids: Vec<Text<'a>>,
}

#[derive(Deserialize)]
pub(crate) struct Markierung<'a> {
    #[serde(borrow)]
    pub(crate) label: Text<'a>,
    #[serde(borrow, default)]
    pub(crate) date: Option<Text<'a>>,
    #[serde(borrow, default)]
    pub(crate) product_ids: Vec<Text<'a>>,
}

#[derive(Deserialize)]
pub(crate) struct Abhilfe<'a> {
    #[serde(borrow)]
    pub(crate) category: Text<'a>,
    #[serde(borrow, default)]
    pub(crate) details: Option<Text<'a>>,
    #[serde(borrow, default)]
    pub(crate) url: Option<Text<'a>>,
    #[serde(borrow, default)]
    pub(crate) date: Option<Text<'a>>,
    #[serde(borrow, default)]
    pub(crate) product_ids: Vec<Text<'a>>,
}

pub(crate) fn lesen(bytes: &[u8]) -> Ergebnis<Dokument<'_>> {
    serde_json::from_slice(bytes).map_err(|e| ParseFehler::Json(e.to_string()))
}

pub(crate) fn optional(map: &mut Map<String, Value>, feld: &str, wert: Option<Value>) {
    if let Some(w) = wert.filter(|w| !w.is_null()) {
        map.insert(feld.into(), w);
    }
}

pub(crate) fn liste(map: &mut Map<String, Value>, feld: &str, werte: Vec<Value>) {
    if !werte.is_empty() {
        map.insert(feld.into(), Value::Array(werte));
    }
}
// ---------------------------------------------------------------------------
// Listen.

/// Höchstlänge eines Dokumentpfads oder einer Dokumentadresse.
pub const ADRESSE_MAX: usize = 300;
/// Höchstens so viele Produktnamen je Status-Kategorie im Satz.
pub const PRODUKTE_MAX: usize = 50;
/// Höchstens so viele Referenzen im Satz.
pub const REFERENZEN_MAX: usize = 50;
/// Höchstens so viele Schwachstellen im Satz (die CVE-Liste bleibt vollständig).
pub const SCHWACHSTELLEN_MAX: usize = 200;
/// Zusammenfassung höchstens so viele Zeichen.
pub const ZUSAMMENFASSUNG_MAX: usize = 4000;

/// Ein Dokument laut Liste: Pfad relativ zum Verzeichnis (`changes.csv`) oder
/// absolute Adresse (ROLIE), dazu der Änderungszeitpunkt.
#[derive(Debug, Clone, PartialEq)]
pub struct Listeneintrag {
    pub adresse: String,
    pub zeit: OffsetDateTime,
}

/// Prüft einen relativen Dokumentpfad aus einer `changes.csv`
/// (`2026/wid-sec-w-2026-5424.json`, `ssa-579716.json`). Er wird Teil der
/// URL: nur Buchstaben, Ziffern, `-_.+/`, keine leeren oder mit Punkt
/// beginnenden Teile (also kein `..`, kein führendes `/`, kein `//`), Endung
/// `.json`.
pub fn pfad_sicher(pfad: &str) -> bool {
    !pfad.is_empty()
        && pfad.len() <= ADRESSE_MAX
        && pfad.ends_with(".json")
        && pfad
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'+' | b'/'))
        && pfad
            .split('/')
            .all(|t| !t.is_empty() && !t.starts_with('.'))
}

/// Zerlegt eine `changes.csv` (ohne Kopfzeile, zwei Spalten in
/// Anführungszeichen: Pfad und Zeitpunkt). Zeilen, deren Pfad `gueltig` nicht
/// besteht oder deren Zeit unlesbar ist, werden übersprungen und gezählt; ohne
/// eine gültige Zeile ist die Liste ein Fehler (etwa eine HTML-Seite).
pub fn aenderungen_mit(
    bytes: &[u8],
    gueltig: impl Fn(&str) -> bool,
) -> Ergebnis<(Vec<Listeneintrag>, usize)> {
    let text = std::str::from_utf8(bytes).map_err(|e| format(format!("changes.csv: {e}")))?;
    let mut eintraege = Vec::new();
    let mut falsch = 0usize;
    for zeile in text.lines() {
        let zeile = zeile.trim();
        if zeile.is_empty() {
            continue;
        }
        let mut spalten = zeile.split(',').map(|s| s.trim().trim_matches('"'));
        let (Some(pfad), Some(zeitpunkt)) = (spalten.next(), spalten.next()) else {
            falsch += 1;
            continue;
        };
        match (gueltig(pfad), zeit::zeitpunkt(zeitpunkt)) {
            (true, Ok(zeit)) => eintraege.push(Listeneintrag {
                adresse: pfad.to_owned(),
                zeit,
            }),
            _ => falsch += 1,
        }
    }
    if eintraege.is_empty() {
        return Err(format(format!(
            "changes.csv: keine gültige Zeile ({falsch} unbrauchbar)"
        )));
    }
    Ok((eintraege, falsch))
}

/// Prüft eine absolute Dokumentadresse aus einem Feed (Form, nicht Ziel; das
/// Ziel prüft der Abrufer gegen die Adresse des Feeds).
pub fn adresse_form_gueltig(url: &str) -> bool {
    (url.starts_with("https://") || url.starts_with("http://"))
        && url.len() <= ADRESSE_MAX
        && url.ends_with(".json")
        && !url.contains(['?', '#', '\\'])
        && url.bytes().all(|b| b.is_ascii_graphic())
}

#[derive(Deserialize)]
struct RolieDatei {
    feed: RolieFeed,
}

#[derive(Deserialize)]
struct RolieFeed {
    #[serde(default)]
    entry: Vec<RolieEintrag>,
}

#[derive(Deserialize)]
struct RolieEintrag {
    #[serde(default)]
    updated: Option<String>,
    #[serde(default)]
    content: Option<RolieInhalt>,
    #[serde(default)]
    link: Vec<RolieLink>,
}

#[derive(Deserialize)]
struct RolieInhalt {
    #[serde(default)]
    src: Option<String>,
}

#[derive(Deserialize)]
struct RolieLink {
    #[serde(default)]
    rel: Option<String>,
    #[serde(default)]
    href: Option<String>,
}

/// Zerlegt einen ROLIE-Feed (`{"feed": {"entry": [...]}}`): je Eintrag die
/// Adresse (`content.src`, sonst Link `self`) und `updated`. Einträge ohne
/// brauchbare Adresse oder Zeit werden übersprungen und gezählt. Ein leerer
/// Feed ist gültig (neuer Anbieter), ein Feed ohne `feed` ein Fehler.
pub fn rolie_liste(bytes: &[u8]) -> Ergebnis<(Vec<Listeneintrag>, usize)> {
    let d: RolieDatei =
        serde_json::from_slice(bytes).map_err(|e| ParseFehler::Json(format!("ROLIE: {e}")))?;
    let mut eintraege = Vec::new();
    let mut falsch = 0usize;
    for e in d.feed.entry {
        let adresse = e.content.and_then(|c| c.src).or_else(|| {
            e.link
                .into_iter()
                .find(|l| l.rel.as_deref() == Some("self"))
                .and_then(|l| l.href)
        });
        let zeit = e.updated.as_deref().and_then(|t| zeit::zeitpunkt(t).ok());
        match (adresse, zeit) {
            (Some(a), Some(zeit)) if adresse_form_gueltig(&a) => {
                eintraege.push(Listeneintrag { adresse: a, zeit });
            }
            _ => falsch += 1,
        }
    }
    Ok((eintraege, falsch))
}

/// Jahr aus dem Pfad einer Dokumentadresse (letzter Pfadteil mit genau vier
/// Ziffern zwischen 1990 und 2100 vor dem Dateinamen), sonst `None`.
pub fn jahr_aus_pfad(adresse: &str) -> Option<u16> {
    let pfad = adresse.split_once("://").map_or(adresse, |(_, r)| r);
    let mut teile: Vec<&str> = pfad.split('/').collect();
    teile.pop();
    teile.iter().rev().find_map(|t| {
        (t.len() == 4 && t.bytes().all(|b| b.is_ascii_digit()))
            .then(|| t.parse::<u16>().ok())
            .flatten()
            .filter(|j| (1990..=2100).contains(j))
    })
}

/// Stabiler Streuwert (FNV-1a, 64 Bit) eines Dateinamens, für die Aufteilung
/// des Erstbestands in Teile (`streuwert % teile == teil`).
pub fn streuwert(adresse: &str) -> u64 {
    let name = adresse.rsplit('/').next().unwrap_or(adresse);
    name.to_ascii_lowercase()
        .bytes()
        .fold(0xcbf2_9ce4_8422_2325u64, |h, b| {
            (h ^ u64::from(b)).wrapping_mul(0x0100_0000_01b3)
        })
}

// ---------------------------------------------------------------------------
// Aggregator und Anbieter-Metadaten.

/// Ein Anbieter oder Herausgeber im Aggregator.
#[derive(Debug, Clone, PartialEq)]
pub struct AggregatorEintrag {
    /// Adresse der `provider-metadata.json`.
    pub metadaten: String,
    pub name: String,
    pub namespace: Option<String>,
    pub rolle: Option<String>,
}

#[derive(Deserialize)]
struct AggregatorDatei {
    #[serde(default)]
    csaf_providers: Vec<AggregatorAnbieter>,
    #[serde(default)]
    csaf_publishers: Vec<AggregatorAnbieter>,
}

#[derive(Deserialize)]
struct AggregatorAnbieter {
    metadata: AggregatorMeta,
}

#[derive(Deserialize)]
struct AggregatorMeta {
    url: String,
    #[serde(default)]
    role: Option<String>,
    #[serde(default)]
    publisher: Option<Herausgeber>,
}

#[derive(Deserialize, Default)]
struct Herausgeber {
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    namespace: Option<String>,
}

/// Zerlegt ein `aggregator.json`: Anbieter, dann Herausgeber.
pub fn aggregator(bytes: &[u8]) -> Ergebnis<Vec<AggregatorEintrag>> {
    let d: AggregatorDatei =
        serde_json::from_slice(bytes).map_err(|e| ParseFehler::Json(format!("Aggregator: {e}")))?;
    let alle: Vec<AggregatorEintrag> = d
        .csaf_providers
        .into_iter()
        .chain(d.csaf_publishers)
        .map(|a| {
            let p = a.metadata.publisher.unwrap_or_default();
            AggregatorEintrag {
                metadaten: a.metadata.url,
                name: p.name.unwrap_or_default(),
                namespace: p.namespace,
                rolle: a.metadata.role,
            }
        })
        .collect();
    if alle.is_empty() {
        return Err(format("Aggregator: weder Anbieter noch Herausgeber"));
    }
    Ok(alle)
}

/// Host einer absoluten Adresse (ohne Port, klein geschrieben).
pub fn host(url: &str) -> Option<String> {
    let rest = url.split_once("://")?.1;
    let autoritaet = rest.split(['/', '?', '#']).next()?;
    let ohne_nutzer = autoritaet.rsplit('@').next()?;
    let h = if ohne_nutzer.starts_with('[') {
        ohne_nutzer.split(']').next()?.trim_start_matches('[')
    } else {
        ohne_nutzer.split(':').next()?
    };
    (!h.is_empty()).then(|| h.to_ascii_lowercase())
}

/// Zweistufige Endungen, unter denen die registrierte Domain drei Teile hat
/// (`example.co.uk`).
const ZWEITE_STUFE: [&str; 7] = ["co", "com", "net", "org", "gov", "ac", "edu"];

/// Registrierte Domain eines Hosts (Näherung: die letzten zwei Teile, bei
/// Länderendungen mit `co`/`com`/… drei), `None` bei IP-Adressen.
pub fn registrierte_domain(host: &str) -> Option<String> {
    let teile: Vec<&str> = host.trim_end_matches('.').split('.').collect();
    if teile.len() < 2
        || host.contains(':')
        || teile.iter().all(|t| t.bytes().all(|b| b.is_ascii_digit()))
    {
        return None;
    }
    let n = teile.len();
    let k = if n >= 3 && teile[n - 1].len() == 2 && ZWEITE_STUFE.contains(&teile[n - 2]) {
        3
    } else {
        2
    };
    Some(teile[n - k..].join("."))
}

/// Kennung einer Domain: ihr erster Teil (`cert-portal.siemens.com` →
/// `siemens`, `www.se.com` → `se`).
pub fn kennung_aus_host(host: &str) -> Option<String> {
    registrierte_domain(host).and_then(|d| d.split('.').next().map(str::to_owned))
}

/// Kennungen eines Aggregator-Eintrags: aus der Metadaten-Adresse und aus
/// `publisher.namespace` (Herausgeber, deren Metadaten beim Aggregator
/// gespiegelt liegen, findet man so über ihre eigene Domain). Bei reinen
/// Herausgebern (`csaf_publisher`) mit Namespace zählt nur dieser, denn ihre
/// Metadaten liegen meist auf dem Host des Aggregators.
pub fn kennungen(e: &AggregatorEintrag) -> BTreeSet<String> {
    let gespiegelt = e.rolle.as_deref() == Some("csaf_publisher") && e.namespace.is_some();
    let metadaten = (!gespiegelt).then_some(e.metadaten.as_str());
    [metadaten, e.namespace.as_deref()]
        .into_iter()
        .flatten()
        .filter_map(host)
        .filter_map(|h| kennung_aus_host(&h))
        .collect()
}

/// Prüft eine Anbieterkennung im Parametersatz (`siemens`, `se`, `cert-bund`).
pub fn kennung_gueltig(k: &str) -> bool {
    (1..=63).contains(&k.len())
        && k.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

/// Eine Dokumentliste eines Anbieters.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Dokumentliste {
    /// Verzeichnis mit `changes.csv` (Adresse endet auf `/`).
    Verzeichnis(String),
    /// ROLIE-Feed.
    Rolie(String),
}

/// Ausgewertete `provider-metadata.json`.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct Metadaten {
    pub name: Option<String>,
    pub listen: Vec<Dokumentliste>,
    /// Übergangene Listen mit Grund (fürs Protokoll).
    pub uebergangen: Vec<String>,
}

#[derive(Deserialize)]
struct MetadatenDatei {
    #[serde(default)]
    publisher: Option<Herausgeber>,
    #[serde(default)]
    distributions: Vec<Verteilung>,
}

#[derive(Deserialize)]
struct Verteilung {
    #[serde(default)]
    directory_url: Option<String>,
    #[serde(default)]
    rolie: Option<Rolie>,
}

#[derive(Deserialize)]
struct Rolie {
    #[serde(default)]
    feeds: Vec<RolieVerweis>,
}

#[derive(Deserialize)]
struct RolieVerweis {
    url: String,
    #[serde(default)]
    tlp_label: Option<String>,
}

/// Pfadteile, an denen ein nicht öffentliches Verzeichnis zu erkennen ist.
const NICHT_OEFFENTLICH: [&str; 3] = ["green", "amber", "red"];

fn pfadteile(url: &str) -> Vec<String> {
    let rest = url.split_once("://").map_or(url, |(_, r)| r);
    rest.split('/')
        .skip(1)
        .map(str::to_ascii_lowercase)
        .collect()
}

fn ist_vex(url: &str) -> bool {
    pfadteile(url).iter().any(|t| t.contains("vex"))
}

/// Wertet eine `provider-metadata.json` aus (siehe Moduldoku: nur
/// TLP:WHITE/CLEAR, keine VEX-Listen, Verzeichnisse vor Feeds).
pub fn metadaten(bytes: &[u8]) -> Ergebnis<Metadaten> {
    let d: MetadatenDatei = serde_json::from_slice(bytes)
        .map_err(|e| ParseFehler::Json(format!("provider-metadata: {e}")))?;
    let mut m = Metadaten {
        name: d.publisher.and_then(|p| p.name),
        ..Default::default()
    };
    let mut verzeichnisse = Vec::new();
    let mut feeds = Vec::new();
    for v in d.distributions {
        if let Some(url) = v.directory_url {
            let teile = pfadteile(&url);
            if teile
                .iter()
                .any(|t| NICHT_OEFFENTLICH.contains(&t.as_str()))
            {
                m.uebergangen.push(format!("{url}: nicht TLP:WHITE"));
            } else if ist_vex(&url) {
                m.uebergangen.push(format!("{url}: VEX"));
            } else {
                let url = if url.ends_with('/') {
                    url
                } else {
                    format!("{url}/")
                };
                verzeichnisse.push(Dokumentliste::Verzeichnis(url));
            }
        }
        for f in v.rolie.map(|r| r.feeds).unwrap_or_default() {
            let tlp = f.tlp_label.as_deref().map(str::to_ascii_uppercase);
            if !matches!(tlp.as_deref(), Some("WHITE" | "CLEAR")) {
                m.uebergangen.push(format!(
                    "{}: TLP {}",
                    f.url,
                    f.tlp_label.as_deref().unwrap_or("fehlt")
                ));
            } else if ist_vex(&f.url) {
                m.uebergangen.push(format!("{}: VEX", f.url));
            } else {
                feeds.push(Dokumentliste::Rolie(f.url));
            }
        }
    }
    m.listen = if verzeichnisse.is_empty() {
        feeds
    } else {
        verzeichnisse
    };
    m.listen.dedup();
    if m.listen.is_empty() {
        return Err(format(format!(
            "provider-metadata: keine öffentliche Dokumentliste ({})",
            m.uebergangen.join("; ")
        )));
    }
    Ok(m)
}

// ---------------------------------------------------------------------------
// Advisory, allgemein.

/// Prüft eine `tracking.id` als Schlüssel: nicht leer, ohne Rand- und
/// Steuerzeichen, höchstens 128 Zeichen.
pub fn tracking_id_gueltig(id: &str) -> bool {
    !id.is_empty() && id.len() <= 128 && id.trim() == id && !id.chars().any(char::is_control)
}

/// Höchster CVSS (v4/v3 vor v2) aus Bewertungen: (Basiswert, Eintrag).
fn cvss_hoechster<'x>(scores: impl Iterator<Item = &'x Bewertung<'x>>) -> Option<Value> {
    let mut best: Option<(u8, f64, Value)> = None;
    for b in scores {
        for (rang, v) in [(2u8, &b.cvss_v4), (2, &b.cvss_v3), (1, &b.cvss_v2)] {
            let Some(v) = v else { continue };
            let Some(basis) = v.get("baseScore").and_then(Value::as_f64) else {
                continue;
            };
            let besser = best
                .as_ref()
                .is_none_or(|(r, s, _)| (rang, basis) > (*r, *s));
            if besser {
                let mut e = Map::new();
                optional(&mut e, "version", v.get("version").cloned());
                e.insert("basis".into(), j!(basis));
                optional(&mut e, "schweregrad", v.get("baseSeverity").cloned());
                optional(&mut e, "vektor", v.get("vectorString").cloned());
                best = Some((rang, basis, Value::Object(e)));
            }
        }
    }
    best.map(|(_, _, v)| v)
}

/// Produkt-ID → Name aus dem ganzen Baum (alle Zweigkategorien,
/// `full_product_names`, Beziehungen).
fn produktnamen<'d>(baum: &'d Produktbaum<'_>) -> HashMap<&'d str, &'d str> {
    fn zweige<'d>(liste: &'d [Zweig<'_>], ziel: &mut HashMap<&'d str, &'d str>, tiefe: usize) {
        if tiefe > 16 {
            return;
        }
        for z in liste {
            if let Some(p) = &z.product {
                ziel.entry(p.product_id.as_ref()).or_insert(p.name.as_ref());
            }
            zweige(&z.branches, ziel, tiefe + 1);
        }
    }
    let mut namen = HashMap::new();
    zweige(&baum.branches, &mut namen, 0);
    for p in &baum.full_product_names {
        namen
            .entry(p.product_id.as_ref())
            .or_insert(p.name.as_ref());
    }
    for b in &baum.relationships {
        if let Some(n) = &b.full_product_name.name {
            namen
                .entry(b.full_product_name.product_id.as_ref())
                .or_insert(n.as_ref());
        }
    }
    namen
}

fn gekuerzt(text: &str, hoechstens: usize) -> String {
    match text.char_indices().nth(hoechstens) {
        Some((pos, _)) => format!("{}…", &text[..pos]),
        None => text.to_owned(),
    }
}

/// Zerlegt ein beliebiges CSAF-2.0-Dokument: ein Satz, Schlüssel
/// `tracking.id`, mit `praefix` als `<praefix>:<tracking.id>`.
pub fn advisory_zerlegen(bytes: &[u8], praefix: Option<&str>) -> Ergebnis<Zerlegung> {
    let d = lesen(bytes)?;
    let k = &d.document;
    let t = &k.tracking;
    let id = t.id.as_ref();
    if !tracking_id_gueltig(id) {
        return Err(format(format!("CSAF: ungültige tracking.id '{id}'")));
    }
    let mut m = Map::new();
    m.insert("id".into(), j!(id));
    if let Some(p) = praefix {
        m.insert("anbieter".into(), j!(p));
    }
    optional(&mut m, "titel", k.title.as_ref().map(|v| j!(v)));
    optional(&mut m, "kategorie", k.category.as_ref().map(|v| j!(v)));
    optional(&mut m, "sprache", k.lang.as_ref().map(|v| j!(v)));
    optional(
        &mut m,
        "herausgeber",
        k.publisher.as_ref().and_then(|p| p.get("name")).cloned(),
    );
    optional(&mut m, "version", t.version.as_ref().map(|v| j!(v)));
    optional(&mut m, "status", t.status.as_ref().map(|v| j!(v)));
    optional(
        &mut m,
        "erstveroeffentlicht",
        t.initial_release_date.as_ref().map(|v| j!(v)),
    );
    optional(
        &mut m,
        "aktualisiert",
        t.current_release_date.as_ref().map(|v| j!(v)),
    );
    optional(
        &mut m,
        "tlp",
        k.distribution
            .as_ref()
            .and_then(|v| v.pointer("/tlp/label"))
            .cloned(),
    );
    let cvss_max = cvss_hoechster(d.vulnerabilities.iter().flat_map(|s| &s.scores));
    let gesamt = k
        .aggregate_severity
        .as_ref()
        .and_then(|s| s.get("text"))
        .and_then(Value::as_str)
        .filter(|s| !s.trim().is_empty());
    if let Some(s) = gesamt {
        m.insert("schweregrad".into(), j!(s));
        m.insert("schweregrad_quelle".into(), j!("aggregate_severity"));
    } else if let Some(s) = cvss_max.as_ref().and_then(|c| c.get("schweregrad")) {
        m.insert("schweregrad".into(), s.clone());
        m.insert("schweregrad_quelle".into(), j!("cvss"));
    }
    optional(&mut m, "cvss_max", cvss_max);
    let cves: BTreeSet<&str> = d
        .vulnerabilities
        .iter()
        .filter_map(|s| s.cve.as_deref())
        .filter(|c| cve_id_gueltig(c))
        .collect();
    m.insert("cves".into(), j!(cves));
    let zusammenfassung = k
        .notes
        .iter()
        .find(|n| n.get("category").and_then(Value::as_str) == Some("summary"))
        .and_then(|n| n.get("text"))
        .and_then(Value::as_str)
        .map(|s| j!(gekuerzt(s, ZUSAMMENFASSUNG_MAX)));
    optional(&mut m, "zusammenfassung", zusammenfassung);
    let schwachstellen: Vec<Value> = d
        .vulnerabilities
        .iter()
        .take(SCHWACHSTELLEN_MAX)
        .map(|s| {
            let mut v = Map::new();
            optional(&mut v, "cve", s.cve.as_ref().map(|c| j!(c)));
            optional(&mut v, "titel", s.title.as_ref().map(|c| j!(c)));
            optional(&mut v, "cwe", s.cwe.clone());
            optional(&mut v, "cvss", cvss_hoechster(s.scores.iter()));
            Value::Object(v)
        })
        .collect();
    liste(&mut m, "schwachstellen", schwachstellen);
    let namen = produktnamen(&d.product_tree);
    let mut je_status: BTreeMap<&str, BTreeSet<&str>> = BTreeMap::new();
    for s in &d.vulnerabilities {
        for (kat, ids) in &s.product_status {
            let ziel = je_status.entry(kat.as_ref()).or_default();
            for id in ids {
                ziel.insert(namen.get(id.as_ref()).copied().unwrap_or(id.as_ref()));
            }
        }
    }
    let mut produkte = Map::new();
    let mut anzahl = Map::new();
    for (kat, n) in &je_status {
        anzahl.insert((*kat).into(), j!(n.len()));
        produkte.insert(
            (*kat).into(),
            j!(n.iter().take(PRODUKTE_MAX).collect::<Vec<_>>()),
        );
    }
    if !produkte.is_empty() {
        m.insert("produkte".into(), Value::Object(produkte));
        m.insert("anzahl_produkte".into(), Value::Object(anzahl));
    }
    let referenzen: Vec<Value> = k
        .references
        .iter()
        .take(REFERENZEN_MAX)
        .map(|r| {
            let mut e = Map::new();
            for f in ["url", "summary", "category"] {
                optional(&mut e, f, r.get(f).cloned());
            }
            Value::Object(e)
        })
        .collect();
    liste(&mut m, "referenzen", referenzen);
    let quellzeit = [&t.current_release_date, &t.initial_release_date]
        .into_iter()
        .flatten()
        .find_map(|z| zeit::zeitpunkt(z).ok())
        .or_else(|| {
            t.revision_history
                .iter()
                .filter_map(|r| zeit::zeitpunkt(&r.date).ok())
                .max()
        });
    let schluessel = match praefix {
        Some(p) => format!("{p}:{id}"),
        None => id.to_owned(),
    };
    let mut z = Zerlegung::default();
    if d.vulnerabilities.is_empty() {
        z.warnungen.push(format!(
            "CSAF {schluessel}: keine Schwachstelle im Dokument"
        ));
    }
    z.saetze.push(Satz {
        schluessel,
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
        for gut in [
            "2026/wid-sec-w-2026-5424.json",
            "ssa-579716.json",
            "2026/sevd-2026-341-01.json",
            "2026/opensuse-su-2026_22567-1.json",
            "2026/pan-sa-2026-0005.json",
        ] {
            assert!(pfad_sicher(gut), "{gut}");
        }
        for falsch in [
            "",
            "../x.json",
            "2026/../x.json",
            "/2026/x.json",
            "2026//x.json",
            "2026/x.json?a=1",
            "2026/.x.json",
            "2026/x.txt",
            "https://x/y.json",
            "2026/x y.json",
        ] {
            assert!(!pfad_sicher(falsch), "{falsch}");
        }
    }

    #[test]
    fn domains_und_kennungen() {
        assert_eq!(
            host("https://User@Cert-Portal.Siemens.com:443/a?b").as_deref(),
            Some("cert-portal.siemens.com")
        );
        assert_eq!(host("http://[::1]:8080/x").as_deref(), Some("::1"));
        assert_eq!(kennung_aus_host("www.se.com").as_deref(), Some("se"));
        assert_eq!(kennung_aus_host("psirt.abb.com").as_deref(), Some("abb"));
        assert_eq!(
            registrierte_domain("a.b.example.co.uk").as_deref(),
            Some("example.co.uk")
        );
        assert_eq!(registrierte_domain("127.0.0.1"), None);
        assert_eq!(registrierte_domain("::1"), None);
        assert_eq!(registrierte_domain("localhost"), None);
        let e = AggregatorEintrag {
            metadaten: "https://aggregator.cert-bund.de/x/provider-metadata.json".into(),
            name: "X".into(),
            namespace: Some("https://www.hitachienergy.com".into()),
            rolle: None,
        };
        assert_eq!(
            kennungen(&e).into_iter().collect::<Vec<_>>(),
            ["cert-bund", "hitachienergy"]
        );
        assert!(kennung_gueltig("cert-bund"));
        assert!(!kennung_gueltig("Siemens"));
        assert!(!kennung_gueltig(""));
    }

    #[test]
    fn jahre_und_streuwert() {
        assert_eq!(jahr_aus_pfad("2026/wid-sec-w-2026-5424.json"), Some(2026));
        assert_eq!(
            jahr_aus_pfad("https://psirt.abb.com/csaf/2025/x.json"),
            Some(2025)
        );
        assert_eq!(
            jahr_aus_pfad("https://cert-portal.siemens.com/productcert/csaf/ssa-1.json"),
            None
        );
        assert_eq!(jahr_aus_pfad("1234/x.json"), None);
        assert_eq!(
            streuwert("2026/A.json"),
            streuwert("https://h/x/2026/a.json")
        );
        assert_ne!(streuwert("a.json"), streuwert("b.json"));
    }

    #[test]
    fn aenderungsliste_mit_versatz_ohne_doppelpunkt() {
        let csv = b"\"2026/wid-sec-w-2026-5424.json\",\"2026-12-17T23:00:00+0000\"\n\
                    \"../x.json\",\"2026-12-17T23:00:00+0000\"\n";
        let (e, falsch) = aenderungen_mit(csv, pfad_sicher).unwrap();
        assert_eq!(falsch, 1);
        assert_eq!(e[0].adresse, "2026/wid-sec-w-2026-5424.json");
        assert!(aenderungen_mit(b"<html></html>", pfad_sicher).is_err());
    }

    #[test]
    fn dokumentadressen() {
        assert!(adresse_form_gueltig("https://a.example/csaf/2026/x.json"));
        assert!(!adresse_form_gueltig("file:///etc/x.json"));
        assert!(!adresse_form_gueltig("https://a.example/x.json?y"));
        assert!(!adresse_form_gueltig("https://a.example/x y.json"));
        assert!(!adresse_form_gueltig("https://a.example/x.html"));
    }
}
