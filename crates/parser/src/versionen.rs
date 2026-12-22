//! Betroffene Versionen aus NVD-Sätzen: Regeln lesen und gegen eine Version
//! prüfen.
//!
//! Ein NVD-Satz (API 2.0) nennt betroffene Versionen an zwei Stellen: als
//! CPE-Bereiche in `configurations` (Quelle `nvd`) und als Angaben von
//! Hersteller und ADP im CVE-Schema 5 in `affected` (Quelle `cna`). Neue CVEs
//! haben meist nur die zweite, alte oft nur die erste.
//!
//! Grundsatz: Was sich nicht lesen oder vergleichen lässt, wird `Unklar`,
//! nie still „nicht betroffen".
//!
//! Ändern sich die Regeln ([`angaben`]), muss die Tabelle `cve_betroffen`
//! samt `cve_betroffen_stand` geleert werden.

use std::cmp::Ordering;

use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Längste Versionsangabe, die gelesen wird.
pub const VERSION_MAX: usize = 64;

#[derive(Debug, Clone, PartialEq, Eq)]
enum Teil {
    /// Vorabversion mit Rang, vor der Endversion.
    Vor(u8),
    Zahl(u64),
    /// Zusatz nach der Endversion (`k`, `p`, `sp`).
    Nach(String),
    /// Unbekanntes Wort: nur auf Gleichheit vergleichbar.
    Fremd(String),
}

/// Gelesene Version. `*` als letzter Block steht für „jede Fortsetzung".
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Version {
    /// Führende Zahlen ohne Nullen am Ende; `u64::MAX` steht für `*`.
    zahlen: Vec<u64>,
    rest: Vec<Teil>,
}

/// Wörter, die eine Angabe zum Satz machen statt zur Version.
const SATZWOERTER: [&str; 15] = [
    "and", "or", "to", "through", "thru", "before", "prior", "earlier", "below", "later", "all",
    "versions", "than", "up", "until",
];

impl Version {
    /// `None`, wenn der Text keine vergleichbare Version ist (auch Commits).
    pub fn lesen(text: &str) -> Option<Self> {
        let t = text.trim().to_lowercase();
        let t = t.strip_prefix("version").unwrap_or(&t).trim_start();
        let t = match t.strip_prefix('v') {
            Some(r) => r.trim_start_matches(['.', ' ']),
            None => t,
        };
        // Build-Angabe nach SemVer zählt nicht.
        let t = t.split('+').next()?.trim();
        if t.len() > VERSION_MAX || !t.starts_with(|c: char| c.is_ascii_digit()) {
            return None;
        }
        if t.len() >= 10
            && t.bytes().all(|b| b.is_ascii_hexdigit())
            && t.bytes().any(|b| b.is_ascii_alphabetic())
        {
            return None;
        }
        let mut stuecke: Vec<&str> = Vec::new();
        for block in t.split(['.', '-', '_', ' ', '(', ')', '~']) {
            let mut rest = block;
            while let Some(c) = rest.chars().next() {
                let ende = if c == '*' {
                    1
                } else if c.is_ascii_digit() {
                    rest.find(|c: char| !c.is_ascii_digit())
                        .unwrap_or(rest.len())
                } else if c.is_ascii_alphabetic() {
                    rest.find(|c: char| !c.is_ascii_alphabetic())
                        .unwrap_or(rest.len())
                } else {
                    return None;
                };
                stuecke.push(&rest[..ende]);
                rest = &rest[ende..];
            }
        }
        let mut zahlen = Vec::new();
        let mut rest = Vec::new();
        for (i, s) in stuecke.iter().enumerate() {
            let letztes = i + 1 == stuecke.len();
            let teil = if s.starts_with(|c: char| c.is_ascii_digit()) {
                Teil::Zahl(s.parse().ok().filter(|n| *n < u64::MAX)?)
            } else if *s == "*" || (*s == "x" && letztes) {
                if !letztes || !rest.is_empty() {
                    return None;
                }
                Teil::Zahl(u64::MAX)
            } else if SATZWOERTER.contains(s) {
                return None;
            } else {
                let zahl_folgt = stuecke
                    .get(i + 1)
                    .is_some_and(|n| n.starts_with(|c: char| c.is_ascii_digit()));
                match *s {
                    "release" | "final" | "ga" | "lts" | "esr" | "stable" => continue,
                    "dev" | "snapshot" | "nightly" => Teil::Vor(0),
                    "alpha" => Teil::Vor(1),
                    "a" if zahl_folgt => Teil::Vor(1),
                    "beta" | "pre" | "preview" => Teil::Vor(2),
                    "b" if zahl_folgt => Teil::Vor(2),
                    "rc" => Teil::Vor(3),
                    "p" | "patch" | "pl" => Teil::Nach("p".into()),
                    "u" | "update" => Teil::Nach("u".into()),
                    "hf" | "hotfix" => Teil::Nach("hf".into()),
                    "sp" | "cu" | "build" | "rev" | "post" => Teil::Nach((*s).into()),
                    // OpenSSL zählt nach 1.0.2z mit za, zb … weiter.
                    s if s.len() == 1 || (s.len() == 2 && s.starts_with('z')) => {
                        Teil::Nach(s.into())
                    }
                    s => Teil::Fremd(s.into()),
                }
            };
            match teil {
                Teil::Zahl(n) if rest.is_empty() => zahlen.push(n),
                t => rest.push(t),
            }
        }
        while zahlen.last() == Some(&0) {
            zahlen.pop();
        }
        Some(Self { zahlen, rest })
    }

    fn offen(&self) -> bool {
        self.zahlen.last() == Some(&u64::MAX)
    }

    /// `7.4.*` als Untergrenze: `7.4`.
    fn ohne_stern(mut self) -> Self {
        if self.offen() {
            self.zahlen.pop();
        }
        self
    }

    /// Jahreszahl als erster Block (Datum oder Jahresversion).
    fn jahr(&self) -> bool {
        matches!(self.zahlen.first(), Some(1990..=2100))
    }

    /// `None`, wenn sich die Reihenfolge nicht bestimmen lässt.
    pub fn vergleichen(&self, b: &Self) -> Option<Ordering> {
        for i in 0..self.zahlen.len().max(b.zahlen.len()) {
            let z = |v: &Self| v.zahlen.get(i).copied().unwrap_or(0);
            match z(self).cmp(&z(b)) {
                Ordering::Equal => {}
                o => return Some(o),
            }
        }
        // Vorab < Ende (= 0) < Zusatz < Zahl
        let rang = |t: Option<&Teil>| match t {
            Some(Teil::Vor(_)) => 0,
            None | Some(Teil::Zahl(0)) => 1,
            Some(Teil::Nach(_)) => 2,
            Some(Teil::Zahl(_)) => 3,
            Some(Teil::Fremd(_)) => 4,
        };
        for i in 0..self.rest.len().max(b.rest.len()) {
            let (x, y) = (self.rest.get(i), b.rest.get(i));
            if x == y {
                continue;
            }
            let o = match (x, y) {
                (Some(Teil::Fremd(_)), _) | (_, Some(Teil::Fremd(_))) => return None,
                (Some(Teil::Vor(m)), Some(Teil::Vor(n))) => m.cmp(n),
                (Some(Teil::Zahl(m)), Some(Teil::Zahl(n))) => m.cmp(n),
                (Some(Teil::Nach(m)), Some(Teil::Nach(n))) => {
                    let buchstabe = |s: &str| s.len() == 1 || s.starts_with('z');
                    if !buchstabe(m) || !buchstabe(n) {
                        return None;
                    }
                    m.cmp(n)
                }
                _ => rang(x).cmp(&rang(y)),
            };
            if o != Ordering::Equal {
                return Some(o);
            }
        }
        Some(Ordering::Equal)
    }
}

fn falsch(b: &bool) -> bool {
    !*b
}

/// Eine Versionsregel; ohne Grenzen und ohne `genau` gilt sie für alle Versionen.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Regel {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub genau: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub von: Option<String>,
    /// `von` selbst gehört nicht dazu.
    #[serde(skip_serializing_if = "falsch")]
    pub von_ohne: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bis: Option<String>,
    /// `bis` selbst gehört nicht dazu (die erste behobene Version).
    #[serde(skip_serializing_if = "falsch")]
    pub bis_ohne: bool,
    /// Die Regel nennt Versionen, die nicht betroffen sind.
    #[serde(skip_serializing_if = "falsch")]
    pub heil: bool,
    /// Nur zusammen mit anderen Produkten verwundbar (CPE-Knoten mit AND).
    #[serde(skip_serializing_if = "falsch")]
    pub kombination: bool,
    /// Wechsel innerhalb des Bereichs: ab dieser Version betroffen (`true`)
    /// oder behoben (`false`).
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub wechsel: Vec<(String, bool)>,
    /// Angabe, die sich nicht lesen ließ, im Wortlaut.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub unklar: Option<String>,
}

/// Was für Versionen gilt, die keine Regel trifft.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Standard {
    Betroffen,
    Nicht,
    Offen,
}

/// Zusammengehörige Regeln einer Quelle zu einem Produkt.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Angabe {
    pub standard: Standard,
    pub regeln: Vec<Regel>,
}

/// Alle Angaben einer Quelle (`nvd` oder `cna`) zu einem Produkt.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Produktangabe {
    pub quelle: &'static str,
    /// Hersteller und Produkt im Wortlaut der Quelle.
    pub hersteller: String,
    pub produkt: String,
    pub angaben: Vec<Angabe>,
}

fn text<'a>(v: &'a Value, feld: &str) -> &'a str {
    v.get(feld).and_then(Value::as_str).unwrap_or("").trim()
}

fn liste<'a>(v: &'a Value, feld: &str) -> &'a [Value] {
    v.get(feld)
        .and_then(Value::as_array)
        .map_or(&[], Vec::as_slice)
}

/// Felder einer CPE-2.3-Zeichenkette ohne `cpe:2.3:` (`\:` ist maskiert).
fn cpe_felder(cpe: &str) -> Vec<String> {
    let mut teile = vec![String::new()];
    let mut zeichen = cpe.chars();
    while let Some(c) = zeichen.next() {
        let Some(t) = teile.last_mut() else { break };
        match c {
            '\\' => t.extend(zeichen.next()),
            ':' => teile.push(String::new()),
            c => t.push(c),
        }
    }
    teile.drain(..teile.len().min(2));
    teile
}

fn cpe_regel(m: &Value, felder: &[String], kombination: bool, negiert: bool) -> Regel {
    let feld = |i: usize| felder.get(i).map_or("*", String::as_str);
    let grenze = |k: &str| Some(text(m, k).to_owned()).filter(|t| !t.is_empty());
    let mut r = Regel {
        kombination,
        ..Regel::default()
    };
    if negiert {
        r.unklar = Some("negierter CPE-Knoten".into());
        return r;
    }
    match feld(3) {
        "-" => r.unklar = Some("CPE ohne Versionsangabe".into()),
        "*" | "" => {
            r.von = grenze("versionStartIncluding");
            if r.von.is_none() {
                r.von = grenze("versionStartExcluding");
                r.von_ohne = r.von.is_some();
            }
            r.bis = grenze("versionEndIncluding");
            if r.bis.is_none() {
                r.bis = grenze("versionEndExcluding");
                r.bis_ohne = r.bis.is_some();
            }
        }
        v => {
            r.genau = Some(match feld(4) {
                "*" | "-" | "" => v.to_owned(),
                update => format!("{v} {update}"),
            });
        }
    }
    r
}

/// Beginn eines Bereichs, der „von Anfang an" meint.
fn ohne_beginn(t: &str) -> bool {
    matches!(t, "" | "0" | "*" | "-") || !t.contains(|c: char| c.is_ascii_digit())
}

/// Einzelangabe einer CNA, auch als Text (`>= 1.0, < 1.3`, `before 5.2`,
/// `7.4.0 through 7.4.2`, `3.1 and earlier`).
fn freitext(roh: &str, produkt: &str) -> Vec<Regel> {
    let klein = roh.trim().to_lowercase();
    let ohne_name = klein
        .strip_prefix(&produkt.to_lowercase())
        .filter(|r| r.starts_with(' '))
        .unwrap_or(&klein)
        .trim();
    let t = ohne_name
        .strip_prefix("versions ")
        .or_else(|| ohne_name.strip_prefix("version "))
        .unwrap_or(ohne_name)
        .trim();
    let unklar = || {
        vec![Regel {
            unklar: Some(roh.trim().chars().take(120).collect()),
            ..Regel::default()
        }]
    };
    let lesbar = |v: &str| Version::lesen(v).is_some();
    if matches!(t, "*" | "all" | "all versions" | "versions") {
        return vec![Regel::default()];
    }
    if t.starts_with(['<', '>', '=']) {
        let mut r = Regel::default();
        for teil in t.split(',') {
            let teil = teil.trim();
            let (zeichen, wert) = teil.split_at(teil.find(|c| !"<>=".contains(c)).unwrap_or(0));
            let wert = wert.trim();
            if !lesbar(wert) {
                return unklar();
            }
            let wert = Some(wert.to_owned());
            match zeichen {
                "<" => (r.bis, r.bis_ohne) = (wert, true),
                "<=" => (r.bis, r.bis_ohne) = (wert, false),
                ">" => (r.von, r.von_ohne) = (wert, true),
                ">=" => (r.von, r.von_ohne) = (wert, false),
                "=" | "==" => r.genau = wert,
                _ => return unklar(),
            }
        }
        return vec![r];
    }
    for vorsatz in ["before ", "prior to ", "up to ", "through "] {
        if let Some(v) = t.strip_prefix(vorsatz) {
            if !lesbar(v) {
                return unklar();
            }
            return vec![Regel {
                bis: Some(v.trim().to_owned()),
                bis_ohne: matches!(vorsatz, "before " | "prior to "),
                ..Regel::default()
            }];
        }
    }
    for wort in ["earlier", "prior", "below", "before", "older"] {
        let v = [" and ", " or "]
            .iter()
            .find_map(|b| t.strip_suffix(&format!("{b}{wort}")));
        if let Some(v) = v.filter(|v| lesbar(v)) {
            return vec![Regel {
                bis: Some(v.trim().to_owned()),
                ..Regel::default()
            }];
        }
    }
    for trenner in [" through ", " thru ", " to ", " - "] {
        if let Some((v, b)) = t.split_once(trenner)
            && lesbar(v)
            && lesbar(b)
        {
            return vec![Regel {
                von: Some(v.trim().to_owned()),
                bis: Some(b.trim().to_owned()),
                ..Regel::default()
            }];
        }
    }
    let einzeln: Vec<&str> = t.split(',').map(str::trim).collect();
    // `0` allein ist keine Version, sondern eine fehlende Obergrenze.
    if t == "0" || !einzeln.iter().all(|v| lesbar(v)) {
        return unklar();
    }
    einzeln
        .into_iter()
        .map(|v| Regel {
            genau: Some(v.to_owned()),
            ..Regel::default()
        })
        .collect()
}

fn cna_regeln(v: &Value, produkt: &str) -> Vec<Regel> {
    let version = text(v, "version");
    let (unter, bis_ein) = (text(v, "lessThan"), text(v, "lessThanOrEqual"));
    let mut regeln = if unter.is_empty() && bis_ein.is_empty() {
        freitext(version, produkt)
    } else {
        let bis_ohne = !unter.is_empty();
        let bis = if bis_ohne { unter } else { bis_ein };
        let von = Some(version.to_owned()).filter(|t| !ohne_beginn(t));
        let lesbar = |t: &str| Version::lesen(t).is_some();
        let schlecht = von.as_deref().is_some_and(|t| !lesbar(t)) || (bis != "*" && !lesbar(bis));
        // `lessThan` gleich dem Beginn: So meldet Chrome „alles vor X"; die
        // CPE-Bereiche der NVD bestätigen das. Als „nicht betroffen" bleibt
        // die leere Spanne widersinnig.
        let gleich = bis_ohne && von.as_deref() == Some(bis);
        let leer = gleich && text(v, "status") != "affected";
        let von = von.filter(|_| !gleich);
        vec![if schlecht || leer {
            Regel {
                unklar: Some(format!("{version} bis {bis}").chars().take(120).collect()),
                ..Regel::default()
            }
        } else {
            Regel {
                von,
                bis: Some(bis.to_owned()).filter(|t| t != "*"),
                bis_ohne: bis_ohne && bis != "*",
                ..Regel::default()
            }
        }]
    };
    let status = text(v, "status");
    for r in &mut regeln {
        r.heil = status == "unaffected";
        if status == "unknown" {
            r.unklar = Some(format!("{version}: laut Quelle unbekannt"));
        }
        r.wechsel = liste(v, "changes")
            .iter()
            .map(|w| (text(w, "at").to_owned(), text(w, "status") == "affected"))
            .collect();
    }
    regeln
}

/// Versionstypen, deren Werte Commits sind.
fn ist_git(v: &Value) -> bool {
    text(v, "versionType").eq_ignore_ascii_case("git")
}

/// Alle Versionsangaben eines NVD-Satzes, je Quelle und Produkt gesammelt.
pub fn angaben(satz: &Value) -> Vec<Produktangabe> {
    let mut out: Vec<Produktangabe> = Vec::new();
    let mut stelle = std::collections::HashMap::new();
    let mut aufnehmen = |quelle: &'static str, h: &str, p: &str, a: Angabe| {
        let i = *stelle
            .entry((quelle, h.to_owned(), p.to_owned()))
            .or_insert_with(|| {
                out.push(Produktangabe {
                    quelle,
                    hersteller: h.to_owned(),
                    produkt: p.to_owned(),
                    angaben: Vec::new(),
                });
                out.len() - 1
            });
        let ziel = &mut out[i].angaben;
        // CPE-Regeln eines Produkts bilden zusammen eine Angabe.
        if quelle == "nvd"
            && let Some(erste) = ziel.first_mut()
        {
            for r in a.regeln {
                if !erste.regeln.contains(&r) {
                    erste.regeln.push(r);
                }
            }
        } else if !ziel.contains(&a) {
            ziel.push(a);
        }
    };
    for k in liste(satz, "configurations") {
        let kombination = text(k, "operator") == "AND";
        for n in liste(k, "nodes") {
            let wahr = |v: &Value, f: &str| v.get(f).and_then(Value::as_bool) == Some(true);
            let negiert = wahr(k, "negate") || wahr(n, "negate");
            for m in liste(n, "cpeMatch")
                .iter()
                .filter(|m| wahr(m, "vulnerable"))
            {
                let f = cpe_felder(text(m, "criteria"));
                let (Some(h), Some(p)) = (f.get(1), f.get(2)) else {
                    continue;
                };
                let regel = cpe_regel(m, &f, kombination, negiert);
                aufnehmen(
                    "nvd",
                    h,
                    p,
                    Angabe {
                        standard: Standard::Nicht,
                        regeln: vec![regel],
                    },
                );
            }
        }
    }
    for b in liste(satz, "affected") {
        for d in liste(b, "affectedData") {
            let produkt = text(d, "product");
            let versionen = liste(d, "versions");
            let mut regeln: Vec<Regel> = versionen
                .iter()
                .filter(|v| !ist_git(v))
                .flat_map(|v| cna_regeln(v, produkt))
                .collect();
            let mut standard = match text(d, "defaultStatus") {
                "affected" => Standard::Betroffen,
                "unaffected" => Standard::Nicht,
                _ => Standard::Offen,
            };
            if regeln.is_empty() && !versionen.is_empty() {
                // Nur Commits: Der Standard gilt für Commits, nicht für Versionen.
                standard = Standard::Offen;
                regeln.push(Regel {
                    unklar: Some("nur Git-Commits".into()),
                    ..Regel::default()
                });
            }
            aufnehmen(
                "cna",
                text(d, "vendor"),
                produkt,
                Angabe { standard, regeln },
            );
        }
    }
    out
}

/// Ergebnis der Prüfung einer Version.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Urteil {
    Betroffen(Treffer),
    Nicht,
    /// Mit der Angabe, an der es scheitert.
    Unklar(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Treffer {
    /// Zutreffender Bereich, lesbar (`>= 7.4.0, <= 7.4.12`).
    pub bereich: String,
    /// Erste behobene Version nach der geprüften, wenn die Quelle sie nennt.
    pub behoben_ab: Option<String>,
    pub kombination: bool,
}

impl Regel {
    fn bereich(&self) -> String {
        if let Some(g) = &self.genau {
            return format!("= {g}");
        }
        let von = self
            .von
            .as_ref()
            .map(|v| format!("{} {v}", if self.von_ohne { ">" } else { ">=" }));
        let bis = self
            .bis
            .as_ref()
            .map(|b| format!("{} {b}", if self.bis_ohne { "<" } else { "<=" }));
        let teile: Vec<String> = von.into_iter().chain(bis).collect();
        if teile.is_empty() {
            "alle Versionen".into()
        } else {
            teile.join(", ")
        }
    }

    /// Ob die Regel die Version nennt; `None`, wenn das offen bleibt.
    fn passt(&self, v: &Version) -> Option<bool> {
        if self.unklar.is_some() {
            return None;
        }
        if let Some(g) = &self.genau {
            let g = Version::lesen(g)?;
            if !g.offen() {
                return Some(v == &g);
            }
            let unten = v.vergleichen(&g.clone().ohne_stern())?;
            return Some(unten != Ordering::Less && v.vergleichen(&g)? == Ordering::Less);
        }
        // Jahreszahl gegen gewöhnliche Version: verschiedene Zählweisen.
        let grenze = |t: &str| Version::lesen(t).filter(|g| !g.jahr() || v.jahr());
        let unten = self.von.as_ref().map_or(Some(true), |t| {
            let o = v.vergleichen(&grenze(t)?.ohne_stern())?;
            Some(o == Ordering::Greater || (o == Ordering::Equal && !self.von_ohne))
        });
        let oben = self.bis.as_ref().map_or(Some(true), |t| {
            let o = v.vergleichen(&grenze(t)?)?;
            Some(o == Ordering::Less || (o == Ordering::Equal && !self.bis_ohne))
        });
        match (unten, oben) {
            (Some(false), _) | (_, Some(false)) => Some(false),
            (Some(true), Some(true)) => Some(true),
            _ => None,
        }
    }

    /// Status der getroffenen Version nach allen Wechseln.
    fn betroffen(&self, v: &Version) -> Option<bool> {
        let mut status = !self.heil;
        let mut letzter: Option<Version> = None;
        for (ab, betroffen) in &self.wechsel {
            let ab = Version::lesen(ab)?;
            if v.vergleichen(&ab)? == Ordering::Less {
                continue;
            }
            let spaeter = match &letzter {
                None => true,
                Some(l) => ab.vergleichen(l)? != Ordering::Less,
            };
            if spaeter {
                status = *betroffen;
                letzter = Some(ab);
            }
        }
        Some(status)
    }

    fn behoben_ab(&self, v: &Version) -> Option<String> {
        let nach = |t: &str| {
            Version::lesen(t)
                .is_some_and(|x| !x.offen() && x.vergleichen(v) == Some(Ordering::Greater))
        };
        let wechsel = kleinste(
            self.wechsel
                .iter()
                .filter(|(t, betroffen)| !betroffen && nach(t))
                .map(|(t, _)| t),
        );
        wechsel.or_else(|| self.bis.clone().filter(|t| self.bis_ohne && nach(t)))
    }
}

fn kleinste<'a>(texte: impl Iterator<Item = &'a String>) -> Option<String> {
    let mut beste: Option<(Version, &String)> = None;
    for t in texte {
        let Some(v) = Version::lesen(t) else { continue };
        let besser = match &beste {
            None => true,
            Some((b, _)) => v.vergleichen(b) == Some(Ordering::Less),
        };
        if besser {
            beste = Some((v, t));
        }
    }
    beste.map(|(_, t)| t.clone())
}

impl Angabe {
    pub fn pruefen(&self, v: &Version) -> Urteil {
        let mut treffer: Option<Treffer> = None;
        let mut heil = false;
        let mut unklar: Option<String> = None;
        let mut bereich_gelesen = false;
        for r in &self.regeln {
            let Some(passt) = r.passt(v) else {
                unklar.get_or_insert_with(|| r.unklar.clone().unwrap_or_else(|| r.bereich()));
                continue;
            };
            bereich_gelesen |= !r.heil;
            if !passt {
                continue;
            }
            match r.betroffen(v) {
                None => {
                    unklar.get_or_insert_with(|| r.bereich());
                }
                Some(false) => heil = true,
                Some(true) => {
                    // Ein Treffer ohne Bedingung geht einem mit Bedingung vor.
                    if treffer
                        .as_ref()
                        .is_none_or(|t| t.kombination && !r.kombination)
                    {
                        treffer = Some(Treffer {
                            bereich: r.bereich(),
                            behoben_ab: r.behoben_ab(v),
                            kombination: r.kombination,
                        });
                    }
                }
            }
        }
        // Ausdrücklich nicht betroffene Versionen gehen weiter gefassten
        // Bereichen vor (behobene Zweige).
        if heil {
            return Urteil::Nicht;
        }
        if let Some(t) = treffer {
            return Urteil::Betroffen(t);
        }
        if let Some(u) = unklar {
            return Urteil::Unklar(u);
        }
        match self.standard {
            Standard::Betroffen => Urteil::Betroffen(Treffer {
                bereich: "alle außer den als behoben genannten Versionen".into(),
                behoben_ab: kleinste(self.regeln.iter().filter(|r| r.heil).filter_map(|r| {
                    let t = r.von.as_ref().or(r.genau.as_ref())?;
                    let x = Version::lesen(t)?;
                    (x.vergleichen(v) == Some(Ordering::Greater)).then_some(t)
                })),
                kombination: false,
            }),
            Standard::Nicht => Urteil::Nicht,
            // Viele CNAs lassen den Standard weg und nennen nur, was betroffen ist.
            Standard::Offen if bereich_gelesen => Urteil::Nicht,
            Standard::Offen => Urteil::Unklar("keine Angabe zu dieser Version".into()),
        }
    }
}

/// Alle Angaben einer Quelle zusammen: eine betroffene genügt; „nur Commits"
/// tritt hinter Angaben mit Versionen zurück.
pub fn pruefen(angaben: &[Angabe], v: &Version) -> Urteil {
    let mut nicht = false;
    let mut unklar: Option<(String, bool)> = None;
    for a in angaben {
        match a.pruefen(v) {
            Urteil::Betroffen(t) => return Urteil::Betroffen(t),
            Urteil::Nicht => nicht = true,
            Urteil::Unklar(u) => {
                let commits = u == "nur Git-Commits";
                if unklar.as_ref().is_none_or(|(_, c)| *c && !commits) {
                    unklar = Some((u, commits));
                }
            }
        }
    }
    match unklar {
        Some((_, true)) if nicht => Urteil::Nicht,
        Some((u, _)) => Urteil::Unklar(u),
        None if nicht => Urteil::Nicht,
        None => Urteil::Unklar("keine Versionsangabe".into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn v(t: &str) -> Version {
        Version::lesen(t).unwrap_or_else(|| panic!("{t} nicht gelesen"))
    }

    #[test]
    fn reihenfolge() {
        let kette = |k: &[&str]| {
            for p in k.windows(2) {
                assert_eq!(v(p[0]).vergleichen(&v(p[1])), Some(Ordering::Less), "{p:?}");
                assert_eq!(
                    v(p[1]).vergleichen(&v(p[0])),
                    Some(Ordering::Greater),
                    "{p:?}"
                );
            }
        };
        kette(&["7.4.3", "7.4.12", "7.10", "8"]);
        kette(&["1.0.2", "1.0.2k", "1.0.2z", "1.0.2zm", "1.0.3"]);
        kette(&[
            "2.0-dev",
            "2.0a1",
            "2.0-beta2",
            "2.0-rc1",
            "2.0-rc.2",
            "2.0",
            "2.0.1",
        ]);
        kette(&["9.8", "9.8p1", "9.8p2", "9.9"]);
        kette(&["21.4R3", "21.4R3-S5", "21.4R3-S10", "22.1"]);
        for (a, b) in [
            ("7.4", "7.4.0"),
            ("v1.2.3", "1.2.3+build7"),
            ("1.0.0-rc1", "1.0rc1"),
            ("8.0 LTS", "8"),
        ] {
            assert_eq!(v(a).vergleichen(&v(b)), Some(Ordering::Equal), "{a} {b}");
        }
        assert_eq!(v("12.2(33)SXI").vergleichen(&v("12.2(33)SXJ")), None);
        assert_eq!(v("1.0 SP1").vergleichen(&v("1.0 U1")), None);
    }

    #[test]
    fn keine_versionen() {
        for t in [
            "",
            "n/a",
            "all",
            "80d79e387f1de0b1a4f3",
            "1.2 and 1.3",
            "1:2.3",
            "7.*.3",
            "neu",
        ] {
            assert_eq!(Version::lesen(t), None, "{t}");
        }
    }

    fn cna(standard: &str, versionen: Value) -> Value {
        json!({ "affected": [{ "affectedData": [{
            "vendor": "Beispiel", "product": "Ding", "defaultStatus": standard,
            "versions": versionen,
        }]}]})
    }

    fn urteil(satz: &Value, version: &str) -> Urteil {
        let a = angaben(satz);
        assert_eq!(a.len(), 1, "{a:?}");
        // Durch JSON, so wie es in der Tabelle steht.
        let j = serde_json::to_value(&a[0].angaben).unwrap();
        pruefen(
            &serde_json::from_value::<Vec<Angabe>>(j).unwrap(),
            &v(version),
        )
    }

    /// `+` betroffen, `-` nicht, `?` unklar.
    fn kurz(satz: &Value, version: &str) -> char {
        match urteil(satz, version) {
            Urteil::Betroffen(_) => '+',
            Urteil::Nicht => '-',
            Urteil::Unklar(_) => '?',
        }
    }

    fn alle(satz: &Value, faelle: &[(&str, char)]) {
        for (version, soll) in faelle {
            assert_eq!(kurz(satz, version), *soll, "{version} {satz}");
        }
    }

    #[test]
    fn cpe_bereiche() {
        let cpe = |m: Value| {
            let mut m = m;
            m["vulnerable"] = json!(true);
            json!({ "configurations": [{ "nodes": [{ "cpeMatch": [m,
                { "vulnerable": false, "criteria": "cpe:2.3:o:x:y:-:*:*:*:*:*:*:*" }] }] }] })
        };
        let offen = "cpe:2.3:o:fortinet:fortios:*:*:*:*:*:*:*:*";
        let s = cpe(json!({ "criteria": offen,
            "versionStartIncluding": "7.4.0", "versionEndExcluding": "7.4.4" }));
        alle(
            &s,
            &[("7.4", '+'), ("7.4.3", '+'), ("7.4.4", '-'), ("7.3.9", '-')],
        );
        let Urteil::Betroffen(t) = urteil(&s, "7.4.3") else {
            panic!()
        };
        assert_eq!(t.bereich, ">= 7.4.0, < 7.4.4");
        assert_eq!(t.behoben_ab.as_deref(), Some("7.4.4"));
        let s = cpe(json!({ "criteria": offen,
            "versionStartExcluding": "7.0", "versionEndIncluding": "7.2" }));
        alle(
            &s,
            &[("7.0.0", '-'), ("7.0.1", '+'), ("7.2", '+'), ("7.2.1", '-')],
        );
        alle(&cpe(json!({ "criteria": offen })), &[("1", '+')]);
        alle(
            &cpe(json!({ "criteria": "cpe:2.3:o:a:b:-:*:*:*:*:*:*:*" })),
            &[("1", '?')],
        );
        let s = cpe(json!({ "criteria": r"cpe:2.3:a:a\:b:c:1.0:rc1:*:*:*:*:*:*" }));
        alle(&s, &[("1.0", '-'), ("1.0-rc1", '+')]);
        assert_eq!(angaben(&s)[0].hersteller, "a:b");
    }

    #[test]
    fn kombination_tritt_hinter_unbedingten_treffer() {
        let k = |op: Value| {
            json!({ "operator": op, "nodes": [{ "cpeMatch": [{ "vulnerable": true,
            "criteria": "cpe:2.3:a:a:b:1.0:*:*:*:*:*:*:*" }] }] })
        };
        let s = json!({ "configurations": [k(json!("AND"))] });
        let Urteil::Betroffen(t) = urteil(&s, "1.0") else {
            panic!()
        };
        assert!(t.kombination);
        let s = json!({ "configurations": [k(json!("AND")), k(Value::Null)] });
        let Urteil::Betroffen(t) = urteil(&s, "1.0") else {
            panic!()
        };
        assert!(!t.kombination);
    }

    #[test]
    fn cna_bereiche_und_standard() {
        let s = cna(
            "unaffected",
            json!([
                { "version": "8.0.0", "status": "affected" },
                { "version": "7.4.0", "lessThanOrEqual": "7.4.12", "status": "affected" },
                { "version": "7.2.0", "lessThan": "7.2.*", "status": "affected" },
            ]),
        );
        alle(
            &s,
            &[
                ("8.0.0", '+'),
                ("8.0.1", '-'),
                ("7.4.3", '+'),
                ("7.4.13", '-'),
                ("7.2.99", '+'),
                ("7.3", '-'),
            ],
        );
        // Ohne Standard gilt nur das Genannte als betroffen.
        let s = cna(
            "",
            json!([{ "version": "0", "lessThan": "2.0", "status": "affected" }]),
        );
        alle(&s, &[("1.9", '+'), ("2.0", '-')]);
        let s = cna(
            "unknown",
            json!([{ "version": "2.0", "status": "unaffected" }]),
        );
        alle(&s, &[("2.0", '-'), ("1.0", '?')]);
        alle(&cna("affected", json!([])), &[("1", '+')]);
        alle(&cna("unknown", json!([])), &[("1", '?')]);
        // Obergrenze `*`: alles ab hier.
        let s = cna(
            "unaffected",
            json!([{ "version": "3", "lessThan": "*", "status": "affected" }]),
        );
        alle(&s, &[("2.9", '-'), ("99", '+')]);
    }

    #[test]
    fn linux_mit_commits_und_behobenen_zweigen() {
        let commit = "c60d252949caf9aba537525195edae6bbabc35eb";
        let mut s = cna(
            "unaffected",
            json!([{ "version": commit, "lessThan": commit, "status": "affected", "versionType": "git" }]),
        );
        alle(&s, &[("6.1", '?')]);
        let zweite = cna(
            "affected",
            json!([
                { "version": "5.1", "status": "affected" },
                { "version": "0", "lessThan": "5.1", "status": "unaffected", "versionType": "semver" },
                { "version": "6.1.78", "lessThanOrEqual": "6.1.*", "status": "unaffected" },
                { "version": "6.7", "lessThanOrEqual": "*", "status": "unaffected",
                  "versionType": "original_commit_for_fix" },
            ]),
        );
        let d = zweite["affected"][0].clone();
        s["affected"].as_array_mut().unwrap().push(d);
        alle(
            &s,
            &[
                ("5.0", '-'),
                ("5.1", '+'),
                ("6.1.77", '+'),
                ("6.1.78", '-'),
                ("6.2", '+'),
                ("6.8", '-'),
            ],
        );
        let Urteil::Betroffen(t) = urteil(&s, "6.1.77") else {
            panic!()
        };
        assert_eq!(t.behoben_ab.as_deref(), Some("6.1.78"));
    }

    #[test]
    fn wechsel_im_bereich() {
        let s = cna(
            "unaffected",
            json!([{ "version": "10", "lessThan": "11", "status": "affected", "changes": [
                { "at": "10.2.3", "status": "unaffected" },
                { "at": "10.1.9", "status": "unaffected" },
                { "at": "10.2", "status": "affected" },
            ]}]),
        );
        alle(
            &s,
            &[
                ("10.1.8", '+'),
                ("10.1.9", '-'),
                ("10.2.2", '+'),
                ("10.2.3", '-'),
            ],
        );
        let Urteil::Betroffen(t) = urteil(&s, "10.1.8") else {
            panic!()
        };
        assert_eq!(t.behoben_ab.as_deref(), Some("10.1.9"));
    }

    #[test]
    fn freitext_der_cna() {
        let f = |t: &str| cna("", json!([{ "version": t, "status": "affected" }]));
        alle(
            &f(">= 1.0, < 1.3"),
            &[("0.9", '-'), ("1.0", '+'), ("1.3", '-')],
        );
        alle(&f("before 5.2"), &[("5.1", '+'), ("5.2", '-')]);
        alle(&f("through 1.6.2"), &[("1.6.2", '+'), ("1.6.3", '-')]);
        alle(&f("5.2 and earlier"), &[("5.2", '+'), ("5.3", '-')]);
        alle(
            &f("Ding 7.4.0 through 7.4.2"),
            &[("7.4.2", '+'), ("7.4.3", '-')],
        );
        alle(&f("7.4.x"), &[("7.4.0", '+'), ("7.4.9", '+'), ("7.5", '-')]);
        alle(&f("1.0, 1.2"), &[("1.1", '-'), ("1.2", '+')]);
        alle(&f("all versions"), &[("1", '+')]);
        for t in [
            "n/a",
            "0",
            "siehe Advisory",
            ">= 1.0 || < 3",
            "1.2 on Windows and 1.3",
        ] {
            alle(&f(t), &[("1.2", '?')]);
        }
    }

    #[test]
    fn unvergleichbares_bleibt_unklar() {
        let s = cna(
            "unaffected",
            json!([{ "version": "2026-05-01", "lessThan": "2026-10-01", "status": "affected" }]),
        );
        alle(
            &s,
            &[("7.4.3", '?'), ("2026-06-01", '+'), ("2026-10-01", '-')],
        );
        // Eine lesbare Regel trifft: die unlesbare ändert daran nichts.
        let s = cna(
            "unaffected",
            json!([
                { "version": "siehe Advisory", "status": "affected" },
                { "version": "1.0", "status": "affected" },
            ]),
        );
        alle(&s, &[("1.0", '+'), ("2.0", '?')]);
        let s = cna(
            "unaffected",
            json!([{ "version": "3.0", "lessThan": "3.0", "status": "affected" }]),
        );
        alle(&s, &[("2.9", '+'), ("3.0", '-')]);
        let s = cna(
            "affected",
            json!([{ "version": "3.0", "lessThan": "3.0", "status": "unaffected" }]),
        );
        alle(&s, &[("3.0", '?')]);
    }

    #[test]
    fn beide_quellen_getrennt() {
        let mut s = cna("", json!([{ "version": "1.0", "status": "affected" }]));
        s["configurations"] = json!([{ "nodes": [{ "cpeMatch": [{ "vulnerable": true,
            "criteria": "cpe:2.3:a:beispiel:ding:2.0:*:*:*:*:*:*:*" }] }] }]);
        let q: Vec<_> = angaben(&s).iter().map(|a| a.quelle).collect();
        assert_eq!(q, ["nvd", "cna"]);
    }
}
