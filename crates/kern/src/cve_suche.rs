//! CVE-Suche für API (`GET /v1/cve/suche`) und MCP (`qw_cve_suche`): Prüfung
//! der Parameter, Abfrage und Antwort. Welche Quellen beitragen dürfen,
//! bestimmt der Aufrufer (`sichtbar`); über MCP gilt die Freigabe.

use serde::{Deserialize, Serialize};
use speicher::{
    CveFilter, CveSortierung, CveTreffer, EXPLOIT_QUELLEN, KEV_QUELLE, Speicher,
    name_normalisieren, suchwoerter,
};
use time::OffsetDateTime;
use time::serde::rfc3339;

use crate::api::{ApiFehler, FrischeEintrag, frische_liste, suchtext_pruefen, tag};
use crate::cursor::{cve_suche_kodieren, cve_suche_lesen};

const NVD: &str = "nvd";
const EPSS: &str = "epss";
pub(crate) const STUFEN: [&str; 4] = ["CRITICAL", "HIGH", "MEDIUM", "LOW"];
/// Höchstzahl Wörter je Suchtext.
pub(crate) const WOERTER_MAX: usize = 10;
/// So viele Hersteller und Produkte nennt ein Treffer höchstens.
const NAMEN_MAX: usize = 20;
/// Bis hierhin wird die Gesamtzahl der Treffer gezählt.
pub(crate) const ZAEHLEN_BIS: i64 = 10_000;

type Ergebnis<T> = Result<T, ApiFehler>;

/// Parameter der Suche; alle freiwillig und mit UND verknüpft.
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CveSuchAbfrage {
    pub(crate) text: Option<String>,
    pub(crate) hersteller: Option<String>,
    pub(crate) produkt: Option<String>,
    /// Eine oder mehrere Stufen, durch Komma getrennt.
    pub(crate) stufe: Option<String>,
    pub(crate) min_cvss: Option<f64>,
    pub(crate) min_epss: Option<f64>,
    pub(crate) kev: Option<bool>,
    pub(crate) exploit: Option<bool>,
    pub(crate) cwe: Option<String>,
    /// Veröffentlicht von/bis (JJJJ-MM-TT, UTC, beide einschließlich).
    pub(crate) von: Option<String>,
    pub(crate) bis: Option<String>,
    pub(crate) sort: Option<String>,
    pub(crate) cursor: Option<String>,
    pub limit: Option<i64>,
}

#[derive(Serialize)]
pub struct Treffer {
    pub(crate) cve: String,
    #[serde(with = "rfc3339")]
    veroeffentlicht: OffsetDateTime,
    #[serde(with = "rfc3339::option")]
    geaendert: Option<OffsetDateTime>,
    beschreibung: String,
    hersteller: Vec<String>,
    hersteller_anzahl: usize,
    produkte: Vec<String>,
    produkte_anzahl: usize,
    cwe: Vec<String>,
    cvss: Option<f64>,
    stufe: Option<String>,
    cvss_herkunft: Option<String>,
    epss: Option<f64>,
    epss_perzentil: Option<f64>,
    /// Leer, wenn die Quelle für den Aufrufer nicht sichtbar ist.
    kev: Option<bool>,
    exploits: Vec<String>,
}

#[derive(Serialize)]
pub struct CveSuchAntwort<T = Treffer> {
    anzahl: usize,
    abgeschnitten: bool,
    #[serde(with = "rfc3339")]
    abgefragt_am: OffsetDateTime,
    /// Nur auf der ersten Seite; gezählt bis [`ZAEHLEN_BIS`].
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) treffer_gesamt: Option<i64>,
    /// `true`: es gibt mindestens `treffer_gesamt` Treffer.
    #[serde(skip_serializing_if = "Option::is_none")]
    treffer_gekappt: Option<bool>,
    /// NVD-CVEs, deren neueste Version die Suche noch nicht kennt (erste Seite).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) ausstehend: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    naechster_cursor: Option<String>,
    /// Herkunft und Frische der beteiligten Quellen.
    quellen: Vec<FrischeEintrag>,
    daten: Vec<T>,
}

impl<T> CveSuchAntwort<T> {
    pub(crate) fn abbilden<U>(self, f: impl FnMut(T) -> U) -> CveSuchAntwort<U> {
        CveSuchAntwort {
            anzahl: self.anzahl,
            abgeschnitten: self.abgeschnitten,
            abgefragt_am: self.abgefragt_am,
            treffer_gesamt: self.treffer_gesamt,
            treffer_gekappt: self.treffer_gekappt,
            ausstehend: self.ausstehend,
            naechster_cursor: self.naechster_cursor,
            quellen: self.quellen,
            daten: self.daten.into_iter().map(f).collect(),
        }
    }
}

pub(crate) fn ungueltig<T>(text: impl Into<String>) -> Ergebnis<T> {
    Err(ApiFehler::Ungueltig(text.into()))
}

pub(crate) fn name_pruefen(name: Option<&str>, feld: &str) -> Ergebnis<Option<String>> {
    let Some(name) = name else { return Ok(None) };
    if name.chars().any(char::is_control) {
        return ungueltig(format!("{feld} mit Steuerzeichen"));
    }
    match name_normalisieren(name) {
        Some(n) if (2..=200).contains(&n.chars().count()) => Ok(Some(n)),
        _ => ungueltig(format!(
            "{feld} zwischen 2 und 200 Zeichen, kein Platzhalter"
        )),
    }
}

fn mindestwert(wert: Option<f64>, max: f64, feld: &str) -> Ergebnis<Option<f64>> {
    match wert {
        Some(w) if !(0.0..=max).contains(&w) => ungueltig(format!("{feld} zwischen 0 und {max}")),
        w => Ok(w),
    }
}

/// `von` und `bis` (JJJJ-MM-TT, beide einschließlich) als halboffener Zeitraum.
pub(crate) fn zeitraum(
    von: Option<&str>,
    bis: Option<&str>,
) -> Ergebnis<(Option<OffsetDateTime>, Option<OffsetDateTime>)> {
    let von = von.map(|t| tag(t, "von")).transpose()?;
    let bis = bis.map(|t| tag(t, "bis")).transpose()?;
    if von.zip(bis).is_some_and(|(v, b)| v > b) {
        return ungueltig("von liegt nach bis");
    }
    let bis = match bis {
        None => None,
        Some(b) => match b.next_day() {
            Some(t) => Some(t.midnight().assume_utc()),
            None => return ungueltig("bis außerhalb des Bereichs"),
        },
    };
    Ok((von.map(|t| t.midnight().assume_utc()), bis))
}

/// Prüft die Parameter; Exploit-Quellen setzt der Aufrufer.
fn filter(a: &CveSuchAbfrage) -> Ergebnis<(CveFilter, CveSortierung)> {
    let woerter = match &a.text {
        None => Vec::new(),
        Some(t) => {
            let w = suchwoerter(suchtext_pruefen(t)?);
            if w.is_empty() || w.len() > WOERTER_MAX {
                return ungueltig(format!("text mit 1 bis {WOERTER_MAX} Wörtern"));
            }
            w
        }
    };
    let sortierung = match a.sort.as_deref() {
        None if woerter.is_empty() => CveSortierung::Datum,
        None => CveSortierung::Relevanz,
        Some("relevanz") if woerter.is_empty() => {
            return ungueltig("sort=relevanz nur zusammen mit text");
        }
        Some("relevanz") => CveSortierung::Relevanz,
        Some("datum") => CveSortierung::Datum,
        Some("cvss") => CveSortierung::Cvss,
        Some("epss") => CveSortierung::Epss,
        Some(_) => return ungueltig("sort: relevanz, datum, cvss oder epss"),
    };
    let mut stufen = Vec::new();
    if let Some(s) = &a.stufe {
        for teil in s.split(',') {
            let t = teil.trim().to_uppercase();
            if !STUFEN.contains(&t.as_str()) {
                return ungueltig(format!("stufe: {}", STUFEN.join(", ")));
            }
            stufen.push(t);
        }
    }
    let cwe = match a.cwe.as_deref().map(|c| c.trim().to_uppercase()) {
        None => None,
        Some(c) => {
            let nr = c.strip_prefix("CWE-").unwrap_or(&c);
            if nr.is_empty() || nr.len() > 6 || !nr.bytes().all(|b| b.is_ascii_digit()) {
                return ungueltig("cwe als Nummer, z. B. CWE-79");
            }
            Some(format!("CWE-{nr}"))
        }
    };
    let (von, bis) = zeitraum(a.von.as_deref(), a.bis.as_deref())?;
    Ok((
        CveFilter {
            woerter,
            hersteller: name_pruefen(a.hersteller.as_deref(), "hersteller")?,
            produkt: name_pruefen(a.produkt.as_deref(), "produkt")?,
            stufen,
            min_cvss: mindestwert(a.min_cvss, 10.0, "min_cvss")?,
            min_epss: mindestwert(a.min_epss, 1.0, "min_epss")?,
            kev: a.kev,
            exploit: a.exploit,
            exploit_quellen: Vec::new(),
            cwe,
            von,
            bis,
            cves: None,
        },
        sortierung,
    ))
}

fn treffer(t: CveTreffer, epss: bool, kev: bool) -> Treffer {
    let kuerzen = |mut namen: Vec<String>| {
        let n = namen.len();
        namen.truncate(NAMEN_MAX);
        (namen, n)
    };
    let (hersteller, hersteller_anzahl) = kuerzen(t.hersteller);
    let (produkte, produkte_anzahl) = kuerzen(t.produkte);
    Treffer {
        cve: t.cve,
        veroeffentlicht: t.veroeffentlicht,
        geaendert: t.geaendert,
        beschreibung: t.beschreibung,
        hersteller,
        hersteller_anzahl,
        produkte,
        produkte_anzahl,
        cwe: t.cwe,
        cvss: t.cvss,
        stufe: t.stufe,
        cvss_herkunft: t.cvss_herkunft,
        epss: t.epss.filter(|_| epss),
        epss_perzentil: t.perzentil.filter(|_| epss),
        kev: kev.then_some(t.kev),
        exploits: t.exploits,
    }
}

/// Führt die Suche aus. Quellen, für die `sichtbar` falsch ist, tragen nichts
/// bei; ein Filter auf eine solche Quelle antwortet wie "unbekannt".
pub async fn cve_suche(
    speicher: &Speicher,
    jetzt: OffsetDateTime,
    a: &CveSuchAbfrage,
    limit: i64,
    sichtbar: impl Fn(&str) -> bool,
) -> Ergebnis<CveSuchAntwort> {
    cve_suche_unter(speicher, jetzt, a, limit, sichtbar, None).await
}

/// Wie [`cve_suche`], mit `cves` nur unter diesen.
pub(crate) async fn cve_suche_unter(
    speicher: &Speicher,
    jetzt: OffsetDateTime,
    a: &CveSuchAbfrage,
    limit: i64,
    sichtbar: impl Fn(&str) -> bool,
    cves: Option<Vec<String>>,
) -> Ergebnis<CveSuchAntwort> {
    let (mut f, sortierung) = filter(a)?;
    f.cves = cves;
    f.exploit_quellen = EXPLOIT_QUELLEN
        .into_iter()
        .filter(|q| sichtbar(q))
        .map(str::to_owned)
        .collect();
    let mut noetig = vec![NVD];
    if f.min_epss.is_some() || sortierung == CveSortierung::Epss {
        noetig.push(EPSS);
    }
    if f.kev.is_some() {
        noetig.push(KEV_QUELLE);
    }
    if let Some(q) = noetig.into_iter().find(|q| !sichtbar(q)) {
        return Err(ApiFehler::Unbekannt(format!("Quelle {q}")));
    }
    if f.exploit.is_some() && f.exploit_quellen.is_empty() {
        return Err(ApiFehler::Unbekannt("Exploit-Quellen".into()));
    }
    let nach = match &a.cursor {
        None => None,
        Some(c) => match cve_suche_lesen(c, sortierung) {
            Some(c) => Some(c),
            None => return ungueltig("cursor ungültig oder von einer anderen Sortierung"),
        },
    };
    // Eine Zeile mehr holen: so ist sicher, ob es eine weitere Seite gibt.
    let mut zeilen = speicher
        .cve_suchen(&f, sortierung, nach.as_ref(), limit + 1)
        .await?;
    let abgeschnitten = zeilen.len() as i64 > limit;
    zeilen.truncate(limit as usize);
    let naechster_cursor = zeilen
        .last()
        .filter(|_| abgeschnitten)
        .map(|t| cve_suche_kodieren(sortierung, t));
    let (gesamt, ausstehend) = if nach.is_some() {
        (None, None)
    } else {
        let gesamt = if abgeschnitten {
            speicher.cve_suche_zaehlen(&f, ZAEHLEN_BIS).await?
        } else {
            zeilen.len() as i64
        };
        (Some(gesamt), Some(speicher.cve_suche_ausstehend().await?))
    };
    let beteiligt = |q: &str| {
        sichtbar(q) && (q == NVD || q == EPSS || q == KEV_QUELLE || EXPLOIT_QUELLEN.contains(&q))
    };
    let quellen = frische_liste(speicher, jetzt)
        .await?
        .into_iter()
        .filter(|e| beteiligt(&e.herkunft.quelle))
        .collect();
    let (epss, kev) = (sichtbar(EPSS), sichtbar(KEV_QUELLE));
    Ok(CveSuchAntwort {
        anzahl: zeilen.len(),
        abgeschnitten,
        abgefragt_am: jetzt,
        treffer_gesamt: gesamt,
        treffer_gekappt: gesamt.map(|n| n >= ZAEHLEN_BIS),
        ausstehend,
        naechster_cursor,
        quellen,
        daten: zeilen.into_iter().map(|t| treffer(t, epss, kev)).collect(),
    })
}
