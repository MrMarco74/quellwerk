//! Suche über alle Quellen für API (`GET /v1/suche`) und MCP
//! (`qw_suche_alle`): Prüfung der Parameter, Abfrage und Antwort. Welche
//! Quellen beitragen dürfen, bestimmt der Aufrufer (`sichtbar`).

use parser::suchfelder::{ARTEN, PROFILE, suchfelder};
use serde::{Deserialize, Serialize};
use speicher::{
    CveFilter, QuellenFilter, QuellenSortierung, QuellenTreffer, Speicher, Sucheintrag, suchwoerter,
};
use time::OffsetDateTime;
use time::serde::rfc3339;

use crate::api::{ApiFehler, FrischeEintrag, frische_liste, suchtext_pruefen};
use crate::cursor::{quellen_suche_kodieren, quellen_suche_lesen};
use crate::cve_suche::{STUFEN, WOERTER_MAX, ZAEHLEN_BIS, ungueltig, zeitraum};

const NVD: &str = "nvd";
/// So viele Namen und Kennungen nennt ein Treffer höchstens.
const NAMEN_MAX: usize = 20;
/// Länge des Textauszugs in Zeichen.
const AUSZUG_MAX: usize = 400;

type Ergebnis<T> = Result<T, ApiFehler>;

/// Parameter der Suche; alle freiwillig und mit UND verknüpft.
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct QuellenSuchAbfrage {
    text: Option<String>,
    /// Eine oder mehrere, durch Komma getrennt; ebenso `quelle` und `schwere`.
    art: Option<String>,
    quelle: Option<String>,
    schwere: Option<String>,
    /// ISO-Kürzel oder deutscher bzw. englischer Name.
    land: Option<String>,
    branche: Option<String>,
    gruppe: Option<String>,
    von: Option<String>,
    bis: Option<String>,
    sort: Option<String>,
    cursor: Option<String>,
    pub limit: Option<i64>,
}

#[derive(Serialize)]
struct Treffer {
    quelle: String,
    schluessel: String,
    art: String,
    titel: String,
    auszug: String,
    #[serde(with = "rfc3339::option")]
    veroeffentlicht: Option<OffsetDateTime>,
    #[serde(with = "rfc3339::option")]
    geaendert: Option<OffsetDateTime>,
    namen: Vec<String>,
    namen_anzahl: usize,
    cves: Vec<String>,
    cves_anzahl: usize,
    schwere: Option<String>,
    cvss: Option<f64>,
    land: Option<String>,
    branche: Option<String>,
    gruppe: Option<String>,
    link: Option<String>,
}

#[derive(Serialize)]
struct QuelleAnzahl {
    quelle: String,
    treffer: i64,
}

#[derive(Serialize)]
struct CveAnzahl {
    /// Treffer derselben Wörter und Zeiten in der CVE-Suche.
    treffer: i64,
    /// `true`: es sind mindestens so viele.
    gekappt: bool,
}

#[derive(Serialize)]
pub struct QuellenSuchAntwort {
    anzahl: usize,
    abgeschnitten: bool,
    #[serde(with = "rfc3339")]
    abgefragt_am: OffsetDateTime,
    /// Die folgenden vier stehen nur auf der ersten Seite.
    #[serde(skip_serializing_if = "Option::is_none")]
    treffer_gesamt: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    treffer_je_quelle: Option<Vec<QuelleAnzahl>>,
    /// Nur wenn allein nach Text und Zeit gesucht wird.
    #[serde(skip_serializing_if = "Option::is_none")]
    cve_suche: Option<CveAnzahl>,
    /// Sätze, deren neueste Version die Suche noch nicht kennt.
    #[serde(skip_serializing_if = "Option::is_none")]
    ausstehend: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    naechster_cursor: Option<String>,
    /// Herkunft und Frische der Quellen dieser Seite.
    quellen: Vec<FrischeEintrag>,
    daten: Vec<Treffer>,
}

/// Kommaliste, jeder Eintrag über `lesen` geprüft.
fn liste(
    text: Option<&str>,
    lesen: impl Fn(&str) -> Option<String>,
    hinweis: &str,
) -> Ergebnis<Vec<String>> {
    let mut out = Vec::new();
    for teil in text.into_iter().flat_map(|t| t.split(',')) {
        match lesen(teil.trim()) {
            Some(w) => out.push(w),
            None => return ungueltig(hinweis),
        }
    }
    Ok(out)
}

fn teiltext(text: Option<&str>, feld: &str) -> Ergebnis<Option<String>> {
    let Some(t) = text.map(str::trim) else {
        return Ok(None);
    };
    if !(2..=200).contains(&t.chars().count()) || t.chars().any(char::is_control) {
        return ungueltig(format!("{feld} zwischen 2 und 200 Zeichen"));
    }
    Ok(Some(t.to_owned()))
}

/// Prüft die Parameter; `quellen` setzt der Aufrufer.
fn filter(a: &QuellenSuchAbfrage) -> Ergebnis<(QuellenFilter, QuellenSortierung)> {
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
        None if woerter.is_empty() => QuellenSortierung::Datum,
        Some("relevanz") if woerter.is_empty() => {
            return ungueltig("sort=relevanz nur zusammen mit text");
        }
        None | Some("relevanz") => QuellenSortierung::Relevanz,
        Some("datum") => QuellenSortierung::Datum,
        Some(_) => return ungueltig("sort: relevanz oder datum"),
    };
    let aus = |erlaubt: &'static [&'static str]| {
        move |w: &str| {
            erlaubt
                .iter()
                .find(|e| e.eq_ignore_ascii_case(w))
                .map(|e| (*e).to_owned())
        }
    };
    let arten = liste(
        a.art.as_deref(),
        aus(&ARTEN),
        &format!("art: {}", ARTEN.join(", ")),
    )?;
    let schweren = liste(
        a.schwere.as_deref(),
        aus(&STUFEN),
        &format!("schwere: {}", STUFEN.join(", ")),
    )?;
    let land = match a.land.as_deref() {
        None => None,
        Some(l) => match parser::land::iso_kuerzel(l) {
            Some(k) => Some(k),
            None => return ungueltig("land als ISO-Kürzel (DE) oder Name (Deutschland)"),
        },
    };
    let (von, bis) = zeitraum(a.von.as_deref(), a.bis.as_deref())?;
    Ok((
        QuellenFilter {
            quellen: Vec::new(),
            woerter,
            arten,
            schweren,
            land,
            branche: teiltext(a.branche.as_deref(), "branche")?,
            gruppe: teiltext(a.gruppe.as_deref(), "gruppe")?,
            von,
            bis,
        },
        sortierung,
    ))
}

fn treffer(t: QuellenTreffer) -> Treffer {
    let gekuerzt = |text: &str, nehmen: &dyn Fn(&str) -> bool| {
        let alle: Vec<&str> = text.lines().filter(|z| nehmen(z)).collect();
        let kurz = alle.iter().take(NAMEN_MAX).map(|z| (*z).to_owned());
        (kurz.collect::<Vec<_>>(), alle.len())
    };
    let (namen, namen_anzahl) = gekuerzt(&t.namentext, &|z| !z.is_empty());
    let (cves, cves_anzahl) = gekuerzt(&t.kennungstext, &|z| z.starts_with("CVE-"));
    let mut auszug: String = t.text.chars().take(AUSZUG_MAX).collect();
    if auszug.len() < t.text.len() {
        auszug.push('…');
    }
    Treffer {
        quelle: t.quelle_id,
        schluessel: t.schluessel,
        art: t.art,
        titel: t.titel,
        auszug,
        veroeffentlicht: t.datiert.then_some(t.zeit),
        geaendert: t.geaendert,
        namen,
        namen_anzahl,
        cves,
        cves_anzahl,
        schwere: t.schwere,
        cvss: t.cvss,
        land: t.land,
        branche: t.branche,
        gruppe: t.gruppe,
        link: t.link,
    }
}

/// Führt die Suche aus. Quellen, für die `sichtbar` falsch ist, tragen nichts
/// bei; ausdrücklich genannt antworten sie wie "unbekannt".
pub async fn quellen_suche(
    speicher: &Speicher,
    jetzt: OffsetDateTime,
    a: &QuellenSuchAbfrage,
    limit: i64,
    sichtbar: impl Fn(&str) -> bool,
) -> Ergebnis<QuellenSuchAntwort> {
    let (mut f, sortierung) = filter(a)?;
    let moeglich = || PROFILE.iter().map(|p| p.quelle).filter(|q| sichtbar(q));
    f.quellen = match a.quelle.as_deref() {
        None => moeglich().map(str::to_owned).collect(),
        Some(text) => {
            let mut genannt = Vec::new();
            for q in text.split(',').map(str::trim) {
                if !moeglich().any(|m| m == q) {
                    return Err(ApiFehler::Unbekannt(format!("durchsuchbare Quelle {q}")));
                }
                genannt.push(q.to_owned());
            }
            genannt
        }
    };
    let nach = match &a.cursor {
        None => None,
        Some(c) => match quellen_suche_lesen(c, sortierung) {
            Some(c) => Some(c),
            None => return ungueltig("cursor ungültig oder von einer anderen Sortierung"),
        },
    };
    // Eine Zeile mehr holen: so ist sicher, ob es eine weitere Seite gibt.
    let mut zeilen = speicher
        .quellen_suchen(&f, sortierung, nach.as_ref(), limit + 1)
        .await?;
    let abgeschnitten = zeilen.len() as i64 > limit;
    zeilen.truncate(limit as usize);
    let naechster_cursor = zeilen
        .last()
        .filter(|_| abgeschnitten)
        .map(|t| quellen_suche_kodieren(sortierung, t));
    let mut antwort = QuellenSuchAntwort {
        anzahl: zeilen.len(),
        abgeschnitten,
        abgefragt_am: jetzt,
        treffer_gesamt: None,
        treffer_je_quelle: None,
        cve_suche: None,
        ausstehend: None,
        naechster_cursor,
        quellen: frische_liste(speicher, jetzt)
            .await?
            .into_iter()
            .filter(|e| zeilen.iter().any(|z| z.quelle_id == e.herkunft.quelle))
            .collect(),
        daten: Vec::new(),
    };
    if nach.is_none() {
        let je_quelle = speicher.quellen_suche_zaehlen(&f).await?;
        antwort.treffer_gesamt = Some(je_quelle.iter().map(|(_, n)| n).sum());
        antwort.treffer_je_quelle = Some(
            je_quelle
                .into_iter()
                .map(|(quelle, treffer)| QuelleAnzahl { quelle, treffer })
                .collect(),
        );
        antwort.ausstehend = Some(speicher.quellen_suche_ausstehend(&f.quellen).await?);
        let nur_text = !f.woerter.is_empty()
            && a.quelle.is_none()
            && f.arten.is_empty()
            && f.schweren.is_empty()
            && f.land.is_none()
            && f.branche.is_none()
            && f.gruppe.is_none();
        if nur_text && sichtbar(NVD) {
            let cve = CveFilter {
                woerter: f.woerter.clone(),
                von: f.von,
                bis: f.bis,
                ..CveFilter::default()
            };
            let n = speicher.cve_suche_zaehlen(&cve, ZAEHLEN_BIS).await?;
            antwort.cve_suche = Some(CveAnzahl {
                treffer: n,
                gekappt: n >= ZAEHLEN_BIS,
            });
        }
    }
    antwort.daten = zeilen.into_iter().map(treffer).collect();
    Ok(antwort)
}

/// Zieht die Suchtabelle für alle Quellen mit Profil nach. Ein Fehler in einer
/// Quelle hält die übrigen nicht auf.
pub async fn nachziehen(speicher: &Speicher) -> u64 {
    let mut gesamt = 0;
    for p in PROFILE {
        let lauf =
            speicher.quellen_suche_nachziehen(p.quelle, p.art, |schluessel, zeit, inhalt| {
                let f = suchfelder(p, schluessel, zeit, inhalt);
                Sucheintrag {
                    titel: f.titel,
                    text: f.text,
                    namen: f.namen,
                    kennungen: f.kennungen,
                    schwere: f.schwere,
                    cvss: f.cvss,
                    zeit: f.zeit,
                    link: f.link,
                    land: f.land,
                    branche: f.branche,
                    gruppe: f.gruppe,
                    versteckt: f.versteckt,
                }
            });
        match lauf.await {
            Ok(n) => gesamt += n,
            Err(e) => {
                tracing::warn!(quelle = p.quelle, fehler = %e, "Quellensuche: Nachziehen fehlgeschlagen");
            }
        }
    }
    gesamt
}
