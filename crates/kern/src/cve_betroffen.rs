//! CVEs zu Produkt und Version für API (`GET /v1/cve/betroffen`) und MCP
//! (`qw_cve_betroffen`).
//!
//! Die Tabelle `cve_betroffen` liefert alle CVEs des Produkts mit ihren
//! Versionsregeln, `parser::versionen` vergleicht sie mit der gesuchten
//! Version. Filter, Sortierung und Blättern übernimmt die CVE-Suche
//! ([`crate::cve_suche`]) auf den so gefundenen CVEs.

use std::collections::{BTreeMap, HashMap};

use parser::versionen::{self, Angabe, Urteil, Version};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use speicher::{BetroffenAngabe, BetroffenZeile, Speicher, name_normalisieren};
use time::OffsetDateTime;

use crate::api::ApiFehler;
use crate::cve_suche::{
    CveSuchAbfrage, CveSuchAntwort, Treffer, cve_suche_unter, name_pruefen, ungueltig,
};

type Ergebnis<T> = Result<T, ApiFehler>;

const NVD: &str = "nvd";
/// So viele ähnliche Namen nennt die Antwort auf ein unbekanntes Produkt.
const AEHNLICHE_MAX: i64 = 10;
/// So viele Hersteller nennt eine Antwort höchstens.
const HERSTELLER_MAX: usize = 10;

const GRENZEN: [&str; 3] = [
    "Keine Treffer sind keine Entwarnung: CVEs ohne auswertbare Versionsangabe zählt `unklar`.",
    "Rückportierte Korrekturen von Distributionen (Debian, RHEL, Ubuntu) sind nicht berücksichtigt.",
    "Plattform, Module und Einstellungen werden nicht geprüft.",
];

/// Andere Namen desselben Produkts: Herstelleranfang, Name, weiterer Name.
/// Alles so geschrieben, wie es [`name_normalisieren`] liefert.
const WEITERE_NAMEN: [(&str, &str, &str); 9] = [
    ("linux", "linux", "linux kernel"),
    ("apache", "http server", "httpd"),
    ("apache", "httpd", "http server"),
    ("f5", "nginx open source", "nginx"),
    ("nginx", "nginx open source", "nginx"),
    ("cisco", "adaptive security appliance (asa)", "asa"),
    ("cisco", "adaptive security appliance", "asa"),
    (
        "cisco",
        "secure firewall adaptive security appliance (asa)",
        "asa",
    ),
    ("microsoft", "internet information services", "iis"),
];

/// Produktname samt anderer Schreibweisen: ohne Herstellername davor, ohne
/// „software" am Ende, mit den [`WEITERE_NAMEN`].
fn namen(hersteller: &str, produkt: &str) -> Vec<String> {
    let mut out = vec![produkt.to_owned()];
    let erstes = hersteller.split(' ').next().unwrap_or("");
    for vorsatz in [hersteller, erstes] {
        if let Some(r) = produkt
            .strip_prefix(vorsatz)
            .filter(|_| !vorsatz.is_empty())
            .and_then(|r| r.strip_prefix(' '))
        {
            out.push(r.to_owned());
        }
    }
    for i in 0..out.len() {
        if let Some(r) = out[i].strip_suffix(" software") {
            out.push(r.to_owned());
        }
    }
    for i in 0..out.len() {
        for (h, von, zu) in WEITERE_NAMEN {
            if hersteller.starts_with(h) && out[i] == von {
                out.push(zu.to_owned());
            }
        }
    }
    out.sort();
    out.dedup();
    out
}

fn zeilen(satz: &Value) -> Vec<BetroffenZeile> {
    versionen::angaben(satz)
        .into_iter()
        .filter_map(|p| {
            let produkt = name_normalisieren(&p.produkt)?;
            let hersteller = name_normalisieren(&p.hersteller).unwrap_or_default();
            Some(BetroffenZeile {
                quelle: p.quelle.to_owned(),
                namen: namen(&hersteller, &produkt),
                hersteller,
                angaben: serde_json::to_value(p.angaben).ok()?,
            })
        })
        .collect()
}

/// Übernimmt neue und geänderte NVD-CVEs nach `cve_betroffen`.
pub async fn nachziehen(speicher: &Speicher) -> Result<u64, speicher::Fehler> {
    speicher.cve_betroffen_nachziehen(zeilen).await
}

/// Parameter; `produkt` und `version` sind Pflicht, der Rest filtert wie in
/// der CVE-Suche.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BetroffenAbfrage {
    produkt: String,
    version: String,
    hersteller: Option<String>,
    /// Auch CVEs ohne auswertbare Versionsangabe auflisten.
    unklare: Option<bool>,
    stufe: Option<String>,
    min_cvss: Option<f64>,
    min_epss: Option<f64>,
    kev: Option<bool>,
    exploit: Option<bool>,
    cwe: Option<String>,
    von: Option<String>,
    bis: Option<String>,
    sort: Option<String>,
    cursor: Option<String>,
    pub limit: Option<i64>,
}

/// Was eine Quelle zur gesuchten Version sagt.
#[derive(Debug, Clone, PartialEq, Serialize)]
struct Grundlage {
    /// `nvd` (CPE-Bereiche) oder `cna` (Hersteller und ADP).
    quelle: String,
    hersteller: Vec<String>,
    urteil: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    bereich: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    behoben_ab: Option<String>,
    /// Bei `unklar`: die Angabe, an der es scheitert.
    #[serde(skip_serializing_if = "Option::is_none")]
    grund: Option<String>,
    #[serde(skip)]
    kombination: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
struct Bewertung {
    urteil: &'static str,
    /// Eine Quelle sagt betroffen, die andere nicht.
    widerspruch: bool,
    /// Laut NVD nur zusammen mit anderen Produkten verwundbar.
    nur_in_kombination: bool,
    grundlage: Vec<Grundlage>,
}

#[derive(Serialize)]
pub struct BetroffenTreffer {
    #[serde(flatten)]
    treffer: Treffer,
    #[serde(flatten)]
    bewertung: Bewertung,
}

#[derive(Serialize)]
struct HerstellerAnzahl {
    hersteller: String,
    cves: usize,
}

#[derive(Serialize)]
pub struct BetroffenAntwort {
    produkt: String,
    version: String,
    /// Hersteller der ausgewerteten Angaben, die häufigsten zuerst; leer, wo
    /// die Quelle keinen nennt.
    hersteller: Vec<HerstellerAnzahl>,
    /// CVEs des Produkts ohne auswertbare Versionsangabe, nach Filtern (erste
    /// Seite).
    #[serde(skip_serializing_if = "Option::is_none")]
    unklar: Option<i64>,
    grenzen: [&'static str; 3],
    #[serde(flatten)]
    suche: CveSuchAntwort<BetroffenTreffer>,
}

const BETROFFEN: &str = "betroffen";
const NICHT: &str = "nicht_betroffen";
const UNKLAR: &str = "unklar";

/// Urteil über eine CVE aus allen ihren Angaben zum Produkt.
fn bewerten(angaben: &[BetroffenAngabe], v: &Version) -> Bewertung {
    let mut je_quelle: BTreeMap<&str, (Vec<String>, Vec<Angabe>)> = BTreeMap::new();
    for a in angaben {
        let (hersteller, regeln) = je_quelle.entry(&a.quelle).or_default();
        if !a.hersteller.is_empty() && !hersteller.contains(&a.hersteller) {
            hersteller.push(a.hersteller.clone());
        }
        match serde_json::from_str::<Vec<Angabe>>(&a.angaben) {
            Ok(r) => regeln.extend(r),
            Err(e) => tracing::warn!(cve = %a.cve, fehler = %e, "Versionsangaben unlesbar"),
        }
    }
    let grundlage: Vec<Grundlage> = je_quelle
        .into_iter()
        .map(|(quelle, (hersteller, regeln))| {
            let mut g = Grundlage {
                quelle: quelle.to_owned(),
                hersteller,
                urteil: NICHT,
                bereich: None,
                behoben_ab: None,
                grund: None,
                kombination: false,
            };
            match versionen::pruefen(&regeln, v) {
                Urteil::Betroffen(t) => {
                    g.urteil = BETROFFEN;
                    g.bereich = Some(t.bereich);
                    g.behoben_ab = t.behoben_ab;
                    g.kombination = t.kombination;
                }
                Urteil::Nicht => {}
                Urteil::Unklar(u) => {
                    g.urteil = UNKLAR;
                    g.grund = Some(u);
                }
            }
            g
        })
        .collect();
    let gibt = |u: &str| grundlage.iter().any(|g| g.urteil == u);
    Bewertung {
        urteil: if gibt(BETROFFEN) {
            BETROFFEN
        } else if gibt(NICHT) {
            NICHT
        } else {
            UNKLAR
        },
        widerspruch: gibt(BETROFFEN) && gibt(NICHT),
        nur_in_kombination: grundlage.iter().any(|g| g.kombination),
        grundlage,
    }
}

/// Führt die Suche aus. Ohne sichtbare Quelle nvd: "unbekannt".
pub async fn cve_betroffen(
    speicher: &Speicher,
    jetzt: OffsetDateTime,
    a: &BetroffenAbfrage,
    limit: i64,
    sichtbar: impl Fn(&str) -> bool,
) -> Ergebnis<BetroffenAntwort> {
    let Some(produkt) = name_pruefen(Some(&a.produkt), "produkt")? else {
        return ungueltig("produkt fehlt");
    };
    let hersteller = name_pruefen(a.hersteller.as_deref(), "hersteller")?;
    let version = a.version.trim().to_owned();
    let Some(v) = Version::lesen(&version).filter(|_| !version.contains('*')) else {
        return ungueltig("version: eine einzelne Version, z. B. 7.4.3 oder 1.0.2k");
    };
    if a.sort.as_deref() == Some("relevanz") {
        return ungueltig("sort: datum, cvss oder epss");
    }
    if !sichtbar(NVD) {
        return Err(ApiFehler::Unbekannt(format!("Quelle {NVD}")));
    }
    let mut zeilen = speicher.cve_betroffen_produkt(&produkt).await?;
    if zeilen.is_empty() {
        let aehnlich = speicher
            .cve_betroffen_aehnlich(&produkt, AEHNLICHE_MAX)
            .await?;
        let hinweis = if aehnlich.is_empty() {
            String::new()
        } else {
            format!("; ähnlich: {}", aehnlich.join(", "))
        };
        return Err(ApiFehler::Unbekannt(format!("Produkt {produkt}{hinweis}")));
    }
    let je_hersteller = |zeilen: &[BetroffenAngabe]| {
        let mut zahl: HashMap<&str, usize> = HashMap::new();
        let mut letzte: HashMap<&str, &str> = HashMap::new();
        for z in zeilen {
            if letzte.insert(&z.hersteller, &z.cve) != Some(&z.cve) {
                *zahl.entry(&z.hersteller).or_default() += 1;
            }
        }
        let mut l: Vec<HerstellerAnzahl> = zahl
            .into_iter()
            .map(|(h, cves)| HerstellerAnzahl {
                hersteller: h.to_owned(),
                cves,
            })
            .collect();
        l.sort_by(|x, y| (y.cves, &x.hersteller).cmp(&(x.cves, &y.hersteller)));
        l.truncate(HERSTELLER_MAX);
        l
    };
    if let Some(h) = &hersteller {
        let alle = je_hersteller(&zeilen);
        if !zeilen.iter().any(|z| z.hersteller.contains(h.as_str())) {
            let namen: Vec<String> = alle
                .into_iter()
                .map(|h| h.hersteller)
                .filter(|h| !h.is_empty())
                .collect();
            return Err(ApiFehler::Unbekannt(format!(
                "Hersteller {h} zu {produkt}; vorhanden: {}",
                namen.join(", ")
            )));
        }
        // Angaben ohne Hersteller bleiben: Der Filter kann sie nicht
        // ausschließen, und sie still wegzulassen verschwiege CVEs.
        zeilen.retain(|z| z.hersteller.is_empty() || z.hersteller.contains(h.as_str()));
    }
    let genannte = je_hersteller(&zeilen);
    // Rechenarbeit (beim Linux-Kernel Zehntausende Regeln) neben der Laufzeit.
    let mut bewertet: HashMap<String, Bewertung> = tokio::task::spawn_blocking(move || {
        zeilen
            .chunk_by(|x, y| x.cve == y.cve)
            .map(|g| (g[0].cve.clone(), bewerten(g, &v)))
            .filter(|(_, b)| b.urteil != NICHT)
            .collect()
    })
    .await
    .map_err(|e| ApiFehler::Intern(e.to_string()))?;

    let auswahl = |urteil: &str| -> Vec<String> {
        bewertet
            .iter()
            .filter(|(_, b)| b.urteil == urteil)
            .map(|(c, _)| c.clone())
            .collect()
    };
    let (mut liste, unklare) = (auswahl(BETROFFEN), auswahl(UNKLAR));
    let suche = CveSuchAbfrage {
        stufe: a.stufe.clone(),
        min_cvss: a.min_cvss,
        min_epss: a.min_epss,
        kev: a.kev,
        exploit: a.exploit,
        cwe: a.cwe.clone(),
        von: a.von.clone(),
        bis: a.bis.clone(),
        sort: a.sort.clone(),
        cursor: a.cursor.clone(),
        ..CveSuchAbfrage::default()
    };
    let unklar = if a.cursor.is_some() {
        None
    } else if unklare.is_empty() {
        Some(0)
    } else {
        // Dieselben Filter, nur gezählt.
        let nur = Some(unklare.clone());
        cve_suche_unter(speicher, jetzt, &suche, 1, &sichtbar, nur)
            .await?
            .treffer_gesamt
    };
    if a.unklare == Some(true) {
        liste.extend(unklare);
    }
    let mut treffer =
        cve_suche_unter(speicher, jetzt, &suche, limit, &sichtbar, Some(liste)).await?;
    if let Some(n) = treffer.ausstehend.as_mut() {
        *n = (*n).max(speicher.cve_betroffen_ausstehend().await?);
    }
    Ok(BetroffenAntwort {
        produkt,
        version,
        hersteller: genannte,
        unklar,
        grenzen: GRENZEN,
        suche: treffer.abbilden(|t| BetroffenTreffer {
            bewertung: bewertet.remove(&t.cve).unwrap_or(Bewertung {
                urteil: UNKLAR,
                widerspruch: false,
                nur_in_kombination: false,
                grundlage: Vec::new(),
            }),
            treffer: t,
        }),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn schreibweisen_eines_produkts() {
        let n = |h, p| namen(h, p);
        assert!(n("apache", "http server").contains(&"httpd".into()));
        assert!(
            n("apache software foundation", "apache http server").contains(&"http server".into())
        );
        assert!(n("linux", "linux").contains(&"linux kernel".into()));
        assert!(n("linux", "linux kernel").contains(&"linux kernel".into()));
        assert!(n("cisco", "cisco ios xe software").contains(&"ios xe".into()));
        assert!(
            n("cisco", "cisco adaptive security appliance (asa) software").contains(&"asa".into())
        );
        assert!(n("cisco", "adaptive security appliance software").contains(&"asa".into()));
        assert_eq!(n("fortinet", "fortios"), ["fortios"]);
        assert_eq!(n("", "ding"), ["ding"]);
    }
}
