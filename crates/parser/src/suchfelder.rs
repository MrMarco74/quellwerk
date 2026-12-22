//! Suchfelder für die Suche über alle Quellen (`GET /v1/suche`): bringt die
//! Sätze der verschiedenen Quellen auf dieselben Felder (Titel, Text, Namen,
//! Kennungen, Schwere, Zeit, Land, Branche, Gruppe, Link).
//!
//! Welche Felder eines Satzes gemeint sind, steht je Quelle in [`PROFILE`] als
//! Pfade: Feldnamen mit `.` getrennt, `*` steht für alle Einträge einer Liste
//! oder eines Objekts. Eine Quelle ohne Profil ist nicht Teil der Suche.
//!
//! Links auf Leak-Seiten (ransomware.live, RansomLook) bleiben bewusst weg.

use serde_json::Value;
use time::OffsetDateTime;

use crate::advisory_seite::text_aus_html;
use crate::land::iso_kuerzel;
use crate::zeit::zeitpunkt;

/// Längen in Zeichen; der volle Inhalt steht im Rohsatz.
const TITEL_MAX: usize = 500;
const TEXT_MAX: usize = 4000;
const NAMEN_MAX: usize = 200;
const NAME_MAX: usize = 200;

pub const ARTEN: [&str; 6] = [
    "advisory", "vorfall", "meldung", "exploit", "regel", "technik",
];

/// Woher die Suchfelder einer Quelle kommen. Bei Einzelwerten zählt der erste
/// Pfad mit einem brauchbaren Wert, bei Listen zählen alle Pfade.
pub struct Profil {
    pub quelle: &'static str,
    /// Eine aus [`ARTEN`].
    pub art: &'static str,
    titel: &'static [&'static str],
    text: &'static [&'static str],
    /// `text` ist HTML.
    html: bool,
    /// Hersteller, Produkte, Organisationen, Gruppen, Schlagwörter.
    namen: &'static [&'static str],
    /// Name, der für alle Sätze gilt, z. B. der Hersteller eines PSIRT-Feeds.
    anbieter: &'static [&'static str],
    /// Eigene Kennung und genannte CVEs; der Schlüssel kommt immer dazu.
    kennungen: &'static [&'static str],
    schwere: &'static [&'static str],
    cvss: &'static [&'static str],
    /// Erste Veröffentlichung (frühester Wert des Pfads), sonst die Quellzeit.
    datum: &'static [&'static str],
    link: &'static [&'static str],
    /// Link, in dem `{}` für den Schlüssel steht (ohne Treffer in `link`).
    linkmuster: Option<&'static str>,
    land: &'static [&'static str],
    branche: &'static [&'static str],
    gruppe: &'static [&'static str],
    /// Ist einer dieser Werte `true` oder ein Text, erscheint der Satz nicht.
    versteckt: &'static [&'static str],
}

const LEER: Profil = Profil {
    quelle: "",
    art: "",
    titel: &["titel"],
    text: &["zusammenfassung"],
    html: false,
    namen: &[],
    anbieter: &[],
    kennungen: &["id", "cves.*"],
    schwere: &["schweregrad"],
    cvss: &[],
    datum: &["veroeffentlicht"],
    link: &["link"],
    linkmuster: None,
    land: &[],
    branche: &[],
    gruppe: &[],
    versteckt: &[],
};

const CSAF: Profil = Profil {
    art: "advisory",
    namen: &["produkte.*.*", "herausgeber", "anbieter"],
    cvss: &["cvss_max.basis"],
    datum: &["erstveroeffentlicht"],
    link: &["referenzen"],
    ..LEER
};

pub const PROFILE: &[Profil] = &[
    Profil {
        quelle: "bsi_wid",
        ..CSAF
    },
    Profil {
        quelle: "csaf_aggregator",
        ..CSAF
    },
    Profil {
        quelle: "cisa_ics_csaf",
        art: "advisory",
        anbieter: &["CISA"],
        namen: &[
            "hersteller.*",
            "produkte.*.hersteller",
            "produkte.*.produkt",
        ],
        cvss: &["cvss_v3_max", "cvss_v4_max"],
        branche: &["sektoren.*"],
        ..LEER
    },
    Profil {
        quelle: "msrc",
        art: "advisory",
        anbieter: &["Microsoft"],
        titel: &["Title.Value"],
        text: &["Notes.*.Value"],
        html: true,
        namen: &["Produkte.*"],
        kennungen: &["CVE"],
        cvss: &["CVSSScoreSets.*.BaseScore"],
        datum: &["RevisionHistory.*.Date"],
        linkmuster: Some("https://msrc.microsoft.com/update-guide/vulnerability/{}"),
        ..LEER
    },
    Profil {
        quelle: "fortinet_psirt",
        art: "advisory",
        anbieter: &["Fortinet"],
        namen: &["produkte.*"],
        cvss: &["cvss"],
        ..LEER
    },
    Profil {
        quelle: "cisco_psirt",
        art: "advisory",
        anbieter: &["Cisco"],
        titel: &["title"],
        text: &["description"],
        html: true,
        datum: &[],
        ..LEER
    },
    Profil {
        quelle: "broadcom_vmsa",
        art: "advisory",
        anbieter: &["VMware", "Broadcom"],
        titel: &["title"],
        text: &["workAround"],
        html: true,
        namen: &["supportProducts"],
        schwere: &["severity"],
        link: &["notificationUrl"],
        ..LEER
    },
    Profil {
        quelle: "ivanti_advisory",
        art: "advisory",
        anbieter: &["Ivanti"],
        text: &["beschreibung"],
        html: true,
        namen: &["produkte.*"],
        ..LEER
    },
    Profil {
        quelle: "oracle_cpu",
        art: "advisory",
        anbieter: &["Oracle"],
        namen: &["produkte.*"],
        cvss: &["cvss"],
        ..LEER
    },
    Profil {
        quelle: "ghsa",
        art: "advisory",
        titel: &["summary"],
        text: &["description"],
        namen: &[
            "vulnerabilities.*.package.name",
            "vulnerabilities.*.package.ecosystem",
        ],
        kennungen: &["ghsa_id", "cve_id"],
        schwere: &["severity"],
        cvss: &["cvss.score"],
        datum: &["published_at"],
        link: &["html_url"],
        versteckt: &["withdrawn_at"],
        ..LEER
    },
    Profil {
        quelle: "ubuntu_usn",
        art: "advisory",
        anbieter: &["Ubuntu"],
        titel: &["title"],
        text: &["summary", "description"],
        namen: &["release_packages.*.*.name"],
        datum: &["published"],
        linkmuster: Some("https://ubuntu.com/security/notices/{}"),
        versteckt: &["is_hidden"],
        ..LEER
    },
    Profil {
        quelle: "rhel_csaf",
        art: "advisory",
        anbieter: &["Red Hat"],
        namen: &["produktstatus.*.*.produkt"],
        datum: &["erstveroeffentlicht"],
        link: &["references"],
        ..LEER
    },
    Profil {
        quelle: "advisory_seite",
        art: "advisory",
        titel: &["url"],
        text: &["text"],
        kennungen: &["cves.*"],
        datum: &[],
        link: &["endadresse", "url"],
        ..LEER
    },
    Profil {
        quelle: "ransomware_live",
        art: "vorfall",
        titel: &["post_title"],
        text: &["description"],
        namen: &["website", "group_name"],
        kennungen: &[],
        datum: &[],
        link: &[],
        land: &["country"],
        branche: &["activity"],
        gruppe: &["group_name"],
        ..LEER
    },
    Profil {
        quelle: "ransomlook",
        art: "vorfall",
        titel: &["post_title"],
        text: &["description"],
        namen: &["group_name"],
        kennungen: &[],
        datum: &[],
        link: &[],
        gruppe: &["group_name"],
        ..LEER
    },
    Profil {
        quelle: "konbriefing",
        art: "vorfall",
        text: &["text"],
        namen: &["organisation", "ort", "leads.*"],
        datum: &["datum"],
        link: &["links.*.url"],
        land: &["land"],
        ..LEER
    },
    Profil {
        quelle: "sec_8k",
        art: "vorfall",
        titel: &["display_names.*"],
        text: &[],
        namen: &["display_names.*", "biz_locations.*"],
        kennungen: &["adsh"],
        datum: &["file_date"],
        ..LEER
    },
    Profil {
        quelle: "rss",
        art: "meldung",
        html: true,
        namen: &["feed_name", "kategorien.*"],
        kennungen: &["cves.*"],
        datum: &["datum"],
        ..LEER
    },
    Profil {
        quelle: "news_searxng",
        art: "meldung",
        text: &["anriss"],
        kennungen: &[],
        datum: &["datum"],
        ..LEER
    },
    Profil {
        quelle: "ai_threat_watch",
        art: "meldung",
        namen: &["akteure.*", "werkzeuge.*", "tags.*"],
        ..LEER
    },
    Profil {
        quelle: "otx",
        art: "meldung",
        titel: &["name"],
        text: &["beschreibung"],
        namen: &["gegner", "malware_familien.*", "laender.*", "tags.*"],
        datum: &["erstellt"],
        branche: &["branchen.*"],
        ..LEER
    },
    Profil {
        quelle: "exploitdb",
        art: "exploit",
        titel: &["description"],
        text: &[],
        namen: &["platform", "type"],
        kennungen: &["cves.*"],
        datum: &["date_published"],
        ..LEER
    },
    Profil {
        quelle: "metasploit",
        art: "exploit",
        titel: &["name"],
        text: &["description"],
        namen: &["platform"],
        kennungen: &["cves.*"],
        datum: &["disclosure_date"],
        ..LEER
    },
    Profil {
        quelle: "nuclei_templates",
        art: "exploit",
        titel: &["templates.*.name"],
        text: &[],
        namen: &["templates.*.name"],
        kennungen: &["cve", "templates.*.id"],
        schwere: &["templates.*.schweregrad"],
        cvss: &["templates.*.cvss"],
        datum: &[],
        ..LEER
    },
    Profil {
        quelle: "sigmahq",
        art: "regel",
        text: &["beschreibung"],
        namen: &["attack.*", "tags.*"],
        schwere: &[],
        datum: &["datum"],
        ..LEER
    },
    Profil {
        quelle: "signature_base",
        art: "regel",
        titel: &["regel"],
        text: &["beschreibung"],
        namen: &["tags.*"],
        kennungen: &["cves.*"],
        datum: &["datum"],
        ..LEER
    },
    Profil {
        quelle: "mitre_attack",
        art: "technik",
        titel: &["name"],
        text: &["beschreibung"],
        namen: &["aliase.*"],
        kennungen: &["id"],
        datum: &["erstellt"],
        link: &["url"],
        versteckt: &["revoked", "deprecated"],
        ..LEER
    },
];

pub fn profil(quelle: &str) -> Option<&'static Profil> {
    PROFILE.iter().find(|p| p.quelle == quelle)
}

/// Suchfelder eines Satzes.
#[derive(Debug, Clone, PartialEq)]
pub struct Suchfelder {
    pub titel: String,
    pub text: String,
    pub namen: Vec<String>,
    /// Großgeschrieben, ohne Dubletten.
    pub kennungen: Vec<String>,
    /// `CRITICAL`, `HIGH`, `MEDIUM` oder `LOW`.
    pub schwere: Option<&'static str>,
    pub cvss: Option<f64>,
    pub zeit: Option<OffsetDateTime>,
    pub link: Option<String>,
    /// ISO-Kürzel mit zwei Buchstaben.
    pub land: Option<String>,
    pub branche: Option<String>,
    pub gruppe: Option<String>,
    /// Zurückgezogen oder veraltet: nicht in den Treffern zeigen.
    pub versteckt: bool,
}

/// Alle Werte unter `pfad`, siehe Moduldoku.
fn werte<'a>(wurzel: &'a Value, pfad: &str) -> Vec<&'a Value> {
    let mut stand = vec![wurzel];
    for teil in pfad.split('.') {
        stand = stand
            .into_iter()
            .flat_map(|v| -> Vec<&Value> {
                match (teil, v) {
                    ("*", Value::Array(a)) => a.iter().collect(),
                    ("*", Value::Object(o)) => o.values().collect(),
                    ("*", _) => Vec::new(),
                    (feld, v) => v.get(feld).into_iter().collect(),
                }
            })
            .collect();
    }
    stand
}

/// Texte (und Zahlen als Text) unter `pfad`, Leerraum zusammengezogen.
/// Nullbytes nimmt die Datenbank nicht an.
fn texte(wurzel: &Value, pfad: &str) -> Vec<String> {
    werte(wurzel, pfad)
        .into_iter()
        .filter_map(|v| match v {
            Value::String(s) => Some(s.replace('\0', "")),
            Value::Number(n) => Some(n.to_string()),
            _ => None,
        })
        .map(|s| s.split_whitespace().collect::<Vec<_>>().join(" "))
        .filter(|s| !s.is_empty())
        .collect()
}

fn erster(wurzel: &Value, pfade: &[&str]) -> Option<String> {
    pfade
        .iter()
        .find_map(|p| texte(wurzel, p).into_iter().next())
}

fn kuerzen(s: String, max: usize) -> String {
    match s.char_indices().nth(max) {
        Some((i, _)) => s[..i].to_owned(),
        None => s,
    }
}

fn ohne_dubletten(liste: impl IntoIterator<Item = String>, max: usize) -> Vec<String> {
    let mut gesehen = std::collections::HashSet::new();
    liste
        .into_iter()
        .filter(|n| gesehen.insert(n.to_lowercase()))
        .take(max)
        .collect()
}

/// Schwere der Quellen auf die vier Stufen der CVE-Suche bringen.
fn schwere(text: &str) -> Option<&'static str> {
    Some(match text.to_lowercase().as_str() {
        "critical" | "kritisch" => "CRITICAL",
        "high" | "hoch" | "important" => "HIGH",
        "medium" | "mittel" | "moderate" => "MEDIUM",
        "low" | "niedrig" => "LOW",
        _ => return None,
    })
}

/// Stufe nach der CVSS-Skala, wenn die Quelle nur den Wert nennt.
fn schwere_aus_cvss(cvss: f64) -> &'static str {
    match cvss {
        9.0.. => "CRITICAL",
        7.0.. => "HIGH",
        4.0.. => "MEDIUM",
        _ => "LOW",
    }
}

/// Seite des Advisorys aus CSAF-Verweisen: `self`, möglichst nicht die JSON-Datei.
fn csaf_link(verweise: &Value) -> Option<String> {
    let mut eigene: Vec<&str> = verweise
        .as_array()?
        .iter()
        .filter(|v| v.get("category").and_then(Value::as_str) == Some("self"))
        .filter_map(|v| v.get("url").and_then(Value::as_str))
        .collect();
    eigene.sort_by_key(|u| u.ends_with(".json"));
    eigene.first().map(|u| (*u).to_owned())
}

/// Suchfelder eines Satzes nach dem Profil seiner Quelle.
pub fn suchfelder(
    p: &Profil,
    schluessel: &str,
    quellzeit: Option<OffsetDateTime>,
    inhalt: &Value,
) -> Suchfelder {
    let alle =
        |pfade: &[&str]| -> Vec<String> { pfade.iter().flat_map(|pf| texte(inhalt, pf)).collect() };
    let html = |s: String| {
        if p.html {
            // Als Fragment lesen: ein Titel kann auch nur aus Text bestehen.
            text_aus_html(s.as_bytes())
        } else {
            s
        }
    };
    let titel = html(erster(inhalt, p.titel).unwrap_or_default());
    let text = p
        .text
        .iter()
        .flat_map(|pf| texte(inhalt, pf))
        .map(html)
        .collect::<Vec<_>>()
        .join("\n");
    let link = p
        .link
        .iter()
        .find_map(|pf| match *pf {
            "referenzen" | "references" => csaf_link(inhalt.get(*pf)?),
            pf => texte(inhalt, pf).into_iter().next(),
        })
        .filter(|l| l.starts_with("https://") || l.starts_with("http://"))
        .or_else(|| p.linkmuster.map(|m| m.replace("{}", schluessel)));
    let cvss = alle(p.cvss)
        .iter()
        .filter_map(|c| c.parse::<f64>().ok())
        .find(|c| *c > 0.0 && *c <= 10.0);
    Suchfelder {
        titel: kuerzen(
            if titel.is_empty() {
                schluessel.to_owned()
            } else {
                titel
            },
            TITEL_MAX,
        ),
        text: kuerzen(text, TEXT_MAX),
        namen: ohne_dubletten(
            p.anbieter
                .iter()
                .map(|a| (*a).to_owned())
                .chain(alle(p.namen))
                .map(|n| kuerzen(n.replace("&nbsp;", " ").trim().to_owned(), NAME_MAX)),
            NAMEN_MAX,
        ),
        kennungen: ohne_dubletten(
            std::iter::once(schluessel.to_owned())
                .chain(alle(p.kennungen))
                .map(|k| k.to_uppercase()),
            usize::MAX,
        ),
        schwere: alle(p.schwere)
            .iter()
            .find_map(|s| schwere(s))
            .or(cvss.map(schwere_aus_cvss)),
        cvss,
        zeit: p
            .datum
            .iter()
            .find_map(|pf| {
                texte(inhalt, pf)
                    .iter()
                    .filter_map(|t| zeitpunkt(t).ok())
                    .filter(|t| t.year() >= 1980)
                    .min()
            })
            .or(quellzeit),
        link,
        land: erster(inhalt, p.land).and_then(|l| iso_kuerzel(&l)),
        branche: Some(alle(p.branche).join(", "))
            .filter(|b| !b.is_empty() && b != "Not Found")
            .map(|b| kuerzen(b, NAME_MAX)),
        gruppe: erster(inhalt, p.gruppe),
        versteckt: p
            .versteckt
            .iter()
            .flat_map(|pf| werte(inhalt, pf))
            .any(|v| matches!(v, Value::Bool(true)) || v.as_str().is_some_and(|s| !s.is_empty())),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use time::macros::datetime;

    fn felder(quelle: &str, schluessel: &str, inhalt: Value) -> Suchfelder {
        suchfelder(profil(quelle).unwrap(), schluessel, None, &inhalt)
    }

    #[test]
    fn profile_eindeutig_und_mit_bekannter_art() {
        for (i, p) in PROFILE.iter().enumerate() {
            assert!(ARTEN.contains(&p.art), "{}", p.quelle);
            assert!(PROFILE[..i].iter().all(|q| q.quelle != p.quelle));
        }
        assert!(profil("nvd").is_none());
    }

    #[test]
    fn csaf_mit_deutscher_schwere_und_portallink() {
        let f = felder(
            "bsi_wid",
            "WID-SEC-W-2026-0001",
            json!({
                "id": "WID-SEC-W-2026-0001", "titel": "Beispiel: Schwachstelle",
                "zusammenfassung": "Ein  Angreifer\nkann …", "schweregrad": "hoch",
                "cves": ["CVE-2026-0001"], "herausgeber": "BSI",
                "produkte": {"known_affected": ["Produkt A", "produkt a", "Produkt B"]},
                "erstveroeffentlicht": "2026-12-01T23:00:00.000+00:00",
                "referenzen": [
                    {"category": "external", "url": "https://example.org/x"},
                    {"category": "self", "url": "https://example.org/a.json"},
                    {"category": "self", "url": "https://example.org/portal"}],
            }),
        );
        assert_eq!(f.text, "Ein Angreifer kann …");
        assert_eq!(f.namen, ["Produkt A", "Produkt B", "BSI"]);
        assert_eq!(f.kennungen, ["WID-SEC-W-2026-0001", "CVE-2026-0001"]);
        assert_eq!(f.schwere, Some("HIGH"));
        assert_eq!(f.zeit, Some(datetime!(2026-12-01 23:00 UTC)));
        assert_eq!(f.link.as_deref(), Some("https://example.org/portal"));
        assert!(!f.versteckt);
    }

    #[test]
    fn msrc_html_fruehestes_datum_und_linkmuster() {
        let f = felder(
            "msrc",
            "CVE-2026-0002",
            json!({
                "Title": {"Value": "Beispiel RCE"}, "schweregrad": "Important",
                "Notes": [{"Value": "<p>Erster <b>Teil</b></p>"}, {"Value": "Zweiter"}],
                "CVSSScoreSets": [{"BaseScore": 0.0}, {"BaseScore": 8.8}],
                "Produkte": {"1": "Windows 11"},
                "RevisionHistory": [{"Date": "2026-12-09T08:00:00"},
                                    {"Date": "0001-01-01T00:00:00"},
                                    {"Date": "2026-12-08T08:00:00"}],
            }),
        );
        assert_eq!(f.text, "Erster Teil\nZweiter");
        assert_eq!((f.schwere, f.cvss), (Some("HIGH"), Some(8.8)));
        assert_eq!(f.zeit, Some(datetime!(2026-12-08 08:00 UTC)));
        assert!(f.link.unwrap().ends_with("/vulnerability/CVE-2026-0002"));
    }

    #[test]
    fn vorfaelle_land_gruppe_und_kein_link_auf_leakseiten() {
        let f = felder(
            "ransomware_live",
            "gruppe|Firma|2026",
            json!({"post_title": "Firma", "group_name": "gruppe", "country": "DE",
                   "activity": "Not Found", "post_url": "http://beispiel.onion/x"}),
        );
        assert_eq!(f.land.as_deref(), Some("DE"));
        assert_eq!(f.gruppe.as_deref(), Some("gruppe"));
        assert_eq!((f.branche, f.link), (None, None));
        let f = felder(
            "konbriefing",
            "Res1",
            json!({"titel": "Angriff", "land": "Großbritannien", "datum": "2026-06-01"}),
        );
        assert_eq!(f.land.as_deref(), Some("GB"));
        assert_eq!(f.zeit, Some(datetime!(2026-06-01 00:00 UTC)));
    }

    #[test]
    fn fester_anbieter_und_schwere_aus_cvss() {
        let f = felder(
            "cisa_ics_csaf",
            "ICSA-1",
            json!({"titel": "x", "cvss_v3_max": 9.8}),
        );
        assert_eq!((f.namen[0].as_str(), f.schwere), ("CISA", Some("CRITICAL")));
        let f = felder(
            "fortinet_psirt",
            "FG-IR-1",
            json!({"produkte": ["FortiOS"]}),
        );
        assert_eq!(f.namen, ["Fortinet", "FortiOS"]);
        assert_eq!(f.schwere, None);
    }

    #[test]
    fn versteckt_nur_mit_wert() {
        let g = |w: Value| felder("ghsa", "GHSA-1", json!({ "withdrawn_at": w })).versteckt;
        assert!(!g(Value::Null));
        assert!(g(json!("2026-12-01T00:00:00Z")));
        let m = |w: bool| felder("mitre_attack", "T1", json!({ "revoked": w })).versteckt;
        assert!(m(true) && !m(false));
    }

    #[test]
    fn fehlende_felder_und_lange_texte() {
        let q = Some(datetime!(2026-01-01 00:00 UTC));
        let p = profil("sigmahq").unwrap();
        let f = suchfelder(p, "s1", q, &json!({ "beschreibung": "ä".repeat(5000) }));
        assert_eq!((f.titel.as_str(), f.zeit), ("s1", q));
        assert_eq!(f.text.chars().count(), TEXT_MAX);
        assert_eq!(suchfelder(p, "s1", q, &Value::Null).text, "");
    }
}
