//! IOC-Suche für API (`GET /v1/ioc`) und MCP (`qw_ioc`): Hash, IP, Domain oder
//! URL auf einmal in allen IOC-Quellen ([`parser::ioc::QUELLEN`]). Welche
//! Quellen beitragen dürfen, bestimmt der Aufrufer (`sichtbar`).

use parser::ioc::{Beziehung, QUELLEN, WERT_MAX, angaben, erkennen, marken};
use serde::{Deserialize, Serialize};
use speicher::{IocTreffer, Speicher};
use time::OffsetDateTime;
use time::serde::rfc3339;

use crate::api::{ApiFehler, FrischeEintrag, frische_liste};
use crate::cve_suche::ungueltig;

/// So viele Werte nimmt eine Anfrage höchstens.
pub const WERTE_MAX: usize = 20;
/// Treffer je Wert.
pub const IOC_LIMIT_STANDARD: i64 = 10;
pub const IOC_LIMIT_MAX: i64 = 100;

type Ergebnis<T> = Result<T, ApiFehler>;

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IocAbfrage {
    /// Einer oder mehrere, durch Leerraum getrennt.
    #[serde(default)]
    werte: String,
    /// Eine oder mehrere, durch Komma getrennt.
    quelle: Option<String>,
    pub limit: Option<i64>,
}

#[derive(Serialize)]
struct Treffer {
    quelle: String,
    schluessel: String,
    /// Verhältnis zum Suchwert ([`Beziehung::name`]).
    beziehung: &'static str,
    /// Der Indikator, wie ihn die Quelle schreibt.
    gemeldet: Option<String>,
    bedrohung: Option<String>,
    malware: Option<String>,
    status: Option<String>,
    vertrauen: Option<i64>,
    /// Aufnahme bei der Quelle; bei OTX die letzte Änderung des Pulse.
    #[serde(with = "rfc3339::option")]
    aufgenommen: Option<OffsetDateTime>,
    zuletzt_gesehen: Option<String>,
    tags: Vec<String>,
    link: Option<String>,
}

#[derive(Serialize)]
struct Anzahl {
    quelle: String,
    beziehung: &'static str,
    treffer: i64,
}

#[derive(Serialize)]
struct WertErgebnis {
    eingabe: String,
    /// hash, ip, domain, url; `null`: nicht erkannt und nicht gesucht.
    typ: Option<&'static str>,
    wert: Option<String>,
    treffer_gesamt: i64,
    abgeschnitten: bool,
    treffer_je_quelle: Vec<Anzahl>,
    treffer: Vec<Treffer>,
}

#[derive(Serialize)]
struct Ausstehend {
    quelle: String,
    saetze: i64,
}

#[derive(Serialize)]
pub struct IocAntwort {
    /// Zahl der gesuchten Werte.
    anzahl: usize,
    #[serde(with = "rfc3339")]
    abgefragt_am: OffsetDateTime,
    durchsuchte_quellen: Vec<String>,
    /// Was ein fehlender oder ein gefundener Treffer nicht aussagt.
    grenzen: Vec<&'static str>,
    /// Sätze, deren neueste Version die Suche noch nicht kennt.
    ausstehend: Vec<Ausstehend>,
    /// Herkunft und Frische aller durchsuchten Quellen, auch ohne Treffer.
    quellen: Vec<FrischeEintrag>,
    daten: Vec<WertErgebnis>,
}

fn grenzen(quellen: &[String]) -> Vec<&'static str> {
    let mut g = vec![
        "Kein Treffer heißt nur, dass diese Quellen den Wert nicht führen, nicht dass er harmlos ist.",
        "Nur beziehung=exakt meint den Wert selbst; bei gemeinsam genutzten Hosts (Cloudspeicher, CDN, GitHub) belasten url_auf_host, subdomain und uebergeordnete_domain den Host nicht.",
    ];
    if quellen.iter().any(|q| q == "otx") {
        g.push("OTX: gespeichert sind nur die ersten 50 Indikatoren je Pulse, weitere findet die Suche nicht.");
    }
    if quellen.iter().any(|q| q == "malwarebazaar") {
        g.push("Ein gleicher Imphash (beziehung=imphash) ist nicht dieselbe Datei.");
    }
    g
}

fn treffer(t: IocTreffer, gesucht: &[(String, Beziehung)]) -> Treffer {
    let a = angaben(&t.quelle_id, &t.inhalt, gesucht);
    Treffer {
        beziehung: beziehung(t.rang, gesucht),
        quelle: t.quelle_id,
        schluessel: t.schluessel,
        gemeldet: a.gemeldet,
        bedrohung: a.bedrohung,
        malware: a.malware,
        status: a.status,
        vertrauen: a.vertrauen,
        aufgenommen: t.zeit,
        zuletzt_gesehen: a.zuletzt,
        tags: a.tags,
        link: a.link,
    }
}

/// `rang` zählt ab 1 und stammt aus `gesucht`.
fn beziehung(rang: i32, gesucht: &[(String, Beziehung)]) -> &'static str {
    gesucht[(rang - 1) as usize].1.name()
}

/// Führt die Suche aus; `limit` gilt je Wert. Quellen, für die `sichtbar`
/// falsch ist, tragen nichts bei; ausdrücklich genannt antworten sie wie
/// "unbekannt".
pub async fn ioc_suche(
    speicher: &Speicher,
    jetzt: OffsetDateTime,
    a: &IocAbfrage,
    limit: i64,
    sichtbar: impl Fn(&str) -> bool,
) -> Ergebnis<IocAntwort> {
    let mut eingaben: Vec<&str> = Vec::new();
    for w in a.werte.split_whitespace() {
        if w.len() > WERT_MAX {
            return ungueltig(format!("Wert mit höchstens {WERT_MAX} Zeichen"));
        }
        if !eingaben.contains(&w) {
            eingaben.push(w);
        }
    }
    if eingaben.is_empty() || eingaben.len() > WERTE_MAX {
        return ungueltig(format!(
            "werte: 1 bis {WERTE_MAX} Hashes, IPs, Domains oder URLs, durch Leerzeichen getrennt"
        ));
    }
    let alle = frische_liste(speicher, jetzt).await?;
    // Nur Quellen, die es in dieser Installation gibt.
    let moeglich: Vec<&str> = QUELLEN
        .into_iter()
        .filter(|q| sichtbar(q) && alle.iter().any(|e| e.herkunft.quelle == *q))
        .collect();
    let quellen: Vec<String> = match a.quelle.as_deref() {
        None => moeglich.iter().map(|q| (*q).to_owned()).collect(),
        Some(text) => {
            let mut genannt = Vec::new();
            for q in text.split(',').map(str::trim) {
                if !moeglich.contains(&q) {
                    return Err(ApiFehler::Unbekannt(format!("IOC-Quelle {q}")));
                }
                genannt.push(q.to_owned());
            }
            genannt
        }
    };
    if quellen.is_empty() {
        return Err(ApiFehler::Unbekannt("IOC-Quellen".into()));
    }
    let mut daten = Vec::with_capacity(eingaben.len());
    for eingabe in eingaben {
        let Some(i) = erkennen(eingabe) else {
            daten.push(WertErgebnis {
                eingabe: eingabe.to_owned(),
                typ: None,
                wert: None,
                treffer_gesamt: 0,
                abgeschnitten: false,
                treffer_je_quelle: Vec::new(),
                treffer: Vec::new(),
            });
            continue;
        };
        let gesucht = i.suchmarken();
        let m: Vec<String> = gesucht.iter().map(|(m, _)| m.clone()).collect();
        let zeilen = speicher.ioc_suchen(&quellen, &m, limit).await?;
        // Mehrere Marken können dieselbe Beziehung haben (übergeordnete Domains).
        let mut je: Vec<Anzahl> = Vec::new();
        for (quelle, rang, n) in speicher.ioc_suche_zaehlen(&quellen, &m).await? {
            let b = beziehung(rang, &gesucht);
            match je
                .iter_mut()
                .find(|a| a.quelle == quelle && a.beziehung == b)
            {
                Some(a) => a.treffer += n,
                None => je.push(Anzahl {
                    quelle,
                    beziehung: b,
                    treffer: n,
                }),
            }
        }
        let gesamt = je.iter().map(|a| a.treffer).sum();
        daten.push(WertErgebnis {
            eingabe: eingabe.to_owned(),
            typ: Some(i.typ()),
            wert: Some(i.wert().to_owned()),
            treffer_gesamt: gesamt,
            abgeschnitten: gesamt > zeilen.len() as i64,
            treffer_je_quelle: je,
            treffer: zeilen.into_iter().map(|t| treffer(t, &gesucht)).collect(),
        });
    }
    Ok(IocAntwort {
        anzahl: daten.len(),
        abgefragt_am: jetzt,
        grenzen: grenzen(&quellen),
        ausstehend: speicher
            .ioc_suche_ausstehend(&quellen)
            .await?
            .into_iter()
            .map(|(quelle, saetze)| Ausstehend { quelle, saetze })
            .collect(),
        quellen: alle
            .into_iter()
            .filter(|e| quellen.contains(&e.herkunft.quelle))
            .collect(),
        durchsuchte_quellen: quellen,
        daten,
    })
}

/// Zieht `ioc_suche` für alle IOC-Quellen nach. Ein Fehler in einer Quelle
/// hält die übrigen nicht auf.
pub async fn nachziehen(speicher: &Speicher) -> u64 {
    let mut gesamt = 0;
    for quelle in QUELLEN {
        match speicher
            .ioc_suche_nachziehen(quelle, |inhalt| marken(quelle, inhalt))
            .await
        {
            Ok(n) => gesamt += n,
            Err(e) => {
                tracing::warn!(quelle, fehler = %e, "IOC-Suche: Nachziehen fehlgeschlagen");
            }
        }
    }
    gesamt
}
