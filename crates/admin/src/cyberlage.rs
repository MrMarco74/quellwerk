//! `quellwerk-admin import cyberlage --quelle <DIR>`: Erstbestand aus den
//! Dateien von Cyberlage (Entwurf §8 und §11, S1-M8).
//!
//! Erwartet unter `<DIR>` (alles optional, mindestens ein Teil):
//! - `cache/cve_published.json` und `cve_published_seed.json` (im Verzeichnis
//!   selbst oder unter `cache/`): Veröffentlichungsdaten → Rohsätze CVE.org
//! - `cache/cve_published_quartale.json`: NVD-Quartalszahlen → Rohsätze NVD
//! - `kw/JJJJ-WW/mapdata.json`: Wochenergebnisse → Bewertungen (Werkzeug cyberlage)
//!
//! Stand der Rohsätze (Abrufzeitachse) ist `--stand` oder die jüngste
//! Änderungszeit der jeweiligen Dateien, auf Sekunden gekürzt. Die Dateien
//! werden als Rohdateien abgelegt (Herkunft); Herkunft nennt nur relative Namen,
//! nie das Quellverzeichnis. Die Frische der Quellen bleibt unberührt, damit der
//! erste echte Abruf nicht hinausgeschoben wird.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use parser::cyberlage as cl;
use serde_json::{Value, json};
use speicher::{NeueBewertung, NeueRohdatei, NeuerRohsatz, Rohablage, Speicher};
use time::OffsetDateTime;
use time::macros::format_description;

/// Quellkennungen (fest, wie in `kern::quellen`).
pub const QUELLE_CVE: &str = "cve_org";
pub const QUELLE_NVD: &str = "nvd";
/// Bewertung der Wochenergebnisse.
pub const GEGENSTAND_ART: &str = "cyberlage_woche";
pub const ART: &str = "wochenergebnis";

pub type Fehler = Box<dyn std::error::Error + Send + Sync>;

/// Ergebnis eines Teils, Grundlage des Zählabgleichs.
#[derive(Debug, Clone, Default)]
pub struct Teil {
    /// Gelesene Dateien (relativ) mit ihrer Eintragszahl.
    pub dateien: Vec<(String, usize)>,
    /// Hinweise (ohne Datum, ungültig, übersprungene Dateien …).
    pub hinweise: Vec<String>,
    /// Eindeutige gültige Schlüssel bzw. Gegenstände.
    pub schluessel: Vec<String>,
    /// Stand (Rohsätze) als Datum.
    pub stand: Option<String>,
    /// Schreibergebnis.
    pub neu: u64,
    pub unveraendert: u64,
    pub uebersprungen: u64,
}

/// Bericht eines Imports; `None` = Teil nicht vorhanden.
#[derive(Debug, Clone, Default)]
pub struct Bericht {
    pub cve: Option<Teil>,
    pub nvd: Option<Teil>,
    pub wochen: Option<Teil>,
}

/// Eine Zeile des Zählabgleichs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Abgleich {
    pub teil: &'static str,
    /// Eindeutige Einträge laut Quelldateien; `None` = Teil fehlt.
    pub quelle: Option<u64>,
    /// In der Datenbank vorhanden (Import oder schon echter Abruf).
    pub datenbank: u64,
    pub stimmt: bool,
    pub detail: String,
}

fn rel(pfad: &Path, wurzel: &Path) -> String {
    pfad.strip_prefix(wurzel)
        .unwrap_or(pfad)
        .to_string_lossy()
        .into_owned()
}

fn lesen(pfad: &Path) -> Result<(Vec<u8>, OffsetDateTime), Fehler> {
    let inhalt = std::fs::read(pfad).map_err(|e| format!("{}: {e}", pfad.display()))?;
    let mtime = std::fs::metadata(pfad)?.modified()?;
    Ok((inhalt, sekunden(OffsetDateTime::from(mtime))))
}

/// Auf ganze Sekunden gekürzt: die DB speichert Mikrosekunden, ein zweiter
/// Lauf muss denselben Stand treffen.
fn sekunden(t: OffsetDateTime) -> OffsetDateTime {
    t.replace_nanosecond(0).expect("0 ist gültig")
}

fn datum(t: OffsetDateTime) -> String {
    t.to_offset(time::UtcOffset::UTC)
        .format(format_description!("[year]-[month]-[day]"))
        .expect("Datum formatierbar")
}

/// Liest `--stand` (`JJJJ-MM-TT` = 00:00 UTC, oder RFC 3339).
pub fn stand_lesen(text: &str) -> Result<OffsetDateTime, Fehler> {
    Ok(sekunden(
        parser::zeit::zeitpunkt(text).map_err(|e| format!("--stand: {e}"))?,
    ))
}

struct Datei {
    rel: String,
    inhalt: Vec<u8>,
    mtime: OffsetDateTime,
}

fn finden(wurzel: &Path, kandidaten: &[&str]) -> Result<Option<Datei>, Fehler> {
    for k in kandidaten {
        let p = wurzel.join(k);
        if p.is_file() {
            let (inhalt, mtime) = lesen(&p)?;
            return Ok(Some(Datei {
                rel: rel(&p, wurzel),
                inhalt,
                mtime,
            }));
        }
    }
    Ok(None)
}

async fn ablegen(
    speicher: &Speicher,
    ablage: &Rohablage,
    quelle: &str,
    datei: &Datei,
    stand: OffsetDateTime,
) -> Result<i64, Fehler> {
    let stand_text = datum(stand);
    let parametersatz = json!({
        "import": cl::WERKZEUG,
        "datei": datei.rel,
        "stand": stand_text,
        "herkunft": cl::herkunft(&stand_text),
    });
    let url = format!("import:{}/{}", cl::WERKZEUG, datei.rel);
    let a = speicher
        .rohdatei_ablegen(
            ablage,
            &NeueRohdatei {
                quelle_id: quelle,
                herkunft_url: &url,
                parametersatz: &parametersatz,
                abgerufen_am: stand,
                inhalt: &datei.inhalt,
            },
        )
        .await?;
    Ok(a.rohdatei_id)
}

/// Führt den Import aus. `stand` überschreibt die Änderungszeit der Dateien.
pub async fn importieren(
    speicher: &Speicher,
    ablage: &Rohablage,
    wurzel: &Path,
    stand: Option<OffsetDateTime>,
) -> Result<Bericht, Fehler> {
    if !wurzel.is_dir() {
        return Err(format!("--quelle ist kein Verzeichnis: {}", wurzel.display()).into());
    }
    let bericht = Bericht {
        cve: cve_importieren(speicher, ablage, wurzel, stand).await?,
        nvd: nvd_importieren(speicher, ablage, wurzel, stand).await?,
        wochen: wochen_importieren(speicher, wurzel).await?,
    };
    if bericht.cve.is_none() && bericht.nvd.is_none() && bericht.wochen.is_none() {
        return Err("keine Cyberlage-Dateien gefunden (cache/, Seed, kw/)".into());
    }
    Ok(bericht)
}

async fn cve_importieren(
    speicher: &Speicher,
    ablage: &Rohablage,
    wurzel: &Path,
    stand: Option<OffsetDateTime>,
) -> Result<Option<Teil>, Fehler> {
    let seed = finden(
        wurzel,
        &["cve_published_seed.json", "cache/cve_published_seed.json"],
    )?;
    let cache = finden(wurzel, &["cache/cve_published.json"])?;
    // Seed zuerst, der Cache gewinnt (jünger, von Cyberlage fortgeschrieben).
    let dateien: Vec<Datei> = seed.into_iter().chain(cache).collect();
    if dateien.is_empty() {
        return Ok(None);
    }
    let stand = stand.unwrap_or_else(|| dateien.iter().map(|d| d.mtime).max().expect("nicht leer"));
    let stand_text = datum(stand);
    speicher.quelle_sicherstellen(QUELLE_CVE).await?;
    let mut teil = Teil {
        stand: Some(stand_text.clone()),
        ..Default::default()
    };
    let mut vereinigt: BTreeMap<String, (Option<String>, i64)> = BTreeMap::new();
    for d in &dateien {
        let v = cl::veroeffentlicht(&d.inhalt).map_err(|e| format!("{}: {e}", d.rel))?;
        let rohdatei = ablegen(speicher, ablage, QUELLE_CVE, d, stand).await?;
        teil.dateien.push((d.rel.clone(), v.gesamt));
        teil.hinweise.push(format!(
            "{}: {} ohne Datum, {} ungültig",
            d.rel,
            v.ohne_datum,
            v.ungueltig.len()
        ));
        for (cve, datum) in v.eintraege {
            vereinigt.insert(cve, (datum, rohdatei));
        }
    }
    let mut saetze = Vec::with_capacity(vereinigt.len());
    for (cve, (datum, rohdatei)) in &vereinigt {
        let s = cl::cve_satz(cve, datum.as_deref(), &stand_text)?;
        saetze.push(NeuerRohsatz {
            quelle_id: QUELLE_CVE.into(),
            schluessel: s.schluessel,
            quellzeit: s.quellzeit,
            inhalt: s.inhalt,
            rohdatei_id: Some(*rohdatei),
        });
    }
    let e = speicher.rohsaetze_importieren(stand, &saetze).await?;
    teil.neu = e.neu;
    teil.unveraendert = e.unveraendert;
    teil.uebersprungen = e.echter_abruf + e.juengerer_import;
    teil.schluessel = vereinigt.into_keys().collect();
    Ok(Some(teil))
}

async fn nvd_importieren(
    speicher: &Speicher,
    ablage: &Rohablage,
    wurzel: &Path,
    stand: Option<OffsetDateTime>,
) -> Result<Option<Teil>, Fehler> {
    let Some(d) = finden(wurzel, &["cache/cve_published_quartale.json"])? else {
        return Ok(None);
    };
    let stand = stand.unwrap_or(d.mtime);
    let stand_text = datum(stand);
    let q = cl::quartale(&d.inhalt).map_err(|e| format!("{}: {e}", d.rel))?;
    speicher.quelle_sicherstellen(QUELLE_NVD).await?;
    let rohdatei = ablegen(speicher, ablage, QUELLE_NVD, &d, stand).await?;
    let mut saetze = Vec::with_capacity(q.eintraege.len());
    for (name, n) in &q.eintraege {
        let s = cl::quartal_satz(name, *n, &stand_text)?;
        saetze.push(NeuerRohsatz {
            quelle_id: QUELLE_NVD.into(),
            schluessel: s.schluessel,
            quellzeit: s.quellzeit,
            inhalt: s.inhalt,
            rohdatei_id: Some(rohdatei),
        });
    }
    let e = speicher.rohsaetze_importieren(stand, &saetze).await?;
    Ok(Some(Teil {
        dateien: vec![(d.rel.clone(), q.gesamt)],
        hinweise: vec![format!("{}: {} ungültig", d.rel, q.ungueltig.len())],
        schluessel: saetze.into_iter().map(|s| s.schluessel).collect(),
        stand: Some(stand_text),
        neu: e.neu,
        unveraendert: e.unveraendert,
        uebersprungen: e.echter_abruf + e.juengerer_import,
    }))
}

async fn wochen_importieren(speicher: &Speicher, wurzel: &Path) -> Result<Option<Teil>, Fehler> {
    let kw = wurzel.join("kw");
    if !kw.is_dir() {
        return Ok(None);
    }
    let mut verzeichnisse: Vec<PathBuf> = std::fs::read_dir(&kw)?
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| p.is_dir())
        .collect();
    verzeichnisse.sort();
    let mut teil = Teil::default();
    let (mut ungueltig, mut ohne_mapdata, mut andere_dateien) = (0usize, 0usize, 0usize);
    for v in &verzeichnisse {
        let name = v
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        if cl::wochenname(&name).is_none() {
            ungueltig += 1;
            continue;
        }
        andere_dateien += std::fs::read_dir(v)?
            .filter_map(Result::ok)
            .filter(|e| e.file_name() != "mapdata.json")
            .count();
        let p = v.join("mapdata.json");
        if !p.is_file() {
            ohne_mapdata += 1;
            continue;
        }
        let (inhalt, _) = lesen(&p)?;
        let w = cl::woche(&name, &inhalt).map_err(|e| format!("{}: {e}", rel(&p, wurzel)))?;
        let id = speicher
            .bewertung_importieren(
                &NeueBewertung {
                    werkzeug: cl::WERKZEUG.into(),
                    gegenstand_art: GEGENSTAND_ART.into(),
                    gegenstand: w.gegenstand.clone(),
                    objekt_id: None,
                    art: ART.into(),
                    inhalt: w.inhalt,
                    modell: None,
                    judge_modell: None,
                    grundlage: w.grundlage,
                },
                sekunden(w.zeitpunkt),
            )
            .await?;
        match id {
            Some(_) => teil.neu += 1,
            None => teil.unveraendert += 1,
        }
        teil.schluessel.push(w.gegenstand);
    }
    teil.dateien
        .push(("kw/*/mapdata.json".into(), teil.schluessel.len()));
    teil.hinweise.push(format!(
        "kw/: {} Verzeichnisse, davon {ungueltig} ohne Namen JJJJ-WW, {ohne_mapdata} ohne mapdata.json, \
         {andere_dateien} weitere Dateien nicht übernommen (nur mapdata.json)",
        verzeichnisse.len()
    ));
    teil.schluessel.dedup();
    Ok(Some(teil))
}

/// Zählabgleich: Quelldateien gegen den Stand in der Datenbank.
pub async fn abgleichen(speicher: &Speicher, b: &Bericht) -> Result<Vec<Abgleich>, Fehler> {
    let mut zeilen = Vec::new();
    for (teil, quelle, t) in [("cve_org", QUELLE_CVE, &b.cve), ("nvd", QUELLE_NVD, &b.nvd)] {
        let Some(t) = t else {
            zeilen.push(fehlt(teil));
            continue;
        };
        let a = speicher.import_abgleich(quelle, &t.schluessel).await?;
        let n = t.schluessel.len() as u64;
        let db = a.import_aktuell + a.echt_aktuell;
        zeilen.push(Abgleich {
            teil,
            quelle: Some(n),
            datenbank: db,
            stimmt: db == n && a.fehlt == 0,
            detail: format!(
                "Import aktuell {}, schon echter Abruf {}, fehlt {}",
                a.import_aktuell, a.echt_aktuell, a.fehlt
            ),
        });
    }
    match &b.wochen {
        None => zeilen.push(fehlt("kw")),
        Some(t) => {
            let n = t.schluessel.len() as u64;
            let db = speicher
                .bewertete_gegenstaende(cl::WERKZEUG, GEGENSTAND_ART, ART, &t.schluessel)
                .await?;
            zeilen.push(Abgleich {
                teil: "kw",
                quelle: Some(n),
                datenbank: db,
                stimmt: db == n,
                detail: format!("Bewertungen {ART} je Woche (Werkzeug {})", cl::WERKZEUG),
            });
        }
    }
    Ok(zeilen)
}

fn fehlt(teil: &'static str) -> Abgleich {
    Abgleich {
        teil,
        quelle: None,
        datenbank: 0,
        stimmt: true,
        detail: "fehlt in der Quelle, nicht importiert".into(),
    }
}

/// Bericht und Abgleich als Text (ohne Inhalte, nur Zahlen und relative Namen).
pub fn ausgabe(b: &Bericht, abgleich: &[Abgleich]) -> String {
    let mut s = String::new();
    for (name, t) in [("cve_org", &b.cve), ("nvd", &b.nvd), ("kw", &b.wochen)] {
        let Some(t) = t else { continue };
        let dateien: Vec<String> = t
            .dateien
            .iter()
            .map(|(d, n)| format!("{d} ({n})"))
            .collect();
        s.push_str(&format!(
            "{name}: {}{}; neu {}, unverändert {}, übersprungen {}\n",
            dateien.join(", "),
            t.stand
                .as_ref()
                .map(|st| format!(", Stand {st}"))
                .unwrap_or_default(),
            t.neu,
            t.unveraendert,
            t.uebersprungen
        ));
        for h in &t.hinweise {
            s.push_str(&format!("  {h}\n"));
        }
    }
    s.push_str("Zählabgleich (Quelle eindeutig / Datenbank):\n");
    for z in abgleich {
        let quelle = z
            .quelle
            .map(|n| n.to_string())
            .unwrap_or_else(|| "fehlt".into());
        s.push_str(&format!(
            "  {:8} {:>8} / {:<8} {}  ({})\n",
            z.teil,
            quelle,
            if z.quelle.is_some() {
                z.datenbank.to_string()
            } else {
                "-".into()
            },
            if z.stimmt { "stimmt" } else { "ABWEICHUNG" },
            z.detail
        ));
    }
    s
}

/// Marke im Inhalt für Prüfungen außerhalb (z. B. Tests).
pub fn ist_import(inhalt: &Value) -> bool {
    speicher::ist_import(inhalt)
}

#[cfg(test)]
mod tests {
    #[test]
    fn marke_gleich_in_parser_und_speicher() {
        assert_eq!(parser::cyberlage::MARKE, speicher::IMPORT_MARKE);
    }

    #[test]
    fn stand_wird_auf_sekunden_gekuerzt() {
        let s = super::stand_lesen("2026-12-12T17:30:00.123456Z").unwrap();
        assert_eq!(s.nanosecond(), 0);
        assert!(super::stand_lesen("morgen").is_err());
    }
}
