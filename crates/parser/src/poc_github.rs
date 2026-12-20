//! PoC-in-GitHub: das Repo `nomi-sec/PoC-in-GitHub` als ZIP (codeload).
//!
//! Das Repo hat je CVE eine Datei `<Jahr>/CVE-….json` mit einer Liste von
//! GitHub-Repos (Antworten der GitHub-Suche), die einen PoC enthalten sollen;
//! Dezember 2026 rund 13 000 Dateien, ZIP knapp 14 MB, entpackt knapp 80 MB.
//! Die Einträge werden einzeln entpackt (je Datei höchstens
//! [`MAX_DATEI`], zusammen höchstens [`MAX_ENTPACKT`]); andere Dateien
//! (`README.md`, `LICENSE`) werden übergangen.
//!
//! Ein Satz je CVE, Schlüssel die CVE-Kennung aus dem Dateinamen. Inhalt:
//! `cve`, `anzahl`, `sterne_max` und `repos`, je Repo nur `url` (`html_url`),
//! `sterne` (`stargazers_count`), `erstellt` (`created_at`), `fork` und
//! `beschreibung`; sortiert nach `erstellt`, dann `url`. Weggelassen sind die
//! Felder, die sich täglich ändern, ohne etwas zu sagen (`updated_at`,
//! `pushed_at`, `watchers`, `forks`, …), sonst bekäme fast jeder Satz jede
//! Nacht eine neue Fassung; die Sterne ändern sich trotzdem (gewollt).
//! Quellzeit: das jüngste `erstellt` (neuester PoC).
//!
//! Die verlinkten Repos sind ungeprüft und können Schadcode enthalten:
//! übernommen werden nur Metadaten, nie Code.
//!
//! Eine Datei mit kaputtem JSON oder ohne brauchbares Repo wird mit Warnung
//! übersprungen; kein Satz ist ein Fehler, ebenso ein zu großes Archiv.

use std::collections::BTreeMap;
use std::io::{Cursor, Read};

use serde_json::{Value, json};
use time::OffsetDateTime;

use crate::{Ergebnis, ParseFehler, Satz, Zerlegung, cve_id_gueltig, format, zeit};

/// Höchstens so viele Bytes je entpackter Datei.
pub const MAX_DATEI: u64 = 32 * 1024 * 1024;
/// Höchstens so viele Bytes entpackt insgesamt.
pub const MAX_ENTPACKT: u64 = 1024 * 1024 * 1024;

fn zipfehler(e: impl std::fmt::Display) -> ParseFehler {
    ParseFehler::Zip(e.to_string())
}

/// CVE-Kennung zu einem Pfad im Archiv (`<Wurzel>/<Jahr>/CVE-….json`), sonst
/// `None`. Die Wurzel (`PoC-in-GitHub-master`) ist beliebig.
pub fn cve_aus_pfad(pfad: &str) -> Option<&str> {
    let mut teile = pfad.split('/');
    let (_wurzel, jahr, datei) = (teile.next()?, teile.next()?, teile.next()?);
    if teile.next().is_some() || jahr.len() != 4 || !jahr.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    datei
        .strip_suffix(".json")
        .filter(|cve| cve_id_gueltig(cve))
}

/// Ein Repo aus der Liste, verschlankt; `None` ohne GitHub-Adresse.
fn repo(r: &Value) -> Option<(Option<OffsetDateTime>, Value)> {
    let url = r
        .get("html_url")
        .and_then(Value::as_str)
        .filter(|u| u.starts_with("https://github.com/"))?;
    let erstellt = r.get("created_at").and_then(Value::as_str);
    let zeit = erstellt.and_then(|t| zeit::zeitpunkt(t).ok());
    Some((
        zeit,
        json!({
            "url": url,
            "sterne": r.get("stargazers_count").and_then(Value::as_u64).unwrap_or(0),
            "erstellt": erstellt,
            "fork": r.get("fork").and_then(Value::as_bool).unwrap_or(false),
            "beschreibung": r.get("description").and_then(Value::as_str),
        }),
    ))
}

/// Satz zu einer CVE-Datei; `Err` mit Grund, wenn sie nichts Brauchbares hat.
fn satz(cve: &str, inhalt: &[u8]) -> Result<Satz, String> {
    let liste: Value = serde_json::from_slice(inhalt).map_err(|e| format!("kein JSON: {e}"))?;
    let liste = liste.as_array().ok_or("keine Liste")?;
    let mut repos: Vec<(Option<OffsetDateTime>, Value)> = liste.iter().filter_map(repo).collect();
    if repos.is_empty() {
        return Err("kein Repo mit GitHub-Adresse".into());
    }
    repos.sort_by(|a, b| (a.0, a.1["url"].as_str()).cmp(&(b.0, b.1["url"].as_str())));
    repos.dedup_by(|a, b| a.1["url"] == b.1["url"]);
    let quellzeit = repos.iter().filter_map(|r| r.0).max();
    let sterne_max = repos
        .iter()
        .filter_map(|r| r.1["sterne"].as_u64())
        .max()
        .unwrap_or(0);
    let repos: Vec<Value> = repos.into_iter().map(|r| r.1).collect();
    Ok(Satz {
        schluessel: cve.to_owned(),
        quellzeit,
        inhalt: json!({
            "cve": cve,
            "anzahl": repos.len(),
            "sterne_max": sterne_max,
            "repos": repos,
        }),
    })
}

/// Zerlegt das ZIP des Repos.
pub fn zerlegen(bytes: &[u8]) -> Ergebnis<Zerlegung> {
    zerlegen_mit_grenze(bytes, MAX_ENTPACKT)
}

/// Wie [`zerlegen`], mit eigener Gesamtgrenze (Tests).
pub fn zerlegen_mit_grenze(bytes: &[u8], max_entpackt: u64) -> Ergebnis<Zerlegung> {
    let mut archiv = zip::ZipArchive::new(Cursor::new(bytes)).map_err(zipfehler)?;
    let mut z = Zerlegung::default();
    let mut uebersprungen = 0usize;
    let mut gesamt = 0u64;
    let mut je_cve: BTreeMap<String, Satz> = BTreeMap::new();
    for i in 0..archiv.len() {
        let datei = archiv.by_index(i).map_err(zipfehler)?;
        if !datei.is_file() {
            continue;
        }
        let name = datei.name().map_err(zipfehler)?.to_string();
        let Some(cve) = cve_aus_pfad(&name).map(str::to_owned) else {
            continue;
        };
        let mut inhalt = Vec::new();
        let grenze = MAX_DATEI.min(max_entpackt - gesamt);
        datei
            .take(grenze + 1)
            .read_to_end(&mut inhalt)
            .map_err(zipfehler)?;
        let laenge = inhalt.len() as u64;
        if gesamt + laenge > max_entpackt {
            return Err(ParseFehler::Zip("entpackt größer als erlaubt".into()));
        }
        if laenge > MAX_DATEI {
            return Err(ParseFehler::Zip(format!(
                "{name}: Datei größer als erlaubt"
            )));
        }
        gesamt += laenge;
        match satz(&cve, &inhalt) {
            Ok(s) => {
                je_cve.insert(cve, s);
            }
            Err(grund) => z.warnen(&mut uebersprungen, format!("PoC-in-GitHub {name}: {grund}")),
        }
    }
    z.abschliessen("PoC-in-GitHub", uebersprungen);
    if je_cve.is_empty() {
        return Err(format("PoC-in-GitHub: keine CVE-Datei mit Repos im Archiv"));
    }
    z.saetze = je_cve.into_values().collect();
    Ok(z)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    fn zip(dateien: &[(&str, &[u8])]) -> Vec<u8> {
        let mut w = zip::ZipWriter::new(Cursor::new(Vec::new()));
        for (name, inhalt) in dateien {
            w.start_file(*name, zip::write::SimpleFileOptions::default())
                .unwrap();
            w.write_all(inhalt).unwrap();
        }
        w.finish().unwrap().into_inner()
    }

    #[test]
    fn ohne_cve_datei_ist_fehler() {
        let z = zip(&[("r/README.md", b"CVE-2021-44228"), ("r/LICENSE", b"CC0")]);
        assert!(matches!(zerlegen(&z), Err(ParseFehler::Format(_))));
        let z = zip(&[("r/2021/CVE-2021-44228.json", b"[]")]);
        assert!(zerlegen(&z).is_err());
        let gut = br#"[{"html_url": "https://github.com/a/b", "stargazers_count": 2}]"#;
        let z = zip(&[("r/2021/CVE-2021-44228.json", gut)]);
        let s = &zerlegen(&z).unwrap().saetze[0];
        assert_eq!(s.inhalt["sterne_max"], 2);
        assert_eq!(s.quellzeit, None);
    }

    #[test]
    fn pfade() {
        assert_eq!(
            cve_aus_pfad("PoC-in-GitHub-master/2021/CVE-2021-44228.json"),
            Some("CVE-2021-44228")
        );
        assert_eq!(
            cve_aus_pfad("x/1999/CVE-1999-0016.json"),
            Some("CVE-1999-0016")
        );
        for p in [
            "PoC-in-GitHub-master/README.md",
            "PoC-in-GitHub-master/LICENSE",
            "PoC-in-GitHub-master/2021/",
            "PoC-in-GitHub-master/2021/CVE-2021-44228.md",
            "PoC-in-GitHub-master/2021/x/CVE-2021-44228.json",
            "PoC-in-GitHub-master/2021/CVE-2021-44228.json/x",
            "PoC-in-GitHub-master/20211/CVE-2021-44228.json",
            "PoC-in-GitHub-master/2021/CVE-21-1.json",
            "CVE-2021-44228.json",
        ] {
            assert_eq!(cve_aus_pfad(p), None, "{p}");
        }
    }
}
