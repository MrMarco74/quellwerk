//! signature-base (YARA-Regeln und IOC-Listen eines öffentlichen
//! Erkennungs-Repos), geliefert als Repo-Archiv (`tar.gz`).
//!
//! - **YARA**: ein Satz je Regel, Schlüssel `<pfad>:<regel>` (z. B.
//!   `yara/expl_log4j_cve_2021_44228.yar:EXPL_Log4j_CVE_2021_44228_JAVA_Exception_Dec21_1`).
//!   Inhalt: Regelname, Tags, Meta (Beschreibung, Referenzen, Autor wie in der
//!   Regel angegeben, Datum, Lizenz), CVEs aus Name, Tags und Meta, die
//!   `import`-Zeilen der Datei und der Regeltext.
//! - **IOCs** (`iocs/c2-iocs.txt`, `hash-iocs.txt`, `filename-iocs.txt`): ein
//!   Satz je Gruppe, Schlüssel `<pfad>#<gruppe>`. Eine Gruppe beginnt mit einer
//!   Kommentarzeile (`# …`, bei mehreren in Folge gilt die letzte); ihre
//!   Einträge sind `wert[;zusatz]`. Gruppen ohne Einträge entfallen. Das Feld
//!   `text` enthält Gruppenzeile und Einträge wie in der Datei (für die
//!   Inhaltssuche, wie der Regeltext bei YARA).
//!
//! Die Zerlegung ist bewusst einfach (kein vollständiger YARA-Parser): ein
//! Regelkopf ist eine Zeile `[private] [global] rule NAME [: tags] [{]`
//! außerhalb von Blockkommentaren; der Regeltext reicht bis zur letzten
//! schließenden Klammer vor dem nächsten Kopf.

use std::collections::{BTreeMap, HashMap};

use serde_json::{Map, Value, json};

use crate::regeln::{Datei, cves_locker, dateien, datum_locker};
use crate::{Ergebnis, Satz, Zerlegung, format};

/// IOC-Dateien, die übernommen werden (wie der Report-Builder: C2, Hashes,
/// Dateinamen; `keywords.txt` und `README.txt` nicht).
const IOC_DATEIEN: [(&str, &str); 3] = [
    ("iocs/c2-iocs.txt", "c2"),
    ("iocs/hash-iocs.txt", "hash"),
    ("iocs/filename-iocs.txt", "dateiname"),
];

/// Längster Gruppenname im Schlüssel (Zeichen).
const GRUPPE_MAX: usize = 200;

fn ausgewaehlt(pfad: &str) -> bool {
    (pfad.starts_with("yara/") && (pfad.ends_with(".yar") || pfad.ends_with(".yara")))
        || IOC_DATEIEN.iter().any(|(p, _)| *p == pfad)
}

/// Zerlegt das Repo-Archiv. Ein Archiv ganz ohne YARA-Regeln ist ein
/// Formatfehler (falsches Repo oder kaputte Lieferung).
pub fn zerlegen(tgz: &[u8]) -> Ergebnis<Zerlegung> {
    let mut z = Zerlegung::default();
    let mut uebersprungen = 0;
    let dateien = dateien(tgz, ausgewaehlt, &mut z, &mut uebersprungen)?;
    let mut schluessel: HashMap<String, usize> = HashMap::new();
    let mut regeln = 0;
    for d in &dateien {
        let saetze = match IOC_DATEIEN.iter().find(|(p, _)| *p == d.pfad) {
            Some((_, art)) => ioc_gruppen(d, art),
            None => {
                let s = yara_regeln(d);
                if s.is_empty() {
                    z.warnen(
                        &mut uebersprungen,
                        format!("{}: keine Regel gefunden", d.pfad),
                    );
                }
                regeln += s.len();
                s
            }
        };
        for mut s in saetze {
            let n = schluessel.entry(s.schluessel.clone()).or_insert(0);
            *n += 1;
            if *n > 1 {
                z.warnen(
                    &mut uebersprungen,
                    format!("{}: Schlüssel doppelt, als #{n} abgelegt", s.schluessel),
                );
                s.schluessel = format!("{}#{n}", s.schluessel);
            }
            z.saetze.push(s);
        }
    }
    if regeln == 0 {
        return Err(format("keine YARA-Regel im Archiv"));
    }
    z.abschliessen("signature_base", uebersprungen);
    Ok(z)
}

/// Erkennt einen Regelkopf; liefert (Name, privat, global, Rest der Zeile nach
/// dem Namen).
fn regelkopf(zeile: &str) -> Option<(&str, bool, bool, &str)> {
    let mut rest = zeile.trim_start();
    let (mut privat, mut global) = (false, false);
    loop {
        if let Some(r) = wort(rest, "private") {
            privat = true;
            rest = r;
        } else if let Some(r) = wort(rest, "global") {
            global = true;
            rest = r;
        } else {
            break;
        }
    }
    let rest = wort(rest, "rule")?;
    let ende = rest
        .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
        .unwrap_or(rest.len());
    if ende == 0 {
        return None;
    }
    let (name, danach) = rest.split_at(ende);
    let danach = danach.trim();
    (danach.is_empty() || danach.starts_with('{') || danach.starts_with(':'))
        .then_some((name, privat, global, danach))
}

/// `text` beginnt mit dem Wort `w`, gefolgt von Leerraum: Rest danach.
fn wort<'a>(text: &'a str, w: &str) -> Option<&'a str> {
    let r = text.strip_prefix(w)?;
    r.starts_with([' ', '\t']).then(|| r.trim_start())
}

fn yara_regeln(d: &Datei) -> Vec<Satz> {
    let zeilen: Vec<&str> = d.text.lines().collect();
    let imports: Vec<String> = zeilen
        .iter()
        .map(|z| z.trim())
        .filter(|z| z.starts_with("import "))
        .map(str::to_owned)
        .collect();

    // Köpfe außerhalb von Blockkommentaren suchen.
    let mut koepfe = Vec::new();
    let mut im_kommentar = false;
    for (i, z) in zeilen.iter().enumerate() {
        let t = z.trim();
        if im_kommentar {
            if t.contains("*/") {
                im_kommentar = false;
            }
            continue;
        }
        if t.starts_with("/*") {
            im_kommentar = !t.contains("*/");
            continue;
        }
        let Some((name, privat, global, danach)) = regelkopf(z) else {
            continue;
        };
        let mut tags_text = danach.to_owned();
        if danach.is_empty() {
            // Klammer oder Tags erst in der nächsten nicht leeren Zeile.
            match zeilen[i + 1..]
                .iter()
                .map(|z| z.trim())
                .find(|z| !z.is_empty())
            {
                Some(n) if n.starts_with('{') || n.starts_with(':') => tags_text = n.to_owned(),
                _ => continue,
            }
        }
        let tags: Vec<String> = tags_text
            .strip_prefix(':')
            .map(|t| t.split('{').next().unwrap_or_default())
            .unwrap_or_default()
            .split_whitespace()
            .map(str::to_owned)
            .collect();
        koepfe.push((i, name.to_owned(), privat, global, tags));
    }

    let mut aus = Vec::new();
    for (k, (start, name, privat, global, tags)) in koepfe.iter().enumerate() {
        let grenze = koepfe.get(k + 1).map_or(zeilen.len(), |n| n.0);
        let ende = (*start..grenze)
            .rev()
            .find(|&i| zeilen[i].contains('}'))
            .map_or(grenze, |i| i + 1);
        let text = zeilen[*start..ende].join("\n");
        let meta = meta_lesen(&zeilen[*start..ende]);

        let text_von = |k: &str| meta.get(k).and_then(erster_text);
        let referenzen: Vec<String> = meta
            .iter()
            .filter(|(k, _)| k.starts_with("reference") || k.starts_with("url"))
            .flat_map(|(_, v)| alle_texte(v))
            .collect();
        let mut cve_quellen: Vec<String> = vec![name.clone()];
        cve_quellen.extend(tags.iter().cloned());
        cve_quellen.extend(meta.values().flat_map(alle_texte));
        let cves = cves_locker(cve_quellen.iter().map(String::as_str));
        let datum = text_von("date");
        let geaendert = text_von("modified");
        let quellzeit = geaendert
            .as_deref()
            .and_then(datum_locker)
            .or_else(|| datum.as_deref().and_then(datum_locker));

        let mut inhalt = json!({
            "art": "yara",
            "datei": d.pfad,
            "regel": name,
            "tags": tags,
            "privat": privat,
            "cves": cves,
            "referenzen": referenzen,
            "imports": imports,
            "meta": meta,
            "text": text,
        });
        let o = inhalt.as_object_mut().expect("Objekt");
        if *global {
            o.insert("global".into(), Value::Bool(true));
        }
        for (feld, schl) in [
            ("beschreibung", "description"),
            ("autor", "author"),
            ("datum", "date"),
            ("geaendert", "modified"),
            ("lizenz", "license"),
        ] {
            if let Some(v) = text_von(schl) {
                o.insert(feld.into(), Value::String(v));
            }
        }
        aus.push(Satz {
            schluessel: format!("{}:{name}", d.pfad),
            quellzeit,
            inhalt,
        });
    }
    aus
}

fn erster_text(v: &Value) -> Option<String> {
    alle_texte(v).into_iter().next()
}

fn alle_texte(v: &Value) -> Vec<String> {
    match v {
        Value::String(s) => vec![s.clone()],
        Value::Array(a) => a.iter().flat_map(alle_texte).collect(),
        _ => Vec::new(),
    }
}

/// Liest den `meta:`-Abschnitt einer Regel (`schlüssel = "text" | zahl |
/// true/false`). Mehrfach vorkommende Schlüssel werden zur Liste.
fn meta_lesen(regel: &[&str]) -> Map<String, Value> {
    let mut meta: BTreeMap<String, Vec<Value>> = BTreeMap::new();
    let mut drin = false;
    for z in regel {
        let t = z.trim();
        if !drin {
            if let Some(r) = t.strip_prefix("meta:") {
                drin = true;
                if r.trim().is_empty() {
                    continue;
                }
                // Meta in derselben Zeile wie `meta:` kommt praktisch nicht vor.
            }
            continue;
        }
        if t.starts_with("strings:") || t.starts_with("condition:") {
            break;
        }
        let Some((k, v)) = t.split_once('=') else {
            continue;
        };
        let k = k.trim();
        if k.is_empty() || !k.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
            continue;
        }
        if let Some(wert) = meta_wert(v.trim()) {
            meta.entry(k.to_owned()).or_default().push(wert);
        }
    }
    meta.into_iter()
        .map(|(k, mut v)| {
            let wert = if v.len() == 1 {
                v.remove(0)
            } else {
                Value::Array(v)
            };
            (k, wert)
        })
        .collect()
}

fn meta_wert(v: &str) -> Option<Value> {
    if let Some(r) = v.strip_prefix('"') {
        let mut s = String::new();
        let mut zeichen = r.chars();
        while let Some(c) = zeichen.next() {
            match c {
                '"' => return Some(Value::String(s)),
                '\\' => match zeichen.next() {
                    Some('n') => s.push('\n'),
                    Some('t') => s.push('\t'),
                    Some(c) => s.push(c),
                    None => break,
                },
                c => s.push(c),
            }
        }
        // Nicht geschlossen: Rest der Zeile übernehmen.
        return Some(Value::String(s));
    }
    let token = v.split_whitespace().next()?;
    match token {
        "true" => Some(Value::Bool(true)),
        "false" => Some(Value::Bool(false)),
        t => t.parse::<i64>().ok().map(Value::from),
    }
}

fn ioc_gruppen(d: &Datei, art: &str) -> Vec<Satz> {
    struct Gruppe {
        name: String,
        eintraege: Vec<Value>,
        texte: Vec<String>,
    }
    let neu = |name: String| Gruppe {
        name,
        eintraege: Vec::new(),
        texte: Vec::new(),
    };
    let mut gruppen: Vec<Gruppe> = vec![neu(String::new())];
    for z in d.text.lines() {
        let t = z.trim();
        if t.is_empty() {
            continue;
        }
        if let Some(k) = t.strip_prefix('#') {
            let name: String = k.trim().chars().take(GRUPPE_MAX).collect();
            let letzte = gruppen.last_mut().expect("mindestens eine Gruppe");
            if letzte.eintraege.is_empty() {
                // Mehrere Kommentarzeilen in Folge: die letzte gilt.
                letzte.name = name;
            } else {
                gruppen.push(neu(name));
            }
            continue;
        }
        let g = gruppen.last_mut().expect("mindestens eine Gruppe");
        let (wert, zusatz) = match t.split_once(';') {
            Some((w, z)) => (w.trim(), Some(z.trim())),
            None => (t, None),
        };
        g.texte.push(t.to_owned());
        g.eintraege.push(match zusatz {
            Some(z) => json!({"wert": wert, "zusatz": z}),
            None => json!({"wert": wert}),
        });
    }
    gruppen
        .into_iter()
        .filter(|g| !g.eintraege.is_empty())
        .map(|g| {
            let name = if g.name.is_empty() {
                "ohne Gruppe".to_owned()
            } else {
                g.name
            };
            let mut quellen = vec![name.as_str()];
            quellen.extend(g.texte.iter().map(String::as_str));
            let cves = cves_locker(quellen);
            Satz {
                schluessel: format!("{}#{name}", d.pfad),
                quellzeit: None,
                inhalt: json!({
                    "art": "ioc",
                    "datei": d.pfad,
                    "ioc_art": art,
                    "gruppe": name,
                    "anzahl": g.eintraege.len(),
                    "eintraege": g.eintraege,
                    "cves": cves,
                    "text": format!("# {name}\n{}", g.texte.join("\n")),
                }),
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::regeln::tests::tgz;

    const YARA: &str = include_str!("../tests/fixtures/signature_base_regeln.yar");
    const C2: &str = include_str!("../tests/fixtures/signature_base_c2-iocs.txt");
    const HASH: &str = include_str!("../tests/fixtures/signature_base_hash-iocs.txt");

    fn archiv() -> Vec<u8> {
        tgz(&[
            ("README.md", b"# Repo"),
            ("yara/expl_beispiel.yar", YARA.as_bytes()),
            ("yara/leer.yar", b"// nur ein Kommentar\n"),
            ("iocs/c2-iocs.txt", C2.as_bytes()),
            ("iocs/hash-iocs.txt", HASH.as_bytes()),
            ("iocs/keywords.txt", b"# x\nmimikatz\n"),
        ])
    }

    fn satz<'a>(z: &'a Zerlegung, s: &str) -> &'a Satz {
        z.saetze
            .iter()
            .find(|x| x.schluessel == s)
            .unwrap_or_else(|| panic!("{s} fehlt: {:?}", schluessel(z)))
    }

    fn schluessel(z: &Zerlegung) -> Vec<&str> {
        z.saetze.iter().map(|s| s.schluessel.as_str()).collect()
    }

    #[test]
    fn regeln_mit_meta_und_cves() {
        let z = zerlegen(&archiv()).unwrap();
        let s = satz(
            &z,
            "yara/expl_beispiel.yar:EXPL_Log4j_CVE_2021_44228_JAVA_Exception_Dec21_1",
        );
        let i = &s.inhalt;
        assert_eq!(i["art"], "yara");
        assert_eq!(i["autor"], "Beispiel Autor");
        assert_eq!(i["cves"], json!(["CVE-2021-44228"]));
        assert_eq!(
            i["lizenz"],
            "Detection Rule License 1.1 https://github.com/Neo23x0/signature-base/blob/master/LICENSE"
        );
        assert_eq!(i["meta"]["score"], 80);
        assert!(i["text"].as_str().unwrap().starts_with("rule EXPL_Log4j"));
        assert!(i["text"].as_str().unwrap().ends_with('}'));
        assert_eq!(i["imports"], json!(["import \"pe\""]));
        // modified vor date
        assert_eq!(s.quellzeit, datum_locker("2022-03-28"));
    }

    #[test]
    fn kopf_varianten_und_kommentare() {
        let z = zerlegen(&archiv()).unwrap();
        let k = schluessel(&z);
        // Tags, private, Klammer in der nächsten Zeile
        let t = satz(&z, "yara/expl_beispiel.yar:HKTL_Beispiel_Tags");
        assert_eq!(t.inhalt["tags"], json!(["hacktool", "windows"]));
        assert_eq!(t.inhalt["privat"], true);
        assert_eq!(
            t.inhalt["referenzen"],
            json!(["https://example.org/a", "https://example.org/b"])
        );
        // CVE nur in der Referenz-Meta
        let c = satz(&z, "yara/expl_beispiel.yar:SUSP_Naechste_Zeile");
        assert_eq!(c.inhalt["cves"], json!(["CVE-2023-12345"]));
        assert_eq!(c.quellzeit, datum_locker("2023/01/05"));
        // "rule" im Blockkommentar und im Fließtext ist kein Kopf
        assert!(
            !k.iter()
                .any(|s| s.contains(":set") || s.contains(":im_Kommentar"))
        );
        // Datei ohne Regel: Warnung
        assert!(z.warnungen.iter().any(|w| w.contains("yara/leer.yar")));
    }

    #[test]
    fn doppelte_regel_bekommt_zaehler() {
        let z = zerlegen(&archiv()).unwrap();
        satz(&z, "yara/expl_beispiel.yar:Doppelt");
        satz(&z, "yara/expl_beispiel.yar:Doppelt#2");
        assert!(z.warnungen.iter().any(|w| w.contains("Doppelt")));
    }

    #[test]
    fn ioc_gruppen_werden_saetze() {
        let z = zerlegen(&archiv()).unwrap();
        let k = schluessel(&z);
        assert!(!k.iter().any(|s| s.contains("keywords")));
        let g = satz(
            &z,
            "iocs/c2-iocs.txt#Beispiel-Kampagne https://example.org/bericht",
        );
        assert_eq!(g.inhalt["ioc_art"], "c2");
        assert_eq!(g.inhalt["anzahl"], 3);
        assert_eq!(g.inhalt["eintraege"][0], json!({"wert": "boese.example"}));
        assert_eq!(
            g.inhalt["text"],
            "# Beispiel-Kampagne https://example.org/bericht\nboese.example\n192.0.2.10\nc2.boese.example"
        );
        // Kopfkommentar ohne Einträge (FORMAT …) erzeugt keinen Satz
        assert!(!k.iter().any(|s| s.contains("ip-address")));
        let h = satz(&z, "iocs/hash-iocs.txt#Exploit CVE-2024-3400 Beispiel");
        assert_eq!(h.inhalt["cves"], json!(["CVE-2024-3400"]));
        assert_eq!(h.inhalt["eintraege"][0]["zusatz"], "Beispiel - Dropper");
        // Einträge vor dem ersten Kommentar
        let o = satz(&z, "iocs/hash-iocs.txt#ohne Gruppe");
        assert_eq!(o.inhalt["anzahl"], 1);
    }

    #[test]
    fn ohne_regeln_ist_fehler() {
        let a = tgz(&[("iocs/c2-iocs.txt", C2.as_bytes())]);
        assert!(zerlegen(&a).is_err());
    }

    #[test]
    fn regelkopf_erkennung() {
        assert_eq!(regelkopf("rule A {").map(|k| k.0), Some("A"));
        assert_eq!(
            regelkopf("private global rule B_1 : x").map(|k| (k.1, k.2)),
            Some((true, true))
        );
        assert_eq!(regelkopf("   rule set used by the group"), None);
        assert_eq!(regelkopf("rulebook {"), None);
        assert_eq!(regelkopf("// rule C {"), None);
        assert_eq!(regelkopf("rule {"), None);
    }
}
