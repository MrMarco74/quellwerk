//! Sigma-Regeln (Erkennungsregeln im YAML-Format), geliefert als Repo-Archiv
//! (`tar.gz`).
//!
//! Ein Satz je Regel, Schlüssel ist die Regel-`id` (UUID). Übernommen werden
//! die Regelordner `rules/`, `rules-emerging-threats/`, `rules-threat-hunting/`,
//! `rules-dfir/` und `rules-compliance/` (nicht `deprecated/`,
//! `rules-placeholder/`, Testdaten). Inhalt: Titel, Status, Level,
//! Beschreibung, Autor wie angegeben, Datum, Referenzen, Tags, daraus
//! ATT&CK-Techniken (`attack.t1190` → `T1190`) und CVEs (`cve.2021-44228`),
//! `logsource`, Fehlalarm-Hinweise, verwandte Regeln, Pfad und der Regeltext.
//!
//! Ein vollständiger YAML-Parser ist nicht nötig (und nicht vorhanden): Sigma
//! nutzt eine schlichte Teilmenge (Schlüssel, Listen, eingerückte Karten,
//! Blocktexte `|`/`>`, Zeichenketten in Anführung). Dateien ohne `id`, mit
//! doppelter `id` oder mit mehreren Dokumenten (`---`) werden mit Warnung
//! übersprungen.

use std::collections::HashSet;

use serde_json::{Map, Value, json};

use crate::regeln::{cves_locker, dateien, datum_locker};
use crate::{Ergebnis, Satz, Zerlegung, format};

/// Regelordner, die übernommen werden.
const BEREICHE: [&str; 5] = [
    "rules",
    "rules-emerging-threats",
    "rules-threat-hunting",
    "rules-dfir",
    "rules-compliance",
];

fn ausgewaehlt(pfad: &str) -> bool {
    let Some((ordner, _)) = pfad.split_once('/') else {
        return false;
    };
    BEREICHE.contains(&ordner) && (pfad.ends_with(".yml") || pfad.ends_with(".yaml"))
}

/// Zerlegt das Repo-Archiv. Ein Archiv ganz ohne Regel ist ein Formatfehler.
pub fn zerlegen(tgz: &[u8]) -> Ergebnis<Zerlegung> {
    let mut z = Zerlegung::default();
    let mut uebersprungen = 0;
    let dateien = dateien(tgz, ausgewaehlt, &mut z, &mut uebersprungen)?;
    let mut ids = HashSet::new();
    for d in dateien {
        match regel(&d.pfad, &d.text) {
            Ok(s) => {
                if ids.insert(s.schluessel.clone()) {
                    z.saetze.push(s);
                } else {
                    z.warnen(
                        &mut uebersprungen,
                        format!("{}: id {} doppelt", d.pfad, s.schluessel),
                    );
                }
            }
            Err(grund) => z.warnen(&mut uebersprungen, format!("{}: {grund}", d.pfad)),
        }
    }
    if z.saetze.is_empty() {
        return Err(format("keine Sigma-Regel im Archiv"));
    }
    z.abschliessen("sigmahq", uebersprungen);
    Ok(z)
}

fn regel(pfad: &str, text: &str) -> Result<Satz, String> {
    if text
        .lines()
        .skip_while(|z| z.trim().is_empty() || z.trim() == "---")
        .any(|z| z.trim_end() == "---")
    {
        return Err("mehrere YAML-Dokumente".into());
    }
    let y = yaml_oben(text);
    let id = y
        .get("id")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or("keine id")?;
    if id.len() > 100 || id.chars().any(char::is_whitespace) {
        return Err(format!("ungültige id {id:?}"));
    }
    let texte = |k: &str| -> Vec<String> {
        match y.get(k) {
            Some(Value::String(s)) => vec![s.clone()],
            Some(Value::Array(a)) => a
                .iter()
                .filter_map(Value::as_str)
                .map(str::to_owned)
                .collect(),
            _ => Vec::new(),
        }
    };
    let tags = texte("tags");
    let referenzen = texte("references");
    let titel = y.get("title").and_then(Value::as_str).unwrap_or_default();
    let beschreibung = y.get("description").and_then(Value::as_str);

    let attack: Vec<String> = tags
        .iter()
        .filter_map(|t| t.strip_prefix("attack."))
        .filter(|t| {
            t.len() > 1
                && t.starts_with(['t', 'T'])
                && t[1..].starts_with(|c: char| c.is_ascii_digit())
        })
        .map(|t| t.to_ascii_uppercase())
        .collect();
    let mut cve_quellen: Vec<&str> = vec![titel, pfad];
    cve_quellen.extend(tags.iter().map(String::as_str));
    cve_quellen.extend(referenzen.iter().map(String::as_str));
    cve_quellen.extend(beschreibung);
    let cves = cves_locker(cve_quellen);

    let datum = y.get("date").and_then(Value::as_str);
    let geaendert = y.get("modified").and_then(Value::as_str);
    let quellzeit = geaendert
        .and_then(datum_locker)
        .or_else(|| datum.and_then(datum_locker));

    let mut inhalt = Map::new();
    inhalt.insert("id".into(), json!(id));
    for (feld, schl) in [
        ("titel", "title"),
        ("status", "status"),
        ("level", "level"),
        ("beschreibung", "description"),
        ("autor", "author"),
        ("datum", "date"),
        ("geaendert", "modified"),
        ("lizenz", "license"),
    ] {
        if let Some(v) = y.get(schl).and_then(Value::as_str) {
            inhalt.insert(feld.into(), json!(v));
        }
    }
    inhalt.insert("referenzen".into(), json!(referenzen));
    inhalt.insert("tags".into(), json!(tags));
    inhalt.insert("attack".into(), json!(attack));
    inhalt.insert("cves".into(), json!(cves));
    for (feld, schl) in [
        ("logsource", "logsource"),
        ("fehlalarme", "falsepositives"),
        ("verwandt", "related"),
    ] {
        if let Some(v) = y.get(schl).filter(|v| !v.is_null()) {
            inhalt.insert(feld.into(), v.clone());
        }
    }
    inhalt.insert("pfad".into(), json!(pfad));
    inhalt.insert(
        "bereich".into(),
        json!(pfad.split('/').next().unwrap_or_default()),
    );
    inhalt.insert("text".into(), json!(text));
    Ok(Satz {
        schluessel: id.to_owned(),
        quellzeit,
        inhalt: Value::Object(inhalt),
    })
}

// ---------------------------------------------------------------------------
// Minimaler YAML-Leser für die Sigma-Teilmenge.

fn einzug(z: &str) -> usize {
    z.len() - z.trim_start_matches(' ').len()
}

/// Leer oder nur Kommentar.
fn bedeutungslos(z: &str) -> bool {
    let t = z.trim();
    t.is_empty() || t.starts_with('#')
}

/// `schlüssel: rest` (oder `schlüssel:` am Zeilenende); sonst `None`.
fn schluessel_wert(t: &str) -> Option<(&str, &str)> {
    let (k, rest) = if let Some(i) = t.find(": ") {
        (&t[..i], &t[i + 2..])
    } else {
        (t.strip_suffix(':')?, "")
    };
    let k = k.trim();
    let gueltig = !k.is_empty()
        && k.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.' | '|' | '*'));
    gueltig.then_some((k, rest.trim()))
}

/// Höchste Schachtelungstiefe (Karten und Listen); Sigma-Regeln brauchen
/// kaum mehr als 5. Tiefer Verschachteltes wird zu `null` (kein
/// Stapelüberlauf, kein quadratischer Aufwand bei bösartigem Einzug).
const TIEFE_MAX: usize = 32;

/// Oberste Ebene eines YAML-Dokuments als JSON-Objekt.
fn yaml_oben(text: &str) -> Map<String, Value> {
    let zeilen: Vec<&str> = text.lines().filter(|z| z.trim_end() != "---").collect();
    karte(&zeilen, 0)
}

/// Karte aus Zeilen, deren erste bedeutsame Zeile den Einzug vorgibt.
fn karte(zeilen: &[&str], tiefe: usize) -> Map<String, Value> {
    let mut aus = Map::new();
    if tiefe > TIEFE_MAX {
        return aus;
    }
    let Some(basis) = zeilen.iter().find(|z| !bedeutungslos(z)).map(|z| einzug(z)) else {
        return aus;
    };
    let mut i = 0;
    while i < zeilen.len() {
        let z = zeilen[i];
        i += 1;
        if bedeutungslos(z) || einzug(z) != basis {
            continue;
        }
        let Some((k, rest)) = schluessel_wert(z.trim()) else {
            continue;
        };
        let start = i;
        while i < zeilen.len() && (zeilen[i].trim().is_empty() || einzug(zeilen[i]) > basis) {
            i += 1;
        }
        aus.insert(k.to_owned(), wert(rest, &zeilen[start..i], tiefe + 1));
    }
    aus
}

/// Wert nach `schlüssel:` mit den tiefer eingerückten Folgezeilen.
fn wert(rest: &str, block: &[&str], tiefe: usize) -> Value {
    if rest.starts_with('|') || rest.starts_with('>') {
        return Value::String(blocktext(block, rest.starts_with('>')));
    }
    if rest.starts_with('[') {
        let innen = rest.trim_start_matches('[');
        let innen = innen.rsplit_once(']').map_or(innen, |(a, _)| a);
        return Value::Array(
            innen
                .split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(|s| Value::String(skalar(s)))
                .collect(),
        );
    }
    if !rest.is_empty() && !rest.starts_with('#') {
        let mut s = skalar(rest);
        if !rest.starts_with(['"', '\'']) {
            // Mehrzeiliger einfacher Text.
            for z in block.iter().filter(|z| !bedeutungslos(z)) {
                s.push(' ');
                s.push_str(&skalar(z.trim()));
            }
        }
        return Value::String(s);
    }
    let Some(erste) = block.iter().find(|z| !bedeutungslos(z)) else {
        return Value::Null;
    };
    if tiefe > TIEFE_MAX {
        return Value::Null;
    }
    let t = erste.trim_start();
    if t == "-" || t.starts_with("- ") {
        liste(block, tiefe)
    } else {
        Value::Object(karte(block, tiefe))
    }
}

fn liste(block: &[&str], tiefe: usize) -> Value {
    let Some(basis) = block.iter().find(|z| !bedeutungslos(z)).map(|z| einzug(z)) else {
        return Value::Array(Vec::new());
    };
    let mut aus = Vec::new();
    let mut i = 0;
    while i < block.len() {
        let z = block[i];
        i += 1;
        let t = z.trim_start();
        if bedeutungslos(z) || einzug(z) != basis || !(t == "-" || t.starts_with("- ")) {
            continue;
        }
        let start = i;
        while i < block.len() && (block[i].trim().is_empty() || einzug(block[i]) > basis) {
            i += 1;
        }
        let inhalt = t[1..].trim_start();
        let folge = &block[start..i];
        if schluessel_wert(inhalt).is_some() && !inhalt.starts_with(['"', '\'']) {
            // Karte als Listeneintrag: erste Zeile ohne "- " mit dem Einzug der
            // Folgezeilen weiterlesen.
            let ersatz = format!("{}{inhalt}", " ".repeat(basis + 2));
            let mut zeilen: Vec<&str> = vec![ersatz.as_str()];
            zeilen.extend(folge);
            aus.push(Value::Object(karte(&zeilen, tiefe + 1)));
        } else {
            aus.push(wert(inhalt, folge, tiefe + 1));
        }
    }
    Value::Array(aus)
}

fn blocktext(block: &[&str], gefaltet: bool) -> String {
    let basis = block
        .iter()
        .filter(|z| !z.trim().is_empty())
        .map(|z| einzug(z))
        .min()
        .unwrap_or(0);
    let zeilen: Vec<&str> = block
        .iter()
        .map(|z| z.get(basis..).unwrap_or("").trim_end())
        .collect();
    let s = if gefaltet {
        zeilen.join(" ")
    } else {
        zeilen.join("\n")
    };
    s.trim_end().to_owned()
}

/// Einzelwert: in Anführung (`'…'` mit `''`, `"…"` mit Escapes) oder einfach
/// (Kommentar ` #…` abgeschnitten).
fn skalar(t: &str) -> String {
    if let Some(r) = t.strip_prefix('\'') {
        let mut s = String::new();
        let mut z = r.chars().peekable();
        while let Some(c) = z.next() {
            if c == '\'' {
                if z.peek() == Some(&'\'') {
                    z.next();
                    s.push('\'');
                } else {
                    return s;
                }
            } else {
                s.push(c);
            }
        }
        return s;
    }
    if let Some(r) = t.strip_prefix('"') {
        let mut s = String::new();
        let mut z = r.chars();
        while let Some(c) = z.next() {
            match c {
                '"' => return s,
                '\\' => match z.next() {
                    Some('n') => s.push('\n'),
                    Some('t') => s.push('\t'),
                    Some(c) => s.push(c),
                    None => break,
                },
                c => s.push(c),
            }
        }
        return s;
    }
    let ohne = match t.find(" #") {
        Some(i) => &t[..i],
        None => t,
    };
    ohne.trim().to_owned()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::regeln::tests::tgz;

    const LOG4J: &str = include_str!("../tests/fixtures/sigmahq_log4j.yml");
    const PROZESS: &str = include_str!("../tests/fixtures/sigmahq_prozess.yml");

    fn archiv(extra: &[(&str, &[u8])]) -> Vec<u8> {
        let mut d: Vec<(&str, &[u8])> = vec![
            (
                "rules-emerging-threats/2021/Exploits/CVE-2021-44228/web_cve_2021_44228_log4j_fields.yml",
                LOG4J.as_bytes(),
            ),
            (
                "rules/windows/process_creation/proc_creation_win_beispiel.yml",
                PROZESS.as_bytes(),
            ),
            ("deprecated/windows/alt.yml", PROZESS.as_bytes()),
            ("regression_data/x.yml", b"id: x"),
            ("rules/README.md", b"# x"),
        ];
        d.extend_from_slice(extra);
        tgz(&d)
    }

    #[test]
    fn regel_felder() {
        let z = zerlegen(&archiv(&[])).unwrap();
        assert_eq!(z.saetze.len(), 2, "{:?}", z.warnungen);
        let s = &z.saetze[0];
        assert_eq!(s.schluessel, "9be472ed-893c-4ec0-94da-312d2765f654");
        let i = &s.inhalt;
        assert_eq!(i["titel"], "Log4j RCE CVE-2021-44228 in Fields");
        assert_eq!(i["status"], "test");
        assert_eq!(i["level"], "high");
        assert_eq!(i["autor"], "Beispiel Autor");
        assert_eq!(i["cves"], json!(["CVE-2021-44228"]));
        assert_eq!(i["attack"], json!(["T1190"]));
        assert_eq!(i["logsource"], json!({"category": "webserver"}));
        assert_eq!(i["bereich"], "rules-emerging-threats");
        assert_eq!(i["referenzen"][0], "https://example.org/log4shell");
        assert_eq!(
            i["beschreibung"],
            "Detects exploitation attempt against log4j RCE vulnerability reported as CVE-2021-44228\n(Log4Shell) in different header fields found in web server logs."
        );
        assert_eq!(i["fehlalarme"], json!(["Vulnerability scanning"]));
        assert!(i["text"].as_str().unwrap().contains("detection:"));
        assert_eq!(s.quellzeit, datum_locker("2023-01-02"));
    }

    #[test]
    fn verwandt_anfuehrung_und_flussliste() {
        let z = zerlegen(&archiv(&[])).unwrap();
        let i = &z.saetze[1].inhalt;
        assert_eq!(i["titel"], "Beispiel 'mit' Anführung");
        assert_eq!(i["autor"], "Beispiel Autor, Zweite Person");
        assert_eq!(
            i["verwandt"],
            json!([{"id": "f016c716-754a-467f-a39e-63c06f773987", "type": "obsolete"}])
        );
        assert_eq!(
            i["tags"],
            json!(["attack.execution", "attack.t1059.001", "cve.2024-1234"])
        );
        assert_eq!(i["attack"], json!(["T1059.001"]));
        assert_eq!(i["cves"], json!(["CVE-2024-1234"]));
        assert_eq!(
            i["logsource"],
            json!({"category": "process_creation", "product": "windows"})
        );
        // date ohne modified
        assert_eq!(z.saetze[1].quellzeit, datum_locker("2024-02-03"));
    }

    #[test]
    fn ohne_id_doppelt_mehrdokument() {
        let ohne = b"title: x\nstatus: test\n";
        let mehr = format!("{PROZESS}\n---\ntitle: zweites\n");
        let z = zerlegen(&archiv(&[
            ("rules/a/ohne.yml", ohne),
            ("rules/a/doppelt.yml", LOG4J.as_bytes()),
            ("rules/a/mehr.yml", mehr.as_bytes()),
        ]))
        .unwrap();
        assert_eq!(z.saetze.len(), 2);
        let w = z.warnungen.join("\n");
        assert!(w.contains("ohne.yml: keine id"), "{w}");
        assert!(w.contains("doppelt.yml: id 9be472ed"), "{w}");
        assert!(w.contains("mehr.yml: mehrere YAML-Dokumente"), "{w}");
        assert!(zerlegen(&tgz(&[("rules/a/ohne.yml", ohne)])).is_err());
    }

    #[test]
    fn tiefe_verschachtelung_begrenzt() {
        // 2000 Ebenen; ohne Grenze geht die Rekursion so tief wie der Einzug.
        let mut y = String::new();
        for i in 0..2000 {
            y.push_str(&" ".repeat(i));
            y.push_str("k:\n");
        }
        let oben = yaml_oben(&y);
        let mut v = &oben["k"];
        let mut ebenen = 1;
        while let Some(n) = v.get("k") {
            v = n;
            ebenen += 1;
        }
        assert!(ebenen <= TIEFE_MAX + 2, "{ebenen}");
        // Normale Tiefe bleibt erhalten.
        let flach = yaml_oben("a:\n  b:\n    c:\n      - d: e\n");
        assert_eq!(flach["a"]["b"]["c"][0]["d"], "e");
    }

    #[test]
    fn skalare() {
        assert_eq!(skalar("'it''s'"), "it's");
        assert_eq!(skalar(r#""a \"b\"""#), "a \"b\"");
        assert_eq!(skalar("test # Kommentar"), "test");
        assert_eq!(skalar("a#b"), "a#b");
        let y = yaml_oben("a: [x, 'y z']\nb: >\n  eins\n  zwei\nc: lang\n  weiter\n");
        assert_eq!(y["a"], json!(["x", "y z"]));
        assert_eq!(y["b"], "eins zwei");
        assert_eq!(y["c"], "lang weiter");
    }
}
