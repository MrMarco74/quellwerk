//! MITRE-CWE-Katalog (`https://cwe.mitre.org/data/xml/cwec_latest.xml.zip`).
//!
//! Das ZIP enthält eine XML-Datei (`cwec_v5.1.xml`, Dezember 2026 rund 19 MB
//! entpackt, Schema `cwe-8`). Wurzel `Weakness_Catalog` (Attribute `Version`,
//! `Date`) mit den Abschnitten `Weaknesses`, `Categories` (seit Schema 8 leer
//! bzw. fehlend) und `Views`. Gelesen wird in einem Durchlauf mit dem
//! kleinen Scanner aus [`crate::xml`], ohne Baum.
//!
//! Ein Satz je Eintrag, Schlüssel `CWE-<ID>` (Schwächen, Kategorien und
//! Ansichten teilen sich den Nummernraum). Inhalt:
//! - `id` (= Schlüssel), `nummer`, `art` (`schwaeche`, `kategorie`, `ansicht`),
//!   `name`, `status` (auch `Deprecated`/`Obsolete`, solche Einträge bleiben),
//! - `abstraktion` (`Pillar`, `Class`, `Base`, `Variant`, `Compound`) und
//!   `struktur` bei Schwächen, `typ` bei Ansichten (`Graph`, `Explicit Slice` …),
//! - `beschreibung`: `Description` (Schwäche), `Summary` (Kategorie) bzw.
//!   `Objective` (Ansicht), Leerraum zusammengefasst, höchstens
//!   [`MAX_BESCHREIBUNG`] Zeichen (sonst gekürzt mit „…“),
//! - `eltern`: `ChildOf` in der Forschungsansicht 1000, die primäre zuerst,
//! - `beziehungen`: alle `Related_Weakness` als `{art, cwe, ansicht, ordinal}`,
//! - `mitglieder`: `Has_Member` bei Kategorien und Ansichten (sortiert),
//! - `zuordnung`: `Mapping_Notes/Usage` (ob die CWE für CVE-Zuordnungen
//!   gedacht ist: `Allowed`, `Allowed-with-Review`, `Discouraged`, `Prohibited`),
//! - `beispiel_cves`: CVEs aus `Observed_Examples` (nur Information; die
//!   Quelle trägt keine CVE-Verweise ein, die Zuordnung CVE→CWE kommt von NVD),
//! - `geaendert`: jüngstes Datum aus `Content_History` (Einreichung oder
//!   Änderung), zugleich Quellzeit.
//!
//! Dazu der Satz `_katalog` mit Name, Version und Datum des Katalogs; die
//! Version steht bewusst nicht in den Einträgen, sonst entstünde mit jeder
//! Katalogausgabe eine neue Fassung jedes Satzes.
//!
//! Ein Eintrag ohne gültige `ID` oder ohne `Name` wird mit Warnung
//! übersprungen, ebenso eine doppelte ID (der erste gilt). Kein Eintrag, kein
//! `Weakness_Catalog` oder unpassende Endmarken sind ein Fehler.

use std::collections::{BTreeMap, BTreeSet};
use std::io::{Cursor, Read};

use serde_json::{Value, json};
use time::Date;

use crate::xml::{Ereignis, Scanner, attribut};
use crate::{Ergebnis, ParseFehler, Satz, Zerlegung, cves_im_text, format, zeit};

/// Höchstgröße der entpackten XML-Datei (Schutz vor ZIP-Bomben).
pub const MAX_ENTPACKT: u64 = 256 * 1024 * 1024;

/// Höchstlänge der Kurzbeschreibung in Zeichen.
pub const MAX_BESCHREIBUNG: usize = 1500;

/// Ansicht, deren `ChildOf` die Eltern bestimmt (Research Concepts).
pub const FORSCHUNGSANSICHT: &str = "1000";

/// Zerlegt das ZIP: die erste `.xml`-Datei darin.
pub fn zerlegen_zip(bytes: &[u8]) -> Ergebnis<Zerlegung> {
    zip_begrenzt(bytes, MAX_ENTPACKT)
}

fn zip_begrenzt(bytes: &[u8], max: u64) -> Ergebnis<Zerlegung> {
    let mut archiv =
        zip::ZipArchive::new(Cursor::new(bytes)).map_err(|e| ParseFehler::Zip(e.to_string()))?;
    for i in 0..archiv.len() {
        let datei = archiv
            .by_index(i)
            .map_err(|e| ParseFehler::Zip(e.to_string()))?;
        let name = datei.name().map_err(|e| ParseFehler::Zip(e.to_string()))?;
        if !datei.is_file() || !name.ends_with(".xml") {
            continue;
        }
        let mut inhalt = Vec::new();
        datei
            .take(max + 1)
            .read_to_end(&mut inhalt)
            .map_err(|e| ParseFehler::Zip(e.to_string()))?;
        if inhalt.len() as u64 > max {
            return Err(ParseFehler::Zip("entpackt größer als erlaubt".into()));
        }
        let text = String::from_utf8(inhalt).map_err(|_| format("CWE: XML ist kein UTF-8"))?;
        return zerlegen_xml(&text);
    }
    Err(format("CWE: keine XML-Datei im ZIP"))
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Ziel {
    Beschreibung,
    Zuordnung,
    Datum,
    Beispiel,
}

#[derive(Default)]
struct Eintrag {
    art: &'static str,
    id: Option<u32>,
    id_roh: String,
    name: Option<String>,
    abstraktion: Option<String>,
    struktur: Option<String>,
    status: Option<String>,
    typ: Option<String>,
    beschreibung: String,
    beziehungen: Vec<Value>,
    eltern_primaer: Vec<String>,
    eltern: Vec<String>,
    mitglieder: BTreeSet<String>,
    zuordnung: Option<String>,
    datum: Option<Date>,
    cves: BTreeSet<String>,
}

fn cwe_kennung(nummer: &str) -> Option<String> {
    nummer
        .trim()
        .parse::<u32>()
        .ok()
        .map(|n| format!("CWE-{n}"))
}

/// Leerraum zusammenfassen, auf `max` Zeichen kürzen.
fn kurz(text: &str, max: usize) -> String {
    let t = text.split_whitespace().collect::<Vec<_>>().join(" ");
    if t.chars().count() <= max {
        return t;
    }
    let mut s: String = t.chars().take(max.saturating_sub(1)).collect();
    s.truncate(s.trim_end().len());
    s.push('…');
    s
}

/// Zerlegt die entpackte Katalogdatei.
pub fn zerlegen_xml(text: &str) -> Ergebnis<Zerlegung> {
    let mut z = Zerlegung::default();
    let mut uebersprungen = 0usize;
    let mut scanner = Scanner::neu(text);
    let mut stapel: Vec<&str> = Vec::new();
    let mut katalog: Option<Value> = None;
    let mut eintrag: Option<Eintrag> = None;
    // Ziel und Stapeltiefe des Elements, dessen Text gerade gesammelt wird.
    let mut sammeln: Option<(Ziel, usize, String)> = None;
    let mut saetze: BTreeMap<u32, Satz> = BTreeMap::new();

    while let Some(e) = scanner.naechstes() {
        match e? {
            Ereignis::Start { name, attribute } => {
                let tiefe = stapel.len();
                if tiefe == 0 {
                    if name != "Weakness_Catalog" {
                        return Err(format(format!(
                            "CWE: Wurzel <{name}> statt Weakness_Catalog"
                        )));
                    }
                    katalog = Some(json!({
                        "name": attribut(&attribute, "Name"),
                        "version": attribut(&attribute, "Version"),
                        "datum": attribut(&attribute, "Date"),
                    }));
                } else if tiefe == 2 {
                    let art = match (stapel[1], name) {
                        ("Weaknesses", "Weakness") => Some("schwaeche"),
                        ("Categories", "Category") => Some("kategorie"),
                        ("Views", "View") => Some("ansicht"),
                        _ => None,
                    };
                    if let Some(art) = art {
                        let id_roh = attribut(&attribute, "ID").unwrap_or_default().to_owned();
                        let text_attr = |n: &str| attribut(&attribute, n).map(str::to_owned);
                        eintrag = Some(Eintrag {
                            art,
                            id: id_roh.trim().parse().ok(),
                            id_roh,
                            name: text_attr("Name").filter(|n| !n.trim().is_empty()),
                            abstraktion: text_attr("Abstraction"),
                            struktur: text_attr("Structure"),
                            status: text_attr("Status"),
                            typ: text_attr("Type"),
                            ..Default::default()
                        });
                    }
                } else if tiefe >= 3
                    && sammeln.is_none()
                    && let Some(ein) = eintrag.as_mut()
                {
                    let eltern = stapel[tiefe - 1];
                    if tiefe == 3 && matches!(name, "Description" | "Summary" | "Objective") {
                        sammeln = Some((Ziel::Beschreibung, tiefe, String::new()));
                    } else if name == "Related_Weakness" {
                        let art = attribut(&attribute, "Nature").unwrap_or_default();
                        let ansicht = attribut(&attribute, "View_ID").unwrap_or_default();
                        let ordinal = attribut(&attribute, "Ordinal");
                        if let Some(cwe) = attribut(&attribute, "CWE_ID").and_then(cwe_kennung) {
                            if art == "ChildOf" && ansicht == FORSCHUNGSANSICHT {
                                if ordinal == Some("Primary") {
                                    ein.eltern_primaer.push(cwe.clone());
                                } else {
                                    ein.eltern.push(cwe.clone());
                                }
                            }
                            ein.beziehungen.push(json!({
                                "art": art,
                                "cwe": cwe,
                                "ansicht": ansicht,
                                "ordinal": ordinal,
                            }));
                        }
                    } else if name == "Has_Member" {
                        if let Some(cwe) = attribut(&attribute, "CWE_ID").and_then(cwe_kennung) {
                            ein.mitglieder.insert(cwe);
                        }
                    } else if name == "Usage" && eltern == "Mapping_Notes" {
                        sammeln = Some((Ziel::Zuordnung, tiefe, String::new()));
                    } else if matches!(name, "Modification_Date" | "Submission_Date")
                        && stapel.contains(&"Content_History")
                    {
                        sammeln = Some((Ziel::Datum, tiefe, String::new()));
                    } else if name == "Reference" && eltern == "Observed_Example" {
                        sammeln = Some((Ziel::Beispiel, tiefe, String::new()));
                    }
                }
                stapel.push(name);
            }
            Ereignis::Ende { name } => {
                match stapel.pop() {
                    Some(offen) if offen == name => {}
                    Some(offen) => {
                        return Err(format(format!("CWE: </{name}> schließt <{offen}>")));
                    }
                    None => return Err(format(format!("CWE: </{name}> ohne Start"))),
                }
                let tiefe = stapel.len();
                if let Some((ziel, t, _)) = &sammeln
                    && *t == tiefe
                {
                    let ziel = *ziel;
                    let text = sammeln.take().map(|(_, _, s)| s).unwrap_or_default();
                    if let Some(ein) = eintrag.as_mut() {
                        match ziel {
                            Ziel::Beschreibung => ein.beschreibung.push_str(&text),
                            Ziel::Zuordnung => ein.zuordnung = Some(kurz(&text, 100)),
                            Ziel::Datum => {
                                if let Ok(d) = zeit::datum(&text) {
                                    ein.datum = ein.datum.max(Some(d));
                                }
                            }
                            Ziel::Beispiel => ein.cves.extend(cves_im_text(&text)),
                        }
                    }
                }
                if tiefe == 2
                    && let Some(ein) = eintrag.take()
                {
                    abschliessen(ein, &mut saetze, &mut z, &mut uebersprungen);
                }
            }
            Ereignis::Text(t) => {
                if let Some((_, _, puffer)) = sammeln.as_mut() {
                    if !puffer.is_empty() {
                        puffer.push(' ');
                    }
                    puffer.push_str(&t);
                }
            }
        }
    }
    if let Some(offen) = stapel.last() {
        return Err(format(format!("CWE: <{offen}> nicht geschlossen")));
    }
    let Some(katalog) = katalog else {
        return Err(format("CWE: kein Weakness_Catalog"));
    };
    if saetze.is_empty() {
        return Err(format("CWE: keine Einträge im Katalog"));
    }
    let quellzeit = katalog["datum"]
        .as_str()
        .and_then(|d| zeit::datum(d).ok())
        .map(|d| d.midnight().assume_utc());
    z.saetze.push(Satz {
        schluessel: "_katalog".into(),
        quellzeit,
        inhalt: katalog,
    });
    z.saetze.extend(saetze.into_values());
    z.abschliessen("CWE", uebersprungen);
    Ok(z)
}

fn abschliessen(
    ein: Eintrag,
    saetze: &mut BTreeMap<u32, Satz>,
    z: &mut Zerlegung,
    uebersprungen: &mut usize,
) {
    let Some(nummer) = ein.id else {
        z.warnen(
            uebersprungen,
            format!("CWE: Eintrag mit ID {:?} übersprungen", ein.id_roh),
        );
        return;
    };
    let id = format!("CWE-{nummer}");
    let Some(name) = ein.name else {
        z.warnen(uebersprungen, format!("CWE: {id} ohne Name übersprungen"));
        return;
    };
    if saetze.contains_key(&nummer) {
        z.warnen(
            uebersprungen,
            format!("CWE: {id} doppelt, erster Eintrag gilt"),
        );
        return;
    }
    let mut eltern = ein.eltern_primaer;
    for e in ein.eltern {
        if !eltern.contains(&e) {
            eltern.push(e);
        }
    }
    let schwaeche = ein.art == "schwaeche";
    let mut inhalt = json!({
        "id": id,
        "nummer": nummer,
        "art": ein.art,
        "name": name.trim(),
        "status": ein.status,
        "beschreibung": kurz(&ein.beschreibung, MAX_BESCHREIBUNG),
        "eltern": eltern,
        "beziehungen": ein.beziehungen,
        "zuordnung": ein.zuordnung,
        "beispiel_cves": ein.cves.into_iter().collect::<Vec<_>>(),
        "geaendert": ein.datum.map(|d| d.to_string()),
    });
    if schwaeche {
        inhalt["abstraktion"] = json!(ein.abstraktion);
        inhalt["struktur"] = json!(ein.struktur);
    } else {
        inhalt["mitglieder"] = json!(ein.mitglieder.into_iter().collect::<Vec<_>>());
        if ein.art == "ansicht" {
            inhalt["typ"] = json!(ein.typ);
        }
    }
    saetze.insert(
        nummer,
        Satz {
            schluessel: id,
            quellzeit: ein.datum.map(|d| d.midnight().assume_utc()),
            inhalt,
        },
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kurzbeschreibung() {
        assert_eq!(kurz("  a \n\t b  ", 10), "a b");
        assert_eq!(kurz("abcdef ghij", 8), "abcdef…");
        assert_eq!(kurz("äöüäöü", 4), "äöü…");
    }

    #[test]
    fn zip_bombe_wird_abgewiesen() {
        let zip = include_bytes!("../tests/fixtures/cwe_katalog.xml.zip");
        // Echte Datei: entpackt rund 90 KB, also über einer Grenze von 1 KB.
        let fehler = zip_begrenzt(zip, 1024).expect_err("Grenze greift nicht");
        assert!(
            fehler.to_string().contains("größer als erlaubt"),
            "{fehler}"
        );
        assert!(zip_begrenzt(zip, 1024 * 1024).is_ok());
    }

    #[test]
    fn kennung() {
        assert_eq!(cwe_kennung(" 79 ").as_deref(), Some("CWE-79"));
        assert_eq!(cwe_kennung("x"), None);
    }
}
