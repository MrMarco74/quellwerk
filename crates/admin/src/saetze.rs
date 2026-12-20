//! `quellwerk-admin import saetze --quelle <id> --ordner <DIR>`: spielt
//! vorbereitete Teil-Dateien (`teil-NNNNN.jsonl.zst` und `stand.json`, z. B.
//! aus `quellwerk-admin archiv redhat`, siehe [`crate::redhat_archiv`]) als
//! Importsätze ein.
//!
//! Wie `import cyberlage`: Eigentümerverbindung aus `DATABASE_URL`, Rohablage
//! (`--ablage`), Quelle wird bei Bedarf als Platzhalter angelegt, jeder Satz
//! trägt die Importmarke `quellwerk_import` = `{"werkzeug", "stand"}`, echte
//! Abrufe werden nie überschrieben (Regeln in `speicher::import`), ein zweiter
//! Lauf legt nichts doppelt an, die Frische bleibt unberührt.
//!
//! Speicher: Teil für Teil. Die Teil-Datei wird unverändert als Rohdatei
//! abgelegt (Herkunft `import:<werkzeug>/<archiv>/teil-NNNNN`), entpackt, in
//! einer Transaktion geschrieben und verworfen, bevor der nächste Teil kommt.

use std::io::BufRead;
use std::path::Path;

use serde_json::{Value, json};
use speicher::{
    IMPORT_MARKE, ImportAbgleich, ImportErgebnis, NeueRohdatei, NeuerRohsatz, Rohablage, Speicher,
};
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

use crate::redhat_archiv::{STAND_DATEI, Stand};

pub type Fehler = Box<dyn std::error::Error + Send + Sync>;

/// Ergebnis eines Imports.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Bericht {
    pub quelle: String,
    pub archiv: String,
    pub stand: String,
    pub teile: u64,
    pub saetze: u64,
    pub ergebnis: ImportErgebnis,
    pub abgleich: ImportAbgleich,
}

impl Bericht {
    /// Jeder Satz hat einen Stand in der Datenbank (Import oder echter Abruf).
    pub fn stimmt(&self) -> bool {
        self.abgleich.fehlt == 0
            && self.abgleich.import_aktuell + self.abgleich.echt_aktuell == self.saetze
    }
}

/// Importmarke eines Satzes (gleiche Form wie `parser::cyberlage::marke`).
pub fn marke(werkzeug: &str, stand: &str) -> Value {
    json!({ "werkzeug": werkzeug, "stand": stand })
}

fn datum(t: OffsetDateTime) -> String {
    t.to_offset(time::UtcOffset::UTC)
        .format(time::macros::format_description!("[year]-[month]-[day]"))
        .expect("Datum formatierbar")
}

/// Liest `stand.json` eines Ordners.
pub fn stand_lesen(ordner: &Path) -> Result<Stand, Fehler> {
    let pfad = ordner.join(STAND_DATEI);
    let roh = std::fs::read(&pfad).map_err(|e| {
        format!(
            "{}: {e} (Ordner unvollständig oder kein Archivauszug)",
            pfad.display()
        )
    })?;
    Ok(serde_json::from_slice(&roh).map_err(|e| format!("{}: {e}", pfad.display()))?)
}

/// Zerlegt eine entpackte Teil-Datei in Importsätze mit Marke.
fn saetze_lesen(
    roh: &[u8],
    quelle: &str,
    marke: &Value,
    rohdatei_id: i64,
    datei: &str,
) -> Result<Vec<NeuerRohsatz>, Fehler> {
    let mut saetze = Vec::new();
    for (nr, zeile) in roh.lines().enumerate() {
        let zeile = zeile?;
        if zeile.trim().is_empty() {
            continue;
        }
        let falsch = |was: &str| format!("{datei}, Zeile {}: {was}", nr + 1);
        let mut v: Value = serde_json::from_str(&zeile).map_err(|e| falsch(&e.to_string()))?;
        let schluessel = v["schluessel"]
            .as_str()
            .filter(|s| !s.is_empty())
            .ok_or_else(|| falsch("ohne Schlüssel"))?
            .to_owned();
        let quellzeit = match &v["quellzeit"] {
            Value::Null => None,
            Value::String(t) => Some(
                OffsetDateTime::parse(t, &Rfc3339)
                    .map_err(|e| falsch(&format!("quellzeit: {e}")))?,
            ),
            _ => return Err(falsch("quellzeit weder Text noch null").into()),
        };
        let mut inhalt = v
            .get_mut("inhalt")
            .map(Value::take)
            .ok_or_else(|| falsch("ohne Inhalt"))?;
        let obj = inhalt
            .as_object_mut()
            .ok_or_else(|| falsch("Inhalt ist kein Objekt"))?;
        if obj.contains_key(IMPORT_MARKE) {
            return Err(falsch("Inhalt trägt schon eine Importmarke").into());
        }
        obj.insert(IMPORT_MARKE.into(), marke.clone());
        saetze.push(NeuerRohsatz {
            quelle_id: quelle.to_owned(),
            schluessel,
            quellzeit,
            inhalt,
            rohdatei_id: Some(rohdatei_id),
        });
    }
    Ok(saetze)
}

fn summieren(a: &mut ImportErgebnis, b: ImportErgebnis) {
    a.neu += b.neu;
    a.unveraendert += b.unveraendert;
    a.echter_abruf += b.echter_abruf;
    a.juengerer_import += b.juengerer_import;
    a.doppelt += b.doppelt;
}

/// Führt den Import aus; `stand` überschreibt das Archivdatum aus `stand.json`.
/// `fortschritt` bekommt je Teil eine Zeile.
pub async fn importieren(
    speicher: &Speicher,
    ablage: &Rohablage,
    quelle: &str,
    ordner: &Path,
    stand: Option<OffsetDateTime>,
    mut fortschritt: impl FnMut(&str),
) -> Result<Bericht, Fehler> {
    let s = stand_lesen(ordner)?;
    if !s.quelle.is_empty() && s.quelle != quelle {
        return Err(format!(
            "Ordner gehört zur Quelle {}, nicht zu {quelle} (--quelle prüfen)",
            s.quelle
        )
        .into());
    }
    let stand = match stand {
        Some(t) => t,
        None => crate::cyberlage::stand_lesen(
            s.archivdatum
                .as_deref()
                .ok_or("kein Archivdatum in stand.json, --stand angeben")?,
        )?,
    };
    let stand_text = datum(stand);
    let werkzeug = if s.werkzeug.is_empty() {
        "saetze"
    } else {
        s.werkzeug.as_str()
    };
    // Alle Teil-Dateien vorab prüfen: lieber gar nicht als halb anfangen.
    for t in &s.teile {
        if t.datei.contains('/') || !t.datei.starts_with("teil-") {
            return Err(format!("unerwarteter Teilname {:?} in stand.json", t.datei).into());
        }
        if !ordner.join(&t.datei).is_file() {
            return Err(format!("{} fehlt im Ordner", t.datei).into());
        }
    }
    let marke = marke(werkzeug, &stand_text);
    let herkunft = format!("Import {werkzeug} aus {}, Stand {stand_text}", s.archiv);
    speicher.quelle_sicherstellen(quelle).await?;
    let mut b = Bericht {
        quelle: quelle.into(),
        archiv: s.archiv.clone(),
        stand: stand_text.clone(),
        ..Default::default()
    };
    for t in &s.teile {
        let pfad = ordner.join(&t.datei);
        let datei = std::fs::read(&pfad).map_err(|e| format!("{}: {e}", pfad.display()))?;
        let name = t.datei.trim_end_matches(".jsonl.zst");
        let url = format!("import:{werkzeug}/{}/{name}", s.archiv);
        let parametersatz = json!({
            "import": werkzeug,
            "datei": t.datei,
            "archiv": s.archiv,
            "stand": stand_text,
            "herkunft": herkunft,
        });
        let rohdatei = speicher
            .rohdatei_ablegen(
                ablage,
                &NeueRohdatei {
                    quelle_id: quelle,
                    herkunft_url: &url,
                    parametersatz: &parametersatz,
                    abgerufen_am: stand,
                    inhalt: &datei,
                },
            )
            .await?
            .rohdatei_id;
        let roh =
            zstd::stream::decode_all(datei.as_slice()).map_err(|e| format!("{}: {e}", t.datei))?;
        drop(datei);
        let saetze = saetze_lesen(&roh, quelle, &marke, rohdatei, &t.datei)?;
        drop(roh);
        if saetze.len() as u64 != t.saetze {
            return Err(format!(
                "{}: {} Sätze, laut stand.json {}",
                t.datei,
                saetze.len(),
                t.saetze
            )
            .into());
        }
        let e = speicher.rohsaetze_importieren(stand, &saetze).await?;
        let schluessel: Vec<String> = saetze.into_iter().map(|s| s.schluessel).collect();
        let a = speicher.import_abgleich(quelle, &schluessel).await?;
        b.teile += 1;
        b.saetze += schluessel.len() as u64;
        summieren(&mut b.ergebnis, e);
        b.abgleich.import_aktuell += a.import_aktuell;
        b.abgleich.echt_aktuell += a.echt_aktuell;
        b.abgleich.fehlt += a.fehlt;
        fortschritt(&format!(
            "{}: {} Sätze; neu {}, unverändert {}, echter Abruf {}, jüngerer Import {}, doppelt {}",
            t.datei,
            schluessel.len(),
            e.neu,
            e.unveraendert,
            e.echter_abruf,
            e.juengerer_import,
            e.doppelt
        ));
    }
    if b.saetze != s.saetze {
        return Err(format!("{} Sätze gelesen, laut stand.json {}", b.saetze, s.saetze).into());
    }
    Ok(b)
}

/// Bericht als Text (nur Zahlen).
pub fn ausgabe(b: &Bericht) -> String {
    let e = &b.ergebnis;
    let a = &b.abgleich;
    format!(
        "{} aus {} (Stand {}): {} Teile, {} Sätze\n\
         neu {}, unverändert {}, übersprungen echter Abruf {}, übersprungen jüngerer Import {}, doppelt {}\n\
         Zählabgleich: Import aktuell {}, schon echter Abruf {}, fehlt {} → {}\n",
        b.quelle,
        b.archiv,
        b.stand,
        b.teile,
        b.saetze,
        e.neu,
        e.unveraendert,
        e.echter_abruf,
        e.juengerer_import,
        e.doppelt,
        a.import_aktuell,
        a.echt_aktuell,
        a.fehlt,
        if b.stimmt() { "stimmt" } else { "ABWEICHUNG" }
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn zeilen_mit_marke() {
        let m = marke("redhat_archiv", "2026-12-13");
        let roh = b"{\"schluessel\":\"CVE-2026-1\",\"quellzeit\":\"2026-12-01T10:00:00Z\",\"inhalt\":{\"a\":1}}\n\
                    {\"schluessel\":\"CVE-2026-2\",\"quellzeit\":null,\"inhalt\":{}}\n";
        let s = saetze_lesen(roh, "rhel_vex", &m, 7, "teil-00001.jsonl.zst").unwrap();
        assert_eq!(s.len(), 2);
        assert_eq!(s[0].inhalt["a"], 1);
        assert_eq!(s[0].inhalt[IMPORT_MARKE]["stand"], "2026-12-13");
        assert_eq!(s[0].inhalt[IMPORT_MARKE]["werkzeug"], "redhat_archiv");
        assert!(s[0].quellzeit.is_some());
        assert_eq!(s[1].quellzeit, None);
        assert_eq!(s[1].rohdatei_id, Some(7));
        for falsch in [
            &b"{\"quellzeit\":null,\"inhalt\":{}}"[..],
            b"{\"schluessel\":\"x\",\"quellzeit\":1,\"inhalt\":{}}",
            b"{\"schluessel\":\"x\",\"quellzeit\":null,\"inhalt\":[]}",
            b"{\"schluessel\":\"x\",\"quellzeit\":null,\"inhalt\":{\"quellwerk_import\":1}}",
            b"kein json",
        ] {
            assert!(saetze_lesen(falsch, "q", &m, 1, "t").is_err());
        }
    }

    #[test]
    fn marke_wie_cyberlage() {
        let c = parser::cyberlage::marke("2026-12-13");
        let r = marke(parser::cyberlage::WERKZEUG, "2026-12-13");
        assert_eq!(c, r);
    }
}
