//! `quellwerk-admin archiv redhat`: Erstbestand der Red-Hat-CSAF-Quellen
//! (`rhel_vex`, `rhel_csaf`) aus dem wöchentlichen Gesamtarchiv des Anbieters
//! statt aus Hunderten Einzelabrufen.
//!
//! Läuft auf dem Entwicklerrechner, ohne Datenbank und ohne Konfiguration des
//! Dienstes. Das Archiv (`csaf_vex_JJJJ-MM-TT.tar.zst` bzw.
//! `csaf_advisories_JJJJ-MM-TT.tar.zst`, Name in `…/archive_latest.txt`) wird
//! streamend gelesen (zstd + [`crate::tar`]), Dokument für Dokument mit
//! denselben Parsern zerlegt wie im Takt (`parser::redhat_csaf::vex_zerlegen`
//! bzw. `advisory_zerlegen`) und als Teil-Dateien geschrieben:
//!
//! - `<ziel>/teil-00001.jsonl.zst`, …: je Zeile `{"schluessel", "quellzeit"
//!   (RFC 3339 oder null), "inhalt"}`, höchstens N Sätze und etwa
//!   [`BYTES_JE_TEIL`] unkomprimiert je Teil.
//! - `<ziel>/stand.json` ([`Stand`]): Archiv, Archivdatum, Verzeichnis, Quelle,
//!   Zähler und erste Beispiele. Wird zuletzt geschrieben; ohne sie gilt der
//!   Ordner als unvollständig.
//!
//! Gleich wie im Takt: nur Dokumente, deren Pfad `pfad_gueltig` besteht (nur
//! solche nennt die `changes.csv`, also holt der Takt nur solche); der Satz
//! ist unverändert die Parser-Ausgabe; ein nicht zerlegbares Dokument wird
//! gezählt und übersprungen (der Takt überspringt es mit Warnung). Taucht ein
//! Schlüssel ein zweites Mal auf, bleibt der erste (gezählt als `doppelt`):
//! zwei Fassungen zum selben Stand kann der Import nicht schreiben.
//!
//! Eingespielt wird mit `quellwerk-admin import saetze` ([`crate::saetze`]).

use std::collections::HashSet;
use std::fs::File;
use std::io::{BufReader, BufWriter, Read, Write};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use serde_json::json;
use time::format_description::well_known::Rfc3339;

use crate::tar::TarLeser;

pub type Fehler = Box<dyn std::error::Error + Send + Sync>;

/// Werkzeugname in Importmarke und Herkunft.
pub const WERKZEUG: &str = "redhat_archiv";
/// Standard: höchstens so viele Sätze je Teil.
pub const SAETZE_JE_TEIL: usize = 5000;
/// Ein Teil wird außerdem nach etwa so vielen unkomprimierten Bytes
/// geschlossen (Speicher beim Import: ein Teil zur Zeit).
pub const BYTES_JE_TEIL: u64 = 32 * 1024 * 1024;
/// Größtes Einzeldokument (gemessen bis gut 40 MB).
pub const MAX_DOKUMENT: u64 = 512 * 1024 * 1024;
/// Höchstens so viele Beispiele je Zähler.
pub const MAX_BEISPIELE: usize = 20;
/// Name der Zusammenfassung im Zielordner.
pub const STAND_DATEI: &str = "stand.json";
/// zstd-Stufe der Teil-Dateien.
const ZSTD_STUFE: i32 = 9;

/// Welches Verzeichnis das Archiv enthält.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verzeichnis {
    /// `/vex/`, Quelle `rhel_vex`.
    Vex,
    /// `/advisories/`, Quelle `rhel_csaf`.
    Advisories,
}

impl Verzeichnis {
    pub fn aus_text(t: &str) -> Option<Self> {
        match t {
            "vex" => Some(Self::Vex),
            "advisories" => Some(Self::Advisories),
            _ => None,
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Self::Vex => "vex",
            Self::Advisories => "advisories",
        }
    }

    /// Quelle, wie in `deploy/quellwerk.toml`.
    pub fn quelle(self) -> &'static str {
        match self {
            Self::Vex => "rhel_vex",
            Self::Advisories => "rhel_csaf",
        }
    }

    /// Passt ein (gültiger) Pfad zu diesem Verzeichnis?
    fn passt(self, pfad: &str) -> bool {
        let datei = pfad.rsplit('/').next().unwrap_or(pfad);
        match self {
            Self::Vex => datei.starts_with("cve-"),
            Self::Advisories => datei.starts_with("rh"),
        }
    }

    fn zerlegen(self, bytes: &[u8]) -> parser::Ergebnis<parser::Zerlegung> {
        match self {
            Self::Vex => parser::redhat_csaf::vex_zerlegen(bytes),
            Self::Advisories => parser::redhat_csaf::advisory_zerlegen(bytes),
        }
    }
}

/// Eine Teil-Datei.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TeilInfo {
    pub datei: String,
    pub saetze: u64,
    /// Unkomprimierte Größe.
    pub bytes: u64,
}

/// Zähler mit ersten Beispielen.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Zaehler {
    pub anzahl: u64,
    #[serde(default)]
    pub beispiele: Vec<String>,
}

impl Zaehler {
    fn zaehlen(&mut self, beispiel: impl FnOnce() -> String) {
        self.anzahl += 1;
        if self.beispiele.len() < MAX_BEISPIELE {
            self.beispiele.push(beispiel());
        }
    }
}

/// Inhalt von `stand.json`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Stand {
    /// Werkzeug der Importmarke.
    pub werkzeug: String,
    /// Dateiname des Archivs (ohne Verzeichnis).
    pub archiv: String,
    /// Datum aus dem Archivnamen (`JJJJ-MM-TT`), Stand des Imports.
    pub archivdatum: Option<String>,
    pub verzeichnis: String,
    pub quelle: String,
    /// Dateien im Archiv (normale Dateien).
    pub dateien: u64,
    /// Dem Parser übergebene Dokumente.
    pub dokumente: u64,
    /// Geschriebene Sätze.
    pub saetze: u64,
    pub teile: Vec<TeilInfo>,
    /// Nicht übergeben: kein `.json`, ungültiger oder fremder Pfad.
    pub uebersprungen: Zaehler,
    /// Nicht zerlegbare Dokumente.
    pub parserfehler: Zaehler,
    /// Warnungen des Parsers (Dokumente zerlegt, Einträge ausgelassen).
    pub warnungen: Zaehler,
    /// Zerlegte Dokumente ohne Satz.
    pub ohne_satz: Zaehler,
    /// Schlüssel ein weiteres Mal gesehen (erster bleibt).
    pub doppelt: Zaehler,
    /// Größtes Dokument in Bytes.
    pub groesstes_dokument: u64,
}

/// Datum `JJJJ-MM-TT` aus `csaf_<verzeichnis>_JJJJ-MM-TT.tar.zst`.
pub fn archivdatum(name: &str) -> Option<String> {
    let stamm = name.strip_suffix(".tar.zst").unwrap_or(name);
    let datum = stamm.rsplit('_').next()?;
    let format = time::macros::format_description!("[year]-[month]-[day]");
    time::Date::parse(datum, &format).ok()?;
    Some(datum.to_owned())
}

/// Schreibt Teil-Dateien nacheinander.
struct Teile {
    ziel: PathBuf,
    max_saetze: usize,
    max_bytes: u64,
    offen: Option<(
        zstd::stream::write::Encoder<'static, BufWriter<File>>,
        TeilInfo,
    )>,
    fertig: Vec<TeilInfo>,
}

impl Teile {
    fn schreiben(&mut self, zeile: &[u8]) -> Result<(), Fehler> {
        if self.offen.is_none() {
            let datei = format!("teil-{:05}.jsonl.zst", self.fertig.len() + 1);
            let pfad = self.ziel.join(&datei);
            let f = File::create(&pfad).map_err(|e| format!("{}: {e}", pfad.display()))?;
            let enc = zstd::stream::write::Encoder::new(BufWriter::new(f), ZSTD_STUFE)?;
            self.offen = Some((
                enc,
                TeilInfo {
                    datei,
                    ..Default::default()
                },
            ));
        }
        let (enc, info) = self.offen.as_mut().expect("eben geöffnet");
        enc.write_all(zeile)?;
        enc.write_all(b"\n")?;
        info.saetze += 1;
        info.bytes += zeile.len() as u64 + 1;
        if info.saetze as usize >= self.max_saetze || info.bytes >= self.max_bytes {
            self.schliessen()?;
        }
        Ok(())
    }

    fn schliessen(&mut self) -> Result<(), Fehler> {
        if let Some((enc, info)) = self.offen.take() {
            let mut w = enc.finish()?;
            w.flush()?;
            w.into_inner().map_err(|e| e.into_error())?.sync_all()?;
            self.fertig.push(info);
        }
        Ok(())
    }
}

/// Zerlegt ein Archiv aus einer Datei (`.tar.zst`).
pub fn archiv_zerlegen(
    archiv: &Path,
    verzeichnis: Verzeichnis,
    ziel: &Path,
    saetze_je_teil: usize,
) -> Result<Stand, Fehler> {
    let name = archiv
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .ok_or("--archiv ohne Dateinamen")?;
    let f = File::open(archiv).map_err(|e| format!("{}: {e}", archiv.display()))?;
    let mut dec = zstd::stream::read::Decoder::new(BufReader::with_capacity(1 << 20, f))?;
    // Archive mit großem Fenster (zstd --long) lesbar halten.
    dec.window_log_max(31)?;
    zerlegen(dec, &name, verzeichnis, ziel, saetze_je_teil, BYTES_JE_TEIL)
}

/// Zerlegt ein entpacktes tar aus `quelle`; `archivname` nur für `stand.json`.
pub fn zerlegen<R: Read>(
    quelle: R,
    archivname: &str,
    verzeichnis: Verzeichnis,
    ziel: &Path,
    saetze_je_teil: usize,
    bytes_je_teil: u64,
) -> Result<Stand, Fehler> {
    if saetze_je_teil == 0 {
        return Err("--saetze-je-teil muss größer als 0 sein".into());
    }
    std::fs::create_dir_all(ziel).map_err(|e| format!("{}: {e}", ziel.display()))?;
    if std::fs::read_dir(ziel)?.next().is_some() {
        return Err(format!("--ziel ist nicht leer: {}", ziel.display()).into());
    }
    let mut stand = Stand {
        werkzeug: WERKZEUG.into(),
        archiv: archivname.into(),
        archivdatum: archivdatum(archivname),
        verzeichnis: verzeichnis.name().into(),
        quelle: verzeichnis.quelle().into(),
        ..Default::default()
    };
    let mut teile = Teile {
        ziel: ziel.to_owned(),
        max_saetze: saetze_je_teil,
        max_bytes: bytes_je_teil,
        offen: None,
        fertig: Vec::new(),
    };
    let mut gesehen: HashSet<String> = HashSet::new();
    let mut tar = TarLeser::neu(quelle);
    while let Some(e) = tar.naechster()? {
        stand.dateien += 1;
        let pfad = e.name;
        if !pfad.ends_with(".json")
            || !parser::redhat_csaf::pfad_gueltig(&pfad)
            || !verzeichnis.passt(&pfad)
        {
            stand.uebersprungen.zaehlen(|| pfad.clone());
            continue;
        }
        let bytes = tar.lesen(MAX_DOKUMENT)?;
        stand.dokumente += 1;
        stand.groesstes_dokument = stand.groesstes_dokument.max(bytes.len() as u64);
        let z = match verzeichnis.zerlegen(&bytes) {
            Ok(z) => z,
            Err(f) => {
                stand.parserfehler.zaehlen(|| format!("{pfad}: {f}"));
                continue;
            }
        };
        drop(bytes);
        for w in z.warnungen {
            stand.warnungen.zaehlen(|| format!("{pfad}: {w}"));
        }
        if z.saetze.is_empty() {
            stand.ohne_satz.zaehlen(|| pfad.clone());
        }
        for s in z.saetze {
            if !gesehen.insert(s.schluessel.clone()) {
                stand
                    .doppelt
                    .zaehlen(|| format!("{} (wieder in {pfad})", s.schluessel));
                continue;
            }
            let quellzeit = s.quellzeit.map(|t| t.format(&Rfc3339)).transpose()?;
            let zeile = serde_json::to_vec(&json!({
                "schluessel": s.schluessel,
                "quellzeit": quellzeit,
                "inhalt": s.inhalt,
            }))?;
            teile.schreiben(&zeile)?;
            stand.saetze += 1;
        }
    }
    teile.schliessen()?;
    stand.teile = teile.fertig;
    let pfad = ziel.join(STAND_DATEI);
    let tmp = ziel.join(format!("{STAND_DATEI}.tmp"));
    std::fs::write(&tmp, serde_json::to_vec_pretty(&stand)?)?;
    std::fs::rename(&tmp, &pfad)?;
    Ok(stand)
}

/// Kurzer Bericht (Zähler, keine Inhalte).
pub fn ausgabe(s: &Stand) -> String {
    let mut t = format!(
        "{} ({}, Quelle {}, Archivdatum {}): {} Dateien, {} Dokumente, {} Sätze in {} Teilen\n\
         übersprungen {}, Parserfehler {}, Warnungen {}, ohne Satz {}, doppelt {}, größtes Dokument {} Bytes\n",
        s.archiv,
        s.verzeichnis,
        s.quelle,
        s.archivdatum.as_deref().unwrap_or("unbekannt"),
        s.dateien,
        s.dokumente,
        s.saetze,
        s.teile.len(),
        s.uebersprungen.anzahl,
        s.parserfehler.anzahl,
        s.warnungen.anzahl,
        s.ohne_satz.anzahl,
        s.doppelt.anzahl,
        s.groesstes_dokument,
    );
    for (name, z) in [
        ("Parserfehler", &s.parserfehler),
        ("doppelt", &s.doppelt),
        ("übersprungen", &s.uebersprungen),
    ] {
        for b in z.beispiele.iter().take(5) {
            t.push_str(&format!("  {name}: {b}\n"));
        }
    }
    t
}

#[cfg(test)]
mod tests {
    use super::*;
    use parser::tar::testhilfe::{abschluss, eintrag};

    pub(crate) const VEX: &[u8] = include_bytes!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../parser/tests/fixtures/redhat_vex.json"
    ));
    pub(crate) const ADVISORY: &[u8] = include_bytes!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../parser/tests/fixtures/redhat_advisory.json"
    ));

    fn ziel() -> PathBuf {
        let p = std::env::temp_dir().join(format!(
            "qw_archiv_{}_{}",
            std::process::id(),
            time::OffsetDateTime::now_utc().unix_timestamp_nanos()
        ));
        let _ = std::fs::remove_dir_all(&p);
        p
    }

    fn zeilen(datei: &Path) -> Vec<serde_json::Value> {
        let roh = zstd::stream::decode_all(File::open(datei).unwrap()).unwrap();
        roh.split(|b| *b == b'\n')
            .filter(|z| !z.is_empty())
            .map(|z| serde_json::from_slice(z).unwrap())
            .collect()
    }

    #[test]
    fn archivdatum_aus_namen() {
        assert_eq!(
            archivdatum("csaf_vex_2026-12-13.tar.zst").as_deref(),
            Some("2026-12-13")
        );
        assert_eq!(
            archivdatum("csaf_advisories_2026-12-13.tar.zst").as_deref(),
            Some("2026-12-13")
        );
        assert_eq!(archivdatum("archiv.tar.zst"), None);
        assert_eq!(archivdatum("csaf_vex_2026-13-01.tar.zst"), None);
    }

    #[test]
    fn vex_archiv_zaehlt_und_teilt() {
        let mut tar = Vec::new();
        eintrag(&mut tar, "2026/", b'5', b"");
        eintrag(&mut tar, "2026/cve-2026-33818.json", b'0', VEX);
        // Gleiche CVE in einer zweiten Datei: doppelt, erster bleibt.
        eintrag(&mut tar, "2026/cve-2026-99999.json", b'0', VEX);
        eintrag(&mut tar, "2026/cve-2026-00001.json", b'0', b"{kaputt");
        eintrag(&mut tar, "2026/rhsa-2026_1.json", b'0', ADVISORY);
        eintrag(&mut tar, "index.txt", b'0', b"x");
        eintrag(&mut tar, "2026/cve-2026-x.json", b'0', VEX);
        abschluss(&mut tar);
        let z = ziel();
        let s = zerlegen(
            tar.as_slice(),
            "csaf_vex_2026-12-13.tar.zst",
            Verzeichnis::Vex,
            &z,
            1,
            BYTES_JE_TEIL,
        )
        .unwrap();
        assert_eq!(s.dateien, 6);
        assert_eq!(s.dokumente, 3);
        assert_eq!(s.saetze, 1);
        assert_eq!(s.parserfehler.anzahl, 1);
        assert_eq!(s.doppelt.anzahl, 1);
        assert_eq!(s.uebersprungen.anzahl, 3, "{:?}", s.uebersprungen);
        assert_eq!(s.archivdatum.as_deref(), Some("2026-12-13"));
        assert_eq!(s.quelle, "rhel_vex");
        assert_eq!(s.teile.len(), 1);
        let gelesen: Stand =
            serde_json::from_slice(&std::fs::read(z.join(STAND_DATEI)).unwrap()).unwrap();
        assert_eq!(gelesen, s);
        // Nicht leeres Ziel wird abgelehnt.
        assert!(zerlegen(tar.as_slice(), "x", Verzeichnis::Vex, &z, 1, BYTES_JE_TEIL).is_err());
        std::fs::remove_dir_all(&z).unwrap();
    }

    #[test]
    fn teile_nach_zahl_und_bytes() {
        // Drei verschiedene Advisories (IDs im Inhalt geändert).
        let mut tar = Vec::new();
        for n in 1..=3 {
            let doc = String::from_utf8(ADVISORY.to_vec())
                .unwrap()
                .replace("RHSA-2026:99698", &format!("RHSA-2026:{n}"));
            eintrag(
                &mut tar,
                &format!("2026/rhsa-2026_{n}.json"),
                b'0',
                doc.as_bytes(),
            );
        }
        abschluss(&mut tar);
        let z = ziel();
        let s = zerlegen(
            tar.as_slice(),
            "a",
            Verzeichnis::Advisories,
            &z,
            2,
            u64::MAX,
        )
        .unwrap();
        assert_eq!(s.saetze, 3);
        assert_eq!(s.teile.iter().map(|t| t.saetze).collect::<Vec<_>>(), [2, 1]);
        assert_eq!(zeilen(&z.join("teil-00001.jsonl.zst")).len(), 2);
        assert_eq!(zeilen(&z.join("teil-00002.jsonl.zst")).len(), 1);
        std::fs::remove_dir_all(&z).unwrap();
        // Byte-Grenze 1: jeder Satz ein eigener Teil.
        let s = zerlegen(tar.as_slice(), "a", Verzeichnis::Advisories, &z, 100, 1).unwrap();
        assert_eq!(s.teile.len(), 3);
        assert_eq!(s.archivdatum, None);
        std::fs::remove_dir_all(&z).unwrap();
    }

    /// Satzgleichheit mit dem Takt: dieselbe Lieferung durch den Abrufer
    /// (`RedHatCsaf::zerlegen`, wie `kern::ablage` sie speichert) ergibt genau
    /// die Zeilen der Teil-Datei (Schlüssel, Quellzeit, Inhalt).
    #[test]
    fn saetze_gleich_dem_takt() {
        use abrufer::Abrufer;
        use abrufer::http::{Http, HttpKonfig};
        use abrufer::quellen::redhat_csaf::{RedHatCsaf, Verzeichnis as AV};
        for (v, av, doc, pfad) in [
            (Verzeichnis::Vex, AV::Vex, VEX, "2026/cve-2026-33818.json"),
            (
                Verzeichnis::Advisories,
                AV::Advisories,
                ADVISORY,
                "2026/rhsa-2026_99698.json",
            ),
        ] {
            let abrufer = RedHatCsaf::neu(
                v.quelle(),
                "redhat",
                abrufer::quellen::redhat_csaf::URL,
                av,
                std::sync::Arc::new(abrufer::Systemuhr),
                Http::neu(&HttpKonfig::default()).unwrap(),
            );
            let takt = abrufer
                .zerlegen(&abrufer::Lieferung {
                    url: format!("{}/{}/{pfad}", abrufer::quellen::redhat_csaf::URL, v.name()),
                    parametersatz: json!({"art": "geaendert"}),
                    inhalt: doc.to_vec(),
                })
                .unwrap();
            assert!(!takt.is_empty());
            let mut tar = Vec::new();
            eintrag(&mut tar, pfad, b'0', doc);
            abschluss(&mut tar);
            let z = ziel();
            zerlegen(tar.as_slice(), "x", v, &z, 10, BYTES_JE_TEIL).unwrap();
            let zeilen = zeilen(&z.join("teil-00001.jsonl.zst"));
            assert_eq!(zeilen.len(), takt.len());
            for (zeile, d) in zeilen.iter().zip(&takt) {
                assert_eq!(zeile["schluessel"], d.schluessel);
                let qz = zeile["quellzeit"]
                    .as_str()
                    .map(|t| time::OffsetDateTime::parse(t, &Rfc3339).unwrap());
                assert_eq!(qz, d.quellzeit);
                assert!(d.quellzeit.is_some());
                assert_eq!(zeile["inhalt"], d.inhalt);
            }
            std::fs::remove_dir_all(&z).unwrap();
        }
    }
}
