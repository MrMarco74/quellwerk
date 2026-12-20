//! abuse.ch: ThreatFox (IOCs), URLhaus (bösartige URLs), MalwareBazaar
//! (Metadaten zu Malware-Proben) und Feodo Tracker (Botnet-C2-Adressen).
//!
//! ThreatFox, URLhaus und MalwareBazaar liefern ihre Exporte als CSV (die
//! letzten Tage als `recent.csv`, den Bestand als ZIP mit einer CSV). Der Kopf
//! steht je nach Datei als Kommentarzeile (`# "first_seen_utc","ioc_id",…`)
//! oder als erste Zeile ohne `#`; fehlt er, gilt die dokumentierte
//! Spaltenfolge ([`Plattform::spalten`]). Felder sind in `"` gefasst, `""`
//! steht für ein Anführungszeichen.
//!
//! Ein Satz je Eintrag, die Spaltennamen der Quelle bleiben (schema-treu);
//! leere Werte, `None` und `n/a` werden `null`. Dazu kommen Listen statt
//! Kommatexten (`tags`, `malware_alias`), Zahlen (`confidence_level`,
//! `vtpercent`), `cves` (CVE-Kennungen aus den Tags, für die CVE-Verweise)
//! und `link` (Seite des Eintrags bei abuse.ch).
//!
//! - ThreatFox: Schlüssel `ioc_id`, Quellzeit `first_seen_utc`.
//! - URLhaus: Schlüssel `id`, Quellzeit `dateadded`.
//! - MalwareBazaar: Schlüssel `sha256_hash` (klein), Quellzeit
//!   `first_seen_utc`; nur Metadaten, die Proben selbst holt quellwerk nie.
//!   Der CSV-Export hat keine Tags (nur `signature`), daher keine `cves`.
//! - Feodo Tracker: JSON-Liste (`ipblocklist.json`) oder CSV
//!   (`ipblocklist_aggressive.csv`), Schlüssel `ip_address:port`, Quellzeit
//!   `first_seen`; die CSV-Spalten werden auf die JSON-Namen abgebildet.
//!
//! [`auszug`] liest einen großen Export zeilenweise (aus dem ZIP gestreamt)
//! und behält nur Einträge eines Zeitfensters; so bleibt der Speicherbedarf
//! beim Erstbestand begrenzt.

use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Cursor, Read};

use serde_json::{Map, Value};
use time::Date;

use crate::{Ergebnis, ParseFehler, Satz, Zerlegung, cves_im_text, format, json, zeit};

/// Obergrenze entpackter Daten eines Exports (Schutz vor ZIP-Bomben). Der
/// Export wird gestreamt; die Grenze schützt vor endlosem Entpacken, nicht
/// den Speicher.
pub const MAX_ENTPACKT: u64 = 8 * 1024 * 1024 * 1024;
/// Längste Rohzeile (die Zeilen der Exporte sind wenige KiB lang).
pub const ZEILE_MAX: u64 = 1024 * 1024;
/// Größter Datensatz über mehrere Zeilen (Feld mit Zeilenumbruch) und
/// höchstens so viele Fortsetzungszeilen; darüber ist ein `"` nicht
/// geschlossen, und die Datei gilt als kaputt.
pub const DATENSATZ_MAX: usize = 1024 * 1024;
pub const FORTSETZUNGEN_MAX: usize = 1000;

/// Die Plattformen mit CSV-Export.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Plattform {
    ThreatFox,
    UrlHaus,
    MalwareBazaar,
}

impl Plattform {
    pub fn name(self) -> &'static str {
        match self {
            Self::ThreatFox => "ThreatFox",
            Self::UrlHaus => "URLhaus",
            Self::MalwareBazaar => "MalwareBazaar",
        }
    }

    /// Dokumentierte Spaltenfolge (gilt, wenn die Datei keinen Kopf hat).
    pub fn spalten(self) -> &'static [&'static str] {
        match self {
            Self::ThreatFox => &[
                "first_seen_utc",
                "ioc_id",
                "ioc_value",
                "ioc_type",
                "threat_type",
                "fk_malware",
                "malware_alias",
                "malware_printable",
                "last_seen_utc",
                "confidence_level",
                "reference",
                "tags",
                "anonymous",
                "reporter",
            ],
            Self::UrlHaus => &[
                "id",
                "dateadded",
                "url",
                "url_status",
                "last_online",
                "threat",
                "tags",
                "urlhaus_link",
                "reporter",
            ],
            Self::MalwareBazaar => &[
                "first_seen_utc",
                "sha256_hash",
                "md5_hash",
                "sha1_hash",
                "reporter",
                "file_name",
                "file_type_guess",
                "mime_type",
                "signature",
                "clamav",
                "vtpercent",
                "imphash",
                "ssdeep",
                "tlsh",
            ],
        }
    }

    /// Spalte mit dem Schlüssel.
    pub fn schluesselspalte(self) -> &'static str {
        match self {
            Self::ThreatFox => "ioc_id",
            Self::UrlHaus => "id",
            Self::MalwareBazaar => "sha256_hash",
        }
    }

    /// Spalte mit dem Zeitpunkt der Aufnahme (Quellzeit, Zeitfenster).
    pub fn zeitspalte(self) -> &'static str {
        match self {
            Self::ThreatFox | Self::MalwareBazaar => "first_seen_utc",
            Self::UrlHaus => "dateadded",
        }
    }
}

// --------------------------------------------------------------------- CSV

/// Felder einer CSV-Zeile (RFC 4180: `"` fasst ein, `""` ist ein `"`).
pub(crate) fn csv_felder(zeile: &str) -> Vec<String> {
    let mut felder = Vec::new();
    let mut feld = String::new();
    let mut in_anf = false;
    let mut zeichen = zeile.chars().peekable();
    while let Some(c) = zeichen.next() {
        match (c, in_anf) {
            ('"', true) if zeichen.peek() == Some(&'"') => {
                feld.push('"');
                zeichen.next();
            }
            ('"', true) => in_anf = false,
            ('"', false) => in_anf = true,
            (',', false) => felder.push(std::mem::take(&mut feld)),
            ('\r', false) => {}
            (c, _) => feld.push(c),
        }
    }
    felder.push(feld);
    felder.into_iter().map(|f| f.trim().to_owned()).collect()
}

/// Ungerade Zahl von `"`: der Datensatz geht in der nächsten Zeile weiter.
fn offen(text: &str) -> bool {
    text.bytes().filter(|&b| b == b'"').count() % 2 == 1
}

/// Ist diese Zeile (ohne `#`) der Spaltenkopf? Ja, wenn sie die
/// Schlüsselspalte als Feld nennt.
fn kopf_aus(zeile: &str, schluesselspalte: &str) -> Option<Vec<String>> {
    let felder = csv_felder(zeile.trim_start_matches('#').trim());
    felder
        .iter()
        .any(|f| f == schluesselspalte)
        .then_some(felder)
}

/// Zeilenweises Lesen einer abuse.ch-CSV: Kommentare, Kopf, Datensätze.
struct CsvLeser<R> {
    leser: R,
    schluesselspalte: &'static str,
    kopf: Option<Vec<String>>,
    gelesen: u64,
    grenze: u64,
}

enum Zeile {
    Kommentar(String),
    Kopf(String),
    Daten(String),
}

impl<R: BufRead> CsvLeser<R> {
    fn neu(leser: R, schluesselspalte: &'static str, grenze: u64) -> Self {
        Self {
            leser,
            schluesselspalte,
            kopf: None,
            gelesen: 0,
            grenze,
        }
    }

    fn rohzeile(&mut self) -> Ergebnis<Option<String>> {
        let mut puffer = Vec::new();
        let n = (&mut self.leser)
            .take(ZEILE_MAX + 1)
            .read_until(b'\n', &mut puffer)
            .map_err(|e| format(format!("Lesen: {e}")))?;
        if n == 0 {
            return Ok(None);
        }
        if n as u64 > ZEILE_MAX {
            return Err(format(format!("Zeile länger als {ZEILE_MAX} Bytes")));
        }
        self.gelesen += n as u64;
        if self.gelesen > self.grenze {
            return Err(ParseFehler::Zip("entpackt größer als erlaubt".into()));
        }
        while puffer.last().is_some_and(|b| *b == b'\n' || *b == b'\r') {
            puffer.pop();
        }
        Ok(Some(String::from_utf8_lossy(&puffer).into_owned()))
    }

    fn naechste(&mut self) -> Ergebnis<Option<Zeile>> {
        loop {
            let Some(mut zeile) = self.rohzeile()? else {
                return Ok(None);
            };
            if zeile.trim().is_empty() {
                continue;
            }
            if zeile.starts_with('#') {
                if self.kopf.is_none()
                    && let Some(k) = kopf_aus(&zeile, self.schluesselspalte)
                {
                    self.kopf = Some(k);
                    return Ok(Some(Zeile::Kopf(zeile)));
                }
                return Ok(Some(Zeile::Kommentar(zeile)));
            }
            if self.kopf.is_none()
                && let Some(k) = kopf_aus(&zeile, self.schluesselspalte)
            {
                self.kopf = Some(k);
                return Ok(Some(Zeile::Kopf(zeile)));
            }
            // Ein Feld mit Zeilenumbruch: bis zum schließenden `"` sammeln.
            // Die Parität wird je neuer Zeile fortgeschrieben (nicht über den
            // ganzen Satz neu gezählt).
            let mut ungerade = offen(&zeile);
            let mut fortsetzungen = 0;
            while ungerade {
                let Some(weiter) = self.rohzeile()? else {
                    break;
                };
                fortsetzungen += 1;
                if fortsetzungen > FORTSETZUNGEN_MAX || zeile.len() + weiter.len() > DATENSATZ_MAX {
                    return Err(format(format!(
                        "Feld nicht geschlossen: mehr als {FORTSETZUNGEN_MAX} Zeilen \
                         oder {DATENSATZ_MAX} Bytes in einem Datensatz"
                    )));
                }
                ungerade ^= offen(&weiter);
                zeile.push('\n');
                zeile.push_str(&weiter);
            }
            return Ok(Some(Zeile::Daten(zeile)));
        }
    }
}

/// Prüft, dass der Inhalt wie eine CSV aussieht (kein HTML, kein JSON-Fehler).
fn csv_pruefen(text: &[u8], wo: &str) -> Ergebnis<()> {
    let anfang = text.iter().find(|b| !b.is_ascii_whitespace());
    match anfang {
        None => Err(format(format!("{wo}: leere Datei"))),
        Some(b'<') | Some(b'{') | Some(b'[') => Err(format(format!(
            "{wo}: keine CSV (HTML oder JSON statt Export)"
        ))),
        Some(_) => Ok(()),
    }
}

/// Spaltenindex zu einem Namen.
fn index(kopf: &[String], name: &str) -> Option<usize> {
    kopf.iter().position(|k| k == name)
}

// ------------------------------------------------------------------ Auszug

/// Ergebnis von [`auszug`]: eine CSV mit Kommentaren, Kopf und den Zeilen im
/// Zeitfenster.
#[derive(Debug, Clone, PartialEq)]
pub struct Auszug {
    pub inhalt: Vec<u8>,
    /// Zeilen im Fenster (alle übernommen).
    pub im_fenster: usize,
    /// Zeilen der ganzen Datei.
    pub gesamt: usize,
}

/// Liest einen Export zeilenweise und behält nur Einträge, deren Zeitspalte
/// (Datum `JJJJ-MM-TT`) in `[ab, bis)` liegt. Mehr als `max` Einträge im
/// Fenster sind ein Fehler; er nennt die Einträge je Monat, damit sich ein
/// passendes Fenster wählen lässt. Zeilen ohne lesbares Datum zählen nur ins
/// Fenster, wenn keine Grenze gesetzt ist.
pub fn auszug(
    plattform: Plattform,
    leser: impl BufRead,
    ab: Option<Date>,
    bis: Option<Date>,
    max: usize,
) -> Ergebnis<Auszug> {
    let wo = plattform.name();
    let mut csv = CsvLeser::neu(leser, plattform.schluesselspalte(), MAX_ENTPACKT);
    let mut inhalt = Vec::new();
    let mut im_fenster = 0usize;
    let mut gesamt = 0usize;
    let mut je_monat: BTreeMap<String, usize> = BTreeMap::new();
    let mut zeitindex: Option<usize> = None;
    let ab_text = ab.map(|d| d.to_string());
    let bis_text = bis.map(|d| d.to_string());
    while let Some(zeile) = csv.naechste()? {
        let daten = match zeile {
            Zeile::Kommentar(z) | Zeile::Kopf(z) => {
                if im_fenster == 0 && gesamt == 0 {
                    inhalt.extend_from_slice(z.as_bytes());
                    inhalt.push(b'\n');
                }
                continue;
            }
            Zeile::Daten(z) => z,
        };
        if zeitindex.is_none() {
            let kopf: Vec<String> = match &csv.kopf {
                Some(k) => k.clone(),
                None => plattform
                    .spalten()
                    .iter()
                    .map(|s| (*s).to_owned())
                    .collect(),
            };
            zeitindex = Some(index(&kopf, plattform.zeitspalte()).ok_or_else(|| {
                format(format!(
                    "{wo}: Kopf ohne Spalte '{}'",
                    plattform.zeitspalte()
                ))
            })?);
        }
        gesamt += 1;
        let felder = csv_felder(&daten);
        let tag: String = felder
            .get(zeitindex.unwrap_or(0))
            .map(|f| f.chars().take(10).collect())
            .unwrap_or_default();
        let lesbar = zeit::datum(&tag).is_ok();
        if lesbar {
            *je_monat.entry(tag[..7].to_owned()).or_default() += 1;
        }
        let drin = if lesbar {
            ab_text.as_ref().is_none_or(|a| tag.as_str() >= a.as_str())
                && bis_text.as_ref().is_none_or(|b| tag.as_str() < b.as_str())
        } else {
            ab.is_none() && bis.is_none()
        };
        if !drin {
            continue;
        }
        im_fenster += 1;
        if im_fenster <= max {
            inhalt.extend_from_slice(daten.as_bytes());
            inhalt.push(b'\n');
        }
    }
    if gesamt == 0 && inhalt.is_empty() {
        return Err(format(format!("{wo}: leerer Export")));
    }
    if im_fenster > max {
        let monate: Vec<String> = je_monat.iter().map(|(m, n)| format!("{m}: {n}")).collect();
        return Err(format(format!(
            "{wo}: {im_fenster} Einträge im Zeitfenster, höchstens {max} erlaubt; \
             ab/bis enger wählen. Einträge je Monat: {}",
            monate.join(", ")
        )));
    }
    Ok(Auszug {
        inhalt,
        im_fenster,
        gesamt,
    })
}

/// [`auszug`] aus einem ZIP-Export (erste `.csv` im Archiv, gestreamt) oder,
/// wenn `bytes` kein ZIP ist, aus der CSV selbst.
pub fn auszug_aus_export(
    plattform: Plattform,
    bytes: &[u8],
    ab: Option<Date>,
    bis: Option<Date>,
    max: usize,
) -> Ergebnis<Auszug> {
    if !bytes.starts_with(b"PK") {
        csv_pruefen(bytes, plattform.name())?;
        return auszug(plattform, Cursor::new(bytes), ab, bis, max);
    }
    let mut archiv =
        zip::ZipArchive::new(Cursor::new(bytes)).map_err(|e| ParseFehler::Zip(e.to_string()))?;
    let mut gefunden = None;
    for i in 0..archiv.len() {
        let datei = archiv
            .by_index(i)
            .map_err(|e| ParseFehler::Zip(e.to_string()))?;
        let name = datei.name().map_err(|e| ParseFehler::Zip(e.to_string()))?;
        if datei.is_file() && (name.ends_with(".csv") || name.ends_with(".txt")) {
            gefunden = Some(i);
            break;
        }
    }
    let i = gefunden.ok_or_else(|| ParseFehler::Zip("keine CSV im Archiv".into()))?;
    let datei = archiv
        .by_index(i)
        .map_err(|e| ParseFehler::Zip(e.to_string()))?;
    let leser = BufReader::with_capacity(1 << 20, datei.take(MAX_ENTPACKT + 1));
    auszug(plattform, leser, ab, bis, max)
}

// --------------------------------------------------------------- Zerlegen

/// Wert einer Zelle: leer, `None` und `n/a` werden `null`.
fn zelle(text: &str) -> Value {
    match text.trim() {
        "" | "None" | "none" | "n/a" | "N/A" | "null" => Value::Null,
        t => Value::from(t),
    }
}

/// Kommaliste als JSON-Liste (leere Einträge fallen weg).
fn liste(text: &str) -> Value {
    if zelle(text).is_null() {
        return Value::Array(Vec::new());
    }
    Value::Array(
        text.split(',')
            .map(str::trim)
            .filter(|t| !t.is_empty())
            .map(Value::from)
            .collect(),
    )
}

fn zahl(text: &str) -> Value {
    let t = text.trim();
    t.parse::<i64>()
        .map(Value::from)
        .or_else(|_| t.parse::<f64>().map(Value::from))
        .unwrap_or_else(|_| zelle(t))
}

/// CVE-Kennungen in Tags (auch klein geschrieben, `cve-2024-1234`).
fn cves_aus(tags: &Value) -> Value {
    let text: Vec<String> = tags
        .as_array()
        .map(|a| {
            a.iter()
                .filter_map(Value::as_str)
                .map(|t| t.to_ascii_uppercase().replace('_', "-"))
                .collect()
        })
        .unwrap_or_default();
    Value::Array(
        cves_im_text(&text.join(" "))
            .into_iter()
            .map(Value::from)
            .collect(),
    )
}

/// Zerlegt eine CSV von ThreatFox, URLhaus oder MalwareBazaar. Zeilen ohne
/// Schlüssel oder mit unlesbarer Zeit werden mit Warnung übersprungen; eine
/// Datei nur mit Kommentaren und Kopf ist gültig und leer.
pub fn zerlegen(plattform: Plattform, bytes: &[u8]) -> Ergebnis<Zerlegung> {
    let wo = plattform.name();
    csv_pruefen(bytes, wo)?;
    let mut csv = CsvLeser::neu(Cursor::new(bytes), plattform.schluesselspalte(), u64::MAX);
    let mut z = Zerlegung::default();
    let mut uebersprungen = 0usize;
    let mut kommentare = 0usize;
    let mut doppelt: BTreeMap<String, usize> = BTreeMap::new();
    while let Some(zeile) = csv.naechste()? {
        let daten = match zeile {
            Zeile::Kommentar(_) | Zeile::Kopf(_) => {
                kommentare += 1;
                continue;
            }
            Zeile::Daten(d) => d,
        };
        let kopf: Vec<String> = match &csv.kopf {
            Some(k) => k.clone(),
            None => plattform
                .spalten()
                .iter()
                .map(|s| (*s).to_owned())
                .collect(),
        };
        let felder = csv_felder(&daten);
        if felder.len() != kopf.len() {
            z.warnen(
                &mut uebersprungen,
                format!(
                    "{wo}: Zeile mit {} statt {} Feldern",
                    felder.len(),
                    kopf.len()
                ),
            );
            continue;
        }
        let zeilen: BTreeMap<&str, &str> = kopf
            .iter()
            .map(String::as_str)
            .zip(felder.iter().map(String::as_str))
            .collect();
        match satz(plattform, &zeilen) {
            Ok(s) => {
                if let Some(i) = doppelt.get(&s.schluessel) {
                    // Derselbe Eintrag zweimal in einer Datei: der spätere gilt.
                    z.saetze[*i] = s;
                } else {
                    doppelt.insert(s.schluessel.clone(), z.saetze.len());
                    z.saetze.push(s);
                }
            }
            Err(e) => z.warnen(&mut uebersprungen, format!("{wo}: {e}")),
        }
    }
    if z.saetze.is_empty() && kommentare == 0 {
        return Err(format(format!("{wo}: weder Kopf noch Einträge")));
    }
    if z.saetze.is_empty() && uebersprungen > 0 {
        return Err(format(format!(
            "{wo}: kein brauchbarer Eintrag ({uebersprungen} übersprungen)"
        )));
    }
    z.abschliessen(wo, uebersprungen);
    Ok(z)
}

fn satz(plattform: Plattform, zeile: &BTreeMap<&str, &str>) -> Ergebnis<Satz> {
    let feld = |n: &str| zeile.get(n).copied().unwrap_or_default();
    let schluessel = feld(plattform.schluesselspalte()).trim();
    if schluessel.is_empty() {
        return Err(format(format!(
            "Zeile ohne '{}'",
            plattform.schluesselspalte()
        )));
    }
    let schluessel = match plattform {
        Plattform::MalwareBazaar => {
            let s = schluessel.to_ascii_lowercase();
            if s.len() != 64 || !s.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Err(format(format!("kein SHA-256: '{schluessel}'")));
            }
            s
        }
        _ => schluessel.to_owned(),
    };
    let zeittext = feld(plattform.zeitspalte());
    let quellzeit = zeit::zeitpunkt(zeittext)?;
    let mut inhalt = Map::new();
    for (name, wert) in zeile {
        let v = match (*name, plattform) {
            ("tags", _) | ("malware_alias", _) => liste(wert),
            ("confidence_level", _) | ("vtpercent", _) => zahl(wert),
            ("ioc_id", _) | ("id", Plattform::UrlHaus) => zahl(wert),
            ("anonymous", _) => Value::Bool(wert.trim() == "1" || wert.trim() == "true"),
            ("sha256_hash", _) => Value::from(schluessel.as_str()),
            _ => zelle(wert),
        };
        inhalt.insert((*name).to_owned(), v);
    }
    let tags = inhalt.get("tags").cloned().unwrap_or(Value::Null);
    let link = match plattform {
        Plattform::ThreatFox => format!("https://threatfox.abuse.ch/ioc/{schluessel}/"),
        Plattform::UrlHaus => match inhalt.get("urlhaus_link").and_then(Value::as_str) {
            Some(l) => l.to_owned(),
            None => format!("https://urlhaus.abuse.ch/url/{schluessel}/"),
        },
        Plattform::MalwareBazaar => format!("https://bazaar.abuse.ch/sample/{schluessel}/"),
    };
    inhalt.insert("link".into(), Value::from(link));
    if plattform != Plattform::MalwareBazaar {
        inhalt.insert("cves".into(), cves_aus(&tags));
    }
    Ok(Satz {
        schluessel,
        quellzeit: Some(quellzeit),
        inhalt: Value::Object(inhalt),
    })
}

// ------------------------------------------------------------------ Feodo

/// Zerlegt die Feodo-Tracker-Liste: JSON (`ipblocklist.json`) oder CSV
/// (`ipblocklist.csv`, `ipblocklist_aggressive.csv`).
pub fn zerlegen_feodo(bytes: &[u8]) -> Ergebnis<Zerlegung> {
    let anfang = bytes.iter().find(|b| !b.is_ascii_whitespace());
    let eintraege: Vec<Value> = match anfang {
        Some(b'[') => match json(bytes)? {
            Value::Array(a) => a,
            _ => return Err(format("Feodo: JSON-Liste erwartet")),
        },
        Some(b'<') | Some(b'{') | None => {
            return Err(format("Feodo: weder JSON-Liste noch CSV"));
        }
        Some(_) => feodo_csv(bytes)?,
    };
    let mut z = Zerlegung::default();
    let mut uebersprungen = 0usize;
    let mut gesehen: BTreeMap<String, usize> = BTreeMap::new();
    for e in &eintraege {
        match feodo_satz(e) {
            Ok(s) => {
                if let Some(i) = gesehen.get(&s.schluessel) {
                    z.saetze[*i] = s;
                } else {
                    gesehen.insert(s.schluessel.clone(), z.saetze.len());
                    z.saetze.push(s);
                }
            }
            Err(f) => z.warnen(&mut uebersprungen, format!("Feodo: {f}")),
        }
    }
    if z.saetze.is_empty() && uebersprungen > 0 {
        return Err(format(format!(
            "Feodo: kein brauchbarer Eintrag ({uebersprungen} übersprungen)"
        )));
    }
    z.abschliessen("Feodo", uebersprungen);
    Ok(z)
}

/// CSV-Zeilen der Feodo-Liste als Objekte mit den JSON-Namen.
fn feodo_csv(bytes: &[u8]) -> Ergebnis<Vec<Value>> {
    let mut csv = CsvLeser::neu(Cursor::new(bytes), "dst_ip", u64::MAX);
    let mut aus = Vec::new();
    let mut kopf_da = false;
    while let Some(zeile) = csv.naechste()? {
        let daten = match zeile {
            Zeile::Kopf(_) => {
                kopf_da = true;
                continue;
            }
            Zeile::Kommentar(_) => continue,
            Zeile::Daten(d) => d,
        };
        let kopf = csv
            .kopf
            .clone()
            .ok_or_else(|| format("Feodo: CSV ohne Kopf"))?;
        let felder = csv_felder(&daten);
        let mut o = Map::new();
        for (k, w) in kopf.iter().zip(felder.iter()) {
            let name = match k.as_str() {
                "dst_ip" => "ip_address",
                "dst_port" => "port",
                "c2_status" => "status",
                "first_seen_utc" => "first_seen",
                andere => andere,
            };
            let v = if name == "port" { zahl(w) } else { zelle(w) };
            o.insert(name.to_owned(), v);
        }
        aus.push(Value::Object(o));
    }
    if !kopf_da {
        return Err(format("Feodo: CSV ohne Kopf"));
    }
    Ok(aus)
}

fn feodo_satz(e: &Value) -> Ergebnis<Satz> {
    let ip = e
        .get("ip_address")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| format("Eintrag ohne 'ip_address'"))?;
    let port = match e.get("port") {
        Some(Value::Number(n)) => n.to_string(),
        Some(Value::String(s)) if !s.is_empty() => s.clone(),
        _ => return Err(format(format!("{ip}: Eintrag ohne 'port'"))),
    };
    let quellzeit = match e.get("first_seen").and_then(Value::as_str) {
        Some(t) => Some(zeit::zeitpunkt(t)?),
        None => None,
    };
    let mut inhalt = e
        .as_object()
        .cloned()
        .ok_or_else(|| format("Eintrag ist kein Objekt"))?;
    inhalt.insert(
        "link".into(),
        Value::from(format!("https://feodotracker.abuse.ch/browse/host/{ip}/")),
    );
    Ok(Satz {
        schluessel: format!("{ip}:{port}"),
        quellzeit,
        inhalt: Value::Object(inhalt),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn csv_felder_mit_anfuehrungszeichen() {
        assert_eq!(
            csv_felder(r#""a","b,c","d ""e""",,f"#),
            ["a", "b,c", "d \"e\"", "", "f"]
        );
        assert_eq!(csv_felder("1,2\r"), ["1", "2"]);
    }

    #[test]
    fn kopf_als_kommentar_oder_erste_zeile() {
        assert!(kopf_aus(r#"# "first_seen_utc","ioc_id""#, "ioc_id").is_some());
        assert!(kopf_aus("id,dateadded,url", "id").is_some());
        assert!(kopf_aus("# Last updated: 2026", "ioc_id").is_none());
    }

    fn saetze(text: &[u8]) -> Ergebnis<Vec<String>> {
        let mut l = CsvLeser::neu(text, "id", u64::MAX);
        let mut v = Vec::new();
        while let Some(z) = l.naechste()? {
            if let Zeile::Daten(d) = z {
                v.push(d);
            }
        }
        Ok(v)
    }

    #[test]
    fn feld_mit_umbruch_paritaet_je_zeile() {
        // Zeile 2 öffnet, Zeile 3 hat zwei `"` (bleibt offen), Zeile 4 schließt.
        let t = b"id,x\n1,\"a\n\"\"b\"\"\nc\"\n2,y\n";
        assert_eq!(saetze(t).unwrap(), ["1,\"a\n\"\"b\"\"\nc\"", "2,y"]);
    }

    #[test]
    fn offenes_feld_und_lange_zeile_begrenzt() {
        let mut t = b"id,x\n1,\"offen\n".to_vec();
        for _ in 0..=FORTSETZUNGEN_MAX {
            t.extend_from_slice(b"weiter\n");
        }
        let e = saetze(&t).unwrap_err();
        assert!(e.to_string().contains("nicht geschlossen"), "{e}");
        // Am Dateiende ohne Überschreiten: wie bisher ein letzter Satz.
        assert_eq!(saetze(b"id,x\n1,\"offen\nrest\n").unwrap().len(), 1);
        let mut lang = b"id,x\n".to_vec();
        lang.resize(lang.len() + ZEILE_MAX as usize + 1, b'a');
        let e = saetze(&lang).unwrap_err();
        assert!(e.to_string().contains("Zeile länger als"), "{e}");
    }

    #[test]
    fn cves_aus_tags_auch_klein() {
        let tags = Value::from(vec!["cve-2024-1234", "CVE_2023_44487", "rat"]);
        assert_eq!(
            cves_aus(&tags),
            Value::from(vec!["CVE-2023-44487", "CVE-2024-1234"])
        );
    }
}
