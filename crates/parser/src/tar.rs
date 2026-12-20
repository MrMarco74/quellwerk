//! Minimaler, streamender tar-Leser (ustar, GNU, PAX) für die Gesamtarchive
//! der Anbieter. Liest Eintrag für Eintrag aus einem `Read`, hält nie mehr als
//! einen Eintrag im Speicher und kennt nur, was dafür nötig ist:
//!
//! - Kopf zu 512 Bytes mit Prüfsumme; Größe oktal (Basis-256-Größen werden
//!   abgelehnt), Daten auf 512 Bytes aufgefüllt.
//! - ustar-Präfix (Feld bei 345) vor dem Namen.
//! - GNU-LongName (`L`): die Daten sind der Name des nächsten Eintrags;
//!   GNU-LongLink (`K`) wird übersprungen.
//! - PAX (`x`): ein Satz `path=` ersetzt den Namen des nächsten Eintrags;
//!   globale Kopfzeilen (`g`) werden übersprungen.
//! - Ende beim ersten Nullblock (oder sauberem Dateiende an einer Blockgrenze).
//!
//! Nur normale Dateien (`0`, `\0`, `7`) werden geliefert; Verzeichnisse,
//! Verweise und alles andere überspringt der Leser selbst.

use std::io::{self, Read};

const BLOCK: usize = 512;

/// Leser mit harter Grenze für entpackte Ströme: liefert höchstens `grenze`
/// Bytes; kommt danach noch etwas, ist das ein Fehler (statt still
/// abzuschneiden, was ein tar-Leser an einer Blockgrenze für ein sauberes
/// Ende halten könnte).
pub struct Begrenzt<R> {
    quelle: R,
    rest: u64,
    grenze: u64,
}

impl<R: Read> Begrenzt<R> {
    pub fn neu(quelle: R, grenze: u64) -> Self {
        Self {
            quelle,
            rest: grenze,
            grenze,
        }
    }
}

impl<R: Read> Read for Begrenzt<R> {
    fn read(&mut self, puffer: &mut [u8]) -> io::Result<usize> {
        if puffer.is_empty() {
            return Ok(0);
        }
        if self.rest == 0 {
            let mut probe = [0u8; 1];
            return match self.quelle.read(&mut probe)? {
                0 => Ok(0),
                _ => Err(io::Error::other(format!(
                    "entpackt größer als {} Bytes",
                    self.grenze
                ))),
            };
        }
        let max = puffer.len().min(self.rest.min(usize::MAX as u64) as usize);
        let n = self.quelle.read(&mut puffer[..max])?;
        self.rest -= n as u64;
        Ok(n)
    }
}

/// Eine normale Datei im Archiv.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Eintrag {
    /// Name, wie im Archiv (ohne führendes `./`).
    pub name: String,
    /// Größe der Daten in Bytes.
    pub groesse: u64,
}

/// Streamender Leser.
pub struct TarLeser<R: Read> {
    quelle: R,
    /// Noch nicht gelesene Daten des aktuellen Eintrags.
    rest: u64,
    /// Auffüllung nach den Daten des aktuellen Eintrags.
    auffuellung: u64,
    ende: bool,
}

fn fehler(text: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, format!("tar: {}", text.into()))
}

fn auffuellung(groesse: u64) -> u64 {
    (BLOCK as u64 - groesse % BLOCK as u64) % BLOCK as u64
}

/// Feld bis zum ersten Nullbyte als Text.
fn feld(bytes: &[u8]) -> String {
    let ende = bytes.iter().position(|b| *b == 0).unwrap_or(bytes.len());
    String::from_utf8_lossy(&bytes[..ende]).into_owned()
}

/// Oktalzahl eines Kopffeldes (Leerzeichen und Nullbytes ringsum erlaubt).
fn oktal(bytes: &[u8], was: &str) -> io::Result<u64> {
    if bytes.first().is_some_and(|b| b & 0x80 != 0) {
        return Err(fehler(format!("{was}: Basis-256 wird nicht unterstützt")));
    }
    let text = feld(bytes);
    let text = text.trim_matches(|c: char| c == ' ' || c == '\0');
    if text.is_empty() {
        return Ok(0);
    }
    u64::from_str_radix(text, 8).map_err(|_| fehler(format!("{was}: keine Oktalzahl {text:?}")))
}

fn pruefsumme_stimmt(kopf: &[u8; BLOCK]) -> io::Result<bool> {
    let soll = oktal(&kopf[148..156], "Prüfsumme")?;
    let ist: u64 = kopf
        .iter()
        .enumerate()
        .map(|(i, b)| {
            if (148..156).contains(&i) {
                32
            } else {
                *b as u64
            }
        })
        .sum();
    Ok(soll == ist)
}

/// Normalisiert einen Namen: ohne führendes `./` und abschließende Nullbytes.
fn name_normal(name: &str) -> String {
    let mut n = name.trim_end_matches('\0');
    while let Some(rest) = n.strip_prefix("./") {
        n = rest;
    }
    n.to_owned()
}

/// Wert von `path=` aus PAX-Daten (`"<laenge> path=<wert>\n"`, mehrere Sätze).
fn pax_pfad(daten: &[u8]) -> io::Result<Option<String>> {
    let mut rest = daten;
    let mut pfad = None;
    while !rest.is_empty() {
        let leer = rest
            .iter()
            .position(|b| *b == b' ')
            .ok_or_else(|| fehler("PAX-Satz ohne Länge"))?;
        let laenge: usize = std::str::from_utf8(&rest[..leer])
            .ok()
            .and_then(|t| t.parse().ok())
            .filter(|l| *l > leer + 1 && *l <= rest.len())
            .ok_or_else(|| fehler("PAX-Satz mit ungültiger Länge"))?;
        let satz = &rest[leer + 1..laenge];
        let satz = satz.strip_suffix(b"\n").unwrap_or(satz);
        if let Some(wert) = satz.strip_prefix(b"path=") {
            pfad =
                Some(String::from_utf8(wert.to_vec()).map_err(|_| fehler("PAX-Pfad kein UTF-8"))?);
        }
        rest = &rest[laenge..];
    }
    Ok(pfad)
}

impl<R: Read> TarLeser<R> {
    pub fn neu(quelle: R) -> Self {
        Self {
            quelle,
            rest: 0,
            auffuellung: 0,
            ende: false,
        }
    }

    /// Verwirft `n` Bytes der Quelle.
    fn verwerfen(&mut self, n: u64) -> io::Result<()> {
        let kopiert = io::copy(&mut (&mut self.quelle).take(n), &mut io::sink())?;
        if kopiert != n {
            return Err(fehler("Archiv endet mitten in einem Eintrag"));
        }
        Ok(())
    }

    /// Überspringt den Rest des aktuellen Eintrags samt Auffüllung.
    fn abschliessen(&mut self) -> io::Result<()> {
        let n = self.rest + self.auffuellung;
        self.rest = 0;
        self.auffuellung = 0;
        self.verwerfen(n)
    }

    /// Liest den nächsten Kopf; `None` am Ende des Archivs.
    fn kopf(&mut self) -> io::Result<Option<[u8; BLOCK]>> {
        let mut kopf = [0u8; BLOCK];
        let mut gelesen = 0;
        while gelesen < BLOCK {
            match self.quelle.read(&mut kopf[gelesen..]) {
                Ok(0) => break,
                Ok(n) => gelesen += n,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) => return Err(e),
            }
        }
        if gelesen == 0 {
            // Dateiende ohne Nullblöcke: an einer Blockgrenze noch hinnehmbar.
            return Ok(None);
        }
        if gelesen < BLOCK {
            return Err(fehler("Archiv endet mitten in einem Kopf"));
        }
        if kopf.iter().all(|b| *b == 0) {
            return Ok(None);
        }
        if !pruefsumme_stimmt(&kopf)? {
            return Err(fehler("Prüfsumme des Kopfes stimmt nicht"));
        }
        Ok(Some(kopf))
    }

    /// Daten eines Hilfseintrags (LongName, PAX) ganz lesen, höchstens 1 MiB.
    fn hilfsdaten(&mut self, groesse: u64) -> io::Result<Vec<u8>> {
        if groesse > 1024 * 1024 {
            return Err(fehler("Hilfseintrag größer als 1 MiB"));
        }
        let mut daten = vec![0u8; groesse as usize];
        self.quelle.read_exact(&mut daten)?;
        self.verwerfen(auffuellung(groesse))?;
        Ok(daten)
    }

    /// Nächste normale Datei; überspringt dabei den Rest des vorigen Eintrags
    /// und alle anderen Eintragsarten.
    pub fn naechster(&mut self) -> io::Result<Option<Eintrag>> {
        self.abschliessen()?;
        let mut langer_name: Option<String> = None;
        loop {
            if self.ende {
                return Ok(None);
            }
            let Some(kopf) = self.kopf()? else {
                self.ende = true;
                return Ok(None);
            };
            let groesse = oktal(&kopf[124..136], "Größe")?;
            let typ = kopf[156];
            match typ {
                b'L' => {
                    langer_name = Some(feld(&self.hilfsdaten(groesse)?));
                }
                b'x' => {
                    let daten = self.hilfsdaten(groesse)?;
                    if let Some(p) = pax_pfad(&daten)? {
                        langer_name = Some(p);
                    }
                }
                b'0' | 0 | b'7' => {
                    let name = match langer_name.take() {
                        Some(n) => n,
                        None => {
                            let name = feld(&kopf[0..100]);
                            let praefix = if &kopf[257..262] == b"ustar" {
                                feld(&kopf[345..500])
                            } else {
                                String::new()
                            };
                            if praefix.is_empty() {
                                name
                            } else {
                                format!("{praefix}/{name}")
                            }
                        }
                    };
                    self.rest = groesse;
                    self.auffuellung = auffuellung(groesse);
                    return Ok(Some(Eintrag {
                        name: name_normal(&name),
                        groesse,
                    }));
                }
                _ => {
                    // Verzeichnis, Verweis, globaler PAX-Kopf, LongLink …
                    langer_name = None;
                    self.verwerfen(groesse + auffuellung(groesse))?;
                }
            }
        }
    }

    /// Liest die Daten des aktuellen Eintrags ganz (höchstens `max` Bytes,
    /// sonst Fehler, ohne zu lesen).
    pub fn lesen(&mut self, max: u64) -> io::Result<Vec<u8>> {
        if self.rest > max {
            return Err(fehler(format!(
                "Eintrag mit {} Bytes über der Grenze {max}",
                self.rest
            )));
        }
        let mut daten = vec![0u8; self.rest as usize];
        self.quelle.read_exact(&mut daten)?;
        self.rest = 0;
        Ok(daten)
    }
}

/// Bausteine für tar-Archive in Tests (auch anderer Crates): Kopf mit
/// Prüfsumme, Eintrag mit Auffüllung, Abschluss. Nicht für den Betrieb.
#[doc(hidden)]
pub mod testhilfe {
    use super::{BLOCK, auffuellung};

    /// Baut einen Kopf mit gültiger Prüfsumme.
    pub fn kopf(name: &str, groesse: u64, typ: u8, praefix: &str) -> [u8; BLOCK] {
        let mut k = [0u8; BLOCK];
        k[..name.len()].copy_from_slice(name.as_bytes());
        k[100..107].copy_from_slice(b"0000644");
        k[124..135].copy_from_slice(format!("{groesse:011o}").as_bytes());
        k[136..147].copy_from_slice(b"15123456701");
        k[156] = typ;
        k[257..263].copy_from_slice(b"ustar\0");
        k[263..265].copy_from_slice(b"00");
        k[345..345 + praefix.len()].copy_from_slice(praefix.as_bytes());
        k[148..156].copy_from_slice(b"        ");
        let summe: u64 = k.iter().map(|b| *b as u64).sum();
        k[148..155].copy_from_slice(format!("{summe:06o}\0").as_bytes());
        k
    }

    /// Hängt einen Eintrag samt Auffüllung an.
    pub fn eintrag(tar: &mut Vec<u8>, name: &str, typ: u8, daten: &[u8]) {
        tar.extend_from_slice(&kopf(name, daten.len() as u64, typ, ""));
        tar.extend_from_slice(daten);
        tar.resize(tar.len() + auffuellung(daten.len() as u64) as usize, 0);
    }

    pub fn abschluss(tar: &mut Vec<u8>) {
        tar.resize(tar.len() + 2 * BLOCK, 0);
    }

    /// Baut ein gzip-komprimiertes tar-Archiv aus regulären Dateien.
    pub fn tar_gz(dateien: &[(&str, &[u8])]) -> Vec<u8> {
        use std::io::Write;
        let mut tar = Vec::new();
        for (name, daten) in dateien {
            eintrag(&mut tar, name, b'0', daten);
        }
        abschluss(&mut tar);
        let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        gz.write_all(&tar).expect("gzip in den Speicher");
        gz.finish().expect("gzip abschließen")
    }
}

#[cfg(test)]
mod tests {
    use super::testhilfe::{abschluss, eintrag, kopf};

    use super::*;

    #[test]
    fn begrenzt_genau_an_der_grenze_ok_darueber_fehler() {
        let mut v = Vec::new();
        Begrenzt::neu(&[1u8; 10][..], 10)
            .read_to_end(&mut v)
            .unwrap();
        assert_eq!(v.len(), 10);
        let e = Begrenzt::neu(&[1u8; 11][..], 10)
            .read_to_end(&mut Vec::new())
            .unwrap_err();
        assert!(e.to_string().contains("größer als 10"), "{e}");
    }

    fn pax(satz: &str) -> Vec<u8> {
        // Länge zählt sich selbst mit.
        let mut n = satz.len() + 3;
        loop {
            let s = format!("{n} {satz}\n");
            if s.len() == n {
                return s.into_bytes();
            }
            n = s.len();
        }
    }

    fn alle(tar: &[u8]) -> Vec<(String, Vec<u8>)> {
        let mut l = TarLeser::neu(tar);
        let mut v = Vec::new();
        while let Some(e) = l.naechster().unwrap() {
            let d = l.lesen(1 << 20).unwrap();
            assert_eq!(d.len() as u64, e.groesse);
            v.push((e.name, d));
        }
        v
    }

    #[test]
    fn normale_dateien_mit_auffuellung() {
        let mut tar = Vec::new();
        eintrag(&mut tar, "2026/", b'5', b"");
        eintrag(&mut tar, "./2026/a.json", b'0', b"{\"a\":1}");
        eintrag(&mut tar, "2026/leer.json", b'0', b"");
        eintrag(&mut tar, "2026/genau.json", 0, &[b'x'; 512]);
        eintrag(&mut tar, "verweis", b'2', b"");
        abschluss(&mut tar);
        let v = alle(&tar);
        assert_eq!(
            v.iter().map(|(n, _)| n.as_str()).collect::<Vec<_>>(),
            ["2026/a.json", "2026/leer.json", "2026/genau.json"]
        );
        assert_eq!(v[0].1, b"{\"a\":1}");
        assert_eq!(v[2].1.len(), 512);
    }

    #[test]
    fn ungelesene_daten_werden_uebersprungen() {
        let mut tar = Vec::new();
        eintrag(&mut tar, "gross.bin", b'0', &[7u8; 1500]);
        eintrag(&mut tar, "b.json", b'0', b"[]");
        abschluss(&mut tar);
        let mut l = TarLeser::neu(tar.as_slice());
        assert_eq!(l.naechster().unwrap().unwrap().name, "gross.bin");
        let b = l.naechster().unwrap().unwrap();
        assert_eq!(b.name, "b.json");
        assert_eq!(l.lesen(10).unwrap(), b"[]");
        assert!(l.naechster().unwrap().is_none());
        assert!(l.naechster().unwrap().is_none());
    }

    #[test]
    fn ustar_praefix_gnu_longname_und_pax() {
        let lang = format!("{}/cve-2026-1234.json", "v".repeat(120));
        let mut tar = Vec::new();
        // ustar: Präfix + Name.
        tar.extend_from_slice(&kopf("x.json", 2, b'0', "2026"));
        tar.extend_from_slice(b"{}");
        tar.resize(tar.len() + 510, 0);
        // GNU LongName.
        eintrag(
            &mut tar,
            "././@LongLink",
            b'L',
            format!("{lang}\0").as_bytes(),
        );
        eintrag(&mut tar, "abgeschnitten", b'0', b"1");
        // PAX global (übersprungen) und lokal mit path=.
        eintrag(&mut tar, "pax_global", b'g', &pax("comment=egal"));
        let mut p = pax("mtime=1765626400.5");
        p.extend(pax("path=2025/rhsa-2025_0001.json"));
        eintrag(&mut tar, "PaxHeaders/x", b'x', &p);
        eintrag(&mut tar, "kurz", b'0', b"2");
        // Danach wieder der Name aus dem Kopf.
        eintrag(&mut tar, "normal.json", b'0', b"3");
        abschluss(&mut tar);
        let namen: Vec<String> = alle(&tar).into_iter().map(|(n, _)| n).collect();
        assert_eq!(
            namen,
            [
                "2026/x.json".to_owned(),
                lang,
                "2025/rhsa-2025_0001.json".to_owned(),
                "normal.json".to_owned()
            ]
        );
    }

    #[test]
    fn kaputtes_archiv_ist_fehler() {
        let mut tar = Vec::new();
        eintrag(&mut tar, "a.json", b'0', b"abc");
        tar[0] = b'b'; // Prüfsumme stimmt nicht mehr
        assert!(TarLeser::neu(tar.as_slice()).naechster().is_err());

        let mut tar = Vec::new();
        eintrag(&mut tar, "a.json", b'0', &[1u8; 600]);
        tar.truncate(700); // mitten in den Daten
        let mut l = TarLeser::neu(tar.as_slice());
        l.naechster().unwrap().unwrap();
        assert!(l.lesen(1 << 20).is_err());

        let mut tar = Vec::new();
        eintrag(&mut tar, "a.json", b'0', &[1u8; 600]);
        let mut l = TarLeser::neu(tar.as_slice());
        l.naechster().unwrap().unwrap();
        assert!(l.lesen(100).is_err(), "Grenze");

        let mut k = kopf("b.json", 0, b'0', "");
        k[124] = 0x80;
        assert!(oktal(&k[124..136], "Größe").is_err());
    }

    #[test]
    fn ende_ohne_nullbloecke() {
        let mut tar = Vec::new();
        eintrag(&mut tar, "a.json", b'0', b"1");
        assert_eq!(alle(&tar).len(), 1);
    }
}
