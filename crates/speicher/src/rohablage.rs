//! Rohschicht (a): gelieferte Dateien (Entwurf §11a).
//!
//! Jede Datei liegt einmal zstd-komprimiert unter `<ablage>/<sha256 hex>.zst`,
//! dedupliziert über die Prüfsumme des unkomprimierten Inhalts; die Metadaten
//! stehen in `rohdatei`. Aufbewahrung: 90 Tage, danach eine Datei je Woche (je
//! Quelle und Parametersatz). Beim Aufräumen wird nur die Datei gelöscht und die
//! Zeile markiert, weil Rohsätze auf sie verweisen (Herkunft).

use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use serde_json::Value;
use sha2::{Digest, Sha256};
use time::OffsetDateTime;

use crate::{Ergebnis, Fehler, Speicher};

/// zstd-Stufe: guter Kompromiss aus Größe und CPU für JSON/HTML.
const ZSTD_STUFE: i32 = 9;

static TMP_ZAEHLER: AtomicU64 = AtomicU64::new(0);

fn datei_fehler(pfad: &Path) -> impl FnOnce(std::io::Error) -> Fehler + '_ {
    move |quelle| Fehler::Datei {
        pfad: pfad.display().to_string(),
        quelle,
    }
}

fn hex(bytes: &[u8]) -> String {
    const ZIFFERN: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push(ZIFFERN[(b >> 4) as usize] as char);
        s.push(ZIFFERN[(b & 0x0f) as usize] as char);
    }
    s
}

/// Dateiname einer Rohdatei relativ zur Ablage.
pub fn dateiname(sha256: &[u8; 32]) -> String {
    format!("{}.zst", hex(sha256))
}

/// Dateiablage der Rohdateien (Standard `/var/lib/quellwerk/roh`).
#[derive(Debug)]
pub struct Rohablage {
    wurzel: PathBuf,
    /// Schreiben und Aufräumen derselben Prüfsumme dürfen sich nicht kreuzen.
    sperre: tokio::sync::Mutex<()>,
}

/// Eine abzulegende Datei.
#[derive(Debug, Clone)]
pub struct NeueRohdatei<'a> {
    pub quelle_id: &'a str,
    pub herkunft_url: &'a str,
    pub parametersatz: &'a Value,
    pub abgerufen_am: OffsetDateTime,
    pub inhalt: &'a [u8],
}

/// Ergebnis des Ablegens.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Abgelegt {
    pub rohdatei_id: i64,
    pub sha256: [u8; 32],
    /// Datei wurde neu geschrieben (sonst lag derselbe Inhalt schon vor).
    pub neu_geschrieben: bool,
}

impl Rohablage {
    /// Legt das Verzeichnis bei Bedarf an.
    pub fn neu(wurzel: impl Into<PathBuf>) -> Ergebnis<Self> {
        let wurzel = wurzel.into();
        std::fs::create_dir_all(&wurzel).map_err(datei_fehler(&wurzel))?;
        Ok(Self {
            wurzel,
            sperre: tokio::sync::Mutex::new(()),
        })
    }

    pub fn wurzel(&self) -> &Path {
        &self.wurzel
    }

    pub fn pfad(&self, sha256: &[u8; 32]) -> PathBuf {
        self.wurzel.join(dateiname(sha256))
    }

    /// Schreibt die komprimierte Datei, falls sie noch nicht vorliegt.
    /// Atomar über temporäre Datei und `rename`. Aufrufer hält die Sperre.
    async fn datei_schreiben(&self, sha256: &[u8; 32], inhalt: &[u8]) -> Ergebnis<bool> {
        let ziel = self.pfad(sha256);
        if ziel.exists() {
            return Ok(false);
        }
        let tmp = self.wurzel.join(format!(
            ".{}.tmp.{}.{}",
            dateiname(sha256),
            std::process::id(),
            TMP_ZAEHLER.fetch_add(1, Ordering::Relaxed)
        ));
        let daten = inhalt.to_vec();
        let ziel2 = ziel.clone();
        tokio::task::spawn_blocking(move || -> Ergebnis<()> {
            let komprimiert =
                zstd::bulk::compress(&daten, ZSTD_STUFE).map_err(datei_fehler(&ziel2))?;
            std::fs::write(&tmp, komprimiert).map_err(datei_fehler(&tmp))?;
            std::fs::rename(&tmp, &ziel2).map_err(|e| {
                let _ = std::fs::remove_file(&tmp);
                datei_fehler(&ziel2)(e)
            })
        })
        .await
        .map_err(|e| Fehler::Datei {
            pfad: ziel.display().to_string(),
            quelle: std::io::Error::other(e),
        })??;
        Ok(true)
    }

    /// Legt nur die Datei ab (ohne Datenbank). Liefert Prüfsumme und ob neu
    /// geschrieben wurde; derselbe Inhalt wird nur einmal abgelegt.
    pub async fn datei_ablegen(&self, inhalt: &[u8]) -> Ergebnis<([u8; 32], bool)> {
        let sha256: [u8; 32] = Sha256::digest(inhalt).into();
        let _sperre = self.sperre.lock().await;
        let neu = self.datei_schreiben(&sha256, inhalt).await?;
        Ok((sha256, neu))
    }

    /// Liest und entpackt eine Rohdatei.
    pub async fn lesen(&self, sha256: &[u8; 32]) -> Ergebnis<Vec<u8>> {
        let pfad = self.pfad(sha256);
        tokio::task::spawn_blocking(move || -> Ergebnis<Vec<u8>> {
            let datei = std::fs::File::open(&pfad).map_err(datei_fehler(&pfad))?;
            zstd::stream::decode_all(datei).map_err(datei_fehler(&pfad))
        })
        .await
        .map_err(|e| Fehler::Datei {
            pfad: dateiname(sha256),
            quelle: std::io::Error::other(e),
        })?
    }

    fn entfernen(&self, sha256: &[u8; 32]) -> Ergebnis<()> {
        let pfad = self.pfad(sha256);
        match std::fs::remove_file(&pfad) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == ErrorKind::NotFound => Ok(()),
            Err(e) => Err(datei_fehler(&pfad)(e)),
        }
    }
}

impl Speicher {
    /// Legt eine gelieferte Datei ab (dedupliziert) und gibt die `rohdatei`-ID
    /// zurück. Liegt derselbe Inhalt schon vor, wird nur `zuletzt_abgerufen`
    /// fortgeschrieben; war die Datei weggeräumt, wird sie neu geschrieben.
    pub async fn rohdatei_ablegen(
        &self,
        ablage: &Rohablage,
        datei: &NeueRohdatei<'_>,
    ) -> Ergebnis<Abgelegt> {
        let sha256: [u8; 32] = Sha256::digest(datei.inhalt).into();
        let _sperre = ablage.sperre.lock().await;
        let neu_geschrieben = ablage.datei_schreiben(&sha256, datei.inhalt).await?;
        let (rohdatei_id,): (i64,) = sqlx::query_as(
            "INSERT INTO rohdatei
                (sha256, groesse, quelle_id, herkunft_url, parametersatz, dateipfad,
                 erstmals_abgerufen, zuletzt_abgerufen)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $7)
             ON CONFLICT (sha256) DO UPDATE SET
                zuletzt_abgerufen = GREATEST(rohdatei.zuletzt_abgerufen, EXCLUDED.zuletzt_abgerufen),
                datei_entfernt_am = NULL
             RETURNING id",
        )
        .bind(sha256.as_slice())
        .bind(datei.inhalt.len() as i64)
        .bind(datei.quelle_id)
        .bind(datei.herkunft_url)
        .bind(datei.parametersatz)
        .bind(dateiname(&sha256))
        .bind(datei.abgerufen_am)
        .fetch_one(&self.pool)
        .await?;
        Ok(Abgelegt {
            rohdatei_id,
            sha256,
            neu_geschrieben,
        })
    }

    /// Aufräumjob: Dateien, die seit mehr als `aufbewahrung` nicht mehr geliefert
    /// wurden, bis auf die jüngste je Kalenderwoche (UTC), Quelle und
    /// Parametersatz löschen. Die Zeilen bleiben mit `datei_entfernt_am`.
    /// Liefert die Zahl der gelöschten Dateien.
    pub async fn rohdateien_aufraeumen(
        &self,
        ablage: &Rohablage,
        jetzt: OffsetDateTime,
        aufbewahrung: time::Duration,
    ) -> Ergebnis<u64> {
        let _sperre = ablage.sperre.lock().await;
        let entfernt: Vec<(Vec<u8>,)> = sqlx::query_as(
            "WITH alt AS (
                SELECT id, row_number() OVER (
                           PARTITION BY quelle_id, parametersatz,
                                        date_trunc('week', zuletzt_abgerufen AT TIME ZONE 'UTC')
                           ORDER BY zuletzt_abgerufen DESC, id DESC) AS rang
                  FROM rohdatei
                 WHERE datei_entfernt_am IS NULL AND zuletzt_abgerufen < $1
             )
             UPDATE rohdatei r SET datei_entfernt_am = $2
               FROM alt
              WHERE r.id = alt.id AND alt.rang > 1
             RETURNING r.sha256",
        )
        .bind(jetzt - aufbewahrung)
        .bind(jetzt)
        .fetch_all(&self.pool)
        .await?;
        for (sha,) in &entfernt {
            if let Ok(sha) = <[u8; 32]>::try_from(sha.as_slice()) {
                ablage.entfernen(&sha)?;
            }
        }
        Ok(entfernt.len() as u64)
    }

    /// Kurze Aufbewahrung einer einzelnen Quelle (z. B. EPSS, 7 Tage): Dateien
    /// der Quelle, die seit mehr als `aufbewahrung` nicht mehr geliefert wurden,
    /// löschen, ohne die Wochendatei des allgemeinen Aufräumens. Die jüngste
    /// Datei der Quelle bleibt immer (auch nach langem Ausfall). Die Zeilen
    /// bleiben mit `datei_entfernt_am`. Liefert die Zahl der gelöschten Dateien.
    pub async fn rohdateien_aufraeumen_quelle(
        &self,
        ablage: &Rohablage,
        quelle: &str,
        jetzt: OffsetDateTime,
        aufbewahrung: time::Duration,
    ) -> Ergebnis<u64> {
        let _sperre = ablage.sperre.lock().await;
        let entfernt: Vec<(Vec<u8>,)> = sqlx::query_as(
            "WITH juengste AS (
                SELECT id FROM rohdatei
                 WHERE quelle_id = $1
                 ORDER BY zuletzt_abgerufen DESC, id DESC
                 LIMIT 1
             )
             UPDATE rohdatei r SET datei_entfernt_am = $3
              WHERE r.quelle_id = $1
                AND r.datei_entfernt_am IS NULL
                AND r.zuletzt_abgerufen < $2
                AND r.id NOT IN (SELECT id FROM juengste)
             RETURNING r.sha256",
        )
        .bind(quelle)
        .bind(jetzt - aufbewahrung)
        .bind(jetzt)
        .fetch_all(&self.pool)
        .await?;
        for (sha,) in &entfernt {
            if let Ok(sha) = <[u8; 32]>::try_from(sha.as_slice()) {
                ablage.entfernen(&sha)?;
            }
        }
        Ok(entfernt.len() as u64)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn testverzeichnis(name: &str) -> PathBuf {
        std::env::temp_dir().join(format!(
            "quellwerk_test_{name}_{}_{}",
            std::process::id(),
            TMP_ZAEHLER.fetch_add(1, Ordering::Relaxed)
        ))
    }

    /// Identische Datei wird nur einmal abgelegt; Inhalt kommt unverändert zurück.
    #[tokio::test]
    async fn identische_datei_nur_einmal() {
        let dir = testverzeichnis("dedup");
        let ablage = Rohablage::neu(&dir).unwrap();
        let inhalt = br#"{"vulnerabilities":[{"cveID":"CVE-2026-0001"}]}"#.repeat(50);

        let (sha1, neu1) = ablage.datei_ablegen(&inhalt).await.unwrap();
        let (sha2, neu2) = ablage.datei_ablegen(&inhalt).await.unwrap();
        let (sha3, neu3) = ablage.datei_ablegen(b"anderer Inhalt").await.unwrap();
        assert_eq!(sha1, sha2);
        assert_ne!(sha1, sha3);
        assert_eq!((neu1, neu2, neu3), (true, false, true));

        let dateien: Vec<_> = std::fs::read_dir(&dir)
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        assert_eq!(dateien.len(), 2, "{dateien:?}");
        let komprimiert = std::fs::metadata(ablage.pfad(&sha1)).unwrap().len();
        assert!(komprimiert < inhalt.len() as u64);
        assert_eq!(ablage.lesen(&sha1).await.unwrap(), inhalt);

        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn dateiname_ist_hex() {
        let mut sha = [0u8; 32];
        sha[0] = 0xab;
        sha[31] = 0x01;
        let n = dateiname(&sha);
        assert!(n.starts_with("ab00"));
        assert!(n.ends_with("01.zst"));
        assert_eq!(n.len(), 64 + 4);
    }
}
