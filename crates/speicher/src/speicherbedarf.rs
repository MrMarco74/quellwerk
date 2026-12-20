//! Speicherbedarf je Quelle (Migration `0012_speicherbedarf.sql`).
//!
//! Gemessen werden zwei Größen:
//!
//! - Platte: die zstd-Dateien der Rohablage, deren Datei noch da ist
//!   (`datei_entfernt_am IS NULL`), per `stat`. Fehlt eine Datei, wird sie
//!   gezählt, aber nicht als Fehler behandelt.
//! - Datenbank: je Tabelle der Anteil der Quelle, multipliziert mit der
//!   Gesamtgröße der Tabelle samt Indizes und TOAST. Gewicht ist in den
//!   `rohsatz`-Chunks die gespeicherte Größe von `inhalt` (`pg_column_size`
//!   einer einzelnen Spalte liest kein TOAST; die ganze Zeile `t.*` würde
//!   jeden ausgelagerten Inhalt holen und entpacken), in den kleinen Tabellen
//!   die Zeilenzahl. `rohsatz` ist eine komprimierte
//!   Hypertable: gemessen wird je Chunk der unkomprimierte Rest (`ONLY`) und
//!   die komprimierte Chunk-Tabelle (`<chunk>_compressed`). In ihr ist
//!   `quelle_id` die segmentby-Spalte und steht unkomprimiert; so wird nichts
//!   entpackt.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use sqlx::AssertSqlSafe;
use time::OffsetDateTime;

use crate::{Ergebnis, Fehler, Speicher};

/// Gemessener Speicherbedarf einer Quelle.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Speicherbedarf {
    pub datei_bytes: i64,
    pub dateien_fehlend: i32,
    pub db_bytes: i64,
}

/// Tabellen außerhalb von `rohsatz`, die eine Spalte `quelle_id` haben.
const TABELLEN_MIT_QUELLE: &[&str] = &["rohsatz_stand", "rohdatei", "objekt_quelle"];

/// EPSS legt keine Rohsätze an; diese Tabellen gehören ganz zur Quelle `epss`.
const EPSS_TABELLEN: &[&str] = &["epss_aktuell", "epss_stand"];
const EPSS_QUELLE: &str = "epss";

impl Speicher {
    /// Misst den Speicherbedarf aller Quellen und ersetzt die Momentaufnahme
    /// in `quelle_speicher`. Liefert die Messung.
    pub async fn speicherbedarf_messen(
        &self,
        rohablage: &Path,
        jetzt: OffsetDateTime,
    ) -> Ergebnis<BTreeMap<String, Speicherbedarf>> {
        let quellen: Vec<(String,)> = sqlx::query_as("SELECT id FROM quelle")
            .fetch_all(&self.pool)
            .await?;
        let mut messung: BTreeMap<String, Speicherbedarf> = quellen
            .into_iter()
            .map(|(id,)| (id, Speicherbedarf::default()))
            .collect();

        for (quelle, bytes) in self.db_anteile().await? {
            if let Some(m) = messung.get_mut(&quelle) {
                m.db_bytes += bytes;
            }
        }
        for (quelle, (bytes, fehlend)) in self.dateigroessen(rohablage).await? {
            if let Some(m) = messung.get_mut(&quelle) {
                m.datei_bytes += bytes;
                m.dateien_fehlend += fehlend;
            }
        }

        let mut tx = self.pool.begin().await?;
        sqlx::query("DELETE FROM quelle_speicher")
            .execute(&mut *tx)
            .await?;
        for (quelle, m) in &messung {
            sqlx::query(
                "INSERT INTO quelle_speicher
                    (quelle_id, datei_bytes, dateien_fehlend, db_bytes, gemessen_am)
                 VALUES ($1, $2, $3, $4, $5)",
            )
            .bind(quelle)
            .bind(m.datei_bytes)
            .bind(m.dateien_fehlend)
            .bind(m.db_bytes)
            .bind(jetzt)
            .execute(&mut *tx)
            .await?;
        }
        tx.commit().await?;
        Ok(messung)
    }

    /// Datenbank-Bytes je Quelle.
    async fn db_anteile(&self) -> Ergebnis<BTreeMap<String, i64>> {
        // Chunks über die öffentliche Funktion; die komprimierte Tabelle eines
        // Chunks heißt in TimescaleDB 2.2x/2.3x `<chunk>_compressed`.
        let chunks: Vec<(String, Option<String>)> = sqlx::query_as(
            "SELECT c::text, to_regclass(c::text || '_compressed')::text
               FROM show_chunks('rohsatz') c",
        )
        .fetch_all(&self.pool)
        .await?;
        // (Relation, nur diese Tabelle ohne Erben, Gewicht je Zeile)
        const INHALT: &str = "pg_column_size(t.inhalt)::int8";
        let mut relationen: Vec<(String, bool, &str)> = Vec::new();
        for (chunk, komprimiert) in chunks {
            relationen.push((chunk, true, INHALT));
            if let Some(k) = komprimiert {
                relationen.push((k, false, INHALT));
            }
        }
        for t in TABELLEN_MIT_QUELLE {
            relationen.push(((*t).to_string(), true, "1"));
        }

        let mut summe: BTreeMap<String, f64> = BTreeMap::new();
        for (rel, nur, gewicht) in &relationen {
            // `rel` stammt aus dem Katalog (regclass::text) oder aus der
            // Konstante oben, nie von außen; zur Sicherheit nur schlichte Namen.
            if !schlichter_name(rel) {
                tracing::warn!(relation = %rel, "Speicherbedarf: Name übersprungen");
                continue;
            }
            let only = if *nur { "ONLY " } else { "" };
            let anteile: Vec<(String, i64)> = sqlx::query_as(AssertSqlSafe(format!(
                "SELECT quelle_id, sum({gewicht})::int8
                   FROM {only}{rel} t GROUP BY quelle_id"
            )))
            .fetch_all(&self.pool)
            .await?;
            let gesamt_gewicht: i64 = anteile.iter().map(|(_, b)| b).sum();
            if gesamt_gewicht == 0 {
                continue;
            }
            let (groesse,): (i64,) = sqlx::query_as("SELECT pg_total_relation_size($1::regclass)")
                .bind(rel)
                .fetch_one(&self.pool)
                .await?;
            for (quelle, b) in anteile {
                *summe.entry(quelle).or_default() +=
                    groesse as f64 * b as f64 / gesamt_gewicht as f64;
            }
        }
        for t in EPSS_TABELLEN {
            let (groesse,): (i64,) = sqlx::query_as("SELECT pg_total_relation_size($1::regclass)")
                .bind(*t)
                .fetch_one(&self.pool)
                .await?;
            *summe.entry(EPSS_QUELLE.to_string()).or_default() += groesse as f64;
        }
        Ok(summe
            .into_iter()
            .map(|(q, b)| (q, b.round() as i64))
            .collect())
    }

    /// Platte: Summe der Dateigrößen je Quelle und Zahl fehlender Dateien.
    async fn dateigroessen(&self, wurzel: &Path) -> Ergebnis<BTreeMap<String, (i64, i32)>> {
        let dateien: Vec<(String, String)> = sqlx::query_as(
            "SELECT quelle_id, dateipfad FROM rohdatei WHERE datei_entfernt_am IS NULL",
        )
        .fetch_all(&self.pool)
        .await?;
        let wurzel: PathBuf = wurzel.to_path_buf();
        tokio::task::spawn_blocking(move || {
            let mut je: BTreeMap<String, (i64, i32)> = BTreeMap::new();
            for (quelle, pfad) in dateien {
                let e = je.entry(quelle).or_default();
                match std::fs::metadata(wurzel.join(&pfad)) {
                    Ok(m) => e.0 += m.len() as i64,
                    Err(_) => e.1 += 1,
                }
            }
            je
        })
        .await
        .map_err(|e| Fehler::Datei {
            pfad: "rohablage".into(),
            quelle: std::io::Error::other(e),
        })
    }
}

/// Nur `schema.tabelle` aus Buchstaben, Ziffern und `_`.
fn schlichter_name(rel: &str) -> bool {
    !rel.is_empty()
        && rel.split('.').count() <= 2
        && rel
            .split('.')
            .all(|t| !t.is_empty() && t.chars().all(|c| c.is_ascii_alphanumeric() || c == '_'))
}

#[cfg(test)]
mod tests {
    use super::schlichter_name;

    #[test]
    fn nur_schlichte_namen() {
        assert!(schlichter_name("rohsatz_stand"));
        assert!(schlichter_name(
            "_timescaledb_internal._hyper_1_2_chunk_compressed"
        ));
        assert!(!schlichter_name("a; DROP TABLE x"));
        assert!(!schlichter_name("\"a\".b"));
        assert!(!schlichter_name("a.b.c"));
        assert!(!schlichter_name(""));
    }
}
