//! EPSS: aktueller Stand je CVE, ohne Historie (Migration `0011_epss.sql`).
//!
//! Je Abruf wird `epss_aktuell` in einer Transaktion als Ganzes ersetzt. Schutz
//! vor kaputten oder alten Dateien: ein älterer Tag als der gespeicherte ist ein
//! Fehler, derselbe Tag mit derselben Modellversion ändert nichts, und eine
//! Datei mit deutlich weniger CVEs als der Bestand ([`EPSS_MINDESTANTEIL`]) ist
//! ein Fehler. Ein Fehler lässt den letzten guten Stand stehen.

use time::{Date, OffsetDateTime};

use crate::{Ergebnis, Fehler, Speicher};

/// Zeilen je `INSERT … UNNEST`.
const STAPEL: usize = 20_000;

/// Mindestanteil der bisherigen CVE-Zahl in einer neuen Datei (in Prozent).
pub const EPSS_MINDESTANTEIL: i64 = 90;

/// Neuer Tagesstand zum Ersetzen; die drei Spalten sind gleich lang.
#[derive(Debug, Clone)]
pub struct EpssErsatz<'a> {
    pub quelle_id: &'a str,
    pub modell_version: &'a str,
    pub datum: Date,
    pub veroeffentlicht: OffsetDateTime,
    pub rohdatei_id: i64,
    pub abgerufen_am: OffsetDateTime,
    pub cves: Vec<&'a str>,
    pub scores: Vec<f64>,
    pub perzentile: Vec<f64>,
}

/// Ergebnis von [`Speicher::epss_ersetzen`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EpssErgebnis {
    Ersetzt {
        vorher: i64,
        nachher: i64,
    },
    /// Gleicher Tag und gleiche Modellversion wie gespeichert.
    Unveraendert,
}

/// Kopfdaten des gespeicherten Stands.
#[derive(Debug, Clone, PartialEq, sqlx::FromRow)]
pub struct EpssStand {
    pub quelle_id: String,
    pub modell_version: String,
    pub datum: Date,
    pub veroeffentlicht: OffsetDateTime,
    pub anzahl: i32,
    pub rohdatei_id: i64,
    pub abgerufen_am: OffsetDateTime,
}

/// Wert einer CVE.
#[derive(Debug, Clone, PartialEq, sqlx::FromRow)]
pub struct EpssZeile {
    pub cve: String,
    pub score: f64,
    pub perzentil: f64,
}

impl Speicher {
    /// Ersetzt den EPSS-Stand als Ganzes (eine Transaktion).
    pub async fn epss_ersetzen(&self, neu: &EpssErsatz<'_>) -> Ergebnis<EpssErgebnis> {
        let anzahl = neu.cves.len();
        assert!(
            neu.scores.len() == anzahl && neu.perzentile.len() == anzahl,
            "EpssErsatz: Spalten verschieden lang"
        );
        let nachher = i64::try_from(anzahl).unwrap_or(i64::MAX);
        let mut tx = self.pool.begin().await?;
        let alt: Option<(Date, String, i32)> = sqlx::query_as(
            "SELECT datum, modell_version, anzahl FROM epss_stand WHERE einzig FOR UPDATE",
        )
        .fetch_optional(&mut *tx)
        .await?;
        let vorher = alt.as_ref().map_or(0, |a| i64::from(a.2));
        if let Some((datum, modell, _)) = &alt {
            if *datum > neu.datum {
                return Err(Fehler::EpssAelter {
                    neu: neu.datum,
                    stand: *datum,
                });
            }
            if *datum == neu.datum && modell == neu.modell_version {
                return Ok(EpssErgebnis::Unveraendert);
            }
        }
        if nachher * 100 < vorher * EPSS_MINDESTANTEIL {
            return Err(Fehler::EpssEingebrochen { vorher, nachher });
        }
        sqlx::query("DELETE FROM epss_aktuell")
            .execute(&mut *tx)
            .await?;
        for start in (0..anzahl).step_by(STAPEL) {
            let ende = (start + STAPEL).min(anzahl);
            sqlx::query(
                "INSERT INTO epss_aktuell (cve, score, perzentil)
                 SELECT * FROM UNNEST($1::text[], $2::float8[], $3::float8[])",
            )
            .bind(&neu.cves[start..ende])
            .bind(&neu.scores[start..ende])
            .bind(&neu.perzentile[start..ende])
            .execute(&mut *tx)
            .await?;
        }
        sqlx::query(
            "INSERT INTO epss_stand
                (einzig, quelle_id, modell_version, datum, veroeffentlicht, anzahl,
                 rohdatei_id, abgerufen_am)
             VALUES (true, $1, $2, $3, $4, $5, $6, $7)
             ON CONFLICT (einzig) DO UPDATE SET
                quelle_id = EXCLUDED.quelle_id,
                modell_version = EXCLUDED.modell_version,
                datum = EXCLUDED.datum,
                veroeffentlicht = EXCLUDED.veroeffentlicht,
                anzahl = EXCLUDED.anzahl,
                rohdatei_id = EXCLUDED.rohdatei_id,
                abgerufen_am = EXCLUDED.abgerufen_am",
        )
        .bind(neu.quelle_id)
        .bind(neu.modell_version)
        .bind(neu.datum)
        .bind(neu.veroeffentlicht)
        .bind(i32::try_from(anzahl).unwrap_or(i32::MAX))
        .bind(neu.rohdatei_id)
        .bind(neu.abgerufen_am)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(EpssErgebnis::Ersetzt { vorher, nachher })
    }

    /// Kopfdaten des gespeicherten Stands (`None` vor dem ersten Abruf).
    pub async fn epss_stand(&self) -> Ergebnis<Option<EpssStand>> {
        Ok(sqlx::query_as(
            "SELECT quelle_id, modell_version, datum, veroeffentlicht, anzahl, rohdatei_id,
                    abgerufen_am
               FROM epss_stand WHERE einzig",
        )
        .fetch_optional(&self.pool)
        .await?)
    }

    /// Werte zu den CVEs (nur bekannte, nach CVE sortiert).
    pub async fn epss_werte(&self, cves: &[String]) -> Ergebnis<Vec<EpssZeile>> {
        Ok(sqlx::query_as(
            "SELECT cve, score, perzentil FROM epss_aktuell
              WHERE cve = ANY($1::text[]) ORDER BY cve",
        )
        .bind(cves)
        .fetch_all(&self.pool)
        .await?)
    }

    /// Blättern über alle Werte nach CVE-ID (Schlüsselmenge: `nach` = letzte
    /// CVE der vorigen Seite), optional nur ab `min_score`.
    pub async fn epss_liste(
        &self,
        nach: Option<&str>,
        min_score: Option<f64>,
        limit: i64,
    ) -> Ergebnis<Vec<EpssZeile>> {
        Ok(sqlx::query_as(
            "SELECT cve, score, perzentil FROM epss_aktuell
              WHERE ($1::text IS NULL OR cve > $1)
                AND ($2::float8 IS NULL OR score >= $2)
              ORDER BY cve
              LIMIT $3",
        )
        .bind(nach)
        .bind(min_score)
        .bind(limit)
        .fetch_all(&self.pool)
        .await?)
    }
}
