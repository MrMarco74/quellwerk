//! IOC-Suche (Migration `0018_ioc_suche.sql`): Sätze nach Marken eines
//! Indikators finden (`parser::ioc`).
//!
//! [`Speicher::ioc_suche_nachziehen`] übernimmt die Sätze einer Quelle in ihrer
//! aktuellen Version (gleiches Verfahren wie bei der Suche über alle Quellen).

use serde_json::Value;
use time::OffsetDateTime;

use crate::{Ergebnis, Speicher};

/// Sätze je Transaktion.
const STAPEL: i64 = 1000;

/// Ein gefundener Satz; `inhalt` ist die übernommene Version.
#[derive(Debug, Clone, PartialEq, sqlx::FromRow)]
pub struct IocTreffer {
    pub quelle_id: String,
    pub schluessel: String,
    pub zeit: Option<OffsetDateTime>,
    /// Stelle der engsten passenden Suchmarke, ab 1.
    pub rang: i32,
    pub inhalt: Value,
}

impl Speicher {
    /// Übernimmt alle Sätze von `quelle`, deren aktuelle Version noch nicht in
    /// `ioc_suche` steht. Gibt die Zahl der übernommenen Sätze zurück.
    pub async fn ioc_suche_nachziehen(
        &self,
        quelle: &str,
        marken: impl Fn(&Value) -> Vec<String>,
    ) -> Ergebnis<u64> {
        let mut nach = String::new();
        let mut gesamt = 0u64;
        loop {
            let offen: Vec<(String, OffsetDateTime)> = sqlx::query_as(
                "SELECT s.schluessel, s.version_von FROM rohsatz_stand s
                 LEFT JOIN ioc_suche i
                        ON i.quelle_id = s.quelle_id AND i.schluessel = s.schluessel
                 WHERE s.quelle_id = $1 AND s.schluessel > $2
                   AND (i.schluessel IS NULL OR i.version_von < s.version_von)
                 ORDER BY s.schluessel LIMIT $3",
            )
            .bind(quelle)
            .bind(&nach)
            .bind(STAPEL)
            .fetch_all(&self.pool)
            .await?;
            let Some((letzter, _)) = offen.last() else {
                break;
            };
            nach = letzter.clone();
            let voll = offen.len() as i64 == STAPEL;
            let (schluessel, versionen): (Vec<String>, Vec<OffsetDateTime>) =
                offen.into_iter().unzip();
            let zeilen: Vec<(String, OffsetDateTime, Option<OffsetDateTime>, Value)> =
                sqlx::query_as(
                    "SELECT r.schluessel, r.abgerufen_von, r.quellzeit, r.inhalt
                       FROM unnest($2::text[], $3::timestamptz[]) AS k(schluessel, von)
                       JOIN rohsatz r ON r.quelle_id = $1 AND r.schluessel = k.schluessel
                                     AND r.abgerufen_von = k.von",
                )
                .bind(quelle)
                .bind(&schluessel)
                .bind(&versionen)
                .fetch_all(&self.pool)
                .await?;
            let mut tx = self.pool.begin().await?;
            for (schluessel, version, zeit, inhalt) in zeilen {
                sqlx::query(
                    "INSERT INTO ioc_suche (quelle_id, schluessel, zeit, marken, version_von)
                     VALUES ($1, $2, $3, $4, $5)
                     ON CONFLICT (quelle_id, schluessel) DO UPDATE SET
                         zeit = EXCLUDED.zeit, marken = EXCLUDED.marken,
                         version_von = EXCLUDED.version_von
                     WHERE ioc_suche.version_von < EXCLUDED.version_von",
                )
                .bind(quelle)
                .bind(schluessel)
                .bind(zeit)
                .bind(marken(&inhalt))
                .bind(version)
                .execute(&mut *tx)
                .await?;
                gesamt += 1;
            }
            tx.commit().await?;
            if !voll {
                break;
            }
        }
        Ok(gesamt)
    }

    /// Sätze dieser Quellen, deren aktuelle Version noch fehlt; Quellen ohne
    /// Rückstand fehlen.
    pub async fn ioc_suche_ausstehend(&self, quellen: &[String]) -> Ergebnis<Vec<(String, i64)>> {
        Ok(sqlx::query_as(
            "SELECT s.quelle_id, count(*) FROM rohsatz_stand s
             LEFT JOIN ioc_suche i
                    ON i.quelle_id = s.quelle_id AND i.schluessel = s.schluessel
             WHERE s.quelle_id = ANY($1)
               AND (i.schluessel IS NULL OR i.version_von < s.version_von)
             GROUP BY s.quelle_id ORDER BY s.quelle_id",
        )
        .bind(quellen)
        .fetch_all(&self.pool)
        .await?)
    }

    /// Sätze mit einer der `marken` (engste zuerst), höchstens `limit`: engste
    /// Beziehung zuerst, darin die neuesten.
    pub async fn ioc_suchen(
        &self,
        quellen: &[String],
        marken: &[String],
        limit: i64,
    ) -> Ergebnis<Vec<IocTreffer>> {
        Ok(sqlx::query_as(
            "SELECT t.quelle_id, t.schluessel, t.zeit, t.rang, r.inhalt
               FROM (SELECT i.quelle_id, i.schluessel, i.zeit, i.version_von,
                            (SELECT min(array_position($2::text[], m))
                               FROM unnest(i.marken) m) AS rang
                       FROM ioc_suche i
                      WHERE i.marken && $2::text[] AND i.quelle_id = ANY($1)
                      ORDER BY rang, i.zeit DESC NULLS LAST, i.quelle_id, i.schluessel
                      LIMIT $3) t
               JOIN rohsatz r ON r.quelle_id = t.quelle_id AND r.schluessel = t.schluessel
                             AND r.abgerufen_von = t.version_von
              ORDER BY t.rang, t.zeit DESC NULLS LAST, t.quelle_id, t.schluessel",
        )
        .bind(quellen)
        .bind(marken)
        .bind(limit)
        .fetch_all(&self.pool)
        .await?)
    }

    /// Treffer je Quelle und Rang der engsten Marke (wie [`IocTreffer::rang`]).
    pub async fn ioc_suche_zaehlen(
        &self,
        quellen: &[String],
        marken: &[String],
    ) -> Ergebnis<Vec<(String, i32, i64)>> {
        Ok(sqlx::query_as(
            "SELECT quelle_id, rang, count(*)
               FROM (SELECT i.quelle_id,
                            (SELECT min(array_position($2::text[], m))
                               FROM unnest(i.marken) m) AS rang
                       FROM ioc_suche i
                      WHERE i.marken && $2::text[] AND i.quelle_id = ANY($1)) t
              GROUP BY quelle_id, rang ORDER BY quelle_id, rang",
        )
        .bind(quellen)
        .bind(marken)
        .fetch_all(&self.pool)
        .await?)
    }
}
