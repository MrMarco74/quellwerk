//! Frische je Quelle: letzter Versuch, letzter Erfolg, letzter Fehler.

use time::OffsetDateTime;

use crate::{Ergebnis, Speicher};

/// Frische einer Quelle.
#[derive(Debug, Clone, PartialEq, sqlx::FromRow)]
pub struct Frische {
    pub quelle_id: String,
    pub letzter_versuch: Option<OffsetDateTime>,
    pub letzter_erfolg: Option<OffsetDateTime>,
    pub letzter_fehler: Option<OffsetDateTime>,
    pub fehlertext: Option<String>,
    pub fehler_in_folge: i32,
}

impl Frische {
    /// Alter des Bestands: Zeit seit dem letzten Erfolg.
    pub fn alter(&self, jetzt: OffsetDateTime) -> Option<time::Duration> {
        self.letzter_erfolg.map(|t| jetzt - t)
    }
}

impl Speicher {
    /// Erfolgreicher Abruf zur Zeit `zeit`.
    pub async fn frische_erfolg(&self, quelle: &str, zeit: OffsetDateTime) -> Ergebnis<()> {
        sqlx::query(
            "INSERT INTO frische (quelle_id, letzter_versuch, letzter_erfolg, fehler_in_folge)
             VALUES ($1, $2, $2, 0)
             ON CONFLICT (quelle_id) DO UPDATE SET
                letzter_versuch = GREATEST(frische.letzter_versuch, EXCLUDED.letzter_versuch),
                letzter_erfolg = GREATEST(frische.letzter_erfolg, EXCLUDED.letzter_erfolg),
                fehler_in_folge = 0",
        )
        .bind(quelle)
        .bind(zeit)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    /// Fehlgeschlagener Abruf; der gespeicherte Stand bleibt unverändert.
    pub async fn frische_fehler(
        &self,
        quelle: &str,
        zeit: OffsetDateTime,
        text: &str,
    ) -> Ergebnis<()> {
        sqlx::query(
            "INSERT INTO frische (quelle_id, letzter_versuch, letzter_fehler, fehlertext, fehler_in_folge)
             VALUES ($1, $2, $2, $3, 1)
             ON CONFLICT (quelle_id) DO UPDATE SET
                letzter_versuch = GREATEST(frische.letzter_versuch, EXCLUDED.letzter_versuch),
                letzter_fehler = EXCLUDED.letzter_fehler,
                fehlertext = EXCLUDED.fehlertext,
                fehler_in_folge = frische.fehler_in_folge + 1",
        )
        .bind(quelle)
        .bind(zeit)
        .bind(text)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    /// Frische einer Quelle (`None`, wenn nie abgerufen).
    pub async fn frische(&self, quelle: &str) -> Ergebnis<Option<Frische>> {
        Ok(sqlx::query_as(
            "SELECT quelle_id, letzter_versuch, letzter_erfolg, letzter_fehler, fehlertext,
                    fehler_in_folge
               FROM frische WHERE quelle_id = $1",
        )
        .bind(quelle)
        .fetch_optional(&self.pool)
        .await?)
    }

    /// Frische aller Quellen.
    pub async fn frische_alle(&self) -> Ergebnis<Vec<Frische>> {
        Ok(sqlx::query_as(
            "SELECT quelle_id, letzter_versuch, letzter_erfolg, letzter_fehler, fehlertext,
                    fehler_in_folge
               FROM frische ORDER BY quelle_id",
        )
        .fetch_all(&self.pool)
        .await?)
    }
}
