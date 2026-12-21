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
    /// Fehlertext nur, solange der Fehler noch aktuell ist: nach dem letzten
    /// Erfolg aufgetreten (oder es gab nie einen Erfolg). Der Text bleibt in der
    /// Datenbank stehen, wenn ein spaeterer Abruf wieder klappt.
    pub fn aktueller_fehlertext(&self) -> Option<&str> {
        let aktuell = match (self.letzter_fehler, self.letzter_erfolg) {
            (Some(f), Some(e)) => f > e,
            _ => true,
        };
        self.fehlertext.as_deref().filter(|_| aktuell)
    }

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

#[cfg(test)]
mod tests_fehlertext {
    use super::Frische;
    use time::macros::datetime;

    fn f(fehler: Option<time::OffsetDateTime>, erfolg: Option<time::OffsetDateTime>) -> Frische {
        Frische {
            quelle_id: "q".into(),
            letzter_versuch: None,
            letzter_erfolg: erfolg,
            letzter_fehler: fehler,
            fehlertext: Some("HTTP 403".into()),
            fehler_in_folge: 0,
        }
    }

    #[test]
    fn alter_fehler_nach_erfolg_wird_nicht_gezeigt() {
        let x = f(
            Some(datetime!(2026-12-20 10:00 UTC)),
            Some(datetime!(2026-12-20 12:00 UTC)),
        );
        assert_eq!(x.aktueller_fehlertext(), None);
    }

    #[test]
    fn fehler_nach_erfolg_wird_gezeigt() {
        let x = f(
            Some(datetime!(2026-12-20 13:00 UTC)),
            Some(datetime!(2026-12-20 12:00 UTC)),
        );
        assert_eq!(x.aktueller_fehlertext(), Some("HTTP 403"));
    }

    #[test]
    fn ohne_erfolg_wird_gezeigt() {
        let x = f(Some(datetime!(2026-12-20 13:00 UTC)), None);
        assert_eq!(x.aktueller_fehlertext(), Some("HTTP 403"));
    }
}
