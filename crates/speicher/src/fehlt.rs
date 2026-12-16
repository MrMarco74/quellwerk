//! Merkliste von Schlüsseln, die eine Quelle nicht kennt (z. B. CVE.org 404),
//! mit Rückoff für den nächsten Versuch.

use time::OffsetDateTime;

use crate::{Ergebnis, Speicher};

/// Tage bis zum nächsten Versuch nach dem 1., 2., 3. Fehlschlag; danach gilt
/// der letzte Wert (wöchentlich).
pub const FEHLT_RUECKOFF_TAGE: [i32; 3] = [1, 3, 7];

/// Wartezeit nach dem `anzahl`-ten Fehlschlag (ab 1).
pub fn fehlt_wartezeit(anzahl: u32) -> time::Duration {
    let i = (anzahl.max(1) as usize - 1).min(FEHLT_RUECKOFF_TAGE.len() - 1);
    time::Duration::days(i64::from(FEHLT_RUECKOFF_TAGE[i]))
}

impl Speicher {
    /// Merkt sich, dass `quelle` den Schlüssel zur Zeit `zeit` nicht kannte.
    /// Liefert die Zahl der Fehlschläge in Folge und den nächsten Versuch.
    pub async fn fehlt_melden(
        &self,
        quelle: &str,
        schluessel: &str,
        zeit: OffsetDateTime,
    ) -> Ergebnis<(i32, OffsetDateTime)> {
        Ok(sqlx::query_as(
            "INSERT INTO schluessel_fehlt
                    (quelle_id, schluessel, erstmals, zuletzt, anzahl, naechster_versuch)
             VALUES ($1, $2, $3, $3, 1, $3 + make_interval(days => ($4::int[])[1]))
             ON CONFLICT (quelle_id, schluessel) DO UPDATE SET
                zuletzt = EXCLUDED.zuletzt,
                anzahl = schluessel_fehlt.anzahl + 1,
                naechster_versuch = EXCLUDED.zuletzt + make_interval(days =>
                    ($4::int[])[least(schluessel_fehlt.anzahl + 1, cardinality($4::int[]))])
             RETURNING anzahl, naechster_versuch",
        )
        .bind(quelle)
        .bind(schluessel)
        .bind(zeit)
        .bind(FEHLT_RUECKOFF_TAGE.as_slice())
        .fetch_one(&self.pool)
        .await?)
    }

    /// Entfernt Merkzeilen von `quelle`, zu denen es inzwischen einen
    /// Datensatz aus einem echten Abruf gibt (ein Importsatz zählt nicht, sonst
    /// verlöre eine unbekannte importierte CVE ihren Rückoff). Liefert die Zahl
    /// entfernter Zeilen.
    pub async fn fehlt_bereinigen(&self, quelle: &str) -> Ergebnis<u64> {
        Ok(sqlx::query(
            "DELETE FROM schluessel_fehlt f USING rohsatz_stand s, rohsatz r
              WHERE f.quelle_id = $1 AND s.quelle_id = f.quelle_id
                AND s.schluessel = f.schluessel
                AND r.quelle_id = s.quelle_id AND r.schluessel = s.schluessel
                AND r.abgerufen_von = s.version_von AND NOT (r.inhalt ? $2)",
        )
        .bind(quelle)
        .bind(crate::import::MARKE)
        .execute(&self.pool)
        .await?
        .rows_affected())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rueckoff_1_3_7_dann_woechentlich() {
        let tage: Vec<i64> = (1..=6).map(|n| fehlt_wartezeit(n).whole_days()).collect();
        assert_eq!(tage, [1, 3, 7, 7, 7, 7]);
        assert_eq!(fehlt_wartezeit(0).whole_days(), 1);
    }
}
