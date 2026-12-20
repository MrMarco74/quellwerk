//! Lesende Abfragen der API: Quellen, Herkunft (Rohdateien), Objekt über alle
//! Quellen, Bewertungen, Stand der Migrationen.

use serde_json::Value;
use time::OffsetDateTime;

use crate::{Ergebnis, MIGRATIONEN, Rohsatz, Speicher};

/// Stammdaten einer Quelle, wie sie jede API-Antwort als Herkunft trägt.
#[derive(Debug, Clone, PartialEq, sqlx::FromRow)]
pub struct QuelleInfo {
    pub id: String,
    pub name: String,
    pub anbieter: String,
    /// `None` = keine Stufe.
    pub stufe: Option<String>,
    pub nutzungsbedingungen: String,
    /// Einordnung `offen`, `kommerziell` oder `grauzone`; `None` = unbekannt.
    pub nutzung: Option<String>,
}

/// Metadaten einer gelieferten Datei (Herkunft eines Rohsatzes).
#[derive(Debug, Clone, PartialEq, sqlx::FromRow)]
pub struct RohdateiInfo {
    pub id: i64,
    pub quelle_id: String,
    pub sha256: Vec<u8>,
    pub groesse: i64,
    pub herkunft_url: String,
    pub parametersatz: Value,
    pub erstmals_abgerufen: OffsetDateTime,
    pub zuletzt_abgerufen: OffsetDateTime,
}

/// Eine gespeicherte Bewertung.
#[derive(Debug, Clone, PartialEq, sqlx::FromRow)]
pub struct BewertungZeile {
    pub id: i64,
    pub werkzeug: String,
    pub gegenstand_art: String,
    pub gegenstand: String,
    pub objekt_id: Option<i64>,
    pub art: String,
    pub inhalt: Value,
    pub modell: Option<String>,
    pub judge_modell: Option<String>,
    pub zeitpunkt: OffsetDateTime,
    pub grundlage: Value,
}

/// Datenstand einer Quelle für die Übersicht der Oberfläche.
#[derive(Debug, Clone, PartialEq, sqlx::FromRow)]
pub struct Datenstand {
    pub quelle_id: String,
    /// Zahl der aktuellen Sätze (Zeilen in `rohsatz_stand`, je Schlüssel eine).
    pub saetze: i64,
    /// Jüngste Rohdatei mit neuem Inhalt (`rohdatei.erstmals_abgerufen`).
    pub letzte_aenderung: Option<OffsetDateTime>,
    /// Rohdateien auf der Platte (zstd), in Bytes, aus der letzten Messung
    /// (`quelle_speicher`); `None`, solange nicht gemessen wurde.
    pub datei_bytes: Option<i64>,
    /// Anteil der Quelle an der Datenbank samt Indizes, in Bytes, aus der
    /// letzten Messung; `None`, solange nicht gemessen wurde.
    pub db_bytes: Option<i64>,
    /// Zeitpunkt der letzten Messung des Speicherbedarfs.
    pub speicher_gemessen_am: Option<OffsetDateTime>,
    /// Median der Laufzeit fertiger Intakes der letzten 30 Tage, in Sekunden.
    pub intake_median_s: Option<f64>,
    /// Zahl der fertigen Intakes, aus denen der Median stammt.
    pub intake_fertig: i64,
    /// Offene Intakes (wartet oder läuft).
    pub intake_offen: i64,
}

/// Spalten von `rohdatei` für [`RohdateiInfo`] (Makro für statische SQL-Texte).
macro_rules! rohdatei_spalten {
    () => {
        "id, quelle_id, sha256, groesse, herkunft_url, parametersatz, \
         erstmals_abgerufen, zuletzt_abgerufen"
    };
}

/// Treffer eines Objekts: Sätze mit dem Objekt als Schlüssel (`$1`) und über
/// `objekt_quelle` verknüpfte Sätze (Objekt `$2`/`$1`). Spalten `quelle_id`,
/// `schluessel`.
macro_rules! objekt_treffer {
    () => {
        "SELECT quelle_id, schluessel FROM rohsatz_stand WHERE schluessel = $1
         UNION
         SELECT oq.quelle_id, oq.schluessel
           FROM objekt o JOIN objekt_quelle oq ON oq.objekt_id = o.id
          WHERE o.art = $2 AND o.schluessel = $1"
    };
}

impl Speicher {
    /// Alle Quellen.
    pub async fn quellen(&self) -> Ergebnis<Vec<QuelleInfo>> {
        Ok(sqlx::query_as(
            "SELECT id, name, anbieter, stufe::text AS stufe, nutzungsbedingungen,
                    nutzung
               FROM quelle ORDER BY id",
        )
        .fetch_all(&self.pool)
        .await?)
    }

    /// Rohdateien zu den Kennungen (fehlende, z. B. aufgeräumte, fehlen).
    pub async fn rohdateien_zu(&self, ids: &[i64]) -> Ergebnis<Vec<RohdateiInfo>> {
        if ids.is_empty() {
            return Ok(Vec::new());
        }
        let sql = concat!(
            "SELECT ",
            rohdatei_spalten!(),
            " FROM rohdatei WHERE id = ANY($1)"
        );
        Ok(sqlx::query_as(sql).bind(ids).fetch_all(&self.pool).await?)
    }

    /// Jüngste Rohdateien einer Quelle (nach letztem Abruf), höchstens `limit`.
    pub async fn rohdateien(&self, quelle: &str, limit: i64) -> Ergebnis<Vec<RohdateiInfo>> {
        let sql = concat!(
            "SELECT ",
            rohdatei_spalten!(),
            " FROM rohdatei WHERE quelle_id = $1
              ORDER BY zuletzt_abgerufen DESC, id DESC LIMIT $2"
        );
        Ok(sqlx::query_as(sql)
            .bind(quelle)
            .bind(limit)
            .fetch_all(&self.pool)
            .await?)
    }

    /// Datenstand aller Quellen (auch ohne Sätze), eine Abfrage für alle.
    /// Gezählt wird `rohsatz_stand` (eine Zeile je Schlüssel), nicht die
    /// komprimierte Hypertable `rohsatz`. Ausnahme EPSS: Zeilen in `epss_aktuell`.
    pub async fn datenstand(&self) -> Ergebnis<Vec<Datenstand>> {
        Ok(sqlx::query_as(
            "SELECT q.id AS quelle_id,
                    coalesce(s.n, e.n, 0) AS saetze,
                    d.letzte AS letzte_aenderung,
                    m.datei_bytes, m.db_bytes, m.gemessen_am AS speicher_gemessen_am,
                    i.median_s AS intake_median_s,
                    coalesce(i.n, 0) AS intake_fertig,
                    coalesce(o.n, 0) AS intake_offen
               FROM quelle q
               LEFT JOIN (SELECT quelle_id, count(*) AS n FROM rohsatz_stand
                           GROUP BY quelle_id) s ON s.quelle_id = q.id
               LEFT JOIN (SELECT quelle_id, max(erstmals_abgerufen) AS letzte
                            FROM rohdatei GROUP BY quelle_id) d ON d.quelle_id = q.id
               LEFT JOIN quelle_speicher m ON m.quelle_id = q.id
               -- EPSS legt keine Rohsätze an, sondern den Tagesstand in
               -- epss_aktuell (eine Zeile je CVE): den zählen.
               LEFT JOIN (SELECT 'epss'::text AS quelle_id, count(*) AS n
                            FROM epss_aktuell) e ON e.quelle_id = q.id
               LEFT JOIN (SELECT quelle_id,
                                 percentile_cont(0.5) WITHIN GROUP (ORDER BY
                                     extract(epoch FROM beendet_am - gestartet_am))::float8
                                     AS median_s,
                                 count(*) AS n
                            FROM intake
                           WHERE status = 'fertig' AND gestartet_am IS NOT NULL
                             AND beendet_am > now() - interval '30 days'
                           GROUP BY quelle_id) i ON i.quelle_id = q.id
               LEFT JOIN (SELECT quelle_id, count(*) AS n FROM intake
                           WHERE status IN ('wartet', 'laeuft')
                           GROUP BY quelle_id) o ON o.quelle_id = q.id
              ORDER BY q.id",
        )
        .fetch_all(&self.pool)
        .await?)
    }

    /// Jüngste Version je Satz für ein Objekt (z. B. eine CVE-ID):
    /// zusammengeführte Sicht ohne Urteil. Trifft Sätze mit dem Objekt als
    /// Schlüssel und Sätze, die über `objekt_quelle` damit verknüpft sind
    /// (z. B. GHSA- oder USN-Sätze zu einer CVE); eine Quelle kann so mehrere
    /// Sätze beitragen.
    pub async fn objekt_aktuell(&self, art: &str, schluessel: &str) -> Ergebnis<Vec<Rohsatz>> {
        let sql = concat!(
            "WITH t AS (",
            objekt_treffer!(),
            ") SELECT ",
            version_spalten!(),
            "
               FROM t
               JOIN rohsatz_stand s ON s.quelle_id = t.quelle_id AND s.schluessel = t.schluessel
               JOIN rohsatz r ON r.quelle_id = s.quelle_id AND r.schluessel = s.schluessel
                             AND r.abgerufen_von = s.version_von
              ORDER BY r.quelle_id, r.schluessel"
        );
        Ok(sqlx::query_as(sql)
            .bind(schluessel)
            .bind(art)
            .fetch_all(&self.pool)
            .await?)
    }

    /// Jüngste Versionen vieler Objekte aus den genannten Quellen (Sammelabfrage
    /// für Referenzdaten), sortiert nach Schlüssel und Quelle. Schlüssel ohne
    /// Satz fehlen im Ergebnis.
    pub async fn objekte_aktuell(
        &self,
        schluessel: &[String],
        quellen: &[String],
    ) -> Ergebnis<Vec<Rohsatz>> {
        if schluessel.is_empty() || quellen.is_empty() {
            return Ok(Vec::new());
        }
        let sql = concat!(
            "SELECT ",
            version_spalten!(),
            "
               FROM rohsatz_stand s
               JOIN rohsatz r ON r.quelle_id = s.quelle_id AND r.schluessel = s.schluessel
                             AND r.abgerufen_von = s.version_von
              WHERE s.schluessel = ANY($1) AND s.quelle_id = ANY($2)
              ORDER BY r.schluessel, r.quelle_id"
        );
        Ok(sqlx::query_as(sql)
            .bind(schluessel)
            .bind(quellen)
            .fetch_all(&self.pool)
            .await?)
    }

    /// Wie [`Self::objekt_aktuell`], aber die Version je Satz, die quellwerk
    /// am Stichtag (Abrufzeit) kannte. Verknüpfungen gelten unabhängig vom
    /// Stichtag (sie sind nur anhängend).
    pub async fn objekt_am_stichtag(
        &self,
        art: &str,
        schluessel: &str,
        stichtag: OffsetDateTime,
    ) -> Ergebnis<Vec<Rohsatz>> {
        let sql = concat!(
            "WITH t AS (",
            objekt_treffer!(),
            ") SELECT DISTINCT ON (r.quelle_id, r.schluessel) ",
            version_spalten!(),
            "
               FROM t
               JOIN rohsatz_stand s ON s.quelle_id = t.quelle_id AND s.schluessel = t.schluessel
               JOIN rohsatz r ON r.quelle_id = s.quelle_id AND r.schluessel = s.schluessel
              WHERE r.abgerufen_von <= $3
              ORDER BY r.quelle_id, r.schluessel, r.abgerufen_von DESC"
        );
        Ok(sqlx::query_as(sql)
            .bind(schluessel)
            .bind(art)
            .bind(stichtag)
            .fetch_all(&self.pool)
            .await?)
    }

    /// Bewertungen zu einem Gegenstand, jüngste zuerst, höchstens `limit`.
    pub async fn bewertungen(
        &self,
        gegenstand_art: &str,
        gegenstand: &str,
        limit: i64,
    ) -> Ergebnis<Vec<BewertungZeile>> {
        Ok(sqlx::query_as(
            "SELECT id, werkzeug, gegenstand_art, gegenstand, objekt_id, art, inhalt,
                    modell, judge_modell, zeitpunkt, grundlage
               FROM bewertung
              WHERE gegenstand_art = $1 AND gegenstand = $2
              ORDER BY zeitpunkt DESC, id DESC
              LIMIT $3",
        )
        .bind(gegenstand_art)
        .bind(gegenstand)
        .bind(limit)
        .fetch_all(&self.pool)
        .await?)
    }

    /// Versionen der eingebetteten Migrationen, die in der Datenbank fehlen.
    pub async fn ausstehende_migrationen(&self) -> Ergebnis<Vec<i64>> {
        let vorhanden: Vec<(i64,)> =
            match sqlx::query_as("SELECT version FROM _sqlx_migrations WHERE success")
                .fetch_all(&self.pool)
                .await
            {
                Ok(v) => v,
                // Noch nie migriert: Tabelle fehlt (42P01).
                Err(sqlx::Error::Database(e)) if e.code().as_deref() == Some("42P01") => Vec::new(),
                Err(e) => return Err(e.into()),
            };
        Ok(MIGRATIONEN
            .iter()
            .filter(|m| !m.migration_type.is_down_migration())
            .map(|m| m.version)
            .filter(|v| !vorhanden.iter().any(|(x,)| x == v))
            .collect())
    }
}
