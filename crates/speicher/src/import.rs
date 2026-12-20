//! Erstbestand (Entwurf §8, S1-M8): Rohsätze und Bewertungen aus vorhandenen
//! Daten anderer Werkzeuge übernehmen.
//!
//! Zwei Schutzregeln:
//! - **Echte Abrufe haben Vorrang.** Ein Importsatz wird nur geschrieben, wenn
//!   der Schlüssel noch keinen Stand hat oder dessen jüngste Version selbst ein
//!   Import ist (Marke [`MARKE`] im Inhalt) und nicht jünger als der Stand des
//!   Imports. Einen echten Abruf überschreibt ein Import nie, auch nicht mit
//!   jüngerem Stand.
//! - **Wiederholbar.** Gleicher Inhalt zum gleichen Stand ergibt keine neue
//!   Version; eine Bewertung mit gleichem Gegenstand, gleicher Art, gleichem
//!   Zeitpunkt und gleichem Inhalt wird nicht noch einmal angehängt.
//!
//! Der nächste echte Abruf schreibt normal über [`Speicher::rohsaetze_schreiben`]:
//! sein Inhalt trägt keine Marke, also entsteht eine neue Version und der Import
//! bleibt in der Historie.

use std::collections::HashSet;

use serde_json::Value;
use time::OffsetDateTime;

use crate::bewertung::NeueBewertung;
use crate::rohsatz::{NeuerRohsatz, stapel_schreiben};
use crate::{Ergebnis, Speicher};

/// Feldname der Importmarke im Inhalt eines Rohsatzes.
pub const MARKE: &str = "quellwerk_import";

/// Zeilen je Abfrage beim Prüfen der vorhandenen Stände.
const STAPEL: usize = 10_000;

/// Ergebnis eines Rohsatz-Imports.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ImportErgebnis {
    /// Neue Versionen (neuer Schlüssel oder geänderter Importinhalt).
    pub neu: u64,
    /// Gleicher Inhalt war schon da (z. B. zweiter Lauf).
    pub unveraendert: u64,
    /// Übersprungen: jüngste Version stammt aus einem echten Abruf.
    pub echter_abruf: u64,
    /// Übersprungen: ein jüngerer Import liegt schon vor.
    pub juengerer_import: u64,
    /// Doppelte Schlüssel im Aufruf (der letzte gewinnt).
    pub doppelt: u64,
}

/// Abgleich eines Imports gegen die Datenbank.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ImportAbgleich {
    /// Schlüssel, deren jüngste Version ein Import ist.
    pub import_aktuell: u64,
    /// Schlüssel, deren jüngste Version aus einem echten Abruf stammt.
    pub echt_aktuell: u64,
    /// Schlüssel ohne Stand.
    pub fehlt: u64,
}

impl Speicher {
    /// Schlüssel von `ziel`, deren jüngste Version ein Import ist (noch kein
    /// echter Abruf): sofort fällig, unabhängig vom Alter, höchstens `limit`
    /// je Aufruf (aufsteigend nach Schlüssel). Merkzeilen unbekannter Schlüssel
    /// (`schluessel_fehlt`) gelten wie beim KEV-Folgeabruf. Nach dem ersten
    /// echten Abruf trägt die jüngste Version keine Marke mehr; dann gilt nur
    /// noch die normale Regel.
    pub async fn import_faellig(
        &self,
        ziel: &str,
        jetzt: OffsetDateTime,
        limit: i64,
    ) -> Ergebnis<Vec<String>> {
        let zeilen: Vec<(String,)> = sqlx::query_as(
            "SELECT s.schluessel
               FROM rohsatz_stand s
               JOIN rohsatz r ON r.quelle_id = s.quelle_id AND r.schluessel = s.schluessel
                             AND r.abgerufen_von = s.version_von
              WHERE s.quelle_id = $1 AND r.inhalt ? $2
                AND NOT EXISTS (
                    SELECT 1 FROM schluessel_fehlt f
                     WHERE f.quelle_id = $1 AND f.schluessel = s.schluessel
                       AND f.naechster_versuch > $3)
              ORDER BY s.schluessel
              LIMIT $4",
        )
        .bind(ziel)
        .bind(MARKE)
        .bind(jetzt)
        .bind(limit)
        .fetch_all(&self.pool)
        .await?;
        Ok(zeilen.into_iter().map(|(k,)| k).collect())
    }

    /// Legt eine Quelle mit Platzhalter-Stammdaten an, falls sie fehlt. Die
    /// richtigen Stammdaten schreibt der Dienst beim Start aus der Konfiguration
    /// (`quelle_speichern`); vorhandene werden hier nie geändert.
    pub async fn quelle_sicherstellen(&self, id: &str) -> Ergebnis<bool> {
        let r = sqlx::query(
            "INSERT INTO quelle (id, name, anbieter) VALUES ($1, $1, 'unbekannt')
             ON CONFLICT (id) DO NOTHING",
        )
        .bind(id)
        .execute(&self.pool)
        .await?;
        Ok(r.rows_affected() == 1)
    }

    /// Schreibt Importsätze zum Stand `stand` (Abrufzeitachse). Jeder Inhalt
    /// muss die Marke [`MARKE`] tragen, sonst wäre er von einem echten Abruf
    /// nicht zu unterscheiden. Alles in einer Transaktion.
    pub async fn rohsaetze_importieren(
        &self,
        stand: OffsetDateTime,
        saetze: &[NeuerRohsatz],
    ) -> Ergebnis<ImportErgebnis> {
        assert!(
            saetze.iter().all(|s| s.inhalt.get(MARKE).is_some()),
            "Importsatz ohne Marke {MARKE}"
        );
        let (saetze, doppelt) = crate::rohsatz::doppelte_entfernen(saetze);
        let mut ergebnis = ImportErgebnis {
            doppelt,
            ..Default::default()
        };
        crate::rohsatz::objekte_vorab_anlegen(&self.pool, saetze.iter().copied()).await?;
        let mut tx = self.pool.begin().await?;
        for stapel in saetze.chunks(STAPEL) {
            let q: Vec<&str> = stapel.iter().map(|s| s.quelle_id.as_str()).collect();
            let k: Vec<&str> = stapel.iter().map(|s| s.schluessel.as_str()).collect();
            // Vorhandene Stände sperren; jüngste Version: Import oder echt?
            let staende: Vec<(String, String, OffsetDateTime, bool)> = sqlx::query_as(
                "SELECT s.quelle_id, s.schluessel, s.version_von, (r.inhalt ? $3) AS import
                   FROM rohsatz_stand s
                   JOIN UNNEST($1::text[], $2::text[]) AS u(quelle_id, schluessel)
                     ON s.quelle_id = u.quelle_id AND s.schluessel = u.schluessel
                   JOIN rohsatz r ON r.quelle_id = s.quelle_id AND r.schluessel = s.schluessel
                                 AND r.abgerufen_von = s.version_von
                    FOR UPDATE OF s",
            )
            .bind(&q)
            .bind(&k)
            .bind(MARKE)
            .fetch_all(&mut *tx)
            .await?;
            let mut echt = HashSet::new();
            let mut juenger = HashSet::new();
            for (quelle, schluessel, version_von, import) in staende {
                if !import {
                    echt.insert((quelle, schluessel));
                } else if version_von > stand {
                    juenger.insert((quelle, schluessel));
                }
            }
            let mut schreiben = Vec::with_capacity(stapel.len());
            for satz in stapel {
                let id = (satz.quelle_id.clone(), satz.schluessel.clone());
                if echt.contains(&id) {
                    ergebnis.echter_abruf += 1;
                } else if juenger.contains(&id) {
                    ergebnis.juengerer_import += 1;
                } else {
                    schreiben.push(*satz);
                }
            }
            if !schreiben.is_empty() {
                let e = stapel_schreiben(&mut tx, stand, &schreiben).await?;
                ergebnis.neu += e.neu;
                ergebnis.unveraendert += e.unveraendert;
            }
        }
        tx.commit().await?;
        Ok(ergebnis)
    }

    /// Zählt für die Schlüssel einer Quelle, ob ihre jüngste Version ein
    /// Import oder ein echter Abruf ist oder ob sie fehlen (Zählabgleich).
    pub async fn import_abgleich(
        &self,
        quelle: &str,
        schluessel: &[String],
    ) -> Ergebnis<ImportAbgleich> {
        let (import, echt, fehlt): (i64, i64, i64) = sqlx::query_as(
            "SELECT count(*) FILTER (WHERE r.inhalt ? $3),
                    count(*) FILTER (WHERE s.schluessel IS NOT NULL AND NOT (r.inhalt ? $3)),
                    count(*) FILTER (WHERE s.schluessel IS NULL)
               FROM (SELECT DISTINCT k FROM UNNEST($2::text[]) AS u(k)) u
               LEFT JOIN rohsatz_stand s ON s.quelle_id = $1 AND s.schluessel = u.k
               LEFT JOIN rohsatz r ON r.quelle_id = s.quelle_id AND r.schluessel = s.schluessel
                                  AND r.abgerufen_von = s.version_von",
        )
        .bind(quelle)
        .bind(schluessel)
        .bind(MARKE)
        .fetch_one(&self.pool)
        .await?;
        Ok(ImportAbgleich {
            import_aktuell: import as u64,
            echt_aktuell: echt as u64,
            fehlt: fehlt as u64,
        })
    }

    /// Hängt eine importierte Bewertung mit vorgegebenem Zeitpunkt an, außer
    /// eine gleiche (Werkzeug, Gegenstand, Art, Zeitpunkt, Inhalt) liegt schon
    /// vor. Liefert die Kennung der neuen Bewertung oder `None`.
    pub async fn bewertung_importieren(
        &self,
        b: &NeueBewertung,
        zeitpunkt: OffsetDateTime,
    ) -> Ergebnis<Option<i64>> {
        let mut tx = self.pool.begin().await?;
        sqlx::query("SET LOCAL ROLE quellwerk_bewerten")
            .execute(&mut *tx)
            .await?;
        // Gleichzeitige Importe derselben Bewertung nacheinander.
        sqlx::query("SELECT pg_advisory_xact_lock(hashtext($1 || '/' || $2 || '/' || $3))")
            .bind(&b.werkzeug)
            .bind(&b.gegenstand_art)
            .bind(&b.gegenstand)
            .execute(&mut *tx)
            .await?;
        let vorhanden: Option<(i64,)> = sqlx::query_as(
            "SELECT id FROM bewertung
              WHERE werkzeug = $1 AND gegenstand_art = $2 AND gegenstand = $3
                AND art = $4 AND zeitpunkt = $5 AND inhalt = $6
              LIMIT 1",
        )
        .bind(&b.werkzeug)
        .bind(&b.gegenstand_art)
        .bind(&b.gegenstand)
        .bind(&b.art)
        .bind(zeitpunkt)
        .bind(&b.inhalt)
        .fetch_optional(&mut *tx)
        .await?;
        if vorhanden.is_some() {
            return Ok(None);
        }
        let (id,): (i64,) = sqlx::query_as(
            "INSERT INTO bewertung
                (werkzeug, gegenstand_art, gegenstand, objekt_id, art, inhalt,
                 modell, judge_modell, zeitpunkt, grundlage)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
             RETURNING id",
        )
        .bind(&b.werkzeug)
        .bind(&b.gegenstand_art)
        .bind(&b.gegenstand)
        .bind(b.objekt_id)
        .bind(&b.art)
        .bind(&b.inhalt)
        .bind(&b.modell)
        .bind(&b.judge_modell)
        .bind(zeitpunkt)
        .bind(&b.grundlage)
        .fetch_one(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(Some(id))
    }

    /// Zahl der verschiedenen Gegenstände unter `gegenstaende`, zu denen das
    /// Werkzeug eine Bewertung der Art `art` hat (Zählabgleich).
    pub async fn bewertete_gegenstaende(
        &self,
        werkzeug: &str,
        gegenstand_art: &str,
        art: &str,
        gegenstaende: &[String],
    ) -> Ergebnis<u64> {
        let (n,): (i64,) = sqlx::query_as(
            "SELECT count(DISTINCT gegenstand) FROM bewertung
              WHERE werkzeug = $1 AND gegenstand_art = $2 AND art = $3
                AND gegenstand = ANY($4)",
        )
        .bind(werkzeug)
        .bind(gegenstand_art)
        .bind(art)
        .bind(gegenstaende)
        .fetch_one(&self.pool)
        .await?;
        Ok(n as u64)
    }

    /// Zahl aller Bewertungen eines Werkzeugs zu einem Gegenstand und einer Art.
    pub async fn bewertungen_zaehlen(
        &self,
        werkzeug: &str,
        gegenstand_art: &str,
        art: &str,
    ) -> Ergebnis<u64> {
        let (n,): (i64,) = sqlx::query_as(
            "SELECT count(*) FROM bewertung
              WHERE werkzeug = $1 AND gegenstand_art = $2 AND art = $3",
        )
        .bind(werkzeug)
        .bind(gegenstand_art)
        .bind(art)
        .fetch_one(&self.pool)
        .await?;
        Ok(n as u64)
    }
}

/// Prüft, ob ein Inhalt die Importmarke trägt.
pub fn ist_import(inhalt: &Value) -> bool {
    inhalt.get(MARKE).is_some()
}
