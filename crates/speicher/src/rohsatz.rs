//! Rohsätze: Schreibregel "nur Änderungen" und die vier Abfragen
//! aktuell, am Stichtag (Abrufzeit), Zeitreihe (Quellzeit), Änderungen seit.

use serde_json::Value;
use time::OffsetDateTime;

use std::collections::HashMap;
use std::collections::hash_map::Entry;

use sqlx::{Postgres, Transaction};

use crate::{Ergebnis, Fehler, Speicher, pruefsumme};

/// Ein Datensatz, wie ihn ein Parser liefert.
#[derive(Debug, Clone)]
pub struct NeuerRohsatz {
    pub quelle_id: String,
    /// Stabiler Schlüssel je Quelle, z. B. die CVE-ID.
    pub schluessel: String,
    /// Zeit laut Quelle, falls bekannt.
    pub quellzeit: Option<OffsetDateTime>,
    pub inhalt: Value,
    /// Herkunft: gelieferte Datei, aus der der Satz zerlegt wurde.
    pub rohdatei_id: Option<i64>,
}

/// Eine gespeicherte Version eines Datensatzes.
#[derive(Debug, Clone, PartialEq, sqlx::FromRow)]
pub struct Rohsatz {
    pub quelle_id: String,
    pub schluessel: String,
    /// Abrufzeit, ab der dieser Inhalt galt.
    pub abgerufen_von: OffsetDateTime,
    /// Ende der Gültigkeit: bei abgelösten Versionen das `abgerufen_von` der
    /// nächsten Version (ausschließlich), bei der jüngsten Version der letzte
    /// Abruf, der sie noch gesehen hat (`zuletzt_gesehen`).
    pub abgerufen_bis: OffsetDateTime,
    /// Ist dies die jüngste Version?
    pub aktuell: bool,
    pub quellzeit: Option<OffsetDateTime>,
    pub inhalt: Value,
    pub pruefsumme: Vec<u8>,
    pub rohdatei_id: Option<i64>,
}

/// Ergebnis eines Schreibvorgangs.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SchreibErgebnis {
    /// Neue Versionen (neuer Schlüssel oder geänderter Inhalt).
    pub neu: u64,
    /// Unverändert; nur `zuletzt_gesehen` fortgeschrieben.
    pub unveraendert: u64,
    /// Doppelte Schlüssel im selben Aufruf, verworfen (der letzte gewinnt).
    pub doppelt: u64,
}

/// Spalten einer Version samt abgeleitetem Gültigkeitsende. Erwartet die
/// Aliase `r` (rohsatz) und `s` (rohsatz_stand). Als Makro, damit die Abfragen
/// per `concat!` statische Strings bleiben (keine dynamischen SQL-Texte).
macro_rules! version_spalten {
    () => {
        "
    r.quelle_id, r.schluessel, r.abgerufen_von,
    COALESCE(
        (SELECT n.abgerufen_von FROM rohsatz n
          WHERE n.quelle_id = r.quelle_id AND n.schluessel = r.schluessel
            AND n.abgerufen_von > r.abgerufen_von
          ORDER BY n.abgerufen_von LIMIT 1),
        s.zuletzt_gesehen) AS abgerufen_bis,
    (s.version_von = r.abgerufen_von) AS aktuell,
    r.quellzeit, r.inhalt, r.pruefsumme, r.rohdatei_id"
    };
}

/// Zeilen je Anweisung beim Stapelschreiben (eine Transaktion für alle).
const STAPEL: usize = 10_000;

/// Doppelte Schlüssel eines Abrufs entfernen; der letzte gewinnt.
/// Liefert die verbleibenden Sätze (Reihenfolge des ersten Auftretens) und die
/// Zahl der verworfenen Duplikate.
pub(crate) fn doppelte_entfernen(saetze: &[NeuerRohsatz]) -> (Vec<&NeuerRohsatz>, u64) {
    let mut position: HashMap<(&str, &str), usize> = HashMap::with_capacity(saetze.len());
    let mut eindeutig: Vec<&NeuerRohsatz> = Vec::with_capacity(saetze.len());
    for satz in saetze {
        match position.entry((satz.quelle_id.as_str(), satz.schluessel.as_str())) {
            Entry::Occupied(e) => eindeutig[*e.get()] = satz,
            Entry::Vacant(e) => {
                e.insert(eindeutig.len());
                eindeutig.push(satz);
            }
        }
    }
    let doppelt = (saetze.len() - eindeutig.len()) as u64;
    (eindeutig, doppelt)
}

impl Speicher {
    /// Schreibt die Sätze eines Abrufs zur Abrufzeit `abgerufen_am`.
    ///
    /// Neuer `rohsatz` nur bei neuem Schlüssel oder geänderter Prüfsumme; sonst
    /// wird nur `zuletzt_gesehen` fortgeschrieben. Doppelte Schlüssel im selben
    /// Aufruf: der letzte gewinnt (Warnung mit Anzahl). Geschrieben wird in
    /// Stapeln (`UNNEST`), alles in einer Transaktion.
    pub async fn rohsaetze_schreiben(
        &self,
        abgerufen_am: OffsetDateTime,
        saetze: &[NeuerRohsatz],
    ) -> Ergebnis<SchreibErgebnis> {
        let (saetze, doppelt) = doppelte_entfernen(saetze);
        if doppelt > 0 {
            tracing::warn!(doppelt, "doppelte Schlüssel im Abruf, der letzte gewinnt");
        }
        let mut ergebnis = SchreibErgebnis {
            doppelt,
            ..Default::default()
        };
        let mut tx = self.pool.begin().await?;
        for stapel in saetze.chunks(STAPEL) {
            let e = stapel_schreiben(&mut tx, abgerufen_am, stapel).await?;
            ergebnis.neu += e.neu;
            ergebnis.unveraendert += e.unveraendert;
        }
        tx.commit().await?;
        Ok(ergebnis)
    }

    /// Jüngste Version eines Datensatzes.
    pub async fn aktuell(&self, quelle: &str, schluessel: &str) -> Ergebnis<Option<Rohsatz>> {
        let sql = concat!(
            "SELECT ",
            version_spalten!(),
            "
               FROM rohsatz_stand s
               JOIN rohsatz r ON r.quelle_id = s.quelle_id AND r.schluessel = s.schluessel
                             AND r.abgerufen_von = s.version_von
              WHERE s.quelle_id = $1 AND s.schluessel = $2"
        );
        Ok(sqlx::query_as(sql)
            .bind(quelle)
            .bind(schluessel)
            .fetch_optional(&self.pool)
            .await?)
    }

    /// Stand eines Datensatzes am Stichtag nach Abrufzeit: die Version, die
    /// quellwerk zu `stichtag` gekannt hat (`abgerufen_von <= stichtag`).
    pub async fn am_stichtag(
        &self,
        quelle: &str,
        schluessel: &str,
        stichtag: OffsetDateTime,
    ) -> Ergebnis<Option<Rohsatz>> {
        let sql = concat!(
            "SELECT ",
            version_spalten!(),
            "
               FROM rohsatz r
               JOIN rohsatz_stand s ON s.quelle_id = r.quelle_id AND s.schluessel = r.schluessel
              WHERE r.quelle_id = $1 AND r.schluessel = $2 AND r.abgerufen_von <= $3
              ORDER BY r.abgerufen_von DESC
              LIMIT 1"
        );
        Ok(sqlx::query_as(sql)
            .bind(quelle)
            .bind(schluessel)
            .bind(stichtag)
            .fetch_optional(&self.pool)
            .await?)
    }

    /// Stand aller Datensätze einer Quelle am Stichtag (nach Abrufzeit),
    /// höchstens `limit` Sätze (nach Schlüssel).
    pub async fn quelle_am_stichtag(
        &self,
        quelle: &str,
        stichtag: OffsetDateTime,
        limit: i64,
    ) -> Ergebnis<Vec<Rohsatz>> {
        let sql = concat!(
            "SELECT DISTINCT ON (r.schluessel) ",
            version_spalten!(),
            "
               FROM rohsatz r
               JOIN rohsatz_stand s ON s.quelle_id = r.quelle_id AND s.schluessel = r.schluessel
              WHERE r.quelle_id = $1 AND r.abgerufen_von <= $2
              ORDER BY r.schluessel, r.abgerufen_von DESC
              LIMIT $3"
        );
        Ok(sqlx::query_as(sql)
            .bind(quelle)
            .bind(stichtag)
            .bind(limit)
            .fetch_all(&self.pool)
            .await?)
    }

    /// Zeitreihe nach Quellzeit im Fenster `[von, bis)`, optional für einen
    /// Schlüssel und nur für Schlüssel mit `praefix`. Versionen ohne Quellzeit
    /// fehlen. Sortiert nach `(quellzeit, schluessel, abgerufen_von)`; mit
    /// `nach` (letzte Zeile der Vorseite) beginnt die Seite strikt danach.
    /// Höchstens `limit` Sätze.
    pub async fn zeitreihe(
        &self,
        quelle: &str,
        filter: &SatzFilter<'_>,
        von: OffsetDateTime,
        bis: OffsetDateTime,
        nach: Option<&ZeitreiheCursor>,
        limit: i64,
    ) -> Ergebnis<Vec<Rohsatz>> {
        let sql = concat!(
            "SELECT ",
            version_spalten!(),
            "
               FROM rohsatz r
               JOIN rohsatz_stand s ON s.quelle_id = r.quelle_id AND s.schluessel = r.schluessel
              WHERE r.quelle_id = $1 AND ($2::text IS NULL OR r.schluessel = $2)
                AND ($3::text IS NULL OR starts_with(r.schluessel, $3))
                AND r.quellzeit >= $4 AND r.quellzeit < $5
                AND ($6::timestamptz IS NULL
                     OR (r.quellzeit, r.schluessel, r.abgerufen_von) > ($6::timestamptz, $7::text, $8::timestamptz))
              ORDER BY r.quellzeit, r.schluessel, r.abgerufen_von
              LIMIT $9"
        );
        Ok(sqlx::query_as(sql)
            .bind(quelle)
            .bind(filter.schluessel)
            .bind(filter.praefix)
            .bind(von)
            .bind(bis)
            .bind(nach.map(|c| c.quellzeit))
            .bind(nach.map(|c| c.schluessel.as_str()))
            .bind(nach.map(|c| c.abgerufen_von))
            .bind(limit)
            .fetch_all(&self.pool)
            .await?)
    }

    /// Versionen einer Quelle, die nach `seit` (Abrufzeit) entstanden sind,
    /// älteste zuerst (`abgerufen_von, schluessel`), höchstens `limit`, nur
    /// Schlüssel mit `praefix`.
    ///
    /// Alle Sätze eines Abrufs teilen sich dasselbe `abgerufen_von`. Ohne
    /// `nach_schluessel` gilt `abgerufen_von > seit`; mit `nach_schluessel`
    /// (letzte Zeile der Vorseite, `seit` = deren Abrufzeit) beginnt die Seite
    /// strikt nach `(seit, nach_schluessel)`. So geht beim Blättern nichts
    /// verloren, auch wenn ein Abruf mehr als `limit` Versionen erzeugt hat.
    pub async fn aenderungen_seit(
        &self,
        quelle: &str,
        seit: OffsetDateTime,
        nach_schluessel: Option<&str>,
        praefix: Option<&str>,
        limit: i64,
    ) -> Ergebnis<Vec<Rohsatz>> {
        let sql = concat!(
            "SELECT ",
            version_spalten!(),
            "
               FROM rohsatz r
               JOIN rohsatz_stand s ON s.quelle_id = r.quelle_id AND s.schluessel = r.schluessel
              WHERE r.quelle_id = $1
                AND (($3::text IS NULL AND r.abgerufen_von > $2)
                     OR ($3::text IS NOT NULL AND (r.abgerufen_von, r.schluessel) > ($2, $3)))
                AND ($4::text IS NULL OR starts_with(r.schluessel, $4))
              ORDER BY r.abgerufen_von, r.schluessel
              LIMIT $5"
        );
        Ok(sqlx::query_as(sql)
            .bind(quelle)
            .bind(seit)
            .bind(nach_schluessel)
            .bind(praefix)
            .bind(limit)
            .fetch_all(&self.pool)
            .await?)
    }
}

/// Filter auf Schlüssel für Listenabfragen.
#[derive(Debug, Clone, Copy, Default)]
pub struct SatzFilter<'a> {
    /// Genau dieser Schlüssel.
    pub schluessel: Option<&'a str>,
    /// Nur Schlüssel mit diesem Anfang, z. B. `CVE-` (ohne `quartal:*`).
    pub praefix: Option<&'a str>,
}

/// Letzte Zeile einer Seite der Zeitreihe; die nächste Seite beginnt danach.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ZeitreiheCursor {
    pub quellzeit: OffsetDateTime,
    pub schluessel: String,
    pub abgerufen_von: OffsetDateTime,
}

impl Speicher {
    /// Schlüssel der Quelle `basis` (z. B. KEV-CVEs), die in der Quelle `ziel`
    /// fehlen oder dort zuletzt vor `grenze` gesehen wurden. Grundlage des
    /// Folgeabrufs CVE.org für alle KEV-CVEs. Fehlende, die `ziel` zuletzt
    /// nicht kannte (`schluessel_fehlt`), erst wieder ab ihrem nächsten
    /// Versuch (bezogen auf `jetzt`).
    pub async fn schluessel_faellig(
        &self,
        basis: &str,
        ziel: &str,
        grenze: OffsetDateTime,
        jetzt: OffsetDateTime,
    ) -> Ergebnis<Vec<String>> {
        let zeilen: Vec<(String,)> = sqlx::query_as(
            "SELECT b.schluessel
               FROM rohsatz_stand b
               LEFT JOIN rohsatz_stand z ON z.quelle_id = $2 AND z.schluessel = b.schluessel
              WHERE b.quelle_id = $1
                AND ((z.schluessel IS NULL AND NOT EXISTS (
                         SELECT 1 FROM schluessel_fehlt f
                          WHERE f.quelle_id = $2 AND f.schluessel = b.schluessel
                            AND f.naechster_versuch > $4))
                     OR z.zuletzt_gesehen < $3)
              ORDER BY b.schluessel",
        )
        .bind(basis)
        .bind(ziel)
        .bind(grenze)
        .bind(jetzt)
        .fetch_all(&self.pool)
        .await?;
        Ok(zeilen.into_iter().map(|(s,)| s).collect())
    }
}

/// Ein Stapel: bestehende Stände sperren und lesen, dann unveränderte
/// fortschreiben, neue Versionen anhängen und Stände nachziehen.
pub(crate) async fn stapel_schreiben(
    tx: &mut Transaction<'static, Postgres>,
    abgerufen_am: OffsetDateTime,
    stapel: &[&NeuerRohsatz],
) -> Ergebnis<SchreibErgebnis> {
    let quellen: Vec<&str> = stapel.iter().map(|s| s.quelle_id.as_str()).collect();
    let schluessel: Vec<&str> = stapel.iter().map(|s| s.schluessel.as_str()).collect();

    let staende: Vec<(String, String, Vec<u8>, OffsetDateTime)> = sqlx::query_as(
        "SELECT s.quelle_id, s.schluessel, s.pruefsumme, s.version_von
           FROM rohsatz_stand s
           JOIN UNNEST($1::text[], $2::text[]) AS u(quelle_id, schluessel)
             ON s.quelle_id = u.quelle_id AND s.schluessel = u.schluessel
            FOR UPDATE OF s",
    )
    .bind(&quellen)
    .bind(&schluessel)
    .fetch_all(&mut **tx)
    .await?;
    let staende: HashMap<(String, String), (Vec<u8>, OffsetDateTime)> = staende
        .into_iter()
        .map(|(q, k, p, v)| ((q, k), (p, v)))
        .collect();

    let mut gleich_q = Vec::new();
    let mut gleich_k = Vec::new();
    let mut neu: Vec<(&NeuerRohsatz, [u8; 32])> = Vec::new();
    for satz in stapel {
        let summe = pruefsumme(&satz.inhalt);
        let stand = staende.get(&(satz.quelle_id.clone(), satz.schluessel.clone()));
        if let Some((alt_summe, version_von)) = stand {
            if abgerufen_am < *version_von {
                return Err(Fehler::Rueckdatiert {
                    quelle: satz.quelle_id.clone(),
                    schluessel: satz.schluessel.clone(),
                    abgerufen_am,
                    stand: *version_von,
                });
            }
            if alt_summe.as_slice() == summe.as_slice() {
                gleich_q.push(satz.quelle_id.as_str());
                gleich_k.push(satz.schluessel.as_str());
                continue;
            }
            if abgerufen_am == *version_von {
                // rohsatz ist nur anhängend; eine zweite, andere Version zur
                // selben Abrufzeit hätte denselben Primärschlüssel.
                return Err(Fehler::GleicheAbrufzeit {
                    quelle: satz.quelle_id.clone(),
                    schluessel: satz.schluessel.clone(),
                    abgerufen_am,
                });
            }
        }
        neu.push((satz, summe));
    }

    if !gleich_q.is_empty() {
        sqlx::query(
            "UPDATE rohsatz_stand s
                SET zuletzt_gesehen = GREATEST(s.zuletzt_gesehen, $3)
               FROM UNNEST($1::text[], $2::text[]) AS u(quelle_id, schluessel)
              WHERE s.quelle_id = u.quelle_id AND s.schluessel = u.schluessel",
        )
        .bind(&gleich_q)
        .bind(&gleich_k)
        .bind(abgerufen_am)
        .execute(&mut **tx)
        .await?;
    }

    if !neu.is_empty() {
        let q: Vec<&str> = neu.iter().map(|(s, _)| s.quelle_id.as_str()).collect();
        let k: Vec<&str> = neu.iter().map(|(s, _)| s.schluessel.as_str()).collect();
        let quellzeit: Vec<Option<OffsetDateTime>> = neu.iter().map(|(s, _)| s.quellzeit).collect();
        let inhalt: Vec<&Value> = neu.iter().map(|(s, _)| &s.inhalt).collect();
        let summen: Vec<&[u8]> = neu.iter().map(|(_, p)| p.as_slice()).collect();
        let rohdatei: Vec<Option<i64>> = neu.iter().map(|(s, _)| s.rohdatei_id).collect();

        sqlx::query(
            "INSERT INTO rohsatz
                (quelle_id, schluessel, abgerufen_von, quellzeit, inhalt, pruefsumme, rohdatei_id)
             SELECT u.quelle_id, u.schluessel, $3, u.quellzeit, u.inhalt, u.pruefsumme, u.rohdatei_id
               FROM UNNEST($1::text[], $2::text[], $4::timestamptz[], $5::jsonb[], $6::bytea[], $7::int8[])
                    AS u(quelle_id, schluessel, quellzeit, inhalt, pruefsumme, rohdatei_id)",
        )
        .bind(&q)
        .bind(&k)
        .bind(abgerufen_am)
        .bind(&quellzeit)
        .bind(&inhalt)
        .bind(&summen)
        .bind(&rohdatei)
        .execute(&mut **tx)
        .await?;

        sqlx::query(
            "INSERT INTO rohsatz_stand
                (quelle_id, schluessel, pruefsumme, version_von, erstmals_gesehen, zuletzt_gesehen)
             SELECT u.quelle_id, u.schluessel, u.pruefsumme, $3, $3, $3
               FROM UNNEST($1::text[], $2::text[], $4::bytea[]) AS u(quelle_id, schluessel, pruefsumme)
             ON CONFLICT (quelle_id, schluessel) DO UPDATE SET
                pruefsumme = EXCLUDED.pruefsumme,
                version_von = EXCLUDED.version_von,
                zuletzt_gesehen = EXCLUDED.zuletzt_gesehen",
        )
        .bind(&q)
        .bind(&k)
        .bind(abgerufen_am)
        .bind(&summen)
        .execute(&mut **tx)
        .await?;
    }

    Ok(SchreibErgebnis {
        neu: neu.len() as u64,
        unveraendert: gleich_q.len() as u64,
        doppelt: 0,
    })
}
