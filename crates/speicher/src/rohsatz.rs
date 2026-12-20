//! Rohsätze: Schreibregel "nur Änderungen" und die vier Abfragen
//! aktuell, am Stichtag (Abrufzeit), Zeitreihe (Quellzeit), Änderungen seit.

use serde_json::Value;
use time::OffsetDateTime;

use std::collections::HashMap;
use std::collections::hash_map::Entry;

use sqlx::{PgPool, Postgres, Transaction};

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
        objekte_vorab_anlegen(&self.pool, saetze.iter().copied()).await?;
        let mut tx = self.pool.begin().await?;
        for stapel in saetze.chunks(STAPEL) {
            let e = stapel_schreiben(&mut tx, abgerufen_am, stapel).await?;
            ergebnis.neu += e.neu;
            ergebnis.unveraendert += e.unveraendert;
        }
        tx.commit().await?;
        Ok(ergebnis)
    }

    /// Nachtrag der CVE-Verweise für vorhandene Sätze einer Quelle: liest bis
    /// zu `stapel` aktuelle Fassungen mit Schlüssel nach `nach` (sortiert) und
    /// verknüpft sie wie beim laufenden Schreiben. Liefert gelesene Sätze, neue
    /// Verknüpfungen und den letzten Schlüssel (`None`: Quelle fertig).
    pub async fn verweise_nachtragen(
        &self,
        quelle: &str,
        nach: Option<&str>,
        stapel: i64,
    ) -> Ergebnis<(u64, u64, Option<String>)> {
        let zeilen: Vec<(String, Value)> = sqlx::query_as(
            "SELECT s.schluessel, r.inhalt
               FROM rohsatz_stand s
               JOIN rohsatz r ON r.quelle_id = s.quelle_id AND r.schluessel = s.schluessel
                             AND r.abgerufen_von = s.version_von
              WHERE s.quelle_id = $1 AND ($2::text IS NULL OR s.schluessel > $2)
              ORDER BY s.schluessel
              LIMIT $3",
        )
        .bind(quelle)
        .bind(nach)
        .bind(stapel)
        .fetch_all(&self.pool)
        .await?;
        let mut cves = Vec::new();
        let mut k: Vec<&str> = Vec::new();
        for (schluessel, inhalt) in &zeilen {
            for c in crate::verweise::cve_verweise(quelle, schluessel, inhalt) {
                cves.push(c);
                k.push(schluessel);
            }
        }
        let q = vec![quelle; k.len()];
        objekte_anlegen(&self.pool, &cves).await?;
        let mut tx = self.pool.begin().await?;
        let neu = verweise_schreiben(&mut tx, &cves, &q, &k).await?;
        tx.commit().await?;
        let letzter = (zeilen.len() as i64 >= stapel)
            .then(|| zeilen.last().map(|(s, _)| s.clone()))
            .flatten();
        Ok((zeilen.len() as u64, neu, letzter))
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

    /// Inhaltssuche: aktuelle Fassungen einer Quelle, deren Feld `text` (sonst
    /// der ganze Inhalt als JSON-Text) `text` enthält, ohne Rücksicht auf
    /// Groß-/Kleinschreibung; sortiert nach Schlüssel, nach `nach_schluessel`,
    /// höchstens `limit`. `text` wird als Teiltext gesucht (Platzhalter
    /// maskiert, [`like_teiltext`]) und nur gebunden übergeben.
    ///
    /// Kosten: geht den Stand der Quelle in Schlüsselreihenfolge durch und
    /// liest je Schlüssel nur die aktuelle Version (Primärschlüssel), bis
    /// `limit` Treffer da sind; ohne Treffer also einmal den ganzen Stand.
    /// Deshalb nur für Quellen mit überschaubarem Bestand freischalten.
    pub async fn suche(
        &self,
        quelle: &str,
        text: &str,
        nach_schluessel: Option<&str>,
        limit: i64,
    ) -> Ergebnis<Vec<Rohsatz>> {
        let sql = concat!(
            "SELECT ",
            version_spalten!(),
            "
               FROM rohsatz_stand s
               JOIN rohsatz r ON r.quelle_id = s.quelle_id AND r.schluessel = s.schluessel
                             AND r.abgerufen_von = s.version_von
              WHERE s.quelle_id = $1
                AND ($3::text IS NULL OR s.schluessel > $3)
                AND COALESCE(r.inhalt->>'text', r.inhalt::text) ILIKE $2 ESCAPE '\\'
              ORDER BY s.schluessel
              LIMIT $4"
        );
        Ok(sqlx::query_as(sql)
            .bind(quelle)
            .bind(like_teiltext(text))
            .bind(nach_schluessel)
            .bind(limit)
            .fetch_all(&self.pool)
            .await?)
    }
}

/// Muster für `ILIKE … ESCAPE '\\'`, das `text` als Teilzeichenkette sucht:
/// `\\`, `%` und `_` werden maskiert, damit Eingaben keine Platzhalter sind.
pub fn like_teiltext(text: &str) -> String {
    let mut m = String::with_capacity(text.len() + 2);
    m.push('%');
    for c in text.chars() {
        if matches!(c, '\\' | '%' | '_') {
            m.push('\\');
        }
        m.push(c);
    }
    m.push('%');
    m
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

    // CVE-Verweise neuer Fassungen (Sätze mit eigener Kennung, z. B. GHSA).
    let mut v_cve: Vec<String> = Vec::new();
    let mut v_q: Vec<&str> = Vec::new();
    let mut v_k: Vec<&str> = Vec::new();
    for (s, _) in &neu {
        for cve in crate::verweise::cve_verweise(&s.quelle_id, &s.schluessel, &s.inhalt) {
            v_cve.push(cve);
            v_q.push(&s.quelle_id);
            v_k.push(&s.schluessel);
        }
    }
    verweise_schreiben(tx, &v_cve, &v_q, &v_k).await?;

    Ok(SchreibErgebnis {
        neu: neu.len() as u64,
        unveraendert: gleich_q.len() as u64,
        doppelt: 0,
    })
}

/// Verknüpft Sätze mit CVE-Objekten (`objekt` art `cve`, `objekt_quelle`);
/// vorhandene Objekte und Verknüpfungen bleiben, wie sie sind. Die Stände der
/// Sätze müssen schon geschrieben sein (Fremdschlüssel auf `rohsatz_stand`).
/// Legt die CVE-Objekte aller Verweise in `saetze` an, in einer eigenen
/// kurzen Anweisung (sortiert, sofort festgeschrieben) vor der Transaktion
/// des Abrufs. So fügt die lange Transaktion in `objekt` nur noch vorhandene
/// Schlüssel ein: Sie wartet nicht auf andere Abrufe, und zwei Abrufe mit
/// überkreuzten neuen CVEs können sich nicht verhaken (Deadlock). Ein Objekt
/// ohne Verknüpfung (Abruf danach gescheitert) ist harmlos.
pub(crate) async fn objekte_vorab_anlegen<'a>(
    pool: &PgPool,
    saetze: impl Iterator<Item = &'a NeuerRohsatz>,
) -> Ergebnis<()> {
    let cves: Vec<String> = saetze
        .flat_map(|s| crate::verweise::cve_verweise(&s.quelle_id, &s.schluessel, &s.inhalt))
        .collect();
    objekte_anlegen(pool, &cves).await
}

/// Siehe [`objekte_vorab_anlegen`]; außerhalb jeder Transaktion aufrufen.
pub(crate) async fn objekte_anlegen(pool: &PgPool, cves: &[String]) -> Ergebnis<()> {
    if cves.is_empty() {
        return Ok(());
    }
    let mut eindeutig: Vec<&str> = cves.iter().map(String::as_str).collect();
    eindeutig.sort_unstable();
    eindeutig.dedup();
    sqlx::query(
        "INSERT INTO objekt (art, schluessel)
         SELECT 'cve', u.k FROM UNNEST($1::text[]) WITH ORDINALITY AS u(k, n)
          ORDER BY n
         ON CONFLICT (art, schluessel) DO NOTHING",
    )
    .bind(&eindeutig)
    .execute(pool)
    .await?;
    Ok(())
}

pub(crate) async fn verweise_schreiben(
    tx: &mut Transaction<'static, Postgres>,
    cves: &[String],
    quellen: &[&str],
    schluessel: &[&str],
) -> Ergebnis<u64> {
    if cves.is_empty() {
        return Ok(0);
    }
    let mut eindeutig: Vec<&str> = cves.iter().map(String::as_str).collect();
    eindeutig.sort_unstable();
    eindeutig.dedup();
    sqlx::query(
        "INSERT INTO objekt (art, schluessel)
         SELECT 'cve', u.k FROM UNNEST($1::text[]) AS u(k)
         ON CONFLICT (art, schluessel) DO NOTHING",
    )
    .bind(&eindeutig)
    .execute(&mut **tx)
    .await?;
    let n = sqlx::query(
        "INSERT INTO objekt_quelle (objekt_id, quelle_id, schluessel)
         SELECT o.id, u.quelle_id, u.schluessel
           FROM UNNEST($1::text[], $2::text[], $3::text[]) AS u(cve, quelle_id, schluessel)
           JOIN objekt o ON o.art = 'cve' AND o.schluessel = u.cve
         ON CONFLICT DO NOTHING",
    )
    .bind(cves)
    .bind(quellen)
    .bind(schluessel)
    .execute(&mut **tx)
    .await?
    .rows_affected();
    Ok(n)
}

#[cfg(test)]
mod tests {
    use super::like_teiltext;

    #[test]
    fn platzhalter_werden_maskiert() {
        assert_eq!(like_teiltext("log4j"), "%log4j%");
        assert_eq!(like_teiltext("100%"), r"%100\%%");
        assert_eq!(like_teiltext("cve_2021"), r"%cve\_2021%");
        assert_eq!(like_teiltext(r"C:\Temp"), r"%C:\\Temp%");
        assert_eq!(like_teiltext(r"%_\"), r"%\%\_\\%");
        // SQL-Zeichen bleiben unverändert (gebunden, nie eingesetzt).
        assert_eq!(
            like_teiltext("'; DROP TABLE x; --"),
            "%'; DROP TABLE x; --%"
        );
    }
}
