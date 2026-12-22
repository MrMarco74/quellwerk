//! Suche über alle Quellen (Migration `0017_quellen_suche.sql`): Advisories,
//! Vorfälle, Meldungen, Exploits, Regeln und Techniken in einer Tabelle.
//!
//! [`Speicher::quellen_suche_nachziehen`] übernimmt die Sätze einer Quelle in
//! ihrer aktuellen Version (gleiches Verfahren wie bei der CVE-Suche). Welche
//! Felder zählen, gibt der Aufrufer als Funktion mit (`parser::suchfelder`).
//!
//! Textsuche wie bei der CVE-Suche: jedes Wort muss als Teiltext in Titel,
//! Namen, Kennungen oder Text vorkommen.

use serde_json::Value;
use sqlx::{Postgres, QueryBuilder};
use time::OffsetDateTime;

use crate::{Ergebnis, Speicher, like_teiltext};

const STAPEL: i64 = 500;
/// Muss dem Ausdruck des Index `quellen_suche_text_idx` gleichen.
pub const QUELLEN_SUCHAUSDRUCK: &str =
    r"(q.titel || E'\n' || q.namentext || E'\n' || q.kennungstext || E'\n' || q.text)";

/// Suchfelder eines Satzes, wie sie in der Tabelle stehen.
#[derive(Debug, Clone)]
pub struct Sucheintrag {
    pub titel: String,
    pub text: String,
    pub namen: Vec<String>,
    pub kennungen: Vec<String>,
    pub schwere: Option<&'static str>,
    pub cvss: Option<f64>,
    pub zeit: Option<OffsetDateTime>,
    pub link: Option<String>,
    pub land: Option<String>,
    pub branche: Option<String>,
    pub gruppe: Option<String>,
    pub versteckt: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QuellenSortierung {
    Datum,
    /// Eigene Kennung vor Treffern im Titel vor Treffern in den Namen.
    Relevanz,
}

/// Filter der Suche; leere Felder filtern nicht, außer `quellen`.
#[derive(Debug, Clone, Default)]
pub struct QuellenFilter {
    /// Nur diese Quellen; leer findet nichts.
    pub quellen: Vec<String>,
    /// Wörter aus [`crate::suchwoerter`]; alle müssen vorkommen.
    pub woerter: Vec<String>,
    pub arten: Vec<String>,
    pub schweren: Vec<String>,
    /// ISO-Kürzel, groß.
    pub land: Option<String>,
    /// Teiltexte, ohne Groß-/Kleinschreibung.
    pub branche: Option<String>,
    pub gruppe: Option<String>,
    /// Veröffentlicht ab (einschließlich) und bis (ausschließlich).
    pub von: Option<OffsetDateTime>,
    pub bis: Option<OffsetDateTime>,
}

/// Letzte Zeile einer Seite; die nächste beginnt strikt danach.
#[derive(Debug, Clone, PartialEq)]
pub struct QuellenCursor {
    pub wert: i64,
    pub zeit: OffsetDateTime,
    pub quelle: String,
    pub schluessel: String,
}

#[derive(Debug, Clone, PartialEq, sqlx::FromRow)]
pub struct QuellenTreffer {
    pub quelle_id: String,
    pub schluessel: String,
    pub art: String,
    pub zeit: OffsetDateTime,
    pub datiert: bool,
    pub geaendert: Option<OffsetDateTime>,
    pub titel: String,
    pub text: String,
    pub namentext: String,
    pub kennungstext: String,
    pub schwere: Option<String>,
    pub cvss: Option<f64>,
    pub land: Option<String>,
    pub branche: Option<String>,
    pub gruppe: Option<String>,
    pub link: Option<String>,
    /// Sortierwert für den Cursor.
    pub wert: i64,
}

type Abfrage = QueryBuilder<Postgres>;

fn sortierwert(q: &mut Abfrage, sortierung: QuellenSortierung, woerter: &[String]) {
    q.push("(0::bigint");
    if sortierung == QuellenSortierung::Relevanz {
        for w in woerter {
            let muster = like_teiltext(w);
            q.push(" + 100 * (upper(q.schluessel) = ");
            q.push_bind(w.to_uppercase());
            q.push(")::int + 2 * (q.titel ILIKE ");
            q.push_bind(muster.clone());
            q.push(")::int + (q.namentext ILIKE ");
            q.push_bind(muster);
            q.push(")::int");
        }
    }
    q.push(")");
}

fn bedingungen(q: &mut Abfrage, f: &QuellenFilter) {
    q.push(" WHERE NOT q.versteckt AND q.quelle_id = ANY(");
    q.push_bind(f.quellen.clone());
    q.push(")");
    for w in &f.woerter {
        q.push(format!(" AND {QUELLEN_SUCHAUSDRUCK} ILIKE "));
        q.push_bind(like_teiltext(w));
    }
    for (spalte, werte) in [("art", &f.arten), ("schwere", &f.schweren)] {
        if !werte.is_empty() {
            q.push(format!(" AND q.{spalte} = ANY("));
            q.push_bind(werte.clone());
            q.push(")");
        }
    }
    if let Some(l) = &f.land {
        q.push(" AND q.land = ");
        q.push_bind(l.clone());
    }
    for (spalte, wert) in [("branche", &f.branche), ("gruppe", &f.gruppe)] {
        if let Some(w) = wert {
            q.push(format!(" AND q.{spalte} ILIKE "));
            q.push_bind(like_teiltext(w));
        }
    }
    if f.von.is_some() || f.bis.is_some() {
        q.push(" AND q.datiert");
    }
    if let Some(t) = f.von {
        q.push(" AND q.zeit >= ");
        q.push_bind(t);
    }
    if let Some(t) = f.bis {
        q.push(" AND q.zeit < ");
        q.push_bind(t);
    }
}

impl Speicher {
    /// Übernimmt alle Sätze von `quelle`, deren aktuelle Version noch nicht in
    /// `quellen_suche` steht; `felder` liest Schlüssel, Quellzeit und Inhalt.
    /// Gibt die Zahl der übernommenen Sätze zurück.
    pub async fn quellen_suche_nachziehen(
        &self,
        quelle: &str,
        art: &str,
        felder: impl Fn(&str, Option<OffsetDateTime>, &Value) -> Sucheintrag,
    ) -> Ergebnis<u64> {
        let mut nach = String::new();
        let mut gesamt = 0u64;
        loop {
            let offen: Vec<(String, OffsetDateTime)> = sqlx::query_as(
                "SELECT s.schluessel, s.version_von FROM rohsatz_stand s
                 LEFT JOIN quellen_suche q
                        ON q.quelle_id = s.quelle_id AND q.schluessel = s.schluessel
                 WHERE s.quelle_id = $1 AND s.schluessel > $2
                   AND (q.schluessel IS NULL OR q.version_von < s.version_von)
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
            let (schluessel, versionen): (Vec<String>, Vec<OffsetDateTime>) =
                offen.iter().cloned().unzip();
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
            for (schluessel, version, quellzeit, inhalt) in zeilen {
                let e = felder(&schluessel, quellzeit, &inhalt);
                sqlx::query(
                    "INSERT INTO quellen_suche
                         (quelle_id, schluessel, art, zeit, datiert, geaendert, titel, text,
                          namentext, kennungstext, schwere, cvss, land, branche, gruppe, link,
                          versteckt, version_von)
                     VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15,
                             $16, $17, $18)
                     ON CONFLICT (quelle_id, schluessel) DO UPDATE SET
                         art = EXCLUDED.art, zeit = EXCLUDED.zeit, datiert = EXCLUDED.datiert,
                         geaendert = EXCLUDED.geaendert, titel = EXCLUDED.titel,
                         text = EXCLUDED.text, namentext = EXCLUDED.namentext,
                         kennungstext = EXCLUDED.kennungstext, schwere = EXCLUDED.schwere,
                         cvss = EXCLUDED.cvss, land = EXCLUDED.land, branche = EXCLUDED.branche,
                         gruppe = EXCLUDED.gruppe, link = EXCLUDED.link,
                         versteckt = EXCLUDED.versteckt, version_von = EXCLUDED.version_von
                     WHERE quellen_suche.version_von < EXCLUDED.version_von",
                )
                .bind(quelle)
                .bind(&schluessel)
                .bind(art)
                .bind(e.zeit.unwrap_or(OffsetDateTime::UNIX_EPOCH))
                .bind(e.zeit.is_some())
                .bind(quellzeit)
                .bind(&e.titel)
                .bind(&e.text)
                .bind(e.namen.join("\n"))
                .bind(e.kennungen.join("\n"))
                .bind(e.schwere)
                .bind(e.cvss)
                .bind(&e.land)
                .bind(&e.branche)
                .bind(&e.gruppe)
                .bind(&e.link)
                .bind(e.versteckt)
                .bind(version)
                .execute(&mut *tx)
                .await?;
                gesamt += 1;
            }
            tx.commit().await?;
            if (offen.len() as i64) < STAPEL {
                break;
            }
        }
        Ok(gesamt)
    }

    /// Zahl der Sätze dieser Quellen, deren aktuelle Version noch fehlt.
    pub async fn quellen_suche_ausstehend(&self, quellen: &[String]) -> Ergebnis<i64> {
        let (n,): (i64,) = sqlx::query_as(
            "SELECT count(*) FROM rohsatz_stand s
             LEFT JOIN quellen_suche q
                    ON q.quelle_id = s.quelle_id AND q.schluessel = s.schluessel
             WHERE s.quelle_id = ANY($1)
               AND (q.schluessel IS NULL OR q.version_von < s.version_von)",
        )
        .bind(quellen)
        .fetch_one(&self.pool)
        .await?;
        Ok(n)
    }

    /// Sucht Sätze, höchstens `limit`, ab `nach`.
    pub async fn quellen_suchen(
        &self,
        filter: &QuellenFilter,
        sortierung: QuellenSortierung,
        nach: Option<&QuellenCursor>,
        limit: i64,
    ) -> Ergebnis<Vec<QuellenTreffer>> {
        let nur_datum = sortierung == QuellenSortierung::Datum;
        let mut q = Abfrage::new(
            "SELECT q.quelle_id, q.schluessel, q.art, q.zeit, q.datiert, q.geaendert, q.titel,
                    q.text, q.namentext, q.kennungstext, q.schwere, q.cvss, q.land, q.branche,
                    q.gruppe, q.link, ",
        );
        sortierwert(&mut q, sortierung, &filter.woerter);
        q.push(" AS wert FROM quellen_suche q");
        bedingungen(&mut q, filter);
        if let Some(n) = nach {
            q.push(" AND (");
            if !nur_datum {
                sortierwert(&mut q, sortierung, &filter.woerter);
                q.push(", ");
            }
            q.push("q.zeit, q.quelle_id, q.schluessel) < (");
            if !nur_datum {
                q.push_bind(n.wert);
                q.push(", ");
            }
            q.push_bind(n.zeit);
            q.push(", ");
            q.push_bind(n.quelle.clone());
            q.push(", ");
            q.push_bind(n.schluessel.clone());
            q.push(")");
        }
        q.push(" ORDER BY ");
        if !nur_datum {
            q.push("wert DESC, ");
        }
        q.push("q.zeit DESC, q.quelle_id DESC, q.schluessel DESC LIMIT ");
        q.push_bind(limit);
        // Nicht zwischenspeichern: der Plan soll sich nach den Werten richten.
        Ok(q.build_query_as()
            .persistent(false)
            .fetch_all(&self.pool)
            .await?)
    }

    /// Treffer je Quelle, meiste zuerst; Quellen ohne Treffer fehlen.
    pub async fn quellen_suche_zaehlen(
        &self,
        filter: &QuellenFilter,
    ) -> Ergebnis<Vec<(String, i64)>> {
        let mut q = Abfrage::new("SELECT q.quelle_id, count(*) FROM quellen_suche q");
        bedingungen(&mut q, filter);
        q.push(" GROUP BY q.quelle_id ORDER BY 2 DESC, 1");
        Ok(q.build_query_as()
            .persistent(false)
            .fetch_all(&self.pool)
            .await?)
    }
}
