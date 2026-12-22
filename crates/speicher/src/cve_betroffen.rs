//! Versionsangaben je CVE und Produkt (Migration `0019_cve_betroffen.sql`).
//!
//! [`Speicher::cve_betroffen_nachziehen`] übernimmt jede NVD-CVE in ihrer
//! aktuellen Version (gleiches Verfahren wie bei der CVE-Suche). Die Regeln
//! selbst liest und prüft `parser::versionen`.

use serde_json::Value;
use time::OffsetDateTime;

use crate::{Ergebnis, Speicher, like_teiltext};

const QUELLE: &str = "nvd";
/// CVEs je Transaktion.
const STAPEL: i64 = 500;

/// Versionsangaben einer Quelle zu einem Produkt, wie sie gespeichert werden.
#[derive(Debug, Clone, PartialEq)]
pub struct BetroffenZeile {
    pub quelle: String,
    pub hersteller: String,
    /// Ohne Zeilenumbrüche.
    pub namen: Vec<String>,
    pub angaben: Value,
}

/// Gespeicherte Angaben einer CVE zum gesuchten Produkt.
#[derive(Debug, Clone, PartialEq, sqlx::FromRow)]
pub struct BetroffenAngabe {
    pub cve: String,
    pub quelle: String,
    pub hersteller: String,
    /// JSON als Text; gelesen wird es erst beim Vergleich.
    pub angaben: String,
}

impl Speicher {
    /// Übernimmt alle NVD-CVEs, deren aktuelle Version noch fehlt. `zeilen`
    /// bekommt `configurations` und `affected` des Satzes.
    pub async fn cve_betroffen_nachziehen(
        &self,
        zeilen: impl Fn(&Value) -> Vec<BetroffenZeile>,
    ) -> Ergebnis<u64> {
        let mut nach = String::new();
        let mut gesamt = 0u64;
        loop {
            let offen: Vec<(String, OffsetDateTime)> = sqlx::query_as(
                "SELECT s.schluessel, s.version_von FROM rohsatz_stand s
                 LEFT JOIN cve_betroffen_stand b ON b.cve = s.schluessel
                 WHERE s.quelle_id = $1 AND s.schluessel LIKE 'CVE-%' AND s.schluessel > $2
                   AND (b.cve IS NULL OR b.version_von < s.version_von)
                 ORDER BY s.schluessel LIMIT $3",
            )
            .bind(QUELLE)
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
            let saetze: Vec<(String, OffsetDateTime, Value)> = sqlx::query_as(
                "SELECT r.schluessel, r.abgerufen_von,
                        jsonb_build_object('configurations', r.inhalt->'configurations',
                                           'affected', r.inhalt->'affected')
                   FROM unnest($2::text[], $3::timestamptz[]) AS k(schluessel, von)
                   JOIN rohsatz r ON r.quelle_id = $1 AND r.schluessel = k.schluessel
                                 AND r.abgerufen_von = k.von",
            )
            .bind(QUELLE)
            .bind(&schluessel)
            .bind(&versionen)
            .fetch_all(&self.pool)
            .await?;
            let mut cves = Vec::with_capacity(saetze.len());
            let mut staende = Vec::with_capacity(saetze.len());
            let mut zeilen_cves: Vec<String> = Vec::new();
            let mut quellen: Vec<String> = Vec::new();
            let mut hersteller: Vec<String> = Vec::new();
            let mut namen: Vec<String> = Vec::new();
            let mut angaben: Vec<Value> = Vec::new();
            for (cve, version, inhalt) in saetze {
                for z in zeilen(&inhalt) {
                    zeilen_cves.push(cve.clone());
                    quellen.push(z.quelle);
                    hersteller.push(z.hersteller);
                    namen.push(z.namen.join("\n"));
                    angaben.push(z.angaben);
                }
                cves.push(cve);
                staende.push(version);
            }
            let mut tx = self.pool.begin().await?;
            sqlx::query("DELETE FROM cve_betroffen WHERE cve = ANY($1)")
                .bind(&cves)
                .execute(&mut *tx)
                .await?;
            sqlx::query(
                "INSERT INTO cve_betroffen (cve, quelle, hersteller, namen, angaben)
                 SELECT cve, quelle, hersteller, string_to_array(namen, E'\\n'), angaben
                   FROM unnest($1::text[], $2::text[], $3::text[], $4::text[], $5::jsonb[])
                        AS z(cve, quelle, hersteller, namen, angaben)",
            )
            .bind(&zeilen_cves)
            .bind(&quellen)
            .bind(&hersteller)
            .bind(&namen)
            .bind(&angaben)
            .execute(&mut *tx)
            .await?;
            sqlx::query(
                "INSERT INTO cve_betroffen_stand (cve, version_von)
                 SELECT * FROM unnest($1::text[], $2::timestamptz[])
                 ON CONFLICT (cve) DO UPDATE SET version_von = EXCLUDED.version_von",
            )
            .bind(&cves)
            .bind(&staende)
            .execute(&mut *tx)
            .await?;
            tx.commit().await?;
            gesamt += cves.len() as u64;
            if !voll {
                break;
            }
        }
        Ok(gesamt)
    }

    /// Zahl der NVD-CVEs, deren aktuelle Version noch fehlt.
    pub async fn cve_betroffen_ausstehend(&self) -> Ergebnis<i64> {
        let (n,): (i64,) = sqlx::query_as(
            "SELECT count(*) FROM rohsatz_stand s
             LEFT JOIN cve_betroffen_stand b ON b.cve = s.schluessel
             WHERE s.quelle_id = $1 AND s.schluessel LIKE 'CVE-%'
               AND (b.cve IS NULL OR b.version_von < s.version_von)",
        )
        .bind(QUELLE)
        .fetch_one(&self.pool)
        .await?;
        Ok(n)
    }

    /// Alle Angaben zu einem Produkt (genauer Name aus `namen`), nach CVE
    /// und Quelle geordnet.
    pub async fn cve_betroffen_produkt(&self, produkt: &str) -> Ergebnis<Vec<BetroffenAngabe>> {
        Ok(sqlx::query_as(
            "SELECT cve, quelle, hersteller, angaben::text AS angaben FROM cve_betroffen
              WHERE namen @> ARRAY[$1::text] ORDER BY cve, quelle DESC, hersteller",
        )
        .bind(produkt)
        .fetch_all(&self.pool)
        .await?)
    }

    /// Ähnliche Produktnamen: erst Teiltext, dann Tippfehler, die ähnlichsten
    /// und häufigsten zuerst.
    pub async fn cve_betroffen_aehnlich(
        &self,
        produkt: &str,
        hoechstens: i64,
    ) -> Ergebnis<Vec<String>> {
        let zeilen: Vec<(String,)> = sqlx::query_as(
            "SELECT n FROM (SELECT n, count(*) AS zahl FROM cve_betroffen, unnest(namen) AS n
                             GROUP BY n) t
              WHERE n LIKE $2 OR similarity(n, $1) >= 0.3
              ORDER BY (n LIKE $2) DESC, round(similarity(n, $1)::numeric, 1) DESC,
                       zahl DESC, n LIMIT $3",
        )
        .bind(produkt)
        .bind(like_teiltext(produkt))
        .bind(hoechstens)
        .fetch_all(&self.pool)
        .await?;
        Ok(zeilen.into_iter().map(|(n,)| n).collect())
    }
}
