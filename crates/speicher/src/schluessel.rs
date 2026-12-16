//! Werkzeugschlüssel der API: nur der sha256-Hash steht in der Datenbank.
//!
//! Verwaltung (anlegen, rotieren, widerrufen, auflisten) braucht den
//! Tabelleneigentümer (`quellwerk-admin`); die Prüfung im Dienst läuft über die
//! Funktion `schluessel_pruefen` (SECURITY DEFINER, siehe `0008_api.sql`).

use modell::Recht;
use sha2::{Digest, Sha256};
use time::OffsetDateTime;

use crate::{Ergebnis, Speicher};

/// Kennung aller Werkzeugschlüssel; erleichtert das Erkennen in Fundstellen.
pub const SCHLUESSEL_PRAEFIX: &str = "qw_";

/// Hash eines Schlüssels im Klartext, wie er in `werkzeug_schluessel` steht.
pub fn schluessel_hash(klartext: &str) -> [u8; 32] {
    Sha256::digest(klartext.as_bytes()).into()
}

/// Zugang zu einem gültigen Schlüssel.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Zugang {
    pub werkzeug: String,
    pub rechte: Vec<Recht>,
}

impl Zugang {
    pub fn darf(&self, recht: Recht) -> bool {
        self.rechte.contains(&recht)
    }
}

/// Eintrag der Schlüsselliste (ohne Hash).
#[derive(Debug, Clone, PartialEq, sqlx::FromRow)]
pub struct SchluesselInfo {
    pub id: i64,
    pub werkzeug: String,
    pub rechte: Vec<String>,
    pub angelegt_am: OffsetDateTime,
    pub gueltig_bis: Option<OffsetDateTime>,
    pub widerrufen_am: Option<OffsetDateTime>,
}

/// Fehler der Schlüsselverwaltung, die keine Datenbankfehler sind.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum SchluesselFehler {
    #[error("ungültiger Werkzeugname {0:?} (erlaubt: a-z, 0-9, _ und -)")]
    Name(String),
    #[error("keine Rechte angegeben")]
    KeineRechte,
    #[error("Werkzeug {0} hat keinen gültigen Schlüssel zum Rotieren")]
    NichtsZuRotieren(String),
}

fn rechte_text(rechte: &[Recht]) -> Vec<&'static str> {
    let mut v: Vec<Recht> = rechte.to_vec();
    v.sort();
    v.dedup();
    v.into_iter().map(Recht::als_text).collect()
}

impl Speicher {
    /// Legt einen Schlüssel an (`hash` aus [`schluessel_hash`]) und gibt seine
    /// Kennung zurück.
    pub async fn schluessel_anlegen(
        &self,
        werkzeug: &str,
        hash: &[u8; 32],
        rechte: &[Recht],
        gueltig_bis: Option<OffsetDateTime>,
    ) -> Ergebnis<Result<i64, SchluesselFehler>> {
        if !modell::werkzeugname_gueltig(werkzeug) {
            return Ok(Err(SchluesselFehler::Name(werkzeug.to_owned())));
        }
        if rechte.is_empty() {
            return Ok(Err(SchluesselFehler::KeineRechte));
        }
        let (id,): (i64,) = sqlx::query_as(
            "INSERT INTO werkzeug_schluessel (werkzeug, schluessel_hash, rechte, gueltig_bis)
             VALUES ($1, $2, $3, $4) RETURNING id",
        )
        .bind(werkzeug)
        .bind(hash.as_slice())
        .bind(rechte_text(rechte))
        .bind(gueltig_bis)
        .fetch_one(&self.pool)
        .await?;
        Ok(Ok(id))
    }

    /// Rotation mit Übergangsfrist: neuer Schlüssel mit den Rechten aller
    /// gültigen Schlüssel des Werkzeugs; diese laufen spätestens nach
    /// `uebergang` ab (ein früheres Ablaufdatum bleibt). Liefert die Kennung des
    /// neuen Schlüssels und die Zahl der auslaufenden.
    pub async fn schluessel_rotieren(
        &self,
        werkzeug: &str,
        neuer_hash: &[u8; 32],
        uebergang: time::Duration,
    ) -> Ergebnis<Result<(i64, u64), SchluesselFehler>> {
        let mut tx = self.pool.begin().await?;
        let alt: Vec<(i64, Vec<String>)> = sqlx::query_as(
            "SELECT id, rechte FROM werkzeug_schluessel
              WHERE werkzeug = $1 AND widerrufen_am IS NULL
                AND (gueltig_bis IS NULL OR gueltig_bis > now())
              FOR UPDATE",
        )
        .bind(werkzeug)
        .fetch_all(&mut *tx)
        .await?;
        if alt.is_empty() {
            return Ok(Err(SchluesselFehler::NichtsZuRotieren(werkzeug.to_owned())));
        }
        let rechte: Vec<Recht> = alt
            .iter()
            .flat_map(|(_, r)| r.iter().filter_map(|t| Recht::aus_text(t)))
            .collect();
        let ids: Vec<i64> = alt.iter().map(|(id, _)| *id).collect();
        let (neu,): (i64,) = sqlx::query_as(
            "INSERT INTO werkzeug_schluessel (werkzeug, schluessel_hash, rechte)
             VALUES ($1, $2, $3) RETURNING id",
        )
        .bind(werkzeug)
        .bind(neuer_hash.as_slice())
        .bind(rechte_text(&rechte))
        .fetch_one(&mut *tx)
        .await?;
        let r = sqlx::query(
            "UPDATE werkzeug_schluessel
                SET gueltig_bis = LEAST(COALESCE(gueltig_bis, 'infinity'), now() + $2)
              WHERE id = ANY($1)",
        )
        .bind(&ids)
        .bind(uebergang)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(Ok((neu, r.rows_affected())))
    }

    /// Widerruft einen Schlüssel sofort; `false`, wenn unbekannt oder schon
    /// widerrufen.
    pub async fn schluessel_widerrufen(&self, id: i64) -> Ergebnis<bool> {
        let r = sqlx::query(
            "UPDATE werkzeug_schluessel SET widerrufen_am = now()
              WHERE id = $1 AND widerrufen_am IS NULL",
        )
        .bind(id)
        .execute(&self.pool)
        .await?;
        Ok(r.rows_affected() == 1)
    }

    /// Alle Schlüssel ohne Hash, nach Werkzeug und Anlage.
    pub async fn schluessel_liste(&self) -> Ergebnis<Vec<SchluesselInfo>> {
        Ok(sqlx::query_as(
            "SELECT id, werkzeug, rechte, angelegt_am, gueltig_bis, widerrufen_am
               FROM werkzeug_schluessel ORDER BY werkzeug, angelegt_am, id",
        )
        .fetch_all(&self.pool)
        .await?)
    }

    /// Prüft einen Schlüssel im Klartext; `None`, wenn unbekannt, abgelaufen
    /// oder widerrufen. Läuft auch mit der Dienstrolle (ohne Lesezugriff auf
    /// die Hashes).
    pub async fn schluessel_pruefen(&self, klartext: &str) -> Ergebnis<Option<Zugang>> {
        let hash = schluessel_hash(klartext);
        let zeile: Option<(String, Vec<String>)> =
            sqlx::query_as("SELECT werkzeug, rechte FROM schluessel_pruefen($1)")
                .bind(hash.as_slice())
                .fetch_optional(&self.pool)
                .await?;
        Ok(zeile.map(|(werkzeug, rechte)| Zugang {
            werkzeug,
            rechte: rechte.iter().filter_map(|t| Recht::aus_text(t)).collect(),
        }))
    }
}
