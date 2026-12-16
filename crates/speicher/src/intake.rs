//! Intakes und das Protokoll der Anforderungen (S1-M3).
//!
//! Die Zusammenlegung selbst lebt im Dienst (`abrufer::Planer`); hier stehen
//! Status und Protokoll dauerhaft, damit sie einen Neustart überstehen.

use serde_json::Value;
use time::OffsetDateTime;

use crate::{Ergebnis, Speicher};

/// Fehlertext verwaister offener Intakes, die bei einer Neuanlage für denselben
/// Schlüssel beendet werden.
pub const VERWAIST: &str = "verwaist: Endstatus nicht geschrieben, bei Neuanlage beendet";

/// Eine Zeile aus `intake`. Status und Auslöser als Text wie in der Tabelle.
#[derive(Debug, Clone, PartialEq, sqlx::FromRow)]
pub struct IntakeZeile {
    pub id: i64,
    pub quelle_id: String,
    pub parametersatz: Value,
    pub ausloeser: String,
    pub status: String,
    pub fruehestens: Option<OffsetDateTime>,
    pub angelegt_am: OffsetDateTime,
    pub gestartet_am: Option<OffsetDateTime>,
    pub beendet_am: Option<OffsetDateTime>,
    pub abgerufen_am: Option<OffsetDateTime>,
    pub fehler: Option<String>,
}

/// Eine protokollierte Anforderung.
#[derive(Debug, Clone, PartialEq)]
pub struct NeueIntakeAnfrage<'a> {
    pub intake_id: Option<i64>,
    pub werkzeug: &'a str,
    pub quelle_id: &'a str,
    pub parametersatz: &'a Value,
    pub hoechstalter: Option<time::Duration>,
    pub angefragt_am: OffsetDateTime,
    /// `neu`, `angehaengt`, `frisch_genug` oder `abgelehnt`.
    pub ergebnis: &'a str,
    /// Grund, genau bei `abgelehnt`.
    pub grund: Option<&'a str>,
}

impl Speicher {
    /// Legt einen Intake an (`z.id` wird ignoriert) und liefert seine Kennung.
    ///
    /// In derselben Transaktion werden noch offene Zeilen (wartet, läuft) für
    /// Quelle und Parametersatz als fehlgeschlagen beendet ([`VERWAIST`],
    /// `beendet_am` = `z.angelegt_am`). Solche Zeilen bleiben zurück, wenn der
    /// Endstatus eines Intakes nicht geschrieben werden konnte; ohne das würde
    /// der eindeutige Index `intake_offen_idx` den Schlüssel bis zum Neustart
    /// sperren. Voraussetzung: der Aufrufer weiß, dass für den Schlüssel kein
    /// Intake mehr lebt (der Dienst prüft das unter dem Schloss der Zusammenlegung).
    pub async fn intake_anlegen(&self, z: &IntakeZeile) -> Ergebnis<i64> {
        let mut tx = self.pool.begin().await?;
        let verwaist = sqlx::query(
            "UPDATE intake SET status = 'fehlgeschlagen', beendet_am = $3, fehler = $4
              WHERE quelle_id = $1 AND parametersatz = $2 AND status IN ('wartet', 'laeuft')",
        )
        .bind(&z.quelle_id)
        .bind(&z.parametersatz)
        .bind(z.angelegt_am)
        .bind(VERWAIST)
        .execute(&mut *tx)
        .await?
        .rows_affected();
        if verwaist > 0 {
            tracing::warn!(
                quelle = %z.quelle_id,
                verwaist,
                "verwaiste offene Intakes bei Neuanlage beendet"
            );
        }
        let (id,): (i64,) = sqlx::query_as(
            "INSERT INTO intake (quelle_id, parametersatz, ausloeser, status, fruehestens,
                                 angelegt_am, gestartet_am, beendet_am, abgerufen_am, fehler)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
             RETURNING id",
        )
        .bind(&z.quelle_id)
        .bind(&z.parametersatz)
        .bind(&z.ausloeser)
        .bind(&z.status)
        .bind(z.fruehestens)
        .bind(z.angelegt_am)
        .bind(z.gestartet_am)
        .bind(z.beendet_am)
        .bind(z.abgerufen_am)
        .bind(&z.fehler)
        .fetch_one(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(id)
    }

    /// Schreibt Status, Zeiten und Fehler des Intakes `z.id`.
    pub async fn intake_aktualisieren(&self, z: &IntakeZeile) -> Ergebnis<()> {
        sqlx::query(
            "UPDATE intake SET status = $2, fruehestens = $3, gestartet_am = $4,
                               beendet_am = $5, abgerufen_am = $6, fehler = $7
              WHERE id = $1",
        )
        .bind(z.id)
        .bind(&z.status)
        .bind(z.fruehestens)
        .bind(z.gestartet_am)
        .bind(z.beendet_am)
        .bind(z.abgerufen_am)
        .bind(&z.fehler)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    /// Ein Intake (`None`, wenn unbekannt).
    pub async fn intake(&self, id: i64) -> Ergebnis<Option<IntakeZeile>> {
        Ok(sqlx::query_as(
            "SELECT id, quelle_id, parametersatz, ausloeser, status, fruehestens, angelegt_am,
                    gestartet_am, beendet_am, abgerufen_am, fehler
               FROM intake WHERE id = $1",
        )
        .bind(id)
        .fetch_optional(&self.pool)
        .await?)
    }

    /// Jüngste Intakes einer Quelle (nach Anlage), höchstens `limit`.
    pub async fn intakes_der_quelle(&self, quelle: &str, limit: i64) -> Ergebnis<Vec<IntakeZeile>> {
        Ok(sqlx::query_as(
            "SELECT id, quelle_id, parametersatz, ausloeser, status, fruehestens, angelegt_am,
                    gestartet_am, beendet_am, abgerufen_am, fehler
               FROM intake WHERE quelle_id = $1
              ORDER BY angelegt_am DESC, id DESC LIMIT $2",
        )
        .bind(quelle)
        .bind(limit)
        .fetch_all(&self.pool)
        .await?)
    }

    /// Abrufzeit des letzten erfolgreichen Intakes für Quelle und Parametersatz.
    pub async fn intake_letzter_erfolg(
        &self,
        quelle: &str,
        parametersatz: &Value,
    ) -> Ergebnis<Option<OffsetDateTime>> {
        let (t,): (Option<OffsetDateTime>,) = sqlx::query_as(
            "SELECT max(abgerufen_am) FROM intake
              WHERE quelle_id = $1 AND parametersatz = $2 AND status = 'fertig'",
        )
        .bind(quelle)
        .bind(parametersatz)
        .fetch_one(&self.pool)
        .await?;
        Ok(t)
    }

    /// Protokolliert eine Anforderung, auch eine abgelehnte (die Quelle muss
    /// dann nicht in `quelle` stehen).
    pub async fn intake_anfrage_protokollieren(&self, a: &NeueIntakeAnfrage<'_>) -> Ergebnis<()> {
        sqlx::query(
            "INSERT INTO intake_anfrage (intake_id, werkzeug, quelle_id, parametersatz,
                                         hoechstalter, angefragt_am, ergebnis, grund)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8)",
        )
        .bind(a.intake_id)
        .bind(a.werkzeug)
        .bind(a.quelle_id)
        .bind(a.parametersatz)
        .bind(a.hoechstalter)
        .bind(a.angefragt_am)
        .bind(a.ergebnis)
        .bind(a.grund)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    /// Nach einem Neustart: offene Intakes (wartet, läuft) als fehlgeschlagen
    /// beenden. Die Zusammenlegung im Speicher ist verloren, und der eindeutige
    /// Index würde sonst jeden neuen Intake für diesen Schlüssel blockieren.
    pub async fn intakes_nach_neustart_beenden(&self, zeit: OffsetDateTime) -> Ergebnis<u64> {
        let r = sqlx::query(
            "UPDATE intake SET status = 'fehlgeschlagen', beendet_am = $1,
                               fehler = 'Dienst neu gestartet'
              WHERE status IN ('wartet', 'laeuft')",
        )
        .bind(zeit)
        .execute(&self.pool)
        .await?;
        Ok(r.rows_affected())
    }

    /// Aufräumen: löscht Protokollzeilen, die älter als `anfrage_aufbewahrung`
    /// sind, dann beendete Intakes (fertig, fehlgeschlagen), die länger als
    /// `intake_aufbewahrung` beendet sind und auf die keine Protokollzeile mehr
    /// verweist. Offene Intakes (wartet, läuft) bleiben immer, ebenso je Quelle
    /// und Parametersatz der jüngste erfolgreiche geplante Intake: er ist der
    /// "letzte Erfolg", an dem z. B. die NVD-Änderungsabfrage ihren Beginn
    /// ausrichtet; ginge er nach einem langen Ausfall verloren, entstünde eine
    /// Lücke. Liefert die Zahl gelöschter Protokollzeilen und Intakes.
    pub async fn intakes_aufraeumen(
        &self,
        jetzt: OffsetDateTime,
        intake_aufbewahrung: time::Duration,
        anfrage_aufbewahrung: time::Duration,
    ) -> Ergebnis<(u64, u64)> {
        let mut tx = self.pool.begin().await?;
        let anfragen = sqlx::query("DELETE FROM intake_anfrage WHERE angefragt_am < $1")
            .bind(jetzt - anfrage_aufbewahrung)
            .execute(&mut *tx)
            .await?
            .rows_affected();
        let intakes = sqlx::query(
            "DELETE FROM intake i
              WHERE i.status IN ('fertig', 'fehlgeschlagen')
                AND coalesce(i.beendet_am, i.angelegt_am) < $1
                AND NOT EXISTS (SELECT 1 FROM intake_anfrage a WHERE a.intake_id = i.id)
                AND NOT (i.status = 'fertig' AND i.ausloeser = 'planer' AND NOT EXISTS (
                    SELECT 1 FROM intake j
                     WHERE j.quelle_id = i.quelle_id AND j.parametersatz = i.parametersatz
                       AND j.status = 'fertig' AND j.ausloeser = 'planer'
                       AND (j.abgerufen_am, j.id) > (i.abgerufen_am, i.id)))",
        )
        .bind(jetzt - intake_aufbewahrung)
        .execute(&mut *tx)
        .await?
        .rows_affected();
        tx.commit().await?;
        Ok((anfragen, intakes))
    }
}
