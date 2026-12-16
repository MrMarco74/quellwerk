//! Bewertungsschicht: nur anhängen, nie ändern (Entwurf §5).

use serde_json::Value;

use crate::{Ergebnis, Speicher};

/// Ergebnis eines Konsumenten, z. B. SSVC-Entscheidung je CVE.
#[derive(Debug, Clone)]
pub struct NeueBewertung {
    pub werkzeug: String,
    /// z. B. `cve` oder `cyberlage_woche`.
    pub gegenstand_art: String,
    /// z. B. `CVE-2026-0001` oder `2026-W50`.
    pub gegenstand: String,
    pub objekt_id: Option<i64>,
    /// z. B. `ssvc`, `konfidenz`, `plausibilitaet`.
    pub art: String,
    pub inhalt: Value,
    /// Bei KI: Modell und Judge-Modell.
    pub modell: Option<String>,
    pub judge_modell: Option<String>,
    /// Quellstände als Liste `[{"quelle", "schluessel", "abgerufen_von"}]`.
    pub grundlage: Value,
}

impl Speicher {
    /// Hängt eine Bewertung an und gibt ihre Kennung zurück. Ältere Bewertungen
    /// bleiben erhalten; mehrere Meinungen stehen nebeneinander.
    ///
    /// Die Transaktion läuft als `quellwerk_bewerten` (`SET LOCAL ROLE`): diese
    /// Rolle darf nur in `bewertung` anhängen, keine Roh- oder Betriebstabelle
    /// ändern. Die Anmelde-Rolle muss Mitglied sein (`quellwerk_dienst`).
    pub async fn bewertung_anhaengen(&self, b: &NeueBewertung) -> Ergebnis<i64> {
        let mut tx = self.pool.begin().await?;
        sqlx::query("SET LOCAL ROLE quellwerk_bewerten")
            .execute(&mut *tx)
            .await?;
        let (id,): (i64,) = sqlx::query_as(
            "INSERT INTO bewertung
                (werkzeug, gegenstand_art, gegenstand, objekt_id, art, inhalt,
                 modell, judge_modell, grundlage)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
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
        .bind(&b.grundlage)
        .fetch_one(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(id)
    }
}
