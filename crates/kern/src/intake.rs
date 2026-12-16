//! Intake-Buch auf PostgreSQL: Status der Intakes und Protokoll der Anforderungen.

use abrufer::{
    AblageFehler, Anfrageprotokoll, Ausloeser, IntakeBuch, IntakeId, IntakeStand, IntakeStatus,
    Zukunft,
};
use serde_json::Value;
use speicher::{IntakeZeile, NeueIntakeAnfrage, Speicher};
use time::OffsetDateTime;

/// [`IntakeBuch`] auf der Datenbank.
pub struct DbBuch {
    pub speicher: Speicher,
}

fn als_zeile(s: &IntakeStand) -> IntakeZeile {
    IntakeZeile {
        id: s.id,
        quelle_id: s.quelle.clone(),
        parametersatz: s.parametersatz.clone(),
        ausloeser: s.ausloeser.als_text().to_owned(),
        status: s.status.als_text().to_owned(),
        fruehestens: s.fruehestens,
        angelegt_am: s.angelegt_am,
        gestartet_am: s.gestartet_am,
        beendet_am: s.beendet_am,
        abgerufen_am: s.abgerufen_am,
        fehler: s.fehler.clone(),
    }
}

fn als_stand(z: IntakeZeile) -> Result<IntakeStand, AblageFehler> {
    Ok(IntakeStand {
        id: z.id,
        status: IntakeStatus::aus_text(&z.status)
            .ok_or_else(|| format!("unbekannter Intake-Status {}", z.status))?,
        ausloeser: Ausloeser::aus_text(&z.ausloeser)
            .ok_or_else(|| format!("unbekannter Auslöser {}", z.ausloeser))?,
        quelle: z.quelle_id,
        parametersatz: z.parametersatz,
        fruehestens: z.fruehestens,
        angelegt_am: z.angelegt_am,
        gestartet_am: z.gestartet_am,
        beendet_am: z.beendet_am,
        abgerufen_am: z.abgerufen_am,
        fehler: z.fehler,
    })
}

impl IntakeBuch for DbBuch {
    fn anlegen<'a>(
        &'a self,
        stand: &'a IntakeStand,
    ) -> Zukunft<'a, Result<IntakeId, AblageFehler>> {
        Box::pin(async move { Ok(self.speicher.intake_anlegen(&als_zeile(stand)).await?) })
    }

    fn aktualisieren<'a>(
        &'a self,
        stand: &'a IntakeStand,
    ) -> Zukunft<'a, Result<(), AblageFehler>> {
        Box::pin(async move {
            Ok(self
                .speicher
                .intake_aktualisieren(&als_zeile(stand))
                .await?)
        })
    }

    fn stand(&self, id: IntakeId) -> Zukunft<'_, Result<Option<IntakeStand>, AblageFehler>> {
        Box::pin(async move { self.speicher.intake(id).await?.map(als_stand).transpose() })
    }

    fn letzter_erfolg<'a>(
        &'a self,
        quelle: &'a str,
        parametersatz: &'a Value,
    ) -> Zukunft<'a, Result<Option<OffsetDateTime>, AblageFehler>> {
        Box::pin(async move {
            Ok(self
                .speicher
                .intake_letzter_erfolg(quelle, parametersatz)
                .await?)
        })
    }

    fn anfrage<'a>(&'a self, zeile: &'a Anfrageprotokoll) -> Zukunft<'a, Result<(), AblageFehler>> {
        Box::pin(async move {
            Ok(self
                .speicher
                .intake_anfrage_protokollieren(&NeueIntakeAnfrage {
                    intake_id: zeile.intake_id,
                    werkzeug: &zeile.werkzeug,
                    quelle_id: &zeile.quelle,
                    parametersatz: &zeile.parametersatz,
                    hoechstalter: zeile.hoechstalter,
                    angefragt_am: zeile.angefragt_am,
                    ergebnis: zeile.ergebnis.als_text(),
                    grund: zeile.grund.as_deref(),
                })
                .await?)
        })
    }
}
