//! Ablage der Abrufergebnisse in der Datenbank: Rohdateien, Rohsätze, Frische.
//! Dazu der Aufräumjob (Rohablage, Intakes, Anforderungsprotokoll).

use std::sync::Arc;
use std::time::Duration;

use abrufer::{Ablage, AblageFehler, Abrufer, Lieferung, Uhr, Zukunft};
use speicher::{NeueQuelle, NeueRohdatei, NeuerRohsatz, Rohablage, Speicher};
use time::OffsetDateTime;
use tokio::sync::watch;

use crate::konfig::Konfig;

/// [`Ablage`] auf PostgreSQL und Dateisystem.
pub struct DbAblage {
    pub speicher: Speicher,
    pub rohablage: Arc<Rohablage>,
}

impl Ablage for DbAblage {
    fn letzter_erfolg<'a>(
        &'a self,
        quelle: &'a str,
    ) -> Zukunft<'a, Result<Option<OffsetDateTime>, AblageFehler>> {
        Box::pin(async move {
            Ok(self
                .speicher
                .frische(quelle)
                .await?
                .and_then(|f| f.letzter_erfolg))
        })
    }

    fn speichern<'a>(
        &'a self,
        abrufer: &'a dyn Abrufer,
        zeit: OffsetDateTime,
        lieferungen: Vec<Lieferung>,
    ) -> Zukunft<'a, Result<(), AblageFehler>> {
        Box::pin(async move {
            let quelle = abrufer.quelle_id();
            let mut saetze = Vec::new();
            for lieferung in &lieferungen {
                // Erst die Datei (Herkunft), dann die daraus zerlegten Sätze.
                let datei = self
                    .speicher
                    .rohdatei_ablegen(
                        &self.rohablage,
                        &NeueRohdatei {
                            quelle_id: quelle,
                            herkunft_url: &lieferung.url,
                            parametersatz: &lieferung.parametersatz,
                            abgerufen_am: zeit,
                            inhalt: &lieferung.inhalt,
                        },
                    )
                    .await?;
                for d in abrufer.zerlegen(lieferung)? {
                    saetze.push(NeuerRohsatz {
                        quelle_id: quelle.to_owned(),
                        schluessel: d.schluessel,
                        quellzeit: d.quellzeit,
                        inhalt: d.inhalt,
                        rohdatei_id: Some(datei.rohdatei_id),
                    });
                }
            }
            let e = self.speicher.rohsaetze_schreiben(zeit, &saetze).await?;
            tracing::info!(
                quelle,
                dateien = lieferungen.len(),
                neu = e.neu,
                unveraendert = e.unveraendert,
                doppelt = e.doppelt,
                "Abruf gespeichert"
            );
            Ok(())
        })
    }

    fn erfolg<'a>(
        &'a self,
        quelle: &'a str,
        zeit: OffsetDateTime,
    ) -> Zukunft<'a, Result<(), AblageFehler>> {
        Box::pin(async move { Ok(self.speicher.frische_erfolg(quelle, zeit).await?) })
    }

    fn fehler<'a>(
        &'a self,
        quelle: &'a str,
        zeit: OffsetDateTime,
        text: String,
    ) -> Zukunft<'a, Result<(), AblageFehler>> {
        Box::pin(async move { Ok(self.speicher.frische_fehler(quelle, zeit, &text).await?) })
    }
}

/// Legt die Stammdaten aller konfigurierten Quellen an bzw. aktualisiert sie.
pub async fn quellen_anlegen(speicher: &Speicher, konfig: &Konfig) -> speicher::Ergebnis<()> {
    for (id, q) in &konfig.quelle {
        speicher
            .quelle_speichern(&NeueQuelle {
                id: id.clone(),
                name: q.name.clone().unwrap_or_else(|| id.clone()),
                anbieter: q.anbieter.clone(),
                stufe: q.stufe(),
                nutzungsbedingungen: q.nutzungsbedingungen.clone(),
            })
            .await?;
    }
    Ok(())
}

/// Aufbewahrungsfristen des Aufräumjobs in Tagen.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Aufbewahrung {
    pub rohdatei_tage: u32,
    pub intake_tage: u32,
    pub anfrage_tage: u32,
}

/// Ein Durchgang des Aufräumjobs: Rohablage, dann Intakes und Protokoll.
pub async fn aufraeumen(
    speicher: &Speicher,
    rohablage: &Rohablage,
    jetzt: OffsetDateTime,
    aufbewahrung: Aufbewahrung,
) {
    let tage = |t: u32| time::Duration::days(i64::from(t));
    match speicher
        .rohdateien_aufraeumen(rohablage, jetzt, tage(aufbewahrung.rohdatei_tage))
        .await
    {
        Ok(n) => tracing::info!(entfernt = n, "Rohablage aufgeräumt"),
        Err(e) => tracing::warn!(fehler = %e, "Aufräumen der Rohablage fehlgeschlagen"),
    }
    match speicher
        .intakes_aufraeumen(
            jetzt,
            tage(aufbewahrung.intake_tage),
            tage(aufbewahrung.anfrage_tage),
        )
        .await
    {
        Ok((anfragen, intakes)) => {
            tracing::info!(anfragen, intakes, "Intakes und Protokoll aufgeräumt");
        }
        Err(e) => tracing::warn!(fehler = %e, "Aufräumen der Intakes fehlgeschlagen"),
    }
}

/// Aufräumjob im Takt `takt` (Rohablage, Intakes, Protokoll), bis `stopp` auf
/// `true` wechselt.
pub async fn aufraeumjob(
    speicher: Speicher,
    rohablage: Arc<Rohablage>,
    uhr: Arc<dyn Uhr>,
    takt: Duration,
    aufbewahrung: Aufbewahrung,
    mut stopp: watch::Receiver<bool>,
) {
    loop {
        aufraeumen(&speicher, &rohablage, uhr.jetzt(), aufbewahrung).await;
        tokio::select! {
            _ = tokio::time::sleep(takt) => {}
            _ = stopp.changed() => return,
        }
    }
}
