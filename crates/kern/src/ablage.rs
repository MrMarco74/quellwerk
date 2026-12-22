//! Ablage der Abrufergebnisse in der Datenbank: Rohdateien, Rohsätze (bzw.
//! Sonderdaten wie der EPSS-Stand), Frische.
//! Dazu der Aufräumjob (Rohablage, Intakes, Anforderungsprotokoll).

use std::sync::Arc;
use std::time::Duration;

use abrufer::{Ablage, AblageFehler, Abrufer, Lieferung, Sonderdaten, Uhr, Zukunft};
use speicher::{
    EpssErgebnis, EpssErsatz, NeueQuelle, NeueRohdatei, NeuerRohsatz, Rohablage, Speicher,
};
use time::OffsetDateTime;
use tokio::sync::watch;

use crate::konfig::Konfig;

/// [`Ablage`] auf PostgreSQL und Dateisystem.
pub struct DbAblage {
    pub speicher: Speicher,
    pub rohablage: Arc<Rohablage>,
}

impl DbAblage {
    /// Ersetzt den EPSS-Stand durch die zerlegte Tagesdatei.
    async fn epss_ersetzen(
        &self,
        quelle: &str,
        zeit: OffsetDateTime,
        rohdatei_id: i64,
        d: &parser::epss::EpssDatei,
    ) -> speicher::Ergebnis<()> {
        let ersatz = EpssErsatz {
            quelle_id: quelle,
            modell_version: &d.modell_version,
            datum: d.datum,
            veroeffentlicht: d.veroeffentlicht,
            rohdatei_id,
            abgerufen_am: zeit,
            cves: d.werte.iter().map(|w| w.cve.as_str()).collect(),
            scores: d.werte.iter().map(|w| w.score).collect(),
            perzentile: d.werte.iter().map(|w| w.perzentil).collect(),
        };
        match self.speicher.epss_ersetzen(&ersatz).await? {
            EpssErgebnis::Ersetzt { vorher, nachher } => tracing::info!(
                quelle,
                datum = %d.datum,
                modell = %d.modell_version,
                vorher,
                nachher,
                "EPSS-Stand ersetzt"
            ),
            EpssErgebnis::Unveraendert => {
                tracing::info!(quelle, datum = %d.datum, "EPSS-Stand unverändert (gleicher Tag)");
            }
        }
        Ok(())
    }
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
                if let Some(sonder) = abrufer.sonderdaten(lieferung) {
                    // Eigene Tabelle statt Rohsätzen (EPSS: nur aktueller Stand).
                    match sonder? {
                        Sonderdaten::Epss(d) => {
                            self.epss_ersetzen(quelle, zeit, datei.rohdatei_id, &d)
                                .await?;
                        }
                    }
                    continue;
                }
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
                nutzung: q.nutzung.clone(),
            })
            .await?;
    }
    Ok(())
}

/// Aufbewahrungsfristen des Aufräumjobs in Tagen.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Aufbewahrung {
    pub rohdatei_tage: u32,
    pub intake_tage: u32,
    pub anfrage_tage: u32,
    /// Quellen mit eigener, kurzer Rohdatei-Frist (ohne Wochendatei), z. B.
    /// `("epss", 7)`.
    pub je_quelle: Vec<(String, u32)>,
}

/// Ein Durchgang des Aufräumjobs: Rohablage, dann Intakes und Protokoll.
pub async fn aufraeumen(
    speicher: &Speicher,
    rohablage: &Rohablage,
    jetzt: OffsetDateTime,
    aufbewahrung: &Aufbewahrung,
) {
    let tage = |t: u32| time::Duration::days(i64::from(t));
    // Zuerst die kurzen Fristen je Quelle, dann die allgemeine Regel.
    for (quelle, t) in &aufbewahrung.je_quelle {
        match speicher
            .rohdateien_aufraeumen_quelle(rohablage, quelle, jetzt, tage(*t))
            .await
        {
            Ok(n) => tracing::info!(quelle, entfernt = n, "Rohablage der Quelle aufgeräumt"),
            Err(e) => {
                tracing::warn!(quelle, fehler = %e, "Aufräumen der Rohablage fehlgeschlagen");
            }
        }
    }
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
        aufraeumen(&speicher, &rohablage, uhr.jetzt(), &aufbewahrung).await;
        tokio::select! {
            _ = tokio::time::sleep(takt) => {}
            _ = stopp.changed() => return,
        }
    }
}

/// Erste Messung des Speicherbedarfs so lange nach dem Start, damit sie nicht
/// mit dem Anlauf der Abrufe zusammenfällt.
const VERMESSEN_VERZOEGERUNG: Duration = Duration::from_secs(600);

/// Misst im Takt `takt` den Speicherbedarf je Quelle (Platte, Datenbank) und
/// legt ihn in `quelle_speicher` ab, bis `stopp` auf `true` wechselt. Ein
/// Fehler wird protokolliert; die alte Messung bleibt dann stehen.
pub async fn vermessjob(
    speicher: Speicher,
    rohablage: Arc<Rohablage>,
    uhr: Arc<dyn Uhr>,
    takt: Duration,
    mut stopp: watch::Receiver<bool>,
) {
    let mut warten = VERMESSEN_VERZOEGERUNG.min(takt);
    loop {
        tokio::select! {
            _ = tokio::time::sleep(warten) => {}
            _ = stopp.changed() => return,
        }
        let start = std::time::Instant::now();
        match speicher
            .speicherbedarf_messen(rohablage.wurzel(), uhr.jetzt())
            .await
        {
            Ok(m) => {
                let fehlend: i64 = m.values().map(|b| i64::from(b.dateien_fehlend)).sum();
                tracing::info!(
                    quellen = m.len(),
                    dateien_fehlend = fehlend,
                    dauer_ms = start.elapsed().as_millis() as u64,
                    "Speicherbedarf gemessen"
                );
            }
            Err(e) => tracing::warn!(fehler = %e, "Messung des Speicherbedarfs fehlgeschlagen"),
        }
        warten = takt;
    }
}

/// Erster Lauf der NVD-Einstufung nach dem Start; danach alle
/// [`EINSTUFEN_TAKT`]. Der erste Lauf nach dem Einführen der Tabelle stuft den
/// ganzen NVD-Bestand ein, jeder weitere nur neue Versionen.
const EINSTUFEN_VERZOEGERUNG: Duration = Duration::from_secs(120);
const EINSTUFEN_TAKT: Duration = Duration::from_secs(900);

/// Hält `nvd_einstufung` (NVD-Wochenzählung), `cve_suche` (CVE-Suche),
/// `cve_betroffen` (Produkt und Version), `quellen_suche` (Suche über alle
/// Quellen) und `ioc_suche` (IOC-Suche) aktuell.
pub async fn einstufjob(speicher: Speicher, mut stopp: watch::Receiver<bool>) {
    let mut warten = EINSTUFEN_VERZOEGERUNG;
    loop {
        tokio::select! {
            _ = tokio::time::sleep(warten) => {}
            _ = stopp.changed() => return,
        }
        let start = std::time::Instant::now();
        match speicher.nvd_einstufung_nachziehen().await {
            Ok(0) => {}
            Ok(n) => tracing::info!(
                eingestuft = n,
                dauer_ms = start.elapsed().as_millis() as u64,
                "NVD-Einstufung nachgezogen"
            ),
            Err(e) => tracing::warn!(fehler = %e, "NVD-Einstufung fehlgeschlagen"),
        }
        let start = std::time::Instant::now();
        match speicher.cve_suche_nachziehen().await {
            Ok(0) => {}
            Ok(n) => tracing::info!(
                uebernommen = n,
                dauer_ms = start.elapsed().as_millis() as u64,
                "CVE-Suche nachgezogen"
            ),
            Err(e) => tracing::warn!(fehler = %e, "CVE-Suche: Nachziehen fehlgeschlagen"),
        }
        let start = std::time::Instant::now();
        match crate::cve_betroffen::nachziehen(&speicher).await {
            Ok(0) => {}
            Ok(n) => tracing::info!(
                uebernommen = n,
                dauer_ms = start.elapsed().as_millis() as u64,
                "Versionsangaben nachgezogen"
            ),
            Err(e) => tracing::warn!(fehler = %e, "Versionsangaben: Nachziehen fehlgeschlagen"),
        }
        let start = std::time::Instant::now();
        let n = crate::quellen_suche::nachziehen(&speicher).await;
        if n > 0 {
            tracing::info!(
                uebernommen = n,
                dauer_ms = start.elapsed().as_millis() as u64,
                "Quellensuche nachgezogen"
            );
        }
        let start = std::time::Instant::now();
        let n = crate::ioc_suche::nachziehen(&speicher).await;
        if n > 0 {
            tracing::info!(
                uebernommen = n,
                dauer_ms = start.elapsed().as_millis() as u64,
                "IOC-Suche nachgezogen"
            );
        }
        warten = EINSTUFEN_TAKT;
    }
}
