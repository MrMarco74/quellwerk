//! Gemeinsame Logikschicht von Web-GUI und TUI (Entwurf §5): Übersicht je
//! Quelle, Detail, Schlüsselverwaltung. Stände, Frische und Schlüssel kommen
//! direkt aus der Datenbank ([`Daten`]), der Soll-Takt aus `quellwerk.toml`
//! ([`konfig`]).

pub mod anzeige;
pub mod daten;
pub mod dienst;
pub mod konfig;
pub mod protokoll;
pub mod sperre;
pub mod status;
pub mod tui;
pub mod web;
pub mod zugaenge;

use std::collections::HashMap;
use std::time::Duration;

use modell::Recht;
use speicher::{
    Datenstand, Frische, IntakeZeile, QuelleInfo, RohdateiInfo, SCHLUESSEL_PRAEFIX, SchluesselInfo,
    schluessel_hash,
};
use time::OffsetDateTime;

pub use daten::{Daten, Testdaten};
pub use dienst::{Dienst, DienstFehler, DienstZiel, IntakeAnzeige};
pub use konfig::KonfigAuszug;
pub use status::Status;
pub use zugaenge::{ZugangsAnsicht, ZugangsEinstellung, ZugangsStatus, ZugangsZeile};

/// Eine Zeile der Übersicht.
#[derive(Debug, Clone, PartialEq)]
pub struct QuelleZeile {
    pub id: String,
    pub name: String,
    pub stufe: Option<String>,
    /// Einordnung der Nutzung aus der Konfiguration.
    pub nutzung: Nutzung,
    pub nutzung_hinweis: Option<String>,
    pub saetze: i64,
    /// Rohdateien auf der Platte (zstd) und Datenbankanteil in Bytes, aus der
    /// letzten Messung des Dienstes; 0, solange nicht gemessen wurde.
    pub datei_bytes: i64,
    pub db_bytes: i64,
    pub speicher_gemessen_am: Option<OffsetDateTime>,
    pub letzte_aenderung: Option<OffsetDateTime>,
    /// Typische Laufzeit eines Intakes (Median, 30 Tage) und Zahl der Werte.
    pub intake_median: Option<Duration>,
    pub intake_fertig: i64,
    pub intake_offen: i64,
    pub frische: Option<Frische>,
    pub takt: Option<Duration>,
    /// Feste Abrufzeiten (UTC) zusätzlich zum Takt.
    pub uhrzeiten: Vec<String>,
    pub status: Status,
}

/// Einordnung der Nutzung einer Quelle (`nutzung` in `quellwerk.toml`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Nutzung {
    /// Freie Lizenz oder Behördendaten mit klarer Erlaubnis.
    Offen,
    /// Vertrag, Kauf oder Zugang nur für nicht-kommerzielle Nutzung.
    Kommerziell,
    /// Bedingungen unklar oder nicht gefunden, Scraping, Leak-Daten.
    Grauzone,
    /// Nicht eingeordnet (Feld fehlt).
    Unbekannt,
}

impl Nutzung {
    pub fn aus(text: Option<&str>) -> Self {
        match text.map(str::trim) {
            Some("offen") => Self::Offen,
            Some("kommerziell") => Self::Kommerziell,
            Some("grauzone") => Self::Grauzone,
            _ => Self::Unbekannt,
        }
    }

    /// Anzeigetext (auch CSS-Klasse, nur `[a-z]`).
    pub fn text(self) -> &'static str {
        match self {
            Self::Offen => "offen",
            Self::Kommerziell => "kommerziell",
            Self::Grauzone => "grauzone",
            Self::Unbekannt => "unbekannt",
        }
    }
}

/// Detail einer Quelle.
#[derive(Debug, Clone)]
pub struct Detail {
    pub zeile: QuelleZeile,
    pub rohdateien: Vec<RohdateiInfo>,
    pub intakes: Vec<IntakeZeile>,
}

/// Zahl der Rohdateien und Intakes im Detail.
pub const DETAIL_ROHDATEIEN: i64 = 20;
pub const DETAIL_INTAKES: i64 = 20;

/// Eine Zeile der Schlüsselliste.
#[derive(Debug, Clone)]
pub struct SchluesselZeile {
    pub info: SchluesselInfo,
    /// `gültig`, `abgelaufen` oder `widerrufen`.
    pub zustand: &'static str,
    /// Reservierter Name (Schlüssel einer Oberfläche): keine Aktionen.
    pub gesperrt: bool,
    /// Der Schlüssel dieser laufenden Oberfläche.
    pub eigener: bool,
}

/// Ein neu erzeugter Schlüssel; der Klartext wird genau einmal angezeigt.
pub struct NeuerSchluessel {
    pub id: i64,
    pub werkzeug: String,
    pub klartext: String,
    /// Zusatz, z. B. wie viele bisherige Schlüssel auslaufen.
    pub hinweis: String,
}

// Kein Debug mit Klartext.
impl std::fmt::Debug for NeuerSchluessel {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NeuerSchluessel")
            .field("id", &self.id)
            .field("werkzeug", &self.werkzeug)
            .finish_non_exhaustive()
    }
}

/// Fügt Quellen, Stand, Frische und Takt zu Übersichtszeilen zusammen.
pub fn zeilen_bauen(
    quellen: Vec<QuelleInfo>,
    stand: Vec<Datenstand>,
    frische: Vec<Frische>,
    konfig: &KonfigAuszug,
    jetzt: OffsetDateTime,
) -> Vec<QuelleZeile> {
    let mut stand: HashMap<String, Datenstand> = stand
        .into_iter()
        .map(|s| (s.quelle_id.clone(), s))
        .collect();
    let mut frische: HashMap<String, Frische> = frische
        .into_iter()
        .map(|f| (f.quelle_id.clone(), f))
        .collect();
    quellen
        .into_iter()
        .map(|q| {
            let s = stand.remove(&q.id);
            let f = frische.remove(&q.id);
            let takt = konfig.takt(&q.id);
            QuelleZeile {
                nutzung: konfig.nutzung(&q.id),
                nutzung_hinweis: konfig.nutzung_hinweis(&q.id),
                status: if konfig.auf_anforderung(&q.id) {
                    status::Status::AufAnforderung
                } else {
                    status::berechnen(f.as_ref(), takt, jetzt)
                },
                saetze: s.as_ref().map_or(0, |s| s.saetze),
                datei_bytes: s.as_ref().and_then(|s| s.datei_bytes).unwrap_or(0),
                db_bytes: s.as_ref().and_then(|s| s.db_bytes).unwrap_or(0),
                speicher_gemessen_am: s.as_ref().and_then(|s| s.speicher_gemessen_am),
                intake_median: s
                    .as_ref()
                    .and_then(|s| s.intake_median_s)
                    .filter(|m| m.is_finite() && *m >= 0.0)
                    .map(Duration::from_secs_f64),
                intake_fertig: s.as_ref().map_or(0, |s| s.intake_fertig),
                intake_offen: s.as_ref().map_or(0, |s| s.intake_offen),
                letzte_aenderung: s.and_then(|s| s.letzte_aenderung),
                frische: f,
                takt,
                uhrzeiten: konfig.uhrzeiten(&q.id),
                stufe: q.stufe,
                name: q.name,
                id: q.id,
            }
        })
        .collect()
}

/// Zustand eines Schlüssels.
pub fn schluessel_zustand(k: &SchluesselInfo, jetzt: OffsetDateTime) -> &'static str {
    if k.widerrufen_am.is_some() {
        "widerrufen"
    } else if k.gueltig_bis.is_some_and(|g| g <= jetzt) {
        "abgelaufen"
    } else {
        "gültig"
    }
}

/// 32 Zufallsbytes als Hex mit Präfix `qw_`.
pub fn zufallsschluessel() -> Result<String, String> {
    let mut bytes = [0u8; 32];
    getrandom::fill(&mut bytes).map_err(|e| format!("Zufall: {e}"))?;
    let hex: String = bytes.iter().map(|b| format!("{b:02x}")).collect();
    Ok(format!("{SCHLUESSEL_PRAEFIX}{hex}"))
}

/// Rechte aus Text (`lesen,intake`).
pub fn rechte_lesen(text: &str) -> Result<Vec<Recht>, String> {
    text.split(',')
        .map(str::trim)
        .filter(|r| !r.is_empty())
        .map(|r| Recht::aus_text(r).ok_or_else(|| format!("unbekanntes Recht {r:?}")))
        .collect()
}

/// Zugang zum laufenden Dienst für den Intake.
#[derive(Debug)]
pub enum DienstZugang {
    Bereit(Dienst),
    /// Intake nicht möglich, mit Grund (z. B. Dienst ohne TLS).
    Nicht(String),
}

/// Eigener Werkzeugschlüssel der laufenden Oberfläche (Klartext nur im
/// [`Dienst`], nie auf Platte).
#[derive(Debug, Clone)]
pub struct EigenerSchluessel {
    pub id: i64,
    pub werkzeug: &'static str,
}

/// Widerruft alle offenen Schlüssel von `werkzeug` (nicht rotieren: es soll
/// sich nichts ansammeln) und liefert ihre Zahl.
async fn eigene_widerrufen<D: Daten>(daten: &D, werkzeug: &str) -> Result<usize, String> {
    let mut n = 0;
    for k in daten.schluessel_liste().await? {
        if k.werkzeug == werkzeug
            && k.widerrufen_am.is_none()
            && daten.schluessel_widerrufen(k.id).await?
        {
            n += 1;
        }
    }
    Ok(n)
}

/// Wartet auf SIGINT oder SIGTERM.
pub async fn signal() {
    let term = async {
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut s) => {
                s.recv().await;
            }
            Err(e) => {
                tracing::error!(fehler = %e, "SIGTERM nicht abfangbar");
                std::future::pending::<()>().await;
            }
        }
    };
    tokio::select! {
        _ = tokio::signal::ctrl_c() => {},
        _ = term => {},
    }
}

/// Logikschicht über einem Datenzugang.
pub struct Oberflaeche<D> {
    pub daten: D,
    pub konfig: KonfigAuszug,
    pub dienst: DienstZugang,
    pub eigener: Option<EigenerSchluessel>,
    /// Zugangsdaten der Quellen (Hauptschlüssel); ohne ihn ist die Seite gesperrt.
    pub zugang: ZugangsEinstellung,
}

impl<D: Daten> Oberflaeche<D> {
    /// Ohne Dienst (Intake nicht möglich).
    pub fn neu(daten: D, konfig: KonfigAuszug) -> Self {
        Self {
            daten,
            konfig,
            dienst: DienstZugang::Nicht("Dienst nicht eingerichtet".into()),
            eigener: None,
            zugang: ZugangsEinstellung::default(),
        }
    }

    /// Start einer Oberfläche (Entwurf §9.2): alte Schlüssel von `werkzeug`
    /// widerrufen, einen neuen mit `lesen,intake` anlegen und den Dienst-Client
    /// damit bauen. Ist der Dienst nicht konfigurierbar (z. B. ohne TLS), läuft
    /// die Oberfläche ohne Intake weiter.
    pub async fn starten(
        daten: D,
        konfig: KonfigAuszug,
        werkzeug: &'static str,
        ziel: Result<DienstZiel, String>,
    ) -> Result<Self, String> {
        debug_assert!(sperre::reserviert(werkzeug));
        let alt = eigene_widerrufen(&daten, werkzeug).await?;
        if alt > 0 {
            tracing::info!(werkzeug, alt, "alte Schlüssel der Oberfläche widerrufen");
        }
        let ziel = match ziel {
            Ok(z) => z,
            Err(grund) => {
                tracing::warn!(%grund, "Intake nicht möglich");
                return Ok(Self {
                    daten,
                    konfig,
                    dienst: DienstZugang::Nicht(grund),
                    eigener: None,
                    zugang: ZugangsEinstellung::default(),
                });
            }
        };
        let klartext = zufallsschluessel()?;
        let id = daten
            .schluessel_anlegen(
                werkzeug,
                &schluessel_hash(&klartext),
                &[Recht::Lesen, Recht::Intake],
                None,
            )
            .await?
            .map_err(|e| e.to_string())?;
        tracing::info!(werkzeug, id, ziel = %ziel.beschreibung, "eigener Schlüssel angelegt");
        Ok(Self {
            daten,
            konfig,
            dienst: DienstZugang::Bereit(ziel.mit_schluessel(klartext)),
            eigener: Some(EigenerSchluessel { id, werkzeug }),
            zugang: ZugangsEinstellung::default(),
        })
    }

    /// Sauberes Ende: eigenen Schlüssel widerrufen.
    pub async fn beenden(&self) {
        if let Some(e) = &self.eigener {
            match self.daten.schluessel_widerrufen(e.id).await {
                Ok(_) => tracing::info!(
                    werkzeug = e.werkzeug,
                    id = e.id,
                    "eigener Schlüssel widerrufen"
                ),
                Err(f) => {
                    tracing::error!(fehler = %f, id = e.id, "eigener Schlüssel nicht widerrufen")
                }
            }
        }
    }

    /// Grund, warum kein Intake möglich ist (`None`: Dienst eingerichtet).
    pub fn intake_gesperrt(&self) -> Option<&str> {
        match &self.dienst {
            DienstZugang::Bereit(_) => None,
            DienstZugang::Nicht(g) => Some(g),
        }
    }

    /// Stößt einen Intake an. `parametersatz` ist JSON-Text (leer = `{}`).
    pub async fn intake_starten(&self, quelle: &str, parametersatz: &str) -> IntakeAnzeige {
        let DienstZugang::Bereit(dienst) = &self.dienst else {
            return IntakeAnzeige::fehler(format!(
                "Intake nicht möglich: {}",
                self.intake_gesperrt().unwrap_or_default()
            ));
        };
        let p = match parametersatz.trim() {
            "" => serde_json::json!({}),
            t => match serde_json::from_str::<serde_json::Value>(t) {
                Ok(v) if v.is_object() => v,
                Ok(_) => return IntakeAnzeige::fehler("Parametersatz muss ein JSON-Objekt sein"),
                Err(e) => return IntakeAnzeige::fehler(format!("Parametersatz kein JSON: {e}")),
            },
        };
        let a = match dienst.intake_anstossen(quelle, &p).await {
            Ok(a) => a,
            Err(e) => IntakeAnzeige::fehler(e.text()),
        };
        tracing::info!(
            aktion = "intake_starten",
            quelle,
            parametersatz = %p,
            intake = ?a.id,
            ergebnis = %a.text,
            "Intake angestoßen"
        );
        a
    }

    /// Stand eines Intakes: vom Dienst, bei 404 oder nicht erreichbarem
    /// Dienst aus der Datenbank.
    pub async fn intake_stand(&self, id: i64) -> IntakeAnzeige {
        let vom_dienst = match &self.dienst {
            DienstZugang::Bereit(d) => Some(d.intake_stand(id).await),
            DienstZugang::Nicht(_) => None,
        };
        let hinweis = match vom_dienst {
            Some(Ok(a)) => return a,
            Some(Err(DienstFehler::Antwort(t))) => return IntakeAnzeige::fehler(t),
            Some(Err(e @ DienstFehler::NichtErreichbar(_))) => Some(e.text()),
            Some(Err(DienstFehler::Unbekannt)) | None => None,
        };
        match self.daten.intake(id).await {
            Ok(Some(z)) => {
                let mut a = dienst::aus_zeile(&z);
                if let Some(h) = hinweis {
                    a.text = format!("{} – {h}", a.text);
                }
                a
            }
            Ok(None) => IntakeAnzeige::fehler(format!("Intake {id} unbekannt")),
            Err(e) => IntakeAnzeige::fehler(format!("Datenbank: {e}")),
        }
    }

    pub async fn uebersicht(&self, jetzt: OffsetDateTime) -> Result<Vec<QuelleZeile>, String> {
        let (q, s, f) = tokio::try_join!(
            self.daten.quellen(),
            self.daten.datenstand(),
            self.daten.frische_alle()
        )?;
        let mut zeilen = zeilen_bauen(q, s, f, &self.konfig, jetzt);
        let ohne = self.ohne_zugang().await?;
        for z in &mut zeilen {
            z.status =
                status::verfeinern(z.status, z.frische.as_ref(), ohne.contains(z.id.as_str()));
        }
        Ok(zeilen)
    }

    /// Quellen mit Pflichtzugang, der weder in der Datenbank noch in der
    /// Umgebung dieser Oberfläche steht.
    async fn ohne_zugang(&self) -> Result<std::collections::HashSet<&'static str>, String> {
        let stand = self.daten.zugang_status().await?;
        Ok(speicher::ZUGAENGE
            .iter()
            .filter(|d| d.pflicht)
            .filter(|d| !stand.iter().any(|s| s.quelle == d.quelle))
            .filter(|d| !(self.zugang.umgebung_gesetzt)(d.umgebung))
            .flat_map(|d| d.quellen.iter().copied())
            .collect())
    }

    /// Detail einer Quelle (`None`, wenn unbekannt).
    pub async fn detail(
        &self,
        quelle: &str,
        jetzt: OffsetDateTime,
    ) -> Result<Option<Detail>, String> {
        let Some(zeile) = self
            .uebersicht(jetzt)
            .await?
            .into_iter()
            .find(|z| z.id == quelle)
        else {
            return Ok(None);
        };
        let (rohdateien, intakes) = tokio::try_join!(
            self.daten.rohdateien(quelle, DETAIL_ROHDATEIEN),
            self.daten.intakes(quelle, DETAIL_INTAKES)
        )?;
        Ok(Some(Detail {
            zeile,
            rohdateien,
            intakes,
        }))
    }

    pub async fn schluessel(&self, jetzt: OffsetDateTime) -> Result<Vec<SchluesselZeile>, String> {
        Ok(self
            .daten
            .schluessel_liste()
            .await?
            .into_iter()
            .map(|info| SchluesselZeile {
                zustand: schluessel_zustand(&info, jetzt),
                gesperrt: sperre::reserviert(&info.werkzeug),
                eigener: self.eigener.as_ref().is_some_and(|e| e.id == info.id),
                info,
            })
            .collect())
    }

    /// Legt einen Schlüssel an (reservierte Namen gesperrt).
    pub async fn schluessel_anlegen(
        &self,
        werkzeug: &str,
        rechte: &[Recht],
        gueltig_tage: Option<u32>,
    ) -> Result<NeuerSchluessel, String> {
        let werkzeug = werkzeug.trim();
        sperre::pruefen(werkzeug)?;
        let klartext = zufallsschluessel()?;
        let gueltig_bis =
            gueltig_tage.map(|t| OffsetDateTime::now_utc() + time::Duration::days(i64::from(t)));
        let id = self
            .daten
            .schluessel_anlegen(werkzeug, &schluessel_hash(&klartext), rechte, gueltig_bis)
            .await?
            .map_err(|e| e.to_string())?;
        tracing::info!(
            aktion = "schluessel_anlegen",
            werkzeug,
            id,
            "Schlüssel angelegt"
        );
        Ok(NeuerSchluessel {
            id,
            werkzeug: werkzeug.into(),
            klartext,
            hinweis: match gueltig_tage {
                Some(t) => format!("gültig {t} Tage"),
                None => "unbefristet".into(),
            },
        })
    }

    /// Rotiert die Schlüssel eines Werkzeugs (reservierte Namen gesperrt).
    pub async fn schluessel_rotieren(
        &self,
        werkzeug: &str,
        uebergang_tage: u32,
    ) -> Result<NeuerSchluessel, String> {
        let werkzeug = werkzeug.trim();
        sperre::pruefen(werkzeug)?;
        let klartext = zufallsschluessel()?;
        let frist = time::Duration::days(i64::from(uebergang_tage));
        let (id, alt) = self
            .daten
            .schluessel_rotieren(werkzeug, &schluessel_hash(&klartext), frist)
            .await?
            .map_err(|e| e.to_string())?;
        tracing::info!(
            aktion = "schluessel_rotieren",
            werkzeug,
            id,
            auslaufend = alt,
            "Schlüssel rotiert"
        );
        Ok(NeuerSchluessel {
            id,
            werkzeug: werkzeug.into(),
            klartext,
            hinweis: format!("{alt} bisherige laufen in {uebergang_tage} Tagen ab"),
        })
    }

    /// Widerruft einen Schlüssel; Schlüssel der Oberflächen sind gesperrt.
    pub async fn schluessel_widerrufen(&self, id: i64) -> Result<String, String> {
        let liste = self.daten.schluessel_liste().await?;
        let k = liste
            .iter()
            .find(|k| k.id == id)
            .ok_or_else(|| format!("Schlüssel {id} unbekannt"))?;
        if sperre::reserviert(&k.werkzeug) {
            return Err(format!(
                "Schlüssel {id} gehört einer Oberfläche und ist hier nicht widerrufbar"
            ));
        }
        if !self.daten.schluessel_widerrufen(id).await? {
            return Err(format!("Schlüssel {id} ist schon widerrufen"));
        }
        tracing::info!(aktion = "schluessel_widerrufen", werkzeug = %k.werkzeug, id, "Schlüssel widerrufen");
        Ok(k.werkzeug.clone())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use time::macros::datetime;

    const JETZT: OffsetDateTime = datetime!(2026-12-15 12:00 UTC);

    fn quelle(id: &str) -> QuelleInfo {
        QuelleInfo {
            id: id.into(),
            name: id.to_uppercase(),
            anbieter: "test".into(),
            stufe: Some("A".into()),
            nutzungsbedingungen: "intern".into(),
            nutzung: None,
        }
    }

    #[test]
    fn quelle_auf_anforderung_ohne_ampel() {
        let konfig = KonfigAuszug::aus_text(
            "[quelle.adv]\nhoechstalter_s = 86400\n[quelle.a]\ntakt_s = 60\n",
        )
        .unwrap();
        let frische = |id: &str| Frische {
            quelle_id: id.into(),
            letzter_versuch: Some(JETZT),
            letzter_erfolg: Some(JETZT - time::Duration::days(30)),
            letzter_fehler: Some(JETZT),
            fehlertext: Some("HTTP 404".into()),
            fehler_in_folge: 2,
        };
        let z = zeilen_bauen(
            vec![quelle("adv"), quelle("a")],
            Vec::new(),
            vec![frische("adv"), frische("a")],
            &konfig,
            JETZT,
        );
        assert_eq!(z[0].status, Status::AufAnforderung);
        assert_eq!(z[0].status.text(), "auf Anforderung");
        assert_eq!(z[0].status.klasse(), "neutral");
        assert_eq!(z[1].status, Status::Fehler(2));
    }

    fn ui() -> Oberflaeche<Testdaten> {
        let konfig = KonfigAuszug::aus_text("[quelle.a]\ntakt_s = 3600\n").unwrap();
        Oberflaeche::neu(Testdaten::default(), konfig)
    }

    #[test]
    fn zeilen_aus_allen_teilen() {
        let konfig = KonfigAuszug::aus_text(
            "[quelle.a]\ntakt_s = 3600\nuhrzeiten_utc = [\"01:00\"]\nnutzung = \"offen\"\nnutzung_hinweis = \"CC0\"\n",
        )
        .unwrap();
        let z = zeilen_bauen(
            vec![quelle("a"), quelle("b")],
            vec![Datenstand {
                quelle_id: "a".into(),
                saetze: 7,
                letzte_aenderung: Some(JETZT),
                datei_bytes: Some(2_500_000),
                db_bytes: Some(7_000_000),
                speicher_gemessen_am: Some(JETZT),
                intake_median_s: Some(90.0),
                intake_fertig: 4,
                intake_offen: 2,
            }],
            vec![Frische {
                quelle_id: "a".into(),
                letzter_versuch: Some(JETZT),
                letzter_erfolg: Some(JETZT - time::Duration::minutes(30)),
                letzter_fehler: None,
                fehlertext: None,
                fehler_in_folge: 0,
            }],
            &konfig,
            JETZT,
        );
        assert_eq!(z.len(), 2);
        assert_eq!((z[0].saetze, z[0].status), (7, Status::Ok));
        assert_eq!(z[0].intake_median, Some(Duration::from_secs(90)));
        assert_eq!((z[0].intake_fertig, z[0].intake_offen), (4, 2));
        assert_eq!(z[1].intake_median, None);
        assert_eq!(z[0].takt, Some(Duration::from_secs(3600)));
        assert_eq!(z[0].uhrzeiten, ["01:00"]);
        assert!(z[1].uhrzeiten.is_empty());
        assert_eq!((z[1].saetze, z[1].status), (0, Status::NieGelaufen));
        assert_eq!(z[0].nutzung, Nutzung::Offen);
        assert_eq!(z[0].nutzung_hinweis.as_deref(), Some("CC0"));
        // b fehlt in der toml: unbekannt
        assert_eq!(z[1].nutzung, Nutzung::Unbekannt);
        assert_eq!(z[1].nutzung_hinweis, None);
    }

    #[tokio::test]
    async fn reservierte_namen_in_der_oberflaeche_gesperrt() {
        let ui = ui();
        for name in [sperre::WERKZEUG_WEB, "quellwerk-oberflaeche-neu"] {
            assert!(
                ui.schluessel_anlegen(name, &[Recht::Lesen], None)
                    .await
                    .is_err()
            );
            assert!(ui.schluessel_rotieren(name, 7).await.is_err());
        }
        assert!(
            ui.daten.schluessel.lock().unwrap().is_empty(),
            "nichts angelegt"
        );
        // eigener Schlüssel (direkt angelegt) ist nicht widerrufbar
        let id = ui
            .daten
            .schluessel_anlegen(sperre::WERKZEUG_WEB, &[0; 32], &[Recht::Lesen], None)
            .await
            .unwrap()
            .unwrap();
        assert!(ui.schluessel_widerrufen(id).await.is_err());
        let l = ui.schluessel(JETZT).await.unwrap();
        assert!(l[0].gesperrt && l[0].zustand == "gültig");
    }

    #[tokio::test]
    async fn anlegen_rotieren_widerrufen() {
        let ui = ui();
        let n = ui
            .schluessel_anlegen(" sentinel ", &[Recht::Lesen, Recht::Intake], Some(30))
            .await
            .unwrap();
        assert!(n.klartext.starts_with("qw_") && n.klartext.len() == 67);
        assert_eq!(n.werkzeug, "sentinel");
        assert!(
            !format!("{n:?}").contains(&n.klartext),
            "Debug ohne Klartext"
        );
        let r = ui.schluessel_rotieren("sentinel", 7).await.unwrap();
        assert_ne!(r.klartext, n.klartext);
        assert!(r.hinweis.starts_with("1 bisherige"));
        assert_eq!(ui.schluessel_widerrufen(r.id).await.unwrap(), "sentinel");
        assert!(
            ui.schluessel_widerrufen(r.id).await.is_err(),
            "schon widerrufen"
        );
        assert!(ui.schluessel_widerrufen(999).await.is_err());
        assert!(
            ui.schluessel_anlegen("Gross", &[Recht::Lesen], None)
                .await
                .is_err()
        );
        assert!(ui.schluessel_anlegen("ohne", &[], None).await.is_err());
    }

    #[tokio::test]
    async fn eigener_schluessel_beim_start_und_ende() {
        let daten = Testdaten::default();
        // ein alter, nie widerrufener Schlüssel einer früheren Instanz
        daten
            .schluessel_anlegen(sperre::WERKZEUG_TUI, &[0; 32], &[Recht::Lesen], None)
            .await
            .unwrap()
            .unwrap();
        let konfig = KonfigAuszug::aus_text("").unwrap();
        let ziel = DienstZiel::fuer_test("http://127.0.0.1:9/".parse().unwrap());
        let ui = Oberflaeche::starten(daten, konfig, sperre::WERKZEUG_TUI, Ok(ziel))
            .await
            .unwrap();
        let l = ui.schluessel(JETZT).await.unwrap();
        assert_eq!(l.len(), 2);
        assert_eq!(
            l[0].zustand, "widerrufen",
            "alter widerrufen, nicht rotiert"
        );
        assert!(l[1].eigener && l[1].zustand == "gültig");
        assert_eq!(l[1].info.rechte, vec!["lesen", "intake"]);
        ui.beenden().await;
        let l = ui.schluessel(JETZT).await.unwrap();
        assert!(l.iter().all(|k| k.zustand == "widerrufen"));
    }

    #[tokio::test]
    async fn ohne_dienst_kein_schluessel_und_db_rueckfall() {
        let daten = Testdaten::default();
        daten.intakes.lock().unwrap().push(IntakeZeile {
            id: 4,
            quelle_id: "a".into(),
            parametersatz: serde_json::json!({}),
            ausloeser: "anforderung".into(),
            status: "fertig".into(),
            fruehestens: None,
            angelegt_am: JETZT,
            gestartet_am: None,
            beendet_am: None,
            abgerufen_am: Some(JETZT),
            fehler: None,
        });
        let konfig = KonfigAuszug::aus_text("").unwrap();
        let ui = Oberflaeche::starten(
            daten,
            konfig,
            sperre::WERKZEUG_WEB,
            Err("Dienst ohne TLS".into()),
        )
        .await
        .unwrap();
        assert!(ui.eigener.is_none() && ui.schluessel(JETZT).await.unwrap().is_empty());
        assert_eq!(ui.intake_gesperrt(), Some("Dienst ohne TLS"));
        let a = ui.intake_starten("a", "").await;
        assert!(a.text.starts_with("Intake nicht möglich: Dienst ohne TLS"));
        let a = ui.intake_stand(4).await;
        assert_eq!((a.herkunft, a.ende), ("Datenbank", true));
        assert!(ui.intake_stand(5).await.text.contains("unbekannt"));
    }

    #[tokio::test]
    async fn parametersatz_wird_geprueft() {
        let ui = Oberflaeche {
            dienst: DienstZugang::Bereit(
                DienstZiel::fuer_test("http://127.0.0.1:9/".parse().unwrap())
                    .mit_schluessel("qw_x".into()),
            ),
            ..ui()
        };
        assert!(
            ui.intake_starten("a", "[1]")
                .await
                .text
                .contains("JSON-Objekt")
        );
        assert!(
            ui.intake_starten("a", "{kaputt")
                .await
                .text
                .contains("kein JSON")
        );
    }

    #[test]
    fn rechte_aus_text() {
        assert_eq!(
            rechte_lesen("lesen, intake").unwrap(),
            vec![Recht::Lesen, Recht::Intake]
        );
        assert!(rechte_lesen("lesen,schreiben").is_err());
        assert!(rechte_lesen("").unwrap().is_empty());
    }
}
