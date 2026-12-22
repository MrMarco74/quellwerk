//! Datenhaltung von quellwerk: PostgreSQL mit TimescaleDB.
//!
//! Drei Schichten (Entwurf §5): Rohschicht (`quelle`, `rohdatei`, `rohsatz`,
//! `rohsatz_stand`), zusammengeführte Sicht (`objekt`, `objekt_quelle`) und
//! Bewertungsschicht (`bewertung`). Schema und Rollen stehen in `migrations/`.
//!
//! Zwei Zeiten (§11): `abgerufen_von` ist die Abrufzeit bei quellwerk ("Stand am
//! Tag X"), `quellzeit` die Zeit laut Quelle (Zeitreihen).
//!
//! Schreibregel "nur Änderungen": ein neuer `rohsatz` entsteht nur, wenn sich die
//! Prüfsumme des normalisierten Inhalts ändert; sonst wird nur `zuletzt_gesehen`
//! in `rohsatz_stand` fortgeschrieben. `rohsatz` ist damit rein anhängend, und
//! komprimierte Chunks werden nie nachträglich geändert.

mod bewertung;
mod cve_betroffen;
mod cve_suche;
mod epss;
mod fehlt;
mod frische;
mod import;
mod intake;
mod ioc_suche;
mod nvd_wochen;
mod pruefsumme;
mod quellen_suche;
mod rohablage;
#[macro_use]
mod rohsatz;
mod abfrage;
mod schluessel;
mod speicherbedarf;
mod verweise;
mod zugang;

pub use abfrage::{BewertungZeile, Datenstand, QuelleInfo, RohdateiInfo};
pub use bewertung::NeueBewertung;
pub use cve_betroffen::{BetroffenAngabe, BetroffenZeile};
pub use cve_suche::{
    CveFilter, CveSortierung, CveSuchCursor, CveTreffer, EXPLOIT_QUELLEN, KEV_QUELLE, SUCHAUSDRUCK,
    name_normalisieren, suchwoerter,
};
pub use epss::{EPSS_MINDESTANTEIL, EpssErgebnis, EpssErsatz, EpssStand, EpssZeile};
pub use fehlt::{FEHLT_RUECKOFF_TAGE, fehlt_wartezeit};
pub use frische::Frische;
pub use import::{ImportAbgleich, ImportErgebnis, MARKE as IMPORT_MARKE, ist_import};
pub use intake::{IntakeZeile, NeueIntakeAnfrage, VERWAIST};
pub use ioc_suche::IocTreffer;
pub use nvd_wochen::{NvdWoche, montag as iso_montag, nvd_einstufen};
pub use pruefsumme::pruefsumme;
pub use quellen_suche::{
    QUELLEN_SUCHAUSDRUCK, QuellenCursor, QuellenFilter, QuellenSortierung, QuellenTreffer,
    Sucheintrag,
};
pub use rohablage::{Abgelegt, NeueRohdatei, Rohablage, dateiname};
pub use rohsatz::{
    NeuerRohsatz, Rohsatz, SatzFilter, SchreibErgebnis, ZeitreiheCursor, like_teiltext,
};
pub use schluessel::{
    SCHLUESSEL_PRAEFIX, SchluesselFehler, SchluesselInfo, Zugang, schluessel_hash,
};
pub use speicherbedarf::Speicherbedarf;
pub use verweise::{cve_normalisiert, cve_verweise, quellen_mit_verweisen};
pub use zugang::{
    Entschluesselt, Klartext, UMGEBUNG_ABUSECH, UMGEBUNG_CLOUDFLARE, UMGEBUNG_GITHUB,
    UMGEBUNG_GREYNOISE, UMGEBUNG_NVD, UMGEBUNG_OTX, UMGEBUNG_SHADOWSERVER, UMGEBUNG_VULNCHECK,
    UMGEBUNG_ZUGANGSSCHLUESSEL, Versiegelt, ZUGAENGE, ZugangFehler, ZugangStand, ZugangsDef,
    Zugangsschluessel, entschluesseln, zugang_def, zugang_fuer_quelle,
};

use modell::Quellstufe;
use sqlx::PgPool;
use sqlx::postgres::PgPoolOptions;
use time::OffsetDateTime;

/// Eingebettete Migrationen (`crates/speicher/migrations`).
pub static MIGRATIONEN: sqlx::migrate::Migrator = sqlx::migrate!("./migrations");

/// Fehler der Datenhaltung.
#[derive(Debug, thiserror::Error)]
pub enum Fehler {
    #[error("Datenbank: {0}")]
    Datenbank(#[from] sqlx::Error),
    #[error("Migration: {0}")]
    Migration(#[from] sqlx::migrate::MigrateError),
    /// Abrufzeit liegt vor der jüngsten Version; die Historie ist nur anhängend.
    #[error("Abrufzeit {abgerufen_am} liegt vor dem Stand {stand} ({quelle}/{schluessel})")]
    Rueckdatiert {
        quelle: String,
        schluessel: String,
        abgerufen_am: OffsetDateTime,
        stand: OffsetDateTime,
    },
    /// Eine andere Version desselben Schlüssels zur selben Abrufzeit liegt schon
    /// vor (zweiter Schreibaufruf mit gleicher Zeit); `rohsatz` ist nur anhängend.
    #[error("andere Version zur selben Abrufzeit {abgerufen_am} vorhanden ({quelle}/{schluessel})")]
    GleicheAbrufzeit {
        quelle: String,
        schluessel: String,
        abgerufen_am: OffsetDateTime,
    },
    /// EPSS-Datei für einen älteren Tag als der gespeicherte Stand.
    #[error("EPSS-Datei vom {neu} ist älter als der Stand vom {stand}")]
    EpssAelter { neu: time::Date, stand: time::Date },
    /// EPSS-Datei mit deutlich weniger CVEs als der Bestand (abgeschnitten?).
    #[error("EPSS-Datei mit {nachher} CVEs statt bisher {vorher}, Stand bleibt")]
    EpssEingebrochen { vorher: i64, nachher: i64 },
    /// Dateisystem der Rohablage.
    #[error("Rohablage {pfad}: {quelle}")]
    Datei {
        pfad: String,
        #[source]
        quelle: std::io::Error,
    },
}

pub type Ergebnis<T> = Result<T, Fehler>;

/// Stammdaten einer Quelle.
#[derive(Debug, Clone)]
pub struct NeueQuelle {
    /// Kennung aus `[a-z0-9_]`, z. B. `cisa_kev`.
    pub id: String,
    pub name: String,
    pub anbieter: String,
    /// `None` = keine Stufe (z. B. EPSS).
    pub stufe: Option<Quellstufe>,
    /// Standard `intern` (nur eigene Werkzeuge, keine Weitergabe).
    pub nutzungsbedingungen: String,
    /// Einordnung `offen`, `kommerziell` oder `grauzone`; `None` = unbekannt.
    pub nutzung: Option<String>,
}

/// Zugriff auf die Datenbank.
#[derive(Debug, Clone)]
pub struct Speicher {
    pool: PgPool,
}

impl Speicher {
    /// Verbindet mit `url` (z. B. aus `DATABASE_URL`).
    pub async fn verbinden(url: &str) -> Ergebnis<Self> {
        let pool = PgPoolOptions::new().max_connections(8).connect(url).await?;
        Ok(Self { pool })
    }

    pub fn aus_pool(pool: PgPool) -> Self {
        Self { pool }
    }

    pub fn pool(&self) -> &PgPool {
        &self.pool
    }

    /// Spielt alle ausstehenden Migrationen ein (braucht Eigentümerrechte).
    pub async fn migrieren(&self) -> Ergebnis<()> {
        MIGRATIONEN.run(&self.pool).await?;
        Ok(())
    }

    /// Legt eine Quelle an oder aktualisiert ihre Stammdaten.
    pub async fn quelle_speichern(&self, q: &NeueQuelle) -> Ergebnis<()> {
        sqlx::query(
            "INSERT INTO quelle (id, name, anbieter, stufe, nutzungsbedingungen, nutzung)
             VALUES ($1, $2, $3, $4, $5, $6)
             ON CONFLICT (id) DO UPDATE SET
                name = EXCLUDED.name,
                anbieter = EXCLUDED.anbieter,
                stufe = EXCLUDED.stufe,
                nutzungsbedingungen = EXCLUDED.nutzungsbedingungen,
                nutzung = EXCLUDED.nutzung",
        )
        .bind(&q.id)
        .bind(&q.name)
        .bind(&q.anbieter)
        .bind(q.stufe.map(Quellstufe::als_zeichen))
        .bind(&q.nutzungsbedingungen)
        .bind(&q.nutzung)
        .execute(&self.pool)
        .await?;
        Ok(())
    }
}
