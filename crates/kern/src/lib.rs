//! Kern des Dienstes `quellwerk`: Konfiguration, Ablage in der Datenbank
//! (Rohdaten, Intakes), Zusammenbau von Abrufern, Scheduler und Aufräumjob. Das Binary steht in `main.rs`.

pub mod ablage;
pub mod api;
pub mod cursor;
pub mod cve_betroffen;
pub mod cve_suche;
pub mod intake;
pub mod ioc_suche;
pub mod konfig;
pub mod mcp;
pub mod protokoll;
pub mod quellen;
pub mod quellen_suche;
pub mod server;

pub use ablage::{
    Aufbewahrung, DbAblage, aufraeumen, aufraeumjob, einstufjob, quellen_anlegen, vermessjob,
};
pub use intake::DbBuch;
pub use konfig::{Konfig, KonfigFehler, STANDARD_PFAD};
pub use quellen::{Bezuege, DbVorrat, Geheimnisse, abrufer_bauen};
