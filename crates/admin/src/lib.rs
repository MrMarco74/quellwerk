//! Bibliotheksteil von `quellwerk-admin`: Erstbestand-Importe (S1-M8,
//! Red-Hat-Archiv) und die Oberfläche (Web-GUI und TUI), damit sie ohne das
//! Binary testbar sind.

pub mod cyberlage;
pub mod oberflaeche;
pub mod redhat_archiv;
pub mod saetze;
pub use parser::tar;
