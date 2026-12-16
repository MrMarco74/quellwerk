//! Reservierte Werkzeugnamen (Entwurf §9.8): Namen mit dem Präfix
//! `quellwerk-oberflaeche` gehören den Oberflächen selbst. Weder Oberfläche
//! noch CLI dürfen sie anlegen oder rotieren; in der Oberfläche sind ihre
//! Zeilen auch für den Widerruf gesperrt. Den eigenen Schlüssel legt die
//! Oberfläche direkt über `speicher` an, an dieser Prüfung vorbei.

/// Präfix der reservierten Werkzeugnamen.
pub const RESERVIERT: &str = "quellwerk-oberflaeche";

/// Werkzeugname der Web-Oberfläche.
pub const WERKZEUG_WEB: &str = "quellwerk-oberflaeche-web";
/// Werkzeugname der TUI.
pub const WERKZEUG_TUI: &str = "quellwerk-oberflaeche-tui";

/// Ist `name` den Oberflächen vorbehalten?
pub fn reserviert(name: &str) -> bool {
    name.trim().to_ascii_lowercase().starts_with(RESERVIERT)
}

/// Fehler, wenn `name` reserviert ist (für anlegen/rotieren aus CLI und Oberfläche).
pub fn pruefen(name: &str) -> Result<(), String> {
    if reserviert(name) {
        Err(format!(
            "Werkzeugname {name:?} ist reserviert (Präfix {RESERVIERT} gehört den Oberflächen)"
        ))
    } else {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn praefix_gesperrt() {
        assert!(pruefen(WERKZEUG_WEB).is_err());
        assert!(pruefen(WERKZEUG_TUI).is_err());
        assert!(pruefen("quellwerk-oberflaeche").is_err());
        assert!(pruefen("quellwerk-oberflaeche-x").is_err());
        assert!(pruefen("Quellwerk-Oberflaeche-web").is_err());
        assert!(pruefen(" quellwerk-oberflaeche-web").is_err());
    }

    #[test]
    fn andere_namen_frei() {
        assert!(pruefen("sentinel").is_ok());
        assert!(pruefen("quellwerk").is_ok());
        assert!(pruefen("quellwerk-oberflaech").is_ok());
        assert!(pruefen("mein-quellwerk-oberflaeche").is_ok());
    }
}
