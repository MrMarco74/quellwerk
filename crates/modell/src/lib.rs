//! Gemeinsame Typen von quellwerk: Schlüssel, Quellstufe, Nutzungsbedingungen,
//! Rechte der Werkzeugschlüssel.
//!
//! Dieses Crate enthält kein I/O. Alle anderen Crates bauen darauf auf.

/// Glaubwürdigkeitsstufe einer Quelle (A–D nach Sentinel-Spec §7).
///
/// Kennzahlen wie EPSS haben keine Stufe; das wird später über ein
/// `Option<Quellstufe>` abgebildet.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Quellstufe {
    /// Behörde oder Hersteller (z. B. CISA KEV).
    A,
    /// Anerkannte Datenbank oder Forschung (z. B. NVD, CVE.org).
    B,
    /// News, Blogs.
    C,
    /// Social Media, Unbekannte.
    D,
}

impl Quellstufe {
    /// Kennbuchstabe, wie er in der Datenbank steht (`quelle.stufe`).
    pub fn als_zeichen(self) -> &'static str {
        match self {
            Quellstufe::A => "A",
            Quellstufe::B => "B",
            Quellstufe::C => "C",
            Quellstufe::D => "D",
        }
    }
}

/// Recht eines Werkzeugschlüssels an der API (Spalte `werkzeug_schluessel.rechte`).
///
/// `lesen` gilt für alle Abfragen; schreiben dürfen nur Schlüssel mit
/// `bewerten` (nur Bewertungsschicht) bzw. `intake` (Intake anstoßen).
/// `intake_web` braucht zusätzlich, wer einen Intake auf eine Quelle anstößt,
/// die beliebige Webadressen abruft (`advisory_seite`); `intake` allein reicht
/// dort nicht.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Recht {
    Lesen,
    Bewerten,
    Intake,
    IntakeWeb,
}

impl Recht {
    pub const ALLE: [Recht; 4] = [
        Recht::Lesen,
        Recht::Bewerten,
        Recht::Intake,
        Recht::IntakeWeb,
    ];

    pub fn als_text(self) -> &'static str {
        match self {
            Recht::Lesen => "lesen",
            Recht::Bewerten => "bewerten",
            Recht::Intake => "intake",
            Recht::IntakeWeb => "intake_web",
        }
    }

    pub fn aus_text(text: &str) -> Option<Self> {
        Self::ALLE.into_iter().find(|r| r.als_text() == text)
    }
}

/// Ist `name` als Werkzeugname zulässig? (`[a-z0-9_-]`, 1–64 Zeichen, wie die
/// Prüfung in der Datenbank.)
pub fn werkzeugname_gueltig(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 64
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-')
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stufen_sind_geordnet() {
        assert!(Quellstufe::A < Quellstufe::D);
    }

    #[test]
    fn rechte_hin_und_zurueck() {
        for r in Recht::ALLE {
            assert_eq!(Recht::aus_text(r.als_text()), Some(r));
        }
        assert_eq!(Recht::aus_text("schreiben"), None);
    }
}
