//! Zugangsdaten der Quellen in der Oberfläche: setzen, ersetzen, löschen und
//! den Stand zeigen. Werte werden hier verschlüsselt (Hauptschlüssel aus
//! `QUELLWERK_ZUGANGSSCHLUESSEL`) und nie wieder angezeigt, geloggt oder in
//! Fehlertexte übernommen. Der Dienst liest die Zugänge beim Start; Änderungen
//! wirken erst nach seinem Neustart.

use speicher::{Klartext, ZUGAENGE, ZugangStand, ZugangsDef, Zugangsschluessel, zugang_def};

use super::{Daten, Oberflaeche};

/// Hauptschlüssel und Umgebungsabfrage der Oberfläche.
#[derive(Clone)]
pub struct ZugangsEinstellung {
    /// `None`: `QUELLWERK_ZUGANGSSCHLUESSEL` fehlt oder ist ungültig; Setzen und
    /// Löschen sind dann gesperrt.
    pub schluessel: Option<Zugangsschluessel>,
    /// Ist die Umgebungsvariable dieses Namens in diesem Prozess gesetzt?
    /// (Austauschbar für Tests.)
    pub umgebung_gesetzt: fn(&str) -> bool,
}

fn echte_umgebung(name: &str) -> bool {
    std::env::var(name).is_ok_and(|w| !w.trim().is_empty())
}

impl Default for ZugangsEinstellung {
    fn default() -> Self {
        Self {
            schluessel: None,
            umgebung_gesetzt: echte_umgebung,
        }
    }
}

impl ZugangsEinstellung {
    /// Hauptschlüssel aus der Umgebung; ein ungültiger gilt als nicht gesetzt
    /// (der Grund wird geloggt, nie der Wert).
    pub fn aus_umgebung() -> Self {
        let schluessel = Zugangsschluessel::aus_umgebung().unwrap_or_else(|e| {
            tracing::error!(fehler = %e, "Zugänge in der Oberfläche gesperrt");
            None
        });
        Self {
            schluessel,
            ..Self::default()
        }
    }
}

/// Wo der Zugang einer Quelle herkommt.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ZugangsStatus {
    /// In der Datenbank gesetzt (hat Vorrang vor der Umgebung).
    InDatenbank,
    /// Nicht in der Datenbank, aber diese Oberfläche sieht die Umgebungsvariable.
    NurUmgebung,
    /// Nicht in der Datenbank (die Umgebung des Dienstes kennt die Oberfläche nicht).
    NichtInDatenbank,
}

impl ZugangsStatus {
    pub fn text(self) -> &'static str {
        match self {
            Self::InDatenbank => "in Datenbank gesetzt",
            Self::NurUmgebung => "nur Umgebung",
            Self::NichtInDatenbank => "nicht in Datenbank",
        }
    }

    pub fn klasse(self) -> &'static str {
        match self {
            Self::InDatenbank => "ok",
            Self::NurUmgebung => "neutral",
            Self::NichtInDatenbank => "fehler",
        }
    }
}

/// Eine Zeile der Zugangsseite (ohne Wert).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ZugangsZeile {
    pub def: &'static ZugangsDef,
    pub status: ZugangsStatus,
    pub stand: Option<ZugangStand>,
}

/// Inhalt der Zugangsseite.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ZugangsAnsicht {
    pub zeilen: Vec<ZugangsZeile>,
    /// Hauptschlüssel vorhanden: Setzen und Löschen möglich.
    pub schluessel_da: bool,
}

impl<D: Daten> Oberflaeche<D> {
    pub async fn zugaenge(&self) -> Result<ZugangsAnsicht, String> {
        let stand = self.daten.zugang_status().await?;
        let zeilen = ZUGAENGE
            .iter()
            .map(|def| {
                let s = stand.iter().find(|s| s.quelle == def.quelle).cloned();
                let status = if s.is_some() {
                    ZugangsStatus::InDatenbank
                } else if (self.zugang.umgebung_gesetzt)(def.umgebung) {
                    ZugangsStatus::NurUmgebung
                } else {
                    ZugangsStatus::NichtInDatenbank
                };
                ZugangsZeile {
                    def,
                    status,
                    stand: s,
                }
            })
            .collect();
        Ok(ZugangsAnsicht {
            zeilen,
            schluessel_da: self.zugang.schluessel.is_some(),
        })
    }

    fn zugang_pruefen(
        &self,
        quelle: &str,
    ) -> Result<(&'static ZugangsDef, &Zugangsschluessel), String> {
        let def =
            zugang_def(quelle).ok_or_else(|| "Diese Quelle braucht keinen Zugang.".to_owned())?;
        let schluessel = self.zugang.schluessel.as_ref().ok_or_else(|| {
            "Zugänge sind gesperrt: QUELLWERK_ZUGANGSSCHLUESSEL fehlt in dieser Oberfläche."
                .to_owned()
        })?;
        Ok((def, schluessel))
    }

    /// Setzt oder ersetzt den Zugang (verschlüsselt). Gibt den Namen der Quelle zurück.
    pub async fn zugang_setzen(&self, quelle: &str, wert: &str) -> Result<&'static str, String> {
        let (def, schluessel) = self.zugang_pruefen(quelle)?;
        let klartext = Klartext::neu(wert).map_err(|e| e.to_string())?;
        let versiegelt = schluessel
            .versiegeln(def.quelle, &klartext)
            .map_err(|e| e.to_string())?;
        let von = self.eigener.as_ref().map(|e| e.werkzeug);
        self.daten
            .zugang_setzen(def.quelle, &versiegelt, von)
            .await?;
        tracing::info!(
            aktion = "zugang_setzen",
            quelle = def.quelle,
            "Zugang gesetzt"
        );
        Ok(def.name)
    }

    /// Löscht den Zugang einer Quelle. `Ok(false)`: war nicht gesetzt.
    pub async fn zugang_loeschen(&self, quelle: &str) -> Result<(&'static str, bool), String> {
        let (def, _) = self.zugang_pruefen(quelle)?;
        let war = self.daten.zugang_loeschen(def.quelle).await?;
        tracing::info!(
            aktion = "zugang_loeschen",
            quelle = def.quelle,
            war,
            "Zugang gelöscht"
        );
        Ok((def.name, war))
    }
}
