//! Schmale Leseroutine für `quellwerk.toml`: nur `[api]` (Adresse, TLS-Dateien)
//! sowie `takt_s`, `uhrzeiten_utc`, `nutzung` und `nutzung_hinweis` je Quelle. Bewusst ohne `deny_unknown_fields` und ohne
//! Abhängigkeit auf `kern`: die Prüfung der vollständigen Datei bleibt beim
//! Dienst (`quellwerk --pruefen`).

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::time::Duration;

use serde::Deserialize;

use super::Nutzung;

/// Standardpfad wie beim Dienst.
pub const STANDARD_PFAD: &str = "/etc/quellwerk/quellwerk.toml";

#[derive(Debug, Clone, Deserialize)]
pub struct KonfigAuszug {
    #[serde(default)]
    pub api: ApiAuszug,
    #[serde(default)]
    quelle: BTreeMap<String, QuelleAuszug>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
pub struct ApiAuszug {
    pub adresse: SocketAddr,
    pub tls_zertifikat: Option<PathBuf>,
    pub tls_schluessel: Option<PathBuf>,
}

impl Default for ApiAuszug {
    fn default() -> Self {
        // wie der Dienst: ohne Angabe Loopback 8470
        Self {
            adresse: SocketAddr::from(([127, 0, 0, 1], 8470)),
            tls_zertifikat: None,
            tls_schluessel: None,
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
struct QuelleAuszug {
    takt_s: Option<u64>,
    /// Nur zur Anzeige und bewusst nachsichtig gelesen (falscher Typ bricht
    /// die Oberfläche nicht); die strenge Prüfung macht der Dienst.
    uhrzeiten_utc: Option<toml::Value>,
    nutzung: Option<String>,
    nutzung_hinweis: Option<String>,
}

impl KonfigAuszug {
    pub fn aus_text(text: &str) -> Result<Self, String> {
        toml::from_str(text).map_err(|e| format!("Konfiguration: {e}"))
    }

    pub fn laden(pfad: &Path) -> Result<Self, String> {
        let text = std::fs::read_to_string(pfad).map_err(|e| format!("{}: {e}", pfad.display()))?;
        Self::aus_text(&text).map_err(|e| format!("{}: {e}", pfad.display()))
    }

    /// Soll-Takt einer Quelle (`None`, wenn sie in der toml fehlt).
    pub fn takt(&self, quelle: &str) -> Option<Duration> {
        self.quelle
            .get(quelle)
            .and_then(|q| q.takt_s)
            .filter(|t| *t > 0)
            .map(Duration::from_secs)
    }

    /// Quelle nur auf Anforderung: steht in der toml, aber ohne `takt_s`
    /// (der Dienst plant solche Quellen nicht ein, z. B. `advisory_seite`,
    /// `greynoise`, `repology`). Keine Ampel nach Alter.
    pub fn auf_anforderung(&self, quelle: &str) -> bool {
        self.quelle.get(quelle).is_some_and(|q| q.takt_s.is_none())
    }

    /// Feste Abrufzeiten (UTC) zusätzlich zum Takt, wie in der toml angegeben.
    pub fn uhrzeiten(&self, quelle: &str) -> Vec<String> {
        match self
            .quelle
            .get(quelle)
            .and_then(|q| q.uhrzeiten_utc.as_ref())
        {
            Some(toml::Value::Array(a)) => a
                .iter()
                .filter_map(|v| v.as_str().map(str::to_owned))
                .collect(),
            _ => Vec::new(),
        }
    }

    /// Einordnung der Nutzung einer Quelle; fehlt sie in der toml oder ist
    /// der Wert unbekannt, `Unbekannt` (die strenge Prüfung macht der Dienst).
    pub fn nutzung(&self, quelle: &str) -> Nutzung {
        Nutzung::aus(self.quelle.get(quelle).and_then(|q| q.nutzung.as_deref()))
    }

    /// Begründung der Einordnung, falls angegeben.
    pub fn nutzung_hinweis(&self, quelle: &str) -> Option<String> {
        self.quelle
            .get(quelle)
            .and_then(|q| q.nutzung_hinweis.as_deref())
            .map(str::trim)
            .filter(|h| !h.is_empty())
            .map(str::to_owned)
    }

    /// Adresse, unter der die Oberfläche den Dienst erreicht: eine
    /// Platzhalter-Adresse (`0.0.0.0`, `::`) wird zu Loopback.
    pub fn dienst_adresse(&self) -> SocketAddr {
        let a = self.api.adresse;
        let ip = match a.ip() {
            IpAddr::V4(v) if v.is_unspecified() => IpAddr::V4(Ipv4Addr::LOCALHOST),
            IpAddr::V6(v) if v.is_unspecified() => IpAddr::V6(Ipv6Addr::LOCALHOST),
            ip => ip,
        };
        SocketAddr::new(ip, a.port())
    }
}

/// Pfad der Konfiguration: `--konfig`, sonst `QUELLWERK_KONFIG`, sonst Standard.
pub fn pfad(angegeben: Option<&str>) -> PathBuf {
    angegeben
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("QUELLWERK_KONFIG").map(PathBuf::from))
        .unwrap_or_else(|| PathBuf::from(STANDARD_PFAD))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn beispielkonfiguration_lesbar() {
        let k = KonfigAuszug::aus_text(include_str!("../../../../deploy/quellwerk.toml")).unwrap();
        assert_eq!(k.takt("cisa_kev"), Some(Duration::from_secs(86400)));
        assert_eq!(k.takt("cve_org"), Some(Duration::from_secs(3600)));
        assert_eq!(k.takt("gibt_es_nicht"), None);
        assert_eq!(k.nutzung("cisa_kev"), Nutzung::Offen);
        assert_eq!(k.nutzung("vulncheck_kev"), Nutzung::Kommerziell);
        assert_eq!(k.nutzung("euvd"), Nutzung::Grauzone);
        assert_eq!(k.nutzung("gibt_es_nicht"), Nutzung::Unbekannt);
        assert!(k.nutzung_hinweis("euvd").is_some());
        assert_eq!(k.nutzung_hinweis("gibt_es_nicht"), None);
        assert_eq!(
            k.api.tls_zertifikat.as_deref(),
            Some(Path::new("/etc/quellwerk/tls/zertifikat.pem"))
        );
        // 0.0.0.0 wird zu Loopback, Port bleibt
        assert_eq!(k.dienst_adresse(), "127.0.0.1:8470".parse().unwrap());
    }

    #[test]
    fn uhrzeiten_werden_nachsichtig_gelesen() {
        let k = KonfigAuszug::aus_text(
            "[quelle.x]\ntakt_s = 86400\nuhrzeiten_utc = [\"01:00\", \"13:30\"]\n\
             [quelle.y]\ntakt_s = 60\nuhrzeiten_utc = \"kaputt\"\n[quelle.z]\ntakt_s = 60\n",
        )
        .unwrap();
        assert_eq!(k.uhrzeiten("x"), ["01:00", "13:30"]);
        assert!(k.uhrzeiten("y").is_empty(), "falscher Typ bricht nichts");
        assert!(k.uhrzeiten("z").is_empty());
        assert!(k.uhrzeiten("fehlt").is_empty());
        assert_eq!(k.takt("x"), Some(Duration::from_secs(86400)));
    }

    #[test]
    fn unbekannte_felder_und_fehlendes_api() {
        let k = KonfigAuszug::aus_text(
            "[allgemein]\nmax_abrufe = 3\n[quelle.x]\nanbieter = \"a\"\ntakt_s = 60\nneu = 1\n\
             [quelle.y]\nanbieter = \"a\"\ntakt_s = 0\n",
        )
        .unwrap();
        assert_eq!(k.takt("x"), Some(Duration::from_secs(60)));
        assert_eq!(k.takt("y"), None, "takt_s = 0 gilt als fehlend");
        assert_eq!(k.nutzung("x"), Nutzung::Unbekannt, "Feld fehlt");
        let k = KonfigAuszug::aus_text(
            "[quelle.x]\nnutzung = \"frei\"\nnutzung_hinweis = \" \"\n\
             [quelle.y]\nnutzung = \"grauzone\"\nnutzung_hinweis = \"unklar\"\n",
        )
        .unwrap();
        assert_eq!(k.nutzung("x"), Nutzung::Unbekannt, "falscher Wert");
        assert_eq!(k.nutzung_hinweis("x"), None, "leerer Hinweis");
        assert_eq!(k.nutzung("y"), Nutzung::Grauzone);
        assert_eq!(k.nutzung_hinweis("y").as_deref(), Some("unklar"));
        assert_eq!(k.dienst_adresse(), "127.0.0.1:8470".parse().unwrap());
        assert!(k.api.tls_zertifikat.is_none());
    }

    #[test]
    fn ipv6_platzhalter_und_feste_adresse() {
        let k = KonfigAuszug::aus_text("[api]\nadresse = \"[::]:9000\"\n").unwrap();
        assert_eq!(k.dienst_adresse(), "[::1]:9000".parse().unwrap());
        let k = KonfigAuszug::aus_text("[api]\nadresse = \"192.0.2.7:9000\"\n").unwrap();
        assert_eq!(k.dienst_adresse(), "192.0.2.7:9000".parse().unwrap());
    }

    #[test]
    fn kaputte_datei_meldet_fehler() {
        assert!(KonfigAuszug::aus_text("[api\n").is_err());
        assert!(KonfigAuszug::aus_text("[api]\nadresse = \"kein-socket\"\n").is_err());
    }
}
