//! Schmale Leseroutine für `quellwerk.toml`: nur `[api]` (Adresse, TLS-Dateien)
//! und `takt_s` je Quelle. Bewusst ohne `deny_unknown_fields` und ohne
//! Abhängigkeit auf `kern`: die Prüfung der vollständigen Datei bleibt beim
//! Dienst (`quellwerk --pruefen`).

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::time::Duration;

use serde::Deserialize;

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
        assert_eq!(
            k.api.tls_zertifikat.as_deref(),
            Some(Path::new("/etc/quellwerk/tls/zertifikat.pem"))
        );
        // 0.0.0.0 wird zu Loopback, Port bleibt
        assert_eq!(k.dienst_adresse(), "127.0.0.1:8470".parse().unwrap());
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
