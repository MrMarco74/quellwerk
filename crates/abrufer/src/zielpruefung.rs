//! Schutz gegen SSRF für Abrufe frei angegebener Adressen (`advisory_seite`).
//!
//! - [`url_pruefen`]: nur `http`/`https`, Port aus der erlaubten Liste, keine
//!   Zugangsdaten in der URL, Länge begrenzt, Fragment entfernt. Ein Host als
//!   IP-Literal (auch `0x7f.1`, `2130706433`, `[::ffff:127.0.0.1]`, die der
//!   URL-Parser zu Adressen normalisiert) wird direkt geprüft: hyper fragt für
//!   Literale keinen Resolver.
//! - [`adresse_erlaubt`]: feste Netzliste (Loopback, privat, Link-local mit
//!   Metadaten, CGNAT, ULA, Dokumentation, Multicast, Broadcast, reserviert,
//!   IPv4-mapped/-kompatibel, NAT64, 6to4, Teredo …). Bei IPv6 gilt nur
//!   globaler Unicast (`2000::/3`) abzüglich der Sondernetze.
//! - [`PruefenderResolver`]: DNS-Auflösung für reqwest. Er löst selbst auf,
//!   prüft **alle** Adressen (eine verbotene genügt zur Ablehnung) und gibt nur
//!   die geprüften an reqwest. Die Verbindung geht also genau an eine geprüfte
//!   Adresse; eine zweite Auflösung (DNS-Rebinding) gibt es nicht. Jede neue
//!   Verbindung (auch nach einer Weiterleitung) löst neu auf und prüft neu.
//!
//! - IPv6 ist standardmäßig aus ([`Zielregeln::ipv6`]): der Resolver verwirft
//!   IPv6-Adressen, IPv6-Literale werden abgelehnt. Eigene globale Adressen
//!   (WAN-IPv4, delegiertes IPv6-Präfix) lassen sich über
//!   [`Zielregeln::gesperrte_netze`] zusätzlich sperren.
//!
//! Nach außen lautet jede Ablehnung gleich ("Ziel nicht erlaubt"), damit die
//! API kein Orakel für internes DNS oder Netze ist; der Grund steht nur im Log.
//!
//! Netzliste nach dem SSRF-Schutz von YADS (`core/ip_safety.py`), dort per
//! Python `ipaddress`; hier als feste Tabelle, damit nichts von instabilen
//! std-Methoden abhängt. Link-local und Metadaten bleiben auch mit
//! [`Zielregeln::ausnahmen`] gesperrt.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, ToSocketAddrs};
use std::sync::Arc;

use reqwest::Url;
use reqwest::dns::{Addrs, Name, Resolve, Resolving};

use crate::Zukunft;

/// Längste angenommene URL (Bytes, nach Normalisierung).
pub const URL_MAX: usize = 2048;

/// Standard der erlaubten Ziel-Ports.
pub const STANDARD_PORTS: &[u16] = &[80, 443];

/// Text jeder Ablehnung nach außen.
pub const NICHT_ERLAUBT: &str = "Ziel nicht erlaubt";

/// Ablehnung eines Ziels. Die Anzeige ist immer nur [`NICHT_ERLAUBT`]; der
/// Grund (Feld `0`) ist fürs Log gedacht und geht nie an den Aufrufer (sonst
/// ließe sich internes DNS oder die Netzaufteilung über die API abfragen).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("Ziel nicht erlaubt")]
pub struct ZielAbgelehnt(pub String);

impl ZielAbgelehnt {
    /// Grund der Ablehnung (nur fürs Log).
    pub fn grund(&self) -> &str {
        &self.0
    }
}

/// Netz in CIDR-Schreibweise (`203.0.113.7/32`, `2001:db8:1::/48`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Netz {
    pub basis: IpAddr,
    pub laenge: u8,
}

impl Netz {
    /// Liegt `ip` im Netz? Eine IPv4-Adresse liegt nie in einem IPv6-Netz und
    /// umgekehrt (IPv4-mapped ist ohnehin gesperrt).
    pub fn enthaelt(&self, ip: IpAddr) -> bool {
        match (self.basis, ip) {
            (IpAddr::V4(n), IpAddr::V4(a)) => in_netz4(a, n, self.laenge),
            (IpAddr::V6(n), IpAddr::V6(a)) => in_netz6(a, n, self.laenge),
            _ => false,
        }
    }
}

impl std::str::FromStr for Netz {
    type Err = String;

    /// Ohne `/` gilt die einzelne Adresse (`/32` bzw. `/128`).
    fn from_str(text: &str) -> Result<Self, String> {
        let text = text.trim();
        let (adresse, laenge) = match text.split_once('/') {
            Some((a, l)) => (a, Some(l)),
            None => (text, None),
        };
        let basis: IpAddr = adresse
            .parse()
            .map_err(|_| format!("keine IP-Adresse: {text:?}"))?;
        let hoechst = if basis.is_ipv4() { 32 } else { 128 };
        let laenge = match laenge {
            None => hoechst,
            Some(l) => l
                .parse::<u8>()
                .ok()
                .filter(|l| *l <= hoechst)
                .ok_or_else(|| format!("ungültige Präfixlänge: {text:?}"))?,
        };
        if laenge == 0 {
            return Err(format!("Präfixlänge 0 sperrt alles: {text:?}"));
        }
        Ok(Self { basis, laenge })
    }
}

/// Schema und Host einer URL fürs Log (ohne Pfad, Abfrage, Zugangsdaten);
/// für abgelehnte Adressen, deren Rest Geheimnisse tragen kann.
pub fn url_fuer_protokoll(text: &str) -> String {
    match Url::parse(text.trim()) {
        Ok(u) => match u.host_str() {
            Some(h) => match u.port() {
                Some(p) => format!("{}://{h}:{p}", u.scheme()),
                None => format!("{}://{h}", u.scheme()),
            },
            None => format!("{}:", u.scheme()),
        },
        Err(_) => "(keine gültige URL)".to_owned(),
    }
}

/// URL ohne Abfrage und Fragment fürs Protokoll erlaubter Anforderungen
/// (Abfrageparameter können Tokens tragen); eine vorhandene Abfrage wird als
/// `?…` angedeutet.
pub fn url_ohne_abfrage(url: &Url) -> String {
    let mut u = url.clone();
    let hatte = u.query().is_some();
    u.set_query(None);
    u.set_fragment(None);
    let mut t = u.to_string();
    if hatte {
        t.push_str("?…");
    }
    t
}

fn ablehnen(grund: impl Into<String>) -> ZielAbgelehnt {
    ZielAbgelehnt(grund.into())
}

/// Regeln für erlaubte Ziele.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Zielregeln {
    /// Erlaubte Ports (Standard 80 und 443).
    pub ports: Vec<u16>,
    /// Einzelne sonst gesperrte Adressen, die erlaubt sind. **Nur für Tests**
    /// (Mock-Server auf Loopback); nicht über die Konfiguration erreichbar.
    /// Link-local und Metadaten bleiben trotzdem gesperrt.
    pub ausnahmen: Vec<IpAddr>,
    /// IPv6-Ziele zulassen (Standard: nein). Aus, weil eigene globale
    /// IPv6-Adressen (Präfix vom Router) sonst nicht als intern erkennbar sind.
    pub ipv6: bool,
    /// Zusätzlich gesperrte Netze (eigene WAN-Adresse, delegiertes Präfix);
    /// gelten auch gegen [`Zielregeln::ausnahmen`].
    pub gesperrte_netze: Vec<Netz>,
}

impl Default for Zielregeln {
    fn default() -> Self {
        Self {
            ports: STANDARD_PORTS.to_vec(),
            ausnahmen: Vec::new(),
            ipv6: false,
            gesperrte_netze: Vec::new(),
        }
    }
}

/// Netz als (Adresse, Präfixlänge).
type Netz4 = (Ipv4Addr, u8, &'static str);
type Netz6 = (Ipv6Addr, u8, &'static str);

/// Gesperrte IPv4-Netze mit Namen (für Log und Tests).
pub const GESPERRT_V4: &[Netz4] = &[
    (Ipv4Addr::new(0, 0, 0, 0), 8, "dieses Netz (0.0.0.0/8)"),
    (Ipv4Addr::new(10, 0, 0, 0), 8, "privat (10/8)"),
    (Ipv4Addr::new(100, 64, 0, 0), 10, "CGNAT (100.64/10)"),
    (Ipv4Addr::new(127, 0, 0, 0), 8, "Loopback"),
    (Ipv4Addr::new(169, 254, 0, 0), 16, "Link-local/Metadaten"),
    (Ipv4Addr::new(172, 16, 0, 0), 12, "privat (172.16/12)"),
    (
        Ipv4Addr::new(192, 0, 0, 0),
        24,
        "IETF-Protokolle (192.0.0/24)",
    ),
    (
        Ipv4Addr::new(192, 0, 2, 0),
        24,
        "Dokumentation (TEST-NET-1)",
    ),
    (Ipv4Addr::new(192, 88, 99, 0), 24, "6to4-Relay"),
    (Ipv4Addr::new(192, 168, 0, 0), 16, "privat (192.168/16)"),
    (Ipv4Addr::new(198, 18, 0, 0), 15, "Benchmark (198.18/15)"),
    (
        Ipv4Addr::new(198, 51, 100, 0),
        24,
        "Dokumentation (TEST-NET-2)",
    ),
    (
        Ipv4Addr::new(203, 0, 113, 0),
        24,
        "Dokumentation (TEST-NET-3)",
    ),
    (Ipv4Addr::new(224, 0, 0, 0), 4, "Multicast"),
    (
        Ipv4Addr::new(240, 0, 0, 0),
        4,
        "reserviert/Broadcast (240/4)",
    ),
];

/// Gesperrte Netze innerhalb von `2000::/3` (alles außerhalb ist ohnehin
/// gesperrt: Loopback, unspezifiziert, mapped, ULA, Link-local, Multicast …).
pub const GESPERRT_V6: &[Netz6] = &[
    (
        Ipv6Addr::new(0x2001, 0, 0, 0, 0, 0, 0, 0),
        23,
        "IETF-Protokolle/Teredo (2001::/23)",
    ),
    (
        Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 0),
        32,
        "Dokumentation (2001:db8::/32)",
    ),
    (
        Ipv6Addr::new(0x2002, 0, 0, 0, 0, 0, 0, 0),
        16,
        "6to4 (2002::/16)",
    ),
    (
        Ipv6Addr::new(0x3fff, 0, 0, 0, 0, 0, 0, 0),
        20,
        "Dokumentation (3fff::/20)",
    ),
];

fn in_netz4(ip: Ipv4Addr, netz: Ipv4Addr, laenge: u8) -> bool {
    let maske = if laenge == 0 {
        0
    } else {
        u32::MAX << (32 - u32::from(laenge))
    };
    u32::from(ip) & maske == u32::from(netz) & maske
}

fn in_netz6(ip: Ipv6Addr, netz: Ipv6Addr, laenge: u8) -> bool {
    let maske = if laenge == 0 {
        0
    } else {
        u128::MAX << (128 - u32::from(laenge))
    };
    u128::from(ip) & maske == u128::from(netz) & maske
}

/// Link-local (v4 und v6) samt Metadaten-Adressen: nie erlaubt, auch nicht
/// über Ausnahmen.
fn immer_gesperrt(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => in_netz4(v4, Ipv4Addr::new(169, 254, 0, 0), 16),
        IpAddr::V6(v6) => {
            in_netz6(v6, Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 0), 10)
                // IPv4-mapped Link-local/Metadaten
                || v6
                    .to_ipv4_mapped()
                    .is_some_and(|v4| in_netz4(v4, Ipv4Addr::new(169, 254, 0, 0), 16))
                // AWS-Metadaten über IPv6
                || v6 == Ipv6Addr::new(0xfd00, 0xec2, 0, 0, 0, 0, 0, 0x254)
        }
    }
}

/// Grund, aus dem eine Adresse gesperrt ist; `None` = global erreichbar.
pub fn sperrgrund(ip: IpAddr) -> Option<&'static str> {
    match ip {
        IpAddr::V4(v4) => GESPERRT_V4
            .iter()
            .find(|(netz, laenge, _)| in_netz4(v4, *netz, *laenge))
            .map(|(_, _, name)| *name),
        IpAddr::V6(v6) => {
            if v6.to_ipv4_mapped().is_some() {
                return Some("IPv4-mapped IPv6");
            }
            if !in_netz6(v6, Ipv6Addr::new(0x2000, 0, 0, 0, 0, 0, 0, 0), 3) {
                return Some("kein globaler IPv6-Unicast");
            }
            GESPERRT_V6
                .iter()
                .find(|(netz, laenge, _)| in_netz6(v6, *netz, *laenge))
                .map(|(_, _, name)| *name)
        }
    }
}

/// Prüft eine einzelne Adresse gegen Netzliste und Ausnahmen.
pub fn adresse_erlaubt(ip: IpAddr, regeln: &Zielregeln) -> Result<(), ZielAbgelehnt> {
    if immer_gesperrt(ip) {
        return Err(ablehnen("Link-local/Metadaten-Adresse"));
    }
    if ip.is_ipv6() && !regeln.ipv6 {
        return Err(ablehnen("IPv6 abgeschaltet"));
    }
    if regeln.gesperrte_netze.iter().any(|n| n.enthaelt(ip)) {
        return Err(ablehnen("gesperrtes Netz (Konfiguration)"));
    }
    match sperrgrund(ip) {
        None => Ok(()),
        Some(_) if regeln.ausnahmen.contains(&ip) => Ok(()),
        Some(grund) => Err(ablehnen(format!(
            "interne oder reservierte Adresse ({grund})"
        ))),
    }
}

/// Namensendungen, die nie ins Internet zeigen (zusätzlich zur Adressprüfung).
const INTERNE_ENDUNGEN: &[&str] = &[
    "localhost",
    "local",
    "internal",
    "intranet",
    "lan",
    "home",
    "corp",
    "home.arpa",
    "localdomain",
    "box",
];

fn name_erlaubt(name: &str) -> Result<(), ZielAbgelehnt> {
    let name = name.trim_end_matches('.');
    if !name.contains('.') {
        return Err(ablehnen("Hostname ohne Domain"));
    }
    if INTERNE_ENDUNGEN
        .iter()
        .any(|e| name == *e || name.ends_with(&format!(".{e}")))
    {
        return Err(ablehnen("interner Hostname"));
    }
    Ok(())
}

/// Prüft und normalisiert eine URL (siehe Moduldoku). Liefert die URL ohne
/// Fragment; Host klein, IDN als Punycode, Standardport entfernt.
pub fn url_pruefen(text: &str, regeln: &Zielregeln) -> Result<Url, ZielAbgelehnt> {
    let text = text.trim();
    if text.is_empty() || text.len() > URL_MAX {
        return Err(ablehnen(format!(
            "URL leer oder länger als {URL_MAX} Bytes"
        )));
    }
    let mut url = Url::parse(text).map_err(|e| ablehnen(format!("keine gültige URL ({e})")))?;
    if !matches!(url.scheme(), "http" | "https") {
        return Err(ablehnen("nur http und https"));
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err(ablehnen("Zugangsdaten in der URL"));
    }
    let port = url
        .port_or_known_default()
        .ok_or_else(|| ablehnen("kein Port"))?;
    if !regeln.ports.contains(&port) {
        return Err(ablehnen(format!("Port {port} nicht erlaubt")));
    }
    // Der URL-Parser normalisiert IPv4-Schreibweisen (`0x7f.1`, `2130706433`)
    // zu Punktnotation; ein Domainname kann nie wie eine Adresse aussehen.
    let host = url.host_str().ok_or_else(|| ablehnen("kein Host"))?;
    match host
        .trim_start_matches('[')
        .trim_end_matches(']')
        .parse::<IpAddr>()
    {
        Ok(ip) => adresse_erlaubt(ip, regeln)?,
        Err(_) => name_erlaubt(host)?,
    }
    url.set_fragment(None);
    if url.as_str().len() > URL_MAX {
        return Err(ablehnen(format!("URL länger als {URL_MAX} Bytes")));
    }
    Ok(url)
}

/// Namensauflösung (im Dienst das Betriebssystem, in Tests fest).
pub trait Namensaufloesung: Send + Sync {
    fn aufloesen<'a>(&'a self, name: &'a str) -> Zukunft<'a, Result<Vec<IpAddr>, String>>;
}

/// Auflösung über das Betriebssystem (`getaddrinfo` in einem Blocking-Task).
#[derive(Debug, Default, Clone, Copy)]
pub struct SystemAufloesung;

impl Namensaufloesung for SystemAufloesung {
    fn aufloesen<'a>(&'a self, name: &'a str) -> Zukunft<'a, Result<Vec<IpAddr>, String>> {
        let name = name.to_owned();
        Box::pin(async move {
            tokio::task::spawn_blocking(move || {
                (name.as_str(), 0u16)
                    .to_socket_addrs()
                    .map(|a| a.map(|s| s.ip()).collect())
                    .map_err(|e| e.to_string())
            })
            .await
            .map_err(|e| e.to_string())?
        })
    }
}

/// Resolver für reqwest: löst auf, prüft alle Adressen, gibt nur geprüfte
/// weiter (siehe Moduldoku).
pub struct PruefenderResolver {
    pub aufloesung: Arc<dyn Namensaufloesung>,
    pub regeln: Arc<Zielregeln>,
}

impl PruefenderResolver {
    /// Löst `name` auf und prüft alle Adressen.
    pub async fn pruefen(&self, name: &str) -> Result<Vec<IpAddr>, ZielAbgelehnt> {
        // Ein Literal kommt hier nur an, wenn reqwest es doch auflösen lässt;
        // dann genauso prüfen.
        let name = name.trim_start_matches('[').trim_end_matches(']');
        if let Ok(ip) = name.parse::<IpAddr>() {
            adresse_erlaubt(ip, &self.regeln)?;
            return Ok(vec![ip]);
        }
        name_erlaubt(name)?;
        let mut adressen = self
            .aufloesung
            .aufloesen(name)
            .await
            .map_err(|_| ablehnen("Name nicht auflösbar"))?;
        if adressen.is_empty() {
            return Err(ablehnen("Name nicht auflösbar"));
        }
        if !self.regeln.ipv6 {
            adressen.retain(IpAddr::is_ipv4);
            if adressen.is_empty() {
                return Err(ablehnen("nur IPv6-Adressen (IPv6 abgeschaltet)"));
            }
        }
        for ip in &adressen {
            if let Err(e) = adresse_erlaubt(*ip, &self.regeln) {
                tracing::warn!(%name, %ip, grund = %e, "Advisory-Ziel abgelehnt");
                return Err(e);
            }
        }
        Ok(adressen)
    }
}

impl Resolve for PruefenderResolver {
    fn resolve(&self, name: Name) -> Resolving {
        let aufloesung = Arc::clone(&self.aufloesung);
        let regeln = Arc::clone(&self.regeln);
        let name = name.as_str().to_owned();
        Box::pin(async move {
            let r = PruefenderResolver { aufloesung, regeln };
            let adressen = r.pruefen(&name).await?;
            // Port 0: reqwest setzt den Port aus der URL ein.
            let addrs: Addrs = Box::new(
                adressen
                    .into_iter()
                    .map(|ip| SocketAddr::new(ip, 0))
                    .collect::<Vec<_>>()
                    .into_iter(),
            );
            Ok(addrs)
        })
    }
}

/// Sucht eine [`ZielAbgelehnt`] in der Fehlerkette (reqwest verpackt den
/// Fehler des Resolvers).
pub fn ablehnung_in(fehler: &(dyn std::error::Error + 'static)) -> Option<ZielAbgelehnt> {
    let mut f: Option<&(dyn std::error::Error + 'static)> = Some(fehler);
    while let Some(e) = f {
        if let Some(a) = e.downcast_ref::<ZielAbgelehnt>() {
            return Some(a.clone());
        }
        f = e.source();
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn r() -> Zielregeln {
        Zielregeln::default()
    }

    /// Mit IPv6, um die IPv6-Netzliste selbst zu prüfen.
    fn r6() -> Zielregeln {
        Zielregeln {
            ipv6: true,
            ..Zielregeln::default()
        }
    }

    #[test]
    fn netzliste_je_eintrag() {
        let gesperrt: &[&str] = &[
            "0.0.0.0",
            "0.1.2.3",
            "192.0.2.20",
            "192.0.2.20",
            "100.64.0.1",
            "100.127.255.254",
            "127.0.0.1",
            "127.8.9.10",
            "169.254.169.254",
            "169.254.0.1",
            "192.0.2.30",
            "192.0.2.30",
            "192.0.0.8",
            "192.0.2.1",
            "192.88.99.1",
            "192.0.2.10",
            "198.18.0.1",
            "198.19.255.255",
            "198.51.100.7",
            "203.0.113.9",
            "224.0.0.1",
            "239.255.255.250",
            "240.0.0.1",
            "255.255.255.255",
            "::",
            "::1",
            "::ffff:127.0.0.1",
            "::ffff:8.8.8.8",
            "::127.0.0.1",
            "64:ff9b::a00:1",
            "64:ff9b:1::1",
            "100::1",
            "2001::1",
            "2001:0:4136:e378:8000:63bf:3fff:fdd2",
            "2001:db8::1",
            "2002:a00:1::1",
            "3fff::1",
            "fc00::1",
            "fd00:ec2::254",
            "fe80::1",
            "fec0::1",
            "ff02::1",
        ];
        for a in gesperrt {
            let ip: IpAddr = a.parse().unwrap();
            assert!(adresse_erlaubt(ip, &r()).is_err(), "{a} muss gesperrt sein");
            assert!(
                adresse_erlaubt(ip, &r6()).is_err(),
                "{a} muss gesperrt sein"
            );
        }
        let erlaubt: &[&str] = &[
            "1.1.1.1",
            "8.8.8.8",
            "93.184.215.14",
            "100.63.255.255",
            "100.128.0.0",
            "172.15.255.255",
            "172.32.0.0",
            "192.0.1.1",
            "198.17.255.255",
            "223.255.255.255",
            "2606:4700:4700::1111",
            "2a00:1450:4001:80b::200e",
        ];
        for a in erlaubt {
            let ip: IpAddr = a.parse().unwrap();
            assert!(adresse_erlaubt(ip, &r6()).is_ok(), "{a} muss erlaubt sein");
        }
    }

    #[test]
    fn ausnahme_nur_fuer_genannte_adresse_nie_fuer_metadaten() {
        let regeln = Zielregeln {
            ports: vec![80],
            ausnahmen: vec![
                "127.0.0.1".parse().unwrap(),
                "169.254.169.254".parse().unwrap(),
                "fe80::1".parse().unwrap(),
            ],
            ..r6()
        };
        assert!(adresse_erlaubt("127.0.0.1".parse().unwrap(), &regeln).is_ok());
        assert!(adresse_erlaubt("127.0.0.2".parse().unwrap(), &regeln).is_err());
        assert!(adresse_erlaubt("169.254.169.254".parse().unwrap(), &regeln).is_err());
        assert!(adresse_erlaubt("fe80::1".parse().unwrap(), &regeln).is_err());
        assert!(adresse_erlaubt("::ffff:169.254.169.254".parse().unwrap(), &regeln).is_err());
    }

    #[test]
    fn url_schema_port_zugangsdaten() {
        let ok = url_pruefen("HTTPS://Example.ORG:443/a/../b?x=1#frag", &r()).unwrap();
        assert_eq!(ok.as_str(), "https://example.org/b?x=1");
        assert_eq!(
            url_pruefen("http://example.org", &r()).unwrap().as_str(),
            "http://example.org/"
        );
        for falsch in [
            "ftp://example.org/",
            "file:///etc/passwd",
            "gopher://example.org/",
            "javascript:alert(1)",
            "data:text/html,x",
            "http://user:pw@example.org/",
            "http://user@example.org/",
            "http://example.org:22/",
            "https://example.org:8443/",
            "example.org/x",
            "",
        ] {
            assert!(url_pruefen(falsch, &r()).is_err(), "{falsch}");
        }
        let lang = format!("https://example.org/{}", "a".repeat(URL_MAX));
        assert!(url_pruefen(&lang, &r()).is_err());
        let mit_port = Zielregeln {
            ports: vec![8443],
            ..r()
        };
        assert!(url_pruefen("https://example.org:8443/", &mit_port).is_ok());
        assert!(url_pruefen("https://example.org/", &mit_port).is_err());
    }

    #[test]
    fn url_ip_literale_auch_verschleiert() {
        for falsch in [
            "http://127.0.0.1/",
            "http://0x7f.1/",
            "http://2130706433/",
            "http://0177.0.0.1/",
            "http://127.1/",
            "http://0/",
            "http://[::1]/",
            "http://[::ffff:127.0.0.1]/",
            "http://[::ffff:7f00:1]/",
            "http://169.254.169.254/latest/meta-data/",
            "http://[fd00:ec2::254]/",
            "http://192.0.2.20/",
            "http://192.0.2.10/",
            "http://100.64.1.1/",
        ] {
            assert!(url_pruefen(falsch, &r()).is_err(), "{falsch}");
        }
        assert!(url_pruefen("http://8.8.8.8/", &r()).is_ok());
    }

    #[test]
    fn url_interne_namen() {
        for falsch in [
            "http://localhost/",
            "http://LOCALHOST./",
            "http://foo.localhost/",
            "http://docker-host/",
            "http://drucker.lan/",
            "http://nas.local/",
            "http://dienst.internal/",
            "http://router.home.arpa/",
            "http://lan.example/",
            "http://lan.example./",
            "http://repeater.lan.example/",
            "http://host.intranet/",
            "http://host.corp/",
            "http://host.home/",
            "http://host.localdomain/",
        ] {
            assert!(url_pruefen(falsch, &r()).is_err(), "{falsch}");
        }
        // Jede Endung einzeln, als Name und als letzte Stufe.
        for e in INTERNE_ENDUNGEN {
            assert!(url_pruefen(&format!("http://x.{e}/"), &r()).is_err(), "{e}");
        }
        // Ähnliche, aber öffentliche Namen bleiben erlaubt.
        for gut in [
            "http://inbox.example/",
            "http://dropbox.com/",
            "http://box.example.org/",
        ] {
            assert!(url_pruefen(gut, &r()).is_ok(), "{gut}");
        }
    }

    #[test]
    fn ipv6_standardmaessig_aus() {
        let global: IpAddr = "2606:4700:4700::1111".parse().unwrap();
        assert!(adresse_erlaubt(global, &r()).is_err());
        assert!(adresse_erlaubt(global, &r6()).is_ok());
        assert!(url_pruefen("http://[2606:4700:4700::1111]/", &r()).is_err());
        assert!(url_pruefen("http://[2606:4700:4700::1111]/", &r6()).is_ok());
    }

    #[tokio::test]
    async fn resolver_verwirft_ipv6_wenn_aus() {
        // Gemischt: nur die IPv4-Adresse geht an die Verbindung.
        let v = resolver(&["2a00:1450:4001:80b::200e", "93.184.215.14"])
            .pruefen("example.org")
            .await
            .unwrap();
        assert_eq!(v, vec!["93.184.215.14".parse::<IpAddr>().unwrap()]);
        // Nur IPv6: abgelehnt.
        assert!(
            resolver(&["2a00:1450:4001:80b::200e"])
                .pruefen("example.org")
                .await
                .is_err()
        );
        // Mit IPv6 an: beide.
        let mit = PruefenderResolver {
            regeln: Arc::new(r6()),
            ..resolver(&["2a00:1450:4001:80b::200e", "93.184.215.14"])
        };
        assert_eq!(mit.pruefen("example.org").await.unwrap().len(), 2);
    }

    #[test]
    fn netz_lesen() {
        let n: Netz = "203.0.113.7/32".parse().unwrap();
        assert_eq!(n.laenge, 32);
        assert_eq!("203.0.113.7".parse::<Netz>().unwrap(), n);
        assert_eq!("2001:db8:1::/48".parse::<Netz>().unwrap().laenge, 48);
        assert_eq!("2001:db8:1::1".parse::<Netz>().unwrap().laenge, 128);
        for falsch in [
            "",
            "x",
            "1.2.3.4/33",
            "1.2.3.4/0",
            "::/0",
            "1.2.3.4/a",
            "::1/129",
        ] {
            assert!(falsch.parse::<Netz>().is_err(), "{falsch}");
        }
    }

    fn mit_sperre() -> Zielregeln {
        Zielregeln {
            gesperrte_netze: vec![
                "93.184.215.14/32".parse().unwrap(),
                "2a00:1450::/32".parse().unwrap(),
            ],
            ausnahmen: vec!["93.184.215.14".parse().unwrap()],
            ..r6()
        }
    }

    #[test]
    fn gesperrte_netze_gelten_auch_gegen_ausnahmen() {
        let regeln = mit_sperre();
        let eigen: IpAddr = "93.184.215.14".parse().unwrap();
        assert!(adresse_erlaubt(eigen, &r()).is_ok());
        assert!(adresse_erlaubt(eigen, &regeln).is_err());
        assert!(adresse_erlaubt("93.184.215.15".parse().unwrap(), &regeln).is_ok());
        assert!(adresse_erlaubt("2a00:1450:4001:80b::200e".parse().unwrap(), &regeln).is_err());
        assert!(adresse_erlaubt("2a01::1".parse().unwrap(), &regeln).is_ok());
        assert!(url_pruefen("http://93.184.215.14/", &regeln).is_err());
    }

    #[tokio::test]
    async fn gesperrte_netze_auch_im_resolver() {
        let r = PruefenderResolver {
            regeln: Arc::new(mit_sperre()),
            ..resolver(&["1.1.1.1", "93.184.215.14"])
        };
        assert!(r.pruefen("example.org").await.is_err());
    }

    #[tokio::test]
    async fn ablehnung_nach_aussen_immer_gleich() {
        let faelle = [
            url_pruefen("http://192.0.2.20/", &r()).unwrap_err(),
            url_pruefen("http://localhost/", &r()).unwrap_err(),
            url_pruefen("http://example.org:22/", &r()).unwrap_err(),
            url_pruefen("http://[2606:4700::1]/", &r()).unwrap_err(),
            resolver(&[]).pruefen("example.org").await.unwrap_err(),
            resolver(&["192.0.2.20"])
                .pruefen("example.org")
                .await
                .unwrap_err(),
        ];
        for f in &faelle {
            assert_eq!(f.to_string(), NICHT_ERLAUBT, "{f:?}");
            assert!(!f.grund().is_empty());
        }
    }

    #[test]
    fn protokoll_ohne_geheimnisse() {
        assert_eq!(
            url_fuer_protokoll("https://Example.org:8443/pfad?token=geheim#x"),
            "https://example.org:8443"
        );
        assert_eq!(
            url_fuer_protokoll("http://user:pw@192.0.2.20/a"),
            "http://192.0.2.20"
        );
        assert_eq!(url_fuer_protokoll("kaputt"), "(keine gültige URL)");
        let u = Url::parse("https://example.org/a/b?token=geheim&x=1#f").unwrap();
        assert_eq!(url_ohne_abfrage(&u), "https://example.org/a/b?…");
        let u = Url::parse("https://example.org/a").unwrap();
        assert_eq!(url_ohne_abfrage(&u), "https://example.org/a");
    }

    struct Fest(Vec<IpAddr>);
    impl Namensaufloesung for Fest {
        fn aufloesen<'a>(&'a self, _: &'a str) -> Zukunft<'a, Result<Vec<IpAddr>, String>> {
            let v = self.0.clone();
            Box::pin(async move { Ok(v) })
        }
    }

    fn resolver(adressen: &[&str]) -> PruefenderResolver {
        PruefenderResolver {
            aufloesung: Arc::new(Fest(adressen.iter().map(|a| a.parse().unwrap()).collect())),
            regeln: Arc::new(r()),
        }
    }

    #[tokio::test]
    async fn resolver_prueft_alle_adressen() {
        assert!(
            resolver(&["93.184.215.14"])
                .pruefen("example.org")
                .await
                .is_ok()
        );
        // Eine interne unter mehreren genügt zur Ablehnung.
        assert!(
            resolver(&["93.184.215.14", "192.0.2.20"])
                .pruefen("example.org")
                .await
                .is_err()
        );
        let mit_v6 = PruefenderResolver {
            regeln: Arc::new(r6()),
            ..resolver(&["2606:4700::1", "::ffff:192.0.2.10"])
        };
        assert!(mit_v6.pruefen("example.org").await.is_err());
        assert!(resolver(&[]).pruefen("example.org").await.is_err());
        // Literal am Resolver wird ebenso geprüft.
        assert!(resolver(&[]).pruefen("127.0.0.1").await.is_err());
        assert!(resolver(&[]).pruefen("[::1]").await.is_err());
    }
}
