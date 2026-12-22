//! Indikatoren (Hash, IP, Domain, URL) erkennen, vereinheitlichen und aus den
//! Sätzen der IOC-Quellen ([`QUELLEN`]) lesen, für die IOC-Suche.
//!
//! Jeder Satz wird auf *Marken* abgebildet: Texte aus Vorsatz und Wert, die
//! genau verglichen werden. Dieselbe Funktion liest gespeicherte Sätze
//! ([`marken`]) und Suchwerte ([`Indikator::suchmarken`]).
//!
//! | Marke        | Bedeutung                                               |
//! |--------------|---------------------------------------------------------|
//! | `hash:`      | MD5, SHA-1 oder SHA-256 einer Datei                     |
//! | `imphash:`   | Imphash (viele Dateien teilen sich einen)               |
//! | `ip:`        | als IP gemeldet (auch mit Port)                         |
//! | `domain:`    | als Domain gemeldet                                     |
//! | `host:`      | Host einer gemeldeten URL, Domain oder IP               |
//! | `unter:`     | übergeordnete Domain eines gemeldeten Hosts             |
//! | `url:`       | SHA-256 der URL ohne Schema (http und https sind gleich) |
//!
//! Ändern sich die Marken, muss die Tabelle `ioc_suche` geleert werden.

use std::collections::BTreeSet;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddrV4, SocketAddrV6};

use serde_json::Value;
use sha2::{Digest, Sha256};
use url::{Host, Url};

/// Quellen mit Indikatoren.
pub const QUELLEN: [&str; 5] = ["urlhaus", "malwarebazaar", "threatfox", "feodo", "otx"];

/// Längster Suchwert in Zeichen.
pub const WERT_MAX: usize = 4096;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Indikator {
    /// Klein, 32, 40 oder 64 Hexziffern.
    Hash(String),
    /// Kanonische Schreibweise ohne Port.
    Ip(String),
    /// Klein, Punycode, ohne Punkt am Ende.
    Domain(String),
    /// Normalisiert mit Schema, ohne Fragment.
    Url { url: String, host: String, ip: bool },
}

/// Verhältnis eines Treffers zum Suchwert, engstes zuerst.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Beziehung {
    Exakt,
    Imphash,
    /// Gemeldet ist der Host der gesuchten URL.
    HostGemeldet,
    /// Gemeldet ist eine URL auf dem gesuchten Host.
    UrlAufHost,
    /// Gemeldet ist eine übergeordnete Domain.
    Uebergeordnet,
    /// Gemeldet ist etwas unterhalb der gesuchten Domain.
    Subdomain,
}

impl Beziehung {
    pub fn name(self) -> &'static str {
        match self {
            Self::Exakt => "exakt",
            Self::Imphash => "imphash",
            Self::HostGemeldet => "host_gemeldet",
            Self::UrlAufHost => "url_auf_host",
            Self::Uebergeordnet => "uebergeordnete_domain",
            Self::Subdomain => "subdomain",
        }
    }
}

/// Entschärfte Schreibweisen (`hxxp`, `[.]`, `(dot)`, `[:]`) zurücksetzen.
fn entschaerfung_aufheben(text: &str) -> String {
    let mut t = text
        .trim()
        .trim_matches(|c| matches!(c, '"' | '\'' | '<' | '>' | '`' | ',' | ';'))
        .to_owned();
    for (von, nach) in [
        ("[.]", "."),
        ("(.)", "."),
        ("{.}", "."),
        ("[dot]", "."),
        ("(dot)", "."),
        ("[:]", ":"),
        ("[://]", "://"),
        ("[/]", "/"),
    ] {
        t = t.replace(von, nach);
    }
    // `hxxp`, `hXXps`, `h**p`; nur das Schema, nicht der Rest der URL.
    if let Some(i) = t.find("://") {
        let schema = t[..i].to_ascii_lowercase();
        match schema.as_str() {
            "hxxp" | "h**p" | "htxp" => t.replace_range(..i, "http"),
            "hxxps" | "h**ps" | "htxps" => t.replace_range(..i, "https"),
            _ => {}
        }
    }
    t
}

/// IPv4 oder IPv6, auch mit Port (`1.2.3.4:443`, `[::1]:443`).
fn ip(t: &str) -> Option<String> {
    let v6 = |a: Ipv6Addr| match a.to_ipv4_mapped() {
        Some(v4) => v4.to_string(),
        None => a.to_string(),
    };
    if let Ok(a) = t.parse::<Ipv4Addr>() {
        return Some(a.to_string());
    }
    if let Ok(a) = t.parse::<SocketAddrV4>() {
        return Some(a.ip().to_string());
    }
    if let Ok(a) = t.parse::<SocketAddrV6>() {
        return Some(v6(*a.ip()));
    }
    t.trim_start_matches('[')
        .trim_end_matches(']')
        .parse::<Ipv6Addr>()
        .ok()
        .map(v6)
}

fn domain(t: &str) -> Option<String> {
    // `evil.example:8080`
    let t = match t.rsplit_once(':') {
        Some((h, p)) if p.parse::<u16>().is_ok() => h,
        _ => t,
    };
    let t = t.strip_prefix("*.").unwrap_or(t).trim_end_matches('.');
    if !t.contains('.') || t.len() > 253 {
        return None;
    }
    match Host::parse(t).ok()? {
        Host::Domain(d) if d.split('.').all(|l| (1..=63).contains(&l.len())) => Some(d),
        // Zahlenfolgen wie `1.2` liest der URL-Standard als IP; hier nicht.
        _ => None,
    }
}

fn url_lesen(t: &str) -> Option<Indikator> {
    let mut u = Url::parse(t).ok()?;
    u.set_fragment(None);
    let (host, ist_ip) = match u.host()? {
        Host::Ipv4(a) => (a.to_string(), true),
        Host::Ipv6(a) => (ip(&a.to_string())?, true),
        Host::Domain(d) => {
            let d = d.trim_end_matches('.').to_ascii_lowercase();
            (d, false)
        }
    };
    if host.is_empty() {
        return None;
    }
    Some(Indikator::Url {
        url: u.to_string(),
        host,
        ip: ist_ip,
    })
}

/// Erkennt den Typ eines Werts; `None`, wenn es keiner der vier ist.
pub fn erkennen(text: &str) -> Option<Indikator> {
    let t = entschaerfung_aufheben(text);
    if t.is_empty() || t.len() > WERT_MAX || t.chars().any(|c| c.is_control() || c == ' ') {
        return None;
    }
    if matches!(t.len(), 32 | 40 | 64) && t.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Some(Indikator::Hash(t.to_ascii_lowercase()));
    }
    if t.contains("://") {
        return url_lesen(&t);
    }
    if let Some(a) = ip(&t) {
        return Some(Indikator::Ip(a));
    }
    if let Some(i) = t.find(['/', '?']) {
        // Ohne Schema, z. B. `evil.example/x.exe`: der Host muss einer sein.
        let host = &t[..i];
        if ip(host).is_none() && domain(host).is_none() {
            return None;
        }
        return url_lesen(&format!("http://{t}"));
    }
    domain(&t).map(Indikator::Domain)
}

/// Übergeordnete Domains mit mindestens zwei Teilen, engste zuerst.
fn uebergeordnete(domain: &str) -> impl Iterator<Item = &str> {
    domain
        .match_indices('.')
        .map(move |(i, _)| &domain[i + 1..])
        .filter(|d| d.contains('.'))
}

fn url_marke(url: &str) -> String {
    let ohne = url.split_once("://").map_or(url, |(_, rest)| rest);
    let hex: String = Sha256::digest(ohne.as_bytes())
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    format!("url:{hex}")
}

impl Indikator {
    pub fn typ(&self) -> &'static str {
        match self {
            Self::Hash(_) => "hash",
            Self::Ip(_) => "ip",
            Self::Domain(_) => "domain",
            Self::Url { .. } => "url",
        }
    }

    /// Der vereinheitlichte Wert.
    pub fn wert(&self) -> &str {
        match self {
            Self::Hash(w) | Self::Ip(w) | Self::Domain(w) => w,
            Self::Url { url, .. } => url,
        }
    }

    /// Marken, unter denen ein Satz mit diesem Indikator gefunden wird.
    fn satzmarken(&self, aus: &mut BTreeSet<String>) {
        let mut host_marken = |h: &str, ist_ip: bool| {
            aus.insert(format!("host:{h}"));
            if !ist_ip {
                aus.extend(uebergeordnete(h).map(|d| format!("unter:{d}")));
            }
        };
        match self {
            Self::Hash(h) => {
                aus.insert(format!("hash:{h}"));
            }
            Self::Ip(a) => {
                host_marken(a, true);
                aus.insert(format!("ip:{a}"));
            }
            Self::Domain(d) => {
                host_marken(d, false);
                aus.insert(format!("domain:{d}"));
            }
            Self::Url { url, host, ip } => {
                host_marken(host, *ip);
                aus.insert(url_marke(url));
            }
        }
    }

    /// Marken, nach denen für diesen Wert gesucht wird, engste zuerst.
    pub fn suchmarken(&self) -> Vec<(String, Beziehung)> {
        let ueber = |d: &str| {
            uebergeordnete(d)
                .map(|p| (format!("domain:{p}"), Beziehung::Uebergeordnet))
                .collect::<Vec<_>>()
        };
        match self {
            Self::Hash(h) => {
                let mut v = vec![(format!("hash:{h}"), Beziehung::Exakt)];
                if h.len() == 32 {
                    v.push((format!("imphash:{h}"), Beziehung::Imphash));
                }
                v
            }
            Self::Ip(a) => vec![
                (format!("ip:{a}"), Beziehung::Exakt),
                (format!("host:{a}"), Beziehung::UrlAufHost),
            ],
            Self::Domain(d) => {
                let mut v = vec![
                    (format!("domain:{d}"), Beziehung::Exakt),
                    (format!("host:{d}"), Beziehung::UrlAufHost),
                ];
                v.extend(ueber(d));
                v.push((format!("unter:{d}"), Beziehung::Subdomain));
                v
            }
            Self::Url { url, host, ip } => {
                let art = if *ip { "ip" } else { "domain" };
                let mut v = vec![
                    (url_marke(url), Beziehung::Exakt),
                    (format!("{art}:{host}"), Beziehung::HostGemeldet),
                    (format!("host:{host}"), Beziehung::UrlAufHost),
                ];
                if !ip {
                    v.extend(ueber(host));
                }
                v
            }
        }
    }
}

fn text<'a>(v: &'a Value, feld: &str) -> Option<&'a str> {
    v.get(feld)
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
}

/// Indikatoren eines Satzes in der Schreibweise der Quelle.
fn rohwerte<'a>(quelle: &str, inhalt: &'a Value) -> Vec<&'a str> {
    let felder: &[&str] = match quelle {
        "urlhaus" => &["url"],
        "malwarebazaar" => &["sha256_hash", "sha1_hash", "md5_hash"],
        "threatfox" => &["ioc_value"],
        "feodo" => &["ip_address", "hostname"],
        "otx" => {
            return inhalt["indikatoren"]["auszug"]
                .as_array()
                .into_iter()
                .flatten()
                // Nur echte Typen: ein Mutex oder Dateiname sieht sonst leicht
                // wie eine Domain aus.
                .filter(|i| {
                    text(i, "typ").is_some_and(|t| {
                        let t = t.to_ascii_lowercase();
                        t.starts_with("filehash-")
                            || ["ipv4", "ipv6", "domain", "hostname", "url"].contains(&t.as_str())
                    })
                })
                .filter_map(|i| text(i, "wert"))
                .collect();
        }
        _ => &[],
    };
    felder.iter().filter_map(|f| text(inhalt, f)).collect()
}

/// Alle Marken eines Satzes, sortiert und ohne Doppelte.
pub fn marken(quelle: &str, inhalt: &Value) -> Vec<String> {
    let mut aus = BTreeSet::new();
    for w in rohwerte(quelle, inhalt) {
        if let Some(i) = erkennen(w) {
            i.satzmarken(&mut aus);
        }
    }
    if quelle == "malwarebazaar"
        && let Some(Indikator::Hash(h)) = text(inhalt, "imphash").and_then(erkennen)
    {
        aus.insert(format!("imphash:{h}"));
    }
    aus.into_iter().collect()
}

/// Angaben der Quelle zu einem Treffer.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Angaben {
    /// Der gemeldete Indikator, wie ihn die Quelle schreibt.
    pub gemeldet: Option<String>,
    /// Art der Bedrohung bzw. Name des Pulse (OTX).
    pub bedrohung: Option<String>,
    pub malware: Option<String>,
    pub status: Option<String>,
    /// 0 bis 100, nur ThreatFox.
    pub vertrauen: Option<i64>,
    pub zuletzt: Option<String>,
    pub tags: Vec<String>,
    pub link: Option<String>,
}

/// Höchstens so viele Tags nennt ein Treffer.
const TAGS_MAX: usize = 20;

pub fn angaben(quelle: &str, inhalt: &Value, gesucht: &[(String, Beziehung)]) -> Angaben {
    let t = |f: &str| text(inhalt, f).map(str::to_owned);
    let liste = |f: &str| -> Vec<String> {
        inhalt[f]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .take(TAGS_MAX)
            .map(str::to_owned)
            .collect()
    };
    // Der Rohwert, der am engsten zum Gesuchten passt.
    let gemeldet = rohwerte(quelle, inhalt)
        .into_iter()
        .filter_map(|w| {
            let mut m = BTreeSet::new();
            erkennen(w)?.satzmarken(&mut m);
            let rang = gesucht.iter().position(|(g, _)| m.contains(g))?;
            Some((rang, w))
        })
        .min_by_key(|(rang, _)| *rang)
        .map(|(_, w)| w.to_owned());
    let mut a = Angaben {
        gemeldet,
        tags: liste("tags"),
        link: t("link"),
        ..Angaben::default()
    };
    match quelle {
        "urlhaus" => {
            a.bedrohung = t("threat");
            a.status = t("url_status");
            a.zuletzt = t("last_online");
        }
        "malwarebazaar" => {
            a.gemeldet = a.gemeldet.or_else(|| t("sha256_hash"));
            a.bedrohung = t("file_name");
            a.malware = t("signature");
        }
        "threatfox" => {
            a.bedrohung = t("threat_type");
            a.malware = t("malware_printable");
            a.vertrauen = inhalt["confidence_level"].as_i64();
            a.zuletzt = t("last_seen_utc");
        }
        "feodo" => {
            a.bedrohung = Some("botnet_cc".into());
            a.malware = t("malware");
            a.status = t("status");
            a.zuletzt = t("last_online");
        }
        "otx" => a.bedrohung = t("name"),
        _ => {}
    }
    a
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn gelesen(t: &str) -> Option<(&'static str, String)> {
        erkennen(t).map(|i| (i.typ(), i.wert().to_owned()))
    }

    #[test]
    fn typ_erkennen_und_vereinheitlichen() {
        let md5 = "D41D8CD98F00B204E9800998ECF8427E";
        for (eingabe, typ, wert) in [
            (md5, "hash", "d41d8cd98f00b204e9800998ecf8427e"),
            ("192.0.2[.]7", "ip", "192.0.2.7"),
            ("192.0.2.7:443", "ip", "192.0.2.7"),
            ("[2001:DB8::1]:443", "ip", "2001:db8::1"),
            ("2001:db8:0:0::1", "ip", "2001:db8::1"),
            ("::ffff:192.0.2.7", "ip", "192.0.2.7"),
            ("Evil[.]Example(.)ORG.", "domain", "evil.example.org"),
            ("evil.example:8080", "domain", "evil.example"),
            ("*.evil.example", "domain", "evil.example"),
            ("bücher.example", "domain", "xn--bcher-kva.example"),
            (
                "hXXps://Evil[.]example:443/A?b=C#x",
                "url",
                "https://evil.example/A?b=C",
            ),
            ("evil.example/x.exe", "url", "http://evil.example/x.exe"),
            ("192.0.2.7:81/x", "url", "http://192.0.2.7:81/x"),
        ] {
            assert_eq!(gelesen(eingabe), Some((typ, wert.into())), "{eingabe}");
        }
        for eingabe in [
            "",
            "evil",
            "12345",
            "1.2",
            "a b.example",
            "abc/def",
            "CVE-2026-0001",
            "a..b",
            "999.1.1.1",
            "192.0.2.0/24x y",
        ] {
            assert_eq!(gelesen(eingabe), None, "{eingabe}");
        }
    }

    fn beziehung(quelle: &str, inhalt: &Value, suche: &str) -> Option<Beziehung> {
        let m = marken(quelle, inhalt);
        let gesucht = erkennen(suche).unwrap().suchmarken();
        gesucht
            .into_iter()
            .find(|(g, _)| m.contains(g))
            .map(|x| x.1)
    }

    #[test]
    fn beziehungen() {
        use Beziehung::*;
        let url = json!({ "url": "http://cdn.evil.example/x.exe" });
        for (suche, erwartet) in [
            ("https://cdn.evil.example/x.exe", Some(Exakt)),
            ("http://cdn.evil.example/anders", Some(UrlAufHost)),
            ("cdn.evil.example", Some(UrlAufHost)),
            ("evil.example", Some(Subdomain)),
            // Eine gemeldete URL belastet keine Hosts unterhalb oder daneben.
            ("a.cdn.evil.example", None),
            ("vil.example", None),
            ("www.evil.example", None),
        ] {
            assert_eq!(beziehung("urlhaus", &url, suche), erwartet, "{suche}");
        }
        let dom = json!({ "ioc_value": "evil.example", "ioc_type": "domain" });
        for (suche, erwartet) in [
            ("evil.example", Some(Exakt)),
            ("a.b.evil.example", Some(Uebergeordnet)),
            ("http://evil.example/x", Some(HostGemeldet)),
            ("http://a.evil.example/x", Some(Uebergeordnet)),
            ("notevil.example", None),
        ] {
            assert_eq!(beziehung("threatfox", &dom, suche), erwartet, "{suche}");
        }
        let ip = json!({ "ioc_value": "192.0.2.7:443", "ioc_type": "ip:port" });
        assert_eq!(beziehung("threatfox", &ip, "192.0.2.7"), Some(Exakt));
        assert_eq!(
            beziehung("threatfox", &ip, "http://192.0.2.7/x"),
            Some(HostGemeldet)
        );
        assert_eq!(beziehung("threatfox", &ip, "192.0.2.70"), None);
    }

    #[test]
    fn hashes_und_imphash() {
        let (md5, imp) = ("a".repeat(32), "b".repeat(32));
        let s = json!({ "sha256_hash": "C".repeat(64), "md5_hash": md5, "imphash": imp,
                        "file_name": "evil.example", "signature": "Muster" });
        assert_eq!(beziehung("malwarebazaar", &s, &md5), Some(Beziehung::Exakt));
        assert_eq!(
            beziehung("malwarebazaar", &s, &imp),
            Some(Beziehung::Imphash)
        );
        assert_eq!(beziehung("malwarebazaar", &s, "evil.example"), None);
        let gesucht = erkennen(&imp).unwrap().suchmarken();
        let a = angaben("malwarebazaar", &s, &gesucht);
        assert_eq!(a.gemeldet, Some("C".repeat(64)));
        assert_eq!(a.malware.as_deref(), Some("Muster"));
    }

    #[test]
    fn otx_nur_echte_typen() {
        let s = json!({ "name": "Pulse", "indikatoren": { "auszug": [
            { "typ": "Mutex", "wert": "mutex.example" },
            { "typ": "hostname", "wert": "a.evil.example" },
            { "typ": "FileHash-MD5", "wert": "a".repeat(32) },
        ] } });
        assert_eq!(beziehung("otx", &s, "mutex.example"), None);
        assert_eq!(
            beziehung("otx", &s, "a.evil.example"),
            Some(Beziehung::Exakt)
        );
        let gesucht = erkennen("evil.example").unwrap().suchmarken();
        let a = angaben("otx", &s, &gesucht);
        assert_eq!(a.gemeldet.as_deref(), Some("a.evil.example"));
        assert_eq!(a.bedrohung.as_deref(), Some("Pulse"));
    }
}
