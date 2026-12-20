//! GreyNoise (kostenlose Community-Stufe), nur auf Anforderung.
//!
//! Die kostenlose Stufe erlaubt rund 50 Abfragen je Woche; ein Abruf im Takt
//! lohnt nicht. Die Quelle läuft deshalb nur auf Anforderung
//! ([`Abrufer::nur_auf_anforderung`], kein Planeintrag, kein `takt_s`) und
//! wird nur per Intake mit einem Parametersatz abgefragt; die Prüfung greift
//! schon bei der Anforderung ([`Abrufer::parametersatz_pruefen`], Ablehnung =
//! 400):
//!
//! - `{"ip": "203.0.113.7"}`: `GET /v3/community/<ip>` (nur öffentliche
//!   IPv4-Adressen; private, Loopback, Link-Local, Dokumentations-, CGNAT-,
//!   Multicast- und reservierte Bereiche werden abgelehnt, damit keine
//!   internen Adressen nach außen gehen). Eine nie gesehene Adresse
//!   beantwortet GreyNoise mit 404; daraus wird ein Satz mit `noise = false`.
//! - `{"cve": "CVE-2024-3400"}`: `GET /v1/cve/<CVE-ID>` (Ausnutzungslage);
//!   404 ergibt keinen Satz.
//!
//! Schutz des knappen Kontingents: höchstens [`MAX_OFFEN`] offene Intakes je
//! Werkzeug, ein Bestand jünger als 7 Tage wird nicht neu abgefragt
//! (Standard-Höchstalter), und ist das Anbieterlimit erschöpft (nächster
//! freier Platz später als [`MAX_WARTEZEIT`]), wird die Anforderung sofort
//! mit 429 abgelehnt, statt bis zu einem Tag zu warten.
//!
//! Der Schlüssel geht im Kopf `key` mit (sensibel markiert); ohne Schlüssel
//! wird die Quelle nicht eingerichtet. Ein leerer Parametersatz wird
//! abgelehnt.

use std::net::Ipv4Addr;
use std::time::Duration;

use reqwest::header::{ACCEPT, HeaderMap, HeaderName, HeaderValue};
use serde_json::{Value, json};

use super::{datensaetze, nur_felder, parameterfehler};
use crate::http::{Geheimnis, Http};
use crate::{
    AbrufFehler, Abrufer, Auftrag, Datensatz, Lieferung, Seite, Seitenanfrage, Wiederholung,
    Zukunft,
};

pub const URL: &str = "https://api.greynoise.io";
/// Höchstzahl offener Intakes je Werkzeug.
pub const MAX_OFFEN: usize = 3;
/// Längste hingenommene Wartezeit auf einen freien Platz im Anbieterlimit.
pub const MAX_WARTEZEIT: Duration = Duration::from_secs(60);

pub struct Greynoise {
    quelle: String,
    anbieter: String,
    basis: String,
    schluessel: Geheimnis,
    http: Http,
    wiederholung: Wiederholung,
}

impl std::fmt::Debug for Greynoise {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Greynoise")
            .field("quelle", &self.quelle)
            .field("anbieter", &self.anbieter)
            .field("basis", &self.basis)
            .field("schluessel", &self.schluessel)
            .finish_non_exhaustive()
    }
}

impl Greynoise {
    pub fn neu(
        quelle: &str,
        anbieter: &str,
        basis: &str,
        schluessel: Geheimnis,
        http: Http,
    ) -> Self {
        Self {
            quelle: quelle.to_owned(),
            anbieter: anbieter.to_owned(),
            basis: basis.trim_end_matches('/').to_owned(),
            schluessel,
            http,
            wiederholung: Wiederholung::STANDARD,
        }
    }

    pub fn mit_wiederholung(mut self, w: Wiederholung) -> Self {
        self.wiederholung = w;
        self
    }

    /// Prüft und normalisiert den Parametersatz: `{"ip": <öffentliche IPv4>}`
    /// oder `{"cve": <CVE-ID in Großbuchstaben>}`.
    fn normalisieren(&self, p: &Value) -> Result<Value, AbrufFehler> {
        let q = &self.quelle;
        let falsch = || parameterfehler(q, p);
        if let Some(ip) = p.get("ip") {
            nur_felder(q, p, &["ip"])?;
            let ip = ip.as_str().ok_or_else(falsch)?;
            let adresse = oeffentliche_ipv4(ip).ok_or_else(|| {
                AbrufFehler::Parametersatz(format!(
                    "{q}: nur öffentliche IPv4-Adressen werden abgefragt: {p}"
                ))
            })?;
            return Ok(json!({ "ip": adresse.to_string() }));
        }
        if let Some(cve) = p.get("cve") {
            nur_felder(q, p, &["cve"])?;
            let cve = cve
                .as_str()
                .map(|c| c.trim().to_ascii_uppercase())
                .filter(|c| parser::cve_id_gueltig(c))
                .ok_or_else(falsch)?;
            return Ok(json!({ "cve": cve }));
        }
        Err(falsch())
    }

    fn seiten_zu(&self, p: &Value) -> Result<Vec<Seitenanfrage>, AbrufFehler> {
        let n = self.normalisieren(p)?;
        if let Some(ip) = n["ip"].as_str() {
            return Ok(vec![Seitenanfrage {
                url: format!("{}/v3/community/{ip}", self.basis),
                daten: json!({ "art": "ip", "ip": ip }),
            }]);
        }
        let cve = n["cve"]
            .as_str()
            .ok_or_else(|| parameterfehler(&self.quelle, p))?;
        Ok(vec![Seitenanfrage {
            url: format!("{}/v1/cve/{cve}", self.basis),
            daten: json!({ "art": "cve" }),
        }])
    }
}

/// Öffentliche, routbare IPv4-Adresse oder `None`.
pub fn oeffentliche_ipv4(text: &str) -> Option<Ipv4Addr> {
    let a: Ipv4Addr = text.trim().parse().ok()?;
    let [o1, o2, o3, _] = a.octets();
    let gesperrt = a.is_private()
        || a.is_loopback()
        || a.is_link_local()
        || a.is_unspecified()
        || a.is_multicast()
        || a.is_broadcast()
        || a.is_documentation()
        || o1 == 0
        // CGNAT 100.64.0.0/10
        || (o1 == 100 && (64..128).contains(&o2))
        // IETF-Protokollzuweisungen 192.0.0.0/24
        || (o1 == 192 && o2 == 0 && o3 == 0)
        // Benchmarking 198.18.0.0/15
        || (o1 == 198 && (o2 == 18 || o2 == 19))
        // reserviert 240.0.0.0/4
        || o1 >= 240;
    (!gesperrt).then_some(a)
}

impl Abrufer for Greynoise {
    fn quelle_id(&self) -> &str {
        &self.quelle
    }

    fn anbieter(&self) -> &str {
        &self.anbieter
    }

    fn standard_takt(&self) -> Duration {
        Duration::from_secs(7 * 86400)
    }

    fn nur_auf_anforderung(&self) -> bool {
        true
    }

    fn parametersatz_pruefen(&self, parametersatz: &Value) -> Result<Value, AbrufFehler> {
        self.normalisieren(parametersatz)
    }

    fn standard_hoechstalter(&self) -> Option<time::Duration> {
        Some(time::Duration::days(7))
    }

    fn max_offen_je_werkzeug(&self) -> Option<usize> {
        Some(MAX_OFFEN)
    }

    fn max_wartezeit(&self) -> Option<Duration> {
        Some(MAX_WARTEZEIT)
    }

    fn seiten<'a>(
        &'a self,
        auftrag: &'a Auftrag,
    ) -> Zukunft<'a, Result<Vec<Seitenanfrage>, AbrufFehler>> {
        Box::pin(async move { self.seiten_zu(&auftrag.parametersatz) })
    }

    fn seite_holen<'a>(
        &'a self,
        anfrage: &'a Seitenanfrage,
    ) -> Zukunft<'a, Result<Seite, AbrufFehler>> {
        Box::pin(async move {
            let mut kopf = HeaderMap::new();
            kopf.insert(ACCEPT, HeaderValue::from_static("application/json"));
            kopf.insert(
                HeaderName::from_static("key"),
                self.schluessel.kopfwert("")?,
            );
            let inhalt = match self.http.holen(&anfrage.url, kopf, true).await? {
                Some(i) => i,
                // Nie gesehene Adresse: GreyNoise antwortet 404 mit `noise = false`;
                // der Rumpf geht beim 404 verloren, daher hier nachgebildet.
                None if anfrage.daten["art"] == "ip" => serde_json::to_vec(&json!({
                    "ip": anfrage.daten["ip"],
                    "noise": false,
                    "riot": false,
                    "message": "IP not observed scanning the internet or contained in RIOT data set.",
                }))
                .expect("JSON-Wert ist serialisierbar"),
                None => Vec::new(),
            };
            Ok(Seite {
                inhalt,
                weitere: Vec::new(),
            })
        })
    }

    fn zerlegen(&self, lieferung: &Lieferung) -> Result<Vec<Datensatz>, AbrufFehler> {
        if lieferung.inhalt.is_empty() {
            return Ok(Vec::new());
        }
        datensaetze(parser::greynoise::zerlegen(&lieferung.inhalt))
    }

    fn wiederholung(&self) -> Wiederholung {
        self.wiederholung
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nur_oeffentliche_adressen() {
        assert_eq!(
            oeffentliche_ipv4(" 8.8.8.8 "),
            Some(Ipv4Addr::new(8, 8, 8, 8))
        );
        assert!(oeffentliche_ipv4("100.128.0.1").is_some());
        for gesperrt in [
            "192.0.2.20",
            "192.0.2.30",
            "192.0.2.10",
            "127.0.0.1",
            "169.254.1.1",
            "0.0.0.0",
            "0.1.2.3",
            "224.0.0.1",
            "255.255.255.255",
            "192.0.2.1",
            "198.51.100.1",
            "203.0.113.1",
            "100.64.0.1",
            "100.127.255.255",
            "192.0.0.8",
            "198.18.0.1",
            "198.19.255.1",
            "240.0.0.1",
            "::1",
            "2001:4860:4860::8888",
            "8.8.8.8/32",
            "8.8.8.8/../x",
            "",
        ] {
            assert!(oeffentliche_ipv4(gesperrt).is_none(), "{gesperrt}");
        }
    }
}
