//! Generischer RSS-/Atom-Abrufer (`rss`): eine feste Feedliste aus der
//! Konfiguration, je Feed ein Parametersatz und damit ein eigener Abruf.
//! Ein kaputter Feed (404, 403, HTML statt Feed) scheitert allein und steht
//! mit seinem Fehler beim eigenen Parametersatz; die anderen laufen weiter.
//!
//! Parametersatz je Feed: `{"id": "heise_security", "url": "https://…"}`,
//! optional `name` (Anzeigename), `nutzung` (`offen`, `kommerziell`,
//! `grauzone`; landet in jedem Satz) und `hoechstens` (Einträge je Abruf,
//! Standard [`parser::rss::HOECHSTENS`], höchstens [`HOECHSTENS_MAX`]).
//!
//! **Nur konfigurierte Feeds.** Der Abrufer kennt die Feedliste aus der
//! Konfiguration und holt ausschließlich deren Adressen. Ein Parametersatz
//! (etwa über `POST /v1/intake`) mit unbekannter Kennung oder abweichender
//! Adresse wird abgelehnt: sonst ließe sich über die API jede Adresse, auch
//! im internen Netz, abrufen.

use std::time::Duration;

use reqwest::header::{ACCEPT, HeaderMap, HeaderValue};
use serde_json::{Value, json};

use super::{mit_warnungen, nur_felder, parameterfehler};
use crate::http::Http;
use crate::{
    AbrufFehler, Abrufer, Auftrag, Datensatz, Lieferung, Seite, Seitenanfrage, Wiederholung,
    Zukunft,
};

pub const HOECHSTENS_MAX: u64 = 1000;
const FELDER: &[&str] = &["id", "url", "name", "nutzung", "hoechstens"];
const NUTZUNG: &[&str] = &["offen", "kommerziell", "grauzone"];

/// Ein Feed der Konfiguration.
#[derive(Debug, Clone, PartialEq)]
pub struct Feed {
    pub id: String,
    pub url: String,
    pub name: Option<String>,
    pub nutzung: Option<String>,
    pub hoechstens: usize,
}

/// Liest die Feedliste (Parametersätze der Quelle) und prüft sie: Kennung
/// nach [`parser::rss::feed_id_gueltig`] und eindeutig, Adresse `https://`
/// oder `http://`, nur bekannte Felder.
pub fn feeds_lesen(quelle: &str, saetze: &[Value]) -> Result<Vec<Feed>, AbrufFehler> {
    let mut feeds: Vec<Feed> = Vec::new();
    for p in saetze {
        let feed = feed_lesen(quelle, p)?;
        if feeds.iter().any(|f| f.id == feed.id) {
            return Err(AbrufFehler::Parametersatz(format!(
                "{quelle}: Feed '{}' doppelt",
                feed.id
            )));
        }
        feeds.push(feed);
    }
    Ok(feeds)
}

fn feed_lesen(quelle: &str, p: &Value) -> Result<Feed, AbrufFehler> {
    nur_felder(quelle, p, FELDER)?;
    let falsch = |was: &str| AbrufFehler::Parametersatz(format!("{quelle}: {was} in {p}"));
    let id = p["id"]
        .as_str()
        .filter(|id| parser::rss::feed_id_gueltig(id))
        .ok_or_else(|| falsch("'id' fehlt oder ist ungültig (a-z, 0-9, _; bis 40 Zeichen)"))?;
    let url = p["url"]
        .as_str()
        .filter(|u| {
            (u.starts_with("https://") || u.starts_with("http://"))
                && u.len() <= 500
                && !u.contains(char::is_whitespace)
        })
        .ok_or_else(|| falsch("'url' fehlt oder ist keine http(s)-Adresse"))?;
    let text = |feld: &str| -> Result<Option<String>, AbrufFehler> {
        match p.get(feld) {
            None => Ok(None),
            Some(v) => v
                .as_str()
                .filter(|t| !t.is_empty() && t.chars().count() <= 100)
                .map(|t| Some(t.to_owned()))
                .ok_or_else(|| falsch(&format!("'{feld}' muss Text sein"))),
        }
    };
    let nutzung = text("nutzung")?;
    if nutzung.as_deref().is_some_and(|n| !NUTZUNG.contains(&n)) {
        return Err(falsch(
            "'nutzung' muss offen, kommerziell oder grauzone sein",
        ));
    }
    let hoechstens = super::zahl(
        quelle,
        p,
        "hoechstens",
        parser::rss::HOECHSTENS as u64,
        1..=HOECHSTENS_MAX,
    )? as usize;
    Ok(Feed {
        id: id.to_owned(),
        url: url.to_owned(),
        name: text("name")?,
        nutzung,
        hoechstens,
    })
}

#[derive(Debug)]
pub struct Rss {
    quelle: String,
    anbieter: String,
    feeds: Vec<Feed>,
    http: Http,
    wiederholung: Wiederholung,
}

impl Rss {
    /// `feeds`: die Feedliste aus der Konfiguration ([`feeds_lesen`]).
    pub fn neu(quelle: &str, anbieter: &str, feeds: Vec<Feed>, http: Http) -> Self {
        Self {
            quelle: quelle.to_owned(),
            anbieter: anbieter.to_owned(),
            feeds,
            http,
            wiederholung: Wiederholung::STANDARD,
        }
    }

    pub fn mit_wiederholung(mut self, w: Wiederholung) -> Self {
        self.wiederholung = w;
        self
    }

    /// Der konfigurierte Feed zu einem Parametersatz; Kennung muss bekannt
    /// sein, eine angegebene Adresse muss genau die konfigurierte sein.
    fn feed_zu(&self, p: &Value) -> Result<&Feed, AbrufFehler> {
        nur_felder(&self.quelle, p, FELDER)?;
        let id = p["id"]
            .as_str()
            .ok_or_else(|| parameterfehler(&self.quelle, p))?;
        let feed = self.feeds.iter().find(|f| f.id == id).ok_or_else(|| {
            AbrufFehler::Parametersatz(format!(
                "{}: Feed '{id}' ist nicht konfiguriert",
                self.quelle
            ))
        })?;
        if let Some(url) = p.get("url")
            && url.as_str() != Some(feed.url.as_str())
        {
            return Err(AbrufFehler::Parametersatz(format!(
                "{}: Adresse für Feed '{id}' weicht von der Konfiguration ab",
                self.quelle
            )));
        }
        Ok(feed)
    }
}

impl Abrufer for Rss {
    fn quelle_id(&self) -> &str {
        &self.quelle
    }

    fn anbieter(&self) -> &str {
        &self.anbieter
    }

    fn standard_takt(&self) -> Duration {
        Duration::from_secs(3600)
    }

    fn seiten<'a>(
        &'a self,
        auftrag: &'a Auftrag,
    ) -> Zukunft<'a, Result<Vec<Seitenanfrage>, AbrufFehler>> {
        Box::pin(async move {
            let feed = self.feed_zu(&auftrag.parametersatz)?;
            Ok(vec![Seitenanfrage {
                url: feed.url.clone(),
                daten: json!({ "feed": feed.id }),
            }])
        })
    }

    fn seite_holen<'a>(
        &'a self,
        anfrage: &'a Seitenanfrage,
    ) -> Zukunft<'a, Result<Seite, AbrufFehler>> {
        Box::pin(async move {
            let mut kopf = HeaderMap::new();
            kopf.insert(
                ACCEPT,
                HeaderValue::from_static(
                    "application/rss+xml, application/atom+xml, application/rdf+xml;q=0.9, \
                     application/xml;q=0.8, text/xml;q=0.8",
                ),
            );
            let inhalt = self
                .http
                .holen(&anfrage.url, kopf, false)
                .await?
                .unwrap_or_default();
            Ok(Seite {
                inhalt,
                weitere: Vec::new(),
            })
        })
    }

    fn zerlegen(&self, lieferung: &Lieferung) -> Result<Vec<Datensatz>, AbrufFehler> {
        let feed = self.feed_zu(&lieferung.parametersatz)?;
        let f = parser::rss::Feed {
            id: &feed.id,
            name: feed.name.as_deref(),
            nutzung: feed.nutzung.as_deref(),
        };
        mit_warnungen(
            &self.quelle,
            parser::rss::zerlegen(&lieferung.inhalt, &f, feed.hoechstens),
        )
    }

    fn wiederholung(&self) -> Wiederholung {
        self.wiederholung
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn feedliste_pruefen() {
        let gut = [
            json!({"id": "a", "url": "https://a.example/feed"}),
            json!({"id": "b_2", "url": "http://b.example/rss", "name": "B", "nutzung": "offen", "hoechstens": 50}),
        ];
        let f = feeds_lesen("rss", &gut).unwrap();
        assert_eq!(f.len(), 2);
        assert_eq!(f[0].hoechstens, parser::rss::HOECHSTENS);
        assert_eq!(f[1].hoechstens, 50);
        assert_eq!(f[1].nutzung.as_deref(), Some("offen"));
        for schlecht in [
            json!({"id": "a"}),
            json!({"url": "https://a.example/"}),
            json!({"id": "A", "url": "https://a.example/"}),
            json!({"id": "a", "url": "ftp://a.example/"}),
            json!({"id": "a", "url": "file:///etc/passwd"}),
            json!({"id": "a", "url": "https://a.example/ x"}),
            json!({"id": "a", "url": "https://a.example/", "nutzung": "frei"}),
            json!({"id": "a", "url": "https://a.example/", "hoechstens": 0}),
            json!({"id": "a", "url": "https://a.example/", "extra": 1}),
        ] {
            assert!(
                feeds_lesen("rss", std::slice::from_ref(&schlecht)).is_err(),
                "{schlecht}"
            );
        }
        assert!(feeds_lesen("rss", &[gut[0].clone(), gut[0].clone()]).is_err());
    }
}
