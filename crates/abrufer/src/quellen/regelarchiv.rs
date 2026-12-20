//! Regelwerke aus öffentlichen GitHub-Repos als Repo-Archiv: signature-base
//! (YARA und IOC-Listen, [`parser::signature_base`]) und Sigma
//! ([`parser::sigmahq`]).
//!
//! Ablauf je Abruf:
//! 1. `GET <api>/repos/<repo>/commits/<zweig>` mit
//!    `Accept: application/vnd.github.sha` liefert nur die Commit-SHA
//!    (40 Hex-Zeichen, ohne Anmeldung; 60 Anfragen/h je Adresse reichen).
//! 2. Nur wenn sie sich seit dem letzten erfolgreich zerlegten Archiv geändert
//!    hat (oder der Parametersatz `{"erzwingen": true}` lautet):
//!    `GET <archiv>/<repo>/tar.gz/<sha>` (codeload; signature-base etwa 2 MB,
//!    Sigma etwa 10 MB komprimiert). Das Archiv wird beim Zerlegen gestreamt
//!    entpackt, nur die Regeldateien werden gelesen.
//!
//! Die letzte SHA liegt nur im Speicher: nach einem Neustart wird das Archiv
//! einmal mehr geladen; unveränderte Regeln ergeben dabei keine neuen
//! Versionen (Prüfsummenvergleich der Ablage). Beim Zerlegen wird die SHA
//! nur vorgemerkt; als „zuletzt geladen“ gilt sie erst, wenn die Ablage alle
//! Lieferungen des Laufs geschrieben hat ([`Abrufer::nach_ablage`]).
//! Scheitert Zerlegen oder Speichern, wird das Archiv beim nächsten Lauf
//! erneut geladen.
//!
//! Parametersätze: `{}` (im Takt) oder `{"erzwingen": true}` (auf
//! Anforderung, lädt das Archiv auch ohne neuen Commit).

use std::sync::Mutex;
use std::time::Duration;

use reqwest::header::{ACCEPT, HeaderMap, HeaderValue};
use serde_json::{Value, json};

use super::{mit_warnungen, nur_felder, parameterfehler};
use crate::http::Http;
use crate::{
    AbrufFehler, Abrufer, Auftrag, Datensatz, Lieferung, Seite, Seitenanfrage, Wiederholung,
    Zukunft,
};

pub const API: &str = "https://api.github.com";
pub const ARCHIV: &str = "https://codeload.github.com";
/// Zweig, dessen Stand übernommen wird.
pub const ZWEIG: &str = "master";

/// Welches Regelwerk ein [`RegelArchiv`] lädt.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Regelwerk {
    SignatureBase,
    Sigma,
}

impl Regelwerk {
    pub fn repo(self) -> &'static str {
        match self {
            Self::SignatureBase => "Neo23x0/signature-base",
            Self::Sigma => "SigmaHQ/sigma",
        }
    }

    fn zerlegen(self, tgz: &[u8]) -> parser::Ergebnis<parser::Zerlegung> {
        match self {
            Self::SignatureBase => parser::signature_base::zerlegen(tgz),
            Self::Sigma => parser::sigmahq::zerlegen(tgz),
        }
    }
}

pub struct RegelArchiv {
    quelle: String,
    anbieter: String,
    regelwerk: Regelwerk,
    api: String,
    archiv: String,
    http: Http,
    /// SHA des zuletzt erfolgreich abgelegten Archivs.
    letzte: Mutex<Option<String>>,
    /// SHA des zerlegten, aber noch nicht abgelegten Archivs.
    vorgemerkt: Mutex<Option<String>>,
    wiederholung: Wiederholung,
}

impl std::fmt::Debug for RegelArchiv {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RegelArchiv")
            .field("quelle", &self.quelle)
            .field("regelwerk", &self.regelwerk)
            .field("api", &self.api)
            .field("archiv", &self.archiv)
            .finish_non_exhaustive()
    }
}

impl RegelArchiv {
    /// `api` und `archiv` sind die Basisadressen ohne Schrägstrich am Ende
    /// (Standard [`API`] und [`ARCHIV`]; ein Spiegel oder Testserver kann
    /// beide stellen).
    pub fn neu(
        quelle: &str,
        anbieter: &str,
        regelwerk: Regelwerk,
        api: &str,
        archiv: &str,
        http: Http,
    ) -> Self {
        Self {
            quelle: quelle.to_owned(),
            anbieter: anbieter.to_owned(),
            regelwerk,
            api: api.trim_end_matches('/').to_owned(),
            archiv: archiv.trim_end_matches('/').to_owned(),
            http,
            letzte: Mutex::new(None),
            vorgemerkt: Mutex::new(None),
            wiederholung: Wiederholung::STANDARD,
        }
    }

    pub fn mit_wiederholung(mut self, w: Wiederholung) -> Self {
        self.wiederholung = w;
        self
    }

    fn letzte(&self) -> std::sync::MutexGuard<'_, Option<String>> {
        self.letzte.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn erzwingen(&self, p: &Value) -> Result<bool, AbrufFehler> {
        nur_felder(&self.quelle, p, &["erzwingen"])?;
        match p.get("erzwingen") {
            None => Ok(false),
            Some(Value::Bool(b)) => Ok(*b),
            Some(_) => Err(parameterfehler(&self.quelle, p)),
        }
    }

    fn archiv_anfrage(&self, sha: &str) -> Seitenanfrage {
        Seitenanfrage {
            url: format!("{}/{}/tar.gz/{sha}", self.archiv, self.regelwerk.repo()),
            daten: json!({ "art": "archiv", "commit": sha }),
        }
    }
}

/// Commit-SHA aus der Antwort (40 Hex-Zeichen, Kleinbuchstaben).
fn sha_lesen(inhalt: &[u8]) -> Option<String> {
    let t = std::str::from_utf8(inhalt).ok()?.trim();
    (t.len() == 40 && t.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')))
        .then(|| t.to_owned())
}

impl Abrufer for RegelArchiv {
    fn quelle_id(&self) -> &str {
        &self.quelle
    }

    fn anbieter(&self) -> &str {
        &self.anbieter
    }

    fn standard_takt(&self) -> Duration {
        Duration::from_secs(24 * 3600)
    }

    fn seiten<'a>(
        &'a self,
        auftrag: &'a Auftrag,
    ) -> Zukunft<'a, Result<Vec<Seitenanfrage>, AbrufFehler>> {
        Box::pin(async move {
            let erzwingen = self.erzwingen(&auftrag.parametersatz)?;
            Ok(vec![Seitenanfrage {
                url: format!(
                    "{}/repos/{}/commits/{ZWEIG}",
                    self.api,
                    self.regelwerk.repo()
                ),
                daten: json!({ "art": "commit", "erzwingen": erzwingen }),
            }])
        })
    }

    fn seite_holen<'a>(
        &'a self,
        anfrage: &'a Seitenanfrage,
    ) -> Zukunft<'a, Result<Seite, AbrufFehler>> {
        Box::pin(async move {
            let mut kopf = HeaderMap::new();
            if anfrage.daten["art"] == "commit" {
                kopf.insert(
                    ACCEPT,
                    HeaderValue::from_static("application/vnd.github.sha"),
                );
                let inhalt = self
                    .http
                    .holen(&anfrage.url, kopf, false)
                    .await?
                    .unwrap_or_default();
                let sha = sha_lesen(&inhalt).ok_or_else(|| {
                    AbrufFehler::Zerlegen(format!(
                        "{}: keine Commit-SHA von {}",
                        self.quelle, anfrage.url
                    ))
                })?;
                let neu = self.letzte().as_deref() != Some(sha.as_str());
                let weitere = if neu || anfrage.daten["erzwingen"] == true {
                    vec![self.archiv_anfrage(&sha)]
                } else {
                    tracing::debug!(quelle = %self.quelle, %sha, "Regelarchiv unverändert");
                    Vec::new()
                };
                return Ok(Seite { inhalt, weitere });
            }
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
        let Some(sha) = lieferung
            .parametersatz
            .get("commit")
            .and_then(Value::as_str)
        else {
            // Die SHA-Abfrage selbst enthält keine Sätze.
            return Ok(Vec::new());
        };
        let saetze = mit_warnungen(&self.quelle, self.regelwerk.zerlegen(&lieferung.inhalt))?;
        *self.vorgemerkt.lock().unwrap_or_else(|e| e.into_inner()) = Some(sha.to_owned());
        Ok(saetze)
    }

    /// Erst jetzt sind die Regeln geschrieben: die SHA gilt als geladen.
    fn nach_ablage(&self) {
        let neu = self
            .vorgemerkt
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take();
        if let Some(sha) = neu {
            *self.letzte() = Some(sha);
        }
    }

    /// Das Archiv wird unter dem Parametersatz samt Commit abgelegt.
    fn parametersatz_der_seite(&self, auftrag: &Auftrag, anfrage: &Seitenanfrage) -> Value {
        let mut p = auftrag.parametersatz.clone();
        if let (Some(o), Some(c)) = (p.as_object_mut(), anfrage.daten.get("commit")) {
            o.insert("commit".into(), c.clone());
        }
        p
    }

    fn wiederholung(&self) -> Wiederholung {
        self.wiederholung
    }
}
