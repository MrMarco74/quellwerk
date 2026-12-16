//! CVE.org: Einzelabruf je CVE über die CVE-Services (`/api/cve/<CVE-ID>`).
//!
//! Parametersätze:
//! - `{"cve": "CVE-…"}` (auf Anforderung) oder `{"cves": [...]}` (Stapel).
//! - `{"art": "kev"}`: alle KEV-CVEs, die bei CVE.org noch fehlen oder deren
//!   Stand älter als `nachpruefen_tage` (Standard 7) ist. Die Liste liefert ein
//!   [`CveVorrat`] (im Dienst die Datenbank). Mit täglichem Takt folgt so jedem
//!   KEV-Abruf der Abruf neuer KEV-CVEs, bekannte werden wöchentlich nachgeprüft.
//!   Danach folgen CVEs, deren Stand nur aus dem Import stammt (Marke
//!   `quellwerk_import`): sofort fällig, aber höchstens `import_stapel`
//!   (Standard [`IMPORT_STAPEL`]) je Lauf; das Anbieterlimit drosselt zusätzlich.
//!
//! Seiten laufen parallel bis zum Anbieterlimit; jede Seite wird unter
//! `{"cve": …}` abgelegt. Eine unbekannte CVE (404) bricht den Stapel nicht ab:
//! sie liefert eine Marke `{"nicht_gefunden": …}` ohne Datensatz und wird dem
//! Vorrat gemeldet ([`CveVorrat::nicht_gefunden`]); der liefert sie dann erst
//! nach Rückoff wieder (im Dienst 1, 3, 7 Tage, danach wöchentlich).

use std::sync::Arc;
use std::time::Duration;

use reqwest::header::HeaderMap;
use serde_json::{Value, json};

use super::{datensaetze, parameterfehler};
use crate::http::Http;
use crate::{
    AbrufFehler, Abrufer, Auftrag, Datensatz, Lieferung, Seite, Seitenanfrage, Wiederholung,
    Zukunft,
};

pub const URL: &str = "https://cveawg.mitre.org/api/cve/";

/// Höchstens so viele Import-CVEs je `{"art": "kev"}`-Lauf (Parameter
/// `import_stapel`, 0 schaltet ab). Bei 5 Abrufen/s sind das etwa 60 s
/// Anbieterlimit je stündlichem Lauf; eine angeforderte CVE wartet also nicht
/// minutenlang hinter dem Stapel.
pub const IMPORT_STAPEL: u64 = 300;

/// Liefert die CVE-IDs für `{"art": "kev"}`.
pub trait CveVorrat: Send + Sync {
    /// KEV-CVEs ohne CVE.org-Stand oder mit Stand älter als `nachpruefen`.
    fn kev_faellig<'a>(
        &'a self,
        nachpruefen: Duration,
    ) -> Zukunft<'a, Result<Vec<String>, AbrufFehler>>;

    /// CVEs, deren CVE.org-Stand nur aus einem Import stammt (noch kein echter
    /// Abruf), höchstens `limit`. Standard: keine.
    fn import_faellig<'a>(&'a self, _limit: u64) -> Zukunft<'a, Result<Vec<String>, AbrufFehler>> {
        Box::pin(async { Ok(Vec::new()) })
    }

    /// CVE.org kannte die CVE nicht (404): merken, damit `kev_faellig` sie
    /// erst nach Rückoff wieder liefert. Standard: nichts merken.
    fn nicht_gefunden<'a>(&'a self, _cve: &'a str) -> Zukunft<'a, Result<(), AbrufFehler>> {
        Box::pin(async { Ok(()) })
    }
}

pub struct CveOrg {
    quelle: String,
    anbieter: String,
    basis: String,
    http: Http,
    vorrat: Option<Arc<dyn CveVorrat>>,
    wiederholung: Wiederholung,
}

impl std::fmt::Debug for CveOrg {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CveOrg")
            .field("quelle", &self.quelle)
            .field("anbieter", &self.anbieter)
            .field("basis", &self.basis)
            .field("vorrat", &self.vorrat.is_some())
            .finish_non_exhaustive()
    }
}

impl CveOrg {
    /// `basis` endet auf `/`; angehängt wird die CVE-ID.
    pub fn neu(quelle: &str, anbieter: &str, basis: &str, http: Http) -> Self {
        let mut basis = basis.to_owned();
        if !basis.ends_with('/') {
            basis.push('/');
        }
        Self {
            quelle: quelle.to_owned(),
            anbieter: anbieter.to_owned(),
            basis,
            http,
            vorrat: None,
            wiederholung: Wiederholung::STANDARD,
        }
    }

    /// Quelle der CVE-Liste für `{"art": "kev"}`.
    pub fn mit_vorrat(mut self, vorrat: Arc<dyn CveVorrat>) -> Self {
        self.vorrat = Some(vorrat);
        self
    }

    fn anfragen(&self, cves: Vec<String>) -> Vec<Seitenanfrage> {
        cves.into_iter()
            .map(|c| Seitenanfrage {
                url: format!("{}{c}", self.basis),
                daten: json!({ "cve": c }),
            })
            .collect()
    }

    pub fn mit_wiederholung(mut self, w: Wiederholung) -> Self {
        self.wiederholung = w;
        self
    }
}

/// CVE-IDs eines Parametersatzes (`cve` oder `cves`), ungültige verworfen.
pub fn cves(parametersatz: &Value) -> Vec<String> {
    let mut alle: Vec<&str> = Vec::new();
    if let Some(c) = parametersatz.get("cve").and_then(Value::as_str) {
        alle.push(c);
    }
    if let Some(liste) = parametersatz.get("cves").and_then(Value::as_array) {
        alle.extend(liste.iter().filter_map(Value::as_str));
    }
    let mut gueltig = Vec::new();
    for c in alle {
        if parser::cve_id_gueltig(c) {
            if !gueltig.iter().any(|g| g == c) {
                gueltig.push(c.to_owned());
            }
        } else {
            tracing::warn!(cve = c, "ungültige CVE-ID im Parametersatz verworfen");
        }
    }
    gueltig
}

impl Abrufer for CveOrg {
    fn quelle_id(&self) -> &str {
        &self.quelle
    }

    fn anbieter(&self) -> &str {
        &self.anbieter
    }

    fn seiten<'a>(
        &'a self,
        auftrag: &'a Auftrag,
    ) -> Zukunft<'a, Result<Vec<Seitenanfrage>, AbrufFehler>> {
        Box::pin(async move {
            let p = &auftrag.parametersatz;
            match p.get("art").and_then(Value::as_str) {
                Some("kev") => {
                    let vorrat = self.vorrat.as_ref().ok_or_else(|| {
                        AbrufFehler::Parametersatz(format!(
                            "{}: art=kev ohne CVE-Vorrat",
                            self.quelle
                        ))
                    })?;
                    let tage = p
                        .get("nachpruefen_tage")
                        .and_then(Value::as_u64)
                        .unwrap_or(7);
                    let stapel = p
                        .get("import_stapel")
                        .and_then(Value::as_u64)
                        .unwrap_or(IMPORT_STAPEL);
                    let kev = vorrat
                        .kev_faellig(Duration::from_secs(tage.saturating_mul(86400)))
                        .await?;
                    let anzahl_kev = kev.len();
                    // Importsätze nach den KEV-CVEs, je Lauf begrenzt.
                    let mut liste = kev;
                    if stapel > 0 {
                        liste.extend(vorrat.import_faellig(stapel).await?);
                    }
                    let liste = cves(&json!({ "cves": liste }));
                    tracing::info!(
                        quelle = %self.quelle,
                        kev = anzahl_kev,
                        cves = liste.len(),
                        "KEV- und Import-CVEs fällig"
                    );
                    Ok(self.anfragen(liste))
                }
                Some(_) => Err(parameterfehler(&self.quelle, p)),
                None if p.get("cve").is_some() || p.get("cves").is_some() => {
                    Ok(self.anfragen(cves(p)))
                }
                None => Err(parameterfehler(&self.quelle, p)),
            }
        })
    }

    fn seite_holen<'a>(
        &'a self,
        anfrage: &'a Seitenanfrage,
    ) -> Zukunft<'a, Result<Seite, AbrufFehler>> {
        Box::pin(async move {
            let inhalt = match self
                .http
                .holen(&anfrage.url, HeaderMap::new(), true)
                .await?
            {
                Some(i) => i,
                None => {
                    tracing::info!(url = %anfrage.url, "CVE bei CVE.org nicht gefunden");
                    if let (Some(v), Some(cve)) = (&self.vorrat, anfrage.daten["cve"].as_str())
                        && let Err(e) = v.nicht_gefunden(cve).await
                    {
                        // Merken ist Zusatz: der Abruf selbst gilt trotzdem.
                        tracing::warn!(cve, fehler = %e, "unbekannte CVE nicht gemerkt");
                    }
                    serde_json::to_vec(&json!({ "nicht_gefunden": anfrage.daten["cve"] }))
                        .unwrap_or_default()
                }
            };
            Ok(Seite {
                inhalt,
                weitere: Vec::new(),
            })
        })
    }

    fn zerlegen(&self, lieferung: &Lieferung) -> Result<Vec<Datensatz>, AbrufFehler> {
        if let Ok(v) = serde_json::from_slice::<Value>(&lieferung.inhalt)
            && v.get("nicht_gefunden").is_some()
            && v.as_object().is_some_and(|o| o.len() == 1)
        {
            return Ok(Vec::new());
        }
        datensaetze(parser::cve_org::zerlegen(&lieferung.inhalt))
    }

    fn wiederholung(&self) -> Wiederholung {
        self.wiederholung
    }

    fn parametersatz_der_seite(&self, auftrag: &Auftrag, anfrage: &Seitenanfrage) -> Value {
        match anfrage.daten.get("cve") {
            Some(c) => json!({ "cve": c }),
            None => auftrag.parametersatz.clone(),
        }
    }
}
