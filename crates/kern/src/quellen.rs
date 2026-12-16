//! Zusammenbau der echten Abrufer aus der Konfiguration.
//!
//! Bekannte Quellkennungen: `cisa_kev`, `vulncheck_kev`, `cve_org`, `nvd`,
//! `ransomware_live`, `ransomlook`, `konbriefing`, `sec_8k`,
//! `cloudflare_radar`, `news_searxng`. Der Anbieter kommt aus der
//! Konfiguration (so prüft `planeintraege` nichts Doppeltes), ebenso eine
//! abweichende Basisadresse (`url`) und der User-Agent (`user_agent`, SEC).
//! Geheimnisse kommen nie aus der Konfigurationsdatei. Quelle ist zuerst die
//! Datenbank (verschlüsselt, Eingabe über die Web-Oberfläche von
//! `quellwerk-admin`, Hauptschlüssel `QUELLWERK_ZUGANGSSCHLUESSEL`), sonst die
//! Umgebung; der Wert aus der Datenbank hat Vorrang. Der Dienst liest beim
//! Start, Änderungen wirken erst nach einem Neustart.
//!
//! - `vulncheck_kev` / `QUELLWERK_VULNCHECK_TOKEN`: fehlt es, wird VulnCheck
//!   nicht eingeplant.
//! - `nvd` / `QUELLWERK_NVD_API_KEY`: fehlt er, läuft NVD mit dem Limit ohne
//!   Schlüssel (5 Anfragen je 30 s, eine gleichzeitig), egal was konfiguriert ist.
//! - `cloudflare_radar` / `QUELLWERK_CLOUDFLARE_TOKEN`: fehlt es, wird
//!   Cloudflare Radar nicht eingeplant.
//!
//! SearXNG ohne `url` (Instanz noch offen) wird nicht eingeplant.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use abrufer::http::{Geheimnis, Http, HttpFehler, HttpKonfig};
use abrufer::quellen::{
    CisaKev, CloudflareRadar, CveOrg, CveVorrat, KonBriefing, Nvd, RansomLook, RansomwareLive,
    Searxng, SecEdgar, VulnCheck, cisa_kev, cloudflare_radar, cve_org, konbriefing, leakseiten,
    nvd, sec_edgar, vulncheck,
};
use abrufer::{AbrufFehler, Abrufer, IntakeBuch, Uhr, Zukunft};
use speicher::{Klartext, Speicher, UMGEBUNG_ZUGANGSSCHLUESSEL, Zugangsschluessel};

use crate::konfig::{Anbieter, Konfig};

pub use speicher::{UMGEBUNG_CLOUDFLARE, UMGEBUNG_NVD, UMGEBUNG_VULNCHECK};

/// NVD ohne API-Schlüssel: 5 Anfragen je 30 s.
pub const NVD_OHNE_SCHLUESSEL: Anbieter = Anbieter {
    anfragen: 5,
    fenster_s: 30,
    parallel: 1,
};

/// Geheimnisse der Quellen.
#[derive(Debug, Default, Clone)]
pub struct Geheimnisse {
    pub vulncheck: Option<Geheimnis>,
    pub nvd: Option<Geheimnis>,
    pub cloudflare: Option<Geheimnis>,
}

impl Geheimnisse {
    pub fn aus_umgebung() -> Self {
        Self {
            vulncheck: Geheimnis::aus_umgebung(UMGEBUNG_VULNCHECK),
            nvd: Geheimnis::aus_umgebung(UMGEBUNG_NVD),
            cloudflare: Geheimnis::aus_umgebung(UMGEBUNG_CLOUDFLARE),
        }
    }

    /// Datenbank vor Umgebung: ein Wert aus `db` (Quellkennung → Klartext) hat
    /// Vorrang, sonst fragt `umgebung` den Namen der Umgebungsvariable ab.
    pub fn zusammenfuehren(
        db: &HashMap<String, Klartext>,
        umgebung: impl Fn(&str) -> Option<Geheimnis>,
    ) -> Self {
        let waehlen = |quelle: &str, variable: &str| {
            db.get(quelle)
                .and_then(|k| Geheimnis::neu(k.offenlegen()))
                .or_else(|| umgebung(variable))
        };
        Self {
            vulncheck: waehlen("vulncheck_kev", UMGEBUNG_VULNCHECK),
            nvd: waehlen("nvd", UMGEBUNG_NVD),
            cloudflare: waehlen("cloudflare_radar", UMGEBUNG_CLOUDFLARE),
        }
    }

    /// Beim Start: Zugänge aus der Datenbank (soweit entschlüsselbar), sonst
    /// Umgebung. Fehler werden geloggt (ohne Werte), der Dienst startet immer;
    /// eine nicht lesbare Quelle gilt als nicht gesetzt.
    pub async fn laden(speicher: &Speicher) -> Self {
        let schluessel = match Zugangsschluessel::aus_umgebung() {
            Ok(s) => s,
            Err(e) => {
                tracing::error!(fehler = %e, "Zugangsschlüssel unbrauchbar, Zugänge aus der Datenbank werden nicht gelesen");
                None
            }
        };
        let mut db = HashMap::new();
        match &schluessel {
            Some(s) => match speicher.zugang_laden_alle(s).await {
                Ok(e) => {
                    for f in &e.fehler {
                        tracing::error!(fehler = %f, "Zugang nicht entschlüsselbar, wird wie nicht gesetzt behandelt");
                    }
                    db = e.klartexte;
                }
                Err(e) => tracing::error!(fehler = %e, "Zugänge nicht lesbar, nur Umgebung"),
            },
            None => match speicher.zugang_status().await {
                Ok(z) if !z.is_empty() => tracing::warn!(
                    anzahl = z.len(),
                    "Zugänge in der Datenbank, aber {UMGEBUNG_ZUGANGSSCHLUESSEL} fehlt; nur Umgebung"
                ),
                Ok(_) => {}
                Err(e) => tracing::error!(fehler = %e, "Zugänge nicht lesbar, nur Umgebung"),
            },
        }
        let g = Self::zusammenfuehren(&db, Geheimnis::aus_umgebung);
        let aus_db = |q: &str| db.contains_key(q);
        tracing::info!(
            vulncheck = g.vulncheck.is_some(),
            nvd = g.nvd.is_some(),
            cloudflare = g.cloudflare.is_some(),
            vulncheck_aus_db = aus_db("vulncheck_kev"),
            nvd_aus_db = aus_db("nvd"),
            cloudflare_aus_db = aus_db("cloudflare_radar"),
            "Zugänge der Quellen geladen"
        );
        g
    }
}

/// CVE-Vorrat aus der Datenbank: KEV-CVEs (Quelle `kev`), die bei CVE.org
/// (Quelle `ziel`) fehlen oder zu alt sind, dazu CVEs mit reinem Importstand. Unbekannte CVEs (404) merkt er sich
/// und gibt sie erst nach Rückoff wieder heraus (1, 3, 7 Tage, dann wöchentlich).
pub struct DbVorrat {
    pub speicher: Speicher,
    pub uhr: Arc<dyn Uhr>,
    pub kev: String,
    pub ziel: String,
}

impl CveVorrat for DbVorrat {
    fn kev_faellig<'a>(
        &'a self,
        nachpruefen: Duration,
    ) -> Zukunft<'a, Result<Vec<String>, AbrufFehler>> {
        Box::pin(async move {
            let jetzt = self.uhr.jetzt();
            let fehler = |e: speicher::Fehler| AbrufFehler::Abruf {
                url: "datenbank".into(),
                grund: format!("KEV-CVEs lesen: {e}"),
            };
            self.speicher
                .fehlt_bereinigen(&self.ziel)
                .await
                .map_err(&fehler)?;
            self.speicher
                .schluessel_faellig(&self.kev, &self.ziel, jetzt - nachpruefen, jetzt)
                .await
                .map_err(&fehler)
        })
    }

    fn import_faellig<'a>(&'a self, limit: u64) -> Zukunft<'a, Result<Vec<String>, AbrufFehler>> {
        Box::pin(async move {
            let limit = i64::try_from(limit).unwrap_or(i64::MAX);
            self.speicher
                .import_faellig(&self.ziel, self.uhr.jetzt(), limit)
                .await
                .map_err(|e| AbrufFehler::Abruf {
                    url: "datenbank".into(),
                    grund: format!("Import-CVEs lesen: {e}"),
                })
        })
    }

    fn nicht_gefunden<'a>(&'a self, cve: &'a str) -> Zukunft<'a, Result<(), AbrufFehler>> {
        Box::pin(async move {
            let (anzahl, naechster) = self
                .speicher
                .fehlt_melden(&self.ziel, cve, self.uhr.jetzt())
                .await
                .map_err(|e| AbrufFehler::Abruf {
                    url: "datenbank".into(),
                    grund: format!("unbekannte CVE merken: {e}"),
                })?;
            tracing::info!(quelle = %self.ziel, cve, anzahl, naechster = %naechster, "unbekannte CVE gemerkt");
            Ok(())
        })
    }
}

/// Verbindungen der Abrufer zum Bestand (im Dienst die Datenbank).
#[derive(Default, Clone)]
pub struct Bezuege {
    /// Bedient CVE.org `{"art": "kev"}` und merkt sich unbekannte CVEs.
    pub vorrat: Option<Arc<dyn CveVorrat>>,
    /// Letzter Erfolg je Parametersatz (NVD-Änderungsabfrage, SEC-Zeitraum).
    pub buch: Option<Arc<dyn IntakeBuch>>,
}

/// Baut die Abrufer aller bekannten, konfigurierten Quellen. Ohne NVD-Schlüssel
/// wird das Limit des NVD-Anbieters in `konfig` herabgesetzt; deshalb vor
/// `konfig.limits()` aufrufen.
pub fn abrufer_bauen(
    konfig: &mut Konfig,
    geheimnisse: Geheimnisse,
    uhr: Arc<dyn Uhr>,
    bezuege: Bezuege,
) -> Result<Vec<Arc<dyn Abrufer>>, HttpFehler> {
    let http = Http::neu(&HttpKonfig::default())?;
    let mut abrufer: Vec<Arc<dyn Abrufer>> = Vec::new();
    let mut nvd_anbieter = None;
    for (id, q) in &konfig.quelle {
        let anbieter = q.anbieter.as_str();
        let url = |standard: &'static str| q.url.clone().unwrap_or_else(|| standard.to_owned());
        match id.as_str() {
            "cisa_kev" => abrufer.push(Arc::new(CisaKev::neu(
                id,
                anbieter,
                &url(cisa_kev::URL),
                http.clone(),
            ))),
            "vulncheck_kev" => match &geheimnisse.vulncheck {
                Some(token) => abrufer.push(Arc::new(VulnCheck::neu(
                    id,
                    anbieter,
                    &url(vulncheck::URL),
                    token.clone(),
                    http.clone(),
                ))),
                None => tracing::warn!(
                    quelle = %id,
                    umgebung = UMGEBUNG_VULNCHECK,
                    "kein VulnCheck-Token, Quelle nicht eingeplant"
                ),
            },
            "cve_org" => {
                let mut a = CveOrg::neu(id, anbieter, &url(cve_org::URL), http.clone());
                if let Some(v) = &bezuege.vorrat {
                    a = a.mit_vorrat(Arc::clone(v));
                }
                abrufer.push(Arc::new(a));
            }
            "nvd" => {
                if geheimnisse.nvd.is_none() {
                    nvd_anbieter = Some(q.anbieter.clone());
                }
                let mut a = Nvd::neu(
                    id,
                    anbieter,
                    &url(nvd::URL),
                    geheimnisse.nvd.clone(),
                    Arc::clone(&uhr),
                    http.clone(),
                );
                if let Some(b) = &bezuege.buch {
                    a = a.mit_buch(Arc::clone(b));
                }
                abrufer.push(Arc::new(a));
            }
            "ransomware_live" => abrufer.push(Arc::new(RansomwareLive::neu(
                id,
                anbieter,
                &url(leakseiten::URL_RANSOMWARE_LIVE),
                http.clone(),
            ))),
            "ransomlook" => abrufer.push(Arc::new(RansomLook::neu(
                id,
                anbieter,
                &url(leakseiten::URL_RANSOMLOOK),
                http.clone(),
            ))),
            "konbriefing" => abrufer.push(Arc::new(KonBriefing::neu(
                id,
                anbieter,
                &url(konbriefing::URL),
                http.clone(),
            ))),
            "sec_8k" => {
                let mut a = SecEdgar::neu(
                    id,
                    anbieter,
                    &url(sec_edgar::URL),
                    Arc::clone(&uhr),
                    http.clone(),
                );
                match &q.user_agent {
                    // `Konfig::pruefen` lässt nur gültige Werte durch.
                    Some(ua) => match a.mit_user_agent(ua) {
                        Ok(mit) => a = mit,
                        Err(e) => {
                            tracing::warn!(quelle = %id, fehler = %e, "Quelle nicht eingeplant");
                            continue;
                        }
                    },
                    None => tracing::warn!(
                        quelle = %id,
                        "kein user_agent mit Kontaktangabe (SEC-Vorgabe), Standard ohne Kontakt"
                    ),
                }
                if let Some(b) = &bezuege.buch {
                    a = a.mit_buch(Arc::clone(b));
                }
                abrufer.push(Arc::new(a));
            }
            "cloudflare_radar" => match &geheimnisse.cloudflare {
                Some(token) => abrufer.push(Arc::new(CloudflareRadar::neu(
                    id,
                    anbieter,
                    &url(cloudflare_radar::URL),
                    token.clone(),
                    Arc::clone(&uhr),
                    http.clone(),
                ))),
                None => tracing::warn!(
                    quelle = %id,
                    umgebung = UMGEBUNG_CLOUDFLARE,
                    "kein Cloudflare-Token, Quelle nicht eingeplant"
                ),
            },
            "news_searxng" => match &q.url {
                Some(u) => abrufer.push(Arc::new(Searxng::neu(id, anbieter, u, http.clone()))),
                None => tracing::warn!(
                    quelle = %id,
                    "keine SearXNG-Instanz (url), Quelle nicht eingeplant"
                ),
            },
            _ => {}
        }
    }
    if let Some(name) = nvd_anbieter
        && let Some(a) = konfig.anbieter.get_mut(&name)
    {
        let gedrosselt = Anbieter {
            anfragen: a.anfragen.min(NVD_OHNE_SCHLUESSEL.anfragen),
            fenster_s: a.fenster_s.max(NVD_OHNE_SCHLUESSEL.fenster_s),
            parallel: a.parallel.min(NVD_OHNE_SCHLUESSEL.parallel),
        };
        tracing::warn!(
            anbieter = %name,
            umgebung = UMGEBUNG_NVD,
            anfragen = gedrosselt.anfragen,
            fenster_s = gedrosselt.fenster_s,
            "kein NVD-API-Schlüssel, Limit ohne Schlüssel"
        );
        *a = gedrosselt;
    }
    Ok(abrufer)
}

#[cfg(test)]
mod tests {
    use super::*;
    use abrufer::Systemuhr;

    fn db(paare: &[(&str, &str)]) -> HashMap<String, Klartext> {
        paare
            .iter()
            .map(|(q, w)| ((*q).to_owned(), Klartext::neu(w).unwrap()))
            .collect()
    }

    /// Umgebung als Funktion, damit kein Test die echte Umgebung anfasst.
    fn umgebung(
        paare: &'static [(&'static str, &'static str)],
    ) -> impl Fn(&str) -> Option<Geheimnis> {
        move |name| {
            paare
                .iter()
                .find(|(n, _)| *n == name)
                .and_then(|(_, w)| Geheimnis::neu(*w))
        }
    }

    #[test]
    fn datenbank_hat_vorrang_vor_umgebung() {
        let g = Geheimnisse::zusammenfuehren(
            &db(&[("nvd", "db-nvd"), ("vulncheck_kev", "db-vc")]),
            umgebung(&[
                (UMGEBUNG_NVD, "env-nvd"),
                (UMGEBUNG_VULNCHECK, "env-vc"),
                (UMGEBUNG_CLOUDFLARE, "env-cf"),
            ]),
        );
        assert_eq!(g.nvd, Geheimnis::neu("db-nvd"));
        assert_eq!(g.vulncheck, Geheimnis::neu("db-vc"));
        // Cloudflare nicht in der Datenbank: Rückfall auf die Umgebung.
        assert_eq!(g.cloudflare, Geheimnis::neu("env-cf"));
    }

    #[test]
    fn rueckfall_auf_umgebung_und_leer() {
        let g =
            Geheimnisse::zusammenfuehren(&HashMap::new(), umgebung(&[(UMGEBUNG_NVD, "env-nvd")]));
        assert_eq!(g.nvd, Geheimnis::neu("env-nvd"));
        assert!(g.vulncheck.is_none() && g.cloudflare.is_none());
        let leer = Geheimnisse::zusammenfuehren(&HashMap::new(), umgebung(&[]));
        assert!(leer.nvd.is_none() && leer.vulncheck.is_none() && leer.cloudflare.is_none());
    }

    #[test]
    fn unbekannte_kennung_in_datenbank_wirkt_nicht() {
        let g = Geheimnisse::zusammenfuehren(&db(&[("cisa_kev", "x")]), umgebung(&[]));
        assert!(g.nvd.is_none() && g.vulncheck.is_none() && g.cloudflare.is_none());
    }

    #[test]
    fn kennungen_passen_zu_den_zugaengen_der_oberflaeche() {
        // Die Oberfläche schreibt unter diesen Kennungen; der Dienst liest sie.
        let alle = db(&[
            ("nvd", "a"),
            ("vulncheck_kev", "b"),
            ("cloudflare_radar", "c"),
        ]);
        let g = Geheimnisse::zusammenfuehren(&alle, umgebung(&[]));
        assert!(g.nvd.is_some() && g.vulncheck.is_some() && g.cloudflare.is_some());
        for d in speicher::ZUGAENGE {
            assert!(alle.contains_key(d.quelle), "{}", d.quelle);
        }
    }

    const BEISPIEL: &str = include_str!("../../../deploy/quellwerk.toml");

    /// Beispielkonfiguration ohne die Betreiber-URL der SearXNG-Instanz: die
    /// Tests prüfen den Fall "keine Instanz" (und setzen sie selbst).
    fn beispiel() -> String {
        let mut ab = false;
        BEISPIEL
            .lines()
            .filter(|z| {
                if z.starts_with('[') {
                    ab = z.trim() == "[quelle.news_searxng]";
                }
                !(ab && z.starts_with("url = "))
            })
            .collect::<Vec<_>>()
            .join("\n")
    }

    const OHNE_GEHEIMNISSE: [&str; 7] = [
        "cisa_kev",
        "cve_org",
        "konbriefing",
        "nvd",
        "ransomlook",
        "ransomware_live",
        "sec_8k",
    ];

    fn ids(a: &[Arc<dyn Abrufer>]) -> Vec<&str> {
        a.iter().map(|a| a.quelle_id()).collect()
    }

    #[test]
    fn ohne_geheimnisse_kein_vulncheck_und_nvd_gedrosselt() {
        let mut k = Konfig::aus_text(&beispiel()).unwrap();
        let a = abrufer_bauen(
            &mut k,
            Geheimnisse::default(),
            Arc::new(Systemuhr),
            Bezuege::default(),
        )
        .unwrap();
        // Ohne Token kein VulnCheck und kein Cloudflare, ohne url kein SearXNG.
        assert_eq!(ids(&a), OHNE_GEHEIMNISSE);
        let nist = &k.anbieter["nist"];
        assert_eq!((nist.anfragen, nist.fenster_s, nist.parallel), (5, 30, 1));
        // Alle eingebauten Quellen passen zu ihrer Konfiguration: KEV 1, CVE.org
        // 1, NVD 2, ransomware.live 1, RansomLook 1, KonBriefing 1, SEC 6.
        assert_eq!(k.planeintraege(&a).unwrap().len(), 13);
    }

    #[test]
    fn mit_geheimnissen_alle_ausser_searxng_und_volles_limit() {
        let mut k = Konfig::aus_text(&beispiel()).unwrap();
        let g = Geheimnisse {
            vulncheck: Geheimnis::neu("vc"),
            nvd: Geheimnis::neu("nvd"),
            cloudflare: Geheimnis::neu("cf"),
        };
        let a = abrufer_bauen(&mut k, g, Arc::new(Systemuhr), Bezuege::default()).unwrap();
        assert_eq!(
            ids(&a),
            [
                "cisa_kev",
                "cloudflare_radar",
                "cve_org",
                "konbriefing",
                "nvd",
                "ransomlook",
                "ransomware_live",
                "sec_8k",
                "vulncheck_kev"
            ]
        );
        assert_eq!(k.anbieter["nist"].anfragen, 50);
        // Cloudflare mit 8 festen Abfragen dazu.
        assert_eq!(k.planeintraege(&a).unwrap().len(), 22);
    }

    #[test]
    fn searxng_nur_mit_instanz() {
        let text = beispiel().replace(
            "[quelle.news_searxng]",
            "[quelle.news_searxng]\nurl = \"https://suche.example\"",
        );
        let mut k = Konfig::aus_text(&text).unwrap();
        let a = abrufer_bauen(
            &mut k,
            Geheimnisse::default(),
            Arc::new(Systemuhr),
            Bezuege::default(),
        )
        .unwrap();
        assert!(ids(&a).contains(&"news_searxng"));
        // Die drei Beispiel-Suchbegriffe kommen zu den 13 Einträgen dazu.
        assert_eq!(k.planeintraege(&a).unwrap().len(), 16);
    }

    #[test]
    fn geheimnisse_nicht_in_debug() {
        let g = Geheimnisse {
            vulncheck: Geheimnis::neu("vc-geheim"),
            nvd: Geheimnis::neu("nvd-geheim"),
            cloudflare: Geheimnis::neu("cf-geheim"),
        };
        let text = format!("{g:?}");
        assert!(!text.contains("vc-geheim") && !text.contains("nvd-geheim"));
        assert!(!text.contains("cf-geheim"));
    }
}
