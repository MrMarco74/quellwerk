//! Zusammenbau der echten Abrufer aus der Konfiguration.
//!
//! Bekannte Quellkennungen: `cisa_kev`, `vulncheck_kev`, `cve_org`, `nvd`,
//! `nvd_cpe`, `epss`, `euvd`, `euvd_exploited`, `euvd_kev`, `hibp_breaches`,
//! `ezb_betrug`,
//! `ransomware_live`, `ransomlook`, `konbriefing`, `sec_8k`,
//! `cloudflare_radar`, `news_searxng`, `msrc`, `debian_tracker`, `alpine_secdb`,
//! `rhel_csaf`, `rhel_vex`, `osv`, `ghsa`, `ubuntu_usn`, `cisco_psirt`,
//! `broadcom_vmsa`, `exploitdb`, `metasploit`, `poc_github`, `nuclei_templates`,
//! `threatfox`, `urlhaus`, `malwarebazaar`, `feodo`, `ssvc_certcc`, `cwe`,
//! `mitre_attack`, `fortinet_psirt`, `oracle_cpu`, `ivanti_advisory`,
//! `vulnrichment`, `p0_itw`, `ai_threat_watch`, `endoflife`, `repology`, `rss`,
//! `cisa_ics_csaf`, `otx`, `greynoise`, `shadowserver`,
//! `csaf_aggregator`, `bsi_wid`, `signature_base`,
//! `sigmahq`, `advisory_seite` (nur auf Anforderung, siehe
//! `abrufer::quellen::advisory_seite`; Grenzen aus `erlaubte_ports`,
//! `max_antwort_bytes`, `abruf_zeitlimit_s`, `hoechstalter_s`).
//!
//! Jede ganz gelesene Antwort ist begrenzt ([`standard_grenze`], je Quelle
//! über `max_antwort_bytes` überschreibbar): Quellen mit großen Gesamtdateien
//! (abuse.ch-Volldumps, Archive, große JSON-Kataloge) haben eine eigene,
//! großzügige Grenze, alle anderen [`abrufer::http::STANDARD_MAX_BYTES`].
//! Der Anbieter kommt aus der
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
//!   Derselbe Schlüssel gilt für `nvd_cpe` (gleicher Anbieter, gleiches Limit).
//! - `cloudflare_radar` / `QUELLWERK_CLOUDFLARE_TOKEN`: fehlt es, wird
//!   Cloudflare Radar nicht eingeplant.
//! - `ghsa` / `QUELLWERK_GITHUB_TOKEN` (optional): fehlt es, läuft GitHub mit
//!   dem Limit ohne Token (50 Anfragen je Stunde, eine gleichzeitig; GitHub
//!   erlaubt 60), egal was konfiguriert ist.
//! - `abusech` / `QUELLWERK_ABUSECH_AUTH_KEY`: ein Auth-Key für `threatfox`,
//!   `urlhaus` und `malwarebazaar`; fehlt er, werden die drei nicht
//!   eingeplant. `feodo` braucht keinen.
//! - `otx` / `QUELLWERK_OTX_API_KEY`: fehlt er, wird OTX nicht eingeplant.
//! - `greynoise` / `QUELLWERK_GREYNOISE_API_KEY`: fehlt er, wird GreyNoise
//!   nicht eingerichtet (die Quelle läuft ohnehin nur auf Anforderung).
//! - `shadowserver` / `QUELLWERK_SHADOWSERVER_ZUGANG` (`<schlüssel>:<secret>`):
//!   fehlt er oder hat er kein gültiges Format, wird Shadowserver nicht
//!   eingeplant.
//!
//! SearXNG ohne `url` (Instanz noch offen) wird nicht eingeplant, `rss` mit
//! fehlerhafter Feedliste (Parametersätze) ebenfalls nicht.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use abrufer::http::{Geheimnis, Http, HttpFehler, HttpKonfig, STANDARD_MAX_BYTES};
use abrufer::quellen::{
    AbuseCh, AdvisoryKonfig, AdvisorySeite, AiThreatWatch, Alpine, BroadcomVmsa, CisaCsaf, CisaKev,
    CiscoPsirt, CloudflareRadar, Csaf, CveOrg, CveVorrat, Cwe, Debian, EndOfLife, Epss, Euvd,
    EuvdAusgenutzt, Feodo, FortinetPsirt, Gesamtdatei, Ghsa, Greynoise, IvantiAdvisory,
    KonBriefing, MitreAttack, Msrc, Nvd, NvdCpe, OracleCpu, Osv, Otx, P0Itw, RansomLook,
    RansomwareLive, RedHatCsaf, RegelArchiv, Regelwerk, Repology, Rss, Searxng, SecEdgar,
    Shadowserver, SsvcCertcc, UbuntuUsn, VulnCheck, Vulnrichment, abusech, ai_threat_watch, alpine,
    broadcom_vmsa, cisa_csaf, cisa_kev, cisco_psirt, cloudflare_radar, csaf, cve_org, cwe, debian,
    endoflife, epss, euvd, fortinet_psirt, gesamtdatei, ghsa, greynoise, ivanti_advisory,
    konbriefing, leakseiten, mitre_attack, msrc, nvd, nvd_cpe, oracle_cpu, osv, otx, p0_itw,
    redhat_csaf, regelarchiv, repology, rss, sec_edgar, shadowserver, ssvc_certcc, ubuntu_usn,
    vulncheck, vulnrichment,
};
use abrufer::zielpruefung::Zielregeln;
use abrufer::{AbrufFehler, Abrufer, IntakeBuch, Uhr, Wiederholung, Zukunft};
use speicher::{Klartext, Speicher, UMGEBUNG_ZUGANGSSCHLUESSEL, Zugangsschluessel};

use crate::konfig::{Anbieter, Konfig};

pub use speicher::{
    UMGEBUNG_ABUSECH, UMGEBUNG_CLOUDFLARE, UMGEBUNG_GITHUB, UMGEBUNG_GREYNOISE, UMGEBUNG_NVD,
    UMGEBUNG_OTX, UMGEBUNG_SHADOWSERVER, UMGEBUNG_VULNCHECK,
};

/// NVD ohne API-Schlüssel: 5 Anfragen je 30 s.
pub const NVD_OHNE_SCHLUESSEL: Anbieter = Anbieter {
    anfragen: 5,
    fenster_s: 30,
    parallel: 1,
};

/// GitHub ohne Token: 50 Anfragen je Stunde (GitHub erlaubt 60 je Stunde und
/// Adresse; der Rest bleibt für Wiederholungen).
pub const GITHUB_OHNE_TOKEN: Anbieter = Anbieter {
    anfragen: 50,
    fenster_s: 3600,
    parallel: 1,
};

/// Geheimnisse der Quellen.
#[derive(Debug, Default, Clone)]
pub struct Geheimnisse {
    pub vulncheck: Option<Geheimnis>,
    pub nvd: Option<Geheimnis>,
    pub cloudflare: Option<Geheimnis>,
    pub github: Option<Geheimnis>,
    /// abuse.ch Auth-Key (ThreatFox, URLhaus, MalwareBazaar).
    pub abusech: Option<Geheimnis>,
    pub otx: Option<Geheimnis>,
    pub greynoise: Option<Geheimnis>,
    /// `<schlüssel>:<secret>` in einem Wert.
    pub shadowserver: Option<Geheimnis>,
}

impl Geheimnisse {
    pub fn aus_umgebung() -> Self {
        Self {
            vulncheck: Geheimnis::aus_umgebung(UMGEBUNG_VULNCHECK),
            nvd: Geheimnis::aus_umgebung(UMGEBUNG_NVD),
            cloudflare: Geheimnis::aus_umgebung(UMGEBUNG_CLOUDFLARE),
            github: Geheimnis::aus_umgebung(UMGEBUNG_GITHUB),
            abusech: Geheimnis::aus_umgebung(UMGEBUNG_ABUSECH),
            otx: Geheimnis::aus_umgebung(UMGEBUNG_OTX),
            greynoise: Geheimnis::aus_umgebung(UMGEBUNG_GREYNOISE),
            shadowserver: Geheimnis::aus_umgebung(UMGEBUNG_SHADOWSERVER),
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
            github: waehlen("ghsa", UMGEBUNG_GITHUB),
            abusech: waehlen("abusech", UMGEBUNG_ABUSECH),
            otx: waehlen("otx", UMGEBUNG_OTX),
            greynoise: waehlen("greynoise", UMGEBUNG_GREYNOISE),
            shadowserver: waehlen("shadowserver", UMGEBUNG_SHADOWSERVER),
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
            github = g.github.is_some(),
            abusech = g.abusech.is_some(),
            otx = g.otx.is_some(),
            greynoise = g.greynoise.is_some(),
            shadowserver = g.shadowserver.is_some(),
            vulncheck_aus_db = aus_db("vulncheck_kev"),
            nvd_aus_db = aus_db("nvd"),
            cloudflare_aus_db = aus_db("cloudflare_radar"),
            github_aus_db = aus_db("ghsa"),
            abusech_aus_db = aus_db("abusech"),
            otx_aus_db = aus_db("otx"),
            greynoise_aus_db = aus_db("greynoise"),
            shadowserver_aus_db = aus_db("shadowserver"),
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

/// Wiederholungen für den CSAF-Aggregator: Hersteller-Server (etwa Siemens
/// hinter einer Ratenbremse) antworten bei Erstbeständen mit 429, womöglich ohne
/// `Retry-After`, und geben erst nach Minuten wieder frei. Der ganze Anbieter
/// pausiert dabei (siehe `Anbieterlimit::pausieren`); 30 s, 60 s, 120 s,
/// 240 s, 300 s, zusammen gut 12 Minuten.
pub const CSAF_DROSSEL: Wiederholung = Wiederholung {
    versuche: 5,
    basis: std::time::Duration::from_secs(30),
    hoechstens: std::time::Duration::from_secs(300),
};

/// Standardgrenze einer ganz gelesenen Antwort je Quelle in Bytes. Die
/// Werte liegen mit Reserve über den heutigen Größen der jeweils größten
/// Datei (Stand Ende 2026).
pub fn standard_grenze(id: &str) -> u64 {
    const MIB: u64 = 1024 * 1024;
    match id {
        // Volldumps als ZIP (MalwareBazaar mehrere hundert MiB)
        "threatfox" | "urlhaus" | "malwarebazaar" => 1024 * MIB,
        // Repository-Archive und große Kataloge (Zehner-MiB)
        "exploitdb" | "metasploit" | "poc_github" | "nuclei_templates" | "signature_base"
        | "sigmahq" | "mitre_attack" | "vulncheck_kev" | "rhel_csaf" | "rhel_vex" | "nvd_cpe"
        | "msrc" | "debian_tracker" | "cwe" => 256 * MIB,
        _ => STANDARD_MAX_BYTES,
    }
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
    let mut github_anbieter = None;
    for (id, q) in &konfig.quelle {
        let anbieter = q.anbieter.as_str();
        // advisory_seite liest mit eigenem Zugang und deutet
        // `max_antwort_bytes` selbst.
        let grenze = match id.as_str() {
            "advisory_seite" => standard_grenze(id),
            _ => q.max_antwort_bytes.unwrap_or_else(|| standard_grenze(id)),
        };
        let http = http.mit_grenze(grenze);
        let url = |standard: &'static str| q.url.clone().unwrap_or_else(|| standard.to_owned());
        match id.as_str() {
            "cisa_kev" => abrufer.push(Arc::new(CisaKev::neu(
                id,
                anbieter,
                &url(cisa_kev::URL),
                http.clone(),
            ))),
            "epss" => abrufer.push(Arc::new(Epss::neu(
                id,
                anbieter,
                &url(epss::URL),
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
            "nvd_cpe" => {
                if geheimnisse.nvd.is_none() {
                    nvd_anbieter = Some(q.anbieter.clone());
                }
                let mut a = NvdCpe::neu(
                    id,
                    anbieter,
                    &url(nvd_cpe::URL),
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
            "msrc" => abrufer.push(Arc::new(Msrc::neu(
                id,
                anbieter,
                &url(msrc::URL),
                Arc::clone(&uhr),
                http.clone(),
            ))),
            "debian_tracker" => abrufer.push(Arc::new(Debian::neu(
                id,
                anbieter,
                &url(debian::URL),
                http.clone(),
            ))),
            "alpine_secdb" => abrufer.push(Arc::new(Alpine::neu(
                id,
                anbieter,
                &url(alpine::URL),
                http.clone(),
            ))),
            "cisco_psirt" => abrufer.push(Arc::new(CiscoPsirt::neu(
                id,
                anbieter,
                &url(cisco_psirt::URL),
                http.clone(),
            ))),
            "broadcom_vmsa" => abrufer.push(Arc::new(BroadcomVmsa::neu(
                id,
                anbieter,
                &url(broadcom_vmsa::URL),
                Arc::clone(&uhr),
                http.clone(),
            ))),
            "exploitdb" | "metasploit" | "poc_github" | "nuclei_templates" | "euvd_kev"
            | "hibp_breaches" | "ezb_betrug" => {
                let format = match id.as_str() {
                    "exploitdb" => gesamtdatei::Format::ExploitDb,
                    "metasploit" => gesamtdatei::Format::Metasploit,
                    "poc_github" => gesamtdatei::Format::PocGithub,
                    "euvd_kev" => gesamtdatei::Format::EuvdKev,
                    "hibp_breaches" => gesamtdatei::Format::Hibp,
                    "ezb_betrug" => gesamtdatei::Format::EzbBetrug,
                    _ => gesamtdatei::Format::NucleiTemplates,
                };
                abrufer.push(Arc::new(Gesamtdatei::neu(
                    id,
                    anbieter,
                    &url(format.url()),
                    format,
                    http.clone(),
                )));
            }
            "ssvc_certcc" => abrufer.push(Arc::new(SsvcCertcc::neu(
                id,
                anbieter,
                &url(ssvc_certcc::URL),
                http.clone(),
            ))),
            "cwe" => abrufer.push(Arc::new(Cwe::neu(
                id,
                anbieter,
                &url(cwe::URL),
                http.clone(),
            ))),
            "mitre_attack" => abrufer.push(Arc::new(MitreAttack::neu(
                id,
                anbieter,
                &url(mitre_attack::URL),
                http.clone(),
            ))),
            // Die CSAF-Ablagen stehen fest (der Schutz prüft Links dagegen);
            // `url` ändert nur die Adresse des Feeds.
            "fortinet_psirt" => abrufer.push(Arc::new(FortinetPsirt::neu(
                id,
                anbieter,
                &url(fortinet_psirt::URL),
                fortinet_psirt::CSAF_BASIS,
                Arc::clone(&uhr),
                http.clone(),
            ))),
            "oracle_cpu" => abrufer.push(Arc::new(OracleCpu::neu(
                id,
                anbieter,
                &url(oracle_cpu::URL),
                oracle_cpu::CSAF_BASIS,
                Arc::clone(&uhr),
                http.clone(),
            ))),
            "ivanti_advisory" => abrufer.push(Arc::new(IvantiAdvisory::neu(
                id,
                anbieter,
                &url(ivanti_advisory::URL),
                http.clone(),
            ))),
            "vulnrichment" => {
                let mut a = Vulnrichment::neu(
                    id,
                    anbieter,
                    &url(vulnrichment::URL),
                    Arc::clone(&uhr),
                    http.clone(),
                );
                if let Some(b) = &bezuege.buch {
                    a = a.mit_buch(Arc::clone(b));
                }
                abrufer.push(Arc::new(a));
            }
            "p0_itw" => abrufer.push(Arc::new(P0Itw::neu(
                id,
                anbieter,
                &url(p0_itw::URL),
                http.clone(),
            ))),
            "ai_threat_watch" => abrufer.push(Arc::new(AiThreatWatch::neu(
                id,
                anbieter,
                &url(ai_threat_watch::URL),
                http.clone(),
            ))),
            "endoflife" => abrufer.push(Arc::new(EndOfLife::neu(
                id,
                anbieter,
                &url(endoflife::URL),
                http.clone(),
            ))),
            "repology" => abrufer.push(Arc::new(Repology::neu(
                id,
                anbieter,
                &url(repology::URL),
                Arc::clone(&uhr),
                http.clone(),
            ))),
            "cisa_ics_csaf" => {
                let mut a = CisaCsaf::neu(
                    id,
                    anbieter,
                    &url(cisa_csaf::URL),
                    Arc::clone(&uhr),
                    http.clone(),
                );
                if let Some(b) = &bezuege.buch {
                    a = a.mit_buch(Arc::clone(b));
                }
                abrufer.push(Arc::new(a));
            }
            "csaf_aggregator" | "bsi_wid" => {
                let (standard, modus) = if id == "bsi_wid" {
                    (csaf::BSI_WID_URL, csaf::Modus::Verzeichnis)
                } else {
                    (csaf::AGGREGATOR_URL, csaf::Modus::Aggregator)
                };
                let mut a = Csaf::neu(
                    id,
                    anbieter,
                    &url(standard),
                    modus,
                    Arc::clone(&uhr),
                    http.clone(),
                );
                if id == "csaf_aggregator" {
                    a = a.mit_wiederholung(CSAF_DROSSEL);
                }
                if let Some(b) = &bezuege.buch {
                    a = a.mit_buch(Arc::clone(b));
                }
                abrufer.push(Arc::new(a));
            }
            "signature_base" | "sigmahq" => {
                let regelwerk = if id == "signature_base" {
                    Regelwerk::SignatureBase
                } else {
                    Regelwerk::Sigma
                };
                // Eine abweichende `url` (Spiegel) stellt API und Archiv.
                abrufer.push(Arc::new(RegelArchiv::neu(
                    id,
                    anbieter,
                    regelwerk,
                    &url(regelarchiv::API),
                    &url(regelarchiv::ARCHIV),
                    http.clone(),
                )));
            }
            "rhel_csaf" | "rhel_vex" => {
                let verzeichnis = if id == "rhel_csaf" {
                    redhat_csaf::Verzeichnis::Advisories
                } else {
                    redhat_csaf::Verzeichnis::Vex
                };
                let mut a = RedHatCsaf::neu(
                    id,
                    anbieter,
                    &url(redhat_csaf::URL),
                    verzeichnis,
                    Arc::clone(&uhr),
                    http.clone(),
                );
                if let Some(b) = &bezuege.buch {
                    a = a.mit_buch(Arc::clone(b));
                }
                abrufer.push(Arc::new(a));
            }
            "osv" => {
                let mut a = Osv::neu(id, anbieter, &url(osv::URL), Arc::clone(&uhr), http.clone());
                if let Some(b) = &bezuege.buch {
                    a = a.mit_buch(Arc::clone(b));
                }
                abrufer.push(Arc::new(a));
            }
            "ghsa" => {
                if geheimnisse.github.is_none() {
                    github_anbieter = Some(anbieter.to_owned());
                }
                let mut a = Ghsa::neu(
                    id,
                    anbieter,
                    &url(ghsa::URL),
                    geheimnisse.github.clone(),
                    Arc::clone(&uhr),
                    http.clone(),
                );
                if let Some(b) = &bezuege.buch {
                    a = a.mit_buch(Arc::clone(b));
                }
                abrufer.push(Arc::new(a));
            }
            "otx" => match &geheimnisse.otx {
                Some(s) => {
                    let mut a = Otx::neu(
                        id,
                        anbieter,
                        &url(otx::URL),
                        s.clone(),
                        Arc::clone(&uhr),
                        http.clone(),
                    );
                    if let Some(b) = &bezuege.buch {
                        a = a.mit_buch(Arc::clone(b));
                    }
                    abrufer.push(Arc::new(a));
                }
                None => tracing::warn!(
                    quelle = %id,
                    umgebung = UMGEBUNG_OTX,
                    "kein OTX-Schlüssel, Quelle nicht eingeplant"
                ),
            },
            "greynoise" => match &geheimnisse.greynoise {
                Some(s) => abrufer.push(Arc::new(Greynoise::neu(
                    id,
                    anbieter,
                    &url(greynoise::URL),
                    s.clone(),
                    http.clone(),
                ))),
                None => tracing::warn!(
                    quelle = %id,
                    umgebung = UMGEBUNG_GREYNOISE,
                    "kein GreyNoise-Schlüssel, Quelle nicht eingerichtet"
                ),
            },
            "shadowserver" => match geheimnisse
                .shadowserver
                .as_ref()
                .map(shadowserver::zugang_teilen)
            {
                Some(Some((schluessel, secret))) => abrufer.push(Arc::new(Shadowserver::neu(
                    id,
                    anbieter,
                    &url(shadowserver::API_URL),
                    shadowserver::DOWNLOAD_URL,
                    schluessel,
                    secret,
                    Arc::clone(&uhr),
                    http.clone(),
                ))),
                Some(None) => tracing::warn!(
                    quelle = %id,
                    umgebung = UMGEBUNG_SHADOWSERVER,
                    "Shadowserver-Zugang nicht im Format <schlüssel>:<secret>, Quelle nicht eingeplant"
                ),
                None => tracing::warn!(
                    quelle = %id,
                    umgebung = UMGEBUNG_SHADOWSERVER,
                    "kein Shadowserver-Zugang, Quelle nicht eingeplant"
                ),
            },
            "euvd" => {
                let mut a = Euvd::neu(
                    id,
                    anbieter,
                    &url(euvd::URL),
                    Arc::clone(&uhr),
                    http.clone(),
                );
                if let Some(b) = &bezuege.buch {
                    a = a.mit_buch(Arc::clone(b));
                }
                abrufer.push(Arc::new(a));
            }
            "euvd_exploited" => abrufer.push(Arc::new(EuvdAusgenutzt::neu(
                id,
                anbieter,
                &url(euvd::URL),
                http.clone(),
            ))),
            "ubuntu_usn" => abrufer.push(Arc::new(UbuntuUsn::neu(
                id,
                anbieter,
                &url(ubuntu_usn::URL),
                Arc::clone(&uhr),
                http.clone(),
            ))),
            "threatfox" | "urlhaus" | "malwarebazaar" => {
                let plattform = match id.as_str() {
                    "threatfox" => abusech::Plattform::ThreatFox,
                    "urlhaus" => abusech::Plattform::UrlHaus,
                    _ => abusech::Plattform::MalwareBazaar,
                };
                match &geheimnisse.abusech {
                    Some(schluessel) => abrufer.push(Arc::new(AbuseCh::neu(
                        id,
                        anbieter,
                        plattform,
                        &url(abusech::url(plattform)),
                        schluessel.clone(),
                        Arc::clone(&uhr),
                        http.clone(),
                    ))),
                    None => tracing::warn!(
                        quelle = %id,
                        umgebung = UMGEBUNG_ABUSECH,
                        "kein abuse.ch Auth-Key (Zugang \"abusech\"), Quelle nicht eingeplant"
                    ),
                }
            }
            "feodo" => abrufer.push(Arc::new(Feodo::neu(
                id,
                anbieter,
                &url(abusech::URL_FEODO),
                http.clone(),
            ))),
            "advisory_seite" => {
                let standard = AdvisoryKonfig::default();
                let k = AdvisoryKonfig {
                    regeln: Zielregeln {
                        ports: q
                            .erlaubte_ports
                            .clone()
                            .unwrap_or_else(|| standard.regeln.ports.clone()),
                        ausnahmen: Vec::new(),
                        ipv6: q.ipv6.unwrap_or(false),
                        // In Konfig::pruefen schon geprüft.
                        gesperrte_netze: q
                            .gesperrte_netze
                            .iter()
                            .flatten()
                            .filter_map(|n| n.parse().ok())
                            .collect(),
                    },
                    max_offen_je_werkzeug: q
                        .max_offen_je_schluessel
                        .unwrap_or(standard.max_offen_je_werkzeug),
                    max_bytes: q
                        .max_antwort_bytes
                        .map_or(standard.max_bytes, |b| b as usize),
                    zeitlimit: q
                        .abruf_zeitlimit_s
                        .map_or(standard.zeitlimit, Duration::from_secs),
                    hoechstalter: q.hoechstalter_s.map_or(standard.hoechstalter, |s| {
                        time::Duration::seconds(s.min(i64::MAX as u64) as i64)
                    }),
                    ..standard
                };
                abrufer.push(Arc::new(AdvisorySeite::neu(id, anbieter, k)?));
            }
            "news_searxng" => match &q.url {
                Some(u) => abrufer.push(Arc::new(Searxng::neu(id, anbieter, u, http.clone()))),
                None => tracing::warn!(
                    quelle = %id,
                    "keine SearXNG-Instanz (url), Quelle nicht eingeplant"
                ),
            },
            "rss" => match rss::feeds_lesen(id, &q.parametersaetze) {
                Ok(feeds) => {
                    abrufer.push(Arc::new(Rss::neu(id, anbieter, feeds, http.clone())));
                }
                Err(e) => tracing::error!(
                    quelle = %id,
                    fehler = %e,
                    "Feedliste fehlerhaft, Quelle nicht eingeplant"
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
    if let Some(name) = github_anbieter
        && let Some(a) = konfig.anbieter.get_mut(&name)
    {
        let gedrosselt = Anbieter {
            anfragen: a.anfragen.min(GITHUB_OHNE_TOKEN.anfragen),
            fenster_s: a.fenster_s.max(GITHUB_OHNE_TOKEN.fenster_s),
            parallel: a.parallel.min(GITHUB_OHNE_TOKEN.parallel),
        };
        tracing::warn!(
            anbieter = %name,
            umgebung = UMGEBUNG_GITHUB,
            anfragen = gedrosselt.anfragen,
            fenster_s = gedrosselt.fenster_s,
            "kein GitHub-Token, Limit ohne Token"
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
            &db(&[
                ("nvd", "db-nvd"),
                ("vulncheck_kev", "db-vc"),
                ("ghsa", "db-gh"),
                ("abusech", "db-ac"),
            ]),
            umgebung(&[
                (UMGEBUNG_NVD, "env-nvd"),
                (UMGEBUNG_VULNCHECK, "env-vc"),
                (UMGEBUNG_CLOUDFLARE, "env-cf"),
                (UMGEBUNG_GITHUB, "env-gh"),
                (UMGEBUNG_ABUSECH, "env-ac"),
            ]),
        );
        assert_eq!(g.nvd, Geheimnis::neu("db-nvd"));
        assert_eq!(g.vulncheck, Geheimnis::neu("db-vc"));
        assert_eq!(g.github, Geheimnis::neu("db-gh"));
        assert_eq!(g.abusech, Geheimnis::neu("db-ac"));
        // Cloudflare nicht in der Datenbank: Rückfall auf die Umgebung.
        assert_eq!(g.cloudflare, Geheimnis::neu("env-cf"));
    }

    #[test]
    fn rueckfall_auf_umgebung_und_leer() {
        let g = Geheimnisse::zusammenfuehren(
            &HashMap::new(),
            umgebung(&[(UMGEBUNG_NVD, "env-nvd"), (UMGEBUNG_GITHUB, "env-gh")]),
        );
        assert_eq!(g.nvd, Geheimnis::neu("env-nvd"));
        assert_eq!(g.github, Geheimnis::neu("env-gh"));
        assert!(g.vulncheck.is_none() && g.cloudflare.is_none());
        let leer = Geheimnisse::zusammenfuehren(&HashMap::new(), umgebung(&[]));
        assert!(leer.nvd.is_none() && leer.vulncheck.is_none() && leer.cloudflare.is_none());
        assert!(leer.github.is_none() && leer.abusech.is_none());
    }

    #[test]
    fn unbekannte_kennung_in_datenbank_wirkt_nicht() {
        let g = Geheimnisse::zusammenfuehren(&db(&[("cisa_kev", "x")]), umgebung(&[]));
        assert!(g.nvd.is_none() && g.vulncheck.is_none() && g.cloudflare.is_none());
        assert!(g.github.is_none());
    }

    #[test]
    fn kennungen_passen_zu_den_zugaengen_der_oberflaeche() {
        // Die Oberfläche schreibt unter diesen Kennungen; der Dienst liest sie.
        let alle = db(&[
            ("nvd", "a"),
            ("vulncheck_kev", "b"),
            ("cloudflare_radar", "c"),
            ("ghsa", "d"),
            ("abusech", "e"),
            ("otx", "e"),
            ("greynoise", "f"),
            ("shadowserver", "g:h"),
        ]);
        let g = Geheimnisse::zusammenfuehren(&alle, umgebung(&[]));
        assert!(g.nvd.is_some() && g.vulncheck.is_some() && g.cloudflare.is_some());
        assert!(g.github.is_some() && g.abusech.is_some());
        assert!(g.github.is_some() && g.otx.is_some() && g.greynoise.is_some());
        assert!(g.shadowserver.is_some());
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

    const OHNE_GEHEIMNISSE: [&str; 47] = [
        "advisory_seite",
        "ai_threat_watch",
        "alpine_secdb",
        "broadcom_vmsa",
        "bsi_wid",
        "cisa_ics_csaf",
        "cisa_kev",
        "cisco_psirt",
        "csaf_aggregator",
        "cve_org",
        "cwe",
        "debian_tracker",
        "endoflife",
        "epss",
        "euvd",
        "euvd_exploited",
        "euvd_kev",
        "exploitdb",
        "ezb_betrug",
        "feodo",
        "fortinet_psirt",
        "ghsa",
        "hibp_breaches",
        "ivanti_advisory",
        "konbriefing",
        "metasploit",
        "mitre_attack",
        "msrc",
        "nuclei_templates",
        "nvd",
        "nvd_cpe",
        "oracle_cpu",
        "osv",
        "p0_itw",
        "poc_github",
        "ransomlook",
        "ransomware_live",
        "repology",
        "rhel_csaf",
        "rhel_vex",
        "rss",
        "sec_8k",
        "sigmahq",
        "signature_base",
        "ssvc_certcc",
        "ubuntu_usn",
        "vulnrichment",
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
        // GHSA läuft auch ohne Token, aber gedrosselt.
        let github = &k.anbieter["github"];
        assert_eq!(
            (github.anfragen, github.fenster_s, github.parallel),
            (50, 3600, 1)
        );
        // Alle eingebauten Quellen passen zu ihrer Konfiguration: KEV 1, CVE.org
        // 1, EPSS 1, NVD 3, NVD-CPE 1, ransomware.live 1, RansomLook 1, KonBriefing 1,
        // SEC 6, MSRC 1, Debian 5 Teile, Alpine 5 Zweige, Red Hat CSAF 1, Red Hat VEX 1,
        // OSV 8 (je Ökosystem), GHSA 1, Ubuntu USN 1, EUVD 1, EUVD ausgenutzt 1,
        // Cisco 1, Broadcom 4 (je Segment), Exploit-DB, Metasploit, PoC-in-GitHub,
        // nuclei-templates je 1, Feodo 1 (ohne Schlüssel). ThreatFox, URLhaus und
        // MalwareBazaar fehlen ohne abuse.ch Auth-Key. SSVC 1, CWE 1, ATT&CK 3
        // (je Domäne). Fortinet 1, Oracle 1, Ivanti 1. Vulnrichment 1, Project
        // Zero 1, AI Threat Watch 1, endoflife.date 1. Repology und die Advisory-Seite nur auf
        // Anforderung: kein Planeintrag, aber angemeldet.
        // RSS 22 (je Feed), CISA-ICS-CSAF 1. BSI WID 1, CSAF-Aggregator 4 (je
        // Herausgeber). signature-base 1, Sigma 1. EUVD-KEV, Have I Been Pwned
        // und EZB-Betrugsverluste je 1.
        assert_eq!(k.planeintraege(&a).unwrap().len(), 96);
        assert_eq!(ids(&k.auf_anforderung(&a)), ["advisory_seite", "repology"]);
    }

    #[test]
    fn mit_geheimnissen_alle_ausser_searxng_und_volles_limit() {
        let mut k = Konfig::aus_text(&beispiel()).unwrap();
        let g = Geheimnisse {
            vulncheck: Geheimnis::neu("vc"),
            nvd: Geheimnis::neu("nvd"),
            cloudflare: Geheimnis::neu("cf"),
            github: Geheimnis::neu("gh"),
            abusech: Geheimnis::neu("ac"),
            otx: Geheimnis::neu("otx"),
            greynoise: Geheimnis::neu("gn"),
            shadowserver: Geheimnis::neu("ss-schluessel:ss-secret"),
        };
        let a = abrufer_bauen(&mut k, g, Arc::new(Systemuhr), Bezuege::default()).unwrap();
        assert_eq!(
            ids(&a),
            [
                "advisory_seite",
                "ai_threat_watch",
                "alpine_secdb",
                "broadcom_vmsa",
                "bsi_wid",
                "cisa_ics_csaf",
                "cisa_kev",
                "cisco_psirt",
                "cloudflare_radar",
                "csaf_aggregator",
                "cve_org",
                "cwe",
                "debian_tracker",
                "endoflife",
                "epss",
                "euvd",
                "euvd_exploited",
                "euvd_kev",
                "exploitdb",
                "ezb_betrug",
                "feodo",
                "fortinet_psirt",
                "ghsa",
                "greynoise",
                "hibp_breaches",
                "ivanti_advisory",
                "konbriefing",
                "malwarebazaar",
                "metasploit",
                "mitre_attack",
                "msrc",
                "nuclei_templates",
                "nvd",
                "nvd_cpe",
                "oracle_cpu",
                "osv",
                "otx",
                "p0_itw",
                "poc_github",
                "ransomlook",
                "ransomware_live",
                "repology",
                "rhel_csaf",
                "rhel_vex",
                "rss",
                "sec_8k",
                "shadowserver",
                "sigmahq",
                "signature_base",
                "ssvc_certcc",
                "threatfox",
                "ubuntu_usn",
                "urlhaus",
                "vulncheck_kev",
                "vulnrichment"
            ]
        );
        assert_eq!(k.anbieter["nist"].anfragen, 50);
        assert_eq!(k.anbieter["github"].anfragen, 4000);
        // Cloudflare mit 8 festen Abfragen, ThreatFox, URLhaus, MalwareBazaar,
        // OTX und Shadowserver dazu; GreyNoise (nur auf Anforderung) hat
        // keinen Planeintrag, wird aber angemeldet.
        assert_eq!(k.planeintraege(&a).unwrap().len(), 110);
        assert_eq!(
            ids(&k.auf_anforderung(&a)),
            ["advisory_seite", "greynoise", "repology"]
        );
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
        // Die drei Beispiel-Suchbegriffe kommen zu den 96 Einträgen dazu.
        assert_eq!(k.planeintraege(&a).unwrap().len(), 99);
    }

    #[test]
    fn rss_nur_mit_gueltiger_feedliste() {
        // Eine kaputte Feedliste (doppelte Kennung) plant die Quelle nicht ein.
        let text = beispiel().replace("{ id = \"bsi_presse\",", "{ id = \"bsi_csw\",");
        assert_ne!(text, beispiel());
        let mut k = Konfig::aus_text(&text).unwrap();
        let a = abrufer_bauen(
            &mut k,
            Geheimnisse::default(),
            Arc::new(Systemuhr),
            Bezuege::default(),
        )
        .unwrap();
        assert!(!ids(&a).contains(&"rss"));
        // Die Beispielliste selbst ist gültig, Kennungen eindeutig.
        let k = Konfig::aus_text(&beispiel()).unwrap();
        let feeds =
            abrufer::quellen::rss::feeds_lesen("rss", &k.quelle["rss"].parametersaetze).unwrap();
        assert_eq!(feeds.len(), 22);
    }

    #[test]
    fn geheimnisse_nicht_in_debug() {
        let g = Geheimnisse {
            vulncheck: Geheimnis::neu("vc-geheim"),
            nvd: Geheimnis::neu("nvd-geheim"),
            cloudflare: Geheimnis::neu("cf-geheim"),
            github: Geheimnis::neu("gh-geheim"),
            abusech: Geheimnis::neu("ac-geheim"),
            otx: Geheimnis::neu("otx-geheim"),
            greynoise: Geheimnis::neu("gn-geheim"),
            shadowserver: Geheimnis::neu("ss:ss-geheim"),
        };
        let text = format!("{g:?}");
        assert!(!text.contains("vc-geheim") && !text.contains("nvd-geheim"));
        assert!(!text.contains("cf-geheim") && !text.contains("gh-geheim"));
        assert!(!text.contains("ac-geheim"));
        assert!(!text.contains("otx-geheim") && !text.contains("gn-geheim"));
        assert!(!text.contains("ss-geheim"));
    }
}
