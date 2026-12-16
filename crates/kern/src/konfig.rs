//! Konfiguration `/etc/quellwerk/quellwerk.toml` (Beispiel: `deploy/quellwerk.toml`).
//!
//! Zeiten in ganzen Sekunden. Limits gelten je Anbieter; jede Quelle nennt ihren
//! Anbieter, der in `[anbieter.*]` stehen muss.

use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use abrufer::{Abrufer, AnbieterKonfig, Limits, Planeintrag, PlanerKonfig};
use serde::Deserialize;
use serde_json::Value;

/// Standardpfad der Konfiguration.
pub const STANDARD_PFAD: &str = "/etc/quellwerk/quellwerk.toml";

#[derive(Debug, thiserror::Error)]
pub enum KonfigFehler {
    #[error("{pfad}: {quelle}")]
    Lesen {
        pfad: String,
        quelle: std::io::Error,
    },
    #[error("Konfiguration: {0}")]
    Format(#[from] toml::de::Error),
    #[error("Konfiguration ungültig:\n  {}", .0.join("\n  "))]
    Ungueltig(Vec<String>),
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Konfig {
    #[serde(default)]
    pub allgemein: Allgemein,
    #[serde(default)]
    pub api: Api,
    #[serde(default)]
    pub anbieter: BTreeMap<String, Anbieter>,
    #[serde(default)]
    pub quelle: BTreeMap<String, Quelle>,
}

/// HTTP-API (`[api]`). Ohne TLS nur an einer Loopback-Adresse, damit
/// Werkzeugschlüssel nie im Klartext durchs LAN gehen.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Api {
    /// Adresse und Port, z. B. `0.0.0.0:8470`.
    pub adresse: std::net::SocketAddr,
    /// TLS-Zertifikatskette (PEM); zusammen mit `tls_schluessel`.
    pub tls_zertifikat: Option<PathBuf>,
    /// Privater TLS-Schlüssel (PEM), lesbar nur für den Dienst.
    pub tls_schluessel: Option<PathBuf>,
    /// Höchste Wartezeit beim Intake mit `warten_s`.
    pub max_warten_s: u64,
    /// Offene Verbindungen beim Beenden höchstens so lange auslaufen lassen.
    pub auslauf_s: u64,
    /// Frist für TLS-Handshake und Anfragekopf; gilt auch für eine ruhende
    /// Keep-alive-Verbindung bis zum nächsten Kopf.
    pub kopf_frist_s: u64,
    /// Frist, in der ein Anfragekörper vollständig ankommen muss (sonst 408).
    pub koerper_frist_s: u64,
    /// Größter Anfragekörper in Bytes (sonst 413).
    pub max_koerper_bytes: usize,
    /// Höchstdauer einer Anfrage samt Antwortaufbau (sonst 503); muss über
    /// `max_warten_s` liegen, weil der Intake so lange warten darf.
    pub anfrage_frist_s: u64,
    /// Höchstzahl gleichzeitig offener Verbindungen; weitere werden sofort
    /// geschlossen.
    pub max_verbindungen: usize,
}

impl Default for Api {
    fn default() -> Self {
        Self {
            adresse: std::net::SocketAddr::from(([127, 0, 0, 1], 8470)),
            tls_zertifikat: None,
            tls_schluessel: None,
            max_warten_s: 300,
            auslauf_s: 10,
            kopf_frist_s: 10,
            koerper_frist_s: 30,
            max_koerper_bytes: 1 << 20,
            anfrage_frist_s: 360,
            max_verbindungen: 256,
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Allgemein {
    /// Verzeichnis der Rohdateien (`<sha256>.zst`).
    pub rohablage: PathBuf,
    /// Globale Obergrenze gleichzeitiger Abrufe.
    pub max_abrufe: usize,
    /// Globale Obergrenze gleichzeitiger Schreibvorgänge.
    pub max_schreiben: usize,
    /// Erster Rückoff nach einem Fehler; verdoppelt sich bis zum Takt.
    pub rueckoff_start_s: u64,
    /// Rohdateien so lange vollständig, danach eine je Woche.
    pub rohdatei_aufbewahrung_tage: u32,
    /// Beendete Intakes (fertig, fehlgeschlagen) so lange aufbewahren; offene
    /// nie löschen. Verweist noch eine Protokollzeile darauf, bleibt der Intake
    /// bis zu deren Löschung.
    pub intake_aufbewahrung_tage: u32,
    /// Protokollzeilen der Anforderungen so lange aufbewahren.
    pub anfrage_aufbewahrung_tage: u32,
    /// Takt des Aufräumjobs.
    pub aufraeumen_takt_s: u64,
}

impl Default for Allgemein {
    fn default() -> Self {
        Self {
            rohablage: PathBuf::from("/var/lib/quellwerk/roh"),
            max_abrufe: 8,
            max_schreiben: 2,
            rueckoff_start_s: 60,
            rohdatei_aufbewahrung_tage: 90,
            intake_aufbewahrung_tage: 30,
            anfrage_aufbewahrung_tage: 180,
            aufraeumen_takt_s: 24 * 3600,
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Anbieter {
    /// Höchstens `anfragen` je gleitendem Fenster von `fenster_s` Sekunden.
    pub anfragen: u32,
    pub fenster_s: u64,
    /// Gleichzeitige Anfragen an diesen Anbieter (Standard 1).
    #[serde(default = "eins")]
    pub parallel: usize,
}

fn eins() -> usize {
    1
}

fn intern() -> String {
    "intern".into()
}

fn ja() -> bool {
    true
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Quelle {
    pub anbieter: String,
    pub takt_s: u64,
    /// Anzeigename (Standard: die Kennung).
    pub name: Option<String>,
    /// Quellstufe A–D; fehlt = keine Stufe (z. B. Kennzahlen).
    pub stufe: Option<String>,
    #[serde(default = "intern")]
    pub nutzungsbedingungen: String,
    /// Feste Parametersätze; leer = ein Abruf ohne Parameter.
    #[serde(default)]
    pub parametersaetze: Vec<Value>,
    #[serde(default = "ja")]
    pub aktiv: bool,
    /// Basisadresse statt der eingebauten (Pflicht für SearXNG, sonst für
    /// Spiegel und Tests).
    pub url: Option<String>,
    /// User-Agent dieser Quelle (SEC: Kontaktangabe des Betreibers, Pflicht
    /// nach SEC-Vorgabe; der Standard enthält keine persönlichen Daten).
    pub user_agent: Option<String>,
    /// Über MCP sichtbar (Standard: ja, außer lizenzierte Quellen aus
    /// [`MCP_GESPERRT`], die sich nicht freischalten lassen).
    pub mcp: Option<bool>,
}

/// Lizenzierte Quellen, die bis zur Entscheidung vor Phase C nie über MCP
/// erscheinen (Entwurf §11, Plan S1-M7).
pub const MCP_GESPERRT: &[&str] = &["vulncheck_kev"];

impl Quelle {
    pub fn stufe(&self) -> Option<modell::Quellstufe> {
        use modell::Quellstufe::*;
        match self.stufe.as_deref() {
            Some("A") => Some(A),
            Some("B") => Some(B),
            Some("C") => Some(C),
            Some("D") => Some(D),
            _ => None,
        }
    }
}

impl Konfig {
    /// Quellen, die über MCP erscheinen dürfen. Alles andere (auch Quellen,
    /// die nur noch in der Datenbank stehen) bleibt verborgen.
    pub fn mcp_quellen(&self) -> std::collections::BTreeSet<String> {
        self.quelle
            .iter()
            .filter(|(id, q)| !MCP_GESPERRT.contains(&id.as_str()) && q.mcp.unwrap_or(true))
            .map(|(id, _)| id.clone())
            .collect()
    }

    pub fn laden(pfad: &Path) -> Result<Self, KonfigFehler> {
        let text = std::fs::read_to_string(pfad).map_err(|quelle| KonfigFehler::Lesen {
            pfad: pfad.display().to_string(),
            quelle,
        })?;
        Self::aus_text(&text)
    }

    pub fn aus_text(text: &str) -> Result<Self, KonfigFehler> {
        let k: Konfig = toml::from_str(text)?;
        k.pruefen()?;
        Ok(k)
    }

    fn pruefen(&self) -> Result<(), KonfigFehler> {
        let mut f = Vec::new();
        let a = &self.allgemein;
        if a.max_abrufe == 0 || a.max_schreiben == 0 {
            f.push("allgemein: max_abrufe und max_schreiben müssen > 0 sein".into());
        }
        if a.rueckoff_start_s == 0 || a.aufraeumen_takt_s == 0 {
            f.push("allgemein: rueckoff_start_s und aufraeumen_takt_s müssen > 0 sein".into());
        }
        if a.intake_aufbewahrung_tage == 0 || a.anfrage_aufbewahrung_tage == 0 {
            f.push(
                "allgemein: intake_aufbewahrung_tage und anfrage_aufbewahrung_tage müssen > 0 sein"
                    .into(),
            );
        }
        let api = &self.api;
        if api.tls_zertifikat.is_some() != api.tls_schluessel.is_some() {
            f.push("api: tls_zertifikat und tls_schluessel nur zusammen".into());
        }
        if api.tls_zertifikat.is_none() && !api.adresse.ip().is_loopback() {
            f.push(format!(
                "api: ohne TLS nur an einer Loopback-Adresse (adresse = {})",
                api.adresse
            ));
        }
        if api.kopf_frist_s == 0
            || api.koerper_frist_s == 0
            || api.max_koerper_bytes == 0
            || api.max_verbindungen == 0
        {
            f.push(
                "api: kopf_frist_s, koerper_frist_s, max_koerper_bytes und max_verbindungen \
                 müssen > 0 sein"
                    .into(),
            );
        }
        if api.anfrage_frist_s <= api.max_warten_s {
            f.push(format!(
                "api: anfrage_frist_s ({}) muss über max_warten_s ({}) liegen",
                api.anfrage_frist_s, api.max_warten_s
            ));
        }
        for (id, q) in &self.quelle {
            if q.mcp == Some(true) && MCP_GESPERRT.contains(&id.as_str()) {
                f.push(format!(
                    "quelle.{id}: lizenzierte Quelle, mcp = true nicht zulässig"
                ));
            }
        }
        for (name, an) in &self.anbieter {
            if an.anfragen == 0 || an.fenster_s == 0 || an.parallel == 0 {
                f.push(format!(
                    "anbieter.{name}: anfragen, fenster_s und parallel müssen > 0 sein"
                ));
            }
        }
        for (id, q) in &self.quelle {
            if id.is_empty()
                || !id
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
            {
                f.push(format!("quelle.{id}: Kennung nur aus [a-z0-9_]"));
            }
            if !self.anbieter.contains_key(&q.anbieter) {
                f.push(format!(
                    "quelle.{id}: Anbieter '{}' fehlt unter [anbieter]",
                    q.anbieter
                ));
            }
            if q.takt_s == 0 {
                f.push(format!("quelle.{id}: takt_s muss > 0 sein"));
            }
            if q.stufe.is_some() && q.stufe().is_none() {
                f.push(format!("quelle.{id}: stufe nur A, B, C oder D"));
            }
            if let Some(p) = q.parametersaetze.iter().find(|p| !p.is_object()) {
                f.push(format!("quelle.{id}: Parametersatz ist keine Tabelle: {p}"));
            }
            if let Some(u) = &q.url
                && !((u.starts_with("https://") || u.starts_with("http://"))
                    && u.len() > 8
                    && !u.chars().any(|c| c.is_whitespace() || c.is_control()))
            {
                f.push(format!(
                    "quelle.{id}: url muss mit http:// oder https:// beginnen"
                ));
            }
            if let Some(ua) = &q.user_agent
                && (ua.trim().is_empty() || ua.len() > 200 || ua.chars().any(char::is_control))
            {
                f.push(format!(
                    "quelle.{id}: user_agent leer, zu lang oder mit Steuerzeichen"
                ));
            }
        }
        if f.is_empty() {
            Ok(())
        } else {
            Err(KonfigFehler::Ungueltig(f))
        }
    }

    pub fn limits(&self) -> Limits {
        let anbieter: HashMap<String, AnbieterKonfig> = self
            .anbieter
            .iter()
            .map(|(n, a)| {
                (
                    n.clone(),
                    AnbieterKonfig {
                        anfragen: a.anfragen,
                        fenster: Duration::from_secs(a.fenster_s),
                        parallel: a.parallel,
                    },
                )
            })
            .collect();
        Limits::neu(
            self.allgemein.max_abrufe,
            anbieter,
            AnbieterKonfig::VORSICHTIG,
        )
    }

    /// Aufbewahrungsfristen des Aufräumjobs.
    pub fn aufbewahrung(&self) -> crate::ablage::Aufbewahrung {
        crate::ablage::Aufbewahrung {
            rohdatei_tage: self.allgemein.rohdatei_aufbewahrung_tage,
            intake_tage: self.allgemein.intake_aufbewahrung_tage,
            anfrage_tage: self.allgemein.anfrage_aufbewahrung_tage,
        }
    }

    pub fn planer_konfig(&self) -> PlanerKonfig {
        PlanerKonfig {
            rueckoff_start: Duration::from_secs(self.allgemein.rueckoff_start_s),
            max_schreiben: self.allgemein.max_schreiben,
        }
    }

    /// Planeinträge für die vorhandenen Abrufer: je aktive Quelle und
    /// Parametersatz einer. Der Anbieter des Abrufers muss zur Konfiguration
    /// passen, sonst gälte ein falsches Limit.
    pub fn planeintraege(
        &self,
        abrufer: &[Arc<dyn Abrufer>],
    ) -> Result<Vec<Planeintrag>, KonfigFehler> {
        let mut eintraege = Vec::new();
        let mut fehler = Vec::new();
        for a in abrufer {
            let id = a.quelle_id();
            let Some(q) = self.quelle.get(id) else {
                tracing::warn!(quelle = id, "Abrufer ohne Konfiguration, nicht eingeplant");
                continue;
            };
            if q.anbieter != a.anbieter() {
                fehler.push(format!(
                    "quelle.{id}: Anbieter '{}' passt nicht zum Abrufer ('{}')",
                    q.anbieter,
                    a.anbieter()
                ));
                continue;
            }
            if !q.aktiv {
                continue;
            }
            let saetze = if q.parametersaetze.is_empty() {
                vec![Value::Object(Default::default())]
            } else {
                q.parametersaetze.clone()
            };
            for parametersatz in saetze {
                eintraege.push(Planeintrag {
                    abrufer: Arc::clone(a),
                    takt: Duration::from_secs(q.takt_s),
                    parametersatz,
                });
            }
        }
        for id in self.quelle.keys() {
            if !abrufer.iter().any(|a| a.quelle_id() == id) {
                tracing::info!(quelle = %id, "konfiguriert, aber noch kein Abrufer");
            }
        }
        if fehler.is_empty() {
            Ok(eintraege)
        } else {
            Err(KonfigFehler::Ungueltig(fehler))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use abrufer::fake::{FakeAbrufer, Protokoll};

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

    #[test]
    fn beispielkonfiguration_ist_gueltig() {
        let k = Konfig::aus_text(&beispiel()).unwrap();
        assert_eq!(k.quelle.len(), 10);
        // Ohne Betreiberangaben: keine SearXNG-Instanz, SEC mit Standard-UA.
        assert_eq!(k.quelle["news_searxng"].url, None);
        assert_eq!(k.quelle["sec_8k"].user_agent, None);
        assert_eq!(k.quelle["cloudflare_radar"].parametersaetze.len(), 8);
        assert_eq!(k.quelle["sec_8k"].parametersaetze.len(), 6);
        assert_eq!(k.allgemein.rohablage, Path::new("/var/lib/quellwerk/roh"));
        assert_eq!(k.allgemein.rohdatei_aufbewahrung_tage, 90);
        assert_eq!(k.allgemein.intake_aufbewahrung_tage, 30);
        assert_eq!(k.allgemein.anfrage_aufbewahrung_tage, 180);
        let nvd = &k.anbieter["nist"];
        assert_eq!((nvd.anfragen, nvd.fenster_s), (50, 30));
        assert_eq!(k.quelle["cisa_kev"].stufe(), Some(modell::Quellstufe::A));
        assert_eq!(k.quelle["cloudflare_radar"].stufe(), None);
    }

    #[test]
    fn unbekannter_anbieter_wird_abgelehnt() {
        let e = Konfig::aus_text(
            "[anbieter.a]\nanfragen = 1\nfenster_s = 1\n\n[quelle.x]\nanbieter = \"b\"\ntakt_s = 60\n",
        )
        .unwrap_err();
        assert!(e.to_string().contains("Anbieter 'b' fehlt"), "{e}");
    }

    #[test]
    fn url_und_user_agent_werden_geprueft() {
        let mit = |zeile: &str| {
            Konfig::aus_text(&format!(
                "[anbieter.a]\nanfragen = 1\nfenster_s = 1\n\n[quelle.x]\nanbieter = \"a\"\ntakt_s = 60\n{zeile}\n"
            ))
        };
        let k = mit("url = \"https://suche.example\"\nuser_agent = \"Betrieb admin@example.org\"")
            .unwrap();
        assert_eq!(k.quelle["x"].url.as_deref(), Some("https://suche.example"));
        for falsch in [
            "url = \"ftp://suche.example\"",
            "url = \"https://\"",
            "url = \"https://a b\"",
            "user_agent = \"  \"",
            "user_agent = \"a\\nb\"",
        ] {
            assert!(mit(falsch).is_err(), "{falsch}");
        }
    }

    #[test]
    fn api_ohne_tls_nur_loopback() {
        assert!(Konfig::aus_text("").is_ok());
        assert!(Konfig::aus_text("[api]\nadresse = \"[::1]:8470\"\n").is_ok());
        let e = Konfig::aus_text("[api]\nadresse = \"0.0.0.0:8470\"\n").unwrap_err();
        assert!(e.to_string().contains("ohne TLS"), "{e}");
        assert!(Konfig::aus_text("[api]\ntls_zertifikat = \"/x.pem\"\n").is_err());
        assert!(
            Konfig::aus_text(
                "[api]\nadresse = \"0.0.0.0:8470\"\ntls_zertifikat = \"/z.pem\"\n\
                 tls_schluessel = \"/s.pem\"\n"
            )
            .is_ok()
        );
    }

    #[test]
    fn api_grenzen_werden_geprueft() {
        let k = Konfig::aus_text("").unwrap();
        assert!(k.api.anfrage_frist_s > k.api.max_warten_s);
        assert!(Konfig::aus_text("[api]\nmax_verbindungen = 0\n").is_err());
        assert!(Konfig::aus_text("[api]\nmax_koerper_bytes = 0\n").is_err());
        let e = Konfig::aus_text("[api]\nmax_warten_s = 600\n").unwrap_err();
        assert!(e.to_string().contains("anfrage_frist_s"), "{e}");
        assert!(Konfig::aus_text("[api]\nmax_warten_s = 600\nanfrage_frist_s = 700\n").is_ok());
    }

    #[test]
    fn mcp_nur_freigegebene_quellen() {
        let text = |vc: &str| {
            format!(
                "[anbieter.a]\nanfragen = 1\nfenster_s = 1\n\n\
                 [quelle.cisa_kev]\nanbieter = \"a\"\ntakt_s = 60\n\n\
                 [quelle.intern_q]\nanbieter = \"a\"\ntakt_s = 60\nmcp = false\n\n\
                 [quelle.vulncheck_kev]\nanbieter = \"a\"\ntakt_s = 60\n{vc}\n"
            )
        };
        let k = Konfig::aus_text(&text("")).unwrap();
        assert_eq!(
            k.mcp_quellen().into_iter().collect::<Vec<_>>(),
            vec!["cisa_kev".to_owned()]
        );
        assert!(Konfig::aus_text(&text("mcp = false")).is_ok());
        let e = Konfig::aus_text(&text("mcp = true")).unwrap_err();
        assert!(e.to_string().contains("lizenziert"), "{e}");
    }

    #[test]
    fn unbekanntes_feld_wird_abgelehnt() {
        assert!(Konfig::aus_text("[allgemein]\nmax_abrufen = 3\n").is_err());
    }

    #[test]
    fn planeintraege_je_parametersatz() {
        let k = Konfig::aus_text(
            "[anbieter.cf]\nanfragen = 10\nfenster_s = 60\n\n\
             [quelle.radar]\nanbieter = \"cf\"\ntakt_s = 3600\n\
             parametersaetze = [{ pfad = \"layer7\" }, { pfad = \"layer3\" }]\n",
        )
        .unwrap();
        let p = Protokoll::neu();
        let passend: Arc<dyn Abrufer> = Arc::new(FakeAbrufer::neu("radar", "cf", 1, &p));
        let e = k.planeintraege(&[passend]).unwrap();
        assert_eq!(e.len(), 2);
        assert_eq!(e[1].parametersatz, serde_json::json!({"pfad": "layer3"}));
        assert_eq!(e[0].takt, Duration::from_secs(3600));

        let falsch: Arc<dyn Abrufer> = Arc::new(FakeAbrufer::neu("radar", "anders", 1, &p));
        assert!(k.planeintraege(&[falsch]).is_err());
    }
}
