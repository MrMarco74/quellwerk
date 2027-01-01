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
    /// Takt der Messung des Speicherbedarfs je Quelle (Platte, Datenbank).
    pub vermessen_takt_s: u64,
    /// Lokaler Eigenbetrieb: alle Quellen über MCP, auch solche mit
    /// `mcp = false` (grauzone, kommerziell). `nutzung`, `nutzung_hinweis`
    /// und `mcp` bleiben Kennzeichen; die Herkunft jeder Antwort nennt die
    /// `nutzung`. Fest gesperrte Quellen ([`MCP_GESPERRT`]) bleiben gesperrt.
    /// Standard: aus.
    pub eigenbetrieb: bool,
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
            vermessen_takt_s: 6 * 3600,
            eigenbetrieb: false,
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
    /// Takt in Sekunden; Pflicht für eingeplante Quellen (geprüft in
    /// [`Konfig::planeintraege`]). Quellen nur auf Anforderung haben keinen.
    pub takt_s: Option<u64>,
    /// Feste Abrufzeiten `HH:MM` in UTC zusätzlich zum Takt (z. B. `["01:00"]`):
    /// fällig, sobald seit dem letzten Erfolg eine davon verstrichen ist.
    /// Leer = nur Takt.
    #[serde(default)]
    pub uhrzeiten_utc: Vec<String>,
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
    /// [`MCP_GESPERRT`], die sich nicht freischalten lassen). Im
    /// Eigenbetrieb ([`Allgemein::eigenbetrieb`]) nur noch Kennzeichen.
    pub mcp: Option<bool>,
    /// Eigene, kurze Aufbewahrung der Rohdateien dieser Quelle in Tagen (z. B.
    /// EPSS: 7), ohne die Wochendatei des allgemeinen Aufräumens; die jüngste
    /// Datei bleibt immer. Fehlt = allgemeine Regel.
    pub rohdatei_aufbewahrung_tage: Option<u32>,
    /// Einordnung der Nutzung: `offen`, `kommerziell` oder `grauzone`
    /// ([`NUTZUNG_WERTE`]); fehlt = unbekannt. Nur zur Anzeige, unabhängig von
    /// `nutzungsbedingungen` (§11).
    pub nutzung: Option<String>,
    /// Kurze Begründung der Einordnung (Anzeige als Hinweis).
    pub nutzung_hinweis: Option<String>,
    /// Inhaltssuche erlaubt (`GET /v1/quellen/{quelle}/suche`, MCP `qw_suche`);
    /// Standard: nein. Nur für Quellen mit überschaubarem Bestand, deren Text
    /// durchsucht werden soll (Regelwerke).
    #[serde(default)]
    pub suche: bool,
    /// Nur Quellen auf Anforderung (`advisory_seite`): Standard-Höchstalter
    /// in Sekunden für Anforderungen ohne eigenes (jüngerer Bestand ⇒ kein
    /// neuer Abruf).
    pub hoechstalter_s: Option<u64>,
    /// Nur `advisory_seite`: erlaubte Ziel-Ports (Standard 80 und 443).
    pub erlaubte_ports: Option<Vec<u16>>,
    /// Größte ganz gelesene Antwort in Bytes. Bei `advisory_seite` die
    /// Grenze je abgerufener Seite (höchstens [`MAX_ANTWORT_BYTES_GRENZE`]),
    /// sonst Überschreibung von `quellen::standard_grenze` (höchstens
    /// [`MAX_ANTWORT_BYTES_GRENZE_ALLGEMEIN`]).
    pub max_antwort_bytes: Option<u64>,
    /// Nur `advisory_seite`: Gesamtzeit eines Abrufs samt Weiterleitungen.
    pub abruf_zeitlimit_s: Option<u64>,
    /// Nur `advisory_seite`: IPv6-Ziele zulassen (Standard: nein).
    pub ipv6: Option<bool>,
    /// Nur `advisory_seite`: zusätzlich gesperrte Netze in CIDR
    /// (eigene WAN-Adresse, delegiertes IPv6-Präfix).
    pub gesperrte_netze: Option<Vec<String>>,
    /// Nur `advisory_seite`: offene Intakes je Werkzeugschlüssel (Standard 5).
    pub max_offen_je_schluessel: Option<usize>,
}

/// Obergrenzen der Abrufgrenzen von `advisory_seite`.
pub const MAX_ANTWORT_BYTES_GRENZE: u64 = 32 * 1024 * 1024;
/// Obergrenze von `max_antwort_bytes` bei allen anderen Quellen.
pub const MAX_ANTWORT_BYTES_GRENZE_ALLGEMEIN: u64 = 4 * 1024 * 1024 * 1024;
pub const ABRUF_ZEITLIMIT_GRENZE_S: u64 = 300;
pub const MAX_OFFEN_JE_SCHLUESSEL_GRENZE: usize = 100;

/// Zulässige Werte von `nutzung`.
pub const NUTZUNG_WERTE: &[&str] = &["offen", "kommerziell", "grauzone"];

/// Quellen, die nie über MCP erscheinen: lizenzierte bis zur Entscheidung vor
/// Phase C (Entwurf §11, Plan S1-M7) und solche mit eigenen Betreiberdaten
/// (Shadowserver: Berichte zu eigenen Adressen).
pub const MCP_GESPERRT: &[&str] = &["vulncheck_kev", "shadowserver"];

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
    /// die nur noch in der Datenbank stehen) bleibt verborgen. Im
    /// Eigenbetrieb zählt `mcp = false` nicht, [`MCP_GESPERRT`] schon.
    pub fn mcp_quellen(&self) -> std::collections::BTreeSet<String> {
        let eigenbetrieb = self.allgemein.eigenbetrieb;
        self.quelle
            .iter()
            .filter(|(id, q)| {
                !MCP_GESPERRT.contains(&id.as_str()) && (eigenbetrieb || q.mcp.unwrap_or(true))
            })
            .map(|(id, _)| id.clone())
            .collect()
    }

    /// Quellen mit freigeschalteter Inhaltssuche (`suche = true`).
    pub fn suche_quellen(&self) -> std::collections::BTreeSet<String> {
        self.quelle
            .iter()
            .filter(|(_, q)| q.suche)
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
        if a.rueckoff_start_s == 0 || a.aufraeumen_takt_s == 0 || a.vermessen_takt_s == 0 {
            f.push(
                "allgemein: rueckoff_start_s, aufraeumen_takt_s und vermessen_takt_s müssen > 0 sein"
                    .into(),
            );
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
                    "quelle.{id}: gesperrte Quelle (Lizenz oder eigene Daten), mcp = true nicht zulässig"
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
            if q.takt_s == Some(0) {
                f.push(format!("quelle.{id}: takt_s muss > 0 sein"));
            }
            for u in &q.uhrzeiten_utc {
                if abrufer::uhrzeit_lesen(u).is_none() {
                    f.push(format!(
                        "quelle.{id}: uhrzeiten_utc '{u}' ist keine Uhrzeit HH:MM (00:00 bis 23:59)"
                    ));
                }
            }
            if q.rohdatei_aufbewahrung_tage == Some(0) {
                f.push(format!(
                    "quelle.{id}: rohdatei_aufbewahrung_tage muss > 0 sein"
                ));
            }
            if let Some(n) = &q.nutzung
                && !NUTZUNG_WERTE.contains(&n.as_str())
            {
                f.push(format!(
                    "quelle.{id}: nutzung nur offen, kommerziell oder grauzone"
                ));
            }
            if let Some(h) = &q.nutzung_hinweis
                && (h.trim().is_empty()
                    || h.chars().count() > 300
                    || h.chars().any(char::is_control))
            {
                f.push(format!(
                    "quelle.{id}: nutzung_hinweis leer, länger als 300 Zeichen oder mit Steuerzeichen"
                ));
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
            if q.hoechstalter_s == Some(0) {
                f.push(format!("quelle.{id}: hoechstalter_s muss > 0 sein"));
            }
            if let Some(p) = &q.erlaubte_ports
                && (p.is_empty() || p.contains(&0))
            {
                f.push(format!(
                    "quelle.{id}: erlaubte_ports darf nicht leer sein und keine 0 enthalten"
                ));
            }
            let bytes_grenze = if id == "advisory_seite" {
                MAX_ANTWORT_BYTES_GRENZE
            } else {
                MAX_ANTWORT_BYTES_GRENZE_ALLGEMEIN
            };
            if q.max_antwort_bytes
                .is_some_and(|b| b == 0 || b > bytes_grenze)
            {
                f.push(format!(
                    "quelle.{id}: max_antwort_bytes muss zwischen 1 und {bytes_grenze} liegen"
                ));
            }
            if q.abruf_zeitlimit_s
                .is_some_and(|s| s == 0 || s > ABRUF_ZEITLIMIT_GRENZE_S)
            {
                f.push(format!(
                    "quelle.{id}: abruf_zeitlimit_s muss zwischen 1 und {ABRUF_ZEITLIMIT_GRENZE_S} liegen"
                ));
            }
            for n in q.gesperrte_netze.iter().flatten() {
                if let Err(e) = n.parse::<abrufer::zielpruefung::Netz>() {
                    f.push(format!("quelle.{id}: gesperrte_netze: {e}"));
                }
            }
            if q.max_offen_je_schluessel
                .is_some_and(|n| n == 0 || n > MAX_OFFEN_JE_SCHLUESSEL_GRENZE)
            {
                f.push(format!(
                    "quelle.{id}: max_offen_je_schluessel muss zwischen 1 und {MAX_OFFEN_JE_SCHLUESSEL_GRENZE} liegen"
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
            je_quelle: self
                .quelle
                .iter()
                .filter_map(|(id, q)| q.rohdatei_aufbewahrung_tage.map(|t| (id.clone(), t)))
                .collect(),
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
    /// Aktive, konfigurierte Abrufer, die nur auf Anforderung laufen (für
    /// `Planer::anmelden`; eingeplante meldet `Planer::starten` selbst an).
    /// Der Anbieter ist in [`Konfig::planeintraege`] geprüft.
    pub fn auf_anforderung(&self, abrufer: &[Arc<dyn Abrufer>]) -> Vec<Arc<dyn Abrufer>> {
        abrufer
            .iter()
            .filter(|a| a.nur_auf_anforderung())
            .filter(|a| {
                self.quelle
                    .get(a.quelle_id())
                    .is_some_and(|q| q.aktiv && q.anbieter == a.anbieter())
            })
            .cloned()
            .collect()
    }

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
            // Quellen nur auf Anforderung (Intake) haben keinen Takt; der
            // Dienst meldet sie über `auf_anforderung` beim Planer an.
            if !q.aktiv || a.nur_auf_anforderung() {
                continue;
            }
            let Some(takt_s) = q.takt_s else {
                fehler.push(format!("quelle.{id}: takt_s fehlt"));
                continue;
            };
            let saetze = if q.parametersaetze.is_empty() {
                vec![Value::Object(Default::default())]
            } else {
                q.parametersaetze.clone()
            };
            for parametersatz in saetze {
                eintraege.push(Planeintrag {
                    abrufer: Arc::clone(a),
                    takt: Duration::from_secs(takt_s),
                    // in pruefen() validiert
                    uhrzeiten: q
                        .uhrzeiten_utc
                        .iter()
                        .filter_map(|u| abrufer::uhrzeit_lesen(u))
                        .collect(),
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
        assert_eq!(k.quelle.len(), 56);
        // Exploit- und Prüf-Hinweise: offene Lizenzen, täglich, eigener
        // Anbieter je Host (nicht das Kontingent der GitHub-REST-API):
        // raw.githubusercontent.com = github_raw, codeload.github.com =
        // github_archiv.
        for (id, an, stufe) in [
            ("exploitdb", "gitlab_com", modell::Quellstufe::B),
            ("metasploit", "github_raw", modell::Quellstufe::B),
            ("poc_github", "github_archiv", modell::Quellstufe::C),
            ("nuclei_templates", "github_raw", modell::Quellstufe::B),
        ] {
            let q = &k.quelle[id];
            assert_eq!(q.anbieter, an, "{id}");
            assert_eq!(q.stufe(), Some(stufe), "{id}");
            assert_eq!(q.nutzung.as_deref(), Some("offen"), "{id}");
            assert_eq!(q.takt_s, Some(86400), "{id}");
            assert!(q.parametersaetze.is_empty(), "{id}");
            assert_eq!(k.anbieter[an].parallel, 1);
        }
        // Herkunft und Betrug: EUVD-KEV beim gedrosselten Anbieter der EUVD.
        for (id, an, nutzung, stufe, takt) in [
            (
                "euvd_kev",
                "enisa",
                "grauzone",
                modell::Quellstufe::B,
                86400,
            ),
            (
                "hibp_breaches",
                "hibp",
                "offen",
                modell::Quellstufe::B,
                86400,
            ),
            ("ezb_betrug", "ezb", "offen", modell::Quellstufe::A, 604_800),
        ] {
            let q = &k.quelle[id];
            assert_eq!(q.anbieter, an, "{id}");
            assert_eq!(q.nutzung.as_deref(), Some(nutzung), "{id}");
            assert_eq!(q.stufe(), Some(stufe), "{id}");
            assert_eq!(q.takt_s, Some(takt), "{id}");
            assert!(q.parametersaetze.is_empty(), "{id}");
            assert_eq!(k.anbieter[an].parallel, 1, "{id}");
        }
        // Kataloge: täglich um 01:00 UTC, offen, über MCP abrufbar.
        for id in ["ssvc_certcc", "cwe", "mitre_attack"] {
            let q = &k.quelle[id];
            assert_eq!(q.takt_s, Some(86400), "{id}");
            assert_eq!(q.stufe(), Some(modell::Quellstufe::B), "{id}");
            assert_eq!(q.nutzung.as_deref(), Some("offen"), "{id}");
            assert!(k.mcp_quellen().contains(id), "{id}");
        }
        assert_eq!(k.quelle["cwe"].anbieter, "mitre");
        assert_eq!(k.anbieter["github_raw"].parallel, 1);
        let att = &k.quelle["mitre_attack"];
        assert_eq!(att.anbieter, "github_raw");
        assert_eq!(att.parametersaetze.len(), 3);
        // Anreicherung: Vulnrichment (CC0) und endoflife.date (MIT) offen,
        // Project Zero, Repology und Sekoia AI Threat Watch ohne Datenlizenz;
        // Repology nur auf Anforderung.
        for (id, an, nutzung, stufe) in [
            (
                "vulnrichment",
                "github_archiv",
                "offen",
                modell::Quellstufe::A,
            ),
            ("p0_itw", "project_zero", "grauzone", modell::Quellstufe::B),
            (
                "ai_threat_watch",
                "sekoia",
                "grauzone",
                modell::Quellstufe::C,
            ),
            ("endoflife", "endoflife", "offen", modell::Quellstufe::B),
            ("repology", "repology", "grauzone", modell::Quellstufe::B),
        ] {
            let q = &k.quelle[id];
            assert_eq!(q.anbieter, an, "{id}");
            assert_eq!(q.nutzung.as_deref(), Some(nutzung), "{id}");
            assert_eq!(q.stufe(), Some(stufe), "{id}");
            assert_eq!(k.anbieter[an].parallel, 1, "{id}");
        }
        assert!(k.quelle["repology"].parametersaetze.is_empty());
        assert_eq!(k.quelle["repology"].takt_s, None);
        assert_eq!(
            (
                k.anbieter["repology"].anfragen,
                k.anbieter["repology"].fenster_s
            ),
            (1, 2)
        );
        assert_eq!(
            k.quelle["vulnrichment"].parametersaetze,
            [serde_json::json!({"art": "geaendert", "tage": 2, "ueberlappung_s": 3600})]
        );
        let ics = &k.quelle["cisa_ics_csaf"];
        assert_eq!(
            (ics.anbieter.as_str(), ics.takt_s),
            ("github_raw", Some(7200))
        );
        assert_eq!(ics.nutzung.as_deref(), Some("offen"));
        assert_eq!(ics.stufe(), Some(modell::Quellstufe::A));
        assert_eq!(k.anbieter["github_raw"].parallel, 1);
        let rss = &k.quelle["rss"];
        assert_eq!((rss.anbieter.as_str(), rss.takt_s), ("rss", Some(3600)));
        assert_eq!(rss.nutzung.as_deref(), Some("grauzone"));
        assert_eq!(rss.stufe(), Some(modell::Quellstufe::C));
        // Hersteller ohne geprüfte Bedingungen: grauzone, eigener Anbieter mit
        // einer Anfrage gleichzeitig; Broadcom je Segment ein Satz.
        for (id, an) in [
            ("cisco_psirt", "cisco"),
            ("broadcom_vmsa", "broadcom"),
            ("fortinet_psirt", "fortinet"),
            ("oracle_cpu", "oracle"),
            ("ivanti_advisory", "ivanti"),
        ] {
            let q = &k.quelle[id];
            assert_eq!(q.anbieter, an);
            assert_eq!(q.stufe(), Some(modell::Quellstufe::A));
            assert_eq!(q.nutzung.as_deref(), Some("grauzone"));
            assert_eq!(k.anbieter[an].parallel, 1);
        }
        // Lizenz zweifelhaft: nicht über MCP.
        for id in ["fortinet_psirt", "oracle_cpu", "ivanti_advisory"] {
            assert_eq!(k.quelle[id].mcp, Some(false), "{id}");
        }
        assert_eq!(k.quelle["cisco_psirt"].takt_s, Some(7200));
        let vmsa = &k.quelle["broadcom_vmsa"];
        assert_eq!(vmsa.takt_s, Some(21600));
        assert_eq!(vmsa.parametersaetze.len(), 4);
        assert!(vmsa.parametersaetze.iter().all(|p| p["art"] == "aktuell"));
        // CSAF: BSI offen, Hersteller aus dem Aggregator grauzone; je
        // Herausgeber ein Satz, Red Hat und BSI nie über den Aggregator.
        assert_eq!(k.quelle["bsi_wid"].nutzung.as_deref(), Some("offen"));
        assert_eq!(k.anbieter["bsi"].parallel, 1);
        let agg = &k.quelle["csaf_aggregator"];
        assert_eq!(agg.nutzung.as_deref(), Some("grauzone"));
        assert_eq!(k.anbieter["csaf"].parallel, 1);
        let herausgeber: Vec<&str> = agg
            .parametersaetze
            .iter()
            .map(|p| p["herausgeber"].as_str().unwrap())
            .collect();
        assert_eq!(herausgeber, ["siemens", "se", "abb", "paloaltonetworks"]);
        // Feste Abrufzeit 01:00 UTC für den Wochenbericht von Cyberlage.
        let mit_uhrzeit: Vec<&str> = k
            .quelle
            .iter()
            .filter(|(_, q)| !q.uhrzeiten_utc.is_empty())
            .map(|(id, q)| {
                assert_eq!(q.uhrzeiten_utc, ["01:00"], "{id}");
                id.as_str()
            })
            .collect();
        assert_eq!(
            mit_uhrzeit,
            [
                "broadcom_vmsa",
                "bsi_wid",
                "cisa_kev",
                "cloudflare_radar",
                "csaf_aggregator",
                "cwe",
                "endoflife",
                "epss",
                "euvd",
                "euvd_exploited",
                "euvd_kev",
                "exploitdb",
                "feodo",
                "fortinet_psirt",
                "ghsa",
                "hibp_breaches",
                "konbriefing",
                "malwarebazaar",
                "metasploit",
                "mitre_attack",
                "msrc",
                "nuclei_templates",
                "oracle_cpu",
                "poc_github",
                "ransomlook",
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
        // abuse.ch: ein gemeinsamer Anbieter mit einer Anfrage gleichzeitig.
        // ThreatFox, URLhaus und MalwareBazaar sind laut Bedingungen nur
        // nicht-kommerziell frei: kommerziell und nicht über MCP. Feodo ist CC0.
        assert_eq!(k.anbieter["abusech"].parallel, 1);
        for id in ["threatfox", "urlhaus", "malwarebazaar"] {
            let q = &k.quelle[id];
            assert_eq!(q.anbieter, "abusech", "{id}");
            assert_eq!(q.nutzung.as_deref(), Some("kommerziell"), "{id}");
            assert_eq!(q.mcp, Some(false), "{id}");
            // Im Takt nur kleine Exporte; URLhaus holt das ZIP (recent.csv ist
            // dort zu groß), aber immer mit mitlaufendem Fenster.
            if id == "urlhaus" {
                assert_eq!(
                    q.parametersaetze,
                    [serde_json::json!({ "art": "voll", "tage": 14, "max": 500_000 })]
                );
            } else {
                assert!(q.parametersaetze.iter().all(|p| p["art"] == "aktuell"));
            }
        }
        assert_eq!(k.quelle["feodo"].anbieter, "abusech");
        assert_eq!(k.quelle["feodo"].nutzung.as_deref(), Some("offen"));
        // Quellen mit Zugangsschlüssel: nie über MCP, GreyNoise nur auf
        // Anforderung (ohne takt_s, wie advisory_seite und repology).
        for id in ["otx", "greynoise", "shadowserver"] {
            assert_eq!(k.quelle[id].mcp, Some(false), "{id}");
        }
        assert_eq!(k.quelle["greynoise"].takt_s, None);
        for id in [
            "otx",
            "greynoise",
            "shadowserver",
            "repology",
            "advisory_seite",
        ] {
            assert!(k.quelle[id].aktiv, "{id}");
        }
        // Advisory-Seiten: nur auf Anforderung, nicht über MCP, Grenzen gesetzt.
        let adv = &k.quelle["advisory_seite"];
        assert_eq!(adv.mcp, Some(false));
        assert_eq!(adv.takt_s, None);
        assert_eq!(adv.nutzung.as_deref(), Some("grauzone"));
        assert_eq!(adv.hoechstalter_s, Some(86400));
        assert_eq!(adv.erlaubte_ports.as_deref(), Some(&[80, 443][..]));
        assert_eq!(adv.max_antwort_bytes, Some(2 * 1024 * 1024));
        assert_eq!(adv.abruf_zeitlimit_s, Some(20));
        assert_eq!(adv.ipv6, Some(false));
        assert_eq!(adv.gesperrte_netze.as_deref(), Some(&[][..]));
        assert_eq!(adv.max_offen_je_schluessel, Some(5));
        assert_eq!(adv.rohdatei_aufbewahrung_tage, Some(30));
        // Eigenbetrieb: auch mcp = false über MCP, fest gesperrte nie.
        assert!(k.allgemein.eigenbetrieb);
        assert!(k.mcp_quellen().contains("advisory_seite"));
        assert!(!k.mcp_quellen().contains("vulncheck_kev"));
        assert!(!k.mcp_quellen().contains("shadowserver"));
        // Ohne Betreiberangaben: keine SearXNG-Instanz, SEC mit Standard-UA.
        assert_eq!(k.quelle["news_searxng"].url, None);
        assert_eq!(k.quelle["sec_8k"].user_agent, None);
        assert_eq!(k.quelle["cloudflare_radar"].parametersaetze.len(), 8);
        assert_eq!(k.quelle["sec_8k"].parametersaetze.len(), 6);
        assert_eq!(k.allgemein.rohablage, Path::new("/var/lib/quellwerk/roh"));
        assert_eq!(k.allgemein.rohdatei_aufbewahrung_tage, 90);
        assert_eq!(k.allgemein.intake_aufbewahrung_tage, 30);
        assert_eq!(k.allgemein.anfrage_aufbewahrung_tage, 180);
        assert_eq!(
            k.aufbewahrung().je_quelle,
            [
                ("advisory_seite".to_owned(), 30),
                ("epss".to_owned(), 7),
                ("poc_github".to_owned(), 14),
                ("sigmahq".to_owned(), 14),
                ("signature_base".to_owned(), 14)
            ]
        );
        // Inhaltssuche für Regelwerke, Exploit- und Prüf-Hinweise, ATT&CK,
        // die Sicherheits-Feeds, OTX und ThreatFox; im Eigenbetrieb alle
        // über MCP, auch die mit mcp = false.
        let suche: Vec<String> = k.suche_quellen().into_iter().collect();
        assert_eq!(
            suche,
            [
                "exploitdb",
                "metasploit",
                "mitre_attack",
                "nuclei_templates",
                "otx",
                "rss",
                "sigmahq",
                "signature_base",
                "threatfox"
            ]
        );
        assert!(suche.iter().all(|q| k.mcp_quellen().contains(q)));
        assert_eq!(k.quelle["threatfox"].mcp, Some(false));
        assert!(k.mcp_quellen().contains("sigmahq") && k.mcp_quellen().contains("signature_base"));
        assert_eq!(k.quelle["sigmahq"].anbieter, "github_archiv");
        assert_eq!(k.anbieter["github_archiv"].parallel, 1);
        assert_eq!(k.quelle["epss"].stufe(), None);
        let nvd = &k.anbieter["nist"];
        assert_eq!((nvd.anfragen, nvd.fenster_s), (50, 30));
        assert_eq!(k.quelle["cisa_kev"].stufe(), Some(modell::Quellstufe::A));
        assert_eq!(k.quelle["cloudflare_radar"].stufe(), None);
        assert_eq!(k.quelle["msrc"].stufe(), Some(modell::Quellstufe::A));
        assert_eq!(k.quelle["ubuntu_usn"].stufe(), Some(modell::Quellstufe::A));
        assert_eq!(k.quelle["euvd"].stufe(), Some(modell::Quellstufe::B));
        assert_eq!(
            k.quelle["euvd_exploited"].stufe(),
            Some(modell::Quellstufe::B)
        );
        assert_eq!(k.anbieter["microsoft"].parallel, 1);
        // Debian in fünf Teilen (Speicher), Alpine je unterstütztem Zweig.
        let debian = &k.quelle["debian_tracker"];
        assert_eq!(debian.stufe(), Some(modell::Quellstufe::A));
        assert_eq!(debian.parametersaetze.len(), 5);
        assert!(
            debian.parametersaetze.iter().all(
                |p| p["teile"] == 5 && p["teil"].as_u64().is_some_and(|t| (1..=5).contains(&t))
            )
        );
        assert_eq!(k.anbieter["debian"].parallel, 1);
        let alpine = &k.quelle["alpine_secdb"];
        assert_eq!(alpine.stufe(), Some(modell::Quellstufe::A));
        assert!(alpine.parametersaetze.iter().any(|p| p["zweig"] == "edge"));
        // Red Hat: Byte-Grenze je Abruf setzt nacheinander geholte Dokumente voraus.
        assert_eq!(k.anbieter["redhat"].parallel, 1);
        for id in ["rhel_csaf", "rhel_vex"] {
            assert_eq!(k.quelle[id].anbieter, "redhat");
            assert_eq!(k.quelle[id].parametersaetze.len(), 1);
        }
        assert_eq!(k.quelle["osv"].parametersaetze.len(), 8);
        assert_eq!(k.quelle["osv"].stufe(), Some(modell::Quellstufe::B));
        assert_eq!(k.quelle["ghsa"].parametersaetze.len(), 1);
        assert_eq!(k.quelle["ghsa"].anbieter, "github");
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
    fn uhrzeiten_utc_werden_geprueft() {
        let mit = |zeile: &str| {
            Konfig::aus_text(&format!(
                "[anbieter.a]\nanfragen = 1\nfenster_s = 1\n\n[quelle.x]\nanbieter = \"a\"\ntakt_s = 60\n{zeile}\n"
            ))
        };
        assert!(mit("").unwrap().quelle["x"].uhrzeiten_utc.is_empty());
        let k = mit("uhrzeiten_utc = [\"01:00\", \"23:59\", \"00:00\"]").unwrap();
        assert_eq!(k.quelle["x"].uhrzeiten_utc, ["01:00", "23:59", "00:00"]);
        for falsch in [
            "\"1:00\"",
            "\"24:00\"",
            "\"01:60\"",
            "\"01:00:00\"",
            "\" 01:00\"",
            "\"\"",
        ] {
            let e = mit(&format!("uhrzeiten_utc = [{falsch}]")).unwrap_err();
            assert!(e.to_string().contains("uhrzeiten_utc"), "{falsch}: {e}");
        }
        assert!(mit("uhrzeiten_utc = \"01:00\"").is_err(), "nur als Liste");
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
        assert!(e.to_string().contains("gesperrte Quelle"), "{e}");
        // Shadowserver (eigene Adressen) ist ebenso fest gesperrt, auch ohne
        // Eintrag mcp.
        let ss = |z: &str| {
            format!(
                "[anbieter.a]\nanfragen = 1\nfenster_s = 1\n\n\
                 [quelle.shadowserver]\nanbieter = \"a\"\ntakt_s = 60\n{z}\n"
            )
        };
        assert!(Konfig::aus_text(&ss("mcp = true")).is_err());
        assert!(Konfig::aus_text(&ss("")).unwrap().mcp_quellen().is_empty());
    }

    #[test]
    fn eigenbetrieb_gibt_mcp_false_frei() {
        let text = |eigen: &str| {
            format!(
                "[allgemein]\n{eigen}\n\n[anbieter.a]\nanfragen = 1\nfenster_s = 1\n\n\
                 [quelle.cisa_kev]\nanbieter = \"a\"\ntakt_s = 60\n\n\
                 [quelle.intern_q]\nanbieter = \"a\"\ntakt_s = 60\nmcp = false\n\
                 nutzung = \"kommerziell\"\nsuche = true\n\n\
                 [quelle.vulncheck_kev]\nanbieter = \"a\"\ntakt_s = 60\n\n\
                 [quelle.shadowserver]\nanbieter = \"a\"\ntakt_s = 60\n"
            )
        };
        let mcp = |eigen: &str| {
            let k = Konfig::aus_text(&text(eigen)).unwrap();
            k.mcp_quellen().into_iter().collect::<Vec<_>>()
        };
        // Standard aus: mcp = false sperrt.
        assert_eq!(mcp(""), ["cisa_kev"]);
        assert_eq!(mcp("eigenbetrieb = false"), ["cisa_kev"]);
        // Eigenbetrieb: auch mcp = false, die fest gesperrten nicht.
        assert_eq!(mcp("eigenbetrieb = true"), ["cisa_kev", "intern_q"]);
        let k = Konfig::aus_text(&text("eigenbetrieb = true")).unwrap();
        assert!(k.suche_quellen().contains("intern_q"));
        assert_eq!(k.quelle["intern_q"].mcp, Some(false));
    }

    #[test]
    fn beispiel_ordnet_jede_quelle_ein() {
        let k = Konfig::aus_text(&beispiel()).unwrap();
        assert!(k.quelle.len() >= 52);
        for (id, q) in &k.quelle {
            assert!(q.nutzung.is_some(), "quelle.{id} ohne nutzung");
            assert!(
                q.nutzung_hinweis.is_some(),
                "quelle.{id} ohne nutzung_hinweis"
            );
        }
        assert_eq!(
            k.quelle["vulncheck_kev"].nutzung.as_deref(),
            Some("kommerziell")
        );
        assert_eq!(k.quelle["euvd"].nutzung.as_deref(), Some("grauzone"));
    }

    #[test]
    fn nutzung_wird_geprueft() {
        let text = |zeile: &str| {
            format!(
                "[anbieter.a]\nanfragen = 1\nfenster_s = 1\n\n\
                 [quelle.q]\nanbieter = \"a\"\ntakt_s = 60\n{zeile}\n"
            )
        };
        assert!(Konfig::aus_text(&text("")).is_ok(), "Feld ist optional");
        for w in NUTZUNG_WERTE {
            assert!(Konfig::aus_text(&text(&format!("nutzung = \"{w}\""))).is_ok());
        }
        let e = Konfig::aus_text(&text("nutzung = \"frei\"")).unwrap_err();
        assert!(e.to_string().contains("nutzung nur"), "{e}");
        assert!(Konfig::aus_text(&text("nutzung = \"unbekannt\"")).is_err());
        assert!(Konfig::aus_text(&text("nutzung_hinweis = \"  \"")).is_err());
        assert!(Konfig::aus_text(&text("nutzung_hinweis = \"a\\nb\"")).is_err());
        let lang = "x".repeat(301);
        assert!(Konfig::aus_text(&text(&format!("nutzung_hinweis = \"{lang}\""))).is_err());
        assert!(Konfig::aus_text(&text("nutzung_hinweis = \"CC0, geprüft\"")).is_ok());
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
             uhrzeiten_utc = [\"01:00\", \"13:30\"]\n\
             parametersaetze = [{ pfad = \"layer7\" }, { pfad = \"layer3\" }]\n",
        )
        .unwrap();
        let p = Protokoll::neu();
        let passend: Arc<dyn Abrufer> = Arc::new(FakeAbrufer::neu("radar", "cf", 1, &p));
        let e = k.planeintraege(&[passend]).unwrap();
        assert_eq!(e.len(), 2);
        assert_eq!(e[1].parametersatz, serde_json::json!({"pfad": "layer3"}));
        assert_eq!(e[0].takt, Duration::from_secs(3600));
        let erwartet = [
            time::Time::from_hms(1, 0, 0).unwrap(),
            time::Time::from_hms(13, 30, 0).unwrap(),
        ];
        assert_eq!(e[1].uhrzeiten, erwartet);

        let falsch: Arc<dyn Abrufer> = Arc::new(FakeAbrufer::neu("radar", "anders", 1, &p));
        assert!(k.planeintraege(&[falsch]).is_err());
    }

    #[test]
    fn auf_anforderung_nicht_eingeplant_aber_angemeldet() {
        use abrufer::quellen::{AdvisoryKonfig, AdvisorySeite};
        let text = |aktiv: bool| {
            format!(
                "[anbieter.adv]\nanfragen = 10\nfenster_s = 60\n\n\
                 [quelle.advisory_seite]\nanbieter = \"adv\"\naktiv = {aktiv}\n\n\
                 [quelle.radar]\nanbieter = \"adv\"\ntakt_s = 3600\n"
            )
        };
        let p = Protokoll::neu();
        let adv: Arc<dyn Abrufer> = Arc::new(
            AdvisorySeite::neu("advisory_seite", "adv", AdvisoryKonfig::default()).unwrap(),
        );
        let radar: Arc<dyn Abrufer> = Arc::new(FakeAbrufer::neu("radar", "adv", 1, &p));
        let alle = [adv, radar];
        let k = Konfig::aus_text(&text(true)).unwrap();
        let e = k.planeintraege(&alle).unwrap();
        assert_eq!(e.len(), 1);
        // Eingeplante Quelle ohne takt_s: Fehler.
        let ohne = Konfig::aus_text(&text(true).replace("takt_s = 3600\n", "")).unwrap();
        assert!(ohne.planeintraege(&alle).is_err());
        assert_eq!(e[0].abrufer.quelle_id(), "radar");
        let an = k.auf_anforderung(&alle);
        assert_eq!(an.len(), 1);
        assert_eq!(an[0].quelle_id(), "advisory_seite");
        // Inaktiv: weder eingeplant noch angemeldet (Intake = unbekannte Quelle).
        let k = Konfig::aus_text(&text(false)).unwrap();
        assert!(k.auf_anforderung(&alle).is_empty());
        // Falscher Anbieter: nicht angemeldet.
        let k = Konfig::aus_text(&text(true)).unwrap();
        let anders: Arc<dyn Abrufer> = Arc::new(
            AdvisorySeite::neu("advisory_seite", "anders", AdvisoryKonfig::default()).unwrap(),
        );
        assert!(k.auf_anforderung(&[anders]).is_empty());
    }

    #[test]
    fn abrufgrenzen_werden_geprueft() {
        let mit = |zeile: &str| {
            Konfig::aus_text(&format!(
                "[anbieter.a]\nanfragen = 1\nfenster_s = 1\n\n\
                 [quelle.advisory_seite]\nanbieter = \"a\"\ntakt_s = 60\n{zeile}\n"
            ))
        };
        assert!(mit("hoechstalter_s = 3600\nerlaubte_ports = [443, 8443]\nmax_antwort_bytes = 1000\nabruf_zeitlimit_s = 10").is_ok());
        assert!(mit("ipv6 = true\ngesperrte_netze = [\"203.0.113.7/32\", \"2001:db8:1::/48\", \"198.51.100.1\"]\nmax_offen_je_schluessel = 3").is_ok());
        for falsch in [
            "hoechstalter_s = 0",
            "erlaubte_ports = []",
            "erlaubte_ports = [443, 0]",
            "max_antwort_bytes = 0",
            "max_antwort_bytes = 33554433",
            "abruf_zeitlimit_s = 0",
            "abruf_zeitlimit_s = 301",
            "erlaubte_ports = [70000]",
            "ausnahmen = [\"127.0.0.1\"]",
            "gesperrte_netze = [\"kein-netz\"]",
            "gesperrte_netze = [\"192.0.2.20/33\"]",
            "gesperrte_netze = [\"0.0.0.0/0\"]",
            "max_offen_je_schluessel = 0",
            "max_offen_je_schluessel = 101",
            "ipv6 = \"ja\"",
        ] {
            assert!(mit(falsch).is_err(), "{falsch}");
        }
    }
    #[test]
    fn antwortgrenze_anderer_quellen() {
        let mit = |zeile: &str| {
            Konfig::aus_text(&format!(
                "[anbieter.a]\nanfragen = 1\nfenster_s = 1\n\n\
                 [quelle.malwarebazaar]\nanbieter = \"a\"\ntakt_s = 60\n{zeile}\n"
            ))
        };
        // Über der advisory_seite-Grenze ist hier erlaubt.
        assert!(mit("max_antwort_bytes = 2147483648").is_ok());
        assert!(mit("max_antwort_bytes = 0").is_err());
        assert!(mit("max_antwort_bytes = 4294967297").is_err());
    }
}
