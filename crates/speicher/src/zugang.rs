//! Zugangsdaten der Quellen (Token, API-Schlüssel), verschlüsselt in der
//! Datenbank (`quellzugang`, siehe `0009_zugaenge.sql`).
//!
//! Verschlüsselt wird mit ChaCha20-Poly1305 (ring), je Wert mit zufälliger
//! 12-Byte-Nonce. Die Quellkennung ist als zusätzliche Daten (AAD) gebunden:
//! Wer Zeilen in der Datenbank vertauscht, bekommt einen Entschlüsselungsfehler
//! statt des Tokens einer anderen Quelle. Der Hauptschlüssel (32 Byte, 64
//! Hex-Zeichen) kommt aus `QUELLWERK_ZUGANGSSCHLUESSEL` und liegt nie in der
//! Datenbank.
//!
//! Klartexte stecken in [`Klartext`]: `Debug` zeigt sie nie, es gibt kein
//! `Display`. Fehlertexte nennen höchstens die Quellkennung, nie einen Wert.
//! (Der Speicher wird nicht überschrieben, `zeroize` ist hier nicht im Einsatz.)

use std::collections::HashMap;

use ring::aead::{self, Aad, LessSafeKey, Nonce, UnboundKey};
use ring::rand::{SecureRandom, SystemRandom};
use time::OffsetDateTime;

use crate::{Ergebnis, Speicher};

/// Umgebungsvariable des Hauptschlüssels (64 Hex-Zeichen).
pub const UMGEBUNG_ZUGANGSSCHLUESSEL: &str = "QUELLWERK_ZUGANGSSCHLUESSEL";

pub const UMGEBUNG_VULNCHECK: &str = "QUELLWERK_VULNCHECK_TOKEN";
pub const UMGEBUNG_NVD: &str = "QUELLWERK_NVD_API_KEY";
pub const UMGEBUNG_CLOUDFLARE: &str = "QUELLWERK_CLOUDFLARE_TOKEN";
pub const UMGEBUNG_GITHUB: &str = "QUELLWERK_GITHUB_TOKEN";
pub const UMGEBUNG_ABUSECH: &str = "QUELLWERK_ABUSECH_AUTH_KEY";
pub const UMGEBUNG_OTX: &str = "QUELLWERK_OTX_API_KEY";
pub const UMGEBUNG_GREYNOISE: &str = "QUELLWERK_GREYNOISE_API_KEY";
/// Schlüssel und Secret in einem Wert: `<schlüssel>:<secret>`.
pub const UMGEBUNG_SHADOWSERVER: &str = "QUELLWERK_SHADOWSERVER_ZUGANG";

/// Längster erlaubter Wert (Zeichen).
const MAX_KLARTEXT: usize = 4096;

/// Eine Quelle, die einen Zugang braucht.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ZugangsDef {
    /// Quellkennung (Schlüssel in `quellzugang`, zugleich AAD).
    pub quelle: &'static str,
    pub name: &'static str,
    /// `Token` oder `API-Schlüssel`.
    pub art: &'static str,
    /// Umgebungsvariable als Rückfall.
    pub umgebung: &'static str,
    /// Ohne Zugang läuft die Quelle nicht (Übersicht: "kein Zugang
    /// eingetragen"); `false`: sie läuft ohne, nur eingeschränkt (NVD, GitHub).
    pub pflicht: bool,
    /// Quellen, die diesen Zugang brauchen (meist nur `quelle`; der
    /// abuse.ch-Schlüssel gilt für drei Quellen).
    pub quellen: &'static [&'static str],
}

pub const ZUGAENGE: [ZugangsDef; 8] = [
    ZugangsDef {
        quelle: "nvd",
        name: "NVD",
        art: "API-Schlüssel",
        umgebung: UMGEBUNG_NVD,
        pflicht: false,
        quellen: &["nvd"],
    },
    ZugangsDef {
        quelle: "vulncheck_kev",
        name: "VulnCheck KEV",
        art: "Token",
        umgebung: UMGEBUNG_VULNCHECK,
        pflicht: true,
        quellen: &["vulncheck_kev"],
    },
    ZugangsDef {
        quelle: "cloudflare_radar",
        name: "Cloudflare Radar",
        art: "Token",
        umgebung: UMGEBUNG_CLOUDFLARE,
        pflicht: true,
        quellen: &["cloudflare_radar"],
    },
    // Optional: ohne Token läuft die Quelle mit 60 statt 5000 Anfragen je Stunde.
    ZugangsDef {
        quelle: "ghsa",
        name: "GitHub Security Advisories",
        art: "Token",
        umgebung: UMGEBUNG_GITHUB,
        pflicht: false,
        quellen: &["ghsa"],
    },
    ZugangsDef {
        quelle: "otx",
        name: "AlienVault OTX",
        art: "API-Schlüssel",
        umgebung: UMGEBUNG_OTX,
        pflicht: true,
        quellen: &["otx"],
    },
    ZugangsDef {
        quelle: "greynoise",
        name: "GreyNoise Community",
        art: "API-Schlüssel",
        umgebung: UMGEBUNG_GREYNOISE,
        pflicht: true,
        quellen: &["greynoise"],
    },
    // Zwei Teile in einem Wert, getrennt am ersten Doppelpunkt.
    ZugangsDef {
        quelle: "shadowserver",
        name: "Shadowserver Reports",
        art: "API-Schlüssel:Secret",
        umgebung: UMGEBUNG_SHADOWSERVER,
        pflicht: true,
        quellen: &["shadowserver"],
    },
    // Ein Schlüssel für threatfox, urlhaus und malwarebazaar (Kennung ist
    // keine Quelle, sondern der gemeinsame Eintrag); ohne ihn werden die drei
    // nicht eingeplant. feodo braucht keinen.
    ZugangsDef {
        quelle: "abusech",
        name: "abuse.ch Auth-Key (ThreatFox, URLhaus, MalwareBazaar)",
        art: "API-Schlüssel",
        umgebung: UMGEBUNG_ABUSECH,
        pflicht: true,
        quellen: &["threatfox", "urlhaus", "malwarebazaar"],
    },
];

/// Die Definition zu einer Quellkennung (`None`: die Quelle braucht keinen Zugang).
pub fn zugang_def(quelle: &str) -> Option<&'static ZugangsDef> {
    ZUGAENGE.iter().find(|d| d.quelle == quelle)
}

/// Zugang, den eine Quelle braucht (auch über einen gemeinsamen Eintrag wie
/// abuse.ch), sonst `None`.
pub fn zugang_fuer_quelle(quelle: &str) -> Option<&'static ZugangsDef> {
    ZUGAENGE.iter().find(|d| d.quellen.contains(&quelle))
}

/// Fehler beim Ver- und Entschlüsseln; nie mit Werten im Text.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum ZugangFehler {
    #[error("{UMGEBUNG_ZUGANGSSCHLUESSEL} ist kein Schlüssel (64 Hex-Zeichen erwartet)")]
    SchluesselFormat,
    #[error("kein Wert angegeben")]
    Leer,
    #[error("Wert ungültig: {0}")]
    Ungueltig(&'static str),
    #[error("Verschlüsseln fehlgeschlagen")]
    Verschluesseln,
    #[error(
        "Zugang {0:?} nicht entschlüsselbar (falscher {UMGEBUNG_ZUGANGSSCHLUESSEL} oder Zeile verändert)"
    )]
    Entschluesseln(String),
}

/// Ein Zugangswert im Klartext. `Debug` zeigt ihn nicht, `Display` gibt es nicht.
#[derive(Clone, PartialEq, Eq)]
pub struct Klartext(String);

impl Klartext {
    /// Prüft und trimmt: nicht leer, höchstens 4096 Zeichen, keine
    /// Steuerzeichen (der Wert wandert in eine HTTP-Kopfzeile).
    pub fn neu(wert: &str) -> Result<Self, ZugangFehler> {
        let wert = wert.trim();
        if wert.is_empty() {
            return Err(ZugangFehler::Leer);
        }
        if wert.chars().count() > MAX_KLARTEXT {
            return Err(ZugangFehler::Ungueltig("zu lang"));
        }
        if wert.chars().any(char::is_control) {
            return Err(ZugangFehler::Ungueltig("Steuerzeichen"));
        }
        Ok(Self(wert.to_owned()))
    }

    /// Der Wert; nur dort aufrufen, wo er wirklich gebraucht wird.
    pub fn offenlegen(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Debug for Klartext {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Klartext(***)")
    }
}

/// Verschlüsselter Wert, wie er in `quellzugang` steht.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Versiegelt {
    pub nonce: Vec<u8>,
    pub chiffrat: Vec<u8>,
}

/// Hauptschlüssel der Zugangsdaten.
#[derive(Clone)]
pub struct Zugangsschluessel(LessSafeKey);

impl std::fmt::Debug for Zugangsschluessel {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Zugangsschluessel(***)")
    }
}

fn hex_ziffer(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Die AAD eines Werts: die Quellkennung.
fn aad_fuer(quelle: &str) -> Aad<&[u8]> {
    Aad::from(quelle.as_bytes())
}

impl Zugangsschluessel {
    /// Aus 64 Hex-Zeichen (Leerraum am Rand wird entfernt).
    pub fn aus_hex(text: &str) -> Result<Self, ZugangFehler> {
        let b = text.trim().as_bytes();
        if b.len() != 64 {
            return Err(ZugangFehler::SchluesselFormat);
        }
        let mut roh = [0u8; 32];
        for (i, paar) in b.as_chunks::<2>().0.iter().enumerate() {
            let (Some(h), Some(l)) = (hex_ziffer(paar[0]), hex_ziffer(paar[1])) else {
                return Err(ZugangFehler::SchluesselFormat);
            };
            roh[i] = h << 4 | l;
        }
        let k = UnboundKey::new(&aead::CHACHA20_POLY1305, &roh)
            .map_err(|_| ZugangFehler::SchluesselFormat)?;
        Ok(Self(LessSafeKey::new(k)))
    }

    /// Aus `QUELLWERK_ZUGANGSSCHLUESSEL`: `Ok(None)`, wenn nicht gesetzt oder leer.
    pub fn aus_umgebung() -> Result<Option<Self>, ZugangFehler> {
        match std::env::var(UMGEBUNG_ZUGANGSSCHLUESSEL) {
            Ok(t) if !t.trim().is_empty() => Self::aus_hex(&t).map(Some),
            Ok(_) => Ok(None),
            Err(std::env::VarError::NotPresent) => Ok(None),
            Err(_) => Err(ZugangFehler::SchluesselFormat),
        }
    }

    /// Verschlüsselt einen Wert für `quelle` mit frischer Nonce.
    pub fn versiegeln(
        &self,
        quelle: &str,
        klartext: &Klartext,
    ) -> Result<Versiegelt, ZugangFehler> {
        let mut nonce = [0u8; 12];
        SystemRandom::new()
            .fill(&mut nonce)
            .map_err(|_| ZugangFehler::Verschluesseln)?;
        let mut puffer = klartext.0.as_bytes().to_vec();
        self.0
            .seal_in_place_append_tag(
                Nonce::assume_unique_for_key(nonce),
                aad_fuer(quelle),
                &mut puffer,
            )
            .map_err(|_| ZugangFehler::Verschluesseln)?;
        Ok(Versiegelt {
            nonce: nonce.to_vec(),
            chiffrat: puffer,
        })
    }

    /// Entschlüsselt den Wert von `quelle`; scheitert bei falschem Schlüssel,
    /// veränderten Daten und bei einer anderen Quellkennung.
    pub fn oeffnen(&self, quelle: &str, v: &Versiegelt) -> Result<Klartext, ZugangFehler> {
        let fehler = || ZugangFehler::Entschluesseln(quelle.to_owned());
        let nonce: [u8; 12] = v.nonce.as_slice().try_into().map_err(|_| fehler())?;
        let mut puffer = v.chiffrat.clone();
        let offen = self
            .0
            .open_in_place(
                Nonce::assume_unique_for_key(nonce),
                aad_fuer(quelle),
                &mut puffer,
            )
            .map_err(|_| fehler())?;
        let text = std::str::from_utf8(offen).map_err(|_| fehler())?;
        Klartext::neu(text).map_err(|_| fehler())
    }
}

/// Ergebnis von [`entschluesseln`]: Klartexte je Quelle und Fehler je Quelle.
#[derive(Debug, Default)]
pub struct Entschluesselt {
    pub klartexte: HashMap<String, Klartext>,
    pub fehler: Vec<ZugangFehler>,
}

/// Entschlüsselt alle Zeilen; schlägt eine fehl, fehlt nur diese Quelle.
pub fn entschluesseln(
    schluessel: &Zugangsschluessel,
    zeilen: &[(String, Versiegelt)],
) -> Entschluesselt {
    let mut e = Entschluesselt::default();
    for (quelle, v) in zeilen {
        match schluessel.oeffnen(quelle, v) {
            Ok(k) => {
                e.klartexte.insert(quelle.clone(), k);
            }
            Err(f) => e.fehler.push(f),
        }
    }
    e
}

/// Stand eines gespeicherten Zugangs (ohne Wert).
#[derive(Debug, Clone, PartialEq, Eq, sqlx::FromRow)]
pub struct ZugangStand {
    pub quelle: String,
    pub geaendert_am: OffsetDateTime,
    pub geaendert_von: Option<String>,
}

impl Speicher {
    /// Setzt oder ersetzt den (schon verschlüsselten) Zugang einer Quelle.
    pub async fn zugang_setzen(
        &self,
        quelle: &str,
        wert: &Versiegelt,
        von: Option<&str>,
    ) -> Ergebnis<()> {
        sqlx::query(
            "INSERT INTO quellzugang (quelle, nonce, chiffrat, geaendert_am, geaendert_von)
             VALUES ($1, $2, $3, now(), $4)
             ON CONFLICT (quelle) DO UPDATE
                SET nonce = EXCLUDED.nonce, chiffrat = EXCLUDED.chiffrat,
                    geaendert_am = EXCLUDED.geaendert_am, geaendert_von = EXCLUDED.geaendert_von",
        )
        .bind(quelle)
        .bind(wert.nonce.as_slice())
        .bind(wert.chiffrat.as_slice())
        .bind(von)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    /// Löscht den Zugang einer Quelle; `false`, wenn keiner gesetzt war.
    pub async fn zugang_loeschen(&self, quelle: &str) -> Ergebnis<bool> {
        let r = sqlx::query("DELETE FROM quellzugang WHERE quelle = $1")
            .bind(quelle)
            .execute(&self.pool)
            .await?;
        Ok(r.rows_affected() > 0)
    }

    /// Welche Zugänge gesetzt sind und seit wann (ohne Werte).
    pub async fn zugang_status(&self) -> Ergebnis<Vec<ZugangStand>> {
        Ok(sqlx::query_as(
            "SELECT quelle, geaendert_am, geaendert_von FROM quellzugang ORDER BY quelle",
        )
        .fetch_all(&self.pool)
        .await?)
    }

    /// Alle verschlüsselten Zeilen (für den Dienst beim Start).
    pub async fn zugang_zeilen(&self) -> Ergebnis<Vec<(String, Versiegelt)>> {
        let zeilen: Vec<(String, Vec<u8>, Vec<u8>)> =
            sqlx::query_as("SELECT quelle, nonce, chiffrat FROM quellzugang ORDER BY quelle")
                .fetch_all(&self.pool)
                .await?;
        Ok(zeilen
            .into_iter()
            .map(|(q, nonce, chiffrat)| (q, Versiegelt { nonce, chiffrat }))
            .collect())
    }

    /// Liest und entschlüsselt alle Zugänge: Quellkennung → Klartext. Zeilen, die
    /// sich nicht entschlüsseln lassen, stehen in `fehler` und fehlen im Ergebnis.
    pub async fn zugang_laden_alle(
        &self,
        schluessel: &Zugangsschluessel,
    ) -> Ergebnis<Entschluesselt> {
        Ok(entschluesseln(schluessel, &self.zugang_zeilen().await?))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const HEX: &str = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f";
    const ANDERS: &str = "ff02030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f00";

    fn schluessel() -> Zugangsschluessel {
        Zugangsschluessel::aus_hex(HEX).unwrap()
    }

    fn klar(t: &str) -> Klartext {
        Klartext::neu(t).unwrap()
    }

    #[test]
    fn rundlauf() {
        let k = schluessel();
        let v = k.versiegeln("nvd", &klar("  geheim-123 ")).unwrap();
        assert_eq!(v.nonce.len(), 12);
        assert!(!v.chiffrat.windows(10).any(|w| w == b"geheim-123"));
        assert_eq!(k.oeffnen("nvd", &v).unwrap().offenlegen(), "geheim-123");
    }

    #[test]
    fn falscher_schluessel_scheitert() {
        let v = schluessel().versiegeln("nvd", &klar("x")).unwrap();
        let anderer = Zugangsschluessel::aus_hex(ANDERS).unwrap();
        assert_eq!(
            anderer.oeffnen("nvd", &v),
            Err(ZugangFehler::Entschluesseln("nvd".into()))
        );
    }

    #[test]
    fn vertauschte_quelle_scheitert() {
        let k = schluessel();
        let v = k.versiegeln("nvd", &klar("nvd-schluessel")).unwrap();
        assert!(k.oeffnen("vulncheck_kev", &v).is_err());
        assert!(k.oeffnen("nvd", &v).is_ok());
    }

    #[test]
    fn veraendertes_chiffrat_oder_nonce_scheitert() {
        let k = schluessel();
        let v = k.versiegeln("nvd", &klar("abc")).unwrap();
        let mut c = v.clone();
        c.chiffrat[0] ^= 1;
        assert!(k.oeffnen("nvd", &c).is_err());
        let mut n = v.clone();
        n.nonce[0] ^= 1;
        assert!(k.oeffnen("nvd", &n).is_err());
        let mut kurz = v;
        kurz.nonce.pop();
        assert!(k.oeffnen("nvd", &kurz).is_err());
    }

    #[test]
    fn nonce_wird_nie_wiederverwendet() {
        let k = schluessel();
        let a = k.versiegeln("nvd", &klar("gleich")).unwrap();
        let b = k.versiegeln("nvd", &klar("gleich")).unwrap();
        assert_ne!(a.nonce, b.nonce);
        assert_ne!(a.chiffrat, b.chiffrat);
        let nonces: std::collections::HashSet<_> = (0..200)
            .map(|_| k.versiegeln("nvd", &klar("x")).unwrap().nonce)
            .collect();
        assert_eq!(nonces.len(), 200);
    }

    #[test]
    fn schluessel_format() {
        assert!(Zugangsschluessel::aus_hex(&format!(" {HEX}\n")).is_ok());
        assert!(Zugangsschluessel::aus_hex(&HEX.to_uppercase()).is_ok());
        for schlecht in [
            "",
            "abcd",
            &HEX[..62],
            &format!("{HEX}00"),
            &HEX.replace('0', "g"),
        ] {
            assert_eq!(
                Zugangsschluessel::aus_hex(schlecht).unwrap_err(),
                ZugangFehler::SchluesselFormat,
                "{schlecht}"
            );
        }
        // Mehrbyte-Zeichen mit 64 Byte Länge dürfen nicht paniken.
        assert!(Zugangsschluessel::aus_hex(&"ä".repeat(32)).is_err());
    }

    #[test]
    fn klartext_pruefung_und_kein_debug() {
        assert_eq!(Klartext::neu("  "), Err(ZugangFehler::Leer));
        assert!(Klartext::neu("a\nb").is_err());
        assert!(Klartext::neu(&"a".repeat(MAX_KLARTEXT + 1)).is_err());
        let k = klar("sehr-geheim");
        assert!(!format!("{k:?}").contains("geheim"));
        assert!(!format!("{:?}", schluessel()).contains("000102"));
        let v = schluessel().versiegeln("nvd", &k).unwrap();
        let f = schluessel().oeffnen("x", &v).unwrap_err().to_string();
        assert!(!f.contains("geheim"));
    }

    #[test]
    fn entschluesseln_trennt_gute_und_schlechte() {
        let k = schluessel();
        let gut = k.versiegeln("nvd", &klar("a")).unwrap();
        let vertauscht = k.versiegeln("nvd", &klar("b")).unwrap();
        let e = entschluesseln(
            &k,
            &[("nvd".into(), gut), ("vulncheck_kev".into(), vertauscht)],
        );
        assert_eq!(e.klartexte.len(), 1);
        assert_eq!(e.klartexte["nvd"].offenlegen(), "a");
        assert_eq!(
            e.fehler,
            vec![ZugangFehler::Entschluesseln("vulncheck_kev".into())]
        );
    }

    #[test]
    fn bekannte_zugaenge() {
        assert_eq!(zugang_def("nvd").unwrap().umgebung, "QUELLWERK_NVD_API_KEY");
        assert!(zugang_def("cisa_kev").is_none());
        let mut k: Vec<_> = ZUGAENGE.iter().map(|d| d.quelle).collect();
        k.sort_unstable();
        k.dedup();
        assert_eq!(k.len(), ZUGAENGE.len());
    }

    #[test]
    fn zugang_je_quelle() {
        // Der gemeinsame abuse.ch-Schlüssel gilt für drei Quellen, alle Pflicht.
        for q in ["threatfox", "urlhaus", "malwarebazaar"] {
            let d = zugang_fuer_quelle(q).unwrap();
            assert_eq!((d.quelle, d.pflicht), ("abusech", true), "{q}");
        }
        assert!(zugang_fuer_quelle("feodo").is_none());
        assert!(zugang_fuer_quelle("abusech").is_none());
        assert_eq!(zugang_fuer_quelle("otx").unwrap().quelle, "otx");
        // Jede Quelle hat höchstens einen Zugang.
        let mut q: Vec<_> = ZUGAENGE.iter().flat_map(|d| d.quellen.iter()).collect();
        let n = q.len();
        q.sort_unstable();
        q.dedup();
        assert_eq!(q.len(), n);
    }
}
