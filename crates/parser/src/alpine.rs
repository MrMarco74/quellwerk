//! Alpine secdb (`https://secdb.alpinelinux.org/<zweig>/<repo>.json`).
//!
//! Aufbau je Datei: Kopf mit `distroversion` (Zweig, z. B. `v3.22`, `edge`),
//! `reponame` (`main`, `community`), `archs`, `urlprefix`, `apkurl` und
//! `packages`: Liste von `{"pkg": {"name", "secfixes"}}`. `secfixes` ordnet
//! einer behebenden Paketversion die Kennungen zu (meist CVE-IDs, aber auch
//! `XSA-…`, `GHSA-…`, `ALPINE-…` oder kombiniert wie `"CVE-… XSA-…"`); die
//! Version `"0"` heißt "nie betroffen".
//!
//! Ein Satz je Paket, Schlüssel `<zweig>/<repo>/<paket>` (z. B.
//! `v3.22/main/openssl`). Zweig und Repo kommen aus der Anfrage; weicht der
//! Kopf davon ab, gibt es eine Warnung. Inhalt: `name` und `secfixes`
//! unverändert, dazu die Kopffelder `distroversion`, `reponame`, `archs`,
//! `urlprefix`, `apkurl`, soweit vorhanden. Keine Quellzeit (die Datei hat
//! keine Zeitangaben).
//!
//! Die Index-Seite (nginx-Verzeichnisliste) nennt alle Zweige, auch die
//! nicht mehr unterstützten: [`zweige_aus_index`].

use serde_json::{Map, Value};

use crate::{Ergebnis, Satz, Zerlegung, format, json};

/// Kopffelder, die in jeden Satz übernommen werden.
const KOPF: [&str; 5] = ["distroversion", "reponame", "archs", "urlprefix", "apkurl"];

/// Prüft einen Zweig: `edge` oder `v<Zahl>.<Zahl>`.
pub fn zweig_gueltig(z: &str) -> bool {
    if z == "edge" {
        return true;
    }
    let Some((a, b)) = z.strip_prefix('v').and_then(|r| r.split_once('.')) else {
        return false;
    };
    let zahl = |t: &str| !t.is_empty() && t.len() <= 4 && t.bytes().all(|c| c.is_ascii_digit());
    zahl(a) && zahl(b)
}

/// Prüft ein Repo: `main` oder `community`.
pub fn repo_gueltig(r: &str) -> bool {
    matches!(r, "main" | "community")
}

/// Zweige aus der Verzeichnisliste (`href="v3.22/"`, `href="edge/"`), sortiert
/// und ohne Doppelte.
pub fn zweige_aus_index(html: &[u8]) -> Ergebnis<Vec<String>> {
    let text = String::from_utf8_lossy(html);
    let mut zweige: Vec<String> = text
        .split("href=\"")
        .skip(1)
        .filter_map(|r| r.split('"').next())
        .filter_map(|h| h.strip_suffix('/'))
        .filter(|z| zweig_gueltig(z))
        .map(str::to_owned)
        .collect();
    zweige.sort();
    zweige.dedup();
    if zweige.is_empty() {
        return Err(format("Alpine: kein Zweig in der Index-Seite"));
    }
    Ok(zweige)
}

/// Zerlegt eine secdb-Datei von Zweig `zweig`, Repo `repo`.
pub fn zerlegen(bytes: &[u8], zweig: &str, repo: &str) -> Ergebnis<Zerlegung> {
    let mut z = Zerlegung::default();
    if bytes.is_empty() {
        // 404: die Datei gibt es (für diesen Zweig) nicht.
        return Ok(z);
    }
    let wurzel = json(bytes)?;
    let wo = format!("Alpine {zweig}/{repo}");
    let pakete = wurzel
        .get("packages")
        .and_then(Value::as_array)
        .ok_or_else(|| format(format!("{wo}: 'packages' fehlt oder ist keine Liste")))?;
    for (feld, erwartet) in [("distroversion", zweig), ("reponame", repo)] {
        match wurzel.get(feld).and_then(Value::as_str) {
            Some(w) if w != erwartet => z.warnungen.push(format!(
                "{wo}: Kopf '{feld}' ist '{w}', angefragt '{erwartet}'"
            )),
            _ => {}
        }
    }
    let kopf: Vec<(&str, &Value)> = KOPF
        .iter()
        .filter_map(|f| wurzel.get(*f).map(|w| (*f, w)))
        .collect();
    let mut uebersprungen = 0;
    for (i, p) in pakete.iter().enumerate() {
        let pkg = p.get("pkg");
        let name = pkg
            .and_then(|p| p.get("name"))
            .and_then(Value::as_str)
            .filter(|n| !n.is_empty() && !n.contains('/'));
        let secfixes = pkg
            .and_then(|p| p.get("secfixes"))
            .filter(|s| s.is_object());
        let (Some(name), Some(secfixes)) = (name, secfixes) else {
            z.warnen(
                &mut uebersprungen,
                format!("{wo} Eintrag {i}: 'pkg.name' oder 'pkg.secfixes' fehlt oder ungültig"),
            );
            continue;
        };
        let mut inhalt = Map::new();
        inhalt.insert("name".into(), name.into());
        inhalt.insert("secfixes".into(), secfixes.clone());
        for (f, w) in &kopf {
            inhalt.insert((*f).into(), (*w).clone());
        }
        z.saetze.push(Satz {
            schluessel: format!("{zweig}/{repo}/{name}"),
            quellzeit: None,
            inhalt: inhalt.into(),
        });
    }
    if z.saetze.is_empty() && uebersprungen > 0 {
        return Err(format(format!("{wo}: kein brauchbares Paket")));
    }
    z.abschliessen(&wo, uebersprungen);
    Ok(z)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn zweige_und_repos() {
        for (z, ok) in [
            ("edge", true),
            ("v3.22", true),
            ("v3.2", true),
            ("3.22", false),
            ("v3", false),
            ("v3.22/..", false),
            ("", false),
        ] {
            assert_eq!(zweig_gueltig(z), ok, "{z}");
        }
        assert!(repo_gueltig("main") && repo_gueltig("community"));
        assert!(!repo_gueltig("testing"));
    }
}
