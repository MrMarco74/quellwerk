//! Abrufer der Regelarchive (signature-base, Sigma) gegen einen lokalen
//! HTTP-Server: Commit-SHA zuerst, Archiv nur bei neuem Commit oder auf
//! Anforderung, SHA erst nach erfolgreichem Zerlegen gemerkt.

mod mock;

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use abrufer::http::{Http, HttpKonfig};
use abrufer::quellen::{RegelArchiv, Regelwerk};
use abrufer::{
    AbrufFehler, Abrufer, AnbieterKonfig, Auftrag, Datensatz, Limits, Wiederholung, abrufen,
};
use mock::{Antwort, Mock};
use serde_json::{Value, json};

const YARA: &[u8] = include_bytes!("../../parser/tests/fixtures/signature_base_regeln.yar");
const SIGMA: &[u8] = include_bytes!("../../parser/tests/fixtures/sigmahq_log4j.yml");

const SHA_A: &str = "0123456789abcdef0123456789abcdef01234567";
const SHA_B: &str = "89abcdef0123456789abcdef0123456789abcdef";

const SCHNELL: Wiederholung = Wiederholung {
    versuche: 1,
    basis: Duration::from_millis(10),
    hoechstens: Duration::from_millis(50),
};

fn limits() -> Arc<Limits> {
    let mut m = HashMap::new();
    m.insert(
        "github_archiv".to_owned(),
        AnbieterKonfig {
            anfragen: 1000,
            fenster: Duration::from_secs(1),
            parallel: 1,
        },
    );
    Arc::new(Limits::neu(8, m, AnbieterKonfig::VORSICHTIG))
}

fn http() -> Http {
    Http::neu(&HttpKonfig {
        zeitlimit: Duration::from_secs(10),
        ..Default::default()
    })
    .unwrap()
}

/// Server mit umschaltbarer Commit-SHA und umschaltbarem Archiv.
struct Repo {
    sha: Mutex<String>,
    archiv: Mutex<Vec<u8>>,
}

async fn server(repo: &str, archiv: Vec<u8>) -> (Mock, Arc<Repo>) {
    let zustand = Arc::new(Repo {
        sha: Mutex::new(SHA_A.to_owned()),
        archiv: Mutex::new(archiv),
    });
    let z = Arc::clone(&zustand);
    let repo = repo.to_owned();
    let m = Mock::starten(move |a| {
        let sha = z.sha.lock().unwrap().clone();
        if a.pfad == format!("/repos/{repo}/commits/master") {
            if a.kopf.get("accept").map(String::as_str) != Some("application/vnd.github.sha") {
                return Antwort::status(415);
            }
            return Antwort::ok(sha);
        }
        if a.pfad == format!("/{repo}/tar.gz/{sha}") {
            return Antwort::ok(z.archiv.lock().unwrap().clone());
        }
        Antwort::status(404)
    })
    .await;
    (m, zustand)
}

fn abrufer(m: &Mock, w: Regelwerk, quelle: &str) -> Arc<dyn Abrufer> {
    Arc::new(
        RegelArchiv::neu(
            quelle,
            "github_archiv",
            w,
            &m.basis,
            &format!("{}/", m.basis),
            http(),
        )
        .mit_wiederholung(SCHNELL),
    )
}

/// Ein Abruf samt Zerlegen (wie die Ablage: jede Lieferung der Reihe nach),
/// danach die Meldung „abgelegt“ wie im Planer.
async fn lauf(a: &Arc<dyn Abrufer>, p: Value) -> Result<(usize, Vec<Datensatz>), AbrufFehler> {
    let (n, saetze) = lauf_ohne_ablage(a, p).await?;
    a.nach_ablage();
    Ok((n, saetze))
}

/// Wie [`lauf`], aber das Speichern scheitert (kein `nach_ablage`).
async fn lauf_ohne_ablage(
    a: &Arc<dyn Abrufer>,
    p: Value,
) -> Result<(usize, Vec<Datensatz>), AbrufFehler> {
    let l = abrufen(&limits(), a, &Auftrag { parametersatz: p }).await?;
    let mut saetze = Vec::new();
    for x in &l {
        saetze.extend(a.zerlegen(x)?);
    }
    Ok((l.len(), saetze))
}

fn archiv_tarpfade(m: &Mock) -> Vec<String> {
    m.anfragen()
        .into_iter()
        .map(|a| a.pfad)
        .filter(|p| p.contains("/tar.gz/"))
        .collect()
}

#[tokio::test]
async fn archiv_nur_bei_neuem_commit() {
    let tgz = parser::regeln::testarchiv(&[("yara/beispiel.yar", YARA)]);
    let (m, repo) = server("Neo23x0/signature-base", tgz).await;
    let a = abrufer(&m, Regelwerk::SignatureBase, "signature_base");

    let (dateien, saetze) = lauf(&a, json!({})).await.unwrap();
    assert_eq!(dateien, 2);
    assert!(
        saetze.iter().any(|s| s.schluessel
            == "yara/beispiel.yar:EXPL_Log4j_CVE_2021_44228_JAVA_Exception_Dec21_1")
    );

    // Gleicher Commit: nur die SHA-Abfrage, keine Sätze.
    let (dateien, saetze) = lauf(&a, json!({})).await.unwrap();
    assert_eq!((dateien, saetze.len()), (1, 0));
    assert_eq!(archiv_tarpfade(&m).len(), 1);

    // Erzwingen lädt trotzdem.
    let (dateien, _) = lauf(&a, json!({"erzwingen": true})).await.unwrap();
    assert_eq!(dateien, 2);

    // Neuer Commit: neues Archiv.
    *repo.sha.lock().unwrap() = SHA_B.to_owned();
    let (dateien, _) = lauf(&a, json!({})).await.unwrap();
    assert_eq!(dateien, 2);
    assert_eq!(
        archiv_tarpfade(&m).last().unwrap(),
        &format!("/Neo23x0/signature-base/tar.gz/{SHA_B}")
    );
}

#[tokio::test]
async fn sha_erst_nach_erfolgreichem_zerlegen() {
    let (m, repo) = server("SigmaHQ/sigma", b"kaputt".to_vec()).await;
    let a = abrufer(&m, Regelwerk::Sigma, "sigmahq");
    assert!(matches!(
        lauf(&a, json!({})).await,
        Err(AbrufFehler::Zerlegen(_))
    ));
    // Archiv repariert, Commit gleich: wird erneut geladen, weil die SHA
    // nach dem Fehlschlag nicht gemerkt wurde.
    *repo.archiv.lock().unwrap() =
        parser::regeln::testarchiv(&[("rules-emerging-threats/2021/log4j.yml", SIGMA)]);
    let (dateien, saetze) = lauf(&a, json!({})).await.unwrap();
    assert_eq!(dateien, 2);
    assert_eq!(saetze.len(), 1);
    assert_eq!(saetze[0].schluessel, "9be472ed-893c-4ec0-94da-312d2765f654");
    assert_eq!(archiv_tarpfade(&m).len(), 2);
}

#[tokio::test]
async fn sha_erst_nach_erfolgreicher_ablage() {
    let archiv = parser::regeln::testarchiv(&[("rules-emerging-threats/2021/log4j.yml", SIGMA)]);
    let (m, _repo) = server("SigmaHQ/sigma", archiv).await;
    let a = abrufer(&m, Regelwerk::Sigma, "sigmahq");
    // Zerlegt, aber das Speichern scheitert: die SHA gilt nicht als geladen.
    let (dateien, _) = lauf_ohne_ablage(&a, json!({})).await.unwrap();
    assert_eq!(dateien, 2);
    // Gleicher Commit: das Archiv wird erneut geladen.
    let (dateien, saetze) = lauf(&a, json!({})).await.unwrap();
    assert_eq!(dateien, 2);
    assert_eq!(saetze.len(), 1);
    // Jetzt abgelegt: gleicher Commit bleibt beim nächsten Lauf aus.
    let (dateien, _) = lauf(&a, json!({})).await.unwrap();
    assert_eq!(dateien, 1);
    assert_eq!(archiv_tarpfade(&m).len(), 2);
}

#[tokio::test]
async fn herkunft_mit_commit() {
    let tgz = parser::regeln::testarchiv(&[("yara/beispiel.yar", YARA)]);
    let (m, _) = server("Neo23x0/signature-base", tgz).await;
    let a = abrufer(&m, Regelwerk::SignatureBase, "signature_base");
    let l = abrufen(
        &limits(),
        &a,
        &Auftrag {
            parametersatz: json!({}),
        },
    )
    .await
    .unwrap();
    assert_eq!(l[0].parametersatz, json!({}));
    assert_eq!(l[0].inhalt, SHA_A.as_bytes());
    assert_eq!(l[1].parametersatz, json!({"commit": SHA_A}));
}

#[tokio::test]
async fn falsche_sha_und_parametersaetze() {
    let m = Mock::starten(|_| Antwort::ok("<html>kein sha</html>")).await;
    let a = abrufer(&m, Regelwerk::Sigma, "sigmahq");
    assert!(matches!(
        lauf(&a, json!({})).await,
        Err(AbrufFehler::Zerlegen(_))
    ));
    for p in [
        json!({"erzwingen": "ja"}),
        json!({"commit": SHA_A}),
        json!([]),
    ] {
        assert!(
            matches!(
                lauf(&a, p.clone()).await,
                Err(AbrufFehler::Parametersatz(_))
            ),
            "{p}"
        );
    }
    let fehl = Mock::starten(|_| Antwort::status(404)).await;
    let a = abrufer(&fehl, Regelwerk::Sigma, "sigmahq");
    assert!(matches!(
        lauf(&a, json!({})).await,
        Err(AbrufFehler::Abruf { .. })
    ));
}
