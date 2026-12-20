//! Abrufer der Katalog-Quellen (SSVC von CERT/CC, MITRE CWE, MITRE ATT&CK)
//! gegen einen lokalen HTTP-Server: echte, gekürzte Dateien, Pfade,
//! Parametersätze, Fehler beim Abruf.

mod mock;

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use abrufer::http::{Http, HttpKonfig};
use abrufer::quellen::{Cwe, MitreAttack, SsvcCertcc};
use abrufer::{
    AbrufFehler, Abrufer, AnbieterKonfig, Auftrag, Datensatz, Limits, Wiederholung, abrufen,
};
use mock::{Antwort, Mock};
use serde_json::{Value, json};

const SSVC: &[u8] = include_bytes!("../../parser/tests/fixtures/ssvc_register.json");
const CWE: &[u8] = include_bytes!("../../parser/tests/fixtures/cwe_katalog.xml.zip");
const ATT_ENT: &[u8] = include_bytes!("../../parser/tests/fixtures/attack_enterprise.json");
const ATT_ICS: &[u8] = include_bytes!("../../parser/tests/fixtures/attack_ics.json");

const SCHNELL: Wiederholung = Wiederholung {
    versuche: 2,
    basis: Duration::from_millis(10),
    hoechstens: Duration::from_millis(100),
};

fn limits() -> Arc<Limits> {
    let mut m = HashMap::new();
    for a in ["github_raw", "mitre"] {
        m.insert(
            a.to_owned(),
            AnbieterKonfig {
                anfragen: 1000,
                fenster: Duration::from_secs(1),
                parallel: 2,
            },
        );
    }
    Arc::new(Limits::neu(8, m, AnbieterKonfig::VORSICHTIG))
}

fn http() -> Http {
    Http::neu(&HttpKonfig {
        zeitlimit: Duration::from_secs(10),
        ..Default::default()
    })
    .unwrap()
}

fn ssvc(m: &Mock) -> Arc<dyn Abrufer> {
    let url = format!(
        "{}/CERTCC/SSVC/main/data/json/ssvc_object_registry.json",
        m.basis
    );
    Arc::new(SsvcCertcc::neu("ssvc_certcc", "github_raw", &url, http()).mit_wiederholung(SCHNELL))
}

fn cwe(m: &Mock) -> Arc<dyn Abrufer> {
    let url = format!("{}/data/xml/cwec_latest.xml.zip", m.basis);
    Arc::new(Cwe::neu("cwe", "mitre", &url, http()).mit_wiederholung(SCHNELL))
}

fn attack(m: &Mock) -> Arc<dyn Abrufer> {
    let basis = format!("{}/mitre-attack/attack-stix-data/master/", m.basis);
    Arc::new(
        MitreAttack::neu("mitre_attack", "github_raw", &basis, http()).mit_wiederholung(SCHNELL),
    )
}

async fn alles(a: &Arc<dyn Abrufer>, p: Value) -> Result<Vec<Datensatz>, AbrufFehler> {
    let mut saetze = Vec::new();
    for l in abrufen(&limits(), a, &Auftrag { parametersatz: p }).await? {
        saetze.extend(a.zerlegen(&l)?);
    }
    Ok(saetze)
}

fn schluessel(s: &[Datensatz]) -> Vec<&str> {
    s.iter().map(|d| d.schluessel.as_str()).collect()
}

#[tokio::test]
async fn ssvc_register() {
    let m = Mock::starten(|_| Antwort::ok(SSVC)).await;
    let a = ssvc(&m);
    assert_eq!(a.standard_takt(), Duration::from_secs(24 * 3600));
    let s = alles(&a, json!({})).await.unwrap();
    assert_eq!(
        schluessel(&s),
        [
            "cisa:DT_BOD2604:1.0.0",
            "cisa:DT_CO:2.0.3",
            "ssvc:DT_U:1.0.0"
        ]
    );
    assert_eq!(s[1].inhalt["zeilen"].as_array().unwrap().len(), 36);
    let an = m.anfragen();
    assert_eq!(an.len(), 1);
    assert_eq!(an[0].methode, "GET");
    assert_eq!(
        an[0].pfad,
        "/CERTCC/SSVC/main/data/json/ssvc_object_registry.json"
    );
    assert!(an[0].kopf["user-agent"].starts_with("quellwerk/"));

    let e = alles(&a, json!({ "tabelle": "DT_CO" })).await.unwrap_err();
    assert!(matches!(e, AbrufFehler::Parametersatz(_)), "{e:?}");
    assert_eq!(m.anfragen().len(), 1);
}

#[tokio::test]
async fn ssvc_kaputte_antwort_ist_zerlegfehler() {
    let m = Mock::starten(|_| Antwort::ok(&b"<html>Wartung</html>"[..])).await;
    let e = alles(&ssvc(&m), json!({})).await.unwrap_err();
    assert!(matches!(e, AbrufFehler::Zerlegen(_)), "{e:?}");
}

#[tokio::test]
async fn cwe_zip() {
    let m = Mock::starten(|_| Antwort::ok(CWE)).await;
    let a = cwe(&m);
    let s = alles(&a, json!({})).await.unwrap();
    assert_eq!(
        schluessel(&s),
        ["_katalog", "CWE-79", "CWE-1000", "CWE-1004", "CWE-1187"]
    );
    assert_eq!(s[1].inhalt["eltern"], json!(["CWE-74"]));
    let an = m.anfragen();
    assert_eq!(an.len(), 1);
    assert_eq!(an[0].pfad, "/data/xml/cwec_latest.xml.zip");
    assert_eq!(an[0].kopf["accept"], "application/zip");
}

#[tokio::test]
async fn cwe_404_ist_abruffehler() {
    let m = Mock::starten(|_| Antwort::status(404)).await;
    let e = alles(&cwe(&m), json!({})).await.unwrap_err();
    assert!(matches!(e, AbrufFehler::Abruf { .. }), "{e:?}");
}

#[tokio::test]
async fn attack_domaenen() {
    let m = Mock::starten(|a| {
        if a.pfad.ends_with("/ics-attack/ics-attack.json") {
            Antwort::ok(ATT_ICS)
        } else {
            Antwort::ok(ATT_ENT)
        }
    })
    .await;
    let a = attack(&m);
    let s = alles(&a, json!({ "domaene": "enterprise" })).await.unwrap();
    assert_eq!(s.len(), 11);
    assert_eq!(s[0].schluessel, "_sammlung:Enterprise ATT&CK");
    let t = s.iter().find(|d| d.schluessel == "T1174").unwrap();
    assert_eq!(t.inhalt["ersetzt_durch"], "T1556.002");

    let s = alles(&a, json!({ "domaene": "ics" })).await.unwrap();
    assert!(schluessel(&s).contains(&"ics:S0017"));

    let pfade: Vec<String> = m.anfragen().into_iter().map(|a| a.pfad).collect();
    assert_eq!(
        pfade,
        [
            "/mitre-attack/attack-stix-data/master/enterprise-attack/enterprise-attack.json",
            "/mitre-attack/attack-stix-data/master/ics-attack/ics-attack.json",
        ]
    );
}

#[tokio::test]
async fn attack_parametersaetze() {
    let m = Mock::starten(|_| Antwort::ok(ATT_ENT)).await;
    let a = attack(&m);
    for p in [
        json!({}),
        json!({ "domaene": "pre" }),
        json!({ "domaene": "../enterprise" }),
        json!({ "domaene": 1 }),
        json!({ "domaene": "enterprise", "version": "18" }),
        json!([]),
    ] {
        let e = alles(&a, p.clone()).await.unwrap_err();
        assert!(matches!(e, AbrufFehler::Parametersatz(_)), "{p}: {e:?}");
    }
    assert!(m.anfragen().is_empty());
}
