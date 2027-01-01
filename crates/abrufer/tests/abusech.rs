//! Abrufer der abuse.ch-Quellen gegen einen lokalen HTTP-Server: der Auth-Key
//! steht nur im Anfragepfad, nie in Herkunft oder Fehlertexten; Gesamtexport
//! gefiltert und höchstens stündlich; Feodo ohne Schlüssel.

mod mock;

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use abrufer::http::{Geheimnis, Http, HttpKonfig};
use abrufer::quellen::abusech::{PLATZHALTER, Plattform};
use abrufer::quellen::{AbuseCh, Feodo};
use abrufer::{
    AbrufFehler, Abrufer, AnbieterKonfig, Auftrag, Datensatz, Lieferung, Limits, Uhr, Wiederholung,
    abrufen,
};
use mock::{Antwort, Mock};
use serde_json::{Value, json};
use time::OffsetDateTime;
use time::macros::datetime;

const TF: &[u8] = include_bytes!("../../parser/tests/fixtures/threatfox_recent.csv");
const FEODO_JSON: &[u8] = include_bytes!("../../parser/tests/fixtures/feodo.json");
const FEODO_CSV: &[u8] = include_bytes!("../../parser/tests/fixtures/feodo_aggressive.csv");

const SCHLUESSEL: &str = "geheimer-Schluessel_123";

const SCHNELL: Wiederholung = Wiederholung {
    versuche: 2,
    basis: Duration::from_millis(10),
    hoechstens: Duration::from_millis(100),
};

/// Von Hand gestellte Uhr.
struct Handuhr(Mutex<OffsetDateTime>);

impl Handuhr {
    fn weiter(&self, d: time::Duration) {
        let mut t = self.0.lock().unwrap();
        *t += d;
    }
}

impl Uhr for Handuhr {
    fn jetzt(&self) -> OffsetDateTime {
        *self.0.lock().unwrap()
    }
}

fn limits() -> Arc<Limits> {
    let mut m = HashMap::new();
    m.insert(
        "abusech".to_owned(),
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

fn threatfox(m: &Mock, schluessel: &str, uhr: Arc<Handuhr>) -> Arc<dyn Abrufer> {
    Arc::new(
        AbuseCh::neu(
            "threatfox",
            "abusech",
            Plattform::ThreatFox,
            &format!("{}/v2/files/exports/", m.basis),
            Geheimnis::neu(schluessel).unwrap(),
            uhr,
            http(),
        )
        .mit_wiederholung(SCHNELL),
    )
}

fn uhr() -> Arc<Handuhr> {
    Arc::new(Handuhr(Mutex::new(datetime!(2026-12-20 06:00 UTC))))
}

async fn lieferungen(a: &Arc<dyn Abrufer>, p: Value) -> Result<Vec<Lieferung>, AbrufFehler> {
    abrufen(&limits(), a, &Auftrag { parametersatz: p }).await
}

async fn alles(a: &Arc<dyn Abrufer>, p: Value) -> Result<Vec<Datensatz>, AbrufFehler> {
    let mut saetze = Vec::new();
    for l in lieferungen(a, p).await? {
        saetze.extend(a.zerlegen(&l)?);
    }
    Ok(saetze)
}

/// Volldump mit je einem IOC am 1. Oktober, 1. November und 1. Dezember.
fn volldump() -> Vec<u8> {
    let mut s = String::from("# ThreatFox IOCs: full dump\n#\n");
    s.push_str(
        "# \"first_seen_utc\",\"ioc_id\",\"ioc_value\",\"ioc_type\",\"threat_type\",\
\"fk_malware\",\"malware_alias\",\"malware_printable\",\"last_seen_utc\",\"confidence_level\",\
\"reference\",\"tags\",\"anonymous\",\"reporter\"\n",
    );
    for (i, monat) in ["10", "11", "12"].iter().enumerate() {
        s.push_str(&format!(
            "\"2026-{monat}-01 08:00:00\", \"{i}\", \"v{i}.example\", \"domain\", \"botnet_cc\", \
\"m\", \"None\", \"M\", \"\", \"50\", \"None\", \"None\", \"0\", \"r\"\n"
        ));
    }
    s.into_bytes()
}

#[tokio::test]
async fn aktuell_mit_schluessel_im_pfad_aber_nicht_in_der_herkunft() {
    let m = Mock::starten(|_| Antwort::ok(TF)).await;
    let a = threatfox(&m, SCHLUESSEL, uhr());
    let l = lieferungen(&a, json!({ "art": "aktuell" })).await.unwrap();
    assert_eq!(l.len(), 1);
    assert!(!l[0].url.contains(SCHLUESSEL), "{}", l[0].url);
    assert!(
        l[0].url
            .ends_with(&format!("/v2/files/exports/{PLATZHALTER}/recent.csv")),
        "{}",
        l[0].url
    );
    let saetze = a.zerlegen(&l[0]).unwrap();
    assert_eq!(saetze.len(), 4);
    assert_eq!(saetze[0].schluessel, "1650123");
    let anfragen = m.anfragen();
    assert_eq!(anfragen.len(), 1);
    assert_eq!(
        anfragen[0].pfad,
        format!("/v2/files/exports/{SCHLUESSEL}/recent.csv")
    );
    // Kein Schlüssel in Kopfzeilen nötig, ehrlicher User-Agent.
    assert!(anfragen[0].kopf["user-agent"].starts_with("quellwerk/"));
    assert!(anfragen[0].kopf.values().all(|v| !v.contains(SCHLUESSEL)));
}

#[tokio::test]
async fn ungueltiger_schluessel_401_ohne_schluessel_im_fehler() {
    let m = Mock::starten(|_| {
        let mut a = Antwort::status(401);
        a.rumpf = br#"{"status":401,"message":"Invalid auth token"}"#.to_vec();
        a
    })
    .await;
    let a = threatfox(&m, SCHLUESSEL, uhr());
    let e = alles(&a, json!({ "art": "aktuell" })).await.unwrap_err();
    let text = format!("{e} {e:?}");
    assert!(!text.contains(SCHLUESSEL), "{text}");
    assert!(text.contains("Auth-Key"), "{text}");
    assert!(text.contains(PLATZHALTER), "{text}");
    // 401 wird nicht wiederholt.
    assert_eq!(m.anfragen().len(), 1);
}

#[tokio::test]
async fn netzfehler_ohne_schluessel_im_fehler() {
    // Freier Port ohne Server: Verbindungsfehler von reqwest.
    let basis = {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        format!("http://{}", l.local_addr().unwrap())
    };
    let a: Arc<dyn Abrufer> = Arc::new(
        AbuseCh::neu(
            "threatfox",
            "abusech",
            Plattform::ThreatFox,
            &format!("{basis}/v2/files/exports/"),
            Geheimnis::neu(SCHLUESSEL).unwrap(),
            uhr(),
            http(),
        )
        .mit_wiederholung(SCHNELL),
    );
    let e = alles(&a, json!({ "art": "aktuell" })).await.unwrap_err();
    let text = format!("{e} {e:?}");
    assert!(!text.contains(SCHLUESSEL), "{text}");
}

#[tokio::test]
async fn schluessel_mit_unsicheren_zeichen_wird_nicht_gesendet() {
    let m = Mock::starten(|_| Antwort::ok(TF)).await;
    for kaputt in ["a/b", "a?b", "a b", "../x", "a%2f"] {
        let a = threatfox(&m, kaputt, uhr());
        let e = alles(&a, json!({ "art": "aktuell" })).await.unwrap_err();
        assert!(!format!("{e} {e:?}").contains(kaputt), "{e:?}");
    }
    assert!(m.anfragen().is_empty());
}

#[tokio::test]
async fn parametersaetze_werden_geprueft() {
    let m = Mock::starten(|_| Antwort::ok(TF)).await;
    let a = threatfox(&m, SCHLUESSEL, uhr());
    for p in [
        json!({}),
        json!({ "art": "alles" }),
        json!({ "art": "aktuell", "fremd": 1 }),
        json!({ "art": "aktuell", "datei": "../full.csv" }),
        json!({ "art": "aktuell", "datei": "a/recent.csv" }),
        json!({ "art": "aktuell", "datei": "recent.json" }),
        json!({ "art": "aktuell", "datei": "Recent.csv" }),
        json!({ "art": "voll", "ab": "2026-12-01", "bis": "2026-11-01" }),
        json!({ "art": "voll", "ab": "gestern" }),
        json!({ "art": "voll", "tage": 0 }),
        json!({ "art": "voll", "tage": 91 }),
        json!({ "art": "voll", "tage": 7, "ab": "2026-12-01" }),
        json!({ "art": "voll", "tage": 7, "bis": "2026-12-01" }),
        json!({ "art": "aktuell", "tage": 7 }),
        json!({ "art": "voll", "max": 0 }),
        json!({ "art": "voll", "max": 10_000_000 }),
    ] {
        let e = alles(&a, p.clone()).await.unwrap_err();
        assert!(matches!(e, AbrufFehler::Parametersatz(_)), "{p}: {e:?}");
    }
    assert!(m.anfragen().is_empty());
    // Eigener Dateiname (z. B. online.csv bei URLhaus) geht.
    alles(&a, json!({ "art": "aktuell", "datei": "online.csv" }))
        .await
        .unwrap();
    assert!(m.anfragen()[0].pfad.ends_with("/online.csv"));
}

#[tokio::test]
async fn gesamtexport_gefiltert_und_hoechstens_stuendlich() {
    let dump = volldump();
    let m = Mock::starten(move |_| Antwort::ok(dump.clone())).await;
    let u = uhr();
    let a = threatfox(&m, SCHLUESSEL, Arc::clone(&u));
    let p = json!({ "art": "voll", "ab": "2026-11-01", "bis": "2026-12-01" });
    let l = lieferungen(&a, p.clone()).await.unwrap();
    assert!(l[0].url.ends_with(&format!("{PLATZHALTER}/full.csv.zip")));
    let saetze = a.zerlegen(&l[0]).unwrap();
    let ids: Vec<&str> = saetze.iter().map(|s| s.schluessel.as_str()).collect();
    assert_eq!(ids, ["1"]);
    // Die abgelegte Seite enthält nur das Fenster.
    assert!(!String::from_utf8_lossy(&l[0].inhalt).contains("v0.example"));

    // Zweiter Gesamtabruf innerhalb der Stunde: abgelehnt, ohne Anfrage.
    u.weiter(time::Duration::minutes(59));
    let e = alles(&a, p.clone()).await.unwrap_err();
    assert!(format!("{e}").contains("stündlich"), "{e}");
    assert_eq!(m.anfragen().len(), 1);
    // Der aktuelle Export ist davon nicht betroffen.
    assert!(alles(&a, json!({ "art": "aktuell" })).await.is_ok());
    assert_eq!(m.anfragen().len(), 2);
    // Nach einer Stunde wieder erlaubt.
    u.weiter(time::Duration::minutes(1));
    assert_eq!(alles(&a, p).await.unwrap().len(), 1);
    assert_eq!(m.anfragen().len(), 3);
}

#[tokio::test]
async fn gesamtexport_mit_mitlaufendem_fenster() {
    let dump = volldump();
    let m = Mock::starten(move |_| Antwort::ok(dump.clone())).await;
    let u = uhr();
    let a = threatfox(&m, SCHLUESSEL, Arc::clone(&u));
    // 20.12. minus 19 Tage = 1.12.: der Tag der Grenze gehört dazu.
    let p = json!({ "art": "voll", "tage": 19 });
    let ids = |s: Vec<Datensatz>| s.into_iter().map(|d| d.schluessel).collect::<Vec<_>>();
    assert_eq!(ids(alles(&a, p.clone()).await.unwrap()), ["2"]);
    assert!(m.anfragen()[0].pfad.ends_with("/full.csv.zip"));
    // Am nächsten Tag ist das Fenster mitgewandert.
    u.weiter(time::Duration::days(1));
    assert!(alles(&a, p).await.is_ok_and(|s| s.is_empty()));
}

#[tokio::test]
async fn gesamtexport_ueber_max_scheitert_mit_monaten() {
    let dump = volldump();
    let m = Mock::starten(move |_| Antwort::ok(dump.clone())).await;
    let a = threatfox(&m, SCHLUESSEL, uhr());
    let e = alles(&a, json!({ "art": "voll", "max": 2 }))
        .await
        .unwrap_err()
        .to_string();
    assert!(e.contains("2026-10: 1, 2026-11: 1, 2026-12: 1"), "{e}");
    assert!(!e.contains(SCHLUESSEL), "{e}");
}

#[tokio::test]
async fn feodo_ohne_schluessel_json_und_csv() {
    let m = Mock::starten(|a| {
        if a.pfad.ends_with(".json") {
            Antwort::ok(FEODO_JSON)
        } else {
            Antwort::ok(FEODO_CSV)
        }
    })
    .await;
    let a: Arc<dyn Abrufer> = Arc::new(
        Feodo::neu(
            "feodo",
            "abusech",
            &format!("{}/downloads/", m.basis),
            http(),
        )
        .mit_wiederholung(SCHNELL),
    );
    assert_eq!(alles(&a, json!({})).await.unwrap().len(), 3);
    assert_eq!(alles(&a, json!({ "art": "voll" })).await.unwrap().len(), 4);
    let pfade: Vec<String> = m.anfragen().into_iter().map(|a| a.pfad).collect();
    assert_eq!(
        pfade,
        [
            "/downloads/ipblocklist.json",
            "/downloads/ipblocklist_aggressive.csv"
        ]
    );
    let e = alles(&a, json!({ "art": "anders" })).await.unwrap_err();
    assert!(matches!(e, AbrufFehler::Parametersatz(_)), "{e:?}");
}
