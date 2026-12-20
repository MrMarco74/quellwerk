//! CSAF-Abrufer gegen einen lokalen HTTP-Server: Kette Aggregator →
//! Metadaten → Liste → Dokumente, ROLIE mit und ohne `changes.csv`, TLP- und
//! Adressfilter, Überlappung ohne doppelte Abrufe, Erstbestand, Parametersätze
//! und das feste Verzeichnis (`bsi_wid`).

mod mock;

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use abrufer::fake::RamBuch;
use abrufer::http::{Http, HttpKonfig};
use abrufer::quellen::Csaf;
use abrufer::quellen::csaf::{Modus, dokument_erlaubt, verweis_erlaubt};
use abrufer::{
    AbrufFehler, Abrufer, AnbieterKonfig, Auftrag, Ausloeser, IntakeBuch, IntakeStand,
    IntakeStatus, Limits, Simuhr, Wiederholung, abrufen,
};
use mock::{Antwort, Mock};
use serde_json::{Value, json};
use time::OffsetDateTime;
use time::macros::datetime;

const DOK: &[u8] = include_bytes!("../../parser/tests/fixtures/csaf_siemens.json");
const BSI_DOK: &[u8] = include_bytes!("../../parser/tests/fixtures/csaf_bsi_wid.json");
const BSI_LISTE: &[u8] = include_bytes!("../../parser/tests/fixtures/csaf_changes_bsi.csv");

/// Jetzt laut Simuhr: 2026-12-20 10:00 UTC.
const JETZT: OffsetDateTime = datetime!(2026-12-20 10:00 UTC);

const SCHNELL: Wiederholung = Wiederholung {
    versuche: 2,
    basis: Duration::from_millis(10),
    hoechstens: Duration::from_millis(100),
};

/// `{B}` steht für die Basisadresse des Servers.
const AGGREGATOR: &str = r#"{
  "aggregator": {"category": "lister", "name": "Test"},
  "csaf_providers": [
    {"metadata": {"url": "{B}/feedco/provider-metadata.json", "role": "csaf_trusted_provider",
      "publisher": {"name": "Feed", "namespace": "https://www.feedco.example"}}},
    {"metadata": {"url": "{B}/dirco/provider-metadata.json", "role": "csaf_trusted_provider",
      "publisher": {"name": "Dir", "namespace": "https://www.dirco.example"}}},
    {"metadata": {"url": "{B}/probeco/provider-metadata.json", "role": "csaf_trusted_provider",
      "publisher": {"name": "Probe", "namespace": "https://probeco.example"}}},
    {"metadata": {"url": "http://fremd.example/provider-metadata.json", "role": "csaf_provider",
      "publisher": {"name": "Unsicher", "namespace": "https://unsicher.example"}}},
    {"metadata": {"url": "{B}/a/provider-metadata.json", "publisher": {"namespace": "https://doppelt.example"}}},
    {"metadata": {"url": "{B}/b/provider-metadata.json", "publisher": {"namespace": "https://www.doppelt.example"}}}
  ],
  "csaf_publishers": []
}"#;

const META_FEED: &str = r#"{"publisher": {"name": "Feed"}, "distributions": [{"rolie": {"feeds": [
  {"url": "{B}/feedco/white/feed.json", "tlp_label": "WHITE"},
  {"url": "{B}/feedco/amber/feed.json", "tlp_label": "AMBER"}]}}]}"#;

const FEED: &str = r#"{"feed": {"id": "f", "title": "f", "entry": [
  {"id": "A", "title": "A", "updated": "2026-12-19T00:00:00Z", "link": [{"rel": "self", "href": "{B}/feedco/white/2026/a.json"}]},
  {"id": "B", "title": "B", "updated": "2026-12-20T00:00:00Z", "link": [{"rel": "self", "href": "{B}/feedco/white/2026/b.json"}]},
  {"id": "X", "title": "X", "updated": "2026-12-20T00:00:00Z", "link": [{"rel": "self", "href": "https://boese.example/x.json"}]},
  {"id": "C", "title": "C", "updated": "2026-12-01T00:00:00Z", "link": [{"rel": "self", "href": "{B}/feedco/white/2025/c.json"}]}
]}}"#;

const META_DIR: &str = r#"{"publisher": {"name": "Dir"}, "distributions": [
  {"directory_url": "{B}/dirco/csaf/"}, {"directory_url": "{B}/dirco/csaf/amber/"}]}"#;

const META_PROBE: &str = r#"{"distributions": [{"rolie": {"feeds": [
  {"url": "{B}/probeco/white/feed.json", "tlp_label": "WHITE"}]}}]}"#;

const PROBE_LISTE: &str = "\"2026/p1.json\",\"2026-12-19T23:00:00+0000\"\n";

/// Liste des Verzeichnisses `dirco`, im Test änderbar.
const DIR_LISTE: &str = "\
\"2026/d3.json\",\"2026-12-20T00:00:00.000Z\"
\"2026/d2.json\",\"2026-12-19T00:00:00.000Z\"
\"2026/amber.json\",\"2026-12-19T00:00:00.000Z\"
\"2025/d1.json\",\"2025-03-01T00:00:00.000Z\"
";

fn limits() -> Arc<Limits> {
    let mut m = HashMap::new();
    for a in ["csaf", "bsi"] {
        m.insert(
            a.to_owned(),
            AnbieterKonfig {
                anfragen: 1000,
                fenster: Duration::from_secs(1),
                parallel: 1,
            },
        );
    }
    Arc::new(Limits::neu(8, m, AnbieterKonfig::VORSICHTIG))
}

struct Server {
    m: Mock,
    dir_liste: Arc<Mutex<String>>,
}

async fn server() -> Server {
    let basis = Arc::new(Mutex::new(String::new()));
    let dir_liste = Arc::new(Mutex::new(DIR_LISTE.to_owned()));
    let (b, l) = (Arc::clone(&basis), Arc::clone(&dir_liste));
    let amber = String::from_utf8(DOK.to_vec())
        .unwrap()
        .replace("\"WHITE\"", "\"AMBER\"");
    let m = Mock::starten(move |a| {
        let mit_basis = |t: &str| Antwort::ok(t.replace("{B}", &b.lock().unwrap()));
        match a.pfad.as_str() {
            "/agg/aggregator.json" => mit_basis(AGGREGATOR),
            "/feedco/provider-metadata.json" => mit_basis(META_FEED),
            "/feedco/white/feed.json" => mit_basis(FEED),
            "/dirco/provider-metadata.json" => mit_basis(META_DIR),
            "/dirco/csaf/changes.csv" => Antwort::ok(l.lock().unwrap().clone()),
            "/dirco/csaf/2026/amber.json" => Antwort::ok(amber.clone()),
            "/probeco/provider-metadata.json" => mit_basis(META_PROBE),
            "/probeco/white/changes.csv" => Antwort::ok(PROBE_LISTE),
            "/bsi/white/changes.csv" => Antwort::ok(BSI_LISTE),
            p if p.starts_with("/bsi/white/") => Antwort::ok(BSI_DOK),
            p if p.ends_with(".json")
                && !p.contains("provider-metadata")
                && !p.ends_with("feed.json") =>
            {
                Antwort::ok(DOK)
            }
            _ => Antwort::status(404),
        }
    })
    .await;
    *basis.lock().unwrap() = m.basis.clone();
    Server { m, dir_liste }
}

fn http() -> Http {
    Http::neu(&HttpKonfig {
        zeitlimit: Duration::from_secs(10),
        ..Default::default()
    })
    .unwrap()
}

fn aggregator(s: &Server) -> Csaf {
    Csaf::neu(
        "csaf_aggregator",
        "csaf",
        &format!("{}/agg/aggregator.json", s.m.basis),
        Modus::Aggregator,
        Arc::new(Simuhr::neu(JETZT)),
        http(),
    )
    .mit_zusatz(&[])
    .mit_wiederholung(SCHNELL)
}

fn bsi(s: &Server) -> Arc<dyn Abrufer> {
    Arc::new(
        Csaf::neu(
            "bsi_wid",
            "bsi",
            &format!("{}/bsi/white", s.m.basis),
            Modus::Verzeichnis,
            Arc::new(Simuhr::neu(JETZT)),
            http(),
        )
        .mit_wiederholung(SCHNELL),
    )
}

/// Schlüssel der Sätze eines Abrufs.
async fn abruf(a: &Arc<dyn Abrufer>, p: &Value) -> Result<Vec<String>, AbrufFehler> {
    let lieferungen = abrufen(
        &limits(),
        a,
        &Auftrag {
            parametersatz: p.clone(),
        },
    )
    .await?;
    let mut schluessel = Vec::new();
    for l in &lieferungen {
        schluessel.extend(a.zerlegen(l)?.into_iter().map(|d| d.schluessel));
    }
    Ok(schluessel)
}

fn pfade(m: &Mock, schon: &mut usize) -> Vec<String> {
    let alle = m.anfragen();
    let neu = alle[*schon..].iter().map(|a| a.pfad.clone()).collect();
    *schon = alle.len();
    neu
}

async fn erfolg(buch: &RamBuch, quelle: &str, p: &Value, abgerufen: OffsetDateTime) {
    let mut stand = IntakeStand {
        id: 0,
        quelle: quelle.into(),
        parametersatz: p.clone(),
        ausloeser: Ausloeser::Planer,
        status: IntakeStatus::Wartet,
        fruehestens: None,
        angelegt_am: abgerufen,
        gestartet_am: None,
        beendet_am: None,
        abgerufen_am: None,
        fehler: None,
    };
    stand.id = buch.anlegen(&stand).await.unwrap();
    stand.status = IntakeStatus::Fertig;
    stand.beendet_am = Some(abgerufen);
    stand.abgerufen_am = Some(abgerufen);
    buch.aktualisieren(&stand).await.unwrap();
}

#[tokio::test]
async fn rolie_ohne_changes_csv_nur_weiss_und_nur_eigene_domain() {
    let s = server().await;
    let a: Arc<dyn Abrufer> = Arc::new(aggregator(&s));
    let mut n = 0;
    let k = abruf(&a, &json!({ "art": "geaendert", "herausgeber": "feedco" }))
        .await
        .unwrap();
    assert_eq!(
        pfade(&s.m, &mut n),
        [
            "/agg/aggregator.json",
            "/feedco/provider-metadata.json",
            "/feedco/white/changes.csv",
            "/feedco/white/feed.json",
            "/feedco/white/2026/a.json",
            "/feedco/white/2026/b.json",
        ]
    );
    // Feed-Dokumente haben alle dieselbe ID, Präfix aus dem Herausgeber.
    assert_eq!(k, ["feedco:SSA-579716", "feedco:SSA-579716"]);
}

#[tokio::test]
async fn verzeichnis_mit_changes_csv_und_tlp_filter() {
    let s = server().await;
    let a: Arc<dyn Abrufer> = Arc::new(aggregator(&s));
    let mut n = 0;
    let k = abruf(&a, &json!({ "art": "geaendert", "herausgeber": "dirco" }))
        .await
        .unwrap();
    // Das Amber-Verzeichnis wird nicht gelesen; das Amber-Dokument im
    // weißen Verzeichnis wird geholt, aber verworfen.
    assert_eq!(
        pfade(&s.m, &mut n),
        [
            "/agg/aggregator.json",
            "/dirco/provider-metadata.json",
            "/dirco/csaf/changes.csv",
            "/dirco/csaf/2026/amber.json",
            "/dirco/csaf/2026/d2.json",
            "/dirco/csaf/2026/d3.json",
        ]
    );
    assert_eq!(k.len(), 2);
}

#[tokio::test]
async fn rolie_mit_changes_csv_liest_feed_nicht() {
    let s = server().await;
    let a: Arc<dyn Abrufer> = Arc::new(aggregator(&s));
    let mut n = 0;
    let k = abruf(&a, &json!({ "art": "voll", "herausgeber": "probeco" }))
        .await
        .unwrap();
    assert_eq!(
        pfade(&s.m, &mut n)[2..],
        ["/probeco/white/changes.csv", "/probeco/white/2026/p1.json"]
    );
    assert_eq!(k, ["probeco:SSA-579716"]);
}

#[tokio::test]
async fn ueberlappung_holt_geholtes_nicht_doppelt() {
    let s = server().await;
    let p = json!({ "art": "geaendert", "herausgeber": "dirco" });
    let buch = RamBuch::neu();
    let a: Arc<dyn Abrufer> = Arc::new(aggregator(&s).mit_buch(buch.clone()));
    let mut n = 0;
    abruf(&a, &p).await.unwrap();
    assert_eq!(pfade(&s.m, &mut n).len(), 6);

    // Lauf 1 erfolgreich; Lauf 2 überlappt zwei Tage, holt aber nur das
    // geänderte Dokument.
    erfolg(&buch, "csaf_aggregator", &p, JETZT).await;
    s.dir_liste
        .lock()
        .unwrap()
        .insert_str(0, "\"2026/d2.json\",\"2026-12-20T09:00:00.000Z\"\n");
    abruf(&a, &p).await.unwrap();
    assert_eq!(pfade(&s.m, &mut n)[3..], ["/dirco/csaf/2026/d2.json"]);

    // Lauf 2 ohne Erfolg: Lauf 3 holt dessen Dokument erneut.
    abruf(&a, &p).await.unwrap();
    assert_eq!(pfade(&s.m, &mut n)[3..], ["/dirco/csaf/2026/d2.json"]);
}

#[tokio::test]
async fn erstbestand_jahr_und_teile() {
    let s = server().await;
    let a: Arc<dyn Abrufer> = Arc::new(aggregator(&s));
    let mut n = 0;
    // Jahr aus dem Pfad.
    abruf(&a, &json!({ "jahr": 2025, "herausgeber": "dirco" }))
        .await
        .unwrap();
    assert_eq!(pfade(&s.m, &mut n)[3..], ["/dirco/csaf/2025/d1.json"]);
    // Teile ergänzen sich ohne Überschneidung.
    let mut alle = Vec::new();
    for teil in 0..3 {
        abruf(
            &a,
            &json!({ "art": "voll", "teile": 3, "teil": teil, "herausgeber": "dirco" }),
        )
        .await
        .unwrap();
        alle.extend(pfade(&s.m, &mut n).into_iter().skip(3));
    }
    alle.sort();
    assert_eq!(
        alle,
        [
            "/dirco/csaf/2025/d1.json",
            "/dirco/csaf/2026/amber.json",
            "/dirco/csaf/2026/d2.json",
            "/dirco/csaf/2026/d3.json",
        ]
    );
}

#[tokio::test]
async fn byte_grenze() {
    let s = server().await;
    let a: Arc<dyn Abrufer> = Arc::new(aggregator(&s).mit_budget(1));
    let mut n = 0;
    abruf(&a, &json!({ "art": "voll", "herausgeber": "dirco" }))
        .await
        .unwrap();
    assert_eq!(pfade(&s.m, &mut n)[3..], ["/dirco/csaf/2025/d1.json"]);
}

#[tokio::test]
async fn herausgeber_fehlerfaelle() {
    let s = server().await;
    let a: Arc<dyn Abrufer> = Arc::new(aggregator(&s));
    let mut n = 0;
    for k in ["unbekannt", "doppelt", "unsicher"] {
        let e = abruf(&a, &json!({ "art": "voll", "herausgeber": k })).await;
        assert!(matches!(e, Err(AbrufFehler::Zerlegen(_))), "{k}: {e:?}");
    }
    // Nur das Aggregator-Verzeichnis wurde je gelesen.
    assert!(
        pfade(&s.m, &mut n)
            .iter()
            .all(|p| p == "/agg/aggregator.json")
    );
}

#[tokio::test]
async fn zusatztabelle_ohne_aggregator() {
    let s = server().await;
    let url = format!("{}/dirco/provider-metadata.json", s.m.basis);
    let a: Arc<dyn Abrufer> = Arc::new(aggregator(&s).mit_zusatz(&[("extra", url.as_str())]));
    let mut n = 0;
    let k = abruf(&a, &json!({ "jahr": 2025, "herausgeber": "extra" }))
        .await
        .unwrap();
    assert_eq!(pfade(&s.m, &mut n)[0], "/dirco/provider-metadata.json");
    assert_eq!(k, ["extra:SSA-579716"]);
}

#[tokio::test]
async fn ungueltige_parametersaetze_ohne_anfrage() {
    let s = server().await;
    let a: Arc<dyn Abrufer> = Arc::new(aggregator(&s));
    let b = bsi(&s);
    for p in [
        json!({ "art": "geaendert" }),
        json!({ "art": "geaendert", "herausgeber": "redhat" }),
        json!({ "art": "geaendert", "herausgeber": "cert-bund" }),
        json!({ "art": "geaendert", "herausgeber": "Gross" }),
        json!({ "art": "geaendert", "herausgeber": "dirco", "ueberlappung_s": 999999 }),
        json!({ "art": "nix", "herausgeber": "dirco" }),
        json!({ "jahr": 2026, "teile": 2, "teil": 2, "herausgeber": "dirco" }),
        json!({ "dokument": "2026/x.json", "herausgeber": "dirco" }),
    ] {
        let e = abruf(&a, &p).await;
        assert!(
            matches!(e, Err(AbrufFehler::Parametersatz(_))),
            "{p}: {e:?}"
        );
    }
    for p in [
        json!({ "art": "geaendert", "herausgeber": "dirco" }),
        json!({ "dokument": "../x.json" }),
    ] {
        let e = abruf(&b, &p).await;
        assert!(
            matches!(e, Err(AbrufFehler::Parametersatz(_))),
            "{p}: {e:?}"
        );
    }
    assert!(s.m.anfragen().is_empty());
}

#[tokio::test]
async fn bsi_verzeichnis_ohne_praefix() {
    let s = server().await;
    let b = bsi(&s);
    let mut n = 0;
    let k = abruf(&b, &json!({ "art": "geaendert", "tage": 3 }))
        .await
        .unwrap();
    // Drei Tage zurück: die zwölf Hinweise vom 17.12. 23:00 UTC.
    let p = pfade(&s.m, &mut n);
    assert_eq!(p[0], "/bsi/white/changes.csv");
    assert_eq!(p.len(), 13);
    assert_eq!(k.len(), 12);
    assert!(k.iter().all(|k| k == "WID-SEC-W-2026-5424"));
    // Erstbestand nach Jahr und Einzeldokument.
    abruf(&b, &json!({ "jahr": 2022 })).await.unwrap();
    assert_eq!(
        pfade(&s.m, &mut n)[1..],
        ["/bsi/white/2022/bsi-2022-0001.json"]
    );
    abruf(&b, &json!({ "dokument": "2026/wid-sec-w-2026-1.json" }))
        .await
        .unwrap();
    assert_eq!(
        pfade(&s.m, &mut n),
        ["/bsi/white/2026/wid-sec-w-2026-1.json"]
    );
}

#[tokio::test]
async fn dokument_weiterleitung_auf_fremdes_ziel_wird_nicht_verfolgt() {
    let fremd = Mock::starten(|_| Antwort::ok(BSI_DOK)).await;
    let ziel = format!("{}/bsi/white/2026/x.json", fremd.basis);
    let m = Mock::starten(move |_| Antwort::status(302).mit_kopf("location", &ziel)).await;
    let b: Arc<dyn Abrufer> = Arc::new(
        Csaf::neu(
            "bsi_wid",
            "bsi",
            &format!("{}/bsi/white", m.basis),
            Modus::Verzeichnis,
            Arc::new(Simuhr::neu(JETZT)),
            http(),
        )
        .mit_wiederholung(SCHNELL),
    );
    let e = abruf(&b, &json!({ "dokument": "2026/x.json" }))
        .await
        .unwrap_err();
    assert!(e.to_string().contains("nicht erlaubt"), "{e}");
    assert!(fremd.anfragen().is_empty());
}

#[test]
fn adressregeln() {
    let liste = "https://cert-portal.hersteller.example/csaf/feed.json";
    assert!(dokument_erlaubt(
        "https://cert-portal.hersteller.example/csaf/ssa-1.json",
        liste
    ));
    assert!(dokument_erlaubt(
        "https://www.hersteller.example/ssa-1.json",
        liste
    ));
    assert!(!dokument_erlaubt("https://boese.example/ssa-1.json", liste));
    assert!(!dokument_erlaubt(
        "http://cert-portal.hersteller.example/csaf/ssa-1.json",
        liste
    ));
    assert!(!dokument_erlaubt(
        "https://192.0.2.20/ssa-1.json",
        "https://192.0.2.20/f.json"
    ));
    assert!(dokument_erlaubt(
        "http://127.0.0.1:8080/a.json",
        "http://127.0.0.1:8080/f.json"
    ));
    assert!(!dokument_erlaubt(
        "http://127.0.0.1:8081/a.json",
        "http://127.0.0.1:8080/f.json"
    ));
    assert!(verweis_erlaubt(
        "https://psirt.anderer.example/provider-metadata.json",
        "https://aggregator.example/aggregator.json"
    ));
    assert!(!verweis_erlaubt(
        "http://psirt.anderer.example/provider-metadata.json",
        "https://aggregator.example/aggregator.json"
    ));
    assert!(!verweis_erlaubt(
        "https://192.0.2.10/provider-metadata.json",
        "https://aggregator.example/aggregator.json"
    ));
}

#[tokio::test]
async fn byte_grenze_je_parametersatz_auch_gleichzeitig() {
    let s = server().await;
    let a: Arc<dyn Abrufer> = Arc::new(aggregator(&s).mit_budget(1));
    let p1 = json!({ "jahr": 2026, "herausgeber": "dirco" });
    let p2 = json!({ "jahr": 2025, "herausgeber": "dirco" });
    let (k1, k2) = tokio::join!(abruf(&a, &p1), abruf(&a, &p2));
    k1.unwrap();
    k2.unwrap();
    // Jeder Satz hat seine eigene Grenze: je ein Dokument angefragt.
    let alle = pfade(&s.m, &mut 0);
    let zahl = |j: &str| alle.iter().filter(|p| p.starts_with(j)).count();
    assert_eq!(zahl("/dirco/csaf/2026/"), 1);
    assert_eq!(zahl("/dirco/csaf/2025/"), 1);
    // Nacheinander ebenso: der zweite Satz erbt den Verbrauch nicht.
    let mut n = alle.len();
    abruf(&a, &p2).await.unwrap();
    assert_eq!(pfade(&s.m, &mut n)[3..], ["/dirco/csaf/2025/d1.json"]);
}
