//! Abrufer der Lagequellen gegen einen lokalen HTTP-Server: Pfade und
//! Parameter, Blättern (SEC), Zeitraum ab letztem Erfolg, Anbieterlimit,
//! Wiederholung, Geheimnisse und Plausibilität. Kein Netz nach außen.

mod mock;

use std::collections::{BTreeSet, HashMap};
use std::sync::Arc;
use std::time::Duration;

use abrufer::fake::RamBuch;
use abrufer::http::{Geheimnis, Http, HttpKonfig};
use abrufer::quellen::{
    CloudflareRadar, KonBriefing, RansomLook, RansomwareLive, Searxng, SecEdgar,
};
use abrufer::{
    AbrufFehler, Abrufer, AnbieterKonfig, Auftrag, Ausloeser, Datensatz, IntakeBuch, IntakeStand,
    IntakeStatus, Limits, Simuhr, Wiederholung, abrufen,
};
use mock::{Antwort, Mock};
use serde_json::{Value, json};
use time::macros::datetime;

const RW_LIVE: &[u8] = include_bytes!("../../parser/tests/fixtures/ransomware_live.json");
const RANSOMLOOK: &[u8] = include_bytes!("../../parser/tests/fixtures/ransomlook.json");
const KB: &[u8] = include_bytes!("../../parser/tests/fixtures/konbriefing.html");
const KB_UMGEBAUT: &[u8] = include_bytes!("../../parser/tests/fixtures/konbriefing_umgebaut.html");
const SEC: &[u8] = include_bytes!("../../parser/tests/fixtures/sec_edgar.json");
const RADAR: &[u8] = include_bytes!("../../parser/tests/fixtures/cloudflare_radar.json");
const SEARXNG: &[u8] = include_bytes!("../../parser/tests/fixtures/searxng.json");

const SCHNELL: Wiederholung = Wiederholung {
    versuche: 3,
    basis: Duration::from_millis(10),
    hoechstens: Duration::from_millis(100),
};

fn http() -> Http {
    Http::neu(&HttpKonfig {
        zeitlimit: Duration::from_secs(10),
        ..Default::default()
    })
    .unwrap()
}

fn uhr() -> Arc<Simuhr> {
    Arc::new(Simuhr::neu(datetime!(2026-12-14 06:00 UTC)))
}

fn limits(anbieter: &str, anfragen: u32, fenster: Duration, parallel: usize) -> Arc<Limits> {
    let mut m = HashMap::new();
    m.insert(
        anbieter.to_owned(),
        AnbieterKonfig {
            anfragen,
            fenster,
            parallel,
        },
    );
    Arc::new(Limits::neu(8, m, AnbieterKonfig::VORSICHTIG))
}

fn offen(anbieter: &str) -> Arc<Limits> {
    limits(anbieter, 1000, Duration::from_secs(1), 8)
}

fn auftrag(p: Value) -> Auftrag {
    Auftrag { parametersatz: p }
}

async fn alles(
    limits: &Arc<Limits>,
    a: &Arc<dyn Abrufer>,
    p: Value,
) -> Result<Vec<Datensatz>, AbrufFehler> {
    let mut saetze = Vec::new();
    for l in abrufen(limits, a, &auftrag(p)).await? {
        saetze.extend(a.zerlegen(&l)?);
    }
    Ok(saetze)
}

fn parameterfehler<T: std::fmt::Debug>(r: Result<T, AbrufFehler>) {
    assert!(
        matches!(r, Err(AbrufFehler::Parametersatz(_))),
        "Parametersatzfehler erwartet: {r:?}"
    );
}

async fn buch_mit_erfolg(quelle: &str, p: &Value, abgerufen: time::OffsetDateTime) -> Arc<RamBuch> {
    let buch = RamBuch::neu();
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
    buch
}

// --- Leak-Seiten -------------------------------------------------------------

#[tokio::test]
async fn ransomware_live_gesamtdatei() {
    let m = Mock::starten(|_| Antwort::ok(RW_LIVE)).await;
    let url = format!("{}/victims.json", m.basis);
    let a: Arc<dyn Abrufer> = Arc::new(RansomwareLive::neu(
        "ransomware_live",
        "ransomware_live",
        &url,
        http(),
    ));
    let saetze = alles(&offen("ransomware_live"), &a, json!({}))
        .await
        .unwrap();
    assert_eq!(saetze.len(), 3);
    assert_eq!(m.anfragen()[0].pfad, "/victims.json");
    parameterfehler(alles(&offen("ransomware_live"), &a, json!({ "tage": 7 })).await);
    assert_eq!(m.anfragen().len(), 1);
}

/// Höchstens ein Abruf je 30 min: kein eigenes Wiederholen nach 5xx/429 (jede
/// Wiederholung wäre ein weiterer Abruf), das Limit trennt aufeinanderfolgende
/// Abrufe.
#[tokio::test]
async fn ransomware_live_ohne_wiederholung_und_mit_abstand() {
    let fehler = Mock::starten(|_| Antwort::status(503)).await;
    let a: Arc<dyn Abrufer> = Arc::new(RansomwareLive::neu(
        "ransomware_live",
        "ransomware_live",
        &format!("{}/victims.json", fehler.basis),
        http(),
    ));
    let r = alles(&offen("ransomware_live"), &a, json!({})).await;
    assert!(matches!(r, Err(AbrufFehler::Wiederholbar { .. })), "{r:?}");
    assert_eq!(fehler.anfragen().len(), 1);

    let m = Mock::starten(|_| Antwort::ok(RW_LIVE)).await;
    let a: Arc<dyn Abrufer> = Arc::new(RansomwareLive::neu(
        "ransomware_live",
        "ransomware_live",
        &format!("{}/victims.json", m.basis),
        http(),
    ));
    let fenster = Duration::from_millis(400);
    let l = limits("ransomware_live", 1, fenster, 1);
    alles(&l, &a, json!({})).await.unwrap();
    alles(&l, &a, json!({})).await.unwrap();
    let z = m.anfragen();
    assert_eq!(z.len(), 2);
    let abstand = z[1].zeit - z[0].zeit;
    assert!(
        abstand >= fenster - Duration::from_millis(50),
        "{abstand:?}"
    );
}

#[tokio::test]
async fn ransomlook_tage_im_pfad() {
    let m = Mock::starten(|_| Antwort::ok(RANSOMLOOK)).await;
    let a: Arc<dyn Abrufer> = Arc::new(
        RansomLook::neu(
            "ransomlook",
            "ransomlook",
            &format!("{}/api/last", m.basis),
            http(),
        )
        .mit_wiederholung(SCHNELL),
    );
    let saetze = alles(&offen("ransomlook"), &a, json!({ "tage": 7 }))
        .await
        .unwrap();
    assert_eq!(saetze.len(), 2);
    assert_eq!(m.anfragen()[0].pfad, "/api/last/7");
    alles(&offen("ransomlook"), &a, json!({})).await.unwrap();
    assert_eq!(m.anfragen()[1].pfad, "/api/last/7");
    for falsch in [
        json!({ "tage": 0 }),
        json!({ "tage": 31 }),
        json!({ "n": 7 }),
    ] {
        parameterfehler(alles(&offen("ransomlook"), &a, falsch).await);
    }
    assert_eq!(m.anfragen().len(), 2);
}

// --- KonBriefing -------------------------------------------------------------

#[tokio::test]
async fn konbriefing_seite_und_mindestzahl() {
    let m = Mock::starten(|_| Antwort::ok(KB)).await;
    let a: Arc<dyn Abrufer> = Arc::new(
        KonBriefing::neu("konbriefing", "konbriefing", &m.basis, http()).mit_wiederholung(SCHNELL),
    );
    // Standardgrenze 100: vier Vorfälle sind eine Warnung, kein Fehler.
    let saetze = alles(&offen("konbriefing"), &a, json!({})).await.unwrap();
    assert_eq!(saetze.len(), 4);
    let saetze = alles(&offen("konbriefing"), &a, json!({ "mindestens": 3 }))
        .await
        .unwrap();
    assert_eq!(saetze.len(), 4);
    parameterfehler(alles(&offen("konbriefing"), &a, json!({ "mindestens": "viele" })).await);
}

/// Geänderter Seitenaufbau: Fehler beim Zerlegen, keine stille leere Menge
/// (sonst zählte der Abruf als Erfolg ohne Daten).
#[tokio::test]
async fn konbriefing_umgebaute_seite_ist_fehler() {
    let m = Mock::starten(|_| Antwort::ok(KB_UMGEBAUT)).await;
    let a: Arc<dyn Abrufer> = Arc::new(KonBriefing::neu(
        "konbriefing",
        "konbriefing",
        &m.basis,
        http(),
    ));
    match alles(&offen("konbriefing"), &a, json!({})).await {
        Err(AbrufFehler::Zerlegen(t)) => assert!(t.contains("Seitenaufbau"), "{t}"),
        anders => panic!("Zerlegefehler erwartet: {anders:?}"),
    }
}

// --- SEC EDGAR ---------------------------------------------------------------

/// Treffer einer synthetischen Suchseite; jeder zweite ohne Item 1.05.
fn sec_seite(jahr: &str, from: u64, anzahl: u64, gesamt: u64, form: &str) -> Vec<u8> {
    let hits: Vec<Value> = (from..from + anzahl)
        .map(|i| {
            let adsh = format!("0000999{}-{}-{i:06}", &jahr[2..], &jahr[2..]);
            let items = if i % 2 == 0 {
                json!(["1.05", "9.01"])
            } else {
                json!(["8.01"])
            };
            json!({ "_id": format!("{adsh}:doc.htm"), "_source": {
                "adsh": adsh, "form": form, "file_date": format!("{jahr}-06-01"),
                "display_names": ["Example Corp  (CIK 0000999999)"], "items": items,
            }})
        })
        .collect();
    serde_json::to_vec(
        &json!({ "hits": { "total": { "value": gesamt, "relation": "eq" }, "hits": hits } }),
    )
    .unwrap()
}

fn sec(basis: &str) -> SecEdgar {
    SecEdgar::neu(
        "sec_8k",
        "sec",
        &format!("{basis}/LATEST/search-index"),
        uhr(),
        http(),
    )
    .mit_wiederholung(SCHNELL)
}

/// Ohne bisherigen Erfolg ab 2023-12-01 je Kalenderjahr; die erste Seite nennt
/// die Gesamtzahl (250), die Folgeseiten blättern mit `from` in Schritten der
/// Seitengröße (100). Nur Treffer mit Item 1.05 werden Sätze.
#[tokio::test]
async fn sec_blaettert_je_jahr_und_filtert_item_1_05() {
    let m = Mock::starten(|a| {
        let jahr = a.param("startdt").unwrap()[..4].to_owned();
        let from: u64 = a.param("from").unwrap().parse().unwrap();
        let anzahl = 100.min(250 - from);
        Antwort::ok(sec_seite(
            &jahr,
            from,
            anzahl,
            250,
            a.param("forms").unwrap(),
        ))
    })
    .await;
    let a: Arc<dyn Abrufer> = Arc::new(
        sec(&m.basis)
            .mit_user_agent("Beispiel Betrieb admin@example.org")
            .unwrap(),
    );
    let p = json!({ "form": "8-K/A", "q": "\"Item 1.05\"" });
    let saetze = alles(&limits("sec", 10, Duration::from_millis(100), 2), &a, p)
        .await
        .unwrap();
    let anfragen = m.anfragen();
    let spannen: BTreeSet<(String, String)> = anfragen
        .iter()
        .map(|a| {
            (
                a.param("startdt").unwrap().into(),
                a.param("enddt").unwrap().into(),
            )
        })
        .collect();
    assert_eq!(
        spannen.into_iter().collect::<Vec<_>>(),
        [
            ("2023-12-01".into(), "2023-12-31".into()),
            ("2024-01-01".into(), "2024-12-31".into()),
            ("2025-01-01".into(), "2025-12-31".into()),
            ("2026-01-01".into(), "2026-12-14".into()),
        ]
    );
    assert_eq!(anfragen.len(), 4 * 3);
    let froms: BTreeSet<&str> = anfragen.iter().map(|a| a.param("from").unwrap()).collect();
    assert_eq!(froms.into_iter().collect::<Vec<_>>(), ["0", "100", "200"]);
    for an in &anfragen {
        assert_eq!(an.pfad, "/LATEST/search-index");
        assert_eq!(an.param("q"), Some("\"Item 1.05\""));
        assert_eq!(an.param("forms"), Some("8-K/A"));
        assert_eq!(an.param("dateRange"), Some("custom"));
        assert_eq!(
            an.kopf.get("user-agent").map(String::as_str),
            Some("Beispiel Betrieb admin@example.org")
        );
    }
    // Je Jahr 250 Treffer, davon 125 mit Item 1.05; 8-K/A bleiben.
    assert_eq!(saetze.len(), 4 * 125);
    assert!(saetze.iter().all(|s| s.inhalt["form"] == "8-K/A"));
    assert!(saetze.iter().all(|s| s.inhalt["items"][0] == "1.05"));
}

/// Mit bisherigem Erfolg: ab diesem minus 14 Tagen Überlappung, eine Spanne.
#[tokio::test]
async fn sec_zeitraum_ab_letztem_erfolg() {
    let m = Mock::starten(|_| Antwort::ok(SEC)).await;
    let p = json!({ "form": "8-K", "q": "cybersecurity incident" });
    let buch = buch_mit_erfolg("sec_8k", &p, datetime!(2026-12-10 05:00 UTC)).await;
    let a: Arc<dyn Abrufer> = Arc::new(sec(&m.basis).mit_buch(buch));
    let saetze = alles(&offen("sec"), &a, p).await.unwrap();
    let anfragen = m.anfragen();
    assert_eq!(anfragen.len(), 1, "5 Treffer passen auf die erste Seite");
    assert_eq!(anfragen[0].param("startdt"), Some("2026-11-26"));
    assert_eq!(anfragen[0].param("enddt"), Some("2026-12-14"));
    // Testdatei: 8-K mit 1.05 und 8-K/A mit 1.05 bleiben, ohne 1.05 nicht.
    let schluessel: Vec<&str> = saetze.iter().map(|s| s.schluessel.as_str()).collect();
    assert_eq!(schluessel, ["0000999901-24-000011", "0000999901-24-000020"]);
}

#[tokio::test]
async fn sec_standard_user_agent_ohne_kontaktdaten_und_parameter() {
    let m = Mock::starten(|_| Antwort::ok(SEC)).await;
    let a: Arc<dyn Abrufer> = Arc::new(sec(&m.basis));
    alles(
        &offen("sec"),
        &a,
        json!({ "form": "8-K", "q": "x", "ab": "2026-12-01" }),
    )
    .await
    .unwrap();
    let ua = m.anfragen()[0].kopf["user-agent"].clone();
    assert!(ua.starts_with("quellwerk/") && !ua.contains('@'), "{ua}");
    assert!(sec(&m.basis).mit_user_agent("  ").is_err());
    assert!(sec(&m.basis).mit_user_agent("a\nb").is_err());
    for falsch in [
        json!({ "form": "10-K", "q": "x" }),
        json!({ "form": "8-K" }),
        json!({ "form": "8-K", "q": "" }),
        json!({ "form": "8-K", "q": "x", "ab": "gestern" }),
        json!({ "form": "8-K", "q": "x", "zusatz": 1 }),
    ] {
        parameterfehler(alles(&offen("sec"), &a, falsch).await);
    }
    assert_eq!(m.anfragen().len(), 1);
}

/// Über 10 000 Treffer blättert die Suche nicht: höchstens bis dahin.
#[tokio::test]
async fn sec_blaettert_hoechstens_bis_10000() {
    let m = Mock::starten(|a| {
        let from: u64 = a.param("from").unwrap().parse().unwrap();
        Antwort::ok(sec_seite("2026", from, 100, 25_000, "8-K"))
    })
    .await;
    let a: Arc<dyn Abrufer> = Arc::new(sec(&m.basis));
    alles(
        &offen("sec"),
        &a,
        json!({ "form": "8-K", "q": "x", "ab": "2026-12-01" }),
    )
    .await
    .unwrap();
    let froms: Vec<u64> = m
        .anfragen()
        .iter()
        .map(|a| a.param("from").unwrap().parse().unwrap())
        .collect();
    assert_eq!(froms.len(), 100);
    assert_eq!(froms.iter().max(), Some(&9900));
}

// --- Cloudflare Radar --------------------------------------------------------

fn radar(basis: &str, token: &str) -> CloudflareRadar {
    CloudflareRadar::neu(
        "cloudflare_radar",
        "cloudflare",
        &format!("{basis}/client/v4/radar/attacks"),
        Geheimnis::neu(token).unwrap(),
        uhr(),
        http(),
    )
    .mit_wiederholung(SCHNELL)
}

#[tokio::test]
async fn cloudflare_token_nur_im_kopf_und_fenster() {
    let m = Mock::starten(|_| Antwort::ok(RADAR)).await;
    let r = radar(&m.basis, "cf-geheim");
    assert!(!format!("{r:?}").contains("cf-geheim"));
    let a: Arc<dyn Abrufer> = Arc::new(r);
    let p = json!({ "name": "l7_ziele_woche", "pfad": "layer7/top/locations/target", "fenster": "woche", "limit": 50 });
    let lieferungen = abrufen(&offen("cloudflare"), &a, &auftrag(p))
        .await
        .unwrap();
    let an = &m.anfragen()[0];
    assert_eq!(
        an.pfad,
        "/client/v4/radar/attacks/layer7/top/locations/target"
    );
    assert_eq!(an.param("dateStart"), Some("2026-12-07T00:00:00Z"));
    assert_eq!(an.param("dateEnd"), Some("2026-12-14T00:00:00Z"));
    assert_eq!(an.param("limit"), Some("50"));
    assert_eq!(an.param("format"), Some("json"));
    assert_eq!(
        an.kopf.get("authorization").map(String::as_str),
        Some("Bearer cf-geheim")
    );
    for l in &lieferungen {
        assert!(!l.url.contains("cf-geheim") && !l.parametersatz.to_string().contains("cf-geheim"));
    }
    let saetze = a.zerlegen(&lieferungen[0]).unwrap();
    assert_eq!(saetze.len(), 1);
    assert_eq!(saetze[0].schluessel, "l7_ziele_woche|2026-12-14");
    assert_eq!(saetze[0].quellzeit, Some(datetime!(2026-12-14 00:00 UTC)));
    assert_eq!(saetze[0].inhalt["top_0"][0]["targetCountryAlpha2"], "US");
}

#[tokio::test]
async fn cloudflare_jahr_mit_land_und_intervall() {
    let m = Mock::starten(|_| Antwort::ok(RADAR)).await;
    let a: Arc<dyn Abrufer> = Arc::new(radar(&m.basis, "t"));
    alles(
        &offen("cloudflare"),
        &a,
        json!({ "name": "l7_de_jahr", "pfad": "layer7/timeseries", "fenster": "jahr", "location": "DE", "agg_intervall": "1w" }),
    )
    .await
    .unwrap();
    let an = &m.anfragen()[0];
    assert_eq!(an.pfad, "/client/v4/radar/attacks/layer7/timeseries");
    assert_eq!(an.param("dateStart"), Some("2025-12-15T00:00:00Z"));
    assert_eq!(an.param("location"), Some("DE"));
    assert_eq!(an.param("aggInterval"), Some("1w"));
    assert_eq!(an.param("limit"), None);
}

#[tokio::test]
async fn cloudflare_fehler_und_ungueltige_parameter() {
    let m = Mock::starten(|_| {
        Antwort::ok(r#"{"success":false,"errors":[{"code":10000,"message":"Authentication error"}],"result":null}"#)
    })
    .await;
    let a: Arc<dyn Abrufer> = Arc::new(radar(&m.basis, "t"));
    let gut = json!({ "name": "x", "pfad": "layer3/timeseries", "fenster": "vorwoche" });
    match alles(&offen("cloudflare"), &a, gut).await {
        Err(AbrufFehler::Zerlegen(t)) => assert!(t.contains("Authentication error"), "{t}"),
        anders => panic!("Zerlegefehler erwartet: {anders:?}"),
    }
    for falsch in [
        json!({ "name": "x", "pfad": "../zones", "fenster": "woche" }),
        json!({ "name": "x", "pfad": "layer7", "fenster": "monat" }),
        json!({ "pfad": "layer7", "fenster": "woche" }),
        json!({ "name": "x", "pfad": "layer7", "fenster": "woche", "location": "de" }),
        json!({ "name": "x", "pfad": "layer7", "fenster": "woche", "agg_intervall": "1y" }),
        json!({ "name": "x", "pfad": "layer7", "fenster": "woche", "token": "y" }),
    ] {
        parameterfehler(alles(&offen("cloudflare"), &a, falsch).await);
    }
    assert_eq!(m.anfragen().len(), 1);
}

// --- SearXNG -----------------------------------------------------------------

#[tokio::test]
async fn searxng_seiten_und_parameter() {
    let m = Mock::starten(|_| Antwort::ok(SEARXNG)).await;
    let a: Arc<dyn Abrufer> = Arc::new(
        Searxng::neu(
            "news_searxng",
            "searxng",
            &format!("{}/sx/", m.basis),
            http(),
        )
        .mit_wiederholung(SCHNELL),
    );
    let saetze = alles(
        &offen("searxng"),
        &a,
        json!({ "q": "Cyberangriff Stadtwerke", "zeitraum": "day", "sprache": "de", "seiten": 2 }),
    )
    .await
    .unwrap();
    assert_eq!(saetze.len(), 4, "zwei Treffer je Seite");
    let anfragen = m.anfragen();
    let seiten: BTreeSet<&str> = anfragen
        .iter()
        .map(|a| a.param("pageno").unwrap())
        .collect();
    assert_eq!(seiten.into_iter().collect::<Vec<_>>(), ["1", "2"]);
    for an in &anfragen {
        assert_eq!(an.pfad, "/sx/search");
        assert_eq!(an.param("q"), Some("Cyberangriff Stadtwerke"));
        assert_eq!(an.param("format"), Some("json"));
        assert_eq!(an.param("categories"), Some("news"));
        assert_eq!(an.param("time_range"), Some("day"));
        assert_eq!(an.param("language"), Some("de"));
    }
    for falsch in [
        json!({}),
        json!({ "q": "x", "zeitraum": "decade" }),
        json!({ "q": "x", "seiten": 9 }),
        json!({ "q": "x", "sprache": "de&x=1" }),
    ] {
        parameterfehler(alles(&offen("searxng"), &a, falsch).await);
    }
    assert_eq!(m.anfragen().len(), 2);
}
