//! Abrufer der Quellen mit Zugangsschlüssel gegen einen lokalen HTTP-Server:
//! OTX (Schlüssel im Kopf, `next` nur auf demselben Host, Seitendeckel,
//! Änderungen seit letztem Erfolg, Einzelabruf), GreyNoise (nur öffentliche
//! IPv4, 404 als "nicht gesehen", CVE, leerer Parametersatz abgelehnt) und
//! Shadowserver (signierte Liste, Downloads ohne Schlüssel, Kennungen
//! geprüft, Secret nie in Adresse oder Meldung).

mod mock;

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use abrufer::fake::RamBuch;
use abrufer::http::{Geheimnis, Http, HttpKonfig};
use abrufer::quellen::shadowserver::signieren;
use abrufer::quellen::{Greynoise, Otx, Shadowserver};
use abrufer::{
    AbrufFehler, Abrufer, AnbieterKonfig, Auftrag, Ausloeser, Datensatz, IntakeBuch, IntakeStand,
    IntakeStatus, Limits, Simuhr, Wiederholung, abrufen,
};
use mock::{Anfrage, Antwort, Mock};
use serde_json::{Value, json};
use time::OffsetDateTime;
use time::macros::datetime;

const OTX_SEITE: &[u8] = include_bytes!("../../parser/tests/fixtures/otx_seite.json");
const GN_IP: &[u8] = include_bytes!("../../parser/tests/fixtures/greynoise_ip.json");
const GN_CVE: &[u8] = include_bytes!("../../parser/tests/fixtures/greynoise_cve.json");
const SS_LISTE: &[u8] = include_bytes!("../../parser/tests/fixtures/shadowserver_liste.json");
const SS_BERICHT: &[u8] = include_bytes!("../../parser/tests/fixtures/shadowserver_bericht.csv");
const JETZT: OffsetDateTime = datetime!(2026-12-20 06:00 UTC);

const SCHNELL: Wiederholung = Wiederholung {
    versuche: 2,
    basis: Duration::from_millis(10),
    hoechstens: Duration::from_millis(100),
};

fn limits() -> Arc<Limits> {
    let mut m = HashMap::new();
    for a in ["alienvault", "greynoise", "shadowserver"] {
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

fn http() -> Http {
    Http::neu(&HttpKonfig {
        zeitlimit: Duration::from_secs(10),
        ..Default::default()
    })
    .unwrap()
}

async fn alles(a: &Arc<dyn Abrufer>, p: Value) -> Result<Vec<Datensatz>, AbrufFehler> {
    let mut saetze = Vec::new();
    for l in abrufen(&limits(), a, &Auftrag { parametersatz: p }).await? {
        saetze.extend(a.zerlegen(&l)?);
    }
    Ok(saetze)
}

fn schluessel(s: &[Datensatz]) -> Vec<&str> {
    s.iter().map(|s| s.schluessel.as_str()).collect()
}

// --- OTX ---------------------------------------------------------------------

fn otx(basis: &str) -> Otx {
    Otx::neu(
        "otx",
        "alienvault",
        &format!("{basis}/api/v1"),
        Geheimnis::neu("otx-geheim").unwrap(),
        Arc::new(Simuhr::neu(JETZT)),
        http(),
    )
    .mit_wiederholung(SCHNELL)
}

/// Seite `nr` mit dem zweiten Pulse der Vorlage, ID je Seite verschieden.
fn otx_seite(nr: u64, next: Option<String>) -> Vec<u8> {
    let mut v: Value = serde_json::from_slice(OTX_SEITE).unwrap();
    let mut p = v["results"][1].take();
    p["id"] = json!(format!("{nr:0>24}"));
    serde_json::to_vec(&json!({ "count": 3, "next": next, "results": [p] })).unwrap()
}

/// Server mit `n` Seiten (Parameter `page`); `fremd` lässt `next` der ersten
/// Seite auf einen anderen Host zeigen.
async fn otx_server(n: u64, fremd: bool) -> Mock {
    let basis = Arc::new(Mutex::new(String::new()));
    let b = basis.clone();
    let m = Mock::starten(move |a: &Anfrage| {
        if a.pfad.starts_with("/api/v1/pulses/") && a.pfad != "/api/v1/pulses/subscribed" {
            let v: Value = serde_json::from_slice(OTX_SEITE).unwrap();
            return Antwort::ok(serde_json::to_vec(&v["results"][1]).unwrap());
        }
        let nr: u64 = a.param("page").map_or(1, |c| c.parse().unwrap());
        let next = (nr < n).then(|| {
            let host = if fremd {
                "http://anderswo.invalid".to_owned()
            } else {
                b.lock().unwrap().clone()
            };
            format!("{host}/api/v1/pulses/subscribed?limit=20&page={}", nr + 1)
        });
        Antwort::ok(otx_seite(nr, next))
    })
    .await;
    *basis.lock().unwrap() = m.basis.clone();
    m
}

async fn buch_mit_erfolg(quelle: &str, p: &Value, abgerufen: OffsetDateTime) -> Arc<RamBuch> {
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

#[tokio::test]
async fn otx_folgt_next_mit_schluessel() {
    let m = otx_server(3, false).await;
    let a: Arc<dyn Abrufer> = Arc::new(otx(&m.basis));
    let s = alles(&a, json!({ "art": "geaendert" })).await.unwrap();
    assert_eq!(
        schluessel(&s),
        [
            "000000000000000000000001",
            "000000000000000000000002",
            "000000000000000000000003"
        ]
    );
    assert_eq!(s[0].inhalt["cves"], json!(["CVE-2024-3400"]));
    let anfragen = m.anfragen();
    assert_eq!(anfragen.len(), 3);
    assert_eq!(anfragen[0].pfad, "/api/v1/pulses/subscribed");
    assert_eq!(anfragen[0].param("limit"), Some("20"));
    // Ohne bisherigen Erfolg 7 Tage zurück, ohne Zone.
    assert_eq!(
        anfragen[0].param("modified_since"),
        Some("2026-12-13T06:00:00")
    );
    assert_eq!(anfragen[2].param("page"), Some("3"));
    for a in &anfragen {
        assert_eq!(
            a.kopf.get("x-otx-api-key").map(String::as_str),
            Some("otx-geheim")
        );
    }
}

#[tokio::test]
async fn otx_next_auf_fremden_host_scheitert() {
    let m = otx_server(2, true).await;
    let a: Arc<dyn Abrufer> = Arc::new(otx(&m.basis));
    let e = alles(&a, json!({ "art": "geaendert" })).await.unwrap_err();
    assert!(e.to_string().contains("fremden Host"), "{e}");
    assert_eq!(m.anfragen().len(), 1);
}

#[tokio::test]
async fn otx_weiterleitung_auf_fremden_host_wird_nicht_verfolgt() {
    let fremd = Mock::starten(|_| Antwort::ok(otx_seite(1, None))).await;
    let ziel = format!("{}/api/v1/pulses/subscribed", fremd.basis);
    let m = Mock::starten(move |_| Antwort::status(302).mit_kopf("location", &ziel)).await;
    let a: Arc<dyn Abrufer> = Arc::new(otx(&m.basis));
    let e = alles(&a, json!({ "art": "geaendert" })).await.unwrap_err();
    assert!(e.to_string().contains("nicht erlaubt"), "{e}");
    // Der Schlüssel ging nicht an das fremde Ziel.
    assert!(fremd.anfragen().is_empty());
}

#[tokio::test]
async fn otx_seitendeckel_teilerfolg_mit_rueckstand() {
    let m = otx_server(5, false).await;
    let a: Arc<dyn Abrufer> = Arc::new(otx(&m.basis));
    let p = json!({ "art": "geaendert", "seiten": 2 });
    let mut n = 0;
    let mut lauf = async |erwartet: &[&str]| {
        let s = alles(&a, p.clone()).await.unwrap();
        let anfragen = m.anfragen();
        let neu = &anfragen[n..];
        n = anfragen.len();
        let seiten: Vec<_> = neu
            .iter()
            .map(|a| a.param("page").unwrap_or("1").to_owned())
            .collect();
        assert_eq!(seiten, erwartet);
        // Erste Anfrage eines Laufs mit demselben Beginn (die Folgeseiten
        // kommen über `next`).
        assert_eq!(neu[0].param("modified_since"), Some("2026-12-13T06:00:00"));
        s.len()
    };
    // Grenze erreicht: Teilerfolg, der nächste Lauf blättert weiter (eine
    // Seite Überlappung), bis das Ende erreicht ist.
    assert_eq!(lauf(&["1", "2"]).await, 2);
    assert_eq!(lauf(&["2", "3"]).await, 2);
    assert_eq!(lauf(&["3", "4"]).await, 2);
    assert_eq!(lauf(&["4", "5"]).await, 2);
    // Danach wieder von vorn.
    assert_eq!(lauf(&["1", "2"]).await, 2);
}

#[tokio::test]
async fn otx_byte_grenze_je_lauf() {
    let m = otx_server(3, false).await;
    let a: Arc<dyn Abrufer> = Arc::new(otx(&m.basis).mit_budget(1));
    let p = json!({ "art": "geaendert" });
    assert_eq!(alles(&a, p.clone()).await.unwrap().len(), 1);
    assert_eq!(m.anfragen().len(), 1);
    // Nur eine Seite je Lauf: ohne Überlappung weiter, sonst kein Fortschritt.
    for seite in ["2", "3"] {
        assert_eq!(alles(&a, p.clone()).await.unwrap().len(), 1);
        assert_eq!(m.anfragen().last().unwrap().param("page"), Some(seite));
    }
    assert_eq!(m.anfragen().len(), 3);
}

#[tokio::test]
async fn otx_aenderungen_seit_letztem_erfolg() {
    let m = otx_server(1, false).await;
    let p = json!({ "art": "geaendert" });
    let buch = buch_mit_erfolg("otx", &p, datetime!(2026-12-19 22:30 UTC)).await;
    let a: Arc<dyn Abrufer> = Arc::new(otx(&m.basis).mit_buch(buch));
    alles(&a, p).await.unwrap();
    // Letzter Erfolg minus 1 h Überlappung.
    assert_eq!(
        m.anfragen()[0].param("modified_since"),
        Some("2026-12-19T21:30:00")
    );
}

#[tokio::test]
async fn otx_einzelner_pulse_und_parametersaetze() {
    let m = otx_server(1, false).await;
    let a: Arc<dyn Abrufer> = Arc::new(otx(&m.basis));
    let s = alles(&a, json!({ "pulse": "65a1b2c3d4e5f60718293a4b" }))
        .await
        .unwrap();
    assert_eq!(schluessel(&s), ["65a1b2c3d4e5f60718293a4b"]);
    assert_eq!(
        m.anfragen()[0].pfad,
        "/api/v1/pulses/65a1b2c3d4e5f60718293a4b/"
    );
    for falsch in [
        json!({}),
        json!({ "pulse": "../subscribed" }),
        json!({ "pulse": "65a1b2c3d4e5f60718293a4b", "art": "geaendert" }),
        json!({ "art": "alles" }),
        json!({ "art": "geaendert", "seiten": 0 }),
        json!({ "art": "geaendert", "etwas": 1 }),
    ] {
        let e = alles(&a, falsch.clone()).await.unwrap_err();
        assert!(matches!(e, AbrufFehler::Parametersatz(_)), "{falsch}: {e}");
    }
    assert_eq!(m.anfragen().len(), 1);
}

// --- GreyNoise ---------------------------------------------------------------

fn greynoise(basis: &str) -> Greynoise {
    Greynoise::neu(
        "greynoise",
        "greynoise",
        basis,
        Geheimnis::neu("gn-geheim").unwrap(),
        http(),
    )
    .mit_wiederholung(SCHNELL)
}

/// Knappes Kontingent: höchstens 3 offene Intakes je Werkzeug, 7 Tage
/// Standard-Höchstalter, sofortige Ablehnung statt langer Wartezeit.
#[test]
fn greynoise_schont_das_kontingent() {
    let a = greynoise("https://api.greynoise.example");
    assert_eq!(a.max_offen_je_werkzeug(), Some(3));
    assert_eq!(a.standard_hoechstalter(), Some(time::Duration::days(7)));
    assert!(
        a.max_wartezeit()
            .is_some_and(|w| w <= Duration::from_secs(300))
    );
}

async fn gn_server() -> Mock {
    Mock::starten(|a: &Anfrage| match a.pfad.as_str() {
        "/v3/community/71.6.135.131" => Antwort::ok(GN_IP),
        "/v1/cve/CVE-2021-44228" => Antwort::ok(GN_CVE),
        // Nie gesehene Adresse, unbekannte CVE.
        _ => Antwort::status(404),
    })
    .await
}

#[tokio::test]
async fn greynoise_ip_und_cve_mit_schluessel() {
    let m = gn_server().await;
    let a: Arc<dyn Abrufer> = Arc::new(greynoise(&m.basis));
    let s = alles(&a, json!({ "ip": "71.6.135.131" })).await.unwrap();
    assert_eq!(schluessel(&s), ["ip:71.6.135.131"]);
    assert_eq!(s[0].inhalt["noise"], true);

    let s = alles(&a, json!({ "ip": "8.8.8.8" })).await.unwrap();
    assert_eq!(schluessel(&s), ["ip:8.8.8.8"]);
    assert_eq!(s[0].inhalt["noise"], false);
    assert_eq!(s[0].inhalt["riot"], false);

    let s = alles(&a, json!({ "cve": "cve-2021-44228" })).await.unwrap();
    assert_eq!(schluessel(&s), ["CVE-2021-44228"]);
    assert!(
        alles(&a, json!({ "cve": "CVE-2026-0001" }))
            .await
            .unwrap()
            .is_empty()
    );

    let anfragen = m.anfragen();
    assert_eq!(anfragen.len(), 4);
    assert_eq!(anfragen[2].pfad, "/v1/cve/CVE-2021-44228");
    for a in &anfragen {
        assert_eq!(a.kopf.get("key").map(String::as_str), Some("gn-geheim"));
    }
}

#[tokio::test]
async fn greynoise_lehnt_interne_adressen_und_leere_saetze_ab() {
    let m = gn_server().await;
    let a: Arc<dyn Abrufer> = Arc::new(greynoise(&m.basis));
    for falsch in [
        json!({}),
        json!({ "ip": "192.0.2.10" }),
        json!({ "ip": "192.0.2.20" }),
        json!({ "ip": "127.0.0.1" }),
        json!({ "ip": "100.64.1.1" }),
        json!({ "ip": "::1" }),
        json!({ "ip": "8.8.8.8/../../v1/cve/CVE-2021-44228" }),
        json!({ "ip": 8 }),
        json!({ "cve": "CVE-2021" }),
        json!({ "cve": "CVE-2021-44228", "ip": "8.8.8.8" }),
    ] {
        let e = alles(&a, falsch.clone()).await.unwrap_err();
        assert!(matches!(e, AbrufFehler::Parametersatz(_)), "{falsch}: {e}");
        let e = a.parametersatz_pruefen(&falsch).unwrap_err();
        assert!(matches!(e, AbrufFehler::Parametersatz(_)), "{falsch}: {e}");
    }
    assert!(a.nur_auf_anforderung());
    assert_eq!(
        a.parametersatz_pruefen(&json!({ "cve": " cve-2021-44228 " }))
            .unwrap(),
        json!({ "cve": "CVE-2021-44228" })
    );
    assert!(m.anfragen().is_empty());
}

#[tokio::test]
async fn greynoise_ohne_berechtigung_kein_wiederholen() {
    let m = Mock::starten(|_: &Anfrage| Antwort::status(401)).await;
    let a: Arc<dyn Abrufer> = Arc::new(greynoise(&m.basis));
    let e = alles(&a, json!({ "ip": "8.8.8.8" })).await.unwrap_err();
    assert!(matches!(e, AbrufFehler::Abruf { .. }), "{e}");
    assert!(!e.to_string().contains("gn-geheim"));
    assert_eq!(m.anfragen().len(), 1);
}

// --- Shadowserver ------------------------------------------------------------

fn shadowserver(basis: &str) -> Shadowserver {
    Shadowserver::neu(
        "shadowserver",
        "shadowserver",
        &format!("{basis}/api2"),
        &format!("{basis}/dl"),
        Geheimnis::neu("ss-schluessel").unwrap(),
        Geheimnis::neu("ss-secret").unwrap(),
        Arc::new(Simuhr::neu(JETZT)),
        http(),
    )
    .mit_wiederholung(SCHNELL)
}

/// Liste aus der Vorlage; ein Bericht verschwindet vor dem Download (404).
async fn ss_server(liste: Vec<u8>) -> Mock {
    Mock::starten(move |a: &Anfrage| {
        if a.pfad == "/api2/reports/list" {
            let erwartet = signieren("ss-secret", &a.rumpf);
            if a.kopf.get("hmac2") != Some(&erwartet) {
                return Antwort::status(401);
            }
            return Antwort::ok(liste.clone());
        }
        if a.pfad.starts_with("/dl/60EL63") {
            return Antwort::status(404);
        }
        Antwort::ok(SS_BERICHT)
    })
    .await
}

#[tokio::test]
async fn shadowserver_signierte_liste_dann_berichte() {
    let m = ss_server(SS_LISTE.to_vec()).await;
    let a: Arc<dyn Abrufer> = Arc::new(shadowserver(&m.basis));
    let s = alles(&a, json!({ "art": "aktuell", "tage": 2 }))
        .await
        .unwrap();
    // Zwei Berichte mit je drei Zeilen; der dritte ist verschwunden.
    assert_eq!(s.len(), 6);
    assert_eq!(s[0].schluessel, "2023-12-10-blocklist-example-geo.csv#1");
    assert_eq!(s[0].inhalt["typ"], "blocklist");
    assert_eq!(s[3].schluessel, "2023-12-10-device_id-example-geo.csv#1");

    let anfragen = m.anfragen();
    assert_eq!(anfragen.len(), 4);
    let liste = &anfragen[0];
    assert_eq!(liste.methode, "POST");
    assert_eq!(
        liste.json(),
        json!({ "apikey": "ss-schluessel", "date": "2026-12-18:2026-12-20", "limit": 1000 })
    );
    // Signatur über genau die gesendeten Bytes, Secret nirgends im Klartext.
    assert_eq!(
        liste.kopf.get("hmac2"),
        Some(&signieren("ss-secret", &liste.rumpf))
    );
    for a in &anfragen {
        let alles = format!("{:?}{:?}{:?}", a.pfad, a.abfrage, a.kopf);
        assert!(!alles.contains("ss-secret"), "{alles}");
        assert!(!String::from_utf8_lossy(&a.rumpf).contains("ss-secret"));
    }
    // Downloads ohne Schlüssel, Kennung als Pfad (mit Abfrageteil).
    let dl = &anfragen[1];
    assert_eq!(dl.methode, "GET");
    assert_eq!(dl.pfad, "/dl/AuN6n7yZK90sdflkjdlLKTOkspksg");
    assert!(!format!("{:?}{:?}", dl.abfrage, dl.kopf).contains("ss-schluessel"));
}

/// Die Berichtskennung wirkt wie ein Download-Link: sie geht an den Server,
/// aber nicht in die Herkunftsadresse und nicht in Fehlertexte.
#[tokio::test]
async fn shadowserver_kennung_nicht_in_herkunft_und_fehlern() {
    let m = ss_server(SS_LISTE.to_vec()).await;
    let a: Arc<dyn Abrufer> = Arc::new(shadowserver(&m.basis));
    let lieferungen = abrufen(
        &limits(),
        &a,
        &Auftrag {
            parametersatz: json!({ "art": "aktuell" }),
        },
    )
    .await
    .unwrap();
    assert_eq!(lieferungen.len(), 4);
    for l in &lieferungen[1..] {
        assert_eq!(l.url, format!("{}/dl/<bericht>", m.basis));
        assert!(!l.parametersatz.to_string().contains("AuN6n7yZK90"));
    }
    assert!(
        m.anfragen()
            .iter()
            .any(|a| a.pfad == "/dl/AuN6n7yZK90sdflkjdlLKTOkspksg")
    );

    let kaputt = Mock::starten(|a: &Anfrage| {
        if a.pfad == "/api2/reports/list" {
            return Antwort::ok(SS_LISTE.to_vec());
        }
        Antwort::status(403)
    })
    .await;
    let a: Arc<dyn Abrufer> = Arc::new(shadowserver(&kaputt.basis));
    let e = alles(&a, json!({ "art": "aktuell" })).await.unwrap_err();
    let text = format!("{e} {e:?}");
    assert!(text.contains("403"), "{text}");
    assert!(text.contains("/dl/<bericht>"), "{text}");
    assert!(!text.contains("AuN6n7yZK90"), "{text}");

    // Netzfehler (geschlossener Port): auch die Fehlerkette ohne Kennung.
    let liste = Mock::starten(|_: &Anfrage| Antwort::ok(SS_LISTE.to_vec())).await;
    let a: Arc<dyn Abrufer> = Arc::new(
        Shadowserver::neu(
            "shadowserver",
            "shadowserver",
            &format!("{}/api2", liste.basis),
            "http://127.0.0.1:1/dl",
            Geheimnis::neu("ss-schluessel").unwrap(),
            Geheimnis::neu("ss-secret").unwrap(),
            Arc::new(Simuhr::neu(JETZT)),
            http(),
        )
        .mit_wiederholung(SCHNELL),
    );
    let e = alles(&a, json!({ "art": "aktuell" })).await.unwrap_err();
    let text = format!("{e} {e:?}");
    assert!(text.contains("/dl/<bericht>"), "{text}");
    assert!(!text.contains("AuN6n7yZK90"), "{text}");
    assert!(!text.contains("HjgX1lI"), "{text}");
}

#[tokio::test]
async fn shadowserver_byte_grenze_je_lauf() {
    let m = ss_server(SS_LISTE.to_vec()).await;
    let a: Arc<dyn Abrufer> = Arc::new(shadowserver(&m.basis).mit_budget(1));
    let p = json!({ "art": "aktuell", "tage": 2 });
    // Nach dem ersten Bericht ist die Grenze erreicht, der Rest fällt aus.
    assert_eq!(alles(&a, p.clone()).await.unwrap().len(), 3);
    assert_eq!(m.anfragen().len(), 2);
    // Jeder Lauf hat sein eigenes Budget.
    assert_eq!(alles(&a, p).await.unwrap().len(), 3);
    assert_eq!(m.anfragen().len(), 4);
}

#[tokio::test]
async fn shadowserver_falsche_signatur_und_tag() {
    let m = ss_server(b"[]".to_vec()).await;
    let falsch = Shadowserver::neu(
        "shadowserver",
        "shadowserver",
        &format!("{}/api2", m.basis),
        &format!("{}/dl", m.basis),
        Geheimnis::neu("ss-schluessel").unwrap(),
        Geheimnis::neu("anderes-secret").unwrap(),
        Arc::new(Simuhr::neu(JETZT)),
        http(),
    );
    let a: Arc<dyn Abrufer> = Arc::new(falsch);
    let e = alles(&a, json!({ "art": "aktuell" })).await.unwrap_err();
    assert!(e.to_string().contains("401"), "{e}");
    assert!(!e.to_string().contains("secret"), "{e}");

    let a: Arc<dyn Abrufer> = Arc::new(shadowserver(&m.basis));
    assert!(
        alles(&a, json!({ "datum": "2026-12-18" }))
            .await
            .unwrap()
            .is_empty()
    );
    assert_eq!(m.anfragen()[1].json()["date"], "2026-12-18:2026-12-18");
}

#[tokio::test]
async fn shadowserver_ungueltige_kennung_wird_nicht_geladen() {
    let liste = br#"[
        {"id": "../api2/reports/list", "file": "a.csv", "timestamp": "2026-12-19"},
        {"id": "x/y", "file": "b.csv", "timestamp": "2026-12-19"},
        {"id": "gut-123", "file": "c.csv", "timestamp": "2026-12-19"}
    ]"#;
    let m = ss_server(liste.to_vec()).await;
    let a: Arc<dyn Abrufer> = Arc::new(shadowserver(&m.basis));
    let s = alles(&a, json!({ "art": "aktuell" })).await.unwrap();
    assert!(s.iter().all(|s| s.schluessel.starts_with("c.csv#")));
    let pfade: Vec<String> = m.anfragen().into_iter().map(|a| a.pfad).collect();
    assert_eq!(pfade, ["/api2/reports/list", "/dl/gut-123"]);
}

#[tokio::test]
async fn shadowserver_parametersaetze() {
    let m = ss_server(b"[]".to_vec()).await;
    let a: Arc<dyn Abrufer> = Arc::new(shadowserver(&m.basis));
    for falsch in [
        json!({}),
        json!({ "art": "aktuell", "tage": 0 }),
        json!({ "art": "aktuell", "tage": 15 }),
        json!({ "art": "alles" }),
        json!({ "datum": "2026-12-1" }),
        json!({ "datum": "2026-12-18", "art": "aktuell" }),
    ] {
        let e = alles(&a, falsch.clone()).await.unwrap_err();
        assert!(matches!(e, AbrufFehler::Parametersatz(_)), "{falsch}: {e}");
    }
    assert!(m.anfragen().is_empty());
}
