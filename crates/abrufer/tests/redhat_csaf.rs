//! Red-Hat-CSAF-Abrufer gegen einen lokalen HTTP-Server: Auswahl der
//! Dokumente über `changes.csv`, Zeitfenster seit dem letzten Erfolg,
//! Rückstand bei Obergrenze und Byte-Grenze, Erstbestand in Stücken,
//! Parametersätze.

mod mock;

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use abrufer::fake::RamBuch;
use abrufer::http::{Http, HttpKonfig};
use abrufer::quellen::RedHatCsaf;
use abrufer::quellen::redhat_csaf::Verzeichnis;
use abrufer::{
    AbrufFehler, Abrufer, AnbieterKonfig, Auftrag, Ausloeser, IntakeBuch, IntakeStand,
    IntakeStatus, Limits, Simuhr, Wiederholung, abrufen,
};
use mock::{Antwort, Mock};
use serde_json::{Value, json};
use time::OffsetDateTime;
use time::macros::datetime;

const VEX: &[u8] = include_bytes!("../../parser/tests/fixtures/redhat_vex.json");
const ADVISORY: &[u8] = include_bytes!("../../parser/tests/fixtures/redhat_advisory.json");
const LISTE_ADV: &[u8] =
    include_bytes!("../../parser/tests/fixtures/redhat_changes_advisories.csv");

/// Jetzt laut Simuhr: 2026-12-20 10:00 UTC.
const JETZT: OffsetDateTime = datetime!(2026-12-20 10:00 UTC);

/// Absteigend nach Zeit wie das Original.
const LISTE_VEX: &str = "\
\"2026/cve-2026-5.json\",\"2026-12-20T08:30:00+00:00\"
\"2026/cve-2026-4.json\",\"2026-12-19T12:00:00+00:00\"
\"2025/cve-2025-3.json\",\"2026-12-19T08:00:00+00:00\"
\"2024/cve-2024-2.json\",\"2026-12-17T08:00:00+00:00\"
\"2024/cve-2024-1.json\",\"2025-01-01T00:00:00+00:00\"
";

const SCHNELL: Wiederholung = Wiederholung {
    versuche: 2,
    basis: Duration::from_millis(10),
    hoechstens: Duration::from_millis(100),
};

fn limits() -> Arc<Limits> {
    let mut m = HashMap::new();
    m.insert(
        "redhat".to_owned(),
        AnbieterKonfig {
            anfragen: 1000,
            fenster: Duration::from_secs(1),
            // Nacheinander: Reihenfolge und Byte-Grenze sind prüfbar.
            parallel: 1,
        },
    );
    Arc::new(Limits::neu(8, m, AnbieterKonfig::VORSICHTIG))
}

/// Listen beider Verzeichnisse; jedes VEX-Dokument außer Nummer 999 liefert
/// das gekürzte VEX, jedes Advisory das gekürzte Advisory.
async fn server() -> Mock {
    Mock::starten(|a| match a.pfad.as_str() {
        "/csaf/v2/vex/changes.csv" => Antwort::ok(LISTE_VEX.as_bytes()),
        "/csaf/v2/advisories/changes.csv" => Antwort::ok(LISTE_ADV),
        p if p.ends_with("-999.json") => Antwort::status(404),
        p if p.starts_with("/csaf/v2/vex/") => Antwort::ok(VEX),
        p if p.starts_with("/csaf/v2/advisories/") => Antwort::ok(ADVISORY),
        _ => Antwort::status(404),
    })
    .await
}

fn bauen(m: &Mock, quelle: &str, v: Verzeichnis) -> RedHatCsaf {
    let http = Http::neu(&HttpKonfig {
        zeitlimit: Duration::from_secs(10),
        ..Default::default()
    })
    .unwrap();
    RedHatCsaf::neu(
        quelle,
        "redhat",
        &format!("{}/csaf/v2/", m.basis),
        v,
        Arc::new(Simuhr::neu(JETZT)),
        http,
    )
    .mit_wiederholung(SCHNELL)
}

fn vex(m: &Mock) -> Arc<dyn Abrufer> {
    Arc::new(bauen(m, "rhel_vex", Verzeichnis::Vex))
}

async fn abruf(a: &Arc<dyn Abrufer>, p: &Value) -> Result<usize, AbrufFehler> {
    let lieferungen = abrufen(
        &limits(),
        a,
        &Auftrag {
            parametersatz: p.clone(),
        },
    )
    .await?;
    let mut anzahl = 0;
    for l in &lieferungen {
        anzahl += a.zerlegen(l)?.len();
    }
    Ok(anzahl)
}

/// Angefragte Pfade ohne Präfix, seit dem letzten Aufruf.
fn pfade(m: &Mock, schon: &mut usize) -> Vec<String> {
    let alle = m.anfragen();
    let neu = alle[*schon..]
        .iter()
        .map(|a| a.pfad.trim_start_matches("/csaf/v2/").to_owned())
        .collect();
    *schon = alle.len();
    neu
}

/// Trägt einen beendeten Intake mit `abgerufen_am` ein.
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
async fn geaendert_ohne_erfolg_tage_zurueck_aelteste_zuerst() {
    let m = server().await;
    let a = vex(&m);
    let mut n = 0;
    let saetze = abruf(&a, &json!({ "art": "geaendert" })).await.unwrap();
    // Zwei Tage zurück (ab 2026-12-18 10:00); die Liste selbst liefert nichts.
    assert_eq!(
        pfade(&m, &mut n),
        [
            "vex/changes.csv",
            "vex/2025/cve-2025-3.json",
            "vex/2026/cve-2026-4.json",
            "vex/2026/cve-2026-5.json",
        ]
    );
    assert_eq!(saetze, 3);
    let kopf = |i: usize| m.anfragen()[i].kopf.get("accept").cloned();
    assert_eq!(kopf(0).as_deref(), Some("text/csv"));
    assert_eq!(kopf(1).as_deref(), Some("application/json"));
}

#[tokio::test]
async fn geaendert_seit_letztem_erfolg_mit_ueberlappung() {
    let m = server().await;
    let p = json!({ "art": "geaendert" });
    let buch = RamBuch::neu();
    // Erfolg 12-19 12:30, eine Stunde Überlappung: ab 11:30.
    erfolg(&buch, "rhel_vex", &p, datetime!(2026-12-19 12:30 UTC)).await;
    let a: Arc<dyn Abrufer> =
        Arc::new(bauen(&m, "rhel_vex", Verzeichnis::Vex).mit_buch(buch.clone()));
    let mut n = 0;
    assert_eq!(abruf(&a, &p).await.unwrap(), 2);
    assert_eq!(
        pfade(&m, &mut n),
        [
            "vex/changes.csv",
            "vex/2026/cve-2026-4.json",
            "vex/2026/cve-2026-5.json",
        ]
    );
}

#[tokio::test]
async fn obergrenze_rueckstand_und_wiederholung_nach_fehllauf() {
    let m = server().await;
    let p = json!({ "art": "geaendert", "hoechstens": 2 });
    let buch = RamBuch::neu();
    erfolg(&buch, "rhel_vex", &p, datetime!(2026-12-19 07:30 UTC)).await;
    let a: Arc<dyn Abrufer> =
        Arc::new(bauen(&m, "rhel_vex", Verzeichnis::Vex).mit_buch(buch.clone()));
    let mut n = 0;

    // Lauf 1: drei Kandidaten, die zwei ältesten.
    assert_eq!(abruf(&a, &p).await.unwrap(), 2);
    assert_eq!(
        pfade(&m, &mut n)[1..],
        ["vex/2025/cve-2025-3.json", "vex/2026/cve-2026-4.json"]
    );

    // Lauf 1 erfolgreich (abgerufen_am = jetzt). Lauf 2 beginnt beim
    // Rückstand (08:30), nicht erst bei jetzt minus Überlappung (09:00).
    erfolg(&buch, "rhel_vex", &p, JETZT).await;
    assert_eq!(abruf(&a, &p).await.unwrap(), 1);
    assert_eq!(pfade(&m, &mut n)[1..], ["vex/2026/cve-2026-5.json"]);

    // Lauf 2 gilt als gescheitert (kein neuer Erfolg): Lauf 3 wiederholt ab
    // dessen Beginn statt den Rückstand zu verlieren.
    assert_eq!(abruf(&a, &p).await.unwrap(), 1);
    assert_eq!(pfade(&m, &mut n)[1..], ["vex/2026/cve-2026-5.json"]);

    // Lauf 3 erfolgreich: Lauf 4 hat nichts mehr nachzuholen.
    erfolg(&buch, "rhel_vex", &p, JETZT + time::Duration::minutes(1)).await;
    assert_eq!(abruf(&a, &p).await.unwrap(), 0);
    assert_eq!(pfade(&m, &mut n), ["vex/changes.csv"]);
}

#[tokio::test]
async fn byte_grenze_laesst_rest_ohne_anfrage_aus() {
    let m = server().await;
    let a: Arc<dyn Abrufer> = Arc::new(bauen(&m, "rhel_vex", Verzeichnis::Vex).mit_budget(1));
    let mut n = 0;
    // Das erste Dokument überschreitet die Grenze, die übrigen entfallen.
    assert_eq!(abruf(&a, &json!({ "art": "geaendert" })).await.unwrap(), 1);
    assert_eq!(
        pfade(&m, &mut n),
        ["vex/changes.csv", "vex/2025/cve-2025-3.json"]
    );
    // Der nächste Abruf beginnt mit neuer Grenze.
    assert_eq!(abruf(&a, &json!({ "jahr": 2026 })).await.unwrap(), 1);
    assert_eq!(
        pfade(&m, &mut n),
        ["vex/changes.csv", "vex/2026/cve-2026-4.json"]
    );
}

#[tokio::test]
async fn erstbestand_nach_jahr_und_teil() {
    let m = server().await;
    let a = vex(&m);
    let mut n = 0;
    assert_eq!(abruf(&a, &json!({ "jahr": 2024 })).await.unwrap(), 2);
    // Älteste zuerst, unabhängig vom Zeitfenster.
    assert_eq!(
        pfade(&m, &mut n)[1..],
        ["vex/2024/cve-2024-1.json", "vex/2024/cve-2024-2.json"]
    );
    // Teil 1 von 2: ungerade Nummern.
    let p = json!({ "jahr": 2026, "teile": 2, "teil": 1 });
    assert_eq!(abruf(&a, &p).await.unwrap(), 1);
    assert_eq!(pfade(&m, &mut n)[1..], ["vex/2026/cve-2026-5.json"]);
    let p = json!({ "jahr": 2023 });
    assert_eq!(abruf(&a, &p).await.unwrap(), 0);
    assert_eq!(pfade(&m, &mut n), ["vex/changes.csv"]);
}

#[tokio::test]
async fn zeitraum_von_bis() {
    let m = server().await;
    let a = vex(&m);
    let mut n = 0;
    let p = json!({ "von": "2026-12-19T00:00:00Z", "bis": "2026-12-19T23:59:59Z" });
    assert_eq!(abruf(&a, &p).await.unwrap(), 2);
    assert_eq!(
        pfade(&m, &mut n)[1..],
        ["vex/2025/cve-2025-3.json", "vex/2026/cve-2026-4.json"]
    );
}

#[tokio::test]
async fn einzelnes_dokument_und_404() {
    let m = server().await;
    let a = vex(&m);
    let mut n = 0;
    let p = json!({ "dokument": "2026/cve-2026-33818.json" });
    assert_eq!(abruf(&a, &p).await.unwrap(), 1);
    assert_eq!(pfade(&m, &mut n), ["vex/2026/cve-2026-33818.json"]);
    // Nicht (mehr) vorhanden: keine Sätze, kein Fehler.
    let p = json!({ "dokument": "2026/cve-2026-999.json" });
    assert_eq!(abruf(&a, &p).await.unwrap(), 0);
}

#[tokio::test]
async fn advisories_schluessel_aus_dem_dokument() {
    let m = server().await;
    let a: Arc<dyn Abrufer> = Arc::new(bauen(&m, "rhel_csaf", Verzeichnis::Advisories));
    let lieferungen = abrufen(
        &limits(),
        &a,
        &Auftrag {
            parametersatz: json!({ "dokument": "2025/rhsa-2024_6122.json" }),
        },
    )
    .await
    .unwrap();
    let saetze = a.zerlegen(&lieferungen[0]).unwrap();
    // Der Schlüssel kommt aus tracking.id, nicht aus dem Pfad.
    assert_eq!(saetze.len(), 1);
    assert_eq!(saetze[0].schluessel, "RHSA-2026:99698");

    // Änderungsabfrage über die echte Liste: alle sieben liegen im Fenster.
    let mut n = m.anfragen().len();
    assert_eq!(abruf(&a, &json!({ "art": "geaendert" })).await.unwrap(), 7);
    let p = pfade(&m, &mut n);
    assert_eq!(p[0], "advisories/changes.csv");
    assert_eq!(p[1], "advisories/2025/rhsa-2024_6122.json");
    assert_eq!(p.len(), 8);
}

#[tokio::test]
async fn kaputtes_dokument_warnt_ohne_fehler() {
    let m = Mock::starten(|a| match a.pfad.as_str() {
        "/csaf/v2/vex/changes.csv" => Antwort::ok(LISTE_VEX.as_bytes()),
        _ => Antwort::ok(&b"{\"document\": 1}"[..]),
    })
    .await;
    let a = vex(&m);
    assert_eq!(abruf(&a, &json!({ "jahr": 2026 })).await.unwrap(), 0);
}

#[tokio::test]
async fn kaputte_liste_ist_fehler() {
    let m = Mock::starten(|_| Antwort::ok(&b"<html>Wartung</html>"[..])).await;
    let a = vex(&m);
    let r = abruf(&a, &json!({ "art": "geaendert" })).await;
    assert!(matches!(r, Err(AbrufFehler::Zerlegen(_))), "{r:?}");
}

#[tokio::test]
async fn ungueltige_parametersaetze_ohne_anfrage() {
    let m = server().await;
    let a = vex(&m);
    for p in [
        json!({}),
        json!({ "art": "alles" }),
        json!({ "art": "geaendert", "tage": 0 }),
        json!({ "art": "geaendert", "tage": 31 }),
        json!({ "art": "geaendert", "hoechstens": 0 }),
        json!({ "art": "geaendert", "jahr": 2026 }),
        json!({ "art": "geaendert", "teile": 2 }),
        json!({ "dokument": "../changes.csv" }),
        json!({ "dokument": "2026/cve-2026-1.json", "jahr": 2026 }),
        json!({ "jahr": "2026" }),
        json!({ "jahr": 2026, "teile": 2, "teil": 2 }),
        json!({ "jahr": 2026, "teile": 0 }),
        json!({ "jahr": 2026, "teile": 1001 }),
        json!({ "von": "2026-12-19T00:00:00Z" }),
        json!({ "von": "2026-12-20T00:00:00Z", "bis": "2026-12-19T00:00:00Z" }),
    ] {
        let r = abruf(&a, &p).await;
        assert!(
            matches!(r, Err(AbrufFehler::Parametersatz(_))),
            "{p}: {r:?}"
        );
    }
    assert!(m.anfragen().is_empty());
}
