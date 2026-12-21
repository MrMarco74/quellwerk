//! Parser-Tests der Lagequellen mit synthetischen Dateien im echten Aufbau
//! (keine echten Betroffenen) unter `fixtures/`.

use parser::{ParseFehler, cloudflare_radar, konbriefing, leakseiten, searxng, sec_edgar};
use serde_json::json;
use time::macros::datetime;

const RW_LIVE: &[u8] = include_bytes!("fixtures/ransomware_live.json");
const RANSOMLOOK: &[u8] = include_bytes!("fixtures/ransomlook.json");
const KB: &[u8] = include_bytes!("fixtures/konbriefing.html");
const KB_UMGEBAUT: &[u8] = include_bytes!("fixtures/konbriefing_umgebaut.html");
const KB_KOMPAKT: &[u8] = include_bytes!("fixtures/konbriefing_kompakt.html");
/// Aufbau der echten Seite vom 2026-12-20 (Markup übernommen, Texte ersetzt).
const KB_ECHT: &[u8] = include_bytes!("fixtures/konbriefing_echt.html");
const SEC: &[u8] = include_bytes!("fixtures/sec_edgar.json");
const RADAR: &[u8] = include_bytes!("fixtures/cloudflare_radar.json");
const SEARXNG: &[u8] = include_bytes!("fixtures/searxng.json");

fn format_fehler<T: std::fmt::Debug>(r: Result<T, ParseFehler>, teil: &str) {
    match r {
        Err(ParseFehler::Format(t)) => assert!(t.contains(teil), "{t}"),
        anders => panic!("Formatfehler mit '{teil}' erwartet, war {anders:?}"),
    }
}

#[test]
fn ransomware_live_eintraege_und_warnung() {
    let z = leakseiten::ransomware_live(RW_LIVE).unwrap();
    let schluessel: Vec<&str> = z.saetze.iter().map(|s| s.schluessel.as_str()).collect();
    assert_eq!(
        schluessel,
        [
            "gruppe-a|beispiel-logistik.example|2026-12-14T06:41:12.512Z",
            // Versatz +01:00 wird zu UTC normiert.
            "gruppe-b|Musterwerk AG|2026-12-13T21:10:00Z",
            "gruppe-a|Example Health Inc.|2026-12-12T08:00:00Z",
        ]
    );
    assert_eq!(
        z.saetze[1].quellzeit,
        Some(datetime!(2026-12-13 21:10:00 UTC))
    );
    assert_eq!(z.saetze[0].inhalt["country"], "DE");
    assert_eq!(z.warnungen.len(), 1, "{:?}", z.warnungen);
    assert!(z.warnungen[0].contains("Eintrag 3"));
}

#[test]
fn ransomlook_leerzeichenzeit_doppelt_und_kaputt() {
    let z = leakseiten::ransomlook(RANSOMLOOK).unwrap();
    assert_eq!(z.saetze.len(), 2);
    assert_eq!(
        z.saetze[0].quellzeit,
        Some(datetime!(2026-12-14 07:13:59.665317 UTC))
    );
    assert_eq!(
        z.saetze[0].schluessel,
        "gruppe-a|testfirma.example|2026-12-14T07:13:59.665317Z"
    );
    assert_eq!(z.warnungen.len(), 2, "{:?}", z.warnungen);
    assert!(z.warnungen.iter().any(|w| w.contains("doppelt")));
    assert!(z.warnungen.iter().any(|w| w.contains("discovered")));
}

#[test]
fn leakseiten_leer_und_fehlformat() {
    format_fehler(leakseiten::ransomware_live(b"[]"), "leer");
    let z = leakseiten::ransomlook(b"[]").unwrap();
    assert!(z.saetze.is_empty() && z.warnungen[0].contains("leer"));
    format_fehler(leakseiten::ransomlook(b"{\"a\":1}"), "keine Liste");
    format_fehler(
        leakseiten::ransomlook(br#"[{"group_name":"x"}]"#),
        "kein brauchbarer",
    );
    assert!(matches!(
        leakseiten::ransomware_live(b"<html>"),
        Err(ParseFehler::Json(_))
    ));
}

#[test]
fn konbriefing_vorfaelle() {
    let z = konbriefing::zerlegen(KB, 1).unwrap();
    let ids: Vec<&str> = z.saetze.iter().map(|s| s.schluessel.as_str()).collect();
    // Das Skript im Kopf enthält Markup, das nicht als Vorfall zählen darf.
    assert_eq!(ids, ["Res1001", "Res1002", "Res1003", "Res1004"]);
    // Ohne Datum und mit unmöglichem Datum: übersprungen mit Warnung.
    assert_eq!(z.warnungen.len(), 2, "{:?}", z.warnungen);
    assert!(z.warnungen.iter().any(|w| w.contains("Res1005")));
    assert!(z.warnungen.iter().any(|w| w.contains("Res1006")));

    let erster = &z.saetze[0];
    assert_eq!(erster.quellzeit, Some(datetime!(2026-12-14 00:00 UTC)));
    assert_eq!(
        erster.inhalt,
        json!({
            "id": "Res1001",
            "datum": "2026-12-14",
            "jahr": 2026,
            "monat": 12,
            "genauigkeit": "tag",
            "unsicher": false,
            "datum_text": "14. Dezember 2026",
            "land": "Deutschland",
            "titel": "Cyberangriff auf einen Maschinenbauer in Deutschland",
            "lead": "Beispiel Maschinenbau GmbH – Musterstadt, Bayern, Deutschland",
            "leads": ["Beispiel Maschinenbau GmbH – Musterstadt, Bayern, Deutschland"],
            "organisation": "Beispiel Maschinenbau GmbH",
            "ort": "Musterstadt, Bayern, Deutschland",
            "text": "Die Produktion stand still. Systeme wurden & werden wiederhergestellt.",
            "links": [
                {"url": "https://news.example/meldung-1", "titel": "Meldung \"eins\""},
                {"url": "https://news.example/meldung-2", "titel": "Meldung zwei"}
            ]
        })
    );
    let monat = &z.saetze[1];
    assert_eq!(monat.quellzeit, None);
    assert_eq!(monat.inhalt["genauigkeit"], "monat");
    assert_eq!(monat.inhalt["datum"], serde_json::Value::Null);
    let unsicher = &z.saetze[2];
    assert_eq!(unsicher.inhalt["unsicher"], true);
    assert_eq!(unsicher.inhalt["leads"].as_array().unwrap().len(), 2);
    assert_eq!(unsicher.inhalt["text"], "Erster Absatz. Zweiter Absatz.");
    let jahr = &z.saetze[3];
    assert_eq!(jahr.inhalt["genauigkeit"], "jahr");
    assert_eq!(jahr.inhalt["ort"], serde_json::Value::Null);
    assert_eq!(jahr.inhalt["organisation"], "Musterversicherung Inc.");
}

#[test]
fn konbriefing_kompakte_zeitleiste() {
    // Seit 2026-12-20: Vorfall als <details>, Datum als span.kb-timeline-compact-date.
    let z = konbriefing::zerlegen(KB_KOMPAKT, 1).unwrap();
    let ids: Vec<&str> = z.saetze.iter().map(|s| s.schluessel.as_str()).collect();
    assert_eq!(ids, ["Res2001", "Res2002"]);
    assert!(z.warnungen.is_empty(), "{:?}", z.warnungen);
    let erster = &z.saetze[0];
    assert_eq!(erster.quellzeit, Some(datetime!(2026-12-19 00:00 UTC)));
    assert_eq!(erster.inhalt["datum_text"], "19. Dezember 2026");
    assert_eq!(erster.inhalt["land"], "Australien");
    assert_eq!(
        erster.inhalt["titel"],
        "IT-Sicherheitsvorfall bei einem Händler in Australien"
    );
    assert_eq!(erster.inhalt["organisation"], "Beispiel Handel Pty Ltd");
    assert_eq!(
        erster.inhalt["text"],
        "Interne Anwendungen waren beeinträchtigt."
    );
    assert_eq!(
        erster.inhalt["links"][0]["url"],
        "https://news.example/kompakt-1"
    );
    let zweiter = &z.saetze[1];
    assert_eq!(zweiter.inhalt["genauigkeit"], "monat");
    assert_eq!(zweiter.inhalt["land"], "Deutschland");
}

#[test]
fn konbriefing_aufbau_der_echten_seite() {
    let z = konbriefing::zerlegen(KB_ECHT, 3).unwrap();
    let ids: Vec<&str> = z.saetze.iter().map(|s| s.schluessel.as_str()).collect();
    assert_eq!(ids, ["Res3001", "Res3002", "Res3003"]);
    assert!(z.warnungen.is_empty(), "{:?}", z.warnungen);

    let monat = &z.saetze[0];
    assert_eq!(monat.quellzeit, None);
    assert_eq!(monat.inhalt["genauigkeit"], "monat");
    assert_eq!(monat.inhalt["monat"], 12);
    assert_eq!(monat.inhalt["land"], "Australien");
    assert_eq!(monat.inhalt["organisation"], "Beispielbehörde");
    assert_eq!(
        monat.inhalt["ort"],
        "Musterstadt, Beispielterritorium, Australien"
    );
    assert_eq!(
        monat.inhalt["links"][0]["url"],
        "https://news.example/echt-1"
    );
    assert_eq!(
        monat.inhalt["links"][0]["titel"],
        "Beispielbehörde von Cyberangriff betroffen"
    );

    // Folgevorfall (kb-timeline-dependent), Fließtext in mehreren <div>.
    let folge = &z.saetze[1];
    assert_eq!(folge.quellzeit, Some(datetime!(2026-12-16 00:00 UTC)));
    assert_eq!(folge.inhalt["land"], "Österreich");
    assert_eq!(
        folge.inhalt["text"],
        "Gäste erhielten gefälschte Nachrichten. Der Dienstleister warnte."
    );

    // Ungefähre Angabe „Sommer 2026“ (seit 2026-12 auf der Seite): jahresgenau.
    let sommer = &z.saetze[2];
    assert_eq!(sommer.inhalt["datum_text"], "Sommer 2026");
    assert_eq!(sommer.inhalt["genauigkeit"], "jahr");
    assert_eq!(sommer.inhalt["jahr"], 2026);
    assert_eq!(sommer.quellzeit, None);
    assert_eq!(sommer.inhalt["ort"], "Großbritannien");
}

#[test]
fn konbriefing_zu_wenige_vorfaelle_warnt() {
    let z = konbriefing::zerlegen(KB, 100).unwrap();
    assert_eq!(z.saetze.len(), 4);
    assert!(
        z.warnungen
            .iter()
            .any(|w| w.contains("nur 4 Vorfälle") && w.contains("100")),
        "{:?}",
        z.warnungen
    );
}

#[test]
fn konbriefing_umgebaute_seite_ist_fehler_nicht_leer() {
    format_fehler(konbriefing::zerlegen(KB_UMGEBAUT, 100), "Seitenaufbau");
    format_fehler(konbriefing::zerlegen(b"<html></html>", 100), "Seitenaufbau");
    // Kästen da, aber Inhalt unlesbar: ebenfalls Fehler.
    format_fehler(
        konbriefing::zerlegen(
            br#"<div class="kb-event-box" id="Res1"><div class="neu">x</div></div>"#,
            1,
        ),
        "Seitenaufbau",
    );
}

#[test]
fn sec_item_filter_8k_a_bleibt() {
    let s = sec_edgar::zerlegen(SEC).unwrap();
    assert_eq!((s.gesamt, s.treffer), (5, 5));
    let schluessel: Vec<&str> = s
        .zerlegung
        .saetze
        .iter()
        .map(|s| s.schluessel.as_str())
        .collect();
    // 8-K mit 1.05 (zwei Dokumente, ein Satz), 8-K/A mit 1.05 (Nummer aus
    // `_id`); ohne 1.05 (8.01, 7.01) verworfen.
    assert_eq!(schluessel, ["0000999901-24-000011", "0000999901-24-000020"]);
    assert_eq!(s.verworfen, 2);
    let nachtrag = &s.zerlegung.saetze[1];
    assert_eq!(nachtrag.inhalt["form"], "8-K/A");
    assert_eq!(nachtrag.quellzeit, Some(datetime!(2024-02-20 00:00 UTC)));
    assert!(nachtrag.inhalt.get("query").is_none());
    assert!(s.zerlegung.warnungen.is_empty());
}

#[test]
fn sec_item_genau_1_05() {
    for (items, cyber) in [
        (json!(["1.05"]), true),
        (json!(["9.01", "1.05"]), true),
        (json!(["1.01", "8.01"]), false),
        (json!(["1.050"]), false),
        (json!("1.05"), false),
        (json!([]), false),
    ] {
        assert_eq!(
            sec_edgar::item_cyber(&json!({ "items": items })),
            cyber,
            "{items}"
        );
    }
    assert!(!sec_edgar::item_cyber(&json!({})));
}

#[test]
fn sec_fehlformat() {
    format_fehler(sec_edgar::zerlegen(b"{}"), "hits");
    format_fehler(
        sec_edgar::zerlegen(br#"{"hits":{"total":{"value":0}}}"#),
        "hits.hits",
    );
    let leer = sec_edgar::zerlegen(br#"{"hits":{"total":{"value":0},"hits":[]}}"#).unwrap();
    assert_eq!((leer.gesamt, leer.treffer), (0, 0));
}

#[test]
fn cloudflare_radar_result_und_fehler() {
    let ende = datetime!(2026-12-14 00:00 UTC);
    let s = cloudflare_radar::zerlegen(RADAR, "l7_ziele_woche", Some(ende)).unwrap();
    assert_eq!(s.schluessel, "l7_ziele_woche");
    assert_eq!(s.quellzeit, Some(ende));
    assert_eq!(s.inhalt["top_0"][1]["targetCountryAlpha2"], "DE");
    format_fehler(
        cloudflare_radar::zerlegen(
            br#"{"success":false,"errors":[{"code":10000,"message":"Authentication error"}]}"#,
            "x",
            None,
        ),
        "Authentication error",
    );
    format_fehler(
        cloudflare_radar::zerlegen(br#"{"success":true}"#, "x", None),
        "result",
    );
}

#[test]
fn searxng_treffer() {
    let z = searxng::zerlegen(SEARXNG).unwrap();
    assert_eq!(z.saetze.len(), 2);
    assert_eq!(
        z.saetze[0].schluessel,
        "https://news.example/artikel/cyberangriff-stadtwerke"
    );
    assert_eq!(z.saetze[0].quellzeit, Some(datetime!(2026-12-13 09:30 UTC)));
    assert_eq!(
        z.saetze[0].inhalt["titel"],
        "Cyberangriff legt Stadtwerke lahm"
    );
    assert_eq!(z.saetze[1].quellzeit, None);
    assert_eq!(z.warnungen.len(), 2, "{:?}", z.warnungen);
    format_fehler(searxng::zerlegen(b"{}"), "results");
    let leer = searxng::zerlegen(br#"{"results":[]}"#).unwrap();
    assert!(leer.saetze.is_empty() && !leer.warnungen.is_empty());
}
