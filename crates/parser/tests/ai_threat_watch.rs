//! Parser-Test Sekoia AI Threat Watch mit echten Daten vom 21.12.2026:
//! `ai_threat_watch.json` ist der Feed, gekürzt auf sechs Einträge (ohne
//! Zuordnung mit Werkzeugen; mit zwei Zuordnungen und drei CVEs; ai-targeted
//! mit weiterem Bericht; ai-targeted mit einer CVE; Landmark; Zuordnung mit
//! Land `not-stated`).

use parser::ai_threat_watch;
use serde_json::json;
use time::macros::datetime;

const FEED: &[u8] = include_bytes!("fixtures/ai_threat_watch.json");

#[test]
fn ein_satz_je_eintrag() {
    let z = ai_threat_watch::zerlegen(FEED).unwrap();
    assert!(z.warnungen.is_empty(), "{:?}", z.warnungen);
    assert_eq!(z.saetze.len(), 6);

    let s = &z.saetze[0];
    assert_eq!(
        s.schluessel,
        "2026-12-21-microsoft-security-blog-beyond-artex-what-cyberstrikeai-teaches"
    );
    assert_eq!(s.quellzeit, Some(datetime!(2026-12-21 0:00 UTC)));
    let i = &s.inhalt;
    assert_eq!(
        i["id"],
        "https://ai-threat.watch/#2026-12-21-microsoft-security-blog-beyond-artex-what-cyberstrikeai-teaches"
    );
    assert!(
        i["link"]
            .as_str()
            .unwrap()
            .starts_with("https://www.microsoft.com/")
    );
    assert!(i["titel"].as_str().unwrap().starts_with("Beyond ARTEX"));
    assert!(
        i["zusammenfassung"]
            .as_str()
            .unwrap()
            .contains("CyberStrikeAI")
    );
    assert_eq!(i["veroeffentlicht"], "2026-12-21T00:00:00Z");
    assert_eq!(i["geaendert"], "2026-12-21T18:20:46Z");
    assert_eq!(i["kategorie"], "ai-enabled");
    assert_eq!(
        i["quelle"],
        json!({"name": "Microsoft Security Blog", "domain": "microsoft.com", "typ": "vendor-report"})
    );
    assert_eq!(i["akteure"], json!([]));
    assert_eq!(i["werkzeuge"].as_array().unwrap().len(), 5);
    assert_eq!(i["cves"], json!([]));
    assert_eq!(i["zuordnung"], json!([]));
    assert_eq!(i["auch"], json!([]));
    assert_eq!(i["landmark"], false);
    assert_eq!(i["tags"][0], "AI-Enabled");

    let zwei = &z.saetze[1].inhalt;
    assert_eq!(
        zwei["cves"],
        json!(["CVE-2026-127507", "CVE-2026-131524", "CVE-2026-151084"])
    );
    assert_eq!(
        zwei["zuordnung"],
        json!([
            {"land": "China", "von": "Check Point Research", "sicherheit": "not-stated"},
            {"land": "Iran", "von": "Check Point Research", "sicherheit": "low"},
        ])
    );

    let gezielt = &z.saetze[2].inhalt;
    assert_eq!(gezielt["kategorie"], "ai-targeted");
    let auch = &gezielt["auch"][0];
    assert!(auch["name"].is_string());
    assert!(auch["link"].as_str().unwrap().starts_with("https://"));
    assert_eq!(z.saetze[3].inhalt["cves"], json!(["CVE-2026-155920"]));
    assert_eq!(z.saetze[4].inhalt["landmark"], true);
    assert_eq!(z.saetze[5].inhalt["zuordnung"][0]["land"], "not-stated");
}

#[test]
fn fehlerhafte_eintraege_warnen() {
    let feed = json!({
        "version": "https://jsonfeed.org/version/1.1",
        "items": [
            {"id": "https://ai-threat.watch/#2026-01-01-a", "title": "A",
             "url": "javascript:alert(1)", "date_modified": "2026-01-02T03:04:05Z",
             "_atw": {"vulnerabilities": ["CVE-2026-0001", "cve-2026-0002", "GHSA-x", "CVE-1-2"],
                      "attribution": [{"country": "Russia"}], "landmark": "ja"}},
            {"id": "https://ai-threat.watch/#2026-01-01-a", "title": "doppelt"},
            {"title": "ohne ID"},
            {"id": "https://ai-threat.watch/#2026-01-01-b"},
            "kein Objekt",
        ]
    });
    let z = ai_threat_watch::zerlegen(feed.to_string().as_bytes()).unwrap();
    assert_eq!(z.saetze.len(), 1);
    assert_eq!(z.warnungen.len(), 4, "{:?}", z.warnungen);
    let s = &z.saetze[0];
    assert_eq!(s.schluessel, "2026-01-01-a");
    assert_eq!(
        s.quellzeit,
        Some(datetime!(2026-01-02 3:04:05 UTC)),
        "Ersatz date_modified"
    );
    assert!(s.inhalt["link"].is_null());
    assert!(s.inhalt["zusammenfassung"].is_null());
    assert_eq!(s.inhalt["cves"], json!(["CVE-2026-0001", "CVE-2026-0002"]));
    assert_eq!(
        s.inhalt["zuordnung"],
        json!([{"land": "Russia", "von": null, "sicherheit": null}])
    );
    assert_eq!(s.inhalt["landmark"], false);
    assert_eq!(
        s.inhalt["quelle"],
        json!({"name": null, "domain": null, "typ": null})
    );
    assert_eq!(s.inhalt["werkzeuge"], json!([]));
}

#[test]
fn falsches_format_ist_fehler() {
    for roh in [
        &b"<html>Anmeldung</html>"[..],
        b"{}",
        b"[]",
        br#"{"version":"https://jsonfeed.org/version/1.1"}"#,
        br#"{"version":"https://jsonfeed.org/version/1.1","items":[]}"#,
        br#"{"version":"https://jsonfeed.org/version/1.1","items":{}}"#,
        br#"{"items":[{"id":"x#a","title":"t"}]}"#,
        br#"{"version":"https://jsonfeed.org/version/1.1","items":["x",{"title":"t"}]}"#,
    ] {
        assert!(
            ai_threat_watch::zerlegen(roh).is_err(),
            "{}",
            String::from_utf8_lossy(roh)
        );
    }
}
