//! Parser-Tests der abuse.ch-Quellen.
//! - `threatfox_recent.csv`, `urlhaus_recent.csv`, `malwarebazaar_recent.csv`:
//!   im Aufbau der Exporte (Kommentarkopf, Spaltenkopf als Kommentar, `", "`
//!   als Trenner), Werte erfunden (Dokumentations-IPs, `.example`), weil die
//!   Exporte nur mit Auth-Key abrufbar sind. Je eine kaputte Zeile.
//! - `feodo.json`, `feodo_aggressive.csv`: echte Feodo-Tracker-Listen vom
//!   20.12.2026 (CC0), gekürzt auf drei bzw. vier Einträge.

use parser::abusech::{self, Plattform};
use serde_json::{Value, json};
use std::io::Write;
use time::macros::{date, datetime};

const TF: &[u8] = include_bytes!("fixtures/threatfox_recent.csv");
const UH: &[u8] = include_bytes!("fixtures/urlhaus_recent.csv");
const MB: &[u8] = include_bytes!("fixtures/malwarebazaar_recent.csv");
const FEODO_JSON: &[u8] = include_bytes!("fixtures/feodo.json");
const FEODO_CSV: &[u8] = include_bytes!("fixtures/feodo_aggressive.csv");

#[test]
fn threatfox_iocs_mit_listen_zahlen_und_cves() {
    let z = abusech::zerlegen(Plattform::ThreatFox, TF).unwrap();
    let ids: Vec<&str> = z.saetze.iter().map(|s| s.schluessel.as_str()).collect();
    assert_eq!(ids, ["1650123", "1650122", "1650121", "1650119"]);
    // Die kaputte Zeile (vier Felder) wird mit Warnung übersprungen.
    assert_eq!(z.warnungen.len(), 1, "{:?}", z.warnungen);
    let cs = &z.saetze[0];
    assert_eq!(cs.quellzeit, Some(datetime!(2026-12-20 10:05:11 UTC)));
    let i = &cs.inhalt;
    assert_eq!(i["ioc_id"], 1650123);
    assert_eq!(i["ioc_value"], "198.51.100.10:443");
    assert_eq!(i["ioc_type"], "ip:port");
    assert_eq!(i["malware_printable"], "Cobalt Strike");
    assert_eq!(
        i["malware_alias"],
        json!(["Agentemis", "BEACON", "CobaltStrike"])
    );
    assert_eq!(i["tags"], json!(["c2", "CobaltStrike"]));
    assert_eq!(i["confidence_level"], 100);
    assert_eq!(i["last_seen_utc"], Value::Null);
    assert_eq!(i["reference"], Value::Null);
    assert_eq!(i["anonymous"], false);
    assert_eq!(i["link"], "https://threatfox.abuse.ch/ioc/1650123/");
    assert_eq!(i["cves"], json!([]));
    // CVEs aus Tags, auch klein und mit Unterstrich.
    let cf = &z.saetze[1].inhalt;
    assert_eq!(cf["cves"], json!(["CVE-2025-0001", "CVE-2026-12345"]));
    assert_eq!(cf["anonymous"], true);
    assert_eq!(cf["last_seen_utc"], "2026-12-20 10:01:00");
    // "None" als Tag-Feld ist eine leere Liste.
    assert_eq!(z.saetze[3].inhalt["tags"], json!([]));
    assert_eq!(z.saetze[3].inhalt["malware_alias"], json!([]));
}

#[test]
fn urlhaus_urls_mit_link_und_cves() {
    let z = abusech::zerlegen(Plattform::UrlHaus, UH).unwrap();
    assert!(z.warnungen.is_empty(), "{:?}", z.warnungen);
    assert_eq!(z.saetze.len(), 3);
    let a = &z.saetze[0];
    assert_eq!(a.schluessel, "3712345");
    assert_eq!(a.quellzeit, Some(datetime!(2026-12-20 10:02:11 UTC)));
    assert_eq!(a.inhalt["id"], 3712345);
    assert_eq!(a.inhalt["url_status"], "online");
    assert_eq!(a.inhalt["tags"], json!(["32-bit", "elf", "mips", "Mozi"]));
    assert_eq!(a.inhalt["link"], "https://urlhaus.abuse.ch/url/3712345/");
    // Komma in der URL (eingefasst) bleibt Teil der URL.
    let b = &z.saetze[1].inhalt;
    assert_eq!(b["url"], "https://files.example/doc.php?id=1,2");
    assert_eq!(b["last_online"], Value::Null);
    assert_eq!(b["cves"], json!(["CVE-2017-11882"]));
    // Ohne urlhaus_link wird der Link gebaut.
    let c = &z.saetze[2].inhalt;
    assert_eq!(c["link"], "https://urlhaus.abuse.ch/url/3712343/");
    assert_eq!(c["tags"], json!([]));
}

#[test]
fn malwarebazaar_nur_metadaten_mit_gueltigem_sha256() {
    let z = abusech::zerlegen(Plattform::MalwareBazaar, MB).unwrap();
    // "kein-hash" ist kein SHA-256: Warnung, Zeile fällt weg.
    assert_eq!(z.warnungen.len(), 1, "{:?}", z.warnungen);
    assert!(z.warnungen[0].contains("SHA-256"), "{:?}", z.warnungen);
    assert_eq!(z.saetze.len(), 2);
    let a = &z.saetze[0];
    // Schlüssel klein geschrieben, auch im Inhalt.
    let sha = "ab0c1d2e3f405162738495a6b7c8d9e0f1a2b3c4d5e6f708192a3b4c5d6e7f80";
    assert_eq!(a.schluessel, sha);
    assert_eq!(a.inhalt["sha256_hash"], sha);
    assert_eq!(a.inhalt["signature"], "AgentTesla");
    assert_eq!(a.inhalt["vtpercent"], 61.43);
    assert_eq!(
        a.inhalt["link"],
        format!("https://bazaar.abuse.ch/sample/{sha}/")
    );
    // Der MB-Export hat keine Tags, also auch keine CVEs.
    assert!(a.inhalt.get("cves").is_none());
    let b = &z.saetze[1].inhalt;
    assert_eq!(b["file_name"], "a,b.js");
    assert_eq!(b["signature"], Value::Null);
    assert_eq!(b["vtpercent"], Value::Null);
}

#[test]
fn kopf_als_erste_zeile_ohne_kommentare() {
    let csv = b"id,dateadded,url,url_status,last_online,threat,tags,urlhaus_link,reporter\n\
1,2026-12-20 01:00:00,http://a.example/,online,,malware_download,,,r\n";
    let z = abusech::zerlegen(Plattform::UrlHaus, csv).unwrap();
    assert_eq!(z.saetze.len(), 1);
    assert_eq!(z.saetze[0].inhalt["url"], "http://a.example/");
}

#[test]
fn ohne_kopf_gilt_die_bekannte_spaltenfolge() {
    let csv = b"\"1\",\"2026-12-20 01:00:00\",\"http://a.example/\",\"online\",\"\",\"malware_download\",\"\",\"\",\"r\"\n";
    let z = abusech::zerlegen(Plattform::UrlHaus, csv).unwrap();
    assert_eq!(z.saetze[0].schluessel, "1");
    assert_eq!(z.saetze[0].inhalt["threat"], "malware_download");
}

#[test]
fn nur_kommentare_ist_leer_und_gueltig() {
    let csv = b"# leer\n# \"first_seen_utc\",\"ioc_id\"\n";
    let z = abusech::zerlegen(Plattform::ThreatFox, csv).unwrap();
    assert!(z.saetze.is_empty());
}

#[test]
fn fehlerseiten_statt_export_werden_abgelehnt() {
    for kaputt in [
        &b"<html><body>410 Gone</body></html>"[..],
        br#"{"status":401,"message":"Invalid auth token"}"#,
        b"",
        b"   \n",
    ] {
        for p in [
            Plattform::ThreatFox,
            Plattform::UrlHaus,
            Plattform::MalwareBazaar,
        ] {
            assert!(abusech::zerlegen(p, kaputt).is_err(), "{p:?}");
            assert!(abusech::auszug_aus_export(p, kaputt, None, None, 10).is_err());
        }
    }
    // Nur kaputte Zeilen: Fehler statt leerer Lieferung.
    let csv = b"# \"first_seen_utc\",\"ioc_id\",\"ioc_value\"\n\"x\",\"\",\"y\"\n";
    assert!(abusech::zerlegen(Plattform::ThreatFox, csv).is_err());
}

#[test]
fn doppelter_eintrag_der_spaetere_gilt() {
    let csv = b"id,dateadded,url,url_status,last_online,threat,tags,urlhaus_link,reporter\n\
7,2026-12-20 01:00:00,http://a.example/,online,,t,,,r\n\
7,2026-12-20 01:00:00,http://a.example/,offline,,t,,,r\n";
    let z = abusech::zerlegen(Plattform::UrlHaus, csv).unwrap();
    assert_eq!(z.saetze.len(), 1);
    assert_eq!(z.saetze[0].inhalt["url_status"], "offline");
}

/// Volldump-Ausschnitt: ThreatFox-Zeilen über drei Monate.
fn volldump() -> String {
    let mut s = String::from(
        "# ThreatFox full dump\n# \"first_seen_utc\",\"ioc_id\",\"ioc_value\",\"ioc_type\",\
\"threat_type\",\"fk_malware\",\"malware_alias\",\"malware_printable\",\"last_seen_utc\",\
\"confidence_level\",\"reference\",\"tags\",\"anonymous\",\"reporter\"\n",
    );
    for (i, tag) in [
        "2026-10-03",
        "2026-10-30",
        "2026-11-01",
        "2026-11-15",
        "2026-11-30",
        "2026-12-01",
        "2026-12-19",
    ]
    .iter()
    .enumerate()
    {
        s.push_str(&format!(
            "\"{tag} 08:00:00\", \"{i}\", \"v{i}.example\", \"domain\", \"botnet_cc\", \"m\", \
\"None\", \"M\", \"\", \"50\", \"None\", \"None\", \"0\", \"r\"\n"
        ));
    }
    s
}

#[test]
fn auszug_behaelt_nur_das_fenster_mit_kopf() {
    let text = volldump();
    let a = abusech::auszug(
        Plattform::ThreatFox,
        text.as_bytes(),
        Some(date!(2026 - 11 - 01)),
        Some(date!(2026 - 12 - 01)),
        10,
    )
    .unwrap();
    assert_eq!((a.im_fenster, a.gesamt), (3, 7));
    // Der Auszug ist selbst wieder ein gültiger Export.
    let z = abusech::zerlegen(Plattform::ThreatFox, &a.inhalt).unwrap();
    let ids: Vec<&str> = z.saetze.iter().map(|s| s.schluessel.as_str()).collect();
    assert_eq!(ids, ["2", "3", "4"]);
    // Ohne Grenzen alles.
    let alle = abusech::auszug(Plattform::ThreatFox, text.as_bytes(), None, None, 10).unwrap();
    assert_eq!(alle.im_fenster, 7);
}

#[test]
fn auszug_ueber_max_ist_fehler_mit_monatszahlen() {
    let text = volldump();
    let f = abusech::auszug(Plattform::ThreatFox, text.as_bytes(), None, None, 6)
        .unwrap_err()
        .to_string();
    assert!(f.contains("7 Einträge"), "{f}");
    assert!(f.contains("2026-10: 2, 2026-11: 3, 2026-12: 2"), "{f}");
    // Genau max ist erlaubt.
    assert!(abusech::auszug(Plattform::ThreatFox, text.as_bytes(), None, None, 7).is_ok());
}

#[test]
fn auszug_aus_zip_export() {
    let text = volldump();
    let mut puffer = std::io::Cursor::new(Vec::new());
    {
        let mut zip = zip::ZipWriter::new(&mut puffer);
        let opt = zip::write::SimpleFileOptions::default()
            .compression_method(zip::CompressionMethod::Deflated);
        zip.start_file("full.csv", opt).unwrap();
        zip.write_all(text.as_bytes()).unwrap();
        zip.finish().unwrap();
    }
    let bytes = puffer.into_inner();
    assert!(bytes.starts_with(b"PK"));
    let a = abusech::auszug_aus_export(
        Plattform::ThreatFox,
        &bytes,
        Some(date!(2026 - 12 - 01)),
        None,
        10,
    )
    .unwrap();
    assert_eq!((a.im_fenster, a.gesamt), (2, 7));
    // Unverpackte CSV geht denselben Weg.
    let b = abusech::auszug_aus_export(
        Plattform::ThreatFox,
        text.as_bytes(),
        Some(date!(2026 - 12 - 01)),
        None,
        10,
    )
    .unwrap();
    assert_eq!(a.inhalt, b.inhalt);
}

#[test]
fn feodo_json_und_csv() {
    let z = abusech::zerlegen_feodo(FEODO_JSON).unwrap();
    assert!(z.warnungen.is_empty(), "{:?}", z.warnungen);
    let ids: Vec<&str> = z.saetze.iter().map(|s| s.schluessel.as_str()).collect();
    assert_eq!(
        ids,
        [
            "162.243.103.246:8080",
            "50.16.16.211:443",
            "34.204.119.63:443"
        ]
    );
    let a = &z.saetze[0];
    assert_eq!(a.quellzeit, Some(datetime!(2022-06-04 21:24:53 UTC)));
    assert_eq!(a.inhalt["malware"], "Emotet");
    assert_eq!(a.inhalt["as_number"], 14061);
    assert_eq!(
        a.inhalt["link"],
        "https://feodotracker.abuse.ch/browse/host/162.243.103.246/"
    );

    let c = abusech::zerlegen_feodo(FEODO_CSV).unwrap();
    assert!(c.warnungen.is_empty(), "{:?}", c.warnungen);
    assert_eq!(c.saetze.len(), 4);
    let b = &c.saetze[0];
    assert_eq!(b.schluessel, "67.213.75.205:443");
    // CSV-Spalten heißen wie in der JSON-Liste.
    assert_eq!(b.inhalt["ip_address"], "67.213.75.205");
    assert_eq!(b.inhalt["port"], 443);
    assert_eq!(b.inhalt["status"], "offline");
    assert_eq!(b.inhalt["malware"], "Dridex");
    assert_eq!(b.quellzeit, Some(datetime!(2021-01-17 07:30:05 UTC)));
}

#[test]
fn feodo_lehnt_fehlerseiten_ab() {
    assert!(abusech::zerlegen_feodo(b"<html>").is_err());
    assert!(abusech::zerlegen_feodo(br#"{"a":1}"#).is_err());
    assert!(abusech::zerlegen_feodo(b"").is_err());
    assert!(abusech::zerlegen_feodo(b"# nur Kommentar\n1,2\n").is_err());
    // Eintrag ohne Port: Warnung; nur solche: Fehler.
    assert!(abusech::zerlegen_feodo(br#"[{"ip_address":"192.0.2.1"}]"#).is_err());
    let z = abusech::zerlegen_feodo(
        br#"[{"ip_address":"192.0.2.1"},{"ip_address":"192.0.2.2","port":443}]"#,
    )
    .unwrap();
    assert_eq!(z.saetze.len(), 1);
    assert_eq!(z.warnungen.len(), 1);
}
