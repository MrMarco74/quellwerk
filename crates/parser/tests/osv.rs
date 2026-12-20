//! Parser-Tests OSV mit echten Dateien aus dem Bucket: Anfang und Ende der
//! Änderungsliste von PyPI (gekürzt, mit MAL-Einträgen und Zeiten mit null,
//! fünf, sechs und neun Nachkommastellen) und ein GHSA-Eintrag, der PyPI, Go
//! und Maven betrifft.

use parser::{ParseFehler, osv};
use time::macros::datetime;

const LISTE: &[u8] = include_bytes!("fixtures/osv_modified_id.csv");
const EINTRAG: &[u8] = include_bytes!("fixtures/osv_eintrag.json");

#[test]
fn liste_vollstaendig() {
    let l = osv::liste(LISTE, true).unwrap();
    assert_eq!(l.len(), 11);
    assert_eq!(l[0].id, "MAL-2026-22120");
    assert_eq!(l[0].modified, datetime!(2026-12-20 07:30:06.013534255 UTC));
    assert_eq!(l[8].modified, datetime!(2023-11-08 04:17:30.82036 UTC));
    assert_eq!(l[9].modified, datetime!(2022-03-21 20:04:49 UTC));
    assert_eq!(l[10].id, "PYSEC-2022-15");
    // Neueste zuerst.
    assert!(l.windows(2).all(|w| w[0].modified >= w[1].modified));
}

#[test]
fn liste_ausschnitt_verwirft_letzte_zeile() {
    // Ausschnitt endet mitten in Zeile 3.
    let ende = LISTE
        .iter()
        .enumerate()
        .filter(|(_, b)| **b == b'\n')
        .nth(1)
        .unwrap()
        .0;
    let ausschnitt = &LISTE[..ende + 10];
    let l = osv::liste(ausschnitt, false).unwrap();
    assert_eq!(l.len(), 2);
    // Ein Ausschnitt, der genau am Zeilenende endet, verliert nichts.
    let l = osv::liste(&LISTE[..=ende], false).unwrap();
    assert_eq!(l.len(), 2);
}

#[test]
fn liste_fehlformat() {
    for falsch in [
        &b"2026-12-20T07:30:06Z\n"[..],
        b"gestern,GHSA-x\n",
        b"2026-12-20T07:30:06Z,\n",
        b"2026-12-20T07:30:06Z,../x\n",
    ] {
        assert!(
            matches!(osv::liste(falsch, true), Err(ParseFehler::Format(_))),
            "{}",
            String::from_utf8_lossy(falsch)
        );
    }
    assert!(osv::liste(b"", true).unwrap().is_empty());
}

#[test]
fn eintrag_ein_satz_schema_treu() {
    let s = osv::zerlegen(EINTRAG).unwrap();
    assert_eq!(s.len(), 1);
    let s = &s[0];
    assert_eq!(s.schluessel, "GHSA-6h9h-5c4r-fqgf");
    assert_eq!(
        s.quellzeit,
        Some(datetime!(2026-12-09 20:11:04.144213056 UTC))
    );
    // Inhalt unverändert.
    let roh: serde_json::Value = serde_json::from_slice(EINTRAG).unwrap();
    assert_eq!(s.inhalt, roh);
    assert_eq!(s.inhalt["aliases"][1], "CVE-2026-48586");
}

#[test]
fn eintrag_leer_und_fehlformat() {
    assert!(osv::zerlegen(b"").unwrap().is_empty());
    assert!(osv::zerlegen(b"[]").is_err());
    assert!(osv::zerlegen(br#"{"id":"X-1"}"#).is_err());
    assert!(osv::zerlegen(br#"{"id":"X-1","modified":"bald"}"#).is_err());
}
